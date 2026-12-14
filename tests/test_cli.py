"""CLI integration tests using Typer CliRunner and mocked Proxmox clients."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cluster_upgrader import cli
from cluster_upgrader.k3s_client import K3sClient
from cluster_upgrader.k3s_upgrader import K3sUpgradeOrchestrator
from cluster_upgrader.lxc_upgrader import LxcUpgradeOrchestrator
from cluster_upgrader.models import (
    CliErrorReport,
    ClusterDiscoveryReport,
    ClusterUpgradeReport,
    CveAuditReport,
    K3sClusterUpgradeReport,
    K8sAuditReport,
    LxcUpgradeClusterReport,
    NodeUpgradeReport,
    PreflightReport,
    PreUpgradePowerSnapshot,
    UpgradeStatus,
    VmUpgradeClusterReport,
    WeeklySupervisorReport,
)
from cluster_upgrader.orchestrator import RollingUpgradeOrchestrator
from cluster_upgrader.proxmox_client import ProxmoxClientError, ReadOnlyProxmoxClient
from cluster_upgrader.proxmox_mutator import ProxmoxMutator
from cluster_upgrader.ssh_executor import SshHostExecutor
from cluster_upgrader.vm_upgrader import VmUpgradeOrchestrator
from tests.conftest import (
    FakeK3sRunner,
    FakeSshRunner,
    build_healthy_ceph_status,
    build_mock_proxmox_api,
    build_writable_mock_proxmox_api,
)

runner = CliRunner()


def test_cli_discover_json_and_snapshot_out(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    mock_client = ReadOnlyProxmoxClient(api=build_mock_proxmox_api())
    monkeypatch.setattr(cli, "build_proxmox_client", lambda env_file=None: mock_client)

    snapshot_file = tmp_path / "discover-snapshot.json"
    result = runner.invoke(
        cli.app,
        ["discover", "--json", "--snapshot-out", str(snapshot_file)],
    )

    assert result.exit_code == 0, result.output
    report = ClusterDiscoveryReport.model_validate_json(result.stdout)
    assert report.quorum.quorate is True
    assert report.ceph.is_healthy is True
    assert snapshot_file.exists()

    reloaded = PreUpgradePowerSnapshot.load(snapshot_file)
    assert [g.vmid for g in reloaded.guests_to_restart_on_node("pve-calc")] == [301]
    assert [g.vmid for g in reloaded.guests_to_restart_on_node("pve1")] == [101]


def test_cli_preflight_json_passes_on_healthy_and_scrubbing_ceph(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scrubbing_ceph = build_healthy_ceph_status(
        status="HEALTH_OK",
        num_pgs=128,
        pgs_by_state=[
            {"state_name": "active+clean", "count": 124},
            {"state_name": "active+clean+scrubbing+deep", "count": 4},
        ],
    )
    mock_client = ReadOnlyProxmoxClient(api=build_mock_proxmox_api(ceph_status=scrubbing_ceph))
    monkeypatch.setattr(cli, "build_proxmox_client", lambda env_file=None: mock_client)

    result = runner.invoke(cli.app, ["preflight", "--json"])

    assert result.exit_code == 0, result.output
    report = PreflightReport.model_validate_json(result.stdout)
    assert report.passed is True


def test_cli_preflight_json_exits_1_on_ceph_degraded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    degraded_ceph = build_healthy_ceph_status(
        status="HEALTH_ERR",
        num_pgs=128,
        pgs_by_state=[
            {"state_name": "active+clean", "count": 110},
            {"state_name": "active+undersized+degraded", "count": 18},
        ],
    )
    mock_client = ReadOnlyProxmoxClient(api=build_mock_proxmox_api(ceph_status=degraded_ceph))
    monkeypatch.setattr(cli, "build_proxmox_client", lambda env_file=None: mock_client)

    result = runner.invoke(cli.app, ["preflight", "--json"])

    assert result.exit_code == 1
    report = PreflightReport.model_validate_json(result.stdout)
    assert report.passed is False
    ceph_check = next(c for c in report.checks if c.name == "ceph_health")
    assert ceph_check.status.value == "fail"


def test_cli_preflight_json_exits_1_on_active_backup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tasks = [
        {
            "upid": "UPID:pve1:00005555:00050000:67502000:vzdump:101:root@pam:",
            "node": "pve1",
            "type": "vzdump",
            "user": "root@pam",
            "id": "101",
            "starttime": 1733609000,
        }
    ]
    mock_client = ReadOnlyProxmoxClient(api=build_mock_proxmox_api(tasks=tasks))
    monkeypatch.setattr(cli, "build_proxmox_client", lambda env_file=None: mock_client)

    result = runner.invoke(cli.app, ["preflight", "--json"])

    assert result.exit_code == 1
    report = PreflightReport.model_validate_json(result.stdout)
    assert report.passed is False
    backup_check = next(c for c in report.checks if c.name == "active_backups")
    assert backup_check.status.value == "fail"


def test_cli_preflight_json_exits_1_on_blocked_target_node(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    api = build_mock_proxmox_api(
        guest_configs={
            ("pve-calc", "qemu", 301): {
                "name": "ollama-gpu",
                "hostpci0": "0000:01:00,pcie=1",
                "tags": "critical-pinned",
            }
        }
    )
    mock_client = ReadOnlyProxmoxClient(api=api)
    monkeypatch.setattr(cli, "build_proxmox_client", lambda env_file=None: mock_client)

    result = runner.invoke(cli.app, ["preflight", "--json", "--node", "pve-calc"])

    assert result.exit_code == 1
    report = PreflightReport.model_validate_json(result.stdout)
    assert report.passed is False
    assert report.target_node == "pve-calc"
    assert report.node_eligibility[0].eligible is False


def test_cli_preflight_json_exits_2_on_api_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _failing_client(env_file: Path | None = None) -> ReadOnlyProxmoxClient:
        raise ProxmoxClientError("API timeout connecting to Proxmox")

    monkeypatch.setattr(cli, "build_proxmox_client", _failing_client)

    result = runner.invoke(cli.app, ["preflight", "--json"])

    assert result.exit_code == 2
    payload = CliErrorReport.model_validate_json(result.stdout)
    assert payload.error_type == "ProxmoxClientError"
    assert "API timeout" in payload.message


def test_cli_discover_human_readable_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mock_client = ReadOnlyProxmoxClient(api=build_mock_proxmox_api())
    monkeypatch.setattr(cli, "build_proxmox_client", lambda env_file=None: mock_client)

    result = runner.invoke(cli.app, ["discover"])

    assert result.exit_code == 0
    assert "Cluster: homelab-pve" in result.stdout
    assert "ollama-gpu" in result.stdout
    assert "hostpci=['hostpci0']" in result.stdout
    # Ensure stdout is plain text rather than JSON when --json is omitted
    with pytest.raises(json.JSONDecodeError):
        json.loads(result.stdout)


def _make_mock_orchestrator(
    tmp_path: Path,
    *,
    ceph_status: dict | None = None,
    verbose: bool = False,
) -> RollingUpgradeOrchestrator:
    import typer

    api = build_writable_mock_proxmox_api(ceph_status=ceph_status)
    read_client = ReadOnlyProxmoxClient(api=api)
    return RollingUpgradeOrchestrator(
        read_client=read_client,
        mutator=ProxmoxMutator(read_client=read_client, sleep_fn=lambda _: None),
        ssh_executor=SshHostExecutor(
            runner=FakeSshRunner(boot_id_sequence=["b1", "b2", "b3", "b4", "b5", "b6"]),
            sleep_fn=lambda _: None,
        ),
        k3s_client=K3sClient(runner=FakeK3sRunner(), sleep_fn=lambda _: None),
        snapshot_dir=tmp_path / "snapshots",
        sleep_fn=lambda _: None,
        progress_callback=(lambda msg: typer.echo(msg, err=True)) if verbose else None,
    )


def test_cli_upgrade_node_defaults_to_dry_run_json(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    orchestrator = _make_mock_orchestrator(tmp_path)
    monkeypatch.setattr(cli, "build_orchestrator", lambda **kwargs: orchestrator)

    result = runner.invoke(cli.app, ["upgrade-node", "--node", "pve1", "--json"])

    assert result.exit_code == 0, result.output
    report = NodeUpgradeReport.model_validate_json(result.stdout)
    assert report.dry_run is True
    assert report.status == UpgradeStatus.DRY_RUN
    assert report.node == "pve1"


def test_cli_upgrade_node_live_execute_json(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    orchestrator = _make_mock_orchestrator(tmp_path)
    monkeypatch.setattr(cli, "build_orchestrator", lambda **kwargs: orchestrator)

    result = runner.invoke(
        cli.app,
        ["upgrade-node", "--node", "pve-calc", "--no-dry-run", "--json"],
    )

    assert result.exit_code == 0, result.output
    report = NodeUpgradeReport.model_validate_json(result.stdout)
    assert report.dry_run is False
    assert report.status == UpgradeStatus.SUCCEEDED
    assert report.restarted_vmids == [301]
    assert report.skipped_stopped_vmids == [302]


def test_cli_upgrade_node_exits_1_on_ceph_degraded(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    degraded = build_healthy_ceph_status(
        status="HEALTH_WARN",
        num_pgs=128,
        pgs_by_state=[
            {"state_name": "active+clean", "count": 120},
            {"state_name": "active+undersized+degraded", "count": 8},
        ],
    )
    orchestrator = _make_mock_orchestrator(tmp_path, ceph_status=degraded)
    monkeypatch.setattr(cli, "build_orchestrator", lambda **kwargs: orchestrator)

    result = runner.invoke(cli.app, ["upgrade-node", "--node", "pve1", "--json"])

    assert result.exit_code == 1
    report = NodeUpgradeReport.model_validate_json(result.stdout)
    assert report.status == UpgradeStatus.FAILED
    assert report.diagnostics is not None
    assert report.diagnostics.failed_step == "preflight"


def test_cli_upgrade_cluster_dry_run_order_json(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    orchestrator = _make_mock_orchestrator(tmp_path)
    monkeypatch.setattr(cli, "build_orchestrator", lambda **kwargs: orchestrator)

    result = runner.invoke(
        cli.app,
        ["upgrade-cluster", "--order", "pve02,pve1", "--json"],
    )

    assert result.exit_code == 0, result.output
    report = ClusterUpgradeReport.model_validate_json(result.stdout)
    assert report.dry_run is True
    assert report.status == UpgradeStatus.DRY_RUN
    assert report.planned_order == ["pve02", "pve1"]
    assert [r.node for r in report.node_reports] == ["pve02", "pve1"]


def test_cli_upgrade_node_verbose_streams_to_stderr_and_keeps_json_stdout_clean(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(
        cli,
        "build_orchestrator",
        lambda **kwargs: _make_mock_orchestrator(tmp_path, verbose=bool(kwargs.get("verbose"))),
    )

    result = runner.invoke(
        cli.app,
        ["upgrade-node", "--node", "pve-calc", "--no-dry-run", "--json", "--verbose"],
    )

    assert result.exit_code == 0, result.output
    # stdout remains 100% pure JSON for n8n/Ollama
    report = NodeUpgradeReport.model_validate_json(result.stdout)
    assert report.status == UpgradeStatus.SUCCEEDED
    # stderr receives live progress lines
    assert "[pve-calc] Starting node upgrade (EXECUTE)..." in result.stderr
    assert "Running non-interactive apt-get dist-upgrade" in result.stderr


def test_cli_upgrade_lxcs_dry_run_live_verbose_and_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import typer

    from tests.test_lxc_upgrader import FakeLxcSpec, FakePctSshRunner

    def _make_lxc_orch(*, fail_upgrade: bool = False, verbose: bool = False) -> LxcUpgradeOrchestrator:
        api = build_writable_mock_proxmox_api()
        ssh_runner = FakePctSshRunner(
            {
                201: FakeLxcSpec(
                    upgradable_packages=["openssl"],
                    fail_upgrade=fail_upgrade,
                )
            }
        )
        return LxcUpgradeOrchestrator(
            read_client=ReadOnlyProxmoxClient(api=api),
            ssh_executor=SshHostExecutor(runner=ssh_runner, sleep_fn=lambda _: None),
            sleep_fn=lambda _: None,
            progress_callback=(lambda msg: typer.echo(msg, err=True)) if verbose else None,
        )

    # Defaults to --dry-run
    monkeypatch.setattr(
        cli,
        "build_lxc_orchestrator",
        lambda **kwargs: _make_lxc_orch(verbose=bool(kwargs.get("verbose"))),
    )
    res_dry = runner.invoke(cli.app, ["upgrade-lxcs", "--json"])
    assert res_dry.exit_code == 0, res_dry.output
    dry_report = LxcUpgradeClusterReport.model_validate_json(res_dry.stdout)
    assert dry_report.dry_run is True
    assert dry_report.status == UpgradeStatus.DRY_RUN
    assert dry_report.planned_vmids == [201]

    # Live execute with -v keeps stdout pure JSON and streams progress to stderr
    res_live = runner.invoke(cli.app, ["upgrade-lxcs", "--no-dry-run", "--json", "-v"])
    assert res_live.exit_code == 0, res_live.output
    live_report = LxcUpgradeClusterReport.model_validate_json(res_live.stdout)
    assert live_report.dry_run is False
    assert live_report.status == UpgradeStatus.SUCCEEDED
    assert "[lxc/201 dns-lxc@pve02]" in res_live.stderr

    # Failure exits 1 with structured diagnostics
    monkeypatch.setattr(
        cli,
        "build_lxc_orchestrator",
        lambda **kwargs: _make_lxc_orch(fail_upgrade=True),
    )
    res_fail = runner.invoke(cli.app, ["upgrade-lxcs", "--no-dry-run", "--json"])
    assert res_fail.exit_code == 1
    fail_report = LxcUpgradeClusterReport.model_validate_json(res_fail.stdout)
    assert fail_report.status == UpgradeStatus.FAILED
    assert fail_report.halted_on_vmid == 201

    # Invalid --vmids exits 2 with CliErrorReport
    res_bad = runner.invoke(cli.app, ["upgrade-lxcs", "--vmids", "abc", "--json"])
    assert res_bad.exit_code == 2
    err = CliErrorReport.model_validate_json(res_bad.stdout)
    assert err.error_type == "ConfigurationError"


def test_cli_upgrade_vms_dry_run_live_verbose_and_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import typer

    from cluster_upgrader.config import VmSshSettings
    from tests.test_vm_upgrader import FakeVmSpec, FakeVmSshRunner, _build_vm_cluster_api

    def _make_vm_orch(*, fail_upgrade: bool = False, verbose: bool = False) -> VmUpgradeOrchestrator:
        api = _build_vm_cluster_api()
        ssh_runner = FakeVmSshRunner(
            {
                "198.51.100.26": FakeVmSpec(
                    upgradable_packages=["openssl"],
                    fail_upgrade=fail_upgrade,
                    has_nvidia_smi=True,
                    ollama_enabled=True,
                ),
            }
        )
        return VmUpgradeOrchestrator(
            read_client=ReadOnlyProxmoxClient(api=api),
            vm_ssh_settings=VmSshSettings(user="ops", use_sudo=True),
            runner=ssh_runner,
            sleep_fn=lambda _: None,
            progress_callback=(lambda msg: typer.echo(msg, err=True)) if verbose else None,
        )

    monkeypatch.setattr(
        cli,
        "build_vm_orchestrator",
        lambda **kwargs: _make_vm_orch(verbose=bool(kwargs.get("verbose"))),
    )
    res_dry = runner.invoke(cli.app, ["upgrade-vms", "--vmids", "104", "--json"])
    assert res_dry.exit_code == 0, res_dry.output
    dry_report = VmUpgradeClusterReport.model_validate_json(res_dry.stdout)
    assert dry_report.dry_run is True
    assert dry_report.status == UpgradeStatus.DRY_RUN
    assert dry_report.planned_vmids == [104]

    res_live = runner.invoke(cli.app, ["upgrade-vms", "--vmids", "104", "--no-dry-run", "--json", "-v"])
    assert res_live.exit_code == 0, res_live.output
    live_report = VmUpgradeClusterReport.model_validate_json(res_live.stdout)
    assert live_report.status == UpgradeStatus.SUCCEEDED
    assert "[vm/104 Ollama@198.51.100.26]" in res_live.stderr

    monkeypatch.setattr(
        cli,
        "build_vm_orchestrator",
        lambda **kwargs: _make_vm_orch(fail_upgrade=True),
    )
    res_fail = runner.invoke(cli.app, ["upgrade-vms", "--vmids", "104", "--no-dry-run", "--json"])
    assert res_fail.exit_code == 1
    fail_report = VmUpgradeClusterReport.model_validate_json(res_fail.stdout)
    assert fail_report.status == UpgradeStatus.FAILED
    assert fail_report.halted_on_vmid == 104


def test_cli_upgrade_k3s_dry_run_live_verbose_and_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import typer

    from cluster_upgrader.config import VmSshSettings
    from tests.test_k3s_upgrader import (
        FakeK3sNodeSshRunner,
        FakeK3sNodeSshSpec,
        _build_k3s_runner_for_upgrade,
    )

    def _make_k3s_orch(*, fail_checksum: bool = False, verbose: bool = False) -> K3sUpgradeOrchestrator:
        api = build_writable_mock_proxmox_api()
        k3s_runner, host_to_node = _build_k3s_runner_for_upgrade(current_version="v1.36.4+k3s1")
        target = "v1.36.5+k3s1"
        specs = {
            ip: FakeK3sNodeSshSpec(
                service="k3s" if name == "k8s-node-1" else "k3s-agent",
                fail_checksum=fail_checksum and name == "k8s-node-1",
                target_version_after_restart=target,
            )
            for ip, name in host_to_node.items()
        }
        ssh_runner = FakeK3sNodeSshRunner(specs, k3s_runner, host_to_node)
        return K3sUpgradeOrchestrator(
            read_client=ReadOnlyProxmoxClient(api=api),
            k3s_client=K3sClient(runner=k3s_runner, sleep_fn=lambda _: None),
            vm_ssh_settings=VmSshSettings(user="ops", use_sudo=True),
            runner=ssh_runner,
            channel_resolver=lambda ch: target,
            progress_callback=(lambda msg: typer.echo(msg, err=True)) if verbose else None,
        )

    monkeypatch.setattr(
        cli,
        "build_k3s_orchestrator",
        lambda **kwargs: _make_k3s_orch(verbose=bool(kwargs.get("verbose"))),
    )
    res_dry = runner.invoke(cli.app, ["upgrade-k3s", "--json"])
    assert res_dry.exit_code == 0, res_dry.output
    dry_report = K3sClusterUpgradeReport.model_validate_json(res_dry.stdout)
    assert dry_report.dry_run is True
    assert dry_report.status == UpgradeStatus.DRY_RUN
    assert dry_report.planned_nodes == ["k8s-node-1", "k8s-node-2", "k8s-node-3"]

    res_live = runner.invoke(cli.app, ["upgrade-k3s", "--no-dry-run", "--json", "-v"])
    assert res_live.exit_code == 0, res_live.output
    live_report = K3sClusterUpgradeReport.model_validate_json(res_live.stdout)
    assert live_report.status == UpgradeStatus.SUCCEEDED
    assert "[k3s/k8s-node-1@" in res_live.stderr

    monkeypatch.setattr(
        cli,
        "build_k3s_orchestrator",
        lambda **kwargs: _make_k3s_orch(fail_checksum=True),
    )
    res_fail = runner.invoke(cli.app, ["upgrade-k3s", "--no-dry-run", "--json"])
    assert res_fail.exit_code == 1
    fail_report = K3sClusterUpgradeReport.model_validate_json(res_fail.stdout)
    assert fail_report.status == UpgradeStatus.FAILED
    assert fail_report.halted_on_node == "k8s-node-1"


def test_cli_audit_k8s_json_and_prompt_only(monkeypatch: pytest.MonkeyPatch) -> None:
    from cluster_upgrader.k8s_auditor import K8sClusterAuditor
    from tests.test_k8s_auditor import _FakeAuditKubectlRunner, _FakeOciRegistry

    def _make_auditor() -> K8sClusterAuditor:
        return K8sClusterAuditor(
            k3s_client=K3sClient(runner=_FakeAuditKubectlRunner(), sleep_fn=lambda _: None),
            registry_client=_FakeOciRegistry(
                tags_by_repo={
                    ("quay.io", "metallb/controller"): ["v0.15.3", "v0.16.2"],
                    ("quay.io", "cephcsi/cephcsi"): ["v3.17.0"],
                    ("registry-1.docker.io", "library/influxdb"): ["1.8.10", "2.7.11"],
                },
                digests_by_ref={
                    ("ghcr.io", "home-assistant/home-assistant", "stable"): {"sha256:" + "f" * 64},
                    ("registry-1.docker.io", "grafana/grafana", "latest"): {"sha256:" + "b" * 64},
                    ("registry-1.docker.io", "library/water-heater-optimizer", "latest"): None,
                },
            ),
            channel_resolver=lambda ch: "v1.36.7+k3s1" if ch == "v1.36" else "v1.37.1+k3s1",
        )

    monkeypatch.setattr(cli, "build_k8s_auditor", lambda env_file=None: _make_auditor())

    res_json = runner.invoke(cli.app, ["audit-k8s", "--json"])
    assert res_json.exit_code == 0, res_json.output
    report = K8sAuditReport.model_validate_json(res_json.stdout)
    assert report.updates_available is True
    assert report.update_count == 4

    res_prompt = runner.invoke(cli.app, ["audit-k8s", "--prompt-only"])
    assert res_prompt.exit_code == 0, res_prompt.output
    assert "metallb-system/controller" in res_prompt.stdout
    assert "Please help me plan and execute these updates safely:" in res_prompt.stdout


def test_cli_weekly_digest_json_and_prompt_only(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from cluster_upgrader.supervisor import WeeklySupervisor

    runs_dir = tmp_path / "runs"
    runs_dir.mkdir()

    monkeypatch.setattr(
        cli,
        "build_weekly_supervisor",
        lambda **kwargs: WeeklySupervisor(runs_dir=runs_dir),
    )

    res_json = runner.invoke(cli.app, ["weekly-digest", "--days", "7", "--skip-live", "--json"])
    assert res_json.exit_code == 0, res_json.output
    report = WeeklySupervisorReport.model_validate_json(res_json.stdout)
    assert report.overall_severity == "warn"  # empty runs_dir flags missing weekly runs

    res_prompt = runner.invoke(cli.app, ["weekly-digest", "--days", "7", "--skip-live", "--prompt-only"])
    assert res_prompt.exit_code == 0, res_prompt.output
    assert "Missing weekly workflow runs" in res_prompt.stdout


def test_cli_audit_cves_json_prompt_only_and_invalid_severity(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from cluster_upgrader.cve_auditor import CveWatchdogAuditor
    from tests.test_cve_auditor import _FakeKevClient, _FakeOsvClient

    def _make_auditor() -> CveWatchdogAuditor:
        return CveWatchdogAuditor(
            read_client=ReadOnlyProxmoxClient(api=build_writable_mock_proxmox_api()),
            k3s_client=None,
            osv_client=_FakeOsvClient({}),
            kev_client=_FakeKevClient(
                [
                    {
                        "cveID": "CVE-2026-88888",
                        "vendorProject": "Proxmox",
                        "product": "Proxmox VE",
                        "vulnerabilityName": "Proxmox VE RCE",
                        "dateAdded": "2026-12-12",
                    }
                ]
            ),
            seen_cves_file=tmp_path / "seen.json",
            now_fn=lambda: datetime(2026, 12, 14, 8, 0, 0, tzinfo=UTC),
        )

    monkeypatch.setattr(cli, "build_cve_auditor", lambda **kwargs: _make_auditor())

    res_json = runner.invoke(cli.app, ["audit-cves", "--json"])
    assert res_json.exit_code == 0, res_json.output
    report = CveAuditReport.model_validate_json(res_json.stdout)
    assert report.new_count == 1

    res_prompt = runner.invoke(cli.app, ["audit-cves", "--prompt-only"])
    assert res_prompt.exit_code == 0, res_prompt.output
    assert "CVE-2026-88888" in res_prompt.stdout

    res_low = runner.invoke(cli.app, ["audit-cves", "--min-severity", "low", "--json"])
    assert res_low.exit_code == 0, res_low.output

    res_bad = runner.invoke(cli.app, ["audit-cves", "--min-severity", "bogus", "--json"])
    assert res_bad.exit_code == 2
    err = CliErrorReport.model_validate_json(res_bad.stdout)
    assert err.error_type == "ConfigurationError"

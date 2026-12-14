"""Unit tests for report compaction, fallback alerts, and the `summarize` CLI command."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cluster_upgrader import cli
from cluster_upgrader.models import (
    CliErrorReport,
    ClusterUpgradeReport,
    CompactUpgradeSummary,
    CveAuditReport,
    CveFinding,
    FailureDiagnostics,
    GuestType,
    K3sClusterUpgradeReport,
    K3sNodeUpgradeReport,
    K3sVersionAudit,
    K8sAuditReport,
    K8sWorkloadImageAudit,
    LayerRunScorecard,
    LxcContainerUpgradeReport,
    LxcUpgradeClusterReport,
    MigratedGuestRecord,
    NodeUpgradeReport,
    StepStatus,
    SupervisorFinding,
    UpgradeStatus,
    UpgradeStepRecord,
    VmGuestUpgradeReport,
    VmUpgradeClusterReport,
    WeeklySupervisorReport,
)
from cluster_upgrader.preflight import evaluate_preflight
from cluster_upgrader.proxmox_client import ReadOnlyProxmoxClient
from cluster_upgrader.summary import summarize_any_json
from tests.conftest import build_healthy_ceph_status, build_mock_proxmox_api

runner = CliRunner()


def _sample_succeeded_node_report(
    node: str = "pve4",
    *,
    dry_run: bool = False,
    packages: list[str] | None = None,
) -> NodeUpgradeReport:
    t0 = datetime(2026, 12, 12, 22, 25, 0, tzinfo=UTC)
    t1 = t0 + timedelta(seconds=120)
    pkg_list = (
        packages
        if packages is not None
        else [
            "base-files",
            "libdbus-1-3",
            "libssl3t64",
            "proxmox-kernel-7.0",
            "proxmox-kernel-7.0.14-33-pve-signed",
            "pve-manager",
            "zstd",
        ]
    )
    return NodeUpgradeReport(
        node=node,
        dry_run=dry_run,
        status=UpgradeStatus.DRY_RUN if dry_run else UpgradeStatus.SUCCEEDED,
        preflight_passed=True,
        steps=[
            UpgradeStepRecord(
                step="inspect_host_upgrade",
                status=StepStatus.OK,
                started_at=t0,
                finished_at=t0 + timedelta(seconds=5),
                message="Inspected",
                details={
                    "pve_installed_version": "9.2.31",
                    "pve_candidate_version": "9.3.1",
                    "running_kernel": "7.0.14-26-pve",
                    "latest_installed_kernel": "7.0.14-30-pve",
                    "upgradable_packages": pkg_list,
                    "reboot_required": True,
                },
            ),
            UpgradeStepRecord(
                step="rebalance_and_uncordon_k3s",
                status=StepStatus.OK,
                started_at=t1 - timedelta(seconds=10),
                finished_at=t1,
                message="Done",
            ),
        ],
        migrated_guests=[
            MigratedGuestRecord(
                vmid=111,
                name="K8s-node-3",
                guest_type=GuestType.QEMU,
                home_node=node,
                current_node=node,
                k3s_node_name="k8s-node-3",
                rebalanced_back=True,
            )
        ],
        restarted_vmids=[101, 107],
        skipped_stopped_vmids=[],
    )


def test_summarize_succeeded_node_compacts_packages_and_formats_fallback() -> None:
    report = _sample_succeeded_node_report("pve4", dry_run=False)
    summary = summarize_any_json(report.model_dump_json())

    assert summary.scope == "node"
    assert summary.status == "succeeded"
    assert summary.action_required is False
    assert summary.updates_pending is True
    assert summary.total_duration_seconds == 120.0
    assert len(summary.nodes) == 1

    node = summary.nodes[0]
    assert node.pve_version_change == "9.2.31 -> 9.3.1"
    assert node.kernel_change == "7.0.14-26-pve -> proxmox-kernel-7.0.14-33-pve-signed"
    assert node.upgradable_package_count == 7
    # Library noise (libdbus, libssl, zstd) is filtered out for Ollama efficiency
    assert "pve-manager" in node.key_packages
    assert "base-files" in node.key_packages
    assert "libdbus-1-3" not in node.key_packages
    assert "zstd" not in node.key_packages
    assert "SUCCEEDED" in summary.notification_subject
    assert "pve4: SUCCEEDED" in summary.fallback_body


def test_summarize_halted_cluster_preserves_full_operator_diagnostics() -> None:
    diag = FailureDiagnostics(
        failed_step="host_reboot_and_recovery",
        error_type="SshExecutorError",
        error_message="Timed out waiting for 198.51.100.11 to reboot",
        snapshot_path="/var/lib/cluster-upgrader/snapshots/abc-pve1.json",
        migrated_guests=[
            MigratedGuestRecord(
                vmid=108,
                name="K8s-node-1",
                guest_type=GuestType.QEMU,
                home_node="pve1",
                current_node="pve4",
                k3s_node_name="k8s-node-1",
                rebalanced_back=False,
            )
        ],
        cordoned_k3s_nodes=["k8s-node-1"],
        ceph_noout_active=True,
        operator_guidance=[
            "Upgrade halted immediately at step 'host_reboot_and_recovery' on node 'pve1'.",
            "Run 'ceph osd unset noout' once OSDs are healthy.",
        ],
    )
    failed_node = NodeUpgradeReport(
        node="pve1",
        dry_run=False,
        status=UpgradeStatus.FAILED,
        preflight_passed=True,
        diagnostics=diag,
    )
    cluster_report = ClusterUpgradeReport(
        dry_run=False,
        status=UpgradeStatus.FAILED,
        planned_order=["pve4", "pve1", "pve-calc"],
        node_reports=[_sample_succeeded_node_report("pve4"), failed_node],
        halted_on_node="pve1",
        diagnostics=diag,
    )

    summary = summarize_any_json(cluster_report.model_dump_json())

    assert summary.scope == "cluster"
    assert summary.action_required is True
    assert summary.halted_on_node == "pve1"
    assert "ACTION REQUIRED" in summary.notification_subject
    assert "pve1" in summary.notification_subject
    assert "Ceph noout active: True" in summary.fallback_body
    assert "Cordoned K3s nodes: k8s-node-1" in summary.fallback_body
    assert "K8s-node-1(108) on pve4" in summary.fallback_body
    assert "/var/lib/cluster-upgrader/snapshots/abc-pve1.json" in summary.fallback_body


def test_summarize_preflight_blocked_and_cli_error() -> None:
    degraded = build_healthy_ceph_status(
        status="HEALTH_WARN",
        num_pgs=64,
        pgs_by_state=[
            {"state_name": "active+clean", "count": 60},
            {"state_name": "active+undersized+degraded", "count": 4},
        ],
    )
    discovery = ReadOnlyProxmoxClient(api=build_mock_proxmox_api(ceph_status=degraded)).discover_cluster()
    preflight = evaluate_preflight(discovery)

    pf_summary = summarize_any_json(preflight.model_dump_json())
    assert pf_summary.scope == "preflight"
    assert pf_summary.action_required is True
    assert pf_summary.status == "blocked"
    assert "ceph_health" in pf_summary.fallback_body

    err_report = CliErrorReport(error_type="ProxmoxClientError", message="401 Unauthorized")
    err_summary = summarize_any_json(err_report.model_dump_json())
    assert err_summary.scope == "error"
    assert err_summary.action_required is True
    assert "401 Unauthorized" in err_summary.fallback_body


def test_summarize_rejects_invalid_or_unknown_json() -> None:
    with pytest.raises(ValueError, match="valid JSON"):
        summarize_any_json("{not json")
    with pytest.raises(ValueError, match="Unrecognized"):
        summarize_any_json('{"hello": "world"}')


def test_cli_summarize_from_file_and_stdin(tmp_path: Path) -> None:
    report = _sample_succeeded_node_report("pve4", dry_run=True)
    report_file = tmp_path / "pve4-dryrun.json"
    report_file.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    # --json from file
    res_json = runner.invoke(cli.app, ["summarize", "--input", str(report_file), "--json"])
    assert res_json.exit_code == 0, res_json.output
    parsed = CompactUpgradeSummary.model_validate_json(res_json.stdout)
    assert parsed.dry_run is True
    assert parsed.updates_pending is True

    # plain text from stdin
    res_text = runner.invoke(cli.app, ["summarize"], input=report.model_dump_json())
    assert res_text.exit_code == 0, res_text.output
    assert "[cluster-upgrader] Dry-Run: Updates pending" in res_text.stdout
    assert "pve4: DRY_RUN" in res_text.stdout

    # invalid input exits 2 with CliErrorReport JSON
    res_bad = runner.invoke(cli.app, ["summarize", "--json"], input="not-json")
    assert res_bad.exit_code == 2
    err = CliErrorReport.model_validate_json(res_bad.stdout)
    assert err.error_type == "SummaryError"


def test_summarize_lxc_cluster_succeeded_and_halted() -> None:
    t0 = datetime(2026, 12, 14, 3, 0, 0, tzinfo=UTC)
    t1 = t0 + timedelta(seconds=18)
    ok_ct = LxcContainerUpgradeReport(
        vmid=103,
        name="pbs-server",
        node="pve-storage",
        dry_run=False,
        status=UpgradeStatus.SUCCEEDED,
        restarted=True,
        steps=[
            UpgradeStepRecord(
                step="inspect_lxc_upgrade",
                status=StepStatus.OK,
                started_at=t0,
                finished_at=t0 + timedelta(seconds=3),
                message="Inspected",
                details={
                    "os_id": "debian",
                    "os_version_id": "13",
                    "package_manager": "apt",
                    "pbs_installed": "3.3.2",
                    "pbs_candidate": "3.3.3",
                    "upgradable_packages": ["proxmox-backup-server", "grafana", "libzstd1", "openssl"],
                    "reboot_required": True,
                },
            ),
            UpgradeStepRecord(
                step="lxc_restart_and_verify",
                status=StepStatus.OK,
                started_at=t0 + timedelta(seconds=10),
                finished_at=t1,
                message="Restarted",
            ),
        ],
    )
    lxc_report = LxcUpgradeClusterReport(
        dry_run=False,
        status=UpgradeStatus.SUCCEEDED,
        planned_vmids=[103],
        container_reports=[ok_ct],
        skipped_stopped_vmids=[121],
    )

    summary = summarize_any_json(lxc_report.model_dump_json())
    assert summary.scope == "lxc"
    assert summary.status == "succeeded"
    assert summary.action_required is False
    assert summary.updates_pending is True
    assert summary.planned_order == ["lxc/103"]
    assert summary.nodes[0].node == "lxc/103 (pbs-server@pve-storage)"
    assert summary.nodes[0].pve_version_change == "PBS 3.3.2 -> 3.3.3"
    assert "proxmox-backup-server" in summary.nodes[0].key_packages
    assert "grafana" in summary.nodes[0].key_packages
    assert "libzstd1" not in summary.nodes[0].key_packages
    assert "LXC Rolling Upgrade SUCCEEDED" in summary.notification_subject
    assert "Containers:" in summary.fallback_body
    assert "Skipped pre-stopped/template LXCs" in summary.fallback_body

    # Halted failure report
    diag = FailureDiagnostics(
        failed_step="lxc_package_upgrade",
        error_type="SshExecutorError",
        error_message="dpkg exited 100",
        operator_guidance=["Inspect with pct enter 107 on pve4."],
    )
    failed_ct = LxcContainerUpgradeReport(
        vmid=107,
        name="adguard-1",
        node="pve4",
        dry_run=False,
        status=UpgradeStatus.FAILED,
        diagnostics=diag,
    )
    halted_report = LxcUpgradeClusterReport(
        dry_run=False,
        status=UpgradeStatus.FAILED,
        planned_vmids=[103, 107, 105],
        container_reports=[ok_ct, failed_ct],
        halted_on_vmid=107,
        diagnostics=diag,
    )
    halted_summary = summarize_any_json(halted_report.model_dump_json())
    assert halted_summary.scope == "lxc"
    assert halted_summary.action_required is True
    assert halted_summary.halted_on_node == "lxc/107"
    assert "ACTION REQUIRED" in halted_summary.notification_subject
    assert "Halted on container: lxc/107" in halted_summary.fallback_body


def test_summarize_vm_cluster_succeeded_and_halted() -> None:
    t0 = datetime(2026, 12, 14, 3, 0, 0, tzinfo=UTC)
    t1 = t0 + timedelta(seconds=42)
    gpu_vm = VmGuestUpgradeReport(
        vmid=104,
        name="Ollama",
        node="pve-calc",
        ssh_host="198.51.100.26",
        dry_run=False,
        status=UpgradeStatus.SUCCEEDED,
        rebooted=True,
        gpu_verified=True,
        ollama_verified=True,
        steps=[
            UpgradeStepRecord(
                step="inspect_vm_upgrade",
                status=StepStatus.OK,
                started_at=t0,
                finished_at=t0 + timedelta(seconds=5),
                message="Inspected",
                details={
                    "os_id": "ubuntu",
                    "os_version_id": "26.04",
                    "running_kernel": "6.14.0-10-generic",
                    "latest_installed_kernel": "6.14.0-10-generic",
                    "upgradable_packages": ["linux-image-6.14.0-11-generic", "nvidia-dkms-595-open", "libzstd1"],
                    "reboot_required": True,
                },
            ),
            UpgradeStepRecord(
                step="verify_gpu_and_services",
                status=StepStatus.OK,
                started_at=t0 + timedelta(seconds=38),
                finished_at=t1,
                message="Verified",
            ),
        ],
    )
    vm_report = VmUpgradeClusterReport(
        dry_run=False,
        status=UpgradeStatus.SUCCEEDED,
        required_tag="auto-upgrade",
        planned_vmids=[104],
        vm_reports=[gpu_vm],
        skipped_stopped_vmids=[302],
        skipped_untagged_vmids=[100, 109],
    )

    summary = summarize_any_json(vm_report.model_dump_json())
    assert summary.scope == "vm"
    assert summary.status == "succeeded"
    assert summary.action_required is False
    assert summary.updates_pending is True
    assert summary.planned_order == ["vm/104"]
    assert "GPU OK" in (summary.nodes[0].pve_version_change or "")
    assert "Ollama OK" in (summary.nodes[0].pve_version_change or "")
    assert "nvidia-dkms-595-open" in summary.nodes[0].key_packages
    assert "libzstd1" not in summary.nodes[0].key_packages
    assert "VM Rolling Upgrade SUCCEEDED" in summary.notification_subject
    assert "VMs:" in summary.fallback_body
    assert "Skipped untagged VMs" in summary.fallback_body


def test_summarize_k3s_cluster_succeeded_and_halted() -> None:
    t0 = datetime(2026, 12, 14, 3, 0, 0, tzinfo=UTC)
    t1 = t0 + timedelta(seconds=35)
    cp_node = K3sNodeUpgradeReport(
        node_name="k8s-node-1",
        ssh_host="198.51.100.51",
        roles=["control-plane", "etcd"],
        service_name="k3s",
        current_version="v1.36.4+k3s1",
        target_version="v1.36.5+k3s1",
        etcd_snapshot_name="pre-upgrade-20261214T030000Z",
        dry_run=False,
        status=UpgradeStatus.SUCCEEDED,
        steps=[
            UpgradeStepRecord(
                step="drain_upgrade_and_verify",
                status=StepStatus.OK,
                started_at=t0,
                finished_at=t1,
                message="Upgraded",
            )
        ],
    )
    report = K3sClusterUpgradeReport(
        dry_run=False,
        status=UpgradeStatus.SUCCEEDED,
        channel="v1.36",
        current_version="v1.36.4+k3s1",
        target_version="v1.36.5+k3s1",
        planned_nodes=["k8s-node-1"],
        k3s_node_reports=[cp_node],
    )
    summary = summarize_any_json(report.model_dump_json())
    assert summary.scope == "k3s"
    assert summary.status == "succeeded"
    assert summary.updates_pending is True
    assert summary.action_required is False
    assert "K3s Rolling Upgrade SUCCEEDED" in summary.notification_subject
    assert "K3s Nodes:" in summary.fallback_body
    assert "v1.36.4+k3s1 -> v1.36.5+k3s1" in summary.fallback_body
    assert "etcd-snap:pre-upgrade-20261214T030000Z" in summary.fallback_body


def test_summarize_k8s_audit_preserves_verbatim_ai_prompt() -> None:
    audit_report = K8sAuditReport(
        k3s=K3sVersionAudit(
            current_version="v1.36.7+k3s1",
            current_channel="v1.36",
            latest_patch_version="v1.36.7+k3s1",
            patch_update_available=False,
            next_minor_channel="v1.37",
            next_minor_version="v1.37.1+k3s1",
            minor_update_available=True,
            node_count=3,
        ),
        workloads=[
            K8sWorkloadImageAudit(
                namespace="metallb-system",
                workload_kind="Deployment",
                workload_name="controller",
                container_name="controller",
                tier="infrastructure",
                install_method="manifest",
                image="quay.io/metallb/controller:v0.15.3",
                tag="v0.15.3",
                tag_kind="semver",
                update_status="minor",
                latest_tag="v0.16.2",
            )
        ],
        updates_available=True,
        update_count=2,
        ai_upgrade_prompt="Guided prompt for MetalLB v0.15.3 -> v0.16.2",
    )

    summary = summarize_any_json(audit_report.model_dump_json())
    assert summary.scope == "k8s_audit"
    assert summary.updates_pending is True
    assert summary.action_required is False
    assert summary.ai_upgrade_prompt == "Guided prompt for MetalLB v0.15.3 -> v0.16.2"
    assert "K8s Update Advisor: 2 update(s) available" in summary.notification_subject
    assert "Copy-Paste AI Upgrade Prompt" in summary.fallback_body


def test_summarize_weekly_supervisor_warn_and_critical() -> None:
    sup_report = WeeklySupervisorReport(
        window_days=7,
        runs_dir="/tmp/runs",
        archived_files_scanned=5,
        overall_severity="warn",
        scorecards=[LayerRunScorecard(layer="pve", runs_total=1, succeeded=1, last_status="succeeded")],
        findings=[
            SupervisorFinding(
                severity="warn",
                category="ha_placement",
                title="Multiple K3s VMs co-located on 'pve02'",
                details="2 K3s VMs on pve02.",
            )
        ],
        major_upgrade_backlog=["Debian 12 OS debt on 4 LXCs"],
        ai_upgrade_prompt="Review HA placement and Debian 12 LXCs.",
    )
    summary = summarize_any_json(sup_report.model_dump_json())
    assert summary.scope == "weekly_supervisor"
    assert summary.updates_pending is True
    assert summary.action_required is False
    assert summary.ai_upgrade_prompt == "Review HA placement and Debian 12 LXCs."
    assert "Warnings & Review Items" in summary.notification_subject
    assert "Copy-Paste AI Architectural Review Prompt" in summary.fallback_body


def test_summarize_cve_audit_alert_and_clean() -> None:
    alert_report = CveAuditReport(
        min_severity="critical",
        kev_window_days=30,
        components_scanned=10,
        cve_findings=[
            CveFinding(
                cve_id="CVE-2026-90001",
                advisory_id="GO-2026-9001",
                source="osv",
                severity="critical",
                cvss_score=9.8,
                in_cisa_kev=True,
                attack_vector="network",
                exposure="lan_core_infra",
                homelab_risk="critical",
                homelab_risk_reason="Network-reachable CISA KEV on core cluster infrastructure.",
                component="metallb-system/controller",
                layer="k8s_workload",
                installed_version="v0.15.3",
                fixed_version="0.15.4",
                summary="Critical RCE",
                remediation_hint="Upgrade MetalLB to v0.15.4",
                is_new=True,
            )
        ],
        new_count=1,
        kev_match_count=1,
        ai_remediation_prompt="Emergency triage prompt for CVE-2026-90001",
    )
    summary = summarize_any_json(alert_report.model_dump_json())
    assert summary.scope == "cve_audit"
    assert summary.action_required is True
    assert summary.updates_pending is True
    assert "SECURITY ALERT: 1 New Homelab-Critical CVE(s) (1 CISA KEV)" in summary.notification_subject
    assert "HOMELAB CRITICAL" in summary.fallback_body
    assert summary.ai_upgrade_prompt == "Emergency triage prompt for CVE-2026-90001"
    assert "Copy-Paste AI Remediation Prompt" in summary.fallback_body

    clean_report = CveAuditReport(components_scanned=10, new_count=0)
    clean_summary = summarize_any_json(clean_report.model_dump_json())
    assert clean_summary.action_required is False
    assert clean_summary.status == "clean"

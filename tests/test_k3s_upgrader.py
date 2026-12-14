"""Unit tests for serial K3s Kubernetes version rolling upgrades."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pytest

from cluster_upgrader.config import VmSshSettings
from cluster_upgrader.k3s_client import K3sClient
from cluster_upgrader.k3s_upgrader import (
    K3sUpgradeError,
    K3sUpgradeOrchestrator,
    k3s_channel_for_version,
    map_uname_arch,
    normalize_k3s_version,
    parse_k3s_version,
    resolve_latest_k3s_patch_version,
    validate_k3s_version_transition,
)
from cluster_upgrader.models import CommandResult, UpgradeStatus
from cluster_upgrader.proxmox_client import ReadOnlyProxmoxClient
from cluster_upgrader.ssh_executor import MajorReleaseJumpError
from tests.conftest import FakeK3sRunner, build_writable_mock_proxmox_api


@dataclass
class FakeK3sNodeSshSpec:
    """Simulated SSH state of a single K3s cluster node."""

    arch: str = "x86_64"
    service: str = "k3s-agent"
    sudo_ok: bool = True
    fail_checksum: bool = False
    fail_restart: bool = False
    target_version_after_restart: str | None = None


class FakeK3sNodeSshRunner:
    """Fake SSH runner simulating K3s binary download, SHA256 verify, install, and restart."""

    def __init__(
        self,
        specs_by_host: dict[str, FakeK3sNodeSshSpec],
        k3s_runner: FakeK3sRunner,
        host_to_node: dict[str, str],
    ) -> None:
        self.specs = specs_by_host
        self.k3s_runner = k3s_runner
        self.host_to_node = host_to_node
        self.commands: list[tuple[str, str]] = []
        self.snapshots: list[str] = []
        self.installed_hosts: list[str] = []
        self.restarted_services: list[tuple[str, str]] = []

    def __call__(self, command: list[str], timeout: int) -> CommandResult:
        target = command[-2]
        host = target.split("@", 1)[1] if "@" in target else target
        remote_cmd = command[-1]
        self.commands.append((target, remote_cmd))

        spec = self.specs[host]

        if remote_cmd == "sudo -n true":
            return CommandResult(
                command=list(command),
                returncode=0 if spec.sudo_ok else 1,
                stderr="" if spec.sudo_ok else "sudo: password required",
            )

        if remote_cmd == "uname -m":
            return CommandResult(command=list(command), returncode=0, stdout=f"{spec.arch}\n")

        if "systemctl is-active k3s" in remote_cmd:
            return CommandResult(command=list(command), returncode=0, stdout=f"{spec.service}\n")

        if "etcd-snapshot save" in remote_cmd:
            self.snapshots.append(remote_cmd)
            return CommandResult(command=list(command), returncode=0, stdout="Snapshot saved.\n")

        if "sha256sum -c" in remote_cmd:
            if spec.fail_checksum:
                return CommandResult(
                    command=list(command),
                    returncode=1,
                    stderr="/tmp/k3s-upgrade.bin: FAILED\nsha256sum: WARNING: 1 computed checksum did NOT match",
                )
            return CommandResult(command=list(command), returncode=0, stdout="/tmp/k3s-upgrade.bin: OK\n")

        if "/usr/bin/install" in remote_cmd:
            self.installed_hosts.append(host)
            return CommandResult(command=list(command), returncode=0, stdout="")

        if remote_cmd.startswith("rm -f /tmp/k3s-upgrade"):
            return CommandResult(command=list(command), returncode=0, stdout="")

        if "systemctl restart " in remote_cmd:
            svc = remote_cmd.rsplit(" ", 1)[-1]
            if spec.fail_restart:
                return CommandResult(command=list(command), returncode=1, stderr=f"{svc} failed to start")
            self.restarted_services.append((host, svc))
            node_name = self.host_to_node[host]
            if spec.target_version_after_restart:
                self.k3s_runner.nodes[node_name]["status"].setdefault("nodeInfo", {})[
                    "kubeletVersion"
                ] = spec.target_version_after_restart
            return CommandResult(command=list(command), returncode=0, stdout="")

        return CommandResult(command=list(command), returncode=1, stderr=f"Unexpected SSH: {remote_cmd}")


def _build_k3s_runner_for_upgrade(
    *,
    current_version: str = "v1.36.4+k3s1",
    unready_node: str | None = None,
    cordoned_node: str | None = None,
) -> tuple[FakeK3sRunner, dict[str, str]]:
    # Intentionally list workers before control-plane to verify control-plane-first sorting!
    runner = FakeK3sRunner(node_names=["k8s-node-2", "k8s-node-3", "k8s-node-1"])
    runner.nodes["k8s-node-1"]["metadata"]["labels"] = {
        "node-role.kubernetes.io/control-plane": "true",
        "node-role.kubernetes.io/etcd": "true",
    }
    host_to_node: dict[str, str] = {}
    for name, payload in runner.nodes.items():
        payload["status"]["nodeInfo"] = {"kubeletVersion": current_version}
        if name == unready_node:
            payload["status"]["conditions"] = [{"type": "Ready", "status": "False"}]
        if name == cordoned_node:
            payload["spec"]["unschedulable"] = True
        ip = payload["status"]["addresses"][0]["address"]
        host_to_node[ip] = name
    return runner, host_to_node


def test_k3s_version_parsing_and_transition_guards() -> None:
    assert parse_k3s_version("v1.36.4+k3s1") == (1, 36, 4, 1)
    assert normalize_k3s_version("1.36.5+k3s2") == "v1.36.5+k3s2"
    assert k3s_channel_for_version("v1.36.4+k3s1") == "v1.36"
    assert map_uname_arch("x86_64") == ("amd64", "k3s")
    assert map_uname_arch("aarch64") == ("arm64", "k3s-arm64")

    # Same version and patch bumps allowed
    validate_k3s_version_transition("v1.36.4+k3s1", "v1.36.4+k3s1")
    validate_k3s_version_transition("v1.36.4+k3s1", "v1.36.4+k3s2")
    validate_k3s_version_transition("v1.36.4+k3s1", "v1.36.5+k3s1")

    # Downgrade blocked
    with pytest.raises(K3sUpgradeError, match="downgrade"):
        validate_k3s_version_transition("v1.36.4+k3s1", "v1.36.3+k3s1")

    # Minor jump blocked by default
    with pytest.raises(MajorReleaseJumpError, match="minor release jump"):
        validate_k3s_version_transition("v1.36.4+k3s1", "v1.37.0+k3s1")

    # Single +1 minor jump allowed ONLY when allow_minor_jump=True
    validate_k3s_version_transition("v1.36.4+k3s1", "v1.37.0+k3s1", allow_minor_jump=True)

    # +2 minor skip ALWAYS blocked even with allow_minor_jump=True
    with pytest.raises(MajorReleaseJumpError, match="multi-minor skip"):
        validate_k3s_version_transition("v1.36.4+k3s1", "v1.38.0+k3s1", allow_minor_jump=True)

    # Major jump ALWAYS blocked
    with pytest.raises(MajorReleaseJumpError, match="major release jump"):
        validate_k3s_version_transition("v1.36.4+k3s1", "v2.0.0+k3s1", allow_minor_jump=True)


def test_resolve_latest_k3s_patch_version_from_redirect_header(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _FakeResp:
        status_code = 302
        headers = {"Location": "https://github.com/k3s-io/k3s/releases/tag/v1.36.5%2Bk3s1"}

    monkeypatch.setattr("cluster_upgrader.k3s_upgrader.requests.get", lambda *a, **kw: _FakeResp())
    assert resolve_latest_k3s_patch_version("v1.36") == "v1.36.5+k3s1"


def test_upgrade_k3s_dry_run_orders_control_plane_first_and_makes_zero_mutations() -> None:
    api = build_writable_mock_proxmox_api()
    k3s_runner, host_to_node = _build_k3s_runner_for_upgrade(current_version="v1.36.4+k3s1")
    specs = {
        ip: FakeK3sNodeSshSpec(service="k3s" if name == "k8s-node-1" else "k3s-agent")
        for ip, name in host_to_node.items()
    }
    ssh_runner = FakeK3sNodeSshRunner(specs, k3s_runner, host_to_node)
    orchestrator = K3sUpgradeOrchestrator(
        read_client=ReadOnlyProxmoxClient(api=api),
        k3s_client=K3sClient(runner=k3s_runner, sleep_fn=lambda _: None),
        vm_ssh_settings=VmSshSettings(user="ops", use_sudo=True),
        runner=ssh_runner,
        channel_resolver=lambda ch: "v1.36.5+k3s1",
    )

    report = orchestrator.upgrade_k3s(dry_run=True)

    assert report.status == UpgradeStatus.DRY_RUN
    assert report.channel == "v1.36"
    assert report.current_version == "v1.36.4+k3s1"
    assert report.target_version == "v1.36.5+k3s1"
    # Control-plane FIRST, workers SECOND!
    assert report.planned_nodes == ["k8s-node-1", "k8s-node-2", "k8s-node-3"]
    assert ssh_runner.snapshots == []
    assert ssh_runner.installed_hosts == []
    assert ssh_runner.restarted_services == []
    assert not any("drain" in cmd for cmd in k3s_runner.commands)


def test_upgrade_k3s_live_takes_etcd_snapshot_verifies_sha256_and_upgrades_serially() -> None:
    api = build_writable_mock_proxmox_api()
    k3s_runner, host_to_node = _build_k3s_runner_for_upgrade(current_version="v1.36.4+k3s1")
    target = "v1.36.5+k3s1"
    specs = {
        ip: FakeK3sNodeSshSpec(
            service="k3s" if name == "k8s-node-1" else "k3s-agent",
            target_version_after_restart=target,
        )
        for ip, name in host_to_node.items()
    }
    ssh_runner = FakeK3sNodeSshRunner(specs, k3s_runner, host_to_node)
    orchestrator = K3sUpgradeOrchestrator(
        read_client=ReadOnlyProxmoxClient(api=api),
        k3s_client=K3sClient(runner=k3s_runner, sleep_fn=lambda _: None),
        vm_ssh_settings=VmSshSettings(user="ops", use_sudo=True),
        runner=ssh_runner,
        channel_resolver=lambda ch: target,
    )

    report = orchestrator.upgrade_k3s(dry_run=False)

    assert report.status == UpgradeStatus.SUCCEEDED
    assert [r.node_name for r in report.k3s_node_reports] == ["k8s-node-1", "k8s-node-2", "k8s-node-3"]
    # Etcd snapshot taken ONLY on etcd/control-plane node
    assert len(ssh_runner.snapshots) == 1
    assert report.k3s_node_reports[0].etcd_snapshot_name is not None
    assert report.k3s_node_reports[1].etcd_snapshot_name is None
    # Restart order: k3s on control-plane first, then k3s-agent on workers
    assert [svc for _, svc in ssh_runner.restarted_services] == ["k3s", "k3s-agent", "k3s-agent"]
    # Every node was drained and uncordoned
    for name in ("k8s-node-1", "k8s-node-2", "k8s-node-3"):
        assert any("drain" in cmd and name in cmd for cmd in k3s_runner.commands)
        assert any("uncordon" in cmd and name in cmd for cmd in k3s_runner.commands)


def test_upgrade_k3s_aborts_on_sha256_mismatch_before_draining() -> None:
    api = build_writable_mock_proxmox_api()
    k3s_runner, host_to_node = _build_k3s_runner_for_upgrade(current_version="v1.36.4+k3s1")
    specs = {
        ip: FakeK3sNodeSshSpec(
            service="k3s" if name == "k8s-node-1" else "k3s-agent",
            fail_checksum=(name == "k8s-node-1"),
        )
        for ip, name in host_to_node.items()
    }
    ssh_runner = FakeK3sNodeSshRunner(specs, k3s_runner, host_to_node)
    orchestrator = K3sUpgradeOrchestrator(
        read_client=ReadOnlyProxmoxClient(api=api),
        k3s_client=K3sClient(runner=k3s_runner, sleep_fn=lambda _: None),
        vm_ssh_settings=VmSshSettings(user="ops", use_sudo=True),
        runner=ssh_runner,
        channel_resolver=lambda ch: "v1.36.5+k3s1",
    )

    report = orchestrator.upgrade_k3s(dry_run=False)

    assert report.status == UpgradeStatus.FAILED
    assert report.halted_on_node == "k8s-node-1"
    assert report.diagnostics is not None
    assert report.diagnostics.failed_step == "download_and_verify_binary"
    # MUST NOT drain, install, or touch workers if checksum fails!
    assert not any("drain" in cmd for cmd in k3s_runner.commands)
    assert ssh_runner.installed_hosts == []
    assert [r.node_name for r in report.k3s_node_reports] == ["k8s-node-1"]


def test_upgrade_k3s_aborts_on_unhealthy_or_cordoned_cluster_and_halts_on_restart_error() -> None:
    api = build_writable_mock_proxmox_api()
    unready_runner, host_to_node = _build_k3s_runner_for_upgrade(unready_node="k8s-node-3")
    ssh_runner = FakeK3sNodeSshRunner(
        {ip: FakeK3sNodeSshSpec() for ip in host_to_node}, unready_runner, host_to_node
    )
    orch_unready = K3sUpgradeOrchestrator(
        read_client=ReadOnlyProxmoxClient(api=api),
        k3s_client=K3sClient(runner=unready_runner, sleep_fn=lambda _: None),
        runner=ssh_runner,
        channel_resolver=lambda ch: "v1.36.5+k3s1",
    )
    res_unready = orch_unready.upgrade_k3s(dry_run=False)
    assert res_unready.status == UpgradeStatus.FAILED
    assert res_unready.diagnostics is not None
    assert res_unready.diagnostics.failed_step == "k3s_cluster_health_gate"
    assert ssh_runner.commands == []

    # Restart failure on control-plane leaves it cordoned and never touches workers
    healthy_runner, host_to_node2 = _build_k3s_runner_for_upgrade()
    specs2 = {
        ip: FakeK3sNodeSshSpec(
            service="k3s" if name == "k8s-node-1" else "k3s-agent",
            fail_restart=(name == "k8s-node-1"),
        )
        for ip, name in host_to_node2.items()
    }
    ssh_runner2 = FakeK3sNodeSshRunner(specs2, healthy_runner, host_to_node2)
    orch_fail = K3sUpgradeOrchestrator(
        read_client=ReadOnlyProxmoxClient(api=api),
        k3s_client=K3sClient(runner=healthy_runner, sleep_fn=lambda _: None),
        vm_ssh_settings=VmSshSettings(user="ops", use_sudo=True),
        runner=ssh_runner2,
        channel_resolver=lambda ch: "v1.36.5+k3s1",
    )
    res_fail = orch_fail.upgrade_k3s(dry_run=False)
    assert res_fail.status == UpgradeStatus.FAILED
    assert res_fail.halted_on_node == "k8s-node-1"
    assert res_fail.diagnostics is not None
    assert res_fail.diagnostics.cordoned_k3s_nodes == ["k8s-node-1"]
    assert [r.node_name for r in res_fail.k3s_node_reports] == ["k8s-node-1"]

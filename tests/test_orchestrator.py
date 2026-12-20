"""End-to-end mocked tests for the serial RollingUpgradeOrchestrator (Invariants 1-9)."""

from __future__ import annotations

from pathlib import Path

from cluster_upgrader.k3s_client import K3sClient
from cluster_upgrader.models import (
    PreUpgradePowerSnapshot,
    StepStatus,
    UpgradeStatus,
)
from cluster_upgrader.orchestrator import RollingUpgradeOrchestrator
from cluster_upgrader.proxmox_client import ReadOnlyProxmoxClient
from cluster_upgrader.proxmox_mutator import ProxmoxMutator
from cluster_upgrader.ssh_executor import SshHostExecutor
from tests.conftest import (
    FakeK3sRunner,
    FakeSshRunner,
    WritableMockProxmoxAPI,
    build_healthy_ceph_status,
    build_mock_proxmox_api,
    build_writable_mock_proxmox_api,
)


def _make_orchestrator(
    *,
    api: WritableMockProxmoxAPI,
    ssh_runner: FakeSshRunner,
    k3s_runner: FakeK3sRunner | None,
    snapshot_dir: Path,
    active_host: str | None = None,
    candidate_hosts: list[str] | None = None,
    api_factory: object | None = None,
) -> RollingUpgradeOrchestrator:
    clock = {"now": 0.0}

    def fake_monotonic() -> float:
        return clock["now"]

    def fake_sleep(seconds: float) -> None:
        clock["now"] += seconds

    read_client = ReadOnlyProxmoxClient(
        api=api,
        active_host=active_host,
        candidate_hosts=candidate_hosts,
        api_factory=api_factory,  # type: ignore[arg-type]
    )
    mutator = ProxmoxMutator(
        read_client=read_client,
        sleep_fn=fake_sleep,
        monotonic_fn=fake_monotonic,
    )
    ssh_executor = SshHostExecutor(
        runner=ssh_runner,
        sleep_fn=fake_sleep,
        monotonic_fn=fake_monotonic,
    )
    k3s_client = (
        K3sClient(runner=k3s_runner, sleep_fn=fake_sleep, monotonic_fn=fake_monotonic)
        if k3s_runner is not None
        else None
    )
    return RollingUpgradeOrchestrator(
        read_client=read_client,
        mutator=mutator,
        ssh_executor=ssh_executor,
        k3s_client=k3s_client,
        snapshot_dir=snapshot_dir,
        post_reboot_node_timeout=30,
        post_reboot_ceph_timeout=30,
        poll_interval=5.0,
        sleep_fn=fake_sleep,
        monotonic_fn=fake_monotonic,
    )


def test_upgrade_node_dry_run_makes_zero_mutations(tmp_path: Path) -> None:
    # Strictly read-only MockProxmoxAPI proves zero write calls happen during dry-run
    readonly_api = build_mock_proxmox_api()
    ssh_runner = FakeSshRunner()
    k3s_runner = FakeK3sRunner()

    read_client = ReadOnlyProxmoxClient(api=readonly_api)
    orchestrator = RollingUpgradeOrchestrator(
        read_client=read_client,
        mutator=ProxmoxMutator(read_client=read_client, sleep_fn=lambda _: None),
        ssh_executor=SshHostExecutor(runner=ssh_runner, sleep_fn=lambda _: None),
        k3s_client=K3sClient(runner=k3s_runner, sleep_fn=lambda _: None),
        snapshot_dir=tmp_path / "snapshots",
        sleep_fn=lambda _: None,
    )

    report = orchestrator.upgrade_node("pve1", dry_run=True)

    assert report.status == UpgradeStatus.DRY_RUN
    assert report.dry_run is True
    assert report.preflight_passed is True
    assert [g.vmid for g in report.migrated_guests] == [101]
    assert report.migrated_guests[0].rebalanced_back is True
    assert report.skipped_stopped_vmids == [102, 9000]
    # No snapshot written, no drain/uncordon executed, no dist-upgrade executed
    assert not (tmp_path / "snapshots").exists()
    assert not any("drain" in cmd or "uncordon" in cmd for cmd in k3s_runner.commands)
    assert not any("DEBIAN_FRONTEND=noninteractive" in cmd[-1] for cmd in ssh_runner.commands)


def test_upgrade_node_live_full_lifecycle_preserves_power_state_and_k3s(tmp_path: Path) -> None:
    # Add a running USB passthrough VM (haos17-3) and GPU VM (109) to pve1 alongside K8s-node-1 & stopped 102
    resources = [
        {"type": "qemu", "vmid": 100, "name": "haos17-3", "node": "pve1", "status": "running", "template": 0},
        {"type": "qemu", "vmid": 101, "name": "K8s-node-1", "node": "pve1", "status": "running", "template": 0},
        {"type": "qemu", "vmid": 102, "name": "lab-stopped", "node": "pve1", "status": "stopped", "template": 0},
        {"type": "qemu", "vmid": 109, "name": "VM 109", "node": "pve1", "status": "running", "template": 0},
        {"type": "qemu", "vmid": 9000, "name": "debian-13-template", "node": "pve1", "status": "stopped", "template": 1},
    ]
    guest_configs = {
        ("pve1", "qemu", 100): {"name": "haos17-3", "usb0": "host=10c4:ea60"},
        ("pve1", "qemu", 101): {"name": "K8s-node-1"},
        ("pve1", "qemu", 102): {"name": "lab-stopped"},
        ("pve1", "qemu", 109): {"name": "VM 109", "hostpci0": "0000:07:00,pcie=1,x-vga=1"},
        ("pve1", "qemu", 9000): {"name": "debian-13-template", "template": 1},
    }
    api = build_writable_mock_proxmox_api(resources=resources, guest_configs=guest_configs)
    ssh_runner = FakeSshRunner(boot_id_sequence=["boot-before", "__SSH_DOWN__", "boot-after"])
    k3s_runner = FakeK3sRunner(node_names=["k8s-node-1", "k8s-node-2", "k8s-node-3"])

    orchestrator = _make_orchestrator(
        api=api,
        ssh_runner=ssh_runner,
        k3s_runner=k3s_runner,
        snapshot_dir=tmp_path / "snapshots",
    )

    report = orchestrator.upgrade_node("pve1", dry_run=False, rebalance_back=True)

    assert report.status == UpgradeStatus.SUCCEEDED
    assert report.diagnostics is None
    assert report.snapshot_path is not None
    snapshot_file = Path(report.snapshot_path)
    assert snapshot_file.exists()

    # Persisted snapshot preserves exact pre-upgrade states
    persisted = PreUpgradePowerSnapshot.load(snapshot_file)
    assert [g.vmid for g in persisted.guests_to_restart_on_node("pve1")] == [100, 101, 109]

    # K8s-node-1 (101) was drained, migrated to pve-calc (highest free RAM), migrated back, and uncordoned
    assert ("pve1", 101, "pve-calc") in api.migrated_vmids
    assert ("pve-calc", 101, "pve1") in api.migrated_vmids
    assert any("drain" in cmd and "k8s-node-1" in cmd for cmd in k3s_runner.commands)
    assert any("uncordon" in cmd and "k8s-node-1" in cmd for cmd in k3s_runner.commands)
    assert k3s_runner.nodes["k8s-node-1"]["spec"]["unschedulable"] is False

    # Passthrough VMs 100 & 109 were cleanly shut down and restarted; stopped 102 & template 9000 were NEVER started
    assert api.shutdown_vmids == [("pve1", 100), ("pve1", 109)]
    assert api.started_vmids == [("pve1", 100), ("pve1", 109)]
    assert report.restarted_vmids == [100, 109]
    assert report.skipped_stopped_vmids == [102, 9000]

    # Ceph noout was set before reboot and unset after recovery
    assert api.noout_history == [True, False]
    assert "noout" not in api.ceph_flags
    assert api.rebooted_nodes == ["pve1"]


def test_upgrade_node_pve_calc_restarts_only_ollama_not_stopped_gpu_vm(tmp_path: Path) -> None:
    api = build_writable_mock_proxmox_api()
    ssh_runner = FakeSshRunner(boot_id_sequence=["boot-a", "boot-b"])
    k3s_runner = FakeK3sRunner()

    orchestrator = _make_orchestrator(
        api=api,
        ssh_runner=ssh_runner,
        k3s_runner=k3s_runner,
        snapshot_dir=tmp_path / "snapshots",
    )

    report = orchestrator.upgrade_node("pve-calc", dry_run=False)

    assert report.status == UpgradeStatus.SUCCEEDED
    # Only running Ollama (301) shut down & started; stopped GPU VM 302 untouched
    assert api.shutdown_vmids == [("pve-calc", 301)]
    assert api.started_vmids == [("pve-calc", 301)]
    assert report.restarted_vmids == [301]
    assert report.skipped_stopped_vmids == [302]
    assert api.noout_history == [True, False]


def test_upgrade_node_skips_when_already_up_to_date(tmp_path: Path) -> None:
    api = build_writable_mock_proxmox_api()
    ssh_runner = FakeSshRunner(
        pve_installed="9.2.32",
        pve_candidate="9.2.32",
        upgradable_packages=[],
        running_kernel="6.14.0-2-pve",
        latest_kernel="6.14.0-2-pve",
        reboot_required_file=False,
    )
    orchestrator = _make_orchestrator(
        api=api,
        ssh_runner=ssh_runner,
        k3s_runner=FakeK3sRunner(),
        snapshot_dir=tmp_path / "snapshots",
    )

    report = orchestrator.upgrade_node("pve-calc", dry_run=False)

    assert report.status == UpgradeStatus.UP_TO_DATE
    assert api.recorded_writes == []


def test_upgrade_node_blocks_major_release_jump_before_touching_guests(tmp_path: Path) -> None:
    api = build_writable_mock_proxmox_api()
    ssh_runner = FakeSshRunner(pve_installed="9.2.32", pve_candidate="10.0.1")
    k3s_runner = FakeK3sRunner()
    orchestrator = _make_orchestrator(
        api=api,
        ssh_runner=ssh_runner,
        k3s_runner=k3s_runner,
        snapshot_dir=tmp_path / "snapshots",
    )

    report = orchestrator.upgrade_node("pve1", dry_run=False)

    assert report.status == UpgradeStatus.FAILED
    assert report.diagnostics is not None
    assert report.diagnostics.failed_step == "inspect_host_upgrade"
    assert report.diagnostics.error_type == "MajorReleaseJumpError"
    assert api.recorded_writes == []
    assert not any("drain" in cmd for cmd in k3s_runner.commands)


def test_upgrade_node_halts_on_reboot_failure_leaving_migrated_workloads_on_peer(
    tmp_path: Path,
) -> None:
    api = build_writable_mock_proxmox_api()
    # Host never comes back over SSH after reboot
    ssh_runner = FakeSshRunner(boot_id_sequence=["boot-before", "__SSH_DOWN__"])
    k3s_runner = FakeK3sRunner()
    orchestrator = _make_orchestrator(
        api=api,
        ssh_runner=ssh_runner,
        k3s_runner=k3s_runner,
        snapshot_dir=tmp_path / "snapshots",
    )

    report = orchestrator.upgrade_node("pve1", dry_run=False)

    assert report.status == UpgradeStatus.FAILED
    assert report.diagnostics is not None
    assert report.diagnostics.failed_step == "host_reboot_and_recovery"
    # Invariant 8: migrated K8s-node-1 remains safely running on healthy peer (NOT blindly migrated back)
    assert len(report.diagnostics.migrated_guests) == 1
    assert report.diagnostics.migrated_guests[0].vmid == 101
    assert report.diagnostics.migrated_guests[0].current_node == "pve-calc"
    assert report.diagnostics.migrated_guests[0].rebalanced_back is False
    # K3s node stays cordoned and Ceph noout flag status is reported explicitly
    assert report.diagnostics.cordoned_k3s_nodes == ["k8s-node-1"]
    assert report.diagnostics.ceph_noout_active is True
    assert "noout" in api.ceph_flags
    assert not any("uncordon" in cmd for cmd in k3s_runner.commands)


def test_upgrade_cluster_serial_execution_skips_critical_pinned_and_halts_on_failure(
    tmp_path: Path,
) -> None:
    api = build_writable_mock_proxmox_api(
        guest_configs={
            ("pve-calc", "qemu", 301): {
                "name": "ollama-gpu",
                "hostpci0": "0000:01:00,pcie=1",
                "tags": "ollama;critical-pinned",
            }
        }
    )
    # Fail dist-upgrade on pve02 (second non-skipped node) to verify immediate cluster halt
    ssh_runner = FakeSshRunner(boot_id_sequence=["b1", "b2", "b3", "b4"])
    k3s_runner = FakeK3sRunner()

    original_call = ssh_runner.__call__

    def fail_on_pve02(command: list[str], timeout: int):
        if "198.51.100.12" in " ".join(command) and "dist-upgrade" in command[-1] and "-s" not in command[-1]:
            ssh_runner.fail_dist_upgrade = True
        else:
            ssh_runner.fail_dist_upgrade = False
        return original_call(command, timeout)

    orchestrator = _make_orchestrator(
        api=api,
        ssh_runner=FakeSshRunner(),  # replaced below
        k3s_runner=k3s_runner,
        snapshot_dir=tmp_path / "snapshots",
    )
    orchestrator._ssh = SshHostExecutor(runner=fail_on_pve02, sleep_fn=lambda _: None)

    report = orchestrator.upgrade_cluster(
        dry_run=False,
        order=["pve-calc", "pve02", "pve1"],
    )

    assert report.status == UpgradeStatus.FAILED
    assert report.halted_on_node == "pve02"
    # pve-calc was skipped (critical-pinned), pve02 failed, pve1 was NEVER touched
    assert [r.node for r in report.node_reports] == ["pve-calc", "pve02"]
    assert report.node_reports[0].status == UpgradeStatus.SKIPPED
    assert report.node_reports[1].status == UpgradeStatus.FAILED
    assert report.node_reports[1].steps[-1].status == StepStatus.FAILED


def test_upgrade_cluster_blocks_on_degraded_ceph(tmp_path: Path) -> None:
    degraded_ceph = build_healthy_ceph_status(
        status="HEALTH_WARN",
        num_pgs=128,
        pgs_by_state=[
            {"state_name": "active+clean", "count": 120},
            {"state_name": "active+undersized+degraded", "count": 8},
        ],
    )
    api = build_writable_mock_proxmox_api(ceph_status=degraded_ceph)
    orchestrator = _make_orchestrator(
        api=api,
        ssh_runner=FakeSshRunner(),
        k3s_runner=FakeK3sRunner(),
        snapshot_dir=tmp_path / "snapshots",
    )

    report = orchestrator.upgrade_cluster(dry_run=False, order=["pve1", "pve02"])

    assert report.status == UpgradeStatus.FAILED
    assert report.halted_on_node == "pve1"
    assert len(report.node_reports) == 1
    assert api.recorded_writes == []


def test_wait_for_proxmox_node_online_waits_for_pvedaemon_after_595_refused(tmp_path: Path) -> None:
    """After reboot, Corosync marks node online before pvedaemon answers proxied API calls."""
    api = build_writable_mock_proxmox_api()
    read_client = ReadOnlyProxmoxClient(api=api)
    orig_check = read_client.check_node_api_ready
    sleeps: list[float] = []

    def _flaky_pvedaemon(node_name: str) -> str:
        # Simulate pvedaemon still starting up during the first 2 poll cycles
        if node_name == "pve1" and len(sleeps) < 2:
            from cluster_upgrader.proxmox_client import ProxmoxClientError

            raise ProxmoxClientError(
                "Proxmox API GET failed: 595 Errors during connection establishment, "
                "proxy handshake: Connection refused"
            )
        return orig_check(node_name)

    read_client.check_node_api_ready = _flaky_pvedaemon  # type: ignore[method-assign]
    orchestrator = RollingUpgradeOrchestrator(
        read_client=read_client,
        mutator=ProxmoxMutator(read_client=read_client, sleep_fn=lambda _: None),
        ssh_executor=SshHostExecutor(runner=FakeSshRunner(), sleep_fn=lambda _: None),
        k3s_client=None,
        snapshot_dir=tmp_path,
        sleep_fn=sleeps.append,
        poll_interval=2.0,
    )

    orchestrator._wait_for_proxmox_node_online("pve1")
    assert sleeps == [2.0, 2.0]

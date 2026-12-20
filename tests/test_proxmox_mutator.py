"""Unit tests for ProxmoxMutator, dry-run gating, target selection, and API failover."""

from __future__ import annotations

import pytest

from cluster_upgrader.config import ProxmoxSettings
from cluster_upgrader.models import (
    GuestInfo,
    GuestStatus,
    GuestType,
    MigrationDisposition,
    NodeInfo,
)
from cluster_upgrader.proxmox_client import ReadOnlyProxmoxClient
from cluster_upgrader.proxmox_mutator import (
    ProxmoxMutationError,
    ProxmoxMutator,
    select_migration_target,
)
from tests.conftest import (
    MockProxmoxAPI,
    build_mock_proxmox_api,
    build_writable_mock_proxmox_api,
)


def test_select_migration_target_picks_highest_free_ram() -> None:
    nodes = [
        NodeInfo(name="pve1", status="online", mem_used=25_000, maxmem=32_000),
        NodeInfo(name="pve02", status="online", mem_used=12_000, maxmem=32_000),  # 20_000 free
        NodeInfo(name="pve-storage", status="online", mem_used=6_000, maxmem=32_000),  # 26_000 free
        NodeInfo(name="pve4", status="offline", mem_used=0, maxmem=64_000),
    ]

    chosen = select_migration_target("pve1", nodes)
    assert chosen.name == "pve-storage"

    # When pve-storage has 10_000 reserved, pve02 wins
    chosen_after_reserve = select_migration_target(
        "pve1",
        nodes,
        reserved_mem_by_node={"pve-storage": 10_000},
    )
    assert chosen_after_reserve.name == "pve02"


def test_select_migration_target_raises_when_no_online_peer() -> None:
    nodes = [
        NodeInfo(name="pve1", status="online"),
        NodeInfo(name="pve02", status="offline"),
    ]
    with pytest.raises(ProxmoxMutationError, match="No eligible online peer"):
        select_migration_target("pve1", nodes)


def test_select_migration_target_enforces_cpu_vendor_for_host_cpu_guests() -> None:
    nodes = [
        NodeInfo(name="pve02", status="online", mem_used=9_000, maxmem=32_000, cpu_vendor="amd"),
        # pve-storage has the most free RAM, but is Intel!
        NodeInfo(name="pve-storage", status="online", mem_used=6_000, maxmem=32_000, cpu_vendor="intel"),
        # pve4 is AMD with 18_000 free
        NodeInfo(name="pve4", status="online", mem_used=14_000, maxmem=32_000, cpu_vendor="amd"),
        # pve1 is AMD with 7_000 free
        NodeInfo(name="pve1", status="online", mem_used=25_000, maxmem=32_000, cpu_vendor="amd"),
    ]
    host_cpu_guest = GuestInfo(
        vmid=110,
        name="k8s-node-2",
        guest_type=GuestType.QEMU,
        node="pve02",
        status=GuestStatus.RUNNING,
        cpu_type="host",
        disposition=MigrationDisposition.LIVE_MIGRATE,
    )

    chosen = select_migration_target("pve02", nodes, guest=host_cpu_guest)
    assert chosen.name == "pve4"

    # If only Intel peers exist, fail cleanly before migrating an AMD host-CPU VM
    intel_only_peers = [nodes[0], nodes[1]]
    with pytest.raises(ProxmoxMutationError, match="No CPU-compatible"):
        select_migration_target("pve02", intel_only_peers, guest=host_cpu_guest)


def test_mutator_dry_run_issues_zero_writes_against_readonly_mock(
    healthy_mock_api: MockProxmoxAPI,
) -> None:
    # Strictly read-only MockProxmoxAPI raises AssertionError on any POST/PUT/DELETE
    read_client = ReadOnlyProxmoxClient(api=healthy_mock_api)
    mutator = ProxmoxMutator(read_client=read_client, sleep_fn=lambda _: None)

    assert mutator.set_ceph_noout(True, dry_run=True)["dry_run"] is True
    assert mutator.migrate_qemu_guest("pve1", 101, "pve02", dry_run=True).startswith("DRYRUN:")
    assert mutator.shutdown_guest("pve-calc", GuestType.QEMU, 301, dry_run=True).startswith("DRYRUN:")
    assert mutator.start_guest("pve-calc", GuestType.QEMU, 301, dry_run=True).startswith("DRYRUN:")
    assert mutator.reboot_node("pve-calc", dry_run=True)["dry_run"] is True


def test_mutator_live_operations_and_state_updates() -> None:
    api = build_writable_mock_proxmox_api()
    read_client = ReadOnlyProxmoxClient(api=api)
    mutator = ProxmoxMutator(read_client=read_client, sleep_fn=lambda _: None)

    # Ceph noout set & unset
    mutator.set_ceph_noout(True, dry_run=False)
    assert "noout" in read_client.get_ceph_flags()
    mutator.set_ceph_noout(False, dry_run=False)
    assert "noout" not in read_client.get_ceph_flags()
    assert api.noout_history == [True, False]

    # Live migration of QEMU VM 101 from pve1 -> pve-calc
    upid = mutator.migrate_qemu_guest("pve1", 101, "pve-calc", online=True, dry_run=False)
    assert upid.startswith("UPID:pve1:")
    assert ("pve1", 101, "pve-calc") in api.migrated_vmids

    # Clean shutdown & start of GPU passthrough VM 301 on pve-calc
    mutator.shutdown_guest("pve-calc", GuestType.QEMU, 301, dry_run=False)
    assert read_client.get_guest_status("pve-calc", GuestType.QEMU, 301) == GuestStatus.STOPPED
    mutator.start_guest("pve-calc", GuestType.QEMU, 301, dry_run=False)
    assert read_client.get_guest_status("pve-calc", GuestType.QEMU, 301) == GuestStatus.RUNNING

    # Clean shutdown & start of LXC 201 on pve02
    mutator.shutdown_guest("pve02", GuestType.LXC, 201, dry_run=False)
    assert read_client.get_guest_status("pve02", GuestType.LXC, 201) == GuestStatus.STOPPED
    mutator.start_guest("pve02", GuestType.LXC, 201, dry_run=False)
    assert read_client.get_guest_status("pve02", GuestType.LXC, 201) == GuestStatus.RUNNING

    # Reboot node
    mutator.reboot_node("pve-calc", dry_run=False)
    assert api.rebooted_nodes == ["pve-calc"]


def test_mutator_start_and_shutdown_are_idempotent_for_onboot_guests() -> None:
    api = build_writable_mock_proxmox_api()
    read_client = ReadOnlyProxmoxClient(api=api)
    mutator = ProxmoxMutator(read_client=read_client, sleep_fn=lambda _: None)

    # LXC 201 is already running (e.g., Proxmox onboot=1 started it automatically on boot)
    start_res = mutator.start_guest("pve02", GuestType.LXC, 201, dry_run=False)
    assert start_res.startswith("ALREADY_RUNNING:")
    assert api.started_vmids == []

    # VM 102 is already stopped
    stop_res = mutator.shutdown_guest("pve1", GuestType.QEMU, 102, dry_run=False)
    assert stop_res.startswith("ALREADY_STOPPED:")
    assert api.shutdown_vmids == []


def test_mutator_raises_on_failed_task_exitstatus() -> None:
    api = build_writable_mock_proxmox_api(
        task_exit_overrides={"/nodes/pve1/qemu/101/migrate": "migration aborted: storage error"}
    )
    read_client = ReadOnlyProxmoxClient(api=api)
    mutator = ProxmoxMutator(read_client=read_client, sleep_fn=lambda _: None)

    with pytest.raises(ProxmoxMutationError, match="Task log:.*migration aborted"):
        mutator.migrate_qemu_guest("pve1", 101, "pve02", dry_run=False)


def test_mutator_start_guest_succeeds_with_proxmox_pci_reset_warnings() -> None:
    # Consumer GPUs often emit non-fatal 'WARNINGS: 1' (PCIe reset ioctl warning) on qmstart
    api = build_writable_mock_proxmox_api(
        task_exit_overrides={"/nodes/pve-calc/qemu/302/status/start": "WARNINGS: 1"}
    )
    # Also flip VM 302 status to running as Proxmox does even when WARNINGS: 1 is returned
    orig_write = api._dispatch_write

    def _start_with_warning(method: str, path: tuple[str, ...], params: dict):
        res = orig_write(method, path, params)
        if path == ("nodes", "pve-calc", "qemu", "302", "status", "start"):
            guest = api._find_guest_resource(302)
            assert guest is not None
            guest["status"] = "running"
        return res

    api._dispatch_write = _start_with_warning  # type: ignore[method-assign]
    read_client = ReadOnlyProxmoxClient(api=api)
    mutator = ProxmoxMutator(read_client=read_client, sleep_fn=lambda _: None)

    upid = mutator.start_guest("pve-calc", GuestType.QEMU, 302, dry_run=False)
    assert upid.startswith("UPID:pve-calc:")
    assert read_client.get_guest_status("pve-calc", GuestType.QEMU, 302) == GuestStatus.RUNNING


def test_proxmox_settings_candidate_hosts_and_failover() -> None:
    settings = ProxmoxSettings(
        host="198.51.100.11",
        hosts="198.51.100.12, 198.51.100.11, 198.51.100.13",
        user="upgrader@pve",
        token_name="tok",
        token_value="secret",  # type: ignore[arg-type]
    )
    assert settings.candidate_hosts() == [
        "198.51.100.11",
        "198.51.100.12",
        "198.51.100.13",
    ]

    api_by_host = {
        "198.51.100.11": build_mock_proxmox_api(),
        "198.51.100.12": build_mock_proxmox_api(),
    }
    client = ReadOnlyProxmoxClient(
        api=api_by_host["198.51.100.11"],
        active_host="198.51.100.11",
        candidate_hosts=["198.51.100.11", "198.51.100.12"],
        api_factory=lambda host: api_by_host[host],
    )

    switched = client.switch_api_host_avoiding({"pve1", "198.51.100.11"})
    assert switched == "198.51.100.12"
    assert client.active_host == "198.51.100.12"
    assert client.api is api_by_host["198.51.100.12"]
    assert client.last_failover_error is None

    # When no alternate host is available, last_failover_error explains why
    unchanged = client.switch_api_host_avoiding({"198.51.100.11", "198.51.100.12"})
    assert unchanged == "198.51.100.12"
    assert client.last_failover_error is not None


def test_mutator_set_ceph_noout_retries_transient_mon_timeout_and_fails_fast_on_403() -> None:
    api = build_writable_mock_proxmox_api()
    orig_write = api._dispatch_write
    transient_failures_left = 2

    def _flaky_noout(method: str, path: tuple[str, ...], params: dict):
        nonlocal transient_failures_left
        if path == ("cluster", "ceph", "flags", "noout") and transient_failures_left > 0:
            transient_failures_left -= 1
            raise RuntimeError("500 Internal Server Error: got timeout")
        return orig_write(method, path, params)

    api._dispatch_write = _flaky_noout  # type: ignore[method-assign]
    sleeps: list[float] = []
    mutator = ProxmoxMutator(
        read_client=ReadOnlyProxmoxClient(api=api),
        sleep_fn=sleeps.append,
    )

    res = mutator.set_ceph_noout(False, dry_run=False, max_attempts=6, retry_delay=5.0)
    assert res["enabled"] is False
    assert res["attempts"] == 3
    assert sleeps == [5.0, 5.0]

    # Auth errors (403) must fail fast without retrying
    def _forbidden_noout(method: str, path: tuple[str, ...], params: dict):
        if path == ("cluster", "ceph", "flags", "noout"):
            raise RuntimeError("403 Forbidden: Permission check failed")
        return orig_write(method, path, params)

    api._dispatch_write = _forbidden_noout  # type: ignore[method-assign]
    sleeps.clear()
    with pytest.raises(ProxmoxMutationError, match="403 Forbidden"):
        mutator.set_ceph_noout(False, dry_run=False, max_attempts=6, retry_delay=5.0)
    assert sleeps == []


def test_mutator_wait_for_task_tolerates_brief_poll_blip() -> None:
    api = build_writable_mock_proxmox_api()
    read_client = ReadOnlyProxmoxClient(api=api)
    orig_get_task_status = read_client.get_task_status
    blips_left = 2

    def _flaky_task_status(node: str, upid: str):
        nonlocal blips_left
        if blips_left > 0:
            blips_left -= 1
            from cluster_upgrader.proxmox_client import ProxmoxClientError

            raise ProxmoxClientError("temporary 502 proxy error")
        return orig_get_task_status(node, upid)

    read_client.get_task_status = _flaky_task_status  # type: ignore[method-assign]
    mutator = ProxmoxMutator(read_client=read_client, sleep_fn=lambda _: None)

    upid = mutator.migrate_qemu_guest("pve1", 101, "pve-calc", online=True, dry_run=False)
    assert upid.startswith("UPID:pve1:")

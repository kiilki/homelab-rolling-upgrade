"""Unit tests for deterministic preflight safety gates."""

from __future__ import annotations

from cluster_upgrader.models import GateStatus
from cluster_upgrader.preflight import evaluate_preflight
from cluster_upgrader.proxmox_client import ReadOnlyProxmoxClient
from tests.conftest import build_healthy_ceph_status, build_mock_proxmox_api


def test_preflight_passes_on_healthy_cluster(healthy_client: ReadOnlyProxmoxClient) -> None:
    discovery = healthy_client.discover_cluster()
    report = evaluate_preflight(discovery)

    assert report.passed is True
    checks = {c.name: c for c in report.checks}
    assert checks["cluster_quorum"].status == GateStatus.PASS
    assert checks["ceph_health"].status == GateStatus.PASS
    assert checks["active_backups"].status == GateStatus.PASS
    assert checks["node_readiness"].status == GateStatus.PASS

    # Verify hostpci VM 301 on pve-calc is classified for clean shutdown, not live migration
    by_node = {item.node: item for item in report.node_eligibility}
    assert by_node["pve-calc"].eligible is True
    assert by_node["pve-calc"].shutdown_and_restore_vmids == [301]
    assert by_node["pve-calc"].stay_stopped_vmids == [302]
    assert by_node["pve-calc"].live_migrate_vmids == []

    # Pre-upgrade power snapshot preserves running vs stopped guests
    assert [g.vmid for g in report.power_snapshot.guests_to_restart_on_node("pve-calc")] == [301]
    assert [g.vmid for g in report.power_snapshot.guests_to_restart_on_node("pve1")] == [101]


def test_preflight_passes_when_ceph_pgs_are_scrubbing() -> None:
    scrubbing_ceph = build_healthy_ceph_status(
        status="HEALTH_OK",
        num_pgs=128,
        pgs_by_state=[
            {"state_name": "active+clean", "count": 122},
            {"state_name": "active+clean+scrubbing", "count": 4},
            {"state_name": "active+clean+scrubbing+deep", "count": 2},
        ],
    )
    client = ReadOnlyProxmoxClient(api=build_mock_proxmox_api(ceph_status=scrubbing_ceph))
    report = evaluate_preflight(client.discover_cluster())

    assert report.passed is True
    ceph_check = next(c for c in report.checks if c.name == "ceph_health")
    assert ceph_check.status == GateStatus.PASS


def test_preflight_blocks_on_ceph_degraded_health_warn() -> None:
    degraded_ceph = build_healthy_ceph_status(
        status="HEALTH_WARN",
        num_pgs=128,
        pgs_by_state=[
            {"state_name": "active+clean", "count": 120},
            {"state_name": "active+undersized+degraded", "count": 8},
        ],
        checks={
            "OSD_DOWN": {
                "severity": "HEALTH_WARN",
                "summary": {"message": "1 osds down"},
            }
        },
    )
    client = ReadOnlyProxmoxClient(api=build_mock_proxmox_api(ceph_status=degraded_ceph))
    report = evaluate_preflight(client.discover_cluster())

    assert report.passed is False
    ceph_check = next(c for c in report.checks if c.name == "ceph_health")
    assert ceph_check.status == GateStatus.FAIL
    assert ceph_check.details["unclean_pgs"] == 8
    assert ceph_check.details["status"] == "HEALTH_WARN"


def test_preflight_blocks_on_ceph_health_ok_with_recovering_pgs() -> None:
    recovering_ceph = build_healthy_ceph_status(
        status="HEALTH_OK",
        num_pgs=128,
        pgs_by_state=[
            {"state_name": "active+clean", "count": 126},
            {"state_name": "active+recovering", "count": 2},
        ],
    )
    client = ReadOnlyProxmoxClient(api=build_mock_proxmox_api(ceph_status=recovering_ceph))
    report = evaluate_preflight(client.discover_cluster())

    assert report.passed is False
    ceph_check = next(c for c in report.checks if c.name == "ceph_health")
    assert ceph_check.status == GateStatus.FAIL
    assert ceph_check.details["unclean_states"] == [
        {"state_name": "active+recovering", "count": 2}
    ]


def test_preflight_blocks_on_active_vzdump_backup() -> None:
    active_backup_tasks = [
        {
            "upid": "UPID:pve02:00009999:00090000:67501000:vzdump:201:root@pam:",
            "node": "pve02",
            "type": "vzdump",
            "user": "root@pam",
            "id": "201",
            "starttime": 1733605000,
        }
    ]
    client = ReadOnlyProxmoxClient(api=build_mock_proxmox_api(tasks=active_backup_tasks))
    report = evaluate_preflight(client.discover_cluster())

    assert report.passed is False
    backup_check = next(c for c in report.checks if c.name == "active_backups")
    assert backup_check.status == GateStatus.FAIL
    assert backup_check.details["active_backup_count"] == 1
    assert backup_check.details["tasks"][0]["node"] == "pve02"


def test_preflight_blocks_on_lost_quorum() -> None:
    client = ReadOnlyProxmoxClient(api=build_mock_proxmox_api(quorate=0))
    report = evaluate_preflight(client.discover_cluster())

    assert report.passed is False
    quorum_check = next(c for c in report.checks if c.name == "cluster_quorum")
    assert quorum_check.status == GateStatus.FAIL


def test_preflight_critical_pinned_running_blocks_only_its_host() -> None:
    api = build_mock_proxmox_api(
        guest_configs={
            ("pve-calc", "qemu", 301): {
                "name": "ollama-gpu",
                "hostpci0": "0000:01:00,pcie=1",
                "tags": "ollama;critical-pinned",
            }
        }
    )
    discovery = ReadOnlyProxmoxClient(api=api).discover_cluster()

    # Targeting the pinned host must FAIL preflight
    targeted_pinned = evaluate_preflight(discovery, target_node="pve-calc")
    assert targeted_pinned.passed is False
    assert targeted_pinned.node_eligibility[0].eligible is False
    assert targeted_pinned.node_eligibility[0].critical_pinned_running_vmids == [301]

    # Targeting a healthy peer node still PASSES
    targeted_peer = evaluate_preflight(discovery, target_node="pve1")
    assert targeted_peer.passed is True
    assert targeted_peer.node_eligibility[0].eligible is True

    # Cluster-wide preflight warns about skipped host while healthy peers remain eligible
    cluster_wide = evaluate_preflight(discovery)
    assert cluster_wide.passed is True
    readiness = next(c for c in cluster_wide.checks if c.name == "node_readiness")
    assert readiness.status == GateStatus.WARN
    assert readiness.details["blocked_nodes"] == ["pve-calc"]
    assert set(readiness.details["eligible_nodes"]) == {"pve1", "pve02"}


def test_preflight_stopped_critical_pinned_guest_does_not_block_host() -> None:
    api = build_mock_proxmox_api(
        guest_configs={
            ("pve-calc", "qemu", 302): {
                "name": "gpu-sandbox-off",
                "hostpci0": "0000:02:00,pcie=1",
                "tags": "critical-pinned",
            }
        }
    )
    discovery = ReadOnlyProxmoxClient(api=api).discover_cluster()
    report = evaluate_preflight(discovery, target_node="pve-calc")

    assert report.passed is True
    assert report.node_eligibility[0].eligible is True
    assert report.node_eligibility[0].stay_stopped_vmids == [302]
    assert report.node_eligibility[0].critical_pinned_running_vmids == []


def test_preflight_unknown_target_node_fails() -> None:
    discovery = ReadOnlyProxmoxClient(api=build_mock_proxmox_api()).discover_cluster()
    report = evaluate_preflight(discovery, target_node="pve-nonexistent")

    assert report.passed is False
    readiness = next(c for c in report.checks if c.name == "node_readiness")
    assert readiness.status == GateStatus.FAIL


def test_preflight_classifies_usb_passthrough_vm_for_shutdown_and_restore() -> None:
    api = build_mock_proxmox_api(
        guest_configs={
            ("pve1", "qemu", 101): {
                "name": "haos17-3",
                "usb0": "host=10c4:ea60",
                "tags": "community-script",
            }
        }
    )
    discovery = ReadOnlyProxmoxClient(api=api).discover_cluster()
    report = evaluate_preflight(discovery, target_node="pve1")

    assert report.passed is True
    assert report.node_eligibility[0].eligible is True
    assert report.node_eligibility[0].shutdown_and_restore_vmids == [101]
    assert report.node_eligibility[0].live_migrate_vmids == []
    plan_check = next(c for c in report.checks if c.name == "guest_migration_plan")
    assert plan_check.details["usb_passthrough_vmids"] == [101]

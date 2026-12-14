"""Unit tests for the strictly read-only Proxmox VE client."""

from __future__ import annotations

import pytest

from cluster_upgrader.models import GuestStatus, GuestType, MigrationDisposition
from cluster_upgrader.proxmox_client import ProxmoxClientError, ReadOnlyProxmoxClient
from tests.conftest import (
    MockProxmoxAPI,
    build_healthy_ceph_status,
    build_mock_proxmox_api,
)


def test_mock_api_forbids_write_operations(healthy_mock_api: MockProxmoxAPI) -> None:
    with pytest.raises(AssertionError, match="POST"):
        healthy_mock_api.nodes("pve1").qemu(101).status.shutdown.post()
    with pytest.raises(AssertionError, match="PUT"):
        healthy_mock_api.nodes("pve1").qemu(101).config.put()
    with pytest.raises(AssertionError, match="DELETE"):
        healthy_mock_api.nodes("pve1").qemu(101).delete()


def test_discover_cluster_is_strictly_read_only_and_dynamic(
    healthy_mock_api: MockProxmoxAPI,
    healthy_client: ReadOnlyProxmoxClient,
) -> None:
    report = healthy_client.discover_cluster()

    assert report.quorum.cluster_name == "homelab-pve"
    assert report.quorum.quorate is True
    assert report.quorum.online_nodes == 3
    assert [n.name for n in report.nodes] == ["pve-calc", "pve02", "pve1"]
    assert all(n.pve_version == "9.2.31" for n in report.nodes)
    assert all(n.ip is not None for n in report.nodes)

    guests_by_vmid = {g.vmid: g for g in report.guests}
    assert set(guests_by_vmid.keys()) == {101, 102, 201, 301, 302, 9000}

    # Verify hostpci0 detection on Ollama GPU VM
    ollama = guests_by_vmid[301]
    assert ollama.has_hostpci is True
    assert ollama.hostpci_devices == {"hostpci0": "0000:01:00,pcie=1,x-vga=1"}
    assert ollama.disposition == MigrationDisposition.SHUTDOWN_AND_RESTORE

    # Verify migratable K3s node
    k8s = guests_by_vmid[101]
    assert k8s.has_hostpci is False
    assert k8s.disposition == MigrationDisposition.LIVE_MIGRATE

    # Verify LXC container disposition
    dns = guests_by_vmid[201]
    assert dns.guest_type == GuestType.LXC
    assert dns.disposition == MigrationDisposition.SHUTDOWN_AND_RESTORE

    # Verify stopped guests stay stopped
    assert guests_by_vmid[102].disposition == MigrationDisposition.STAY_STOPPED
    assert guests_by_vmid[302].disposition == MigrationDisposition.STAY_STOPPED
    assert guests_by_vmid[9000].is_template is True

    # Completed vzdump and active vncproxy are NOT reported as active backups
    assert report.active_backups == []

    # Snapshot mirrors live running/stopped states
    assert [g.vmid for g in report.power_snapshot.guests_to_restart_on_node("pve-calc")] == [301]
    assert [g.vmid for g in report.power_snapshot.guests_to_restart_on_node("pve1")] == [101]

    # Verify only GET requests were performed
    recorded_routes = {route for route, _ in healthy_mock_api.recorded_gets}
    assert "/cluster/status" in recorded_routes
    assert "/cluster/resources" in recorded_routes
    assert "/cluster/tasks" in recorded_routes
    assert "/nodes/pve-calc/qemu/301/config" in recorded_routes


def test_ceph_scrubbing_states_are_considered_healthy() -> None:
    scrubbing_ceph = build_healthy_ceph_status(
        status="HEALTH_OK",
        num_pgs=128,
        pgs_by_state=[
            {"state_name": "active+clean", "count": 120},
            {"state_name": "active+clean+scrubbing", "count": 5},
            {"state_name": "active+clean+scrubbing+deep", "count": 3},
        ],
    )
    api = build_mock_proxmox_api(ceph_status=scrubbing_ceph)
    client = ReadOnlyProxmoxClient(api=api)

    ceph = client.get_ceph_health()
    assert ceph.status == "HEALTH_OK"
    assert ceph.clean_pgs == 128
    assert ceph.unclean_pgs == 0
    assert ceph.all_pgs_active_clean is True
    assert ceph.is_healthy is True


def test_ceph_degraded_and_unclean_pgs_fail_closed() -> None:
    degraded_ceph = build_healthy_ceph_status(
        status="HEALTH_WARN",
        num_pgs=128,
        pgs_by_state=[
            {"state_name": "active+clean", "count": 124},
            {"state_name": "active+undersized+degraded", "count": 4},
        ],
        checks={
            "PG_DEGRADED": {
                "severity": "HEALTH_WARN",
                "summary": {"message": "Degraded data redundancy: 4/128 pgs degraded"},
            }
        },
    )
    api = build_mock_proxmox_api(ceph_status=degraded_ceph)
    client = ReadOnlyProxmoxClient(api=api)

    ceph = client.get_ceph_health()
    assert ceph.status == "HEALTH_WARN"
    assert ceph.clean_pgs == 124
    assert ceph.unclean_pgs == 4
    assert ceph.all_pgs_active_clean is False
    assert ceph.is_healthy is False
    assert "PG_DEGRADED" in ceph.checks


def test_ceph_query_falls_back_across_online_nodes() -> None:
    # First sorted online node (pve-calc) has no Ceph monitor; falls back to pve02
    api = build_mock_proxmox_api(
        ceph_by_node={
            "pve-calc": RuntimeError("Ceph not initialized on pve-calc"),
            "pve02": build_healthy_ceph_status(num_pgs=64),
        }
    )
    client = ReadOnlyProxmoxClient(api=api)

    ceph = client.get_ceph_health()
    assert ceph.is_healthy is True
    assert ceph.source_node == "pve02"
    assert ceph.num_pgs == 64


def test_active_vzdump_backup_detection() -> None:
    tasks = [
        {
            "upid": "UPID:pve1:00003003:00030000:67500200:vzdump:101:root@pam:",
            "node": "pve1",
            "type": "vzdump",
            "user": "root@pam",
            "id": "101",
            "starttime": 1733602000,
        },
        {
            "upid": "UPID:pve02:00003004:00030100:67500150:vzdump:201:root@pam:",
            "node": "pve02",
            "type": "vzdump",
            "user": "root@pam",
            "id": "201",
            "starttime": 1733601500,
            "endtime": 1733601900,
            "status": "OK",
        },
        {
            "upid": "UPID:pve-calc:00003005:00030200:67500210:aptupdate::root@pam:",
            "node": "pve-calc",
            "type": "aptupdate",
            "user": "root@pam",
            "starttime": 1733602100,
        },
    ]
    api = build_mock_proxmox_api(tasks=tasks)
    client = ReadOnlyProxmoxClient(api=api)

    active = client.get_active_backups()
    assert len(active) == 1
    assert active[0].node == "pve1"
    assert active[0].vmid == "101"
    assert active[0].active is True


def test_multiple_hostpci_keys_detected() -> None:
    api = build_mock_proxmox_api(
        guest_configs={
            ("pve-calc", "qemu", 301): {
                "name": "ollama-gpu",
                "hostpci0": "0000:01:00,pcie=1",
                "hostpci1": "0000:03:00,pcie=1",
                "tags": "ollama",
            }
        }
    )
    client = ReadOnlyProxmoxClient(api=api)
    guests = {g.vmid: g for g in client.get_guests()}

    assert guests[301].has_hostpci is True
    assert list(guests[301].hostpci_devices.keys()) == ["hostpci0", "hostpci1"]
    assert guests[301].status == GuestStatus.RUNNING


def test_usb_passthrough_detected_and_spice_ignored() -> None:
    api = build_mock_proxmox_api(
        guest_configs={
            ("pve1", "qemu", 101): {
                "name": "k8s-node-1",
                "usb0": "spice",
                "tags": "k3s;worker",
            },
            ("pve-calc", "qemu", 301): {
                "name": "haos-zigbee",
                "usb0": "host=10c4:ea60,usb3=0",
                "tags": "community-script",
            },
        }
    )
    client = ReadOnlyProxmoxClient(api=api)
    guests = {g.vmid: g for g in client.get_guests()}

    # SPICE virtual USB does not block live migration
    assert guests[101].has_usb_passthrough is False
    assert guests[101].usb_devices == {}
    assert guests[101].disposition == MigrationDisposition.LIVE_MIGRATE

    # Physical Zigbee USB dongle forces shutdown_and_restore
    assert guests[301].has_usb_passthrough is True
    assert guests[301].usb_devices == {"usb0": "host=10c4:ea60,usb3=0"}
    assert guests[301].disposition == MigrationDisposition.SHUTDOWN_AND_RESTORE


def test_api_failure_raises_proxmox_client_error() -> None:
    api = MockProxmoxAPI(routes={"/cluster/status": RuntimeError("connection refused")})
    client = ReadOnlyProxmoxClient(api=api)

    with pytest.raises(ProxmoxClientError, match="connection refused"):
        client.get_cluster_quorum()


def test_get_guest_agent_ipv4_filters_loopback_and_docker_interfaces() -> None:
    api = build_mock_proxmox_api()
    api._routes["/nodes/pve-calc/qemu/301/agent/network-get-interfaces"] = {
        "result": [
            {"name": "lo", "ip-addresses": [{"ip-address": "127.0.0.1", "ip-address-type": "ipv4"}]},
            {"name": "docker0", "ip-addresses": [{"ip-address": "172.17.0.1", "ip-address-type": "ipv4"}]},
            {"name": "cni0", "ip-addresses": [{"ip-address": "10.42.0.1", "ip-address-type": "ipv4"}]},
            {
                "name": "ens18",
                "ip-addresses": [
                    {"ip-address": "fe80::1", "ip-address-type": "ipv6"},
                    {"ip-address": "198.51.100.26", "ip-address-type": "ipv4"},
                ],
            },
        ]
    }
    client = ReadOnlyProxmoxClient(api=api)

    assert client.get_guest_agent_ipv4("pve-calc", 301) == "198.51.100.26"
    # Missing/disabled agent returns None cleanly without raising
    assert client.get_guest_agent_ipv4("pve1", 101) is None

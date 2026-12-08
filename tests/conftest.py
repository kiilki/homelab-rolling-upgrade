"""Shared pytest fixtures and strictly read-only ProxmoxAPI mocks."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from cluster_upgrader.proxmox_client import ReadOnlyProxmoxClient

RouteValue = Any | Callable[[dict[str, Any]], Any]


class MockProxmoxResource:
    """Fluent resource proxy mimicking proxmoxer.core.ProxmoxResource (GET-only)."""

    def __init__(self, root: MockProxmoxAPI, path: tuple[str, ...] = ()) -> None:
        self._root = root
        self._path = path

    def __getattr__(self, name: str) -> MockProxmoxResource:
        if name.startswith("_"):
            raise AttributeError(name)
        return MockProxmoxResource(self._root, (*self._path, name))

    def __call__(self, segment: str | int) -> MockProxmoxResource:
        return MockProxmoxResource(self._root, (*self._path, str(segment)))

    def get(self, **params: Any) -> Any:
        return self._root._dispatch_get(self._path, params)

    def post(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError(
            f"Write method POST is forbidden on read-only client (path=/{'/'.join(self._path)})"
        )

    def put(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError(
            f"Write method PUT is forbidden on read-only client (path=/{'/'.join(self._path)})"
        )

    def delete(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError(
            f"Write method DELETE is forbidden on read-only client (path=/{'/'.join(self._path)})"
        )

    def create(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError(
            f"Write method CREATE is forbidden on read-only client (path=/{'/'.join(self._path)})"
        )

    def set(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError(
            f"Write method SET is forbidden on read-only client (path=/{'/'.join(self._path)})"
        )


class MockProxmoxAPI(MockProxmoxResource):
    """In-memory ProxmoxAPI test double recording GET calls and rejecting writes."""

    def __init__(self, routes: dict[str, RouteValue]) -> None:
        super().__init__(root=self, path=())
        self._routes = routes
        self.recorded_gets: list[tuple[str, dict[str, Any]]] = []

    def _dispatch_get(self, path: tuple[str, ...], params: dict[str, Any]) -> Any:
        route = "/" + "/".join(path)
        self.recorded_gets.append((route, dict(params)))
        if route not in self._routes:
            raise KeyError(f"Unmocked GET route: {route}")
        handler = self._routes[route]
        if isinstance(handler, Exception):
            raise handler
        if callable(handler):
            return handler(params)
        return handler


def build_healthy_ceph_status(
    *,
    status: str = "HEALTH_OK",
    num_pgs: int = 128,
    pgs_by_state: list[dict[str, Any]] | None = None,
    checks: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return a realistic Proxmox GET /nodes/{node}/ceph/status payload."""
    return {
        "health": {
            "status": status,
            "checks": checks or {},
        },
        "pgmap": {
            "num_pgs": num_pgs,
            "pgs_by_state": (
                pgs_by_state
                if pgs_by_state is not None
                else [{"state_name": "active+clean", "count": num_pgs}]
            ),
        },
    }


def build_mock_proxmox_api(
    *,
    cluster_name: str = "homelab-pve",
    quorate: int = 1,
    nodes: list[dict[str, Any]] | None = None,
    resources: list[dict[str, Any]] | None = None,
    guest_configs: dict[tuple[str, str, int], dict[str, Any]] | None = None,
    ceph_status: dict[str, Any] | None = None,
    ceph_by_node: dict[str, RouteValue] | None = None,
    tasks: list[dict[str, Any]] | None = None,
    pve_version: str = "9.0.1",
) -> MockProxmoxAPI:
    """Build a realistic multi-node Proxmox VE + Ceph + K3s mock API."""
    node_list = (
        nodes
        if nodes is not None
        else [
            {
                "node": "pve1",
                "status": "online",
                "cpu": 0.14,
                "maxcpu": 16,
                "mem": 32_000_000_000,
                "maxmem": 64_000_000_000,
                "uptime": 864_000,
            },
            {
                "node": "pve02",
                "status": "online",
                "cpu": 0.18,
                "maxcpu": 16,
                "mem": 28_000_000_000,
                "maxmem": 64_000_000_000,
                "uptime": 864_100,
            },
            {
                "node": "pve-calc",
                "status": "online",
                "cpu": 0.22,
                "maxcpu": 24,
                "mem": 40_000_000_000,
                "maxmem": 128_000_000_000,
                "uptime": 432_000,
            },
        ]
    )

    cluster_status: list[dict[str, Any]] = [
        {
            "type": "cluster",
            "name": cluster_name,
            "quorate": quorate,
            "nodes": len(node_list),
        }
    ]
    for item in node_list:
        cluster_status.append(
            {
                "type": "node",
                "name": item["node"],
                "online": 1 if item.get("status") == "online" else 0,
            }
        )

    vm_resources = (
        resources
        if resources is not None
        else [
            {
                "type": "qemu",
                "vmid": 101,
                "name": "k8s-node-1",
                "node": "pve1",
                "status": "running",
                "template": 0,
                "tags": "k3s;worker",
            },
            {
                "type": "qemu",
                "vmid": 102,
                "name": "lab-stopped",
                "node": "pve1",
                "status": "stopped",
                "template": 0,
                "tags": "dev",
            },
            {
                "type": "qemu",
                "vmid": 9000,
                "name": "debian-13-template",
                "node": "pve1",
                "status": "stopped",
                "template": 1,
                "tags": "template",
            },
            {
                "type": "lxc",
                "vmid": 201,
                "name": "dns-lxc",
                "node": "pve02",
                "status": "running",
                "template": 0,
                "tags": "infra",
            },
            {
                "type": "qemu",
                "vmid": 301,
                "name": "ollama-gpu",
                "node": "pve-calc",
                "status": "running",
                "template": 0,
                "tags": "ollama;gpu",
            },
            {
                "type": "qemu",
                "vmid": 302,
                "name": "gpu-sandbox-off",
                "node": "pve-calc",
                "status": "stopped",
                "template": 0,
                "tags": "no-migrate",
            },
        ]
    )

    configs: dict[tuple[str, str, int], dict[str, Any]] = {
        ("pve1", "qemu", 101): {
            "name": "k8s-node-1",
            "cores": 4,
            "memory": 8192,
            "scsi0": "ceph-pool:vm-101-disk-0",
            "tags": "k3s;worker",
        },
        ("pve1", "qemu", 102): {
            "name": "lab-stopped",
            "cores": 2,
            "memory": 2048,
            "tags": "dev",
        },
        ("pve1", "qemu", 9000): {
            "name": "debian-13-template",
            "template": 1,
            "tags": "template",
        },
        ("pve02", "lxc", 201): {
            "hostname": "dns-lxc",
            "cores": 2,
            "memory": 1024,
            "tags": "infra",
        },
        ("pve-calc", "qemu", 301): {
            "name": "ollama-gpu",
            "cores": 8,
            "memory": 32768,
            "hostpci0": "0000:01:00,pcie=1,x-vga=1",
            "tags": "ollama;gpu",
        },
        ("pve-calc", "qemu", 302): {
            "name": "gpu-sandbox-off",
            "cores": 4,
            "memory": 8192,
            "hostpci0": "0000:02:00,pcie=1",
            "tags": "no-migrate",
        },
    }
    if guest_configs:
        configs.update(guest_configs)

    task_list = (
        tasks
        if tasks is not None
        else [
            {
                "upid": "UPID:pve1:00001001:00010000:67500000:vzdump:101:root@pam:",
                "node": "pve1",
                "type": "vzdump",
                "user": "root@pam",
                "id": "101",
                "starttime": 1733600000,
                "endtime": 1733600600,
                "status": "OK",
            },
            {
                "upid": "UPID:pve02:00002002:00020000:67500100:vncproxy:201:root@pam:",
                "node": "pve02",
                "type": "vncproxy",
                "user": "root@pam",
                "id": "201",
                "starttime": 1733601000,
            },
        ]
    )

    default_ceph = ceph_status if ceph_status is not None else build_healthy_ceph_status()

    routes: dict[str, RouteValue] = {
        "/cluster/status": cluster_status,
        "/cluster/resources": vm_resources,
        "/cluster/tasks": task_list,
        "/nodes": node_list,
    }

    for item in node_list:
        node_name = item["node"]
        routes[f"/nodes/{node_name}/version"] = {"version": pve_version, "release": "9.0"}
        if ceph_by_node and node_name in ceph_by_node:
            routes[f"/nodes/{node_name}/ceph/status"] = ceph_by_node[node_name]
        else:
            routes[f"/nodes/{node_name}/ceph/status"] = default_ceph

    for (node_name, guest_type, vmid), cfg in configs.items():
        routes[f"/nodes/{node_name}/{guest_type}/{vmid}/config"] = cfg

    return MockProxmoxAPI(routes)


@pytest.fixture
def healthy_mock_api() -> MockProxmoxAPI:
    """Return a healthy multi-node mock Proxmox API."""
    return build_mock_proxmox_api()


@pytest.fixture
def healthy_client(healthy_mock_api: MockProxmoxAPI) -> ReadOnlyProxmoxClient:
    """Return a ReadOnlyProxmoxClient backed by a healthy mock Proxmox API."""
    return ReadOnlyProxmoxClient(api=healthy_mock_api)

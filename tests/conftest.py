"""Shared pytest fixtures and Proxmox/K3s/SSH mocks for Phase 1 & Phase 2 tests."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pytest

from cluster_upgrader.models import CommandResult
from cluster_upgrader.proxmox_client import ReadOnlyProxmoxClient

RouteValue = Any | Callable[[dict[str, Any]], Any]


class MockProxmoxResource:
    """Fluent resource proxy mimicking proxmoxer.core.ProxmoxResource (GET-only by default)."""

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
        return self._root._dispatch_write("POST", self._path, kwargs)

    def put(self, *args: Any, **kwargs: Any) -> Any:
        return self._root._dispatch_write("PUT", self._path, kwargs)

    def delete(self, *args: Any, **kwargs: Any) -> Any:
        return self._root._dispatch_write("DELETE", self._path, kwargs)

    def create(self, *args: Any, **kwargs: Any) -> Any:
        return self._root._dispatch_write("CREATE", self._path, kwargs)

    def set(self, *args: Any, **kwargs: Any) -> Any:
        return self._root._dispatch_write("SET", self._path, kwargs)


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

    def _dispatch_write(self, method: str, path: tuple[str, ...], params: dict[str, Any]) -> Any:
        raise AssertionError(
            f"Write method {method} is forbidden on read-only client (path=/{'/'.join(path)})"
        )


class WritableMockProxmoxAPI(MockProxmoxAPI):
    """Stateful ProxmoxAPI test double supporting Phase 2 mutation operations."""

    def __init__(
        self,
        routes: dict[str, RouteValue],
        *,
        task_exit_overrides: dict[str, str] | None = None,
        write_exceptions: dict[str, Exception] | None = None,
    ) -> None:
        super().__init__(routes=routes)
        self.recorded_writes: list[tuple[str, str, dict[str, Any]]] = []
        self.ceph_flags: set[str] = set()
        self.noout_history: list[bool] = []
        self.started_vmids: list[tuple[str, int]] = []
        self.shutdown_vmids: list[tuple[str, int]] = []
        self.migrated_vmids: list[tuple[str, int, str]] = []
        self.rebooted_nodes: list[str] = []
        self._task_counter = 0
        self._task_exit_overrides = task_exit_overrides or {}
        self._write_exceptions = write_exceptions or {}
        self._routes["/cluster/ceph/flags"] = self._get_ceph_flags_route

    def _get_ceph_flags_route(self, _params: dict[str, Any]) -> list[dict[str, Any]]:
        return [{"name": flag, "value": 1} for flag in sorted(self.ceph_flags)]

    def _next_upid(self, node: str, action: str, target_id: str) -> str:
        self._task_counter += 1
        return f"UPID:{node}:{self._task_counter:08x}:00000001:67500000:{action}:{target_id}:root@pam:"

    def _find_guest_resource(self, vmid: int) -> dict[str, Any] | None:
        resources = self._routes.get("/cluster/resources")
        if isinstance(resources, list):
            for item in resources:
                if isinstance(item, dict) and int(item.get("vmid", -1)) == vmid:
                    return item
        return None

    def _dispatch_get(self, path: tuple[str, ...], params: dict[str, Any]) -> Any:
        route = "/" + "/".join(path)
        if route not in self._routes and len(path) == 6 and path[0] == "nodes" and path[4] == "status" and path[5] == "current":
            # Dynamically resolve GET /nodes/{node}/{qemu|lxc}/{vmid}/status/current from resources
            self.recorded_gets.append((route, dict(params)))
            vmid = int(path[3])
            guest = self._find_guest_resource(vmid)
            if guest is not None:
                return {"status": guest["status"], "vmid": vmid}
        return super()._dispatch_get(path, params)

    def _dispatch_write(self, method: str, path: tuple[str, ...], params: dict[str, Any]) -> Any:
        route = "/" + "/".join(path)
        self.recorded_writes.append((method, route, dict(params)))

        if route in self._write_exceptions:
            raise self._write_exceptions[route]

        # PUT /cluster/ceph/flags/noout
        if method == "PUT" and path == ("cluster", "ceph", "flags", "noout"):
            enabled = bool(int(params.get("value", 0)))
            if enabled:
                self.ceph_flags.add("noout")
            else:
                self.ceph_flags.discard("noout")
            self.noout_history.append(enabled)
            return None

        # POST /nodes/{node}/status (command=reboot)
        if method == "POST" and len(path) == 3 and path[0] == "nodes" and path[2] == "status":
            if params.get("command") == "reboot":
                self.rebooted_nodes.append(path[1])
            return None

        # POST /nodes/{node}/qemu/{vmid}/migrate
        if (
            method == "POST"
            and len(path) == 5
            and path[0] == "nodes"
            and path[2] == "qemu"
            and path[4] == "migrate"
        ):
            source_node = path[1]
            vmid = int(path[3])
            target_node = str(params["target"])
            upid = self._next_upid(source_node, "qmigrate", str(vmid))
            exitstatus = self._task_exit_overrides.get(route, "OK")
            self._routes[f"/nodes/{source_node}/tasks/{upid}/status"] = {
                "status": "stopped",
                "exitstatus": exitstatus,
                "type": "qmigrate",
            }
            if exitstatus == "OK":
                self.migrated_vmids.append((source_node, vmid, target_node))
                guest = self._find_guest_resource(vmid)
                if guest is not None:
                    guest["node"] = target_node
                old_cfg_route = f"/nodes/{source_node}/qemu/{vmid}/config"
                if old_cfg_route in self._routes:
                    self._routes[f"/nodes/{target_node}/qemu/{vmid}/config"] = self._routes[
                        old_cfg_route
                    ]
            else:
                self._routes[f"/nodes/{source_node}/tasks/{upid}/log"] = [
                    {"n": 1, "t": f"starting migration of VM {vmid} to node '{target_node}'"},
                    {"n": 2, "t": f"ERROR: {exitstatus}"},
                    {"n": 3, "t": "TASK ERROR: migration problems"},
                ]
            return upid

        # POST /nodes/{node}/{qemu|lxc}/{vmid}/status/shutdown
        if (
            method == "POST"
            and len(path) == 6
            and path[0] == "nodes"
            and path[2] in ("qemu", "lxc")
            and path[4] == "status"
            and path[5] == "shutdown"
        ):
            node = path[1]
            vmid = int(path[3])
            upid = self._next_upid(node, "qmshutdown", str(vmid))
            exitstatus = self._task_exit_overrides.get(route, "OK")
            self._routes[f"/nodes/{node}/tasks/{upid}/status"] = {
                "status": "stopped",
                "exitstatus": exitstatus,
                "type": "qmshutdown",
            }
            if exitstatus == "OK":
                self.shutdown_vmids.append((node, vmid))
                guest = self._find_guest_resource(vmid)
                if guest is not None:
                    guest["status"] = "stopped"
            return upid

        # POST /nodes/{node}/{qemu|lxc}/{vmid}/status/start
        if (
            method == "POST"
            and len(path) == 6
            and path[0] == "nodes"
            and path[2] in ("qemu", "lxc")
            and path[4] == "status"
            and path[5] == "start"
        ):
            node = path[1]
            vmid = int(path[3])
            upid = self._next_upid(node, "qmstart", str(vmid))
            exitstatus = self._task_exit_overrides.get(route, "OK")
            self._routes[f"/nodes/{node}/tasks/{upid}/status"] = {
                "status": "stopped",
                "exitstatus": exitstatus,
                "type": "qmstart",
            }
            if exitstatus == "OK":
                self.started_vmids.append((node, vmid))
                guest = self._find_guest_resource(vmid)
                if guest is not None:
                    guest["status"] = "running"
            return upid

        raise KeyError(f"Unmocked write route: {method} {route}")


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


def _build_base_routes(
    *,
    cluster_name: str = "homelab-pve",
    quorate: int = 1,
    nodes: list[dict[str, Any]] | None = None,
    resources: list[dict[str, Any]] | None = None,
    guest_configs: dict[tuple[str, str, int], dict[str, Any]] | None = None,
    ceph_status: dict[str, Any] | None = None,
    ceph_by_node: dict[str, RouteValue] | None = None,
    tasks: list[dict[str, Any]] | None = None,
    pve_version: str = "9.2.31",
    node_cpuinfo: dict[str, dict[str, Any]] | None = None,
) -> dict[str, RouteValue]:
    node_list = (
        nodes
        if nodes is not None
        else [
            {
                "node": "pve1",
                "status": "online",
                "ip": "198.51.100.11",
                "cpu": 0.14,
                "maxcpu": 16,
                "mem": 32_000_000_000,
                "maxmem": 64_000_000_000,
                "uptime": 864_000,
            },
            {
                "node": "pve02",
                "status": "online",
                "ip": "198.51.100.12",
                "cpu": 0.18,
                "maxcpu": 16,
                "mem": 28_000_000_000,
                "maxmem": 64_000_000_000,
                "uptime": 864_100,
            },
            {
                "node": "pve-calc",
                "status": "online",
                "ip": "198.51.100.13",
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
    for idx, item in enumerate(node_list, start=1):
        cluster_status.append(
            {
                "type": "node",
                "name": item["node"],
                "ip": item.get("ip", f"198.51.100.{10 + idx}"),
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
        "/version": {"version": pve_version, "release": "9.2"},
        "/cluster/status": cluster_status,
        "/cluster/resources": vm_resources,
        "/cluster/tasks": task_list,
        "/cluster/ceph/flags": [],
        "/nodes": node_list,
    }

    for item in node_list:
        node_name = item["node"]
        routes[f"/nodes/{node_name}/version"] = {"version": pve_version, "release": "9.2"}
        cpuinfo = (
            node_cpuinfo[node_name]
            if node_cpuinfo and node_name in node_cpuinfo
            else {
                "model": "AMD Ryzen 5 PRO 1500 Quad-Core Processor",
                "flags": "fpu vme de pse tsc msr pae mce cx8 svm",
            }
        )
        routes[f"/nodes/{node_name}/status"] = {"cpuinfo": cpuinfo}
        if ceph_by_node and node_name in ceph_by_node:
            routes[f"/nodes/{node_name}/ceph/status"] = ceph_by_node[node_name]
        else:
            routes[f"/nodes/{node_name}/ceph/status"] = default_ceph

    for (node_name, guest_type, vmid), cfg in configs.items():
        routes[f"/nodes/{node_name}/{guest_type}/{vmid}/config"] = cfg

    return routes


def build_mock_proxmox_api(**kwargs: Any) -> MockProxmoxAPI:
    """Build a strictly read-only mock Proxmox API."""
    return MockProxmoxAPI(_build_base_routes(**kwargs))


def build_writable_mock_proxmox_api(
    *,
    task_exit_overrides: dict[str, str] | None = None,
    write_exceptions: dict[str, Exception] | None = None,
    **kwargs: Any,
) -> WritableMockProxmoxAPI:
    """Build a stateful writable mock Proxmox API for Phase 2 mutation tests."""
    return WritableMockProxmoxAPI(
        _build_base_routes(**kwargs),
        task_exit_overrides=task_exit_overrides,
        write_exceptions=write_exceptions,
    )


class FakeK3sRunner:
    """Deterministic fake kubectl command runner for K3s unit & orchestrator tests."""

    def __init__(
        self,
        *,
        node_names: list[str] | None = None,
        fail_drain: bool = False,
        fail_uncordon: bool = False,
    ) -> None:
        self.nodes: dict[str, dict[str, Any]] = {}
        for idx, name in enumerate(node_names or ["k8s-node-1", "k8s-node-2", "k8s-node-3"], start=1):
            self.nodes[name] = {
                "metadata": {
                    "name": name,
                    "labels": {"node-role.kubernetes.io/worker": "true"},
                },
                "spec": {"unschedulable": False},
                "status": {
                    "conditions": [{"type": "Ready", "status": "True"}],
                    "addresses": [{"type": "InternalIP", "address": f"198.51.100.{50 + idx}"}],
                },
            }
        self.fail_drain = fail_drain
        self.fail_uncordon = fail_uncordon
        self.commands: list[list[str]] = []

    def __call__(self, command: list[str], timeout: int) -> CommandResult:
        self.commands.append(list(command))
        args = [arg for arg in command if arg not in ("kubectl",)]
        # Strip optional --kubeconfig <path>
        if "--kubeconfig" in args:
            idx = args.index("--kubeconfig")
            del args[idx : idx + 2]

        if args[:2] == ["get", "nodes"]:
            return CommandResult(
                command=list(command),
                returncode=0,
                stdout=json.dumps({"items": list(self.nodes.values())}),
            )
        if args[:2] == ["get", "node"] and len(args) >= 3:
            name = args[2]
            if name not in self.nodes:
                return CommandResult(
                    command=list(command),
                    returncode=1,
                    stderr=f'Error from server (NotFound): nodes "{name}" not found',
                )
            return CommandResult(
                command=list(command),
                returncode=0,
                stdout=json.dumps(self.nodes[name]),
            )
        if args[:1] == ["drain"] and len(args) >= 2:
            if self.fail_drain:
                return CommandResult(command=list(command), returncode=1, stderr="drain failed")
            name = args[1]
            if name in self.nodes:
                self.nodes[name]["spec"]["unschedulable"] = True
            return CommandResult(command=list(command), returncode=0, stdout=f"node/{name} drained\n")
        if args[:1] == ["uncordon"] and len(args) >= 2:
            if self.fail_uncordon:
                return CommandResult(command=list(command), returncode=1, stderr="uncordon failed")
            name = args[1]
            if name in self.nodes:
                self.nodes[name]["spec"]["unschedulable"] = False
            return CommandResult(
                command=list(command),
                returncode=0,
                stdout=f"node/{name} uncordoned\n",
            )
        return CommandResult(command=list(command), returncode=1, stderr=f"Unexpected kubectl: {args}")


class FakeSshRunner:
    """Deterministic fake OpenSSH runner for SSH executor & orchestrator tests."""

    def __init__(
        self,
        *,
        pve_installed: str = "9.2.31",
        pve_candidate: str = "9.2.32",
        base_files_installed: str = "13.8",
        base_files_candidate: str = "13.8",
        os_version_id: str = "13",
        os_codename: str = "trixie",
        upgradable_packages: list[str] | None = None,
        running_kernel: str = "6.14.0-1-pve",
        latest_kernel: str = "6.14.0-2-pve",
        reboot_required_file: bool = False,
        boot_id_sequence: list[str] | None = None,
        fail_dist_upgrade: bool = False,
    ) -> None:
        self.pve_installed = pve_installed
        self.pve_candidate = pve_candidate
        self.base_files_installed = base_files_installed
        self.base_files_candidate = base_files_candidate
        self.os_version_id = os_version_id
        self.os_codename = os_codename
        self.upgradable_packages = (
            list(upgradable_packages)
            if upgradable_packages is not None
            else ["pve-manager", "proxmox-kernel-6.14.0-2-pve"]
        )
        self.running_kernel = running_kernel
        self.latest_kernel = latest_kernel
        self.reboot_required_file = reboot_required_file
        self.boot_id_sequence = list(
            boot_id_sequence if boot_id_sequence is not None else ["boot-uuid-1", "boot-uuid-2"]
        )
        self._boot_index = 0
        self.fail_dist_upgrade = fail_dist_upgrade
        self.commands: list[list[str]] = []

    def __call__(self, command: list[str], timeout: int) -> CommandResult:
        self.commands.append(list(command))
        remote_cmd = command[-1]

        if remote_cmd == "cat /proc/sys/kernel/random/boot_id":
            idx = min(self._boot_index, len(self.boot_id_sequence) - 1)
            self._boot_index += 1
            value = self.boot_id_sequence[idx]
            if value == "__SSH_DOWN__":
                return CommandResult(command=list(command), returncode=255, stderr="Connection refused")
            return CommandResult(command=list(command), returncode=0, stdout=f"{value}\n")

        if remote_cmd == "cat /etc/os-release":
            return CommandResult(
                command=list(command),
                returncode=0,
                stdout=(
                    'ID=debian\n'
                    f'VERSION_ID="{self.os_version_id}"\n'
                    f'VERSION_CODENAME={self.os_codename}\n'
                ),
            )

        if remote_cmd == "apt-cache policy pve-manager":
            return CommandResult(
                command=list(command),
                returncode=0,
                stdout=(
                    "pve-manager:\n"
                    f"  Installed: {self.pve_installed}\n"
                    f"  Candidate: {self.pve_candidate}\n"
                ),
            )

        if remote_cmd == "apt-cache policy base-files":
            return CommandResult(
                command=list(command),
                returncode=0,
                stdout=(
                    "base-files:\n"
                    f"  Installed: {self.base_files_installed}\n"
                    f"  Candidate: {self.base_files_candidate}\n"
                ),
            )

        if remote_cmd == "apt-get -s dist-upgrade":
            lines = [f"Inst {pkg} [1.0] (1.1 Proxmox)" for pkg in self.upgradable_packages]
            return CommandResult(command=list(command), returncode=0, stdout="\n".join(lines) + "\n")

        if remote_cmd == "uname -r":
            return CommandResult(command=list(command), returncode=0, stdout=f"{self.running_kernel}\n")

        if "/boot/vmlinuz-*" in remote_cmd:
            return CommandResult(command=list(command), returncode=0, stdout=f"{self.latest_kernel}\n")

        if "/var/run/reboot-required" in remote_cmd:
            return CommandResult(
                command=list(command),
                returncode=0,
                stdout="yes\n" if self.reboot_required_file else "no\n",
            )

        if "apt-get update" in remote_cmd:
            return CommandResult(command=list(command), returncode=0, stdout="Hit:1 deb.debian.org\n")

        if "dist-upgrade" in remote_cmd:
            if self.fail_dist_upgrade:
                return CommandResult(
                    command=list(command),
                    returncode=100,
                    stderr="E: Sub-process /usr/bin/dpkg returned an error code (1)",
                )
            return CommandResult(command=list(command), returncode=0, stdout="Upgraded packages.\n")

        return CommandResult(command=list(command), returncode=1, stderr=f"Unexpected SSH: {remote_cmd}")


@pytest.fixture
def healthy_mock_api() -> MockProxmoxAPI:
    """Return a healthy multi-node strictly read-only mock Proxmox API."""
    return build_mock_proxmox_api()


@pytest.fixture
def healthy_client(healthy_mock_api: MockProxmoxAPI) -> ReadOnlyProxmoxClient:
    """Return a ReadOnlyProxmoxClient backed by a healthy mock Proxmox API."""
    return ReadOnlyProxmoxClient(api=healthy_mock_api)

"""Strictly read-only (GET-only) Proxmox VE API client for cluster discovery."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from proxmoxer import ProxmoxAPI

from cluster_upgrader.config import ProxmoxSettings
from cluster_upgrader.models import (
    BackupTaskInfo,
    CephHealthInfo,
    ClusterDiscoveryReport,
    ClusterQuorumInfo,
    GuestInfo,
    GuestStatus,
    GuestType,
    NodeInfo,
    PgStateCount,
    PreUpgradePowerSnapshot,
    TaskStatusInfo,
    classify_guest_disposition,
    infer_cpu_vendor,
    is_pg_state_clean,
    parse_proxmox_tags,
)

_HOSTPCI_KEY_RE = re.compile(r"^hostpci\d+$")
_USB_KEY_RE = re.compile(r"^usb\d+$")
_IGNORED_GUEST_IFACE_PREFIXES = (
    "lo",
    "docker",
    "br-",
    "cni",
    "flannel",
    "veth",
    "virbr",
    "cali",
    "kube",
    "tailscale",
    "wg",
    "tun",
    "tap",
)


class ProxmoxClientError(RuntimeError):
    """Raised when a read-only Proxmox API query fails unexpectedly."""


class ReadOnlyProxmoxClient:
    """Read-only wrapper over ``proxmoxer.ProxmoxAPI``.

    Only ``GET`` requests are permitted in this module. State-changing Proxmox
    mutations belong in ``proxmox_mutator.py`` with explicit dry-run gating.
    """

    def __init__(
        self,
        api: Any,
        *,
        active_host: str | None = None,
        candidate_hosts: list[str] | None = None,
        api_factory: Callable[[str], Any] | None = None,
    ) -> None:
        self._api = api
        self._active_host = active_host
        self._candidate_hosts = list(candidate_hosts or ([] if active_host is None else [active_host]))
        self._api_factory = api_factory
        self._last_failover_error: str | None = None

    @property
    def api(self) -> Any:
        """Return the active underlying proxmoxer client instance."""
        return self._api

    @property
    def active_host(self) -> str | None:
        """Return the currently active Proxmox API host, if known."""
        return self._active_host

    @property
    def last_failover_error(self) -> str | None:
        """Return the most recent API failover error, if switching hosts failed."""
        return self._last_failover_error

    @classmethod
    def _create_api_for_host(cls, settings: ProxmoxSettings, host: str) -> ProxmoxAPI:
        return ProxmoxAPI(
            host,
            port=settings.port,
            user=settings.user,
            token_name=settings.token_name,
            token_value=settings.token_value.get_secret_value(),
            verify_ssl=settings.verify_ssl,
            timeout=settings.timeout,
        )

    @classmethod
    def from_settings(cls, settings: ProxmoxSettings) -> ReadOnlyProxmoxClient:
        """Build a live Proxmox API client from validated environment settings."""
        hosts = settings.candidate_hosts()
        primary = hosts[0]
        api = cls._create_api_for_host(settings, primary)
        return cls(
            api=api,
            active_host=primary,
            candidate_hosts=hosts,
            api_factory=lambda host: cls._create_api_for_host(settings, host),
        )

    def switch_api_host_avoiding(self, avoid_hosts: set[str]) -> str | None:
        """Switch to a reachable peer Proxmox API host that is not in ``avoid_hosts``.

        Useful before rebooting the node currently serving the Proxmox API when
        ``PROXMOX_HOSTS`` contains multiple cluster nodes.
        """
        self._last_failover_error = None
        if not self._api_factory or not self._candidate_hosts:
            return self._active_host

        normalized_avoid = {h.strip().lower() for h in avoid_hosts if h and h.strip()}
        if self._active_host and self._active_host.strip().lower() not in normalized_avoid:
            return self._active_host

        errors: list[str] = []
        for host in self._candidate_hosts:
            if host.strip().lower() in normalized_avoid:
                continue
            try:
                candidate_api = self._api_factory(host)
                candidate_api.version.get()
            except Exception as exc:
                errors.append(f"{host}: {exc}")
                continue
            self._api = candidate_api
            self._active_host = host
            return host

        if errors:
            self._last_failover_error = "; ".join(errors)
        else:
            self._last_failover_error = (
                "No alternate host available in PROXMOX_HOSTS outside rebooting target"
            )
        return self._active_host

    def _get(self, resource: Any, **params: Any) -> Any:
        """Execute a strictly read-only GET request on a proxmoxer resource."""
        try:
            if params:
                return resource.get(**params)
            return resource.get()
        except Exception as exc:
            raise ProxmoxClientError(f"Proxmox API GET failed: {exc}") from exc

    def _get_cluster_status_raw(self) -> list[dict[str, Any]]:
        raw_items = self._get(self._api.cluster.status)
        if not isinstance(raw_items, list):
            raise ProxmoxClientError("Unexpected /cluster/status payload: expected list")
        return [item for item in raw_items if isinstance(item, dict)]

    @staticmethod
    def _extract_node_ips(raw_items: list[dict[str, Any]]) -> dict[str, str]:
        node_ips: dict[str, str] = {}
        for item in raw_items:
            if str(item.get("type", "")).lower() != "node":
                continue
            name = item.get("name")
            ip = item.get("ip")
            if name and ip:
                node_ips[str(name)] = str(ip)
        return node_ips

    def get_cluster_quorum(self) -> ClusterQuorumInfo:
        """Discover cluster name, quorum state, and online node counts via GET /cluster/status."""
        raw_items = self._get_cluster_status_raw()
        return self._parse_cluster_quorum(raw_items)

    @staticmethod
    def _parse_cluster_quorum(raw_items: list[dict[str, Any]]) -> ClusterQuorumInfo:
        cluster_name = "unknown"
        quorate = False
        expected_votes = 0
        online_nodes = 0
        total_nodes = 0

        for item in raw_items:
            item_type = str(item.get("type", "")).lower()
            if item_type == "cluster":
                cluster_name = str(item.get("name") or "unknown")
                quorate = bool(int(item.get("quorate", 0)))
                expected_votes = int(item.get("nodes", 0) or 0)
            elif item_type == "node":
                total_nodes += 1
                if bool(int(item.get("online", 0))):
                    online_nodes += 1

        return ClusterQuorumInfo(
            cluster_name=cluster_name,
            quorate=quorate,
            expected_votes=expected_votes,
            online_nodes=online_nodes,
            total_nodes=total_nodes,
        )

    def check_node_api_ready(self, node_name: str) -> str:
        """Verify ``pvedaemon`` on ``node_name`` answers proxied GET /nodes/{node}/version."""
        payload = self._get(self._api.nodes(node_name).version)
        if not isinstance(payload, dict) or not payload.get("version"):
            raise ProxmoxClientError(
                f"Unexpected /nodes/{node_name}/version payload: {payload!r}"
            )
        return str(payload["version"])

    def _get_node_pve_version(self, node_name: str) -> str | None:
        """Best-effort GET /nodes/{node}/version lookup for an online node."""
        try:
            return self.check_node_api_ready(node_name)
        except ProxmoxClientError:
            return None

    def _get_node_cpu_info(self, node_name: str) -> tuple[str | None, str | None]:
        """Best-effort GET /nodes/{node}/status lookup for CPU model and vendor."""
        try:
            payload = self._get(self._api.nodes(node_name).status)
        except ProxmoxClientError:
            return None, None
        if not isinstance(payload, dict):
            return None, None
        cpuinfo = payload.get("cpuinfo")
        if not isinstance(cpuinfo, dict):
            return None, None
        raw_model = cpuinfo.get("model")
        raw_flags = cpuinfo.get("flags")
        cpu_model = str(raw_model).strip() if raw_model else None
        cpu_flags = str(raw_flags) if raw_flags else None
        return cpu_model, infer_cpu_vendor(cpu_model, cpu_flags)

    def get_nodes(self, *, node_ips: dict[str, str] | None = None) -> list[NodeInfo]:
        """Discover all Proxmox VE nodes via GET /nodes (enriched with IPs from /cluster/status)."""
        resolved_ips = node_ips
        if resolved_ips is None:
            try:
                resolved_ips = self._extract_node_ips(self._get_cluster_status_raw())
            except ProxmoxClientError:
                resolved_ips = {}

        raw_nodes = self._get(self._api.nodes)
        if not isinstance(raw_nodes, list):
            raise ProxmoxClientError("Unexpected /nodes payload: expected list")

        nodes: list[NodeInfo] = []
        for item in raw_nodes:
            if not isinstance(item, dict) or not item.get("node"):
                continue
            name = str(item["node"])
            status = str(item.get("status", "unknown"))
            is_online = status.lower() == "online"
            pve_version = self._get_node_pve_version(name) if is_online else None
            cpu_model, cpu_vendor = self._get_node_cpu_info(name) if is_online else (None, None)
            nodes.append(
                NodeInfo(
                    name=name,
                    status=status,
                    ip=resolved_ips.get(name),
                    cpu_usage=float(item.get("cpu", 0.0) or 0.0),
                    maxcpu=int(item.get("maxcpu", 0) or 0),
                    mem_used=int(item.get("mem", 0) or 0),
                    maxmem=int(item.get("maxmem", 0) or 0),
                    uptime=int(item.get("uptime", 0) or 0),
                    pve_version=pve_version,
                    cpu_model=cpu_model,
                    cpu_vendor=cpu_vendor,
                )
            )
        return sorted(nodes, key=lambda n: n.name)

    def get_guest_config(self, node: str, guest_type: GuestType, vmid: int) -> dict[str, Any]:
        """Read guest config via GET /nodes/{node}/{qemu|lxc}/{vmid}/config."""
        node_api = self._api.nodes(node)
        resource = (
            node_api.qemu(vmid).config
            if guest_type == GuestType.QEMU
            else node_api.lxc(vmid).config
        )
        payload = self._get(resource)
        if not isinstance(payload, dict):
            raise ProxmoxClientError(
                f"Unexpected config payload for {guest_type.value}/{vmid} on {node}"
            )
        return payload

    def get_guest_status(self, node: str, guest_type: GuestType, vmid: int) -> GuestStatus:
        """Read current power status via GET /nodes/{node}/{qemu|lxc}/{vmid}/status/current."""
        node_api = self._api.nodes(node)
        resource = (
            node_api.qemu(vmid).status.current
            if guest_type == GuestType.QEMU
            else node_api.lxc(vmid).status.current
        )
        payload = self._get(resource)
        if not isinstance(payload, dict):
            raise ProxmoxClientError(
                f"Unexpected status payload for {guest_type.value}/{vmid} on {node}"
            )
        raw_status = str(payload.get("status", "unknown")).lower()
        try:
            return GuestStatus(raw_status)
        except ValueError:
            return GuestStatus.UNKNOWN

    def get_guests(self, nodes: list[NodeInfo] | None = None) -> list[GuestInfo]:
        """Discover all QEMU VMs and LXC containers and inspect configs for hostpci*, usb*, & tags."""
        discovered_nodes = nodes if nodes is not None else self.get_nodes()
        online_nodes = {n.name for n in discovered_nodes if n.is_online}

        raw_resources = self._get(self._api.cluster.resources, type="vm")
        if not isinstance(raw_resources, list):
            raise ProxmoxClientError("Unexpected /cluster/resources payload: expected list")

        guests: list[GuestInfo] = []
        for item in raw_resources:
            if not isinstance(item, dict):
                continue
            raw_type = str(item.get("type", "")).lower()
            if raw_type not in (GuestType.QEMU.value, GuestType.LXC.value):
                continue

            guest_type = GuestType(raw_type)
            vmid = int(item["vmid"])
            node = str(item["node"])
            name = str(item.get("name") or f"{raw_type}-{vmid}")
            raw_status = str(item.get("status", "unknown")).lower()
            try:
                status = GuestStatus(raw_status)
            except ValueError:
                status = GuestStatus.UNKNOWN
            is_template = bool(int(item.get("template", 0) or 0))

            config: dict[str, Any] = {}
            if node in online_nodes:
                config = self.get_guest_config(node=node, guest_type=guest_type, vmid=vmid)

            hostpci_devices = {
                str(key): str(value)
                for key, value in sorted(config.items())
                if _HOSTPCI_KEY_RE.match(str(key))
            }
            usb_devices = {
                str(key): str(value)
                for key, value in sorted(config.items())
                if _USB_KEY_RE.match(str(key))
                and not str(value).strip().lower().startswith("spice")
            }
            raw_tags = config.get("tags") if "tags" in config else item.get("tags")
            tags = parse_proxmox_tags(str(raw_tags) if raw_tags is not None else None)
            has_hostpci = bool(hostpci_devices)
            has_usb_passthrough = bool(usb_devices)

            disposition = classify_guest_disposition(
                guest_type=guest_type,
                status=status,
                is_template=is_template,
                tags=tags,
                has_hostpci=has_hostpci,
                has_usb_passthrough=has_usb_passthrough,
            )

            raw_cpu = config.get("cpu")
            cpu_type = str(raw_cpu).strip() if raw_cpu not in (None, "") else None

            guests.append(
                GuestInfo(
                    vmid=vmid,
                    name=name,
                    guest_type=guest_type,
                    node=node,
                    status=status,
                    is_template=is_template,
                    tags=tags,
                    hostpci_devices=hostpci_devices,
                    has_hostpci=has_hostpci,
                    usb_devices=usb_devices,
                    has_usb_passthrough=has_usb_passthrough,
                    cpu_type=cpu_type,
                    disposition=disposition,
                )
            )

        return sorted(guests, key=lambda g: (g.node, g.vmid))

    @staticmethod
    def _parse_ceph_status(payload: dict[str, Any], source_node: str) -> CephHealthInfo:
        """Parse raw Proxmox Ceph status dict into a validated CephHealthInfo model."""
        health = payload.get("health")
        pgmap = payload.get("pgmap")
        if not isinstance(health, dict) or not isinstance(pgmap, dict):
            return CephHealthInfo(
                status="UNKNOWN",
                source_node=source_node,
                error="Malformed Ceph status payload: missing health or pgmap",
            )

        status = str(health.get("status") or "UNKNOWN")
        raw_checks = health.get("checks") or {}
        checks: dict[str, str] = {}
        if isinstance(raw_checks, dict):
            for code, check_body in sorted(raw_checks.items()):
                if isinstance(check_body, dict):
                    summary = check_body.get("summary")
                    if isinstance(summary, dict) and summary.get("message"):
                        checks[str(code)] = str(summary["message"])
                    else:
                        checks[str(code)] = str(check_body.get("severity") or "UNKNOWN")
                else:
                    checks[str(code)] = str(check_body)

        num_pgs = int(pgmap.get("num_pgs", 0) or 0)
        raw_pg_states = pgmap.get("pgs_by_state") or []
        pgs_by_state: list[PgStateCount] = []
        if isinstance(raw_pg_states, list):
            for entry in raw_pg_states:
                if not isinstance(entry, dict) or "state_name" not in entry:
                    continue
                state_name = str(entry["state_name"])
                count = int(entry.get("count", 0) or 0)
                pgs_by_state.append(
                    PgStateCount(
                        state_name=state_name,
                        count=count,
                        is_clean=is_pg_state_clean(state_name),
                    )
                )

        clean_pgs = sum(pg.count for pg in pgs_by_state if pg.is_clean)
        total_counted_pgs = sum(pg.count for pg in pgs_by_state)
        unclean_pgs = max(num_pgs - clean_pgs, total_counted_pgs - clean_pgs, 0)
        all_pgs_active_clean = (
            num_pgs > 0
            and total_counted_pgs == num_pgs
            and clean_pgs == num_pgs
        )
        is_healthy = status == "HEALTH_OK" and all_pgs_active_clean

        return CephHealthInfo(
            status=status,
            checks=checks,
            num_pgs=num_pgs,
            pgs_by_state=pgs_by_state,
            clean_pgs=clean_pgs,
            unclean_pgs=unclean_pgs,
            all_pgs_active_clean=all_pgs_active_clean,
            is_healthy=is_healthy,
            source_node=source_node,
        )

    def get_ceph_health(self, nodes: list[NodeInfo] | None = None) -> CephHealthInfo:
        """Query Ceph health via GET /nodes/{online_node}/ceph/status (fail-closed)."""
        discovered_nodes = nodes if nodes is not None else self.get_nodes()
        online_nodes = [n.name for n in discovered_nodes if n.is_online]
        if not online_nodes:
            return CephHealthInfo(
                status="UNKNOWN",
                error="No online Proxmox nodes available to query Ceph status",
            )

        last_error: str | None = None
        for node_name in online_nodes:
            try:
                payload = self._get(self._api.nodes(node_name).ceph.status)
            except ProxmoxClientError as exc:
                last_error = f"{node_name}: {exc}"
                continue
            if isinstance(payload, dict) and ("health" in payload or "pgmap" in payload):
                return self._parse_ceph_status(payload, source_node=node_name)
            last_error = f"{node_name}: Ceph status payload missing health/pgmap"

        return CephHealthInfo(
            status="UNKNOWN",
            error=last_error or "Unable to retrieve Ceph status from any online node",
        )

    def get_ceph_flags(self) -> set[str]:
        """Return currently enabled cluster-wide Ceph flags via GET /cluster/ceph/flags."""
        raw = self._get(self._api.cluster.ceph.flags)
        flags: set[str] = set()
        if isinstance(raw, list):
            for entry in raw:
                if isinstance(entry, dict) and entry.get("name") and bool(int(entry.get("value", 0))):
                    flags.add(str(entry["name"]).strip().lower())
        elif isinstance(raw, dict):
            for key, value in raw.items():
                if bool(value):
                    flags.add(str(key).strip().lower())
        elif isinstance(raw, str):
            for token in raw.split(","):
                cleaned = token.strip().lower()
                if cleaned:
                    flags.add(cleaned)
        return flags

    def get_task_status(self, node: str, upid: str) -> TaskStatusInfo:
        """Inspect a Proxmox UPID task status via GET /nodes/{node}/tasks/{upid}/status."""
        payload = self._get(self._api.nodes(node).tasks(upid).status)
        if not isinstance(payload, dict):
            raise ProxmoxClientError(f"Unexpected task status payload for {upid} on {node}")
        return TaskStatusInfo(
            upid=upid,
            node=node,
            status=str(payload.get("status", "unknown")),
            exitstatus=(
                str(payload["exitstatus"]) if payload.get("exitstatus") not in (None, "") else None
            ),
            task_type=(str(payload["type"]) if payload.get("type") not in (None, "") else None),
        )

    def get_task_log(self, node: str, upid: str, *, limit: int = 50) -> list[str]:
        """Read task log lines via GET /nodes/{node}/tasks/{upid}/log."""
        payload = self._get(self._api.nodes(node).tasks(upid).log, limit=limit)
        if not isinstance(payload, list):
            return []
        lines: list[str] = []
        for entry in payload:
            if isinstance(entry, dict) and entry.get("t"):
                text = str(entry["t"]).strip()
                if text:
                    lines.append(text)
        return lines

    def get_guest_agent_ipv4(self, node: str, vmid: int) -> str | None:
        """Discover a QEMU VM's primary LAN IPv4 via GET /nodes/{node}/qemu/{vmid}/agent/network-get-interfaces.

        Returns ``None`` cleanly when the QEMU guest agent is not installed/running
        or no non-loopback LAN IPv4 address is reported.
        """
        try:
            payload = self._get(
                self._api.nodes(node).qemu(vmid).agent("network-get-interfaces")
            )
        except ProxmoxClientError:
            return None

        interfaces: Any = payload.get("result") if isinstance(payload, dict) else payload
        if not isinstance(interfaces, list):
            return None

        for iface in interfaces:
            if not isinstance(iface, dict):
                continue
            name = str(iface.get("name", "")).strip().lower()
            if not name or name == "lo" or name.startswith(_IGNORED_GUEST_IFACE_PREFIXES):
                continue
            raw_ips = iface.get("ip-addresses")
            if not isinstance(raw_ips, list):
                continue
            for entry in raw_ips:
                if not isinstance(entry, dict):
                    continue
                if str(entry.get("ip-address-type", "")).lower() != "ipv4":
                    continue
                addr = str(entry.get("ip-address", "")).strip()
                if not addr or addr.startswith("127.") or addr.startswith("169.254."):
                    continue
                return addr
        return None

    def get_active_backups(self) -> list[BackupTaskInfo]:
        """Detect currently running vzdump backup tasks via GET /cluster/tasks."""
        raw_tasks = self._get(self._api.cluster.tasks)
        if not isinstance(raw_tasks, list):
            raise ProxmoxClientError("Unexpected /cluster/tasks payload: expected list")

        active_backups: list[BackupTaskInfo] = []
        for task in raw_tasks:
            if not isinstance(task, dict):
                continue
            task_type = str(task.get("type", "")).lower()
            if task_type != "vzdump":
                continue

            endtime = task.get("endtime")
            status = task.get("status")
            is_active = endtime in (None, "", 0) and status in (None, "")
            if not is_active:
                continue

            raw_starttime = task.get("starttime")
            starttime = int(raw_starttime) if raw_starttime not in (None, "") else None
            raw_vmid = task.get("id")
            active_backups.append(
                BackupTaskInfo(
                    upid=str(task.get("upid", "")),
                    node=str(task.get("node", "")),
                    task_type=task_type,
                    user=str(task.get("user", "")),
                    starttime=starttime,
                    vmid=str(raw_vmid) if raw_vmid not in (None, "") else None,
                    status=None,
                    active=True,
                )
            )

        return sorted(active_backups, key=lambda t: (t.node, t.starttime or 0, t.upid))

    def discover_cluster(self) -> ClusterDiscoveryReport:
        """Run full read-only cluster discovery and construct a pre-upgrade power snapshot."""
        raw_cluster_status = self._get_cluster_status_raw()
        quorum = self._parse_cluster_quorum(raw_cluster_status)
        node_ips = self._extract_node_ips(raw_cluster_status)
        nodes = self.get_nodes(node_ips=node_ips)
        guests = self.get_guests(nodes=nodes)
        ceph = self.get_ceph_health(nodes=nodes)
        active_backups = self.get_active_backups()
        power_snapshot = PreUpgradePowerSnapshot.from_guests(
            cluster_name=quorum.cluster_name,
            guests=guests,
        )
        return ClusterDiscoveryReport(
            quorum=quorum,
            nodes=nodes,
            guests=guests,
            ceph=ceph,
            active_backups=active_backups,
            power_snapshot=power_snapshot,
        )

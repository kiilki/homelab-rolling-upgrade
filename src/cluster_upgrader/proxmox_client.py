"""Strictly read-only (GET-only) Proxmox VE API client for cluster discovery."""

from __future__ import annotations

import re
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
    classify_guest_disposition,
    is_pg_state_clean,
    parse_proxmox_tags,
)

_HOSTPCI_KEY_RE = re.compile(r"^hostpci\d+$")
_USB_KEY_RE = re.compile(r"^usb\d+$")


class ProxmoxClientError(RuntimeError):
    """Raised when a read-only Proxmox API query fails unexpectedly."""


class ReadOnlyProxmoxClient:
    """Read-only wrapper over ``proxmoxer.ProxmoxAPI``.

    Only ``GET`` requests are permitted in this module. State-changing Proxmox
    mutations belong in a separate module with explicit dry-run gating.
    """

    def __init__(self, api: Any) -> None:
        self._api = api

    @classmethod
    def from_settings(cls, settings: ProxmoxSettings) -> ReadOnlyProxmoxClient:
        """Build a live Proxmox API client from validated environment settings."""
        api = ProxmoxAPI(
            settings.host,
            port=settings.port,
            user=settings.user,
            token_name=settings.token_name,
            token_value=settings.token_value.get_secret_value(),
            verify_ssl=settings.verify_ssl,
            timeout=settings.timeout,
        )
        return cls(api=api)

    def _get(self, resource: Any, **params: Any) -> Any:
        """Execute a strictly read-only GET request on a proxmoxer resource."""
        try:
            if params:
                return resource.get(**params)
            return resource.get()
        except Exception as exc:
            raise ProxmoxClientError(f"Proxmox API GET failed: {exc}") from exc

    def get_cluster_quorum(self) -> ClusterQuorumInfo:
        """Discover cluster name, quorum state, and online node counts via GET /cluster/status."""
        raw_items = self._get(self._api.cluster.status)
        if not isinstance(raw_items, list):
            raise ProxmoxClientError("Unexpected /cluster/status payload: expected list")

        cluster_name = "unknown"
        quorate = False
        expected_votes = 0
        online_nodes = 0
        total_nodes = 0

        for item in raw_items:
            if not isinstance(item, dict):
                continue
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

    def _get_node_pve_version(self, node_name: str) -> str | None:
        """Best-effort GET /nodes/{node}/version lookup for an online node."""
        try:
            payload = self._get(self._api.nodes(node_name).version)
        except ProxmoxClientError:
            return None
        if isinstance(payload, dict):
            version = payload.get("version")
            if version:
                return str(version)
        return None

    def get_nodes(self) -> list[NodeInfo]:
        """Discover all Proxmox VE nodes via GET /nodes."""
        raw_nodes = self._get(self._api.nodes)
        if not isinstance(raw_nodes, list):
            raise ProxmoxClientError("Unexpected /nodes payload: expected list")

        nodes: list[NodeInfo] = []
        for item in raw_nodes:
            if not isinstance(item, dict) or not item.get("node"):
                continue
            name = str(item["node"])
            status = str(item.get("status", "unknown"))
            pve_version = self._get_node_pve_version(name) if status.lower() == "online" else None
            nodes.append(
                NodeInfo(
                    name=name,
                    status=status,
                    cpu_usage=float(item.get("cpu", 0.0) or 0.0),
                    maxcpu=int(item.get("maxcpu", 0) or 0),
                    mem_used=int(item.get("mem", 0) or 0),
                    maxmem=int(item.get("maxmem", 0) or 0),
                    uptime=int(item.get("uptime", 0) or 0),
                    pve_version=pve_version,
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

    def get_guests(self, nodes: list[NodeInfo] | None = None) -> list[GuestInfo]:
        """Discover all QEMU VMs and LXC containers and inspect configs for hostpci* & tags."""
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
        quorum = self.get_cluster_quorum()
        nodes = self.get_nodes()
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

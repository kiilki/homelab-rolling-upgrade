"""Proxmox VE mutation operations with explicit dry-run gating.

Strictly separated from the read-only ``proxmox_client.py`` module. Every
state-changing operation accepts ``dry_run: bool = True`` and performs zero
write API calls when ``dry_run`` is enabled.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

from cluster_upgrader.models import GuestInfo, GuestStatus, GuestType, NodeInfo, TaskStatusInfo
from cluster_upgrader.proxmox_client import ProxmoxClientError, ReadOnlyProxmoxClient


class ProxmoxMutationError(RuntimeError):
    """Raised when a Proxmox state-changing API call or task fails."""


def select_migration_target(
    source_node: str,
    nodes: list[NodeInfo],
    *,
    guest: GuestInfo | None = None,
    reserved_mem_by_node: dict[str, int] | None = None,
    excluded_nodes: set[str] | None = None,
) -> NodeInfo:
    """Select the healthiest CPU-compatible online peer node with the most free RAM."""
    reserved = reserved_mem_by_node or {}
    excluded = excluded_nodes or set()
    source_info = next((n for n in nodes if n.name == source_node), None)

    candidates = [
        node
        for node in nodes
        if node.name != source_node and node.is_online and node.name not in excluded
    ]
    if not candidates:
        raise ProxmoxMutationError(
            f"No eligible online peer nodes available to receive migrations from '{source_node}'."
        )

    source_vendor = source_info.cpu_vendor if source_info is not None else None
    if guest is not None and guest.uses_host_cpu and source_vendor is not None:
        compatible = [node for node in candidates if node.cpu_vendor == source_vendor]
        if not compatible:
            raise ProxmoxMutationError(
                f"No CPU-compatible ({source_vendor}) online peer node available to "
                f"live-migrate host-CPU guest {guest.guest_type.value}/{guest.vmid} "
                f"({guest.name}) from '{source_node}'."
            )
        candidates = compatible
    elif source_vendor is not None:
        same_vendor = [node for node in candidates if node.cpu_vendor == source_vendor]
        if same_vendor:
            candidates = same_vendor

    return max(
        candidates,
        key=lambda node: (node.free_mem - reserved.get(node.name, 0), node.name),
    )


class ProxmoxMutator:
    """Executes Proxmox write operations (migrate, shutdown, start, noout, reboot)."""

    def __init__(
        self,
        read_client: ReadOnlyProxmoxClient,
        *,
        sleep_fn: Callable[[float], None] = time.sleep,
        monotonic_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self._read_client = read_client
        self._sleep = sleep_fn
        self._monotonic = monotonic_fn

    @property
    def _api(self) -> Any:
        # Always dereference read_client.api so multi-host failover applies immediately.
        return self._read_client.api

    def wait_for_task(
        self,
        node: str,
        upid: str,
        *,
        timeout_seconds: int = 600,
        poll_interval: float = 5.0,
    ) -> TaskStatusInfo:
        """Poll a Proxmox task UPID until completion and assert exitstatus == OK."""
        deadline = self._monotonic() + timeout_seconds
        while True:
            try:
                status = self._read_client.get_task_status(node, upid)
            except ProxmoxClientError as exc:
                raise ProxmoxMutationError(
                    f"Failed polling Proxmox task {upid} on {node}: {exc}"
                ) from exc

            if status.is_complete:
                if status.succeeded:
                    return status
                log_excerpt = self._get_failed_task_log_excerpt(node, upid)
                suffix = f" | Task log: {log_excerpt}" if log_excerpt else ""
                raise ProxmoxMutationError(
                    f"Proxmox task {upid} on {node} failed with "
                    f"exitstatus={status.exitstatus!r}{suffix}"
                )

            if self._monotonic() >= deadline:
                raise ProxmoxMutationError(
                    f"Timed out after {timeout_seconds}s waiting for Proxmox task {upid} on {node}"
                )
            self._sleep(poll_interval)

    def _get_failed_task_log_excerpt(self, node: str, upid: str) -> str:
        """Best-effort fetch of trailing/error lines from a failed Proxmox task log."""
        try:
            lines = self._read_client.get_task_log(node, upid, limit=50)
        except ProxmoxClientError:
            return ""
        if not lines:
            return ""
        error_lines = [line for line in lines if "ERROR" in line.upper()]
        excerpt = error_lines[-5:] if error_lines else lines[-5:]
        return " ; ".join(excerpt)

    def wait_for_guest_status(
        self,
        node: str,
        guest_type: GuestType,
        vmid: int,
        expected: GuestStatus,
        *,
        timeout_seconds: int = 180,
        poll_interval: float = 3.0,
    ) -> GuestStatus:
        """Poll a guest's power status until it matches ``expected`` or times out."""
        deadline = self._monotonic() + timeout_seconds
        while True:
            try:
                current = self._read_client.get_guest_status(node, guest_type, vmid)
            except ProxmoxClientError as exc:
                raise ProxmoxMutationError(
                    f"Failed checking status of {guest_type.value}/{vmid} on {node}: {exc}"
                ) from exc

            if current == expected:
                return current

            if self._monotonic() >= deadline:
                raise ProxmoxMutationError(
                    f"Timed out after {timeout_seconds}s waiting for "
                    f"{guest_type.value}/{vmid} on {node} to reach '{expected.value}' "
                    f"(last observed: '{current.value}')."
                )
            self._sleep(poll_interval)

    def _get_failed_task_log_excerpt(self, node: str, upid: str) -> str:
        """Best-effort fetch of trailing/error lines from a failed Proxmox task log."""
        try:
            lines = self._read_client.get_task_log(node, upid, limit=50)
        except ProxmoxClientError:
            return ""
        if not lines:
            return ""
        error_lines = [line for line in lines if "ERROR" in line.upper()]
        excerpt = error_lines[-5:] if error_lines else lines[-5:]
        return " ; ".join(excerpt)

    def set_ceph_noout(self, enabled: bool, *, dry_run: bool = True) -> dict[str, Any]:
        """Set or unset Ceph ``noout`` flag via PUT /cluster/ceph/flags/noout."""
        if dry_run:
            return {"flag": "noout", "enabled": enabled, "dry_run": True}

        try:
            self._api.cluster.ceph.flags("noout").put(value=1 if enabled else 0)
        except Exception as exc:
            action = "set" if enabled else "unset"
            raise ProxmoxMutationError(f"Failed to {action} Ceph noout flag: {exc}") from exc

        return {"flag": "noout", "enabled": enabled, "dry_run": False}

    def migrate_qemu_guest(
        self,
        source_node: str,
        vmid: int,
        target_node: str,
        *,
        online: bool = True,
        dry_run: bool = True,
        timeout_seconds: int = 600,
        poll_interval: float = 5.0,
    ) -> str:
        """Live-migrate a QEMU VM to ``target_node`` and wait for completion."""
        if source_node == target_node:
            raise ProxmoxMutationError(
                f"Cannot migrate qemu/{vmid}: source and target node are identical ({source_node})."
            )
        if dry_run:
            return f"DRYRUN:migrate:{source_node}:qemu/{vmid}->{target_node}"

        try:
            upid = self._api.nodes(source_node).qemu(vmid).migrate.post(
                target=target_node,
                online=1 if online else 0,
            )
        except Exception as exc:
            raise ProxmoxMutationError(
                f"Failed starting migration of qemu/{vmid} from {source_node} to {target_node}: {exc}"
            ) from exc

        if not isinstance(upid, str) or not upid:
            raise ProxmoxMutationError(
                f"Unexpected migration UPID for qemu/{vmid} on {source_node}: {upid!r}"
            )

        self.wait_for_task(
            source_node,
            upid,
            timeout_seconds=timeout_seconds,
            poll_interval=poll_interval,
        )
        return upid

    def shutdown_guest(
        self,
        node: str,
        guest_type: GuestType,
        vmid: int,
        *,
        timeout_seconds: int = 180,
        poll_interval: float = 3.0,
        dry_run: bool = True,
    ) -> str:
        """Cleanly shut down a QEMU VM or LXC container (never hard-kills)."""
        if dry_run:
            return f"DRYRUN:shutdown:{node}:{guest_type.value}/{vmid}"

        if self._read_client.get_guest_status(node, guest_type, vmid) == GuestStatus.STOPPED:
            return f"ALREADY_STOPPED:{node}:{guest_type.value}/{vmid}"

        node_api = self._api.nodes(node)
        resource = (
            node_api.qemu(vmid).status.shutdown
            if guest_type == GuestType.QEMU
            else node_api.lxc(vmid).status.shutdown
        )
        try:
            upid = resource.post(timeout=timeout_seconds)
        except Exception as exc:
            raise ProxmoxMutationError(
                f"Failed initiating clean shutdown of {guest_type.value}/{vmid} on {node}: {exc}"
            ) from exc

        if not isinstance(upid, str) or not upid:
            raise ProxmoxMutationError(
                f"Unexpected shutdown UPID for {guest_type.value}/{vmid} on {node}: {upid!r}"
            )

        self.wait_for_task(
            node,
            upid,
            timeout_seconds=timeout_seconds + 30,
            poll_interval=poll_interval,
        )
        self.wait_for_guest_status(
            node,
            guest_type,
            vmid,
            GuestStatus.STOPPED,
            timeout_seconds=timeout_seconds,
            poll_interval=poll_interval,
        )
        return upid

    def start_guest(
        self,
        node: str,
        guest_type: GuestType,
        vmid: int,
        *,
        timeout_seconds: int = 180,
        poll_interval: float = 3.0,
        dry_run: bool = True,
    ) -> str:
        """Start a QEMU VM or LXC container and confirm it reaches running state."""
        if dry_run:
            return f"DRYRUN:start:{node}:{guest_type.value}/{vmid}"

        if self._read_client.get_guest_status(node, guest_type, vmid) == GuestStatus.RUNNING:
            return f"ALREADY_RUNNING:{node}:{guest_type.value}/{vmid}"

        node_api = self._api.nodes(node)
        resource = (
            node_api.qemu(vmid).status.start
            if guest_type == GuestType.QEMU
            else node_api.lxc(vmid).status.start
        )
        try:
            upid = resource.post()
        except Exception as exc:
            raise ProxmoxMutationError(
                f"Failed starting {guest_type.value}/{vmid} on {node}: {exc}"
            ) from exc

        if not isinstance(upid, str) or not upid:
            raise ProxmoxMutationError(
                f"Unexpected start UPID for {guest_type.value}/{vmid} on {node}: {upid!r}"
            )

        self.wait_for_task(
            node,
            upid,
            timeout_seconds=timeout_seconds,
            poll_interval=poll_interval,
        )
        self.wait_for_guest_status(
            node,
            guest_type,
            vmid,
            GuestStatus.RUNNING,
            timeout_seconds=timeout_seconds,
            poll_interval=poll_interval,
        )
        return upid

    def reboot_node(self, node: str, *, dry_run: bool = True) -> dict[str, Any]:
        """Request a clean Proxmox node reboot via POST /nodes/{node}/status."""
        if dry_run:
            return {"node": node, "command": "reboot", "dry_run": True}

        try:
            self._api.nodes(node).status.post(command="reboot")
        except Exception as exc:
            raise ProxmoxMutationError(f"Failed requesting reboot for node '{node}': {exc}") from exc

        return {"node": node, "command": "reboot", "dry_run": False}

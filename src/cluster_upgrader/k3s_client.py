"""K3s / Kubernetes kubectl client for safe drain, readiness polling, and uncordon."""

from __future__ import annotations

import json
import subprocess
import time
from collections.abc import Callable
from typing import Any

from cluster_upgrader.config import K3sSettings
from cluster_upgrader.models import CommandResult, K3sNodeInfo

CommandRunner = Callable[[list[str], int], CommandResult]


class K3sClientError(RuntimeError):
    """Raised when a kubectl query, drain, readiness check, or uncordon fails."""


def default_command_runner(command: list[str], timeout: int) -> CommandResult:
    """Execute a subprocess command without shell expansion."""
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except OSError as exc:
        raise K3sClientError(f"Failed executing command {command[0]!r}: {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise K3sClientError(
            f"Command timed out after {timeout}s: {' '.join(command)}"
        ) from exc

    return CommandResult(
        command=list(command),
        returncode=completed.returncode,
        stdout=completed.stdout,
        stderr=completed.stderr,
        dry_run=False,
    )


def _parse_k3s_node(item: dict[str, Any]) -> K3sNodeInfo:
    metadata = item.get("metadata") or {}
    spec = item.get("spec") or {}
    status = item.get("status") or {}

    name = str(metadata.get("name") or "")
    labels = metadata.get("labels") or {}
    roles = sorted(
        key.removeprefix("node-role.kubernetes.io/")
        for key in labels
        if isinstance(key, str) and key.startswith("node-role.kubernetes.io/")
    )

    ready = False
    for condition in status.get("conditions") or []:
        if isinstance(condition, dict) and condition.get("type") == "Ready":
            ready = str(condition.get("status", "")).lower() == "true"
            break

    internal_ip: str | None = None
    for address in status.get("addresses") or []:
        if isinstance(address, dict) and address.get("type") == "InternalIP":
            internal_ip = str(address.get("address") or "") or None
            break

    node_info = status.get("nodeInfo") or {}
    raw_boot_id = node_info.get("bootID") if isinstance(node_info, dict) else None
    boot_id = str(raw_boot_id).strip() if raw_boot_id else None
    raw_kubelet_ver = node_info.get("kubeletVersion") if isinstance(node_info, dict) else None
    kubelet_version = str(raw_kubelet_ver).strip() if raw_kubelet_ver else None
    raw_arch = node_info.get("architecture") if isinstance(node_info, dict) else None
    architecture = str(raw_arch).strip() if raw_arch else None

    return K3sNodeInfo(
        name=name,
        ready=ready,
        unschedulable=bool(spec.get("unschedulable", False)),
        roles=roles,
        internal_ip=internal_ip,
        boot_id=boot_id,
        kubelet_version=kubelet_version,
        architecture=architecture,
    )


class K3sClient:
    """Deterministic kubectl wrapper enforcing Invariant 6 (drain before move, uncordon after)."""

    def __init__(
        self,
        settings: K3sSettings | None = None,
        *,
        runner: CommandRunner | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        monotonic_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self._settings = settings or K3sSettings()
        self._runner = runner or default_command_runner
        self._sleep = sleep_fn
        self._monotonic = monotonic_fn

    def _base_cmd(self) -> list[str]:
        cmd = [self._settings.kubectl_bin]
        if self._settings.kubeconfig is not None:
            cmd.extend(["--kubeconfig", str(self._settings.kubeconfig)])
        return cmd

    def get_json(self, args: list[str], *, timeout: int = 30) -> dict[str, Any]:
        """Run a strictly read-only ``kubectl get <args> -o json`` query."""
        cmd = [*self._base_cmd(), "get", *args, "-o", "json"]
        result = self._runner(cmd, timeout)
        if result.returncode != 0:
            raise K3sClientError(
                f"kubectl get {' '.join(args)} failed (rc={result.returncode}): "
                f"{result.stderr.strip()}"
            )
        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise K3sClientError(
                f"Failed parsing kubectl get {' '.join(args)} JSON: {exc}"
            ) from exc
        if not isinstance(payload, dict):
            raise K3sClientError(f"Unexpected kubectl get {' '.join(args)} payload: expected object")
        return payload

    def list_nodes(self) -> list[K3sNodeInfo]:
        """Discover live K3s nodes via ``kubectl get nodes -o json``."""
        cmd = [*self._base_cmd(), "get", "nodes", "-o", "json"]
        result = self._runner(cmd, 30)
        if result.returncode != 0:
            raise K3sClientError(
                f"kubectl get nodes failed (rc={result.returncode}): {result.stderr.strip()}"
            )
        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise K3sClientError(f"Failed parsing kubectl nodes JSON: {exc}") from exc

        items = payload.get("items") if isinstance(payload, dict) else None
        if not isinstance(items, list):
            raise K3sClientError("Unexpected kubectl get nodes payload: missing items list")

        nodes = [_parse_k3s_node(item) for item in items if isinstance(item, dict)]
        return sorted(nodes, key=lambda n: n.name)

    def get_node(self, node_name: str) -> K3sNodeInfo:
        """Query a single K3s node's status via ``kubectl get node <name> -o json``."""
        cmd = [*self._base_cmd(), "get", "node", node_name, "-o", "json"]
        result = self._runner(cmd, 30)
        if result.returncode != 0:
            raise K3sClientError(
                f"kubectl get node {node_name!r} failed (rc={result.returncode}): "
                f"{result.stderr.strip()}"
            )
        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise K3sClientError(f"Failed parsing kubectl node JSON for {node_name!r}: {exc}") from exc

        if not isinstance(payload, dict):
            raise K3sClientError(f"Unexpected kubectl get node payload for {node_name!r}")
        return _parse_k3s_node(payload)

    @staticmethod
    def match_guest_to_k3s_node(
        guest_name: str,
        k3s_nodes: list[K3sNodeInfo],
    ) -> K3sNodeInfo | None:
        """Match a Proxmox guest name to a K3s node name case-insensitively."""
        normalized_guest = guest_name.strip().lower()
        if not normalized_guest:
            return None
        guest_short = normalized_guest.split(".", 1)[0]

        for node in k3s_nodes:
            normalized_node = node.name.strip().lower()
            node_short = normalized_node.split(".", 1)[0]
            if normalized_guest == normalized_node or guest_short == node_short:
                return node
        return None

    def drain_node(self, node_name: str, *, dry_run: bool = True) -> CommandResult:
        """Drain a K3s node using the exact flags required by Invariant 6."""
        timeout_s = self._settings.drain_timeout_seconds
        cmd = [
            *self._base_cmd(),
            "drain",
            node_name,
            "--ignore-daemonsets",
            "--delete-emptydir-data",
            f"--timeout={timeout_s}s",
        ]
        if dry_run:
            return CommandResult(command=cmd, returncode=0, dry_run=True)

        result = self._runner(cmd, timeout_s + 30)
        if result.returncode != 0:
            raise K3sClientError(
                f"kubectl drain {node_name!r} failed (rc={result.returncode}): "
                f"{result.stderr.strip()}"
            )
        return result

    def uncordon_node(self, node_name: str, *, dry_run: bool = True) -> CommandResult:
        """Uncordon a K3s node after post-migration/recovery verification passes."""
        cmd = [*self._base_cmd(), "uncordon", node_name]
        if dry_run:
            return CommandResult(command=cmd, returncode=0, dry_run=True)

        result = self._runner(cmd, 60)
        if result.returncode != 0:
            raise K3sClientError(
                f"kubectl uncordon {node_name!r} failed (rc={result.returncode}): "
                f"{result.stderr.strip()}"
            )
        return result

    def wait_node_ready(
        self,
        node_name: str,
        *,
        expected_boot_id: str | None = None,
        expected_version: str | None = None,
        timeout_seconds: int | None = None,
        poll_interval: float = 5.0,
    ) -> K3sNodeInfo:
        """Poll a K3s node until ``Ready == True`` (and optional ``bootID`` / ``kubeletVersion`` match)."""
        effective_timeout = (
            timeout_seconds
            if timeout_seconds is not None
            else self._settings.ready_timeout_seconds
        )
        deadline = self._monotonic() + effective_timeout
        last_error: str | None = None

        while True:
            try:
                info = self.get_node(node_name)
                if not info.ready:
                    last_error = f"node '{node_name}' Ready=False"
                elif expected_boot_id is not None and info.boot_id != expected_boot_id:
                    last_error = (
                        f"node '{node_name}' still reporting stale bootID "
                        f"{info.boot_id!r} (expected {expected_boot_id!r})"
                    )
                elif expected_version is not None and info.kubelet_version != expected_version:
                    last_error = (
                        f"node '{node_name}' still reporting kubeletVersion "
                        f"{info.kubelet_version!r} (expected {expected_version!r})"
                    )
                else:
                    return info
            except K3sClientError as exc:
                last_error = str(exc)

            if self._monotonic() >= deadline:
                raise K3sClientError(
                    f"Timed out after {effective_timeout}s waiting for K3s node "
                    f"{node_name!r} to become Ready ({last_error})."
                )
            self._sleep(poll_interval)

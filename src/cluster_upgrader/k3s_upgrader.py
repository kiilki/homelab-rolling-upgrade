"""Serial K3s Kubernetes version rolling upgrader with SHA256 verification and etcd snapshots."""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, unquote

import requests

from cluster_upgrader.config import VmSshSettings
from cluster_upgrader.k3s_client import K3sClient, K3sClientError
from cluster_upgrader.models import (
    CommandResult,
    FailureDiagnostics,
    GateStatus,
    K3sClusterUpgradeReport,
    K3sNodeInfo,
    K3sNodeUpgradeReport,
    StepStatus,
    UpgradeStatus,
    UpgradeStepRecord,
)
from cluster_upgrader.preflight import evaluate_preflight
from cluster_upgrader.proxmox_client import ProxmoxClientError, ReadOnlyProxmoxClient
from cluster_upgrader.ssh_executor import (
    MajorReleaseJumpError,
    SshCommandRunner,
    SshExecutorError,
    default_ssh_runner,
)

_K3S_VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)\+k3s(\d+)$")
_K3S_CONTROL_PLANE_ROLES = frozenset({"control-plane", "master", "etcd"})
_K3S_CHANNEL_BASE_URL = "https://update.k3s.io/v1-release/channels"
_K3S_RELEASES_BASE_URL = "https://github.com/k3s-io/k3s/releases/download"
_STAGING_BIN_PATH = "/tmp/k3s-upgrade.bin"
_STAGING_SHA_PATH = "/tmp/k3s-upgrade.sha256"

ChannelResolver = Callable[[str], str]


class K3sUpgradeError(RuntimeError):
    """Raised when a K3s version gate, download, checksum, or upgrade step fails."""


def parse_k3s_version(version: str) -> tuple[int, int, int, int]:
    """Parse a K3s release tag like ``v1.36.4+k3s1`` into ``(major, minor, patch, k3s_rev)``."""
    match = _K3S_VERSION_RE.match(version.strip())
    if not match:
        raise K3sUpgradeError(
            f"Unrecognized K3s version format {version!r} (expected e.g. 'v1.36.4+k3s1')."
        )
    return (
        int(match.group(1)),
        int(match.group(2)),
        int(match.group(3)),
        int(match.group(4)),
    )


def normalize_k3s_version(version: str) -> str:
    """Return canonical ``v<major>.<minor>.<patch>+k3s<rev>`` representation."""
    major, minor, patch, rev = parse_k3s_version(version)
    return f"v{major}.{minor}.{patch}+k3s{rev}"


def k3s_channel_for_version(version: str) -> str:
    """Return the K3s minor release channel (e.g. ``v1.36``) for ``version``."""
    major, minor, _, _ = parse_k3s_version(version)
    return f"v{major}.{minor}"


def validate_k3s_version_transition(
    current_version: str,
    target_version: str,
    *,
    allow_minor_jump: bool = False,
) -> None:
    """Enforce Invariant 9 and Kubernetes version-skew rules on a K3s version transition.

    - Same version is allowed (no-op / ``up_to_date``).
    - Downgrades are always rejected.
    - Major jumps (``v1 -> v2``) are always rejected.
    - Minor jumps (``v1.36 -> v1.37``) are blocked by default; when ``allow_minor_jump=True``,
      strictly a single minor step (+1) is permitted.
    """
    cur = parse_k3s_version(current_version)
    tgt = parse_k3s_version(target_version)

    if tgt == cur:
        return
    if tgt < cur:
        raise K3sUpgradeError(
            f"K3s downgrade blocked: {current_version} -> {target_version}."
        )
    if tgt[0] != cur[0]:
        raise MajorReleaseJumpError(
            f"K3s major release jump blocked: {current_version} -> {target_version}."
        )
    minor_diff = tgt[1] - cur[1]
    if minor_diff > 0:
        if not allow_minor_jump:
            raise MajorReleaseJumpError(
                f"K3s minor release jump blocked ({current_version} -> {target_version}). "
                "Automated runs apply patch releases only; pass --allow-minor-jump manually "
                "after reviewing Kubernetes release notes."
            )
        if minor_diff > 1:
            raise MajorReleaseJumpError(
                f"K3s multi-minor skip blocked ({current_version} -> {target_version}): "
                "Kubernetes requires upgrading strictly one minor version at a time."
            )


def resolve_latest_k3s_patch_version(
    channel: str,
    *,
    timeout: int = 15,
) -> str:
    """Resolve the latest K3s release tag for a minor channel (e.g. ``v1.36``)."""
    url = f"{_K3S_CHANNEL_BASE_URL}/{channel}"
    try:
        response = requests.get(
            url,
            headers={"Accept": "application/json"},
            allow_redirects=False,
            timeout=timeout,
        )
    except requests.RequestException as exc:
        raise K3sUpgradeError(
            f"Failed resolving K3s release channel {channel!r} from {url}: {exc}"
        ) from exc

    if response.status_code in (301, 302, 303, 307, 308):
        location = response.headers.get("Location", "").strip()
        if "/tag/" in location:
            raw_tag = unquote(location.rsplit("/tag/", 1)[1].strip("/"))
            return normalize_k3s_version(raw_tag)
        raise K3sUpgradeError(
            f"Unexpected redirect from K3s channel {channel!r}: Location={location!r}"
        )

    if response.status_code == 200:
        try:
            payload = response.json()
        except ValueError as exc:
            raise K3sUpgradeError(
                f"Invalid JSON returned by K3s channel {channel!r}: {exc}"
            ) from exc
        latest = payload.get("latest") if isinstance(payload, dict) else None
        if isinstance(latest, str) and latest.strip():
            return normalize_k3s_version(latest)

    raise K3sUpgradeError(
        f"Could not resolve latest K3s version for channel {channel!r} "
        f"(HTTP {response.status_code})."
    )


def map_uname_arch(uname_m: str) -> tuple[str, str]:
    """Map ``uname -m`` output to ``(k3s_arch, release_asset_name)``."""
    normalized = uname_m.strip().lower()
    if normalized in ("x86_64", "amd64"):
        return ("amd64", "k3s")
    if normalized in ("aarch64", "arm64"):
        return ("arm64", "k3s-arm64")
    raise K3sUpgradeError(f"Unsupported K3s node CPU architecture: {uname_m!r}")


class K3sUpgradeOrchestrator:
    """Serially upgrades K3s nodes (control-plane first, workers second) with SHA256 checks."""

    def __init__(
        self,
        *,
        read_client: ReadOnlyProxmoxClient,
        k3s_client: K3sClient,
        vm_ssh_settings: VmSshSettings | None = None,
        runner: SshCommandRunner | None = None,
        channel_resolver: ChannelResolver | None = None,
        progress_callback: Callable[[str], None] | None = None,
    ) -> None:
        self._read_client = read_client
        self._k3s = k3s_client
        self._ssh_settings = vm_ssh_settings or VmSshSettings()
        self._runner = runner or default_ssh_runner
        self._resolve_channel = channel_resolver or resolve_latest_k3s_patch_version
        self._progress_callback = progress_callback

    def _emit_progress(self, message: str) -> None:
        if self._progress_callback is not None:
            stamp = datetime.now(UTC).strftime("%H:%M:%SZ")
            self._progress_callback(f"[{stamp}] {message}")

    def _resolve_ssh_user(self, node_name: str) -> str:
        overrides = self._ssh_settings.user_overrides
        for key in (node_name, node_name.lower()):
            if key in overrides and overrides[key].strip():
                return overrides[key].strip()
        lower_map = {k.lower(): v.strip() for k, v in overrides.items() if v.strip()}
        if node_name.lower() in lower_map:
            return lower_map[node_name.lower()]
        return self._ssh_settings.user

    def _resolve_ssh_host(self, node: K3sNodeInfo) -> str | None:
        overrides = self._ssh_settings.host_overrides
        for key in (node.name, node.name.lower()):
            if key in overrides and overrides[key].strip():
                return overrides[key].strip()
        lower_map = {k.lower(): v.strip() for k, v in overrides.items() if v.strip()}
        if node.name.lower() in lower_map:
            return lower_map[node.name.lower()]
        return node.internal_ip

    def _build_ssh_command(self, ssh_user: str, ssh_host: str, remote_cmd: str) -> list[str]:
        cmd = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            f"ConnectTimeout={self._ssh_settings.connect_timeout}",
            "-o",
            f"StrictHostKeyChecking={self._ssh_settings.strict_host_key_checking}",
            "-p",
            str(self._ssh_settings.port),
        ]
        if self._ssh_settings.key_path is not None:
            cmd.extend(["-i", str(self._ssh_settings.key_path)])
        cmd.append(f"{ssh_user}@{ssh_host}")
        cmd.append(remote_cmd)
        return cmd

    def _run_node_ssh(
        self,
        ssh_user: str,
        ssh_host: str,
        remote_cmd: str,
        *,
        timeout: int | None = None,
        check: bool = True,
    ) -> CommandResult:
        effective_timeout = timeout or self._ssh_settings.command_timeout
        cmd = self._build_ssh_command(ssh_user, ssh_host, remote_cmd)
        result = self._runner(cmd, effective_timeout)
        if check and result.returncode != 0:
            detail = (result.stderr or result.stdout).strip()
            raise SshExecutorError(
                f"K3s node SSH command failed on {ssh_user}@{ssh_host} "
                f"(rc={result.returncode}): {detail}"
            )
        return result

    def _wrap_privileged(self, ssh_user: str, cmd: str) -> str:
        if ssh_user == "root" or not self._ssh_settings.use_sudo:
            return cmd
        return f"sudo -n {cmd}"

    @staticmethod
    def _is_control_plane(node: K3sNodeInfo) -> bool:
        return bool({r.lower() for r in node.roles} & _K3S_CONTROL_PLANE_ROLES)

    def _sort_k3s_nodes(self, nodes: list[K3sNodeInfo]) -> list[K3sNodeInfo]:
        """Order strictly control-plane FIRST, workers SECOND (Kubernetes skew policy)."""
        return sorted(
            nodes,
            key=lambda n: (0 if self._is_control_plane(n) else 1, n.name),
        )

    def _upgrade_single_node(
        self,
        node: K3sNodeInfo,
        *,
        ssh_user: str,
        ssh_host: str,
        target_version: str,
        dry_run: bool,
        allow_minor_jump: bool,
        skip_etcd_snapshot: bool,
    ) -> K3sNodeUpgradeReport:
        steps: list[UpgradeStepRecord] = []
        service_name: str | None = None
        etcd_snapshot_name: str | None = None
        cordoned_k3s_nodes: list[str] = []
        current_step = "cluster_preflight"

        def record_step(
            step_name: str,
            status: StepStatus,
            message: str,
            details: dict[str, Any] | None = None,
            started_at: datetime | None = None,
        ) -> None:
            now = datetime.now(UTC)
            steps.append(
                UpgradeStepRecord(
                    step=step_name,
                    status=status,
                    started_at=started_at or now,
                    finished_at=now,
                    message=message,
                    details=details or {},
                )
            )
            self._emit_progress(
                f"[k3s/{node.name}@{ssh_host}] [{status.value.upper()}] {step_name}: {message}"
            )

        def fail_and_halt(exc: Exception) -> K3sNodeUpgradeReport:
            record_step(
                current_step,
                StepStatus.FAILED,
                str(exc),
                {"error_type": type(exc).__name__},
            )
            guidance = [
                f"K3s upgrade halted immediately at step '{current_step}' on "
                f"node '{node.name}' ({ssh_host}).",
                "Remaining K3s nodes were NOT touched (no automated rollback attempted).",
            ]
            if etcd_snapshot_name:
                guidance.append(
                    f"Pre-upgrade etcd snapshot saved as '{etcd_snapshot_name}' on {node.name}."
                )
            if cordoned_k3s_nodes:
                guidance.append(
                    f"K3s node remains cordoned for safety: {', '.join(cordoned_k3s_nodes)}. "
                    "Run 'kubectl uncordon <node>' after manual verification."
                )
            diagnostics = FailureDiagnostics(
                failed_step=current_step,
                error_type=type(exc).__name__,
                error_message=str(exc),
                cordoned_k3s_nodes=list(cordoned_k3s_nodes),
                operator_guidance=guidance,
            )
            return K3sNodeUpgradeReport(
                node_name=node.name,
                ssh_host=ssh_host,
                roles=list(node.roles),
                service_name=service_name,
                current_version=node.kubelet_version,
                target_version=target_version,
                etcd_snapshot_name=etcd_snapshot_name,
                dry_run=dry_run,
                status=UpgradeStatus.FAILED,
                steps=steps,
                diagnostics=diagnostics,
            )

        try:
            mode_label = "DRY-RUN" if dry_run else "EXECUTE"
            self._emit_progress(
                f"[k3s/{node.name}@{ssh_host}] Starting K3s upgrade ({mode_label}): "
                f"{node.kubelet_version} -> {target_version}..."
            )

            # 1. Re-verify Proxmox quorum, Ceph HEALTH_OK, and active vzdump backup lock
            step_start = datetime.now(UTC)
            discovery = self._read_client.discover_cluster()
            preflight = evaluate_preflight(discovery)
            blocking_gates = [
                c
                for c in preflight.checks
                if c.name in ("cluster_quorum", "ceph_health", "active_backups")
                and c.status == GateStatus.FAIL
            ]
            if blocking_gates:
                reasons = " | ".join(f"{c.name}: {c.message}" for c in blocking_gates)
                raise K3sUpgradeError(
                    f"Proxmox/Ceph safety gate failed before k3s/{node.name}: {reasons}"
                )
            record_step(
                "cluster_preflight",
                StepStatus.OK,
                "Proxmox quorum, Ceph HEALTH_OK, and active backup lock passed.",
                started_at=step_start,
            )

            # 2. Version transition validation
            current_step = "validate_k3s_version"
            step_start = datetime.now(UTC)
            if not node.kubelet_version:
                raise K3sUpgradeError(
                    f"K3s node '{node.name}' did not report kubeletVersion in kubectl status."
                )
            current_norm = normalize_k3s_version(node.kubelet_version)
            validate_k3s_version_transition(
                current_norm,
                target_version,
                allow_minor_jump=allow_minor_jump,
            )
            if current_norm == target_version:
                record_step(
                    current_step,
                    StepStatus.SKIPPED,
                    f"K3s node '{node.name}' is already running {target_version}.",
                    {"current_version": current_norm, "target_version": target_version},
                    started_at=step_start,
                )
                return K3sNodeUpgradeReport(
                    node_name=node.name,
                    ssh_host=ssh_host,
                    roles=list(node.roles),
                    current_version=current_norm,
                    target_version=target_version,
                    dry_run=dry_run,
                    status=UpgradeStatus.UP_TO_DATE,
                    steps=steps,
                )
            record_step(
                current_step,
                StepStatus.OK,
                f"Validated safe K3s transition {current_norm} -> {target_version}.",
                {"current_version": current_norm, "target_version": target_version},
                started_at=step_start,
            )

            # 3. Inspect K3s node architecture, active systemd service, and sudo readiness
            current_step = "inspect_k3s_node"
            step_start = datetime.now(UTC)
            if ssh_user != "root" and self._ssh_settings.use_sudo:
                sudo_check = self._run_node_ssh(
                    ssh_user, ssh_host, "sudo -n true", timeout=30, check=False
                )
                if sudo_check.returncode != 0:
                    raise K3sUpgradeError(
                        f"Passwordless sudo ('sudo -n true') failed on {ssh_user}@{ssh_host} "
                        f"(k3s/{node.name}). Configure /etc/sudoers.d/cluster-upgrader-k3s."
                    )

            arch_raw = self._run_node_ssh(ssh_user, ssh_host, "uname -m", timeout=30).stdout
            k3s_arch, asset_name = map_uname_arch(arch_raw)

            svc_out = self._run_node_ssh(
                ssh_user,
                ssh_host,
                "systemctl is-active k3s >/dev/null 2>&1 && echo k3s "
                "|| (systemctl is-active k3s-agent >/dev/null 2>&1 && echo k3s-agent || echo unknown)",
                timeout=30,
            ).stdout.strip()
            if svc_out not in ("k3s", "k3s-agent"):
                raise K3sUpgradeError(
                    f"Neither 'k3s' nor 'k3s-agent' systemd service is active on '{node.name}'."
                )
            service_name = svc_out
            record_step(
                current_step,
                StepStatus.OK,
                f"Detected arch={k3s_arch} (asset={asset_name}), active service={service_name}.",
                {"arch": k3s_arch, "asset": asset_name, "service": service_name},
                started_at=step_start,
            )

            # 4. Pre-upgrade etcd snapshot on etcd/control-plane nodes
            current_step = "etcd_snapshot"
            step_start = datetime.now(UTC)
            has_etcd = "etcd" in {r.lower() for r in node.roles}
            if has_etcd and not skip_etcd_snapshot:
                snap_name = f"pre-upgrade-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}"
                snap_cmd = self._wrap_privileged(
                    ssh_user, f"/usr/local/bin/k3s etcd-snapshot save --name {snap_name}"
                )
                if not dry_run:
                    self._run_node_ssh(ssh_user, ssh_host, snap_cmd, timeout=180)
                etcd_snapshot_name = snap_name
                record_step(
                    current_step,
                    StepStatus.DRY_RUN if dry_run else StepStatus.OK,
                    f"{'Planned' if dry_run else 'Saved'} pre-upgrade K3s etcd snapshot "
                    f"'{snap_name}' on '{node.name}'.",
                    {"snapshot_name": snap_name, "command": snap_cmd},
                    started_at=step_start,
                )
            else:
                record_step(
                    current_step,
                    StepStatus.SKIPPED,
                    f"Etcd snapshot not applicable on '{node.name}' (roles={node.roles}).",
                    started_at=step_start,
                )

            # 5. Download release binary & verify official SHA256 checksum BEFORE draining
            current_step = "download_and_verify_binary"
            step_start = datetime.now(UTC)
            tag_encoded = quote(target_version, safe="")
            bin_url = f"{_K3S_RELEASES_BASE_URL}/{tag_encoded}/{asset_name}"
            sha_url = f"{_K3S_RELEASES_BASE_URL}/{tag_encoded}/sha256sum-{k3s_arch}.txt"
            download_cmd = (
                f"rm -f {_STAGING_BIN_PATH} {_STAGING_SHA_PATH} && "
                f"curl -fsSL -o {_STAGING_BIN_PATH} '{bin_url}' && "
                f"curl -fsSL '{sha_url}' "
                f"| awk '$2 == \"{asset_name}\" {{print $1 \"  {_STAGING_BIN_PATH}\"}}' "
                f"> {_STAGING_SHA_PATH} && "
                f"test -s {_STAGING_SHA_PATH} && "
                f"sha256sum -c {_STAGING_SHA_PATH}"
            )
            if not dry_run:
                self._run_node_ssh(ssh_user, ssh_host, download_cmd, timeout=300)
            record_step(
                current_step,
                StepStatus.DRY_RUN if dry_run else StepStatus.OK,
                f"{'Planned' if dry_run else 'Verified'} SHA256-checked K3s binary "
                f"'{asset_name}' ({target_version}).",
                {"binary_url": bin_url, "checksum_url": sha_url},
                started_at=step_start,
            )

            # 6. Drain K3s node, install binary atomically, restart service, verify version, uncordon
            current_step = "drain_upgrade_and_verify"
            step_start = datetime.now(UTC)
            self._emit_progress(f"[k3s/{node.name}@{ssh_host}] Draining K3s node '{node.name}'...")
            self._k3s.drain_node(node.name, dry_run=dry_run)
            if not dry_run:
                cordoned_k3s_nodes.append(node.name)

            install_cmd = self._wrap_privileged(
                ssh_user,
                f"/usr/bin/install -o root -g root -m 0755 {_STAGING_BIN_PATH} /usr/local/bin/k3s",
            )
            restart_cmd = self._wrap_privileged(ssh_user, f"/usr/bin/systemctl restart {service_name}")

            if not dry_run:
                self._run_node_ssh(ssh_user, ssh_host, install_cmd, timeout=60)
                self._run_node_ssh(
                    ssh_user,
                    ssh_host,
                    f"rm -f {_STAGING_BIN_PATH} {_STAGING_SHA_PATH}",
                    timeout=30,
                    check=False,
                )
                self._emit_progress(
                    f"[k3s/{node.name}@{ssh_host}] Restarting {service_name} on '{node.name}'..."
                )
                self._run_node_ssh(ssh_user, ssh_host, restart_cmd, timeout=180)
                self._emit_progress(
                    f"[k3s/{node.name}@{ssh_host}] Waiting for '{node.name}' Ready at {target_version}..."
                )
                self._k3s.wait_node_ready(node.name, expected_version=target_version)

            self._k3s.uncordon_node(node.name, dry_run=dry_run)
            if node.name in cordoned_k3s_nodes:
                cordoned_k3s_nodes.remove(node.name)

            record_step(
                current_step,
                StepStatus.DRY_RUN if dry_run else StepStatus.OK,
                f"{'Planned' if dry_run else 'Completed'} drain, binary swap ({service_name}), "
                f"version verification ({target_version}), and uncordon for '{node.name}'.",
                {
                    "service": service_name,
                    "install_command": install_cmd,
                    "restart_command": restart_cmd,
                    "verified_version": target_version,
                },
                started_at=step_start,
            )

            return K3sNodeUpgradeReport(
                node_name=node.name,
                ssh_host=ssh_host,
                roles=list(node.roles),
                service_name=service_name,
                current_version=current_norm,
                target_version=target_version,
                etcd_snapshot_name=etcd_snapshot_name,
                dry_run=dry_run,
                status=UpgradeStatus.DRY_RUN if dry_run else UpgradeStatus.SUCCEEDED,
                steps=steps,
            )

        except (
            ProxmoxClientError,
            SshExecutorError,
            MajorReleaseJumpError,
            K3sClientError,
            K3sUpgradeError,
        ) as exc:
            return fail_and_halt(exc)

    def upgrade_k3s(
        self,
        *,
        dry_run: bool = True,
        target_version: str | None = None,
        allow_minor_jump: bool = False,
        skip_etcd_snapshot: bool = False,
    ) -> K3sClusterUpgradeReport:
        """Serially upgrade K3s cluster nodes (control-plane first, workers second)."""
        try:
            live_nodes = self._k3s.list_nodes()
        except K3sClientError as exc:
            diag = FailureDiagnostics(
                failed_step="discover_k3s_nodes",
                error_type=type(exc).__name__,
                error_message=str(exc),
                operator_guidance=[
                    "Verify K3s API reachability and K3S_KUBECONFIG in proxmox.env."
                ],
            )
            return K3sClusterUpgradeReport(
                dry_run=dry_run,
                status=UpgradeStatus.FAILED,
                diagnostics=diag,
            )

        if not live_nodes:
            diag = FailureDiagnostics(
                failed_step="discover_k3s_nodes",
                error_type="K3sUpgradeError",
                error_message="No K3s nodes discovered via kubectl.",
                operator_guidance=["Confirm kubectl get nodes returns active K3s cluster nodes."],
            )
            return K3sClusterUpgradeReport(
                dry_run=dry_run,
                status=UpgradeStatus.FAILED,
                diagnostics=diag,
            )

        ordered_nodes = self._sort_k3s_nodes(live_nodes)
        planned_names = [n.name for n in ordered_nodes]

        # Abort before touching anything if any K3s node is NotReady or already cordoned
        unhealthy = [n.name for n in ordered_nodes if not n.ready]
        cordoned = [n.name for n in ordered_nodes if n.unschedulable]
        if unhealthy or cordoned:
            reasons: list[str] = []
            if unhealthy:
                reasons.append(f"NotReady nodes: {unhealthy}")
            if cordoned:
                reasons.append(f"Already cordoned nodes: {cordoned}")
            diag = FailureDiagnostics(
                failed_step="k3s_cluster_health_gate",
                error_type="K3sUpgradeError",
                error_message="K3s cluster pre-upgrade health gate failed: " + "; ".join(reasons),
                cordoned_k3s_nodes=cordoned,
                operator_guidance=[
                    "Ensure all K3s nodes are Ready and uncordoned before upgrading K3s."
                ],
            )
            return K3sClusterUpgradeReport(
                dry_run=dry_run,
                status=UpgradeStatus.FAILED,
                planned_nodes=planned_names,
                diagnostics=diag,
            )

        # Determine current baseline version from control-plane (first node in sorted order)
        baseline_version = ordered_nodes[0].kubelet_version
        if not baseline_version:
            diag = FailureDiagnostics(
                failed_step="resolve_target_version",
                error_type="K3sUpgradeError",
                error_message=f"Node '{ordered_nodes[0].name}' did not report kubeletVersion.",
                operator_guidance=["Verify 'kubectl get nodes -o wide' reports K3s versions."],
            )
            return K3sClusterUpgradeReport(
                dry_run=dry_run,
                status=UpgradeStatus.FAILED,
                planned_nodes=planned_names,
                diagnostics=diag,
            )

        try:
            current_norm = normalize_k3s_version(baseline_version)
            channel = k3s_channel_for_version(current_norm)
            resolved_target = (
                normalize_k3s_version(target_version)
                if target_version
                else self._resolve_channel(channel)
            )
            validate_k3s_version_transition(
                current_norm,
                resolved_target,
                allow_minor_jump=allow_minor_jump,
            )
        except (K3sUpgradeError, MajorReleaseJumpError) as exc:
            diag = FailureDiagnostics(
                failed_step="resolve_target_version",
                error_type=type(exc).__name__,
                error_message=str(exc),
                operator_guidance=[
                    "Only same-minor patch releases are applied automatically. "
                    "Use --target-version with --allow-minor-jump for manual single-minor steps."
                ],
            )
            return K3sClusterUpgradeReport(
                dry_run=dry_run,
                status=UpgradeStatus.FAILED,
                current_version=baseline_version,
                target_version=target_version,
                planned_nodes=planned_names,
                diagnostics=diag,
            )

        node_reports: list[K3sNodeUpgradeReport] = []
        for node in ordered_nodes:
            ssh_user = self._resolve_ssh_user(node.name)
            ssh_host = self._resolve_ssh_host(node)
            if not ssh_host:
                diag = FailureDiagnostics(
                    failed_step="resolve_k3s_ssh_host",
                    error_type="K3sUpgradeError",
                    error_message=f"K3s node '{node.name}' has no InternalIP or VM_SSH_HOST_OVERRIDES entry.",
                    operator_guidance=[
                        f"Configure VM_SSH_HOST_OVERRIDES for '{node.name}' in proxmox.env."
                    ],
                )
                failed = K3sNodeUpgradeReport(
                    node_name=node.name,
                    roles=list(node.roles),
                    current_version=node.kubelet_version,
                    target_version=resolved_target,
                    dry_run=dry_run,
                    status=UpgradeStatus.FAILED,
                    diagnostics=diag,
                )
                node_reports.append(failed)
                return K3sClusterUpgradeReport(
                    dry_run=dry_run,
                    status=UpgradeStatus.FAILED,
                    channel=channel,
                    current_version=current_norm,
                    target_version=resolved_target,
                    planned_nodes=planned_names,
                    k3s_node_reports=node_reports,
                    halted_on_node=node.name,
                    diagnostics=diag,
                )

            report = self._upgrade_single_node(
                node,
                ssh_user=ssh_user,
                ssh_host=ssh_host,
                target_version=resolved_target,
                dry_run=dry_run,
                allow_minor_jump=allow_minor_jump,
                skip_etcd_snapshot=skip_etcd_snapshot,
            )
            node_reports.append(report)

            if report.status == UpgradeStatus.FAILED:
                return K3sClusterUpgradeReport(
                    dry_run=dry_run,
                    status=UpgradeStatus.FAILED,
                    channel=channel,
                    current_version=current_norm,
                    target_version=resolved_target,
                    planned_nodes=planned_names,
                    k3s_node_reports=node_reports,
                    halted_on_node=node.name,
                    diagnostics=report.diagnostics,
                )

        if all(r.status == UpgradeStatus.UP_TO_DATE for r in node_reports):
            final_status = UpgradeStatus.UP_TO_DATE
        elif dry_run:
            final_status = UpgradeStatus.DRY_RUN
        else:
            final_status = UpgradeStatus.SUCCEEDED

        return K3sClusterUpgradeReport(
            dry_run=dry_run,
            status=final_status,
            channel=channel,
            current_version=current_norm,
            target_version=resolved_target,
            planned_nodes=planned_names,
            k3s_node_reports=node_reports,
        )

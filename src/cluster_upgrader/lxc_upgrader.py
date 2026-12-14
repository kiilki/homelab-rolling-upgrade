"""Serial LXC container OS upgrader via ``pct exec`` over existing Proxmox host SSH."""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Literal

from cluster_upgrader.models import (
    FailureDiagnostics,
    GateStatus,
    GuestInfo,
    GuestStatus,
    GuestType,
    LxcContainerUpgradeReport,
    LxcUpgradeClusterReport,
    LxcUpgradePlan,
    StepStatus,
    UpgradeStatus,
    UpgradeStepRecord,
)
from cluster_upgrader.preflight import evaluate_preflight
from cluster_upgrader.proxmox_client import ProxmoxClientError, ReadOnlyProxmoxClient
from cluster_upgrader.ssh_executor import (
    NONINTERACTIVE_APT_UPDATE_CMD,
    NONINTERACTIVE_DIST_UPGRADE_CMD,
    MajorReleaseJumpError,
    SshExecutorError,
    SshHostExecutor,
    extract_major_version,
    parse_apt_policy,
    parse_os_release,
    parse_simulated_dist_upgrade,
)

_APK_UPGRADE_LINE_RE = re.compile(r"^(\S+?)-\d[^\s]*\s+<\s+")
_LXC_OPT_OUT_TAG = "no-auto-upgrade"


class LxcUpgradeError(RuntimeError):
    """Raised when an LXC safety gate, upgrade, or post-restart check fails."""


def parse_apk_upgradable(output: str) -> list[str]:
    """Parse ``apk version -l '<'`` output into sorted unique package names."""
    packages: set[str] = set()
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped or stripped.lower().startswith("installed"):
            continue
        match = _APK_UPGRADE_LINE_RE.match(stripped)
        if match:
            packages.add(match.group(1))
    return sorted(packages)


def detect_lxc_major_release_jump(
    *,
    os_version_id: str | None,
    base_files_installed: str | None,
    base_files_candidate: str | None,
    pbs_installed: str | None,
    pbs_candidate: str | None,
) -> tuple[bool, str | None]:
    """Return ``(True, reason)`` if LXC packages cross a major Debian/Ubuntu or PBS release."""
    bf_inst_major = extract_major_version(base_files_installed) or extract_major_version(
        os_version_id
    )
    bf_cand_major = extract_major_version(base_files_candidate)
    if bf_inst_major is not None and bf_cand_major is not None and bf_cand_major > bf_inst_major:
        return (
            True,
            "Container OS major release jump blocked: "
            f"base-files {base_files_installed or os_version_id} -> {base_files_candidate}",
        )

    pbs_inst_major = extract_major_version(pbs_installed)
    pbs_cand_major = extract_major_version(pbs_candidate)
    if pbs_inst_major is not None and pbs_cand_major is not None and pbs_cand_major > pbs_inst_major:
        return (
            True,
            "Proxmox Backup Server major release jump blocked: "
            f"proxmox-backup-server {pbs_installed} -> {pbs_candidate}",
        )

    return False, None


class LxcUpgradeOrchestrator:
    """Serially upgrades running LXC containers one at a time via ``pct exec``."""

    def __init__(
        self,
        *,
        read_client: ReadOnlyProxmoxClient,
        ssh_executor: SshHostExecutor,
        restart_timeout: int = 180,
        poll_interval: float = 5.0,
        sleep_fn: Callable[[float], None] = time.sleep,
        monotonic_fn: Callable[[], float] = time.monotonic,
        progress_callback: Callable[[str], None] | None = None,
    ) -> None:
        self._read_client = read_client
        self._ssh = ssh_executor
        self._restart_timeout = restart_timeout
        self._poll_interval = poll_interval
        self._sleep = sleep_fn
        self._monotonic = monotonic_fn
        self._progress_callback = progress_callback

    def _emit_progress(self, message: str) -> None:
        if self._progress_callback is not None:
            stamp = datetime.now(UTC).strftime("%H:%M:%SZ")
            self._progress_callback(f"[{stamp}] {message}")

    def _pct_exec(
        self,
        ssh_host: str,
        vmid: int,
        inner_cmd: str,
        *,
        timeout: int | None = None,
        check: bool = True,
    ) -> str:
        """Run a shell command inside LXC ``vmid`` via ``pct exec`` on its Proxmox host."""
        escaped = inner_cmd.replace("'", "'\"'\"'")
        remote_cmd = f"pct exec {vmid} -- sh -c '{escaped}'"
        result = self._ssh.run_remote(ssh_host, remote_cmd, timeout=timeout, check=check)
        return result.stdout

    def _inspect_lxc(
        self,
        guest: GuestInfo,
        ssh_host: str,
        *,
        refresh_cache: bool,
    ) -> LxcUpgradePlan:
        pm_out = self._pct_exec(
            ssh_host,
            guest.vmid,
            "command -v apt-get >/dev/null 2>&1 && echo apt "
            "|| (command -v apk >/dev/null 2>&1 && echo apk || echo unsupported)",
            timeout=30,
        ).strip()
        package_manager: Literal["apt", "apk", "unsupported"]
        if pm_out == "apt":
            package_manager = "apt"
        elif pm_out == "apk":
            package_manager = "apk"
        else:
            package_manager = "unsupported"

        os_release_out = self._pct_exec(
            ssh_host,
            guest.vmid,
            "cat /etc/os-release 2>/dev/null || true",
            timeout=30,
            check=False,
        )
        os_id, os_version_id, os_codename = parse_os_release(os_release_out)

        if package_manager == "unsupported":
            return LxcUpgradePlan(
                vmid=guest.vmid,
                name=guest.name,
                node=guest.node,
                ssh_host=ssh_host,
                os_id=os_id,
                os_version_id=os_version_id,
                os_codename=os_codename,
                package_manager="unsupported",
            )

        if package_manager == "apk":
            if refresh_cache:
                self._pct_exec(ssh_host, guest.vmid, "apk update", timeout=120)
            apk_out = self._pct_exec(
                ssh_host,
                guest.vmid,
                "apk version -l '<'",
                timeout=60,
                check=False,
            )
            upgradable = parse_apk_upgradable(apk_out)
            return LxcUpgradePlan(
                vmid=guest.vmid,
                name=guest.name,
                node=guest.node,
                ssh_host=ssh_host,
                os_id=os_id,
                os_version_id=os_version_id,
                os_codename=os_codename,
                package_manager="apk",
                upgradable_packages=upgradable,
                reboot_required=False,
            )

        # Debian / Ubuntu (apt)
        if refresh_cache:
            self._pct_exec(ssh_host, guest.vmid, NONINTERACTIVE_APT_UPDATE_CMD, timeout=180)

        bf_policy = self._pct_exec(
            ssh_host,
            guest.vmid,
            "apt-cache policy base-files",
            timeout=30,
            check=False,
        )
        bf_installed, bf_candidate = parse_apt_policy(bf_policy)

        pbs_policy = self._pct_exec(
            ssh_host,
            guest.vmid,
            "apt-cache policy proxmox-backup-server",
            timeout=30,
            check=False,
        )
        pbs_installed, pbs_candidate = parse_apt_policy(pbs_policy)

        sim_out = self._pct_exec(
            ssh_host,
            guest.vmid,
            "apt-get -s dist-upgrade",
            timeout=120,
        )
        upgradable = parse_simulated_dist_upgrade(sim_out)

        reboot_flag = self._pct_exec(
            ssh_host,
            guest.vmid,
            "test -f /var/run/reboot-required && echo yes || echo no",
            timeout=30,
        ).strip()
        reboot_required = reboot_flag.lower() == "yes"

        major_jump, major_reason = detect_lxc_major_release_jump(
            os_version_id=os_version_id,
            base_files_installed=bf_installed,
            base_files_candidate=bf_candidate,
            pbs_installed=pbs_installed,
            pbs_candidate=pbs_candidate,
        )

        return LxcUpgradePlan(
            vmid=guest.vmid,
            name=guest.name,
            node=guest.node,
            ssh_host=ssh_host,
            os_id=os_id,
            os_version_id=os_version_id,
            os_codename=os_codename,
            package_manager="apt",
            base_files_installed=bf_installed,
            base_files_candidate=bf_candidate,
            pbs_installed=pbs_installed,
            pbs_candidate=pbs_candidate,
            upgradable_packages=upgradable,
            reboot_required=reboot_required,
            major_jump_detected=major_jump,
            major_jump_reason=major_reason,
        )

    def _wait_lxc_healthy(self, guest: GuestInfo, ssh_host: str) -> None:
        """Verify LXC is ``running`` via Proxmox API and responsive to ``pct exec``."""
        deadline = self._monotonic() + self._restart_timeout
        last_reason = "not yet checked"
        while True:
            try:
                status = self._read_client.get_guest_status(
                    guest.node,
                    GuestType.LXC,
                    guest.vmid,
                )
                if status == GuestStatus.RUNNING:
                    self._pct_exec(ssh_host, guest.vmid, "true", timeout=30)
                    return
                last_reason = f"status={status.value}"
            except (ProxmoxClientError, SshExecutorError) as exc:
                last_reason = str(exc)

            if self._monotonic() >= deadline:
                raise LxcUpgradeError(
                    f"Timed out after {self._restart_timeout}s waiting for "
                    f"lxc/{guest.vmid} ({guest.name}) on {guest.node} to be healthy ({last_reason})."
                )
            self._sleep(self._poll_interval)

    def _upgrade_single_lxc(
        self,
        guest: GuestInfo,
        *,
        ssh_host: str,
        dry_run: bool,
        restart_if_required: bool,
        force_restart: bool,
    ) -> LxcContainerUpgradeReport:
        steps: list[UpgradeStepRecord] = []
        restarted = False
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
                f"[lxc/{guest.vmid} {guest.name}@{guest.node}] "
                f"[{status.value.upper()}] {step_name}: {message}"
            )

        def fail_and_halt(exc: Exception) -> LxcContainerUpgradeReport:
            record_step(
                current_step,
                StepStatus.FAILED,
                str(exc),
                {"error_type": type(exc).__name__},
            )
            diagnostics = FailureDiagnostics(
                failed_step=current_step,
                error_type=type(exc).__name__,
                error_message=str(exc),
                operator_guidance=[
                    f"LXC upgrade halted immediately at step '{current_step}' on "
                    f"lxc/{guest.vmid} ({guest.name} on {guest.node}).",
                    "Remaining LXC containers (including redundant peers) were NOT touched.",
                    f"Inspect the container with 'pct status {guest.vmid}' and "
                    f"'pct enter {guest.vmid}' on {guest.node}.",
                ],
            )
            return LxcContainerUpgradeReport(
                vmid=guest.vmid,
                name=guest.name,
                node=guest.node,
                dry_run=dry_run,
                status=UpgradeStatus.FAILED,
                steps=steps,
                restarted=restarted,
                diagnostics=diagnostics,
            )

        try:
            mode_label = "DRY-RUN" if dry_run else "EXECUTE"
            self._emit_progress(
                f"[lxc/{guest.vmid} {guest.name}@{guest.node}] Starting LXC upgrade ({mode_label})..."
            )

            # 1. Re-verify cluster quorum, Ceph health, and active vzdump backup lock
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
                raise LxcUpgradeError(f"Cluster safety gate failed before lxc/{guest.vmid}: {reasons}")
            record_step(
                "cluster_preflight",
                StepStatus.OK,
                "Cluster quorum, Ceph HEALTH_OK, and active backup lock passed.",
                started_at=step_start,
            )

            # 2. Inspect LXC OS & upgradable packages via pct exec
            current_step = "inspect_lxc_upgrade"
            step_start = datetime.now(UTC)
            plan = self._inspect_lxc(guest, ssh_host, refresh_cache=not dry_run)
            if plan.package_manager == "unsupported":
                record_step(
                    current_step,
                    StepStatus.SKIPPED,
                    f"Unsupported package manager inside lxc/{guest.vmid} (os={plan.os_id}); skipping.",
                    plan.model_dump(),
                    started_at=step_start,
                )
                return LxcContainerUpgradeReport(
                    vmid=guest.vmid,
                    name=guest.name,
                    node=guest.node,
                    dry_run=dry_run,
                    status=UpgradeStatus.SKIPPED,
                    steps=steps,
                )

            if plan.major_jump_detected:
                raise MajorReleaseJumpError(
                    plan.major_jump_reason or f"Major release jump detected in lxc/{guest.vmid}."
                )

            record_step(
                current_step,
                StepStatus.OK,
                (
                    f"Inspected lxc/{guest.vmid} ({plan.os_id or 'linux'}/{plan.package_manager}): "
                    f"{len(plan.upgradable_packages)} upgradable package(s), "
                    f"reboot_required={plan.reboot_required}."
                ),
                plan.model_dump(),
                started_at=step_start,
            )

            if not plan.upgradable_packages and not plan.reboot_required and not force_restart:
                record_step(
                    "lxc_upgrade_complete",
                    StepStatus.SKIPPED,
                    f"lxc/{guest.vmid} ({guest.name}) is already up to date.",
                )
                return LxcContainerUpgradeReport(
                    vmid=guest.vmid,
                    name=guest.name,
                    node=guest.node,
                    dry_run=dry_run,
                    status=UpgradeStatus.UP_TO_DATE,
                    steps=steps,
                )

            # 3. Execute non-interactive package upgrade via pct exec
            current_step = "lxc_package_upgrade"
            step_start = datetime.now(UTC)
            if plan.upgradable_packages:
                upgrade_inner = (
                    NONINTERACTIVE_DIST_UPGRADE_CMD
                    if plan.package_manager == "apt"
                    else "apk upgrade --no-interactive"
                )
                if not dry_run:
                    self._pct_exec(ssh_host, guest.vmid, upgrade_inner)
                record_step(
                    current_step,
                    StepStatus.DRY_RUN if dry_run else StepStatus.OK,
                    (
                        f"{'Planned' if dry_run else 'Completed'} non-interactive "
                        f"{plan.package_manager} upgrade for lxc/{guest.vmid} "
                        f"({len(plan.upgradable_packages)} package(s))."
                    ),
                    {
                        "package_manager": plan.package_manager,
                        "packages": plan.upgradable_packages,
                        "command": upgrade_inner,
                    },
                    started_at=step_start,
                )
            else:
                record_step(
                    current_step,
                    StepStatus.SKIPPED,
                    f"No packages to upgrade in lxc/{guest.vmid}; checking restart state.",
                    started_at=step_start,
                )

            # 4. Restart container only if required (or forced) + post-upgrade health check
            current_step = "lxc_restart_and_verify"
            step_start = datetime.now(UTC)
            needs_restart = (restart_if_required and plan.reboot_required) or force_restart
            if not dry_run and not needs_restart and restart_if_required and plan.package_manager == "apt":
                post_flag = self._pct_exec(
                    ssh_host,
                    guest.vmid,
                    "test -f /var/run/reboot-required && echo yes || echo no",
                    timeout=30,
                ).strip()
                needs_restart = post_flag.lower() == "yes"

            if needs_restart:
                if not dry_run:
                    self._ssh.run_remote(ssh_host, f"pct reboot {guest.vmid}", timeout=180)
                    self._wait_lxc_healthy(guest, ssh_host)
                restarted = True
                record_step(
                    current_step,
                    StepStatus.DRY_RUN if dry_run else StepStatus.OK,
                    f"{'Planned' if dry_run else 'Completed'} clean restart and health check "
                    f"for lxc/{guest.vmid} ({guest.name}).",
                    {"restarted": True},
                    started_at=step_start,
                )
            else:
                if not dry_run:
                    self._wait_lxc_healthy(guest, ssh_host)
                record_step(
                    current_step,
                    StepStatus.DRY_RUN if dry_run else StepStatus.OK,
                    f"{'Would verify' if dry_run else 'Verified'} lxc/{guest.vmid} ({guest.name}) "
                    "is running and responsive (no restart required).",
                    {"restarted": False},
                    started_at=step_start,
                )

            return LxcContainerUpgradeReport(
                vmid=guest.vmid,
                name=guest.name,
                node=guest.node,
                dry_run=dry_run,
                status=UpgradeStatus.DRY_RUN if dry_run else UpgradeStatus.SUCCEEDED,
                steps=steps,
                restarted=restarted,
            )

        except (
            ProxmoxClientError,
            SshExecutorError,
            MajorReleaseJumpError,
            LxcUpgradeError,
        ) as exc:
            return fail_and_halt(exc)

    def upgrade_lxcs(
        self,
        *,
        dry_run: bool = True,
        vmids: list[int] | None = None,
        skip_vmids: list[int] | None = None,
        restart_if_required: bool = True,
        force_restart: bool = False,
    ) -> LxcUpgradeClusterReport:
        """Upgrade running LXC containers strictly serially, halting on any error."""
        discovery = self._read_client.discover_cluster()
        nodes_by_name = {n.name: n for n in discovery.nodes}
        all_lxcs = [g for g in discovery.guests if g.guest_type == GuestType.LXC]
        lxcs_by_vmid = {g.vmid: g for g in all_lxcs}
        skip_set = set(skip_vmids or [])

        skipped_stopped_vmids = sorted(
            g.vmid
            for g in all_lxcs
            if g.is_template or g.status != GuestStatus.RUNNING
        )

        if vmids is not None:
            unknown = [vid for vid in vmids if vid not in lxcs_by_vmid]
            if unknown:
                diag = FailureDiagnostics(
                    failed_step="plan_lxc_order",
                    error_type="ValueError",
                    error_message=f"Requested LXC VMID(s) not found: {unknown}",
                    operator_guidance=[
                        f"Discovered LXC VMIDs: {sorted(lxcs_by_vmid.keys())}."
                    ],
                )
                return LxcUpgradeClusterReport(
                    dry_run=dry_run,
                    status=UpgradeStatus.FAILED,
                    planned_vmids=[],
                    skipped_stopped_vmids=skipped_stopped_vmids,
                    diagnostics=diag,
                )
            ordered_candidates = [lxcs_by_vmid[vid] for vid in vmids if vid not in skip_set]
        else:
            # Sort by (node, vmid) so redundant pairs on different nodes run serially
            ordered_candidates = [
                g
                for g in sorted(all_lxcs, key=lambda item: (item.node, item.vmid))
                if not g.is_template
                and g.status == GuestStatus.RUNNING
                and g.vmid not in skip_set
            ]

        planned_vmids = [g.vmid for g in ordered_candidates]
        container_reports: list[LxcContainerUpgradeReport] = []

        for guest in ordered_candidates:
            # Never start or touch stopped containers or templates (Invariant 5)
            if guest.is_template or guest.status != GuestStatus.RUNNING:
                container_reports.append(
                    LxcContainerUpgradeReport(
                        vmid=guest.vmid,
                        name=guest.name,
                        node=guest.node,
                        dry_run=dry_run,
                        status=UpgradeStatus.SKIPPED,
                        steps=[
                            UpgradeStepRecord(
                                step="power_state_guard",
                                status=StepStatus.SKIPPED,
                                message=(
                                    f"Skipping lxc/{guest.vmid} ({guest.name}): "
                                    f"status={guest.status.value}, template={guest.is_template}."
                                ),
                            )
                        ],
                    )
                )
                continue

            if _LXC_OPT_OUT_TAG in {t.lower() for t in guest.tags}:
                container_reports.append(
                    LxcContainerUpgradeReport(
                        vmid=guest.vmid,
                        name=guest.name,
                        node=guest.node,
                        dry_run=dry_run,
                        status=UpgradeStatus.SKIPPED,
                        steps=[
                            UpgradeStepRecord(
                                step="opt_out_tag",
                                status=StepStatus.SKIPPED,
                                message=(
                                    f"Skipping lxc/{guest.vmid} ({guest.name}): "
                                    f"tagged '{_LXC_OPT_OUT_TAG}'."
                                ),
                            )
                        ],
                    )
                )
                continue

            node_info = nodes_by_name.get(guest.node)
            if node_info is None or not node_info.is_online:
                diag = FailureDiagnostics(
                    failed_step="resolve_lxc_host",
                    error_type="LxcUpgradeError",
                    error_message=f"Host node '{guest.node}' for lxc/{guest.vmid} is offline.",
                    operator_guidance=[
                        f"Verify Proxmox node '{guest.node}' is online before retrying."
                    ],
                )
                failed_report = LxcContainerUpgradeReport(
                    vmid=guest.vmid,
                    name=guest.name,
                    node=guest.node,
                    dry_run=dry_run,
                    status=UpgradeStatus.FAILED,
                    diagnostics=diag,
                )
                container_reports.append(failed_report)
                return LxcUpgradeClusterReport(
                    dry_run=dry_run,
                    status=UpgradeStatus.FAILED,
                    planned_vmids=planned_vmids,
                    container_reports=container_reports,
                    skipped_stopped_vmids=skipped_stopped_vmids,
                    halted_on_vmid=guest.vmid,
                    diagnostics=diag,
                )

            ssh_host = self._ssh.resolve_ssh_host(node_info)
            report = self._upgrade_single_lxc(
                guest,
                ssh_host=ssh_host,
                dry_run=dry_run,
                restart_if_required=restart_if_required,
                force_restart=force_restart,
            )
            container_reports.append(report)

            if report.status == UpgradeStatus.FAILED:
                return LxcUpgradeClusterReport(
                    dry_run=dry_run,
                    status=UpgradeStatus.FAILED,
                    planned_vmids=planned_vmids,
                    container_reports=container_reports,
                    skipped_stopped_vmids=skipped_stopped_vmids,
                    halted_on_vmid=guest.vmid,
                    diagnostics=report.diagnostics,
                )

        if not container_reports or all(r.status == UpgradeStatus.SKIPPED for r in container_reports):
            final_status = UpgradeStatus.SKIPPED
        elif all(
            r.status in (UpgradeStatus.UP_TO_DATE, UpgradeStatus.SKIPPED)
            for r in container_reports
        ):
            final_status = UpgradeStatus.UP_TO_DATE
        elif dry_run:
            final_status = UpgradeStatus.DRY_RUN
        else:
            final_status = UpgradeStatus.SUCCEEDED

        return LxcUpgradeClusterReport(
            dry_run=dry_run,
            status=final_status,
            planned_vmids=planned_vmids,
            container_reports=container_reports,
            skipped_stopped_vmids=skipped_stopped_vmids,
        )

"""Serial Linux VM guest OS upgrader with dynamic IP discovery, K3s drain, and GPU checks."""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Literal

from cluster_upgrader.config import VmSshSettings
from cluster_upgrader.k3s_client import K3sClient, K3sClientError
from cluster_upgrader.models import (
    CommandResult,
    FailureDiagnostics,
    GateStatus,
    GuestInfo,
    GuestStatus,
    GuestType,
    K3sNodeInfo,
    StepStatus,
    UpgradeStatus,
    UpgradeStepRecord,
    VmGuestUpgradeReport,
    VmUpgradeClusterReport,
    VmUpgradePlan,
)
from cluster_upgrader.preflight import evaluate_preflight
from cluster_upgrader.proxmox_client import ProxmoxClientError, ReadOnlyProxmoxClient
from cluster_upgrader.ssh_executor import (
    NONINTERACTIVE_APT_UPDATE_CMD,
    NONINTERACTIVE_DIST_UPGRADE_CMD,
    MajorReleaseJumpError,
    SshCommandRunner,
    SshExecutorError,
    default_ssh_runner,
    extract_major_version,
    parse_apt_policy,
    parse_os_release,
    parse_simulated_dist_upgrade,
)

_VM_OPT_OUT_TAGS = frozenset({"no-auto-upgrade", "appliance"})
_K3S_CONTROL_PLANE_ROLES = frozenset({"control-plane", "master", "etcd"})
_KERNEL_PKG_PREFIXES = ("linux-image-", "linux-headers-", "proxmox-kernel-", "pve-kernel-")


class VmUpgradeError(RuntimeError):
    """Raised when a VM safety gate, upgrade, reboot, or post-upgrade health check fails."""


def detect_vm_major_release_jump(
    *,
    os_id: str | None,
    os_version_id: str | None,
    base_files_installed: str | None,
    base_files_candidate: str | None,
) -> tuple[bool, str | None]:
    """Return ``(True, reason)`` if ``base-files`` crosses a major Debian/Ubuntu release.

    Compares installed vs. candidate ``base-files`` major versions directly (so Ubuntu
    point releases like ``13ubuntu10.1 -> 13ubuntu10.2`` pass while ``13ubuntu* -> 14ubuntu*``
    and Debian ``12.x -> 13.0`` / ``13.x -> 14.0`` are blocked).
    """
    bf_inst_major = extract_major_version(base_files_installed)
    if bf_inst_major is None and (os_id or "").strip().lower() == "debian":
        bf_inst_major = extract_major_version(os_version_id)
    bf_cand_major = extract_major_version(base_files_candidate)

    if bf_inst_major is not None and bf_cand_major is not None and bf_cand_major > bf_inst_major:
        return (
            True,
            "VM OS major release jump blocked: "
            f"base-files {base_files_installed or os_version_id} -> {base_files_candidate}",
        )
    return False, None


class VmUpgradeOrchestrator:
    """Serially upgrades Linux QEMU VM guest OSes with K3s drain and GPU verification."""

    def __init__(
        self,
        *,
        read_client: ReadOnlyProxmoxClient,
        vm_ssh_settings: VmSshSettings | None = None,
        k3s_client: K3sClient | None = None,
        runner: SshCommandRunner | None = None,
        reboot_timeout: int = 300,
        service_timeout: int = 60,
        poll_interval: float = 5.0,
        sleep_fn: Callable[[float], None] = time.sleep,
        monotonic_fn: Callable[[], float] = time.monotonic,
        progress_callback: Callable[[str], None] | None = None,
    ) -> None:
        self._read_client = read_client
        self._ssh_settings = vm_ssh_settings or VmSshSettings()
        self._k3s = k3s_client
        self._runner = runner or default_ssh_runner
        self._reboot_timeout = reboot_timeout
        self._service_timeout = service_timeout
        self._poll_interval = poll_interval
        self._sleep = sleep_fn
        self._monotonic = monotonic_fn
        self._progress_callback = progress_callback

    def _emit_progress(self, message: str) -> None:
        if self._progress_callback is not None:
            stamp = datetime.now(UTC).strftime("%H:%M:%SZ")
            self._progress_callback(f"[{stamp}] {message}")

    def _resolve_ssh_user(self, guest: GuestInfo) -> str:
        overrides = self._ssh_settings.user_overrides
        for key in (guest.name, guest.name.lower(), str(guest.vmid)):
            if key in overrides and overrides[key].strip():
                return overrides[key].strip()
        lower_map = {k.lower(): v.strip() for k, v in overrides.items() if v.strip()}
        if guest.name.lower() in lower_map:
            return lower_map[guest.name.lower()]
        return self._ssh_settings.user

    def _resolve_ssh_host(
        self,
        guest: GuestInfo,
        k3s_nodes_by_lower: dict[str, K3sNodeInfo],
    ) -> str | None:
        overrides = self._ssh_settings.host_overrides
        for key in (guest.name, guest.name.lower(), str(guest.vmid)):
            if key in overrides and overrides[key].strip():
                return overrides[key].strip()
        lower_map = {k.lower(): v.strip() for k, v in overrides.items() if v.strip()}
        if guest.name.lower() in lower_map:
            return lower_map[guest.name.lower()]

        k3s_node = k3s_nodes_by_lower.get(guest.name.lower())
        if k3s_node is not None and k3s_node.internal_ip:
            return k3s_node.internal_ip

        return self._read_client.get_guest_agent_ipv4(guest.node, guest.vmid)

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

    def _run_vm_ssh(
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
                f"VM SSH command failed on {ssh_user}@{ssh_host} (rc={result.returncode}): {detail}"
            )
        return result

    def _wrap_privileged(self, ssh_user: str, cmd: str) -> str:
        """Prefix privileged commands with non-interactive ``sudo -n`` for non-root users."""
        if ssh_user == "root" or not self._ssh_settings.use_sudo:
            return cmd
        if "=" in cmd.split(" ", 1)[0]:
            return f"sudo -n env {cmd}"
        return f"sudo -n {cmd}"

    def _discover_k3s_nodes(self) -> dict[str, K3sNodeInfo]:
        if self._k3s is None:
            return {}
        try:
            nodes = self._k3s.list_nodes()
        except K3sClientError:
            return {}
        return {node.name.lower(): node for node in nodes}

    def _sort_candidates(
        self,
        candidates: list[GuestInfo],
        k3s_nodes_by_lower: dict[str, K3sNodeInfo],
    ) -> list[GuestInfo]:
        """Order VMs serially: K3s workers -> K3s control-plane -> standard VMs -> GPU VMs last."""

        def _sort_key(guest: GuestInfo) -> tuple[int, str, int]:
            k3s_node = k3s_nodes_by_lower.get(guest.name.lower())
            if guest.has_hostpci:
                priority = 3
            elif k3s_node is not None:
                roles = {r.lower() for r in k3s_node.roles}
                priority = 1 if roles & _K3S_CONTROL_PLANE_ROLES else 0
            else:
                priority = 2
            return (priority, guest.node, guest.vmid)

        return sorted(candidates, key=_sort_key)

    def _inspect_vm(
        self,
        guest: GuestInfo,
        *,
        ssh_user: str,
        ssh_host: str,
        k3s_node_name: str | None,
        refresh_cache: bool,
    ) -> VmUpgradePlan:
        pm_out = self._run_vm_ssh(
            ssh_user,
            ssh_host,
            "command -v apt-get >/dev/null 2>&1 && echo apt || echo unsupported",
            timeout=30,
        ).stdout.strip()
        package_manager: Literal["apt", "unsupported"] = "apt" if pm_out == "apt" else "unsupported"

        os_release_out = self._run_vm_ssh(
            ssh_user,
            ssh_host,
            "cat /etc/os-release 2>/dev/null || true",
            timeout=30,
            check=False,
        ).stdout
        os_id, os_version_id, os_codename = parse_os_release(os_release_out)

        if package_manager == "unsupported":
            return VmUpgradePlan(
                vmid=guest.vmid,
                name=guest.name,
                node=guest.node,
                ssh_host=ssh_host,
                ssh_user=ssh_user,
                os_id=os_id,
                os_version_id=os_version_id,
                os_codename=os_codename,
                package_manager="unsupported",
                has_gpu_passthrough=guest.has_hostpci,
                k3s_node_name=k3s_node_name,
            )

        if ssh_user != "root" and self._ssh_settings.use_sudo:
            sudo_check = self._run_vm_ssh(
                ssh_user,
                ssh_host,
                "sudo -n true",
                timeout=30,
                check=False,
            )
            if sudo_check.returncode != 0:
                raise VmUpgradeError(
                    f"Passwordless sudo ('sudo -n true') failed for {ssh_user}@{ssh_host} "
                    f"(vm/{guest.vmid} {guest.name}). Configure a NOPASSWD sudoers rule or "
                    "use root SSH access."
                )

        if refresh_cache:
            self._run_vm_ssh(
                ssh_user,
                ssh_host,
                self._wrap_privileged(ssh_user, NONINTERACTIVE_APT_UPDATE_CMD),
                timeout=180,
            )

        bf_policy = self._run_vm_ssh(
            ssh_user,
            ssh_host,
            "apt-cache policy base-files",
            timeout=30,
            check=False,
        ).stdout
        bf_installed, bf_candidate = parse_apt_policy(bf_policy)

        sim_out = self._run_vm_ssh(
            ssh_user,
            ssh_host,
            "apt-get -s dist-upgrade",
            timeout=120,
        ).stdout
        upgradable = parse_simulated_dist_upgrade(sim_out)

        running_kernel = self._run_vm_ssh(
            ssh_user,
            ssh_host,
            "uname -r",
            timeout=30,
            check=False,
        ).stdout.strip() or None

        latest_kernel = self._run_vm_ssh(
            ssh_user,
            ssh_host,
            "ls -1 /boot/vmlinuz-* 2>/dev/null | sed 's|.*/vmlinuz-||' | sort -V | tail -n 1",
            timeout=30,
            check=False,
        ).stdout.strip() or None

        reboot_flag = self._run_vm_ssh(
            ssh_user,
            ssh_host,
            "test -f /var/run/reboot-required && echo yes || echo no",
            timeout=30,
        ).stdout.strip()

        kernel_pkg_pending = any(pkg.startswith(_KERNEL_PKG_PREFIXES) for pkg in upgradable)
        kernel_mismatch = bool(
            running_kernel and latest_kernel and running_kernel != latest_kernel
        )
        reboot_required = (
            reboot_flag.lower() == "yes" or kernel_mismatch or kernel_pkg_pending
        )

        major_jump, major_reason = detect_vm_major_release_jump(
            os_id=os_id,
            os_version_id=os_version_id,
            base_files_installed=bf_installed,
            base_files_candidate=bf_candidate,
        )

        return VmUpgradePlan(
            vmid=guest.vmid,
            name=guest.name,
            node=guest.node,
            ssh_host=ssh_host,
            ssh_user=ssh_user,
            os_id=os_id,
            os_version_id=os_version_id,
            os_codename=os_codename,
            package_manager="apt",
            base_files_installed=bf_installed,
            base_files_candidate=bf_candidate,
            upgradable_packages=upgradable,
            running_kernel=running_kernel,
            latest_installed_kernel=latest_kernel,
            reboot_required=reboot_required,
            has_gpu_passthrough=guest.has_hostpci,
            k3s_node_name=k3s_node_name,
            major_jump_detected=major_jump,
            major_jump_reason=major_reason,
        )

    def _check_post_upgrade_reboot_needed(
        self,
        ssh_user: str,
        ssh_host: str,
        previous_running_kernel: str | None,
    ) -> bool:
        reboot_flag = self._run_vm_ssh(
            ssh_user,
            ssh_host,
            "test -f /var/run/reboot-required && echo yes || echo no",
            timeout=30,
        ).stdout.strip()
        if reboot_flag.lower() == "yes":
            return True
        latest_kernel = self._run_vm_ssh(
            ssh_user,
            ssh_host,
            "ls -1 /boot/vmlinuz-* 2>/dev/null | sed 's|.*/vmlinuz-||' | sort -V | tail -n 1",
            timeout=30,
            check=False,
        ).stdout.strip() or None
        return bool(
            previous_running_kernel and latest_kernel and latest_kernel != previous_running_kernel
        )

    def _wait_for_vm_reboot_recovery(
        self,
        ssh_user: str,
        ssh_host: str,
        previous_boot_id: str,
    ) -> str:
        deadline = self._monotonic() + self._reboot_timeout
        last_error = "not yet checked"
        while True:
            result = self._run_vm_ssh(
                ssh_user,
                ssh_host,
                "cat /proc/sys/kernel/random/boot_id",
                timeout=30,
                check=False,
            )
            if result.returncode == 0:
                current_boot_id = result.stdout.strip()
                if current_boot_id and current_boot_id != previous_boot_id:
                    return current_boot_id
                last_error = "VM still reporting pre-reboot boot_id"
            else:
                last_error = (result.stderr or result.stdout or f"rc={result.returncode}").strip()

            if self._monotonic() >= deadline:
                raise VmUpgradeError(
                    f"Timed out after {self._reboot_timeout}s waiting for {ssh_user}@{ssh_host} "
                    f"to recover with a new boot_id ({last_error})."
                )
            self._sleep(self._poll_interval)

    def _verify_gpu_and_services(
        self,
        guest: GuestInfo,
        *,
        ssh_user: str,
        ssh_host: str,
    ) -> tuple[bool | None, bool | None, dict[str, Any]]:
        gpu_verified: bool | None = None
        ollama_verified: bool | None = None
        details: dict[str, Any] = {}

        if guest.has_hostpci:
            has_nvidia_smi = (
                self._run_vm_ssh(
                    ssh_user,
                    ssh_host,
                    "command -v nvidia-smi >/dev/null 2>&1 && echo yes || echo no",
                    timeout=30,
                ).stdout.strip()
                == "yes"
            )
            if has_nvidia_smi:
                smi_res = self._run_vm_ssh(
                    ssh_user,
                    ssh_host,
                    "nvidia-smi --query-gpu=name --format=csv,noheader",
                    timeout=30,
                    check=False,
                )
                if smi_res.returncode != 0 or not smi_res.stdout.strip():
                    err = (smi_res.stderr or smi_res.stdout).strip()
                    raise VmUpgradeError(
                        f"NVIDIA GPU verification failed on vm/{guest.vmid} ({guest.name}): "
                        f"nvidia-smi failed ({err}). Check nvidia-dkms / Secure Boot MOK enrollment."
                    )
                uvm_res = self._run_vm_ssh(
                    ssh_user,
                    ssh_host,
                    "lsmod | grep -q '^nvidia_uvm'",
                    timeout=30,
                    check=False,
                )
                if uvm_res.returncode != 0:
                    raise VmUpgradeError(
                        f"NVIDIA CUDA module 'nvidia_uvm' is not loaded on vm/{guest.vmid} "
                        f"({guest.name}) after upgrade. Run 'sudo modprobe nvidia_uvm' and "
                        "verify DKMS built modules for the active kernel."
                    )
                gpu_verified = True
                details["gpu_name"] = smi_res.stdout.strip().splitlines()[0]

        ollama_enabled = (
            self._run_vm_ssh(
                ssh_user,
                ssh_host,
                "systemctl is-enabled ollama >/dev/null 2>&1 && echo yes || echo no",
                timeout=30,
                check=False,
            ).stdout.strip()
            == "yes"
        )
        if ollama_enabled:
            deadline = self._monotonic() + self._service_timeout
            while True:
                active_res = self._run_vm_ssh(
                    ssh_user,
                    ssh_host,
                    "systemctl is-active ollama",
                    timeout=30,
                    check=False,
                )
                if active_res.returncode == 0 and active_res.stdout.strip() == "active":
                    ollama_verified = True
                    details["ollama_service"] = "active"
                    break
                if self._monotonic() >= deadline:
                    state = (active_res.stdout or active_res.stderr).strip() or "inactive"
                    raise VmUpgradeError(
                        f"Timed out after {self._service_timeout}s waiting for ollama.service "
                        f"to become active on vm/{guest.vmid} ({guest.name}) (state={state})."
                    )
                self._sleep(self._poll_interval)

        return gpu_verified, ollama_verified, details

    def _upgrade_single_vm(
        self,
        guest: GuestInfo,
        *,
        ssh_user: str,
        ssh_host: str,
        k3s_node_name: str | None,
        dry_run: bool,
        reboot_if_required: bool,
        force_reboot: bool,
    ) -> VmGuestUpgradeReport:
        steps: list[UpgradeStepRecord] = []
        rebooted = False
        gpu_verified: bool | None = None
        ollama_verified: bool | None = None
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
                f"[vm/{guest.vmid} {guest.name}@{ssh_host}] "
                f"[{status.value.upper()}] {step_name}: {message}"
            )

        def fail_and_halt(exc: Exception) -> VmGuestUpgradeReport:
            record_step(
                current_step,
                StepStatus.FAILED,
                str(exc),
                {"error_type": type(exc).__name__},
            )
            guidance = [
                f"VM upgrade halted immediately at step '{current_step}' on "
                f"vm/{guest.vmid} ({guest.name} at {ssh_host}).",
                "Remaining VMs were NOT touched (no automated rollback attempted).",
            ]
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
            return VmGuestUpgradeReport(
                vmid=guest.vmid,
                name=guest.name,
                node=guest.node,
                ssh_host=ssh_host,
                dry_run=dry_run,
                status=UpgradeStatus.FAILED,
                steps=steps,
                rebooted=rebooted,
                k3s_node_name=k3s_node_name,
                gpu_verified=gpu_verified,
                ollama_verified=ollama_verified,
                diagnostics=diagnostics,
            )

        try:
            mode_label = "DRY-RUN" if dry_run else "EXECUTE"
            self._emit_progress(
                f"[vm/{guest.vmid} {guest.name}@{ssh_host}] Starting VM OS upgrade ({mode_label})..."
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
                raise VmUpgradeError(
                    f"Cluster safety gate failed before vm/{guest.vmid}: {reasons}"
                )
            record_step(
                "cluster_preflight",
                StepStatus.OK,
                "Cluster quorum, Ceph HEALTH_OK, and active backup lock passed.",
                started_at=step_start,
            )

            # 2. Inspect VM OS, sudo readiness, and upgradable packages
            current_step = "inspect_vm_upgrade"
            step_start = datetime.now(UTC)
            plan = self._inspect_vm(
                guest,
                ssh_user=ssh_user,
                ssh_host=ssh_host,
                k3s_node_name=k3s_node_name,
                refresh_cache=not dry_run,
            )
            if plan.package_manager == "unsupported":
                record_step(
                    current_step,
                    StepStatus.SKIPPED,
                    f"Unsupported OS/package manager on vm/{guest.vmid} (os={plan.os_id}); skipping.",
                    plan.model_dump(),
                    started_at=step_start,
                )
                return VmGuestUpgradeReport(
                    vmid=guest.vmid,
                    name=guest.name,
                    node=guest.node,
                    ssh_host=ssh_host,
                    dry_run=dry_run,
                    status=UpgradeStatus.SKIPPED,
                    steps=steps,
                    k3s_node_name=k3s_node_name,
                )

            if plan.major_jump_detected:
                raise MajorReleaseJumpError(
                    plan.major_jump_reason or f"Major release jump detected on vm/{guest.vmid}."
                )

            record_step(
                current_step,
                StepStatus.OK,
                (
                    f"Inspected vm/{guest.vmid} ({plan.os_id or 'linux'}/{plan.package_manager}): "
                    f"{len(plan.upgradable_packages)} upgradable package(s), "
                    f"reboot_required={plan.reboot_required}."
                ),
                plan.model_dump(),
                started_at=step_start,
            )

            if not plan.upgradable_packages and not plan.reboot_required and not force_reboot:
                record_step(
                    "vm_upgrade_complete",
                    StepStatus.SKIPPED,
                    f"vm/{guest.vmid} ({guest.name}) is already up to date.",
                )
                return VmGuestUpgradeReport(
                    vmid=guest.vmid,
                    name=guest.name,
                    node=guest.node,
                    ssh_host=ssh_host,
                    dry_run=dry_run,
                    status=UpgradeStatus.UP_TO_DATE,
                    steps=steps,
                    k3s_node_name=k3s_node_name,
                )

            # 3. Non-interactive apt-get dist-upgrade
            current_step = "vm_package_upgrade"
            step_start = datetime.now(UTC)
            upgrade_cmd = self._wrap_privileged(ssh_user, NONINTERACTIVE_DIST_UPGRADE_CMD)
            if plan.upgradable_packages:
                if not dry_run:
                    self._run_vm_ssh(ssh_user, ssh_host, upgrade_cmd)
                record_step(
                    current_step,
                    StepStatus.DRY_RUN if dry_run else StepStatus.OK,
                    (
                        f"{'Planned' if dry_run else 'Completed'} non-interactive apt dist-upgrade "
                        f"on vm/{guest.vmid} ({len(plan.upgradable_packages)} package(s))."
                    ),
                    {
                        "packages": plan.upgradable_packages,
                        "command": upgrade_cmd,
                    },
                    started_at=step_start,
                )
            else:
                record_step(
                    current_step,
                    StepStatus.SKIPPED,
                    f"No packages to upgrade on vm/{guest.vmid}; checking reboot state.",
                    started_at=step_start,
                )

            # 4. K3s drain (if K3s node) + clean reboot + recovery + uncordon
            current_step = "vm_reboot_and_recovery"
            step_start = datetime.now(UTC)
            needs_reboot = (reboot_if_required and plan.reboot_required) or force_reboot
            if not dry_run and not needs_reboot and reboot_if_required:
                needs_reboot = self._check_post_upgrade_reboot_needed(
                    ssh_user, ssh_host, plan.running_kernel
                )

            if needs_reboot:
                if k3s_node_name and self._k3s is not None:
                    self._emit_progress(
                        f"[vm/{guest.vmid} {guest.name}@{ssh_host}] "
                        f"Draining K3s node '{k3s_node_name}'..."
                    )
                    self._k3s.drain_node(k3s_node_name, dry_run=dry_run)
                    if not dry_run:
                        cordoned_k3s_nodes.append(k3s_node_name)

                new_boot_id: str | None = None
                if not dry_run:
                    prev_boot_id = self._run_vm_ssh(
                        ssh_user,
                        ssh_host,
                        "cat /proc/sys/kernel/random/boot_id",
                        timeout=30,
                    ).stdout.strip()
                    reboot_cmd = self._wrap_privileged(ssh_user, "systemctl reboot")
                    # SSH exits 255 when reboot immediately terminates the session
                    self._run_vm_ssh(ssh_user, ssh_host, reboot_cmd, timeout=30, check=False)
                    self._emit_progress(
                        f"[vm/{guest.vmid} {guest.name}@{ssh_host}] "
                        f"Waiting for reboot recovery over SSH ({ssh_host})..."
                    )
                    new_boot_id = self._wait_for_vm_reboot_recovery(
                        ssh_user, ssh_host, prev_boot_id
                    )

                if k3s_node_name and self._k3s is not None:
                    if not dry_run:
                        self._emit_progress(
                            f"[vm/{guest.vmid} {guest.name}@{ssh_host}] "
                            f"Waiting for K3s node '{k3s_node_name}' Ready (boot_id={new_boot_id})..."
                        )
                        self._k3s.wait_node_ready(k3s_node_name, expected_boot_id=new_boot_id)
                    self._k3s.uncordon_node(k3s_node_name, dry_run=dry_run)
                    if k3s_node_name in cordoned_k3s_nodes:
                        cordoned_k3s_nodes.remove(k3s_node_name)

                rebooted = True
                record_step(
                    current_step,
                    StepStatus.DRY_RUN if dry_run else StepStatus.OK,
                    (
                        f"{'Planned' if dry_run else 'Completed'} clean reboot and recovery "
                        f"for vm/{guest.vmid} ({guest.name})"
                        + (f" with K3s drain/uncordon ({k3s_node_name})" if k3s_node_name else "")
                        + "."
                    ),
                    {
                        "rebooted": True,
                        "k3s_node": k3s_node_name,
                        "new_boot_id": new_boot_id,
                    },
                    started_at=step_start,
                )
            else:
                record_step(
                    current_step,
                    StepStatus.SKIPPED,
                    f"No reboot required for vm/{guest.vmid} ({guest.name}).",
                    {"rebooted": False},
                    started_at=step_start,
                )

            # 5. Post-upgrade GPU (NVIDIA/CUDA) & Ollama service verification
            current_step = "verify_gpu_and_services"
            step_start = datetime.now(UTC)
            if dry_run:
                if guest.has_hostpci:
                    record_step(
                        current_step,
                        StepStatus.DRY_RUN,
                        f"Would verify NVIDIA GPU (nvidia-smi + nvidia_uvm) and Ollama service on vm/{guest.vmid}.",
                        {"has_gpu_passthrough": True},
                        started_at=step_start,
                    )
                else:
                    record_step(
                        current_step,
                        StepStatus.SKIPPED,
                        f"No GPU passthrough verification required on vm/{guest.vmid}.",
                        started_at=step_start,
                    )
            else:
                gpu_verified, ollama_verified, verify_details = self._verify_gpu_and_services(
                    guest,
                    ssh_user=ssh_user,
                    ssh_host=ssh_host,
                )
                if gpu_verified is not None or ollama_verified is not None:
                    record_step(
                        current_step,
                        StepStatus.OK,
                        f"Post-upgrade verification passed on vm/{guest.vmid} "
                        f"(gpu_verified={gpu_verified}, ollama_verified={ollama_verified}).",
                        verify_details,
                        started_at=step_start,
                    )
                else:
                    record_step(
                        current_step,
                        StepStatus.SKIPPED,
                        f"No NVIDIA GPU or Ollama service detected on vm/{guest.vmid}.",
                        started_at=step_start,
                    )

            return VmGuestUpgradeReport(
                vmid=guest.vmid,
                name=guest.name,
                node=guest.node,
                ssh_host=ssh_host,
                dry_run=dry_run,
                status=UpgradeStatus.DRY_RUN if dry_run else UpgradeStatus.SUCCEEDED,
                steps=steps,
                rebooted=rebooted,
                k3s_node_name=k3s_node_name,
                gpu_verified=gpu_verified,
                ollama_verified=ollama_verified,
            )

        except (
            ProxmoxClientError,
            SshExecutorError,
            MajorReleaseJumpError,
            K3sClientError,
            VmUpgradeError,
        ) as exc:
            return fail_and_halt(exc)

    def upgrade_vms(
        self,
        *,
        dry_run: bool = True,
        vmids: list[int] | None = None,
        skip_vmids: list[int] | None = None,
        required_tag: str | None = "auto-upgrade",
        reboot_if_required: bool = True,
        force_reboot: bool = False,
    ) -> VmUpgradeClusterReport:
        """Serially upgrade eligible running Linux QEMU VMs, halting immediately on any error."""
        discovery = self._read_client.discover_cluster()
        all_vms = [g for g in discovery.guests if g.guest_type == GuestType.QEMU]
        vms_by_vmid = {g.vmid: g for g in all_vms}
        skip_set = set(skip_vmids or [])
        k3s_nodes_by_lower = self._discover_k3s_nodes()

        skipped_stopped_vmids = sorted(
            g.vmid for g in all_vms if g.is_template or g.status != GuestStatus.RUNNING
        )
        skipped_untagged_vmids: list[int] = []

        if vmids is not None:
            unknown = [vid for vid in vmids if vid not in vms_by_vmid]
            if unknown:
                diag = FailureDiagnostics(
                    failed_step="plan_vm_order",
                    error_type="ValueError",
                    error_message=f"Requested QEMU VMID(s) not found: {unknown}",
                    operator_guidance=[f"Discovered QEMU VMIDs: {sorted(vms_by_vmid.keys())}."],
                )
                return VmUpgradeClusterReport(
                    dry_run=dry_run,
                    status=UpgradeStatus.FAILED,
                    required_tag=None,
                    planned_vmids=[],
                    skipped_stopped_vmids=skipped_stopped_vmids,
                    diagnostics=diag,
                )
            ordered_candidates = [vms_by_vmid[vid] for vid in vmids if vid not in skip_set]
            effective_required_tag: str | None = None
        else:
            effective_required_tag = required_tag.strip().lower() if required_tag else None
            selected: list[GuestInfo] = []
            for guest in all_vms:
                if guest.is_template or guest.status != GuestStatus.RUNNING or guest.vmid in skip_set:
                    continue
                lower_tags = {t.lower() for t in guest.tags}
                if effective_required_tag and effective_required_tag not in lower_tags:
                    skipped_untagged_vmids.append(guest.vmid)
                    continue
                selected.append(guest)
            skipped_untagged_vmids.sort()
            ordered_candidates = self._sort_candidates(selected, k3s_nodes_by_lower)

        planned_vmids = [g.vmid for g in ordered_candidates]
        vm_reports: list[VmGuestUpgradeReport] = []

        for guest in ordered_candidates:
            # Never start or touch stopped VMs or templates (Invariant 5)
            if guest.is_template or guest.status != GuestStatus.RUNNING:
                vm_reports.append(
                    VmGuestUpgradeReport(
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
                                    f"Skipping vm/{guest.vmid} ({guest.name}): "
                                    f"status={guest.status.value}, template={guest.is_template}."
                                ),
                            )
                        ],
                    )
                )
                continue

            lower_tags = {t.lower() for t in guest.tags}
            opt_out = sorted(lower_tags & _VM_OPT_OUT_TAGS)
            if opt_out:
                vm_reports.append(
                    VmGuestUpgradeReport(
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
                                    f"Skipping vm/{guest.vmid} ({guest.name}): "
                                    f"opt-out tag(s) {opt_out}."
                                ),
                            )
                        ],
                    )
                )
                continue

            k3s_match = k3s_nodes_by_lower.get(guest.name.lower())
            k3s_node_name = k3s_match.name if k3s_match is not None else None
            ssh_user = self._resolve_ssh_user(guest)
            ssh_host = self._resolve_ssh_host(guest, k3s_nodes_by_lower)

            if not ssh_host:
                diag = FailureDiagnostics(
                    failed_step="resolve_vm_ssh_host",
                    error_type="VmUpgradeError",
                    error_message=(
                        f"Could not resolve SSH IP for vm/{guest.vmid} ({guest.name}): "
                        "not in VM_SSH_HOST_OVERRIDES, not matched in K3s nodes, and "
                        "QEMU Guest Agent did not return a LAN IPv4 address."
                    ),
                    operator_guidance=[
                        f"Install/enable qemu-guest-agent inside vm/{guest.vmid} ({guest.name}) "
                        "or set VM_SSH_HOST_OVERRIDES in proxmox.env."
                    ],
                )
                failed = VmGuestUpgradeReport(
                    vmid=guest.vmid,
                    name=guest.name,
                    node=guest.node,
                    dry_run=dry_run,
                    status=UpgradeStatus.FAILED,
                    k3s_node_name=k3s_node_name,
                    diagnostics=diag,
                )
                vm_reports.append(failed)
                return VmUpgradeClusterReport(
                    dry_run=dry_run,
                    status=UpgradeStatus.FAILED,
                    required_tag=effective_required_tag,
                    planned_vmids=planned_vmids,
                    vm_reports=vm_reports,
                    skipped_stopped_vmids=skipped_stopped_vmids,
                    skipped_untagged_vmids=skipped_untagged_vmids,
                    halted_on_vmid=guest.vmid,
                    diagnostics=diag,
                )

            report = self._upgrade_single_vm(
                guest,
                ssh_user=ssh_user,
                ssh_host=ssh_host,
                k3s_node_name=k3s_node_name,
                dry_run=dry_run,
                reboot_if_required=reboot_if_required,
                force_reboot=force_reboot,
            )
            vm_reports.append(report)

            if report.status == UpgradeStatus.FAILED:
                return VmUpgradeClusterReport(
                    dry_run=dry_run,
                    status=UpgradeStatus.FAILED,
                    required_tag=effective_required_tag,
                    planned_vmids=planned_vmids,
                    vm_reports=vm_reports,
                    skipped_stopped_vmids=skipped_stopped_vmids,
                    skipped_untagged_vmids=skipped_untagged_vmids,
                    halted_on_vmid=guest.vmid,
                    diagnostics=report.diagnostics,
                )

        if not vm_reports or all(r.status == UpgradeStatus.SKIPPED for r in vm_reports):
            final_status = UpgradeStatus.SKIPPED
        elif all(
            r.status in (UpgradeStatus.UP_TO_DATE, UpgradeStatus.SKIPPED) for r in vm_reports
        ):
            final_status = UpgradeStatus.UP_TO_DATE
        elif dry_run:
            final_status = UpgradeStatus.DRY_RUN
        else:
            final_status = UpgradeStatus.SUCCEEDED

        return VmUpgradeClusterReport(
            dry_run=dry_run,
            status=final_status,
            required_tag=effective_required_tag,
            planned_vmids=planned_vmids,
            vm_reports=vm_reports,
            skipped_stopped_vmids=skipped_stopped_vmids,
            skipped_untagged_vmids=skipped_untagged_vmids,
        )

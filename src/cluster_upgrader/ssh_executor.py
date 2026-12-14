"""OpenSSH executor for non-interactive Proxmox host OS upgrades and reboot checks."""

from __future__ import annotations

import os
import re
import subprocess
import time
from collections.abc import Callable
from typing import Any

from cluster_upgrader.config import SshSettings
from cluster_upgrader.models import CommandResult, HostUpgradePlan, NodeInfo

SshCommandRunner = Callable[[list[str], int], CommandResult]

NONINTERACTIVE_APT_UPDATE_CMD = "DEBIAN_FRONTEND=noninteractive apt-get update"
NONINTERACTIVE_DIST_UPGRADE_CMD = (
    "DEBIAN_FRONTEND=noninteractive apt-get -y "
    '-o Dpkg::Options::="--force-confdef" '
    '-o Dpkg::Options::="--force-confold" '
    "dist-upgrade"
)

_MAJOR_VERSION_RE = re.compile(r"^(?:\d+:)?(\d+)")
_INST_LINE_RE = re.compile(r"^Inst\s+(\S+)\s+")


class SshExecutorError(RuntimeError):
    """Raised when an SSH command or host recovery check fails."""


class MajorReleaseJumpError(SshExecutorError):
    """Raised when a host upgrade would perform a forbidden major release jump (Invariant 9)."""


def _build_clean_ssh_env() -> dict[str, str]:
    """Return a subprocess environment with client ``LC_*`` variables normalized to ``C.UTF-8``.

    Prevents OpenSSH ``SendEnv LANG LC_*`` from forwarding unsupported client locales
    (which otherwise causes noisy ``perl: warning: Setting locale failed`` stderr output
    on Proxmox VE hosts and LXC containers).
    """
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("LC_") and key != "LANGUAGE"
    }
    env["LANG"] = "C.UTF-8"
    env["LC_ALL"] = "C.UTF-8"
    return env


def default_ssh_runner(command: list[str], timeout: int) -> CommandResult:
    """Run an OpenSSH subprocess command without shell expansion."""
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=_build_clean_ssh_env(),
        )
    except OSError as exc:
        raise SshExecutorError(f"Failed executing {command[0]!r}: {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise SshExecutorError(
            f"SSH command timed out after {timeout}s: {' '.join(command)}"
        ) from exc

    return CommandResult(
        command=list(command),
        returncode=completed.returncode,
        stdout=completed.stdout,
        stderr=completed.stderr,
        dry_run=False,
    )


def extract_major_version(version: str | None) -> int | None:
    """Extract the leading upstream major version integer from a Debian/PVE version string."""
    if not version:
        return None
    cleaned = version.strip()
    if not cleaned or cleaned.lower() == "(none)":
        return None
    match = _MAJOR_VERSION_RE.match(cleaned)
    if not match:
        return None
    return int(match.group(1))


def parse_apt_policy(output: str) -> tuple[str | None, str | None]:
    """Parse ``apt-cache policy <pkg>`` output into ``(installed, candidate)`` versions."""
    installed: str | None = None
    candidate: str | None = None
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith("Installed:"):
            val = stripped.split(":", 1)[1].strip()
            installed = None if not val or val.lower() == "(none)" else val
        elif stripped.startswith("Candidate:"):
            val = stripped.split(":", 1)[1].strip()
            candidate = None if not val or val.lower() == "(none)" else val
    return installed, candidate


def parse_os_release(output: str) -> tuple[str | None, str | None, str | None]:
    """Parse ``/etc/os-release`` into ``(os_id, version_id, codename)``."""
    values: dict[str, str] = {}
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, raw_val = stripped.split("=", 1)
        values[key.strip()] = raw_val.strip().strip('"').strip("'")
    return (
        values.get("ID"),
        values.get("VERSION_ID"),
        values.get("VERSION_CODENAME"),
    )


def parse_simulated_dist_upgrade(output: str) -> list[str]:
    """Extract sorted unique package names from ``apt-get -s dist-upgrade`` output."""
    packages: set[str] = set()
    for line in output.splitlines():
        match = _INST_LINE_RE.match(line.strip())
        if match:
            packages.add(match.group(1))
    return sorted(packages)


def detect_major_release_jump(
    *,
    os_version_id: str | None,
    pve_installed: str | None,
    pve_candidate: str | None,
    base_files_installed: str | None,
    base_files_candidate: str | None,
) -> tuple[bool, str | None]:
    """Return ``(True, reason)`` if candidate packages cross a major Proxmox or Debian release."""
    pve_inst_major = extract_major_version(pve_installed)
    pve_cand_major = extract_major_version(pve_candidate)
    if (
        pve_inst_major is not None
        and pve_cand_major is not None
        and pve_cand_major > pve_inst_major
    ):
        return (
            True,
            f"Proxmox VE major release jump blocked: pve-manager {pve_installed} -> {pve_candidate}",
        )

    bf_inst_major = extract_major_version(base_files_installed) or extract_major_version(
        os_version_id
    )
    bf_cand_major = extract_major_version(base_files_candidate)
    if bf_inst_major is not None and bf_cand_major is not None and bf_cand_major > bf_inst_major:
        return (
            True,
            "Debian major release jump blocked: "
            f"base-files {base_files_installed or os_version_id} -> {base_files_candidate}",
        )

    return False, None


class SshHostExecutor:
    """Executes deterministic non-interactive maintenance commands on Proxmox hosts via SSH."""

    def __init__(
        self,
        settings: SshSettings | None = None,
        *,
        runner: SshCommandRunner | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        monotonic_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self._settings = settings or SshSettings()
        self._runner = runner or default_ssh_runner
        self._sleep = sleep_fn
        self._monotonic = monotonic_fn

    def resolve_ssh_host(self, node: NodeInfo) -> str:
        """Resolve SSH target host dynamically (env override -> cluster IP -> node name)."""
        override = self._settings.host_overrides.get(node.name)
        if override:
            return override
        if node.ip:
            return node.ip
        return node.name

    def build_ssh_command(self, host: str, remote_command: str) -> list[str]:
        """Construct a non-interactive OpenSSH command invocation."""
        cmd = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            f"ConnectTimeout={self._settings.connect_timeout}",
            "-o",
            f"StrictHostKeyChecking={self._settings.strict_host_key_checking}",
            "-p",
            str(self._settings.port),
        ]
        if self._settings.key_path is not None:
            cmd.extend(["-i", str(self._settings.key_path)])
        cmd.extend([f"{self._settings.user}@{host}", remote_command])
        return cmd

    def run_remote(
        self,
        host: str,
        remote_command: str,
        *,
        timeout: int | None = None,
        check: bool = True,
    ) -> CommandResult:
        """Execute a remote command over OpenSSH."""
        cmd = self.build_ssh_command(host, remote_command)
        effective_timeout = (
            timeout if timeout is not None else self._settings.command_timeout
        )
        result = self._runner(cmd, effective_timeout)
        if check and result.returncode != 0:
            raise SshExecutorError(
                f"Remote SSH command failed on {host} (rc={result.returncode}): "
                f"{result.stderr.strip() or result.stdout.strip()}"
            )
        return result

    def get_boot_id(self, host: str) -> str:
        """Return the Linux kernel boot UUID from ``/proc/sys/kernel/random/boot_id``."""
        result = self.run_remote(host, "cat /proc/sys/kernel/random/boot_id", timeout=30)
        boot_id = result.stdout.strip()
        if not boot_id:
            raise SshExecutorError(f"Empty boot_id returned from {host}")
        return boot_id

    def check_reboot_required(self, host: str) -> tuple[bool, dict[str, Any]]:
        """Determine whether a host needs a reboot (flag file or newer installed kernel)."""
        running_kernel = self.run_remote(host, "uname -r", timeout=30).stdout.strip()
        latest_cmd = (
            "ls -1 /boot/vmlinuz-* 2>/dev/null "
            "| sed 's|^/boot/vmlinuz-||' | sort -V | tail -n 1"
        )
        latest_kernel = self.run_remote(host, latest_cmd, timeout=30, check=False).stdout.strip()
        flag_result = self.run_remote(
            host,
            "test -f /var/run/reboot-required && echo yes || echo no",
            timeout=30,
        )
        flag_exists = flag_result.stdout.strip().lower() == "yes"
        kernel_mismatch = bool(latest_kernel and running_kernel and latest_kernel != running_kernel)
        reboot_needed = flag_exists or kernel_mismatch
        return reboot_needed, {
            "reboot_required_file": flag_exists,
            "running_kernel": running_kernel or None,
            "latest_installed_kernel": latest_kernel or None,
            "kernel_mismatch": kernel_mismatch,
        }

    def inspect_host_upgrade_plan(
        self,
        node: str,
        host: str,
        *,
        refresh_apt_cache: bool = False,
    ) -> HostUpgradePlan:
        """Inspect upgradable packages and enforce Invariant 9 (no major release jumps)."""
        if refresh_apt_cache:
            self.run_remote(host, NONINTERACTIVE_APT_UPDATE_CMD)

        os_release_out = self.run_remote(host, "cat /etc/os-release", timeout=30).stdout
        os_id, os_version_id, os_codename = parse_os_release(os_release_out)

        pve_policy_out = self.run_remote(
            host,
            "apt-cache policy pve-manager",
            timeout=30,
            check=False,
        ).stdout
        pve_installed, pve_candidate = parse_apt_policy(pve_policy_out)

        bf_policy_out = self.run_remote(
            host,
            "apt-cache policy base-files",
            timeout=30,
            check=False,
        ).stdout
        bf_installed, bf_candidate = parse_apt_policy(bf_policy_out)

        sim_out = self.run_remote(host, "apt-get -s dist-upgrade", timeout=120).stdout
        upgradable = parse_simulated_dist_upgrade(sim_out)

        reboot_needed, reboot_meta = self.check_reboot_required(host)
        if any(
            pkg.startswith(("proxmox-kernel-", "pve-kernel-", "linux-image-"))
            for pkg in upgradable
        ):
            reboot_needed = True

        major_jump, major_reason = detect_major_release_jump(
            os_version_id=os_version_id,
            pve_installed=pve_installed,
            pve_candidate=pve_candidate,
            base_files_installed=bf_installed,
            base_files_candidate=bf_candidate,
        )

        return HostUpgradePlan(
            node=node,
            ssh_host=host,
            os_id=os_id,
            os_version_id=os_version_id,
            os_codename=os_codename,
            pve_installed_version=pve_installed,
            pve_candidate_version=pve_candidate,
            base_files_installed_version=bf_installed,
            base_files_candidate_version=bf_candidate,
            upgradable_packages=upgradable,
            running_kernel=reboot_meta["running_kernel"],
            latest_installed_kernel=reboot_meta["latest_installed_kernel"],
            reboot_required=reboot_needed,
            major_jump_detected=major_jump,
            major_jump_reason=major_reason,
        )

    def run_dist_upgrade(self, host: str, *, dry_run: bool = True) -> CommandResult:
        """Execute non-interactive ``apt-get dist-upgrade`` per Invariant 7."""
        cmd = self.build_ssh_command(host, NONINTERACTIVE_DIST_UPGRADE_CMD)
        if dry_run:
            return CommandResult(command=cmd, returncode=0, dry_run=True)
        return self.run_remote(host, NONINTERACTIVE_DIST_UPGRADE_CMD)

    def wait_for_reboot_recovery(
        self,
        host: str,
        previous_boot_id: str,
        *,
        timeout_seconds: int = 600,
        poll_interval: float = 10.0,
    ) -> str:
        """Wait until ``host`` answers SSH with a new kernel ``boot_id``."""
        deadline = self._monotonic() + timeout_seconds
        last_error: str | None = None

        while True:
            try:
                current_boot_id = self.get_boot_id(host)
                if current_boot_id != previous_boot_id:
                    return current_boot_id
                last_error = "host still reports pre-reboot boot_id"
            except SshExecutorError as exc:
                last_error = str(exc)

            if self._monotonic() >= deadline:
                raise SshExecutorError(
                    f"Timed out after {timeout_seconds}s waiting for {host} to reboot "
                    f"and recover over SSH ({last_error})."
                )
            self._sleep(poll_interval)

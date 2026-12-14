"""Unit tests for serial LXC container upgrades via pct exec over Proxmox host SSH."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import pytest

from cluster_upgrader.lxc_upgrader import (
    LxcUpgradeOrchestrator,
    detect_lxc_major_release_jump,
    parse_apk_upgradable,
)
from cluster_upgrader.models import CommandResult, UpgradeStatus
from cluster_upgrader.proxmox_client import ReadOnlyProxmoxClient
from cluster_upgrader.ssh_executor import SshHostExecutor
from tests.conftest import build_writable_mock_proxmox_api


@dataclass
class FakeLxcSpec:
    """Simulated state of a single LXC container for FakePctSshRunner."""

    package_manager: str = "apt"
    os_id: str = "debian"
    os_version_id: str = "13"
    os_codename: str = "trixie"
    base_files_installed: str = "13.8"
    base_files_candidate: str = "13.8"
    pbs_installed: str | None = None
    pbs_candidate: str | None = None
    upgradable_packages: list[str] = field(default_factory=list)
    reboot_required_before: bool = False
    reboot_required_after: bool = False
    fail_upgrade: bool = False
    fail_reboot: bool = False


class FakePctSshRunner:
    """Fake SSH runner handling `pct exec <vmid>` and `pct reboot <vmid>` commands."""

    _PCT_EXEC_RE = re.compile(r"^pct exec (\d+) -- sh -c '(.*)'$", re.DOTALL)
    _PCT_REBOOT_RE = re.compile(r"^pct reboot (\d+)$")

    def __init__(self, specs: dict[int, FakeLxcSpec]) -> None:
        self.specs = specs
        self.commands: list[tuple[str, str]] = []
        self.upgraded_vmids: list[int] = []
        self.rebooted_vmids: list[int] = []
        self.refreshed_vmids: list[int] = []

    def __call__(self, command: list[str], timeout: int) -> CommandResult:
        host = command[-2]
        remote_cmd = command[-1]
        self.commands.append((host, remote_cmd))

        reboot_match = self._PCT_REBOOT_RE.match(remote_cmd)
        if reboot_match:
            vmid = int(reboot_match.group(1))
            spec = self.specs[vmid]
            if spec.fail_reboot:
                return CommandResult(command=list(command), returncode=1, stderr="pct reboot failed")
            self.rebooted_vmids.append(vmid)
            return CommandResult(command=list(command), returncode=0, stdout="")

        exec_match = self._PCT_EXEC_RE.match(remote_cmd)
        if not exec_match:
            return CommandResult(
                command=list(command),
                returncode=1,
                stderr=f"Unexpected remote command: {remote_cmd}",
            )

        vmid = int(exec_match.group(1))
        inner = exec_match.group(2).replace("'\"'\"'", "'")
        spec = self.specs[vmid]

        if inner == "true":
            return CommandResult(command=list(command), returncode=0, stdout="")

        if "command -v apt-get" in inner:
            return CommandResult(command=list(command), returncode=0, stdout=f"{spec.package_manager}\n")

        if "cat /etc/os-release" in inner:
            return CommandResult(
                command=list(command),
                returncode=0,
                stdout=(
                    f"ID={spec.os_id}\n"
                    f'VERSION_ID="{spec.os_version_id}"\n'
                    f"VERSION_CODENAME={spec.os_codename}\n"
                ),
            )

        if inner == "apk update":
            self.refreshed_vmids.append(vmid)
            return CommandResult(command=list(command), returncode=0, stdout="OK\n")

        if inner == "apk version -l '<'":
            lines = ["Installed:                                Available:"]
            for pkg in spec.upgradable_packages:
                lines.append(f"{pkg}-1.0.0-r0                            < 1.0.1-r0")
            return CommandResult(command=list(command), returncode=0, stdout="\n".join(lines) + "\n")

        if inner == "apk upgrade --no-interactive":
            if spec.fail_upgrade:
                return CommandResult(command=list(command), returncode=1, stderr="ERROR: apk failed")
            self.upgraded_vmids.append(vmid)
            return CommandResult(command=list(command), returncode=0, stdout="OK\n")

        if "apt-get update" in inner:
            self.refreshed_vmids.append(vmid)
            return CommandResult(command=list(command), returncode=0, stdout="Hit:1 deb.debian.org\n")

        if inner == "apt-cache policy base-files":
            return CommandResult(
                command=list(command),
                returncode=0,
                stdout=(
                    "base-files:\n"
                    f"  Installed: {spec.base_files_installed}\n"
                    f"  Candidate: {spec.base_files_candidate}\n"
                ),
            )

        if inner == "apt-cache policy proxmox-backup-server":
            if spec.pbs_installed is None:
                return CommandResult(
                    command=list(command),
                    returncode=0,
                    stdout="proxmox-backup-server:\n  Installed: (none)\n  Candidate: (none)\n",
                )
            return CommandResult(
                command=list(command),
                returncode=0,
                stdout=(
                    "proxmox-backup-server:\n"
                    f"  Installed: {spec.pbs_installed}\n"
                    f"  Candidate: {spec.pbs_candidate}\n"
                ),
            )

        if inner == "apt-get -s dist-upgrade":
            lines = [f"Inst {pkg} [1.0] (1.1 Debian)" for pkg in spec.upgradable_packages]
            return CommandResult(command=list(command), returncode=0, stdout="\n".join(lines) + "\n")

        if "/var/run/reboot-required" in inner:
            flag = spec.reboot_required_after if vmid in self.upgraded_vmids else spec.reboot_required_before
            return CommandResult(command=list(command), returncode=0, stdout="yes\n" if flag else "no\n")

        if "dist-upgrade" in inner:
            if spec.fail_upgrade:
                return CommandResult(
                    command=list(command),
                    returncode=100,
                    stderr="E: Sub-process /usr/bin/dpkg returned an error code (1)",
                )
            self.upgraded_vmids.append(vmid)
            return CommandResult(command=list(command), returncode=0, stdout="Upgraded.\n")

        return CommandResult(command=list(command), returncode=1, stderr=f"Unexpected pct exec: {inner}")


def _build_lxc_cluster_resources() -> tuple[list[dict], dict[tuple[str, str, int], dict]]:
    resources = [
        # Redundant DNS/VPN pair split across pve02 and pve4 (plus PBS on pve-storage)
        {"type": "lxc", "vmid": 107, "name": "adguard-1", "node": "pve4", "status": "running", "template": 0, "tags": "dns"},
        {"type": "lxc", "vmid": 101, "name": "tailscale-1", "node": "pve4", "status": "running", "template": 0, "tags": "vpn"},
        {"type": "lxc", "vmid": 105, "name": "adguard-2", "node": "pve02", "status": "running", "template": 0, "tags": "dns"},
        {"type": "lxc", "vmid": 103, "name": "pbs-server", "node": "pve-storage", "status": "running", "template": 0, "tags": "backup"},
        {"type": "lxc", "vmid": 120, "name": "opt-out-ct", "node": "pve02", "status": "running", "template": 0, "tags": "no-auto-upgrade"},
        {"type": "lxc", "vmid": 121, "name": "stopped-ct", "node": "pve02", "status": "stopped", "template": 0, "tags": ""},
        {"type": "lxc", "vmid": 9100, "name": "debian-lxc-tpl", "node": "pve4", "status": "stopped", "template": 1, "tags": "template"},
    ]
    configs = {
        ("pve4", "lxc", 107): {"hostname": "adguard-1", "tags": "dns"},
        ("pve4", "lxc", 101): {"hostname": "tailscale-1", "tags": "vpn"},
        ("pve02", "lxc", 105): {"hostname": "adguard-2", "tags": "dns"},
        ("pve-storage", "lxc", 103): {"hostname": "pbs-server", "tags": "backup"},
        ("pve02", "lxc", 120): {"hostname": "opt-out-ct", "tags": "no-auto-upgrade"},
        ("pve02", "lxc", 121): {"hostname": "stopped-ct"},
        ("pve4", "lxc", 9100): {"hostname": "debian-lxc-tpl", "template": 1},
    }
    return resources, configs


def _build_three_node_list() -> list[dict]:
    return [
        {"node": "pve02", "status": "online", "ip": "198.51.100.12", "cpu": 0.1, "maxcpu": 8, "mem": 10_000, "maxmem": 64_000, "uptime": 1000},
        {"node": "pve4", "status": "online", "ip": "198.51.100.14", "cpu": 0.1, "maxcpu": 8, "mem": 10_000, "maxmem": 64_000, "uptime": 1000},
        {"node": "pve-storage", "status": "online", "ip": "198.51.100.21", "cpu": 0.1, "maxcpu": 8, "mem": 10_000, "maxmem": 64_000, "uptime": 1000},
    ]


def test_parse_apk_upgradable_and_major_jump_detection() -> None:
    apk_sample = (
        "Installed:                                Available:\n"
        "busybox-1.36.1-r19                        < 1.36.1-r20\n"
        "openssl-3.3.1-r3                          < 3.3.2-r0\n"
        "musl-utils-1.2.5-r0                       < 1.2.5-r1\n"
    )
    assert parse_apk_upgradable(apk_sample) == ["busybox", "musl-utils", "openssl"]

    # Point releases allowed
    assert detect_lxc_major_release_jump(
        os_version_id="13",
        base_files_installed="13.8+deb13u7",
        base_files_candidate="13.8+deb13u8",
        pbs_installed="3.3.2-1",
        pbs_candidate="3.3.3-1",
    ) == (False, None)

    # Debian major release jump blocked
    blocked, reason = detect_lxc_major_release_jump(
        os_version_id="12",
        base_files_installed="12.4+deb12u7",
        base_files_candidate="13.0+deb13u1",
        pbs_installed=None,
        pbs_candidate=None,
    )
    assert blocked is True
    assert reason is not None and "base-files" in reason

    # PBS major release jump blocked
    blocked_pbs, reason_pbs = detect_lxc_major_release_jump(
        os_version_id="13",
        base_files_installed="13.8",
        base_files_candidate="13.8",
        pbs_installed="3.4.1-1",
        pbs_candidate="4.0.1-1",
    )
    assert blocked_pbs is True
    assert reason_pbs is not None and "proxmox-backup-server" in reason_pbs


def test_upgrade_lxcs_dry_run_makes_zero_mutations_and_respects_power_and_tag_guards() -> None:
    resources, configs = _build_lxc_cluster_resources()
    api = build_writable_mock_proxmox_api(
        nodes=_build_three_node_list(),
        resources=resources,
        guest_configs=configs,
    )
    ssh_runner = FakePctSshRunner(
        {
            101: FakeLxcSpec(upgradable_packages=["tailscale"]),
            103: FakeLxcSpec(
                pbs_installed="3.3.2",
                pbs_candidate="3.3.3",
                upgradable_packages=["proxmox-backup-server"],
            ),
            105: FakeLxcSpec(upgradable_packages=[]),
            107: FakeLxcSpec(package_manager="apk", os_id="alpine", os_version_id="3.20", upgradable_packages=["busybox"]),
        }
    )
    orchestrator = LxcUpgradeOrchestrator(
        read_client=ReadOnlyProxmoxClient(api=api),
        ssh_executor=SshHostExecutor(runner=ssh_runner, sleep_fn=lambda _: None),
        sleep_fn=lambda _: None,
    )

    report = orchestrator.upgrade_lxcs(dry_run=True)

    assert report.status == UpgradeStatus.DRY_RUN
    # Sorted by (node, vmid): pve-storage(103), pve02(105, 120), pve4(101, 107)
    assert report.planned_vmids == [103, 105, 120, 101, 107]
    # Pre-stopped LXC 121 and template 9100 are never touched (Invariant 5)
    assert report.skipped_stopped_vmids == [121, 9100]
    assert api.recorded_writes == []
    assert ssh_runner.refreshed_vmids == []
    assert ssh_runner.upgraded_vmids == []
    assert ssh_runner.rebooted_vmids == []

    statuses = {item.vmid: item.status for item in report.container_reports}
    assert statuses[120] == UpgradeStatus.SKIPPED  # tagged no-auto-upgrade
    assert statuses[105] == UpgradeStatus.UP_TO_DATE
    assert statuses[103] == UpgradeStatus.DRY_RUN
    assert statuses[101] == UpgradeStatus.DRY_RUN
    assert statuses[107] == UpgradeStatus.DRY_RUN


def test_upgrade_lxcs_live_debian_restart_and_alpine_no_restart() -> None:
    resources, configs = _build_lxc_cluster_resources()
    api = build_writable_mock_proxmox_api(
        nodes=_build_three_node_list(),
        resources=resources,
        guest_configs=configs,
    )
    ssh_runner = FakePctSshRunner(
        {
            101: FakeLxcSpec(upgradable_packages=["tailscale"], reboot_required_after=False),
            103: FakeLxcSpec(
                pbs_installed="3.3.2",
                pbs_candidate="3.3.3",
                upgradable_packages=["proxmox-backup-server", "libc6"],
                reboot_required_after=True,  # triggers pct reboot
            ),
            105: FakeLxcSpec(upgradable_packages=[]),
            107: FakeLxcSpec(
                package_manager="apk",
                os_id="alpine",
                os_version_id="3.20",
                upgradable_packages=["openssl"],
            ),
        }
    )
    orchestrator = LxcUpgradeOrchestrator(
        read_client=ReadOnlyProxmoxClient(api=api),
        ssh_executor=SshHostExecutor(runner=ssh_runner, sleep_fn=lambda _: None),
        sleep_fn=lambda _: None,
    )

    report = orchestrator.upgrade_lxcs(dry_run=False)

    assert report.status == UpgradeStatus.SUCCEEDED
    assert ssh_runner.upgraded_vmids == [103, 101, 107]
    # Only LXC 103 had /var/run/reboot-required after upgrade
    assert ssh_runner.rebooted_vmids == [103]
    by_vmid = {item.vmid: item for item in report.container_reports}
    assert by_vmid[103].restarted is True
    assert by_vmid[101].restarted is False
    assert by_vmid[107].restarted is False
    assert by_vmid[105].status == UpgradeStatus.UP_TO_DATE
    assert by_vmid[120].status == UpgradeStatus.SKIPPED


def test_upgrade_lxcs_blocks_on_active_vzdump_backup() -> None:
    resources, configs = _build_lxc_cluster_resources()
    active_backup = [
        {
            "upid": "UPID:pve4:00009999:00010000:67502000:vzdump:107:root@pam:",
            "node": "pve4",
            "type": "vzdump",
            "user": "root@pam",
            "id": "107",
            "starttime": 1733609000,
        }
    ]
    api = build_writable_mock_proxmox_api(
        nodes=_build_three_node_list(),
        resources=resources,
        guest_configs=configs,
        tasks=active_backup,
    )
    ssh_runner = FakePctSshRunner({103: FakeLxcSpec(upgradable_packages=["openssl"])})
    orchestrator = LxcUpgradeOrchestrator(
        read_client=ReadOnlyProxmoxClient(api=api),
        ssh_executor=SshHostExecutor(runner=ssh_runner, sleep_fn=lambda _: None),
        sleep_fn=lambda _: None,
    )

    report = orchestrator.upgrade_lxcs(dry_run=False)

    assert report.status == UpgradeStatus.FAILED
    assert report.halted_on_vmid == 103
    assert report.diagnostics is not None
    assert report.diagnostics.failed_step == "cluster_preflight"
    assert "active_backups" in report.diagnostics.error_message
    assert ssh_runner.upgraded_vmids == []


def test_upgrade_lxcs_blocks_major_release_jump() -> None:
    resources, configs = _build_lxc_cluster_resources()
    api = build_writable_mock_proxmox_api(
        nodes=_build_three_node_list(),
        resources=resources,
        guest_configs=configs,
    )
    ssh_runner = FakePctSshRunner(
        {
            103: FakeLxcSpec(
                pbs_installed="3.4.0",
                pbs_candidate="4.0.0",
                upgradable_packages=["proxmox-backup-server"],
            ),
        }
    )
    orchestrator = LxcUpgradeOrchestrator(
        read_client=ReadOnlyProxmoxClient(api=api),
        ssh_executor=SshHostExecutor(runner=ssh_runner, sleep_fn=lambda _: None),
        sleep_fn=lambda _: None,
    )

    report = orchestrator.upgrade_lxcs(dry_run=False, vmids=[103])

    assert report.status == UpgradeStatus.FAILED
    assert report.halted_on_vmid == 103
    assert report.diagnostics is not None
    assert report.diagnostics.error_type == "MajorReleaseJumpError"
    assert ssh_runner.upgraded_vmids == []


def test_upgrade_lxcs_halts_serially_without_touching_redundant_peer() -> None:
    resources, configs = _build_lxc_cluster_resources()
    api = build_writable_mock_proxmox_api(
        nodes=_build_three_node_list(),
        resources=resources,
        guest_configs=configs,
    )
    # Upgrade pve4's adguard-1 (107) first and fail it; pve02's adguard-2 (105) must never be touched
    ssh_runner = FakePctSshRunner(
        {
            107: FakeLxcSpec(upgradable_packages=["openssl"], fail_upgrade=True),
            105: FakeLxcSpec(upgradable_packages=["openssl"]),
        }
    )
    orchestrator = LxcUpgradeOrchestrator(
        read_client=ReadOnlyProxmoxClient(api=api),
        ssh_executor=SshHostExecutor(runner=ssh_runner, sleep_fn=lambda _: None),
        sleep_fn=lambda _: None,
    )

    report = orchestrator.upgrade_lxcs(dry_run=False, vmids=[107, 105])

    assert report.status == UpgradeStatus.FAILED
    assert report.halted_on_vmid == 107
    assert [item.vmid for item in report.container_reports] == [107]
    assert report.diagnostics is not None
    assert report.diagnostics.failed_step == "lxc_package_upgrade"
    assert ssh_runner.upgraded_vmids == []
    # Confirm 105 was never even inspected over SSH
    assert all("pct exec 105" not in cmd for _, cmd in ssh_runner.commands)

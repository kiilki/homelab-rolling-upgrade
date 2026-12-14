"""Unit tests for SSH host upgrade executor, Invariant 7 flags, and Invariant 9 major jump guard."""

from __future__ import annotations

from pathlib import Path

import pytest

from cluster_upgrader.config import SshSettings
from cluster_upgrader.models import NodeInfo
from cluster_upgrader.ssh_executor import (
    NONINTERACTIVE_DIST_UPGRADE_CMD,
    SshExecutorError,
    SshHostExecutor,
    _build_clean_ssh_env,
    detect_major_release_jump,
    extract_major_version,
    parse_apt_policy,
    parse_os_release,
    parse_simulated_dist_upgrade,
)
from tests.conftest import FakeSshRunner


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("9.2.31", 9),
        ("1:9.2.32-1", 9),
        ("10.0.1", 10),
        ("13.8+deb13u1", 13),
        ("(none)", None),
        (None, None),
        ("", None),
    ],
)
def test_extract_major_version(raw: str | None, expected: int | None) -> None:
    assert extract_major_version(raw) == expected


def test_parse_helpers() -> None:
    os_id, ver_id, codename = parse_os_release(
        'ID=debian\nVERSION_ID="13"\nVERSION_CODENAME=trixie\n'
    )
    assert (os_id, ver_id, codename) == ("debian", "13", "trixie")

    installed, candidate = parse_apt_policy(
        "pve-manager:\n  Installed: 9.2.31\n  Candidate: 9.2.32\n"
    )
    assert (installed, candidate) == ("9.2.31", "9.2.32")

    pkgs = parse_simulated_dist_upgrade(
        "NOTE: This is only a simulation!\n"
        "Inst pve-manager [9.2.31] (9.2.32 Proxmox)\n"
        "Inst proxmox-kernel-6.14.0-2-pve (6.14.0-2 Proxmox)\n"
        "Conf pve-manager (9.2.32 Proxmox)\n"
    )
    assert pkgs == ["proxmox-kernel-6.14.0-2-pve", "pve-manager"]


def test_detect_major_release_jump_blocks_pve_and_debian_jumps() -> None:
    # Point release allowed
    jump, reason = detect_major_release_jump(
        os_version_id="13",
        pve_installed="9.2.31",
        pve_candidate="9.2.32",
        base_files_installed="13.8",
        base_files_candidate="13.9",
    )
    assert jump is False
    assert reason is None

    # Proxmox 9 -> 10 blocked
    jump, reason = detect_major_release_jump(
        os_version_id="13",
        pve_installed="9.2.32",
        pve_candidate="10.0.1",
        base_files_installed="13.8",
        base_files_candidate="13.8",
    )
    assert jump is True
    assert reason is not None and "pve-manager" in reason

    # Debian 13 -> 14 blocked
    jump, reason = detect_major_release_jump(
        os_version_id="13",
        pve_installed="9.2.32",
        pve_candidate="9.2.32",
        base_files_installed="13.8",
        base_files_candidate="14.0",
    )
    assert jump is True
    assert reason is not None and "base-files" in reason


def test_resolve_ssh_host_priority() -> None:
    settings = SshSettings(host_overrides={"pve4": "198.51.100.44"})
    executor = SshHostExecutor(settings=settings, runner=FakeSshRunner())

    assert executor.resolve_ssh_host(NodeInfo(name="pve4", status="online", ip="198.51.100.14")) == "198.51.100.44"
    assert executor.resolve_ssh_host(NodeInfo(name="pve1", status="online", ip="198.51.100.11")) == "198.51.100.11"
    assert executor.resolve_ssh_host(NodeInfo(name="pve-calc", status="online")) == "pve-calc"


def test_run_dist_upgrade_uses_exact_noninteractive_flags_and_honors_dry_run() -> None:
    runner = FakeSshRunner()
    settings = SshSettings(user="root", key_path=Path("/home/runner/.ssh/upgrader_ed25519"))
    executor = SshHostExecutor(settings=settings, runner=runner, sleep_fn=lambda _: None)

    dry = executor.run_dist_upgrade("198.51.100.11", dry_run=True)
    assert dry.dry_run is True
    assert runner.commands == []
    assert "DEBIAN_FRONTEND=noninteractive" in dry.command[-1]
    assert '--force-confdef' in dry.command[-1]
    assert '--force-confold' in dry.command[-1]
    assert "-i" in dry.command

    live = executor.run_dist_upgrade("198.51.100.11", dry_run=False)
    assert live.returncode == 0
    assert runner.commands[-1][-1] == NONINTERACTIVE_DIST_UPGRADE_CMD


def test_inspect_host_upgrade_plan_detects_point_release_and_major_jump() -> None:
    # Point release plan
    point_runner = FakeSshRunner(pve_installed="9.2.31", pve_candidate="9.2.32")
    executor = SshHostExecutor(runner=point_runner, sleep_fn=lambda _: None)
    plan = executor.inspect_host_upgrade_plan("pve1", "198.51.100.11", refresh_apt_cache=False)

    assert plan.major_jump_detected is False
    assert plan.reboot_required is True
    assert "pve-manager" in plan.upgradable_packages
    # refresh_apt_cache=False must NOT run apt-get update
    assert not any("apt-get update" in cmd[-1] for cmd in point_runner.commands)

    # Major jump plan
    jump_runner = FakeSshRunner(pve_installed="9.2.32", pve_candidate="10.0.1")
    jump_exec = SshHostExecutor(runner=jump_runner, sleep_fn=lambda _: None)
    jump_plan = jump_exec.inspect_host_upgrade_plan("pve1", "198.51.100.11")
    assert jump_plan.major_jump_detected is True


def test_wait_for_reboot_recovery_handles_transient_ssh_down() -> None:
    runner = FakeSshRunner(
        boot_id_sequence=["boot-old", "__SSH_DOWN__", "__SSH_DOWN__", "boot-new"]
    )
    clock = {"now": 0.0}
    executor = SshHostExecutor(
        runner=runner,
        sleep_fn=lambda s: clock.__setitem__("now", clock["now"] + s),
        monotonic_fn=lambda: clock["now"],
    )

    new_boot_id = executor.wait_for_reboot_recovery(
        "198.51.100.11",
        previous_boot_id="boot-old",
        timeout_seconds=120,
        poll_interval=5.0,
    )
    assert new_boot_id == "boot-new"


def test_wait_for_reboot_recovery_times_out_if_host_never_returns() -> None:
    runner = FakeSshRunner(boot_id_sequence=["__SSH_DOWN__"])
    clock = {"now": 0.0}
    executor = SshHostExecutor(
        runner=runner,
        sleep_fn=lambda s: clock.__setitem__("now", clock["now"] + s),
        monotonic_fn=lambda: clock["now"],
    )

    with pytest.raises(SshExecutorError, match="Timed out"):
        executor.wait_for_reboot_recovery(
            "198.51.100.11",
            previous_boot_id="boot-old",
            timeout_seconds=15,
            poll_interval=5.0,
        )


def test_build_clean_ssh_env_strips_client_locale_vars(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LC_NUMERIC", "fi_FI.UTF-8")
    monkeypatch.setenv("LC_MONETARY", "fi_FI.UTF-8")
    monkeypatch.setenv("LANGUAGE", "fi:en")
    monkeypatch.setenv("LANG", "fi_FI.UTF-8")

    env = _build_clean_ssh_env()

    assert "LC_NUMERIC" not in env
    assert "LC_MONETARY" not in env
    assert "LANGUAGE" not in env
    assert env["LANG"] == "C.UTF-8"
    assert env["LC_ALL"] == "C.UTF-8"

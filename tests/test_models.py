"""Unit tests for Pydantic v2 models, PG cleanliness rules, and power-state snapshots."""

from __future__ import annotations

from pathlib import Path

import pytest

from cluster_upgrader.config import ProxmoxSettings, UpgraderSettings
from cluster_upgrader.models import (
    GuestInfo,
    GuestStatus,
    GuestType,
    MigrationDisposition,
    PreUpgradePowerSnapshot,
    TaskStatusInfo,
    classify_guest_disposition,
    infer_cpu_vendor,
    is_pg_state_clean,
    parse_proxmox_tags,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, []),
        ("", []),
        ("k3s;worker", ["k3s", "worker"]),
        ("GPU, no-migrate; gpu", ["gpu", "no-migrate"]),
        ("critical-pinned  ollama", ["critical-pinned", "ollama"]),
    ],
)
def test_parse_proxmox_tags(raw: str | None, expected: list[str]) -> None:
    assert parse_proxmox_tags(raw) == expected


@pytest.mark.parametrize(
    ("state_name", "expected_clean"),
    [
        ("active+clean", True),
        ("active+clean+scrubbing", True),
        ("active+clean+scrubbing+deep", True),
        ("ACTIVE+CLEAN+SCRUBBING", True),
        ("active+undersized+degraded", False),
        ("active+clean+remapped", False),
        ("active+recovering", False),
        ("active+clean+inconsistent", False),
        ("active+clean+deep", False),
        ("peering", False),
        ("stale+active+clean", False),
        ("", False),
    ],
)
def test_is_pg_state_clean(state_name: str, expected_clean: bool) -> None:
    assert is_pg_state_clean(state_name) is expected_clean


def test_classify_guest_disposition_matrix() -> None:
    # Normal running QEMU VM -> live_migrate
    assert (
        classify_guest_disposition(
            guest_type=GuestType.QEMU,
            status=GuestStatus.RUNNING,
            is_template=False,
            tags=["k3s"],
            has_hostpci=False,
        )
        == MigrationDisposition.LIVE_MIGRATE
    )

    # Running QEMU VM with GPU passthrough -> shutdown_and_restore
    assert (
        classify_guest_disposition(
            guest_type=GuestType.QEMU,
            status=GuestStatus.RUNNING,
            is_template=False,
            tags=["ollama"],
            has_hostpci=True,
        )
        == MigrationDisposition.SHUTDOWN_AND_RESTORE
    )

    # Running QEMU VM with USB passthrough (e.g. Zigbee dongle) -> shutdown_and_restore
    assert (
        classify_guest_disposition(
            guest_type=GuestType.QEMU,
            status=GuestStatus.RUNNING,
            is_template=False,
            tags=[],
            has_hostpci=False,
            has_usb_passthrough=True,
        )
        == MigrationDisposition.SHUTDOWN_AND_RESTORE
    )

    # Running QEMU VM with no-migrate tag -> shutdown_and_restore
    assert (
        classify_guest_disposition(
            guest_type=GuestType.QEMU,
            status=GuestStatus.RUNNING,
            is_template=False,
            tags=["no-migrate"],
            has_hostpci=False,
        )
        == MigrationDisposition.SHUTDOWN_AND_RESTORE
    )

    # Running LXC container -> shutdown_and_restore
    assert (
        classify_guest_disposition(
            guest_type=GuestType.LXC,
            status=GuestStatus.RUNNING,
            is_template=False,
            tags=[],
            has_hostpci=False,
        )
        == MigrationDisposition.SHUTDOWN_AND_RESTORE
    )

    # Running critical-pinned VM -> block_host
    assert (
        classify_guest_disposition(
            guest_type=GuestType.QEMU,
            status=GuestStatus.RUNNING,
            is_template=False,
            tags=["critical-pinned"],
            has_hostpci=True,
        )
        == MigrationDisposition.BLOCK_HOST
    )

    # Stopped critical-pinned VM -> stay_stopped (must not block host)
    assert (
        classify_guest_disposition(
            guest_type=GuestType.QEMU,
            status=GuestStatus.STOPPED,
            is_template=False,
            tags=["critical-pinned"],
            has_hostpci=True,
        )
        == MigrationDisposition.STAY_STOPPED
    )

    # Template -> stay_stopped
    assert (
        classify_guest_disposition(
            guest_type=GuestType.QEMU,
            status=GuestStatus.STOPPED,
            is_template=True,
            tags=[],
            has_hostpci=False,
        )
        == MigrationDisposition.STAY_STOPPED
    )


def test_pre_upgrade_power_snapshot_roundtrip_and_restart_filter(tmp_path: Path) -> None:
    guests = [
        GuestInfo(
            vmid=301,
            name="ollama-gpu",
            guest_type=GuestType.QEMU,
            node="pve-calc",
            status=GuestStatus.RUNNING,
            tags=["ollama", "gpu"],
            hostpci_devices={"hostpci0": "0000:01:00,pcie=1"},
            has_hostpci=True,
            disposition=MigrationDisposition.SHUTDOWN_AND_RESTORE,
        ),
        GuestInfo(
            vmid=302,
            name="gpu-sandbox-off",
            guest_type=GuestType.QEMU,
            node="pve-calc",
            status=GuestStatus.STOPPED,
            tags=["no-migrate"],
            hostpci_devices={"hostpci0": "0000:02:00,pcie=1"},
            has_hostpci=True,
            disposition=MigrationDisposition.STAY_STOPPED,
        ),
        GuestInfo(
            vmid=9001,
            name="gpu-template",
            guest_type=GuestType.QEMU,
            node="pve-calc",
            status=GuestStatus.STOPPED,
            is_template=True,
            disposition=MigrationDisposition.STAY_STOPPED,
        ),
        GuestInfo(
            vmid=101,
            name="k8s-node-1",
            guest_type=GuestType.QEMU,
            node="pve1",
            status=GuestStatus.RUNNING,
            tags=["k3s"],
            disposition=MigrationDisposition.LIVE_MIGRATE,
        ),
    ]

    snapshot = PreUpgradePowerSnapshot.from_guests(cluster_name="homelab-pve", guests=guests)
    snapshot_file = tmp_path / "snapshots" / "pre-upgrade.json"
    snapshot.save(snapshot_file)

    reloaded = PreUpgradePowerSnapshot.load(snapshot_file)
    assert reloaded.snapshot_id == snapshot.snapshot_id
    assert reloaded.cluster_name == "homelab-pve"
    assert len(reloaded.guests) == 4

    # Only running non-template guests on pve-calc must be restarted after recovery
    to_restart = reloaded.guests_to_restart_on_node("pve-calc")
    assert [g.vmid for g in to_restart] == [301]
    assert to_restart[0].name == "ollama-gpu"
    assert to_restart[0].initial_status == GuestStatus.RUNNING

    # Stopped guest 302 and template 9001 must never appear in restart targets
    all_on_calc = reloaded.guests_on_node("pve-calc")
    assert [g.vmid for g in all_on_calc] == [301, 302, 9001]


def test_proxmox_settings_loads_env_file_and_redacts_secret(tmp_path: Path) -> None:
    env_path = tmp_path / ".env.test"
    env_path.write_text(
        "\n".join(
            [
                "PROXMOX_HOST=pve.internal.test",
                "PROXMOX_PORT=8006",
                "PROXMOX_USER=upgrader@pve",
                "PROXMOX_TOKEN_NAME=automation",
                "PROXMOX_TOKEN_VALUE=super-secret-token-value",
                "PROXMOX_VERIFY_SSL=false",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    settings = ProxmoxSettings.from_env_file(env_file=env_path)
    assert settings.host == "pve.internal.test"
    assert settings.verify_ssl is False
    assert settings.token_value.get_secret_value() == "super-secret-token-value"
    assert "super-secret-token-value" not in repr(settings)
    assert "super-secret-token-value" not in str(settings)


def test_upgrader_settings_reads_snapshot_dir_from_env_file(tmp_path: Path) -> None:
    env_path = tmp_path / "proxmox.env"
    custom_dir = tmp_path / "custom-snapshots"
    env_path.write_text(
        f"CLUSTER_UPGRADER_SNAPSHOT_DIR={custom_dir}\n",
        encoding="utf-8",
    )

    settings = UpgraderSettings.from_env_file(env_file=env_path)
    assert settings.snapshot_dir == custom_dir


@pytest.mark.parametrize(
    ("model", "flags", "expected"),
    [
        ("AMD Ryzen 5 PRO 1500 Quad-Core Processor", None, "amd"),
        ("Intel(R) Core(TM) i7-2600K CPU @ 3.40GHz", None, "intel"),
        ("Unknown Custom CPU", "fpu pae svm avx2", "amd"),
        ("Unknown Custom CPU", "fpu pae vmx avx2", "intel"),
        (None, None, None),
    ],
)
def test_infer_cpu_vendor(model: str | None, flags: str | None, expected: str | None) -> None:
    assert infer_cpu_vendor(model, flags) == expected


@pytest.mark.parametrize(
    ("status", "exitstatus", "expected"),
    [
        ("stopped", "OK", True),
        ("stopped", "WARNINGS: 1", True),
        ("stopped", "WARNINGS: 2", True),
        ("running", None, False),
        ("stopped", "migration problems", False),
        ("stopped", "TASK ERROR: command failed", False),
    ],
)
def test_task_status_succeeded_accepts_ok_and_warnings(
    status: str,
    exitstatus: str | None,
    expected: bool,
) -> None:
    task = TaskStatusInfo(upid="UPID:pve1:test", node="pve1", status=status, exitstatus=exitstatus)
    assert task.succeeded is expected

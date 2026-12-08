"""CLI integration tests using Typer CliRunner and mocked Proxmox clients."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cluster_upgrader import cli
from cluster_upgrader.models import (
    CliErrorReport,
    ClusterDiscoveryReport,
    PreflightReport,
    PreUpgradePowerSnapshot,
)
from cluster_upgrader.proxmox_client import ProxmoxClientError, ReadOnlyProxmoxClient
from tests.conftest import build_healthy_ceph_status, build_mock_proxmox_api

runner = CliRunner()


def test_cli_discover_json_and_snapshot_out(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    mock_client = ReadOnlyProxmoxClient(api=build_mock_proxmox_api())
    monkeypatch.setattr(cli, "build_proxmox_client", lambda env_file=None: mock_client)

    snapshot_file = tmp_path / "discover-snapshot.json"
    result = runner.invoke(
        cli.app,
        ["discover", "--json", "--snapshot-out", str(snapshot_file)],
    )

    assert result.exit_code == 0, result.output
    report = ClusterDiscoveryReport.model_validate_json(result.stdout)
    assert report.quorum.quorate is True
    assert report.ceph.is_healthy is True
    assert snapshot_file.exists()

    reloaded = PreUpgradePowerSnapshot.load(snapshot_file)
    assert [g.vmid for g in reloaded.guests_to_restart_on_node("pve-calc")] == [301]
    assert [g.vmid for g in reloaded.guests_to_restart_on_node("pve1")] == [101]


def test_cli_preflight_json_passes_on_healthy_and_scrubbing_ceph(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scrubbing_ceph = build_healthy_ceph_status(
        status="HEALTH_OK",
        num_pgs=128,
        pgs_by_state=[
            {"state_name": "active+clean", "count": 124},
            {"state_name": "active+clean+scrubbing+deep", "count": 4},
        ],
    )
    mock_client = ReadOnlyProxmoxClient(api=build_mock_proxmox_api(ceph_status=scrubbing_ceph))
    monkeypatch.setattr(cli, "build_proxmox_client", lambda env_file=None: mock_client)

    result = runner.invoke(cli.app, ["preflight", "--json"])

    assert result.exit_code == 0, result.output
    report = PreflightReport.model_validate_json(result.stdout)
    assert report.passed is True


def test_cli_preflight_json_exits_1_on_ceph_degraded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    degraded_ceph = build_healthy_ceph_status(
        status="HEALTH_ERR",
        num_pgs=128,
        pgs_by_state=[
            {"state_name": "active+clean", "count": 110},
            {"state_name": "active+undersized+degraded", "count": 18},
        ],
    )
    mock_client = ReadOnlyProxmoxClient(api=build_mock_proxmox_api(ceph_status=degraded_ceph))
    monkeypatch.setattr(cli, "build_proxmox_client", lambda env_file=None: mock_client)

    result = runner.invoke(cli.app, ["preflight", "--json"])

    assert result.exit_code == 1
    report = PreflightReport.model_validate_json(result.stdout)
    assert report.passed is False
    ceph_check = next(c for c in report.checks if c.name == "ceph_health")
    assert ceph_check.status.value == "fail"


def test_cli_preflight_json_exits_1_on_active_backup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tasks = [
        {
            "upid": "UPID:pve1:00005555:00050000:67502000:vzdump:101:root@pam:",
            "node": "pve1",
            "type": "vzdump",
            "user": "root@pam",
            "id": "101",
            "starttime": 1733609000,
        }
    ]
    mock_client = ReadOnlyProxmoxClient(api=build_mock_proxmox_api(tasks=tasks))
    monkeypatch.setattr(cli, "build_proxmox_client", lambda env_file=None: mock_client)

    result = runner.invoke(cli.app, ["preflight", "--json"])

    assert result.exit_code == 1
    report = PreflightReport.model_validate_json(result.stdout)
    assert report.passed is False
    backup_check = next(c for c in report.checks if c.name == "active_backups")
    assert backup_check.status.value == "fail"


def test_cli_preflight_json_exits_1_on_blocked_target_node(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    api = build_mock_proxmox_api(
        guest_configs={
            ("pve-calc", "qemu", 301): {
                "name": "ollama-gpu",
                "hostpci0": "0000:01:00,pcie=1",
                "tags": "critical-pinned",
            }
        }
    )
    mock_client = ReadOnlyProxmoxClient(api=api)
    monkeypatch.setattr(cli, "build_proxmox_client", lambda env_file=None: mock_client)

    result = runner.invoke(cli.app, ["preflight", "--json", "--node", "pve-calc"])

    assert result.exit_code == 1
    report = PreflightReport.model_validate_json(result.stdout)
    assert report.passed is False
    assert report.target_node == "pve-calc"
    assert report.node_eligibility[0].eligible is False


def test_cli_preflight_json_exits_2_on_api_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _failing_client(env_file: Path | None = None) -> ReadOnlyProxmoxClient:
        raise ProxmoxClientError("API timeout connecting to Proxmox")

    monkeypatch.setattr(cli, "build_proxmox_client", _failing_client)

    result = runner.invoke(cli.app, ["preflight", "--json"])

    assert result.exit_code == 2
    payload = CliErrorReport.model_validate_json(result.stdout)
    assert payload.error_type == "ProxmoxClientError"
    assert "API timeout" in payload.message


def test_cli_discover_human_readable_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mock_client = ReadOnlyProxmoxClient(api=build_mock_proxmox_api())
    monkeypatch.setattr(cli, "build_proxmox_client", lambda env_file=None: mock_client)

    result = runner.invoke(cli.app, ["discover"])

    assert result.exit_code == 0
    assert "Cluster: homelab-pve" in result.stdout
    assert "ollama-gpu" in result.stdout
    assert "hostpci=['hostpci0']" in result.stdout
    # Ensure stdout is plain text rather than JSON when --json is omitted
    with pytest.raises(json.JSONDecodeError):
        json.loads(result.stdout)

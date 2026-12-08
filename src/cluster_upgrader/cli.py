"""Typer CLI entrypoint for cluster-upgrader (Phase 1: read-only discovery & preflight)."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError

from cluster_upgrader.config import ProxmoxSettings
from cluster_upgrader.models import (
    CliErrorReport,
    ClusterDiscoveryReport,
    PreflightReport,
)
from cluster_upgrader.preflight import evaluate_preflight
from cluster_upgrader.proxmox_client import ProxmoxClientError, ReadOnlyProxmoxClient

app = typer.Typer(
    name="cluster-upgrader",
    help="Deterministic zero-downtime rolling upgrade orchestrator for Proxmox VE + Ceph + K3s.",
    no_args_is_help=True,
)


def build_proxmox_client(env_file: Path | None = None) -> ReadOnlyProxmoxClient:
    """Create a strictly read-only Proxmox client from environment configuration."""
    settings = ProxmoxSettings.from_env_file(env_file=env_file)
    return ReadOnlyProxmoxClient.from_settings(settings)


def _emit_error(error_type: str, message: str, *, json_output: bool) -> None:
    if json_output:
        report = CliErrorReport(error_type=error_type, message=message)
        typer.echo(report.model_dump_json(indent=2))
    else:
        typer.echo(f"ERROR [{error_type}]: {message}", err=True)


def _render_discovery_text(report: ClusterDiscoveryReport) -> str:
    lines = [
        f"Cluster: {report.quorum.cluster_name} "
        f"(quorate={report.quorum.quorate}, "
        f"nodes={report.quorum.online_nodes}/{report.quorum.total_nodes})",
        f"Ceph: {report.ceph.status} "
        f"(PGs clean: {report.ceph.clean_pgs}/{report.ceph.num_pgs}, "
        f"healthy={report.ceph.is_healthy})",
        f"Active vzdump backups: {len(report.active_backups)}",
        f"Nodes ({len(report.nodes)}):",
    ]
    for node in report.nodes:
        ver = f", pve={node.pve_version}" if node.pve_version else ""
        lines.append(f"  - {node.name}: {node.status}{ver}")
    lines.append(f"Guests ({len(report.guests)}):")
    for guest in report.guests:
        pci = f", hostpci={list(guest.hostpci_devices.keys())}" if guest.has_hostpci else ""
        usb = f", usb={list(guest.usb_devices.keys())}" if guest.has_usb_passthrough else ""
        tags = f", tags={guest.tags}" if guest.tags else ""
        lines.append(
            f"  - [{guest.node}] {guest.guest_type.value}/{guest.vmid} "
            f"({guest.name}): {guest.status.value} -> {guest.disposition.value}{pci}{usb}{tags}"
        )
    return "\n".join(lines)


def _render_preflight_text(report: PreflightReport) -> str:
    verdict = "PASS" if report.passed else "FAIL"
    scope = f"node={report.target_node}" if report.target_node else "cluster-wide"
    lines = [f"Preflight ({scope}): {verdict}"]
    for check in report.checks:
        lines.append(f"  [{check.status.value.upper()}] {check.name}: {check.message}")
    if report.node_eligibility:
        lines.append("Node Eligibility:")
        for item in report.node_eligibility:
            state = "ELIGIBLE" if item.eligible else "BLOCKED"
            lines.append(
                f"  - {item.node}: {state} "
                f"(live_migrate={item.live_migrate_vmids}, "
                f"shutdown_restore={item.shutdown_and_restore_vmids}, "
                f"stay_stopped={item.stay_stopped_vmids}, "
                f"critical_pinned={item.critical_pinned_running_vmids})"
            )
    return "\n".join(lines)


@app.command("discover")
def discover_command(
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit structured Pydantic JSON for n8n/Ollama."),
    ] = False,
    snapshot_out: Annotated[
        Path | None,
        typer.Option(
            "--snapshot-out",
            help="Optional path to persist the pre-upgrade guest power-state snapshot JSON.",
        ),
    ] = None,
    env_file: Annotated[
        Path | None,
        typer.Option("--env-file", help="Optional path to a .env file with PROXMOX_* variables."),
    ] = None,
) -> None:
    """Discover live Proxmox nodes, guests, Ceph health, and active backups (read-only)."""
    try:
        client = build_proxmox_client(env_file=env_file)
        report = client.discover_cluster()
        if snapshot_out is not None:
            report.power_snapshot.save(snapshot_out)
    except ValidationError as exc:
        _emit_error("ConfigurationError", str(exc), json_output=json_output)
        raise typer.Exit(code=2) from exc
    except ProxmoxClientError as exc:
        _emit_error("ProxmoxClientError", str(exc), json_output=json_output)
        raise typer.Exit(code=2) from exc

    if json_output:
        typer.echo(report.model_dump_json(indent=2))
    else:
        typer.echo(_render_discovery_text(report))


@app.command("preflight")
def preflight_command(
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit structured Pydantic JSON for n8n/Ollama."),
    ] = False,
    node: Annotated[
        str | None,
        typer.Option("--node", help="Evaluate preflight safety gates for a single Proxmox node."),
    ] = None,
    snapshot_out: Annotated[
        Path | None,
        typer.Option(
            "--snapshot-out",
            help="Optional path to persist the pre-upgrade guest power-state snapshot JSON.",
        ),
    ] = None,
    env_file: Annotated[
        Path | None,
        typer.Option("--env-file", help="Optional path to a .env file with PROXMOX_* variables."),
    ] = None,
) -> None:
    """Run read-only preflight safety gates before upgrading a Proxmox node."""
    try:
        client = build_proxmox_client(env_file=env_file)
        discovery = client.discover_cluster()
        report = evaluate_preflight(discovery, target_node=node)
        if snapshot_out is not None:
            report.power_snapshot.save(snapshot_out)
    except ValidationError as exc:
        _emit_error("ConfigurationError", str(exc), json_output=json_output)
        raise typer.Exit(code=2) from exc
    except ProxmoxClientError as exc:
        _emit_error("ProxmoxClientError", str(exc), json_output=json_output)
        raise typer.Exit(code=2) from exc

    if json_output:
        typer.echo(report.model_dump_json(indent=2))
    else:
        typer.echo(_render_preflight_text(report))

    if not report.passed:
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()

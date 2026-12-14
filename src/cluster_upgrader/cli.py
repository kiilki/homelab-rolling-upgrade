"""Typer CLI entrypoint for cluster-upgrader (discovery, preflight, and serial rolling upgrades)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError

from cluster_upgrader.config import (
    K3sSettings,
    ProxmoxSettings,
    SshSettings,
    UpgraderSettings,
    VmSshSettings,
)
from cluster_upgrader.cve_auditor import CveWatchdogAuditor
from cluster_upgrader.k3s_client import K3sClient, K3sClientError
from cluster_upgrader.k3s_upgrader import K3sUpgradeOrchestrator
from cluster_upgrader.k8s_auditor import K8sClusterAuditor
from cluster_upgrader.lxc_upgrader import LxcUpgradeOrchestrator
from cluster_upgrader.models import (
    CliErrorReport,
    ClusterDiscoveryReport,
    ClusterUpgradeReport,
    CveAuditReport,
    K3sClusterUpgradeReport,
    K8sAuditReport,
    LxcUpgradeClusterReport,
    NodeUpgradeReport,
    PreflightReport,
    UpgradeStatus,
    VmUpgradeClusterReport,
    WeeklySupervisorReport,
)
from cluster_upgrader.orchestrator import RollingUpgradeOrchestrator
from cluster_upgrader.preflight import evaluate_preflight
from cluster_upgrader.proxmox_client import ProxmoxClientError, ReadOnlyProxmoxClient
from cluster_upgrader.proxmox_mutator import ProxmoxMutator
from cluster_upgrader.ssh_executor import SshHostExecutor
from cluster_upgrader.summary import summarize_any_json
from cluster_upgrader.supervisor import WeeklySupervisor
from cluster_upgrader.vm_upgrader import VmUpgradeOrchestrator

app = typer.Typer(
    name="cluster-upgrader",
    help="Deterministic zero-downtime rolling upgrade orchestrator for Proxmox VE + Ceph + K3s.",
    no_args_is_help=True,
)


def build_proxmox_client(env_file: Path | None = None) -> ReadOnlyProxmoxClient:
    """Create a strictly read-only Proxmox client from environment configuration."""
    settings = ProxmoxSettings.from_env_file(env_file=env_file)
    return ReadOnlyProxmoxClient.from_settings(settings)


def build_orchestrator(
    *,
    env_file: Path | None = None,
    snapshot_dir: Path | None = None,
    verbose: bool = False,
) -> RollingUpgradeOrchestrator:
    """Assemble the Phase 2 rolling upgrade orchestrator from environment settings."""
    read_client = build_proxmox_client(env_file=env_file)
    mutator = ProxmoxMutator(read_client=read_client)
    ssh_executor = SshHostExecutor(settings=SshSettings.from_env_file(env_file=env_file))
    k3s_client = K3sClient(settings=K3sSettings.from_env_file(env_file=env_file))
    resolved_snapshot_dir = (
        snapshot_dir.expanduser()
        if snapshot_dir is not None
        else UpgraderSettings.from_env_file(env_file=env_file).snapshot_dir
    )
    progress_callback = (lambda msg: typer.echo(msg, err=True)) if verbose else None
    return RollingUpgradeOrchestrator(
        read_client=read_client,
        mutator=mutator,
        ssh_executor=ssh_executor,
        k3s_client=k3s_client,
        snapshot_dir=resolved_snapshot_dir,
        progress_callback=progress_callback,
    )


def build_lxc_orchestrator(
    *,
    env_file: Path | None = None,
    verbose: bool = False,
) -> LxcUpgradeOrchestrator:
    """Assemble the Phase 4 serial LXC upgrade orchestrator from environment settings."""
    read_client = build_proxmox_client(env_file=env_file)
    ssh_executor = SshHostExecutor(settings=SshSettings.from_env_file(env_file=env_file))
    progress_callback = (lambda msg: typer.echo(msg, err=True)) if verbose else None
    return LxcUpgradeOrchestrator(
        read_client=read_client,
        ssh_executor=ssh_executor,
        progress_callback=progress_callback,
    )


def build_vm_orchestrator(
    *,
    env_file: Path | None = None,
    verbose: bool = False,
) -> VmUpgradeOrchestrator:
    """Assemble the Phase 5 serial Linux VM upgrade orchestrator from environment settings."""
    read_client = build_proxmox_client(env_file=env_file)
    host_ssh = SshSettings.from_env_file(env_file=env_file)
    vm_ssh = VmSshSettings.from_env_file(env_file=env_file, fallback_key_path=host_ssh.key_path)
    k3s_client = K3sClient(settings=K3sSettings.from_env_file(env_file=env_file))
    progress_callback = (lambda msg: typer.echo(msg, err=True)) if verbose else None
    return VmUpgradeOrchestrator(
        read_client=read_client,
        vm_ssh_settings=vm_ssh,
        k3s_client=k3s_client,
        progress_callback=progress_callback,
    )


def build_k3s_orchestrator(
    *,
    env_file: Path | None = None,
    verbose: bool = False,
) -> K3sUpgradeOrchestrator:
    """Assemble the Phase 6 serial K3s version upgrade orchestrator from environment settings."""
    read_client = build_proxmox_client(env_file=env_file)
    host_ssh = SshSettings.from_env_file(env_file=env_file)
    vm_ssh = VmSshSettings.from_env_file(env_file=env_file, fallback_key_path=host_ssh.key_path)
    k3s_client = K3sClient(settings=K3sSettings.from_env_file(env_file=env_file))
    progress_callback = (lambda msg: typer.echo(msg, err=True)) if verbose else None
    return K3sUpgradeOrchestrator(
        read_client=read_client,
        k3s_client=k3s_client,
        vm_ssh_settings=vm_ssh,
        progress_callback=progress_callback,
    )


def build_k8s_auditor(*, env_file: Path | None = None) -> K8sClusterAuditor:
    """Assemble the Phase 7 read-only Kubernetes update auditor."""
    k3s_client = K3sClient(settings=K3sSettings.from_env_file(env_file=env_file))
    return K8sClusterAuditor(k3s_client=k3s_client)


def build_weekly_supervisor(
    *,
    env_file: Path | None = None,
    runs_dir: Path | None = None,
    skip_live: bool = False,
) -> WeeklySupervisor:
    """Assemble the Phase 8 read-only weekly supervisor."""
    resolved_runs_dir = (
        runs_dir.expanduser()
        if runs_dir is not None
        else UpgraderSettings.from_env_file(env_file=env_file).runs_dir
    )
    read_client = None if skip_live else build_proxmox_client(env_file=env_file)
    k3s_client = None if skip_live else K3sClient(settings=K3sSettings.from_env_file(env_file=env_file))
    return WeeklySupervisor(
        runs_dir=resolved_runs_dir,
        read_client=read_client,
        k3s_client=k3s_client,
    )


def build_cve_auditor(
    *,
    env_file: Path | None = None,
    seen_file: Path | None = None,
) -> CveWatchdogAuditor:
    """Assemble the Phase 9 read-only Critical CVE & CISA KEV watchdog."""
    upgrader_settings = UpgraderSettings.from_env_file(env_file=env_file)
    resolved_seen = (
        seen_file.expanduser()
        if seen_file is not None
        else upgrader_settings.seen_cves_file
    )
    read_client = build_proxmox_client(env_file=env_file)
    k3s_client = K3sClient(settings=K3sSettings.from_env_file(env_file=env_file))
    return CveWatchdogAuditor(
        read_client=read_client,
        k3s_client=k3s_client,
        seen_cves_file=resolved_seen,
        internet_exposed_overrides=upgrader_settings.cve_internet_exposed_list(),
        lan_only_overrides=upgrader_settings.cve_lan_only_list(),
    )


def _parse_csv_list(raw: str | None) -> list[str] | None:
    if not raw:
        return None
    items = [part.strip() for part in raw.split(",") if part.strip()]
    return items or None


def _parse_csv_ints(raw: str | None) -> list[int] | None:
    parts = _parse_csv_list(raw)
    if parts is None:
        return None
    result: list[int] = []
    for part in parts:
        try:
            value = int(part)
        except ValueError as exc:
            raise ValueError(f"Invalid integer VMID '{part}' in '{raw}'.") from exc
        if value < 1:
            raise ValueError(f"VMID must be >= 1, got {value}.")
        result.append(value)
    return result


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
        ip = f", ip={node.ip}" if node.ip else ""
        cpu = f", cpu={node.cpu_vendor}" if node.cpu_vendor else ""
        lines.append(f"  - {node.name}: {node.status}{ip}{cpu}{ver}")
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


def _render_node_upgrade_text(report: NodeUpgradeReport) -> str:
    mode = "DRY-RUN" if report.dry_run else "EXECUTE"
    lines = [f"Upgrade Node '{report.node}' [{mode}]: {report.status.value.upper()}"]
    for step in report.steps:
        lines.append(f"  [{step.status.value.upper()}] {step.step}: {step.message}")
    if report.diagnostics is not None:
        lines.append(
            f"Diagnostics ({report.diagnostics.failed_step} / {report.diagnostics.error_type}): "
            f"{report.diagnostics.error_message}"
        )
        for tip in report.diagnostics.operator_guidance:
            lines.append(f"  * {tip}")
    return "\n".join(lines)


def _render_cluster_upgrade_text(report: ClusterUpgradeReport) -> str:
    mode = "DRY-RUN" if report.dry_run else "EXECUTE"
    lines = [
        f"Cluster Rolling Upgrade [{mode}]: {report.status.value.upper()} "
        f"(order={report.planned_order})"
    ]
    for node_report in report.node_reports:
        lines.append(
            f"  - {node_report.node}: {node_report.status.value.upper()} "
            f"(restarted={node_report.restarted_vmids}, "
            f"migrated={[g.vmid for g in node_report.migrated_guests]})"
        )
    if report.halted_on_node:
        lines.append(f"HALTED ON NODE: {report.halted_on_node}")
    if report.diagnostics is not None:
        lines.append(f"  Reason: {report.diagnostics.error_message}")
        for tip in report.diagnostics.operator_guidance:
            lines.append(f"  * {tip}")
    return "\n".join(lines)


def _render_lxc_upgrade_text(report: LxcUpgradeClusterReport) -> str:
    mode = "DRY-RUN" if report.dry_run else "EXECUTE"
    lines = [
        f"LXC Rolling Upgrade [{mode}]: {report.status.value.upper()} "
        f"(planned={report.planned_vmids})"
    ]
    for item in report.container_reports:
        restarted_note = ", restarted=True" if item.restarted else ""
        lines.append(
            f"  - lxc/{item.vmid} ({item.name}@{item.node}): {item.status.value.upper()}{restarted_note}"
        )
    if report.skipped_stopped_vmids:
        lines.append(f"Skipped pre-stopped/template LXCs: {report.skipped_stopped_vmids}")
    if report.halted_on_vmid is not None:
        lines.append(f"HALTED ON LXC: {report.halted_on_vmid}")
    if report.diagnostics is not None:
        lines.append(f"  Reason: {report.diagnostics.error_message}")
        for tip in report.diagnostics.operator_guidance:
            lines.append(f"  * {tip}")
    return "\n".join(lines)


def _render_vm_upgrade_text(report: VmUpgradeClusterReport) -> str:
    mode = "DRY-RUN" if report.dry_run else "EXECUTE"
    lines = [
        f"Linux VM Rolling Upgrade [{mode}]: {report.status.value.upper()} "
        f"(planned={report.planned_vmids})"
    ]
    for item in report.vm_reports:
        flags: list[str] = []
        if item.rebooted:
            flags.append("rebooted=True")
        if item.k3s_node_name:
            flags.append(f"k3s={item.k3s_node_name}")
        if item.gpu_verified is not None:
            flags.append(f"gpu={item.gpu_verified}")
        if item.ollama_verified is not None:
            flags.append(f"ollama={item.ollama_verified}")
        suffix = f" ({', '.join(flags)})" if flags else ""
        lines.append(
            f"  - vm/{item.vmid} ({item.name}@{item.node}): {item.status.value.upper()}{suffix}"
        )
    if report.skipped_stopped_vmids:
        lines.append(f"Skipped pre-stopped/template VMs: {report.skipped_stopped_vmids}")
    if report.skipped_untagged_vmids:
        lines.append(
            f"Skipped untagged VMs (missing '{report.required_tag}'): "
            f"{report.skipped_untagged_vmids}"
        )
    if report.halted_on_vmid is not None:
        lines.append(f"HALTED ON VM: {report.halted_on_vmid}")
    if report.diagnostics is not None:
        lines.append(f"  Reason: {report.diagnostics.error_message}")
        for tip in report.diagnostics.operator_guidance:
            lines.append(f"  * {tip}")
    return "\n".join(lines)


def _render_k3s_upgrade_text(report: K3sClusterUpgradeReport) -> str:
    mode = "DRY-RUN" if report.dry_run else "EXECUTE"
    ver_note = (
        f" ({report.current_version} -> {report.target_version})"
        if report.current_version and report.target_version
        else ""
    )
    lines = [
        f"K3s Rolling Upgrade [{mode}]: {report.status.value.upper()}{ver_note} "
        f"(order={report.planned_nodes})"
    ]
    for item in report.k3s_node_reports:
        extras: list[str] = []
        if item.service_name:
            extras.append(item.service_name)
        if item.etcd_snapshot_name:
            extras.append(f"etcd_snap={item.etcd_snapshot_name}")
        suffix = f" ({', '.join(extras)})" if extras else ""
        lines.append(
            f"  - {item.node_name}: {item.status.value.upper()} "
            f"[{item.current_version} -> {item.target_version}]{suffix}"
        )
    if report.halted_on_node:
        lines.append(f"HALTED ON K3S NODE: {report.halted_on_node}")
    if report.diagnostics is not None:
        lines.append(f"  Reason: {report.diagnostics.error_message}")
        for tip in report.diagnostics.operator_guidance:
            lines.append(f"  * {tip}")
    return "\n".join(lines)


def _render_k8s_audit_text(report: K8sAuditReport) -> str:
    lines = [
        f"K8s Update Audit (read-only): {report.update_count} update(s) available, "
        f"{report.unchecked_count} unchecked/local"
    ]
    if report.k3s:
        k3s = report.k3s
        lines.append(
            f"  K3s: {k3s.current_version} (channel={k3s.current_channel}, "
            f"latest_patch={k3s.latest_patch_version}, "
            f"next_minor={k3s.next_minor_version or k3s.stable_version})"
        )
    lines.append(f"Workloads ({len(report.workloads)}):")
    for item in report.workloads:
        target = (
            f" -> {item.latest_tag}"
            if item.latest_tag and item.update_status in ("patch", "minor", "major")
            else ""
        )
        lines.append(
            f"  - [{item.update_status.upper()}] {item.namespace}/{item.workload_name} "
            f"({item.tier}, {item.install_method}): {item.image}{target}"
        )
    if report.updates_available and report.ai_upgrade_prompt:
        lines.append("")
        lines.append("=== Copy-Paste AI Upgrade Prompt ===")
        lines.append(report.ai_upgrade_prompt)
    return "\n".join(lines)


def _render_weekly_supervisor_text(report: WeeklySupervisorReport) -> str:
    lines = [
        f"Weekly Supervisor Digest ({report.window_days}d window): {report.overall_severity.upper()} "
        f"(archived_runs={report.archived_files_scanned})",
        "Scorecard:",
    ]
    for sc in report.scorecards:
        lines.append(
            f"  - {sc.layer}: {sc.runs_total} run(s) "
            f"(succeeded={sc.succeeded}, up_to_date={sc.up_to_date}, "
            f"dry_run={sc.dry_run}, failed={sc.failed})"
        )
    lines.append("Findings:")
    for finding in report.findings:
        lines.append(
            f"  - [{finding.severity.upper()}] ({finding.category}) {finding.title}: {finding.details}"
        )
        if finding.recommendation:
            lines.append(f"      -> {finding.recommendation}")
    if report.major_upgrade_backlog:
        lines.append("Major Upgrade & Lifecycle Backlog:")
        for item in report.major_upgrade_backlog:
            lines.append(f"  - {item}")
    if report.ai_upgrade_prompt:
        lines.append("")
        lines.append("=== Copy-Paste AI Architectural Review Prompt ===")
        lines.append(report.ai_upgrade_prompt)
    return "\n".join(lines)


def _render_cve_audit_text(report: CveAuditReport) -> str:
    downgraded_note = (
        f", {report.downgraded_count} downgraded below {report.min_severity.upper()} for homelab"
        if report.downgraded_count
        else ""
    )
    lines = [
        f"CVE Security Watchdog (min_homelab_risk={report.min_severity.upper()}, "
        f"kev_days={report.kev_window_days}): {report.new_count} new, "
        f"{report.already_seen_count} previously seen{downgraded_note}, "
        f"{report.components_scanned} component(s) scanned"
    ]
    if report.cve_findings:
        for item in report.cve_findings:
            kev = " [CISA KEV]" if item.in_cisa_kev else ""
            score = f" CVSS {item.cvss_score:.1f}" if item.cvss_score is not None else ""
            lines.append(
                f"  - [HOMELAB {item.homelab_risk.upper()} | Global: {item.severity.upper()}{score}{kev} | "
                f"{item.attack_vector}/{item.exposure}] {item.cve_id} on {item.component} "
                f"({item.layer}): {item.summary}"
            )
            if item.homelab_risk_reason:
                lines.append(f"      why: {item.homelab_risk_reason}")
            lines.append(f"      -> {item.remediation_hint}")
    else:
        lines.append(
            f"  No new homelab-{report.min_severity} vulnerabilities matched your live stack."
        )
        if report.downgraded_count:
            lines.append(
                f"  ({report.downgraded_count} lower-impact match(es) downgraded for your private homelab; "
                "run with '--min-severity low' to inspect them.)"
            )
    if report.feed_warnings:
        lines.append("Feed Warnings:")
        for warn in report.feed_warnings:
            lines.append(f"  - {warn}")
    if report.ai_remediation_prompt:
        lines.append("")
        lines.append("=== Copy-Paste AI Remediation Prompt ===")
        lines.append(report.ai_remediation_prompt)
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


@app.command("upgrade-node")
def upgrade_node_command(
    node: Annotated[
        str,
        typer.Option("--node", help="Target Proxmox VE node to upgrade serially."),
    ],
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run/--no-dry-run",
            help="Plan and validate without mutating infrastructure (defaults to --dry-run).",
        ),
    ] = True,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit structured Pydantic JSON for n8n/Ollama."),
    ] = False,
    verbose: Annotated[
        bool,
        typer.Option(
            "-v",
            "--verbose",
            help="Stream live timestamped step progress to stderr (keeps --json stdout clean).",
        ),
    ] = False,
    snapshot_dir: Annotated[
        Path | None,
        typer.Option(
            "--snapshot-dir",
            help="Directory to store persisted pre-upgrade guest power-state snapshots.",
        ),
    ] = None,
    rebalance_back: Annotated[
        bool,
        typer.Option(
            "--rebalance-back/--no-rebalance-back",
            help="Migrate live-migrated guests back to their home node after clean recovery.",
        ),
    ] = True,
    force_reboot: Annotated[
        bool,
        typer.Option(
            "--force-reboot",
            help="Reboot the node even if no new kernel or reboot-required flag is detected.",
        ),
    ] = False,
    env_file: Annotated[
        Path | None,
        typer.Option("--env-file", help="Optional path to a .env file."),
    ] = None,
) -> None:
    """Safely upgrade a single Proxmox VE node (defaults to --dry-run)."""
    try:
        orchestrator = build_orchestrator(
            env_file=env_file,
            snapshot_dir=snapshot_dir,
            verbose=verbose,
        )
        report = orchestrator.upgrade_node(
            node,
            dry_run=dry_run,
            rebalance_back=rebalance_back,
            force_reboot=force_reboot,
        )
    except ValidationError as exc:
        _emit_error("ConfigurationError", str(exc), json_output=json_output)
        raise typer.Exit(code=2) from exc
    except ProxmoxClientError as exc:
        _emit_error("ProxmoxClientError", str(exc), json_output=json_output)
        raise typer.Exit(code=2) from exc

    if json_output:
        typer.echo(report.model_dump_json(indent=2))
    else:
        typer.echo(_render_node_upgrade_text(report))

    if report.status == UpgradeStatus.FAILED:
        raise typer.Exit(code=1)


@app.command("upgrade-cluster")
def upgrade_cluster_command(
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run/--no-dry-run",
            help="Plan and validate without mutating infrastructure (defaults to --dry-run).",
        ),
    ] = True,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit structured Pydantic JSON for n8n/Ollama."),
    ] = False,
    verbose: Annotated[
        bool,
        typer.Option(
            "-v",
            "--verbose",
            help="Stream live timestamped step progress to stderr (keeps --json stdout clean).",
        ),
    ] = False,
    order: Annotated[
        str | None,
        typer.Option(
            "--order",
            help="Optional comma-separated serial node upgrade order (e.g. pve4,pve02,pve1,pve-calc).",
        ),
    ] = None,
    skip_nodes: Annotated[
        str | None,
        typer.Option(
            "--skip-nodes",
            help="Optional comma-separated node names to skip.",
        ),
    ] = None,
    snapshot_dir: Annotated[
        Path | None,
        typer.Option(
            "--snapshot-dir",
            help="Directory to store persisted pre-upgrade guest power-state snapshots.",
        ),
    ] = None,
    rebalance_back: Annotated[
        bool,
        typer.Option(
            "--rebalance-back/--no-rebalance-back",
            help="Migrate live-migrated guests back to their home node after clean recovery.",
        ),
    ] = True,
    force_reboot: Annotated[
        bool,
        typer.Option(
            "--force-reboot",
            help="Reboot nodes even if no new kernel or reboot-required flag is detected.",
        ),
    ] = False,
    env_file: Annotated[
        Path | None,
        typer.Option("--env-file", help="Optional path to a .env file."),
    ] = None,
) -> None:
    """Serially upgrade Proxmox VE nodes one at a time, halting immediately on any error."""
    try:
        orchestrator = build_orchestrator(
            env_file=env_file,
            snapshot_dir=snapshot_dir,
            verbose=verbose,
        )
        report = orchestrator.upgrade_cluster(
            dry_run=dry_run,
            order=_parse_csv_list(order),
            skip_nodes=_parse_csv_list(skip_nodes),
            rebalance_back=rebalance_back,
            force_reboot=force_reboot,
        )
    except ValidationError as exc:
        _emit_error("ConfigurationError", str(exc), json_output=json_output)
        raise typer.Exit(code=2) from exc
    except ProxmoxClientError as exc:
        _emit_error("ProxmoxClientError", str(exc), json_output=json_output)
        raise typer.Exit(code=2) from exc

    if json_output:
        typer.echo(report.model_dump_json(indent=2))
    else:
        typer.echo(_render_cluster_upgrade_text(report))

    if report.status == UpgradeStatus.FAILED:
        raise typer.Exit(code=1)


@app.command("upgrade-lxcs")
def upgrade_lxcs_command(
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run/--no-dry-run",
            help="Plan and validate without mutating LXC containers (defaults to --dry-run).",
        ),
    ] = True,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit structured Pydantic JSON for n8n/Ollama."),
    ] = False,
    verbose: Annotated[
        bool,
        typer.Option(
            "-v",
            "--verbose",
            help="Stream live timestamped step progress to stderr (keeps --json stdout clean).",
        ),
    ] = False,
    vmids: Annotated[
        str | None,
        typer.Option(
            "--vmids",
            help="Optional comma-separated LXC VMIDs to upgrade in order (e.g. 101,107).",
        ),
    ] = None,
    skip_vmids: Annotated[
        str | None,
        typer.Option(
            "--skip-vmids",
            help="Optional comma-separated LXC VMIDs to skip.",
        ),
    ] = None,
    restart_if_required: Annotated[
        bool,
        typer.Option(
            "--restart-if-required/--no-restart-if-required",
            help="Restart an LXC container only when /var/run/reboot-required is present.",
        ),
    ] = True,
    force_restart: Annotated[
        bool,
        typer.Option(
            "--force-restart",
            help="Restart each upgraded LXC container even without /var/run/reboot-required.",
        ),
    ] = False,
    env_file: Annotated[
        Path | None,
        typer.Option("--env-file", help="Optional path to a .env file."),
    ] = None,
) -> None:
    """Serially upgrade running LXC containers via pct exec, halting on any error."""
    try:
        parsed_vmids = _parse_csv_ints(vmids)
        parsed_skip_vmids = _parse_csv_ints(skip_vmids)
        orchestrator = build_lxc_orchestrator(env_file=env_file, verbose=verbose)
        report = orchestrator.upgrade_lxcs(
            dry_run=dry_run,
            vmids=parsed_vmids,
            skip_vmids=parsed_skip_vmids,
            restart_if_required=restart_if_required,
            force_restart=force_restart,
        )
    except (ValidationError, ValueError) as exc:
        _emit_error("ConfigurationError", str(exc), json_output=json_output)
        raise typer.Exit(code=2) from exc
    except ProxmoxClientError as exc:
        _emit_error("ProxmoxClientError", str(exc), json_output=json_output)
        raise typer.Exit(code=2) from exc

    if json_output:
        typer.echo(report.model_dump_json(indent=2))
    else:
        typer.echo(_render_lxc_upgrade_text(report))

    if report.status == UpgradeStatus.FAILED:
        raise typer.Exit(code=1)


@app.command("upgrade-vms")
def upgrade_vms_command(
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run/--no-dry-run",
            help="Plan and validate without mutating Linux VMs (defaults to --dry-run).",
        ),
    ] = True,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit structured Pydantic JSON for n8n/Ollama."),
    ] = False,
    verbose: Annotated[
        bool,
        typer.Option(
            "-v",
            "--verbose",
            help="Stream live timestamped step progress to stderr (keeps --json stdout clean).",
        ),
    ] = False,
    vmids: Annotated[
        str | None,
        typer.Option(
            "--vmids",
            help="Optional comma-separated QEMU VMIDs to upgrade in order (bypasses --tag filter).",
        ),
    ] = None,
    skip_vmids: Annotated[
        str | None,
        typer.Option(
            "--skip-vmids",
            help="Optional comma-separated QEMU VMIDs to skip.",
        ),
    ] = None,
    tag: Annotated[
        str,
        typer.Option(
            "--tag",
            help="Opt-in Proxmox tag required for automatic VM discovery (default: auto-upgrade).",
        ),
    ] = "auto-upgrade",
    reboot_if_required: Annotated[
        bool,
        typer.Option(
            "--reboot-if-required/--no-reboot-if-required",
            help="Reboot a VM only when /var/run/reboot-required or a new kernel is detected.",
        ),
    ] = True,
    force_reboot: Annotated[
        bool,
        typer.Option(
            "--force-reboot",
            help="Reboot each upgraded VM even if no reboot-required flag or new kernel is detected.",
        ),
    ] = False,
    env_file: Annotated[
        Path | None,
        typer.Option("--env-file", help="Optional path to a .env file."),
    ] = None,
) -> None:
    """Serially upgrade opt-in running Linux QEMU VMs with K3s drain and GPU checks."""
    try:
        parsed_vmids = _parse_csv_ints(vmids)
        parsed_skip_vmids = _parse_csv_ints(skip_vmids)
        orchestrator = build_vm_orchestrator(env_file=env_file, verbose=verbose)
        report = orchestrator.upgrade_vms(
            dry_run=dry_run,
            vmids=parsed_vmids,
            skip_vmids=parsed_skip_vmids,
            required_tag=tag.strip() or None,
            reboot_if_required=reboot_if_required,
            force_reboot=force_reboot,
        )
    except (ValidationError, ValueError) as exc:
        _emit_error("ConfigurationError", str(exc), json_output=json_output)
        raise typer.Exit(code=2) from exc
    except ProxmoxClientError as exc:
        _emit_error("ProxmoxClientError", str(exc), json_output=json_output)
        raise typer.Exit(code=2) from exc

    if json_output:
        typer.echo(report.model_dump_json(indent=2))
    else:
        typer.echo(_render_vm_upgrade_text(report))

    if report.status == UpgradeStatus.FAILED:
        raise typer.Exit(code=1)


@app.command("upgrade-k3s")
def upgrade_k3s_command(
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run/--no-dry-run",
            help="Plan and validate without mutating K3s nodes (defaults to --dry-run).",
        ),
    ] = True,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit structured Pydantic JSON for n8n/Ollama."),
    ] = False,
    verbose: Annotated[
        bool,
        typer.Option(
            "-v",
            "--verbose",
            help="Stream live timestamped step progress to stderr (keeps --json stdout clean).",
        ),
    ] = False,
    target_version: Annotated[
        str | None,
        typer.Option(
            "--target-version",
            help="Optional explicit K3s version tag (e.g. v1.36.5+k3s1). Defaults to latest patch in current minor channel.",
        ),
    ] = None,
    allow_minor_jump: Annotated[
        bool,
        typer.Option(
            "--allow-minor-jump",
            help="Permit a single +1 Kubernetes minor version step (manual upgrades only).",
        ),
    ] = False,
    skip_etcd_snapshot: Annotated[
        bool,
        typer.Option(
            "--skip-etcd-snapshot",
            help="Skip automatic pre-upgrade k3s etcd-snapshot save on etcd nodes.",
        ),
    ] = False,
    env_file: Annotated[
        Path | None,
        typer.Option("--env-file", help="Optional path to a .env file."),
    ] = None,
) -> None:
    """Serially upgrade K3s nodes (control-plane first, workers second) with SHA256 verification."""
    try:
        orchestrator = build_k3s_orchestrator(env_file=env_file, verbose=verbose)
        report = orchestrator.upgrade_k3s(
            dry_run=dry_run,
            target_version=target_version,
            allow_minor_jump=allow_minor_jump,
            skip_etcd_snapshot=skip_etcd_snapshot,
        )
    except (ValidationError, ValueError) as exc:
        _emit_error("ConfigurationError", str(exc), json_output=json_output)
        raise typer.Exit(code=2) from exc
    except ProxmoxClientError as exc:
        _emit_error("ProxmoxClientError", str(exc), json_output=json_output)
        raise typer.Exit(code=2) from exc

    if json_output:
        typer.echo(report.model_dump_json(indent=2))
    else:
        typer.echo(_render_k3s_upgrade_text(report))

    if report.status == UpgradeStatus.FAILED:
        raise typer.Exit(code=1)


@app.command("audit-k8s")
def audit_k8s_command(
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit structured K8sAuditReport JSON for n8n/Ollama."),
    ] = False,
    prompt_only: Annotated[
        bool,
        typer.Option(
            "--prompt-only",
            help="Print only the ready-to-paste AI upgrade guidance prompt.",
        ),
    ] = False,
    include_kube_system: Annotated[
        bool,
        typer.Option(
            "--include-kube-system",
            help="Include K3s-bundled kube-system workloads in the image audit.",
        ),
    ] = False,
    skip_namespaces: Annotated[
        str | None,
        typer.Option(
            "--skip-namespaces",
            help="Optional comma-separated Kubernetes namespaces to exclude.",
        ),
    ] = None,
    env_file: Annotated[
        Path | None,
        typer.Option("--env-file", help="Optional path to a .env file."),
    ] = None,
) -> None:
    """Read-only audit of K3s & workload image updates with a generated AI upgrade prompt."""
    try:
        auditor = build_k8s_auditor(env_file=env_file)
        report = auditor.audit(
            include_kube_system=include_kube_system,
            skip_namespaces=_parse_csv_list(skip_namespaces),
        )
    except (ValidationError, ValueError) as exc:
        _emit_error("ConfigurationError", str(exc), json_output=json_output)
        raise typer.Exit(code=2) from exc
    except K3sClientError as exc:
        _emit_error("K3sClientError", str(exc), json_output=json_output)
        raise typer.Exit(code=2) from exc

    if json_output:
        typer.echo(report.model_dump_json(indent=2))
    elif prompt_only:
        typer.echo(report.ai_upgrade_prompt)
    else:
        typer.echo(_render_k8s_audit_text(report))


@app.command("weekly-digest")
def weekly_digest_command(
    days: Annotated[
        int,
        typer.Option("--days", min=1, max=90, help="Lookback window in days for archived runs (default: 7)."),
    ] = 7,
    runs_dir: Annotated[
        Path | None,
        typer.Option(
            "--runs-dir",
            help="Directory containing archived JSON run reports (defaults to CLUSTER_UPGRADER_RUNS_DIR).",
        ),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit structured WeeklySupervisorReport JSON for n8n/Ollama."),
    ] = False,
    prompt_only: Annotated[
        bool,
        typer.Option(
            "--prompt-only",
            help="Print only the ready-to-paste AI architectural review prompt (if any).",
        ),
    ] = False,
    skip_live: Annotated[
        bool,
        typer.Option(
            "--skip-live",
            help="Analyze archived run history only without querying live Proxmox/K3s APIs.",
        ),
    ] = False,
    env_file: Annotated[
        Path | None,
        typer.Option("--env-file", help="Optional path to a .env file."),
    ] = None,
) -> None:
    """Read-only weekly supervisor reviewing 7-day run archives, drift, HA placement, and major upgrades."""
    try:
        supervisor = build_weekly_supervisor(
            env_file=env_file,
            runs_dir=runs_dir,
            skip_live=skip_live,
        )
        report = supervisor.run_digest(window_days=days, skip_live=skip_live)
    except (ValidationError, ValueError) as exc:
        _emit_error("ConfigurationError", str(exc), json_output=json_output)
        raise typer.Exit(code=2) from exc
    except ProxmoxClientError as exc:
        _emit_error("ProxmoxClientError", str(exc), json_output=json_output)
        raise typer.Exit(code=2) from exc

    if json_output:
        typer.echo(report.model_dump_json(indent=2))
    elif prompt_only:
        typer.echo(report.ai_upgrade_prompt)
    else:
        typer.echo(_render_weekly_supervisor_text(report))


@app.command("audit-cves")
def audit_cves_command(
    min_severity: Annotated[
        str,
        typer.Option(
            "--min-severity",
            help=(
                "Minimum homelab criticality to report: 'critical' (default), 'high', "
                "'moderate', or 'low' (inspects downgraded local/LAN-only CVEs)."
            ),
        ),
    ] = "critical",
    kev_days: Annotated[
        int,
        typer.Option(
            "--kev-days",
            min=1,
            max=365,
            help="Lookback window in days for newly added CISA KEV zero-day entries (default: 30).",
        ),
    ] = 30,
    record_seen: Annotated[
        bool,
        typer.Option(
            "--record-seen/--no-record-seen",
            help="Persist newly alerted CVE IDs to seen_cves.json for daily deduplication.",
        ),
    ] = False,
    include_seen: Annotated[
        bool,
        typer.Option(
            "--include-seen",
            help="Include previously alerted CVEs in output instead of only new matches.",
        ),
    ] = False,
    seen_file: Annotated[
        Path | None,
        typer.Option(
            "--seen-file",
            help="Optional path to seen_cves.json deduplication state file.",
        ),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit structured CveAuditReport JSON for n8n/Ollama."),
    ] = False,
    prompt_only: Annotated[
        bool,
        typer.Option(
            "--prompt-only",
            help="Print only the ready-to-paste AI emergency remediation prompt (if any).",
        ),
    ] = False,
    env_file: Annotated[
        Path | None,
        typer.Option("--env-file", help="Optional path to a .env file."),
    ] = None,
) -> None:
    """Poll OSV.dev and CISA KEV and alert on vulnerabilities by HOMELAB criticality."""
    sev_norm = min_severity.strip().lower()
    if sev_norm not in ("critical", "high", "moderate", "low"):
        _emit_error(
            "ConfigurationError",
            f"--min-severity must be one of 'critical', 'high', 'moderate', or 'low', got {min_severity!r}.",
            json_output=json_output,
        )
        raise typer.Exit(code=2)

    try:
        auditor = build_cve_auditor(env_file=env_file, seen_file=seen_file)
        report = auditor.audit(
            min_severity=sev_norm,  # type: ignore[arg-type]
            kev_window_days=kev_days,
            record_seen=record_seen,
            include_seen=include_seen,
        )
    except (ValidationError, ValueError) as exc:
        _emit_error("ConfigurationError", str(exc), json_output=json_output)
        raise typer.Exit(code=2) from exc
    except ProxmoxClientError as exc:
        _emit_error("ProxmoxClientError", str(exc), json_output=json_output)
        raise typer.Exit(code=2) from exc

    if json_output:
        typer.echo(report.model_dump_json(indent=2))
    elif prompt_only:
        typer.echo(report.ai_remediation_prompt)
    else:
        typer.echo(_render_cve_audit_text(report))


@app.command("summarize")
def summarize_command(
    input_file: Annotated[
        Path | None,
        typer.Option(
            "--input",
            "-i",
            help="Path to a cluster-upgrader JSON report file (reads stdin when omitted).",
        ),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            help="Emit compact Pydantic JSON (for Ollama/n8n) instead of plain fallback text.",
        ),
    ] = False,
) -> None:
    """Compact any cluster-upgrader JSON report for Ollama triage and fallback notifications."""
    try:
        raw_text = (
            input_file.expanduser().read_text(encoding="utf-8")
            if input_file is not None
            else sys.stdin.read()
        )
        summary = summarize_any_json(raw_text)
    except (OSError, ValueError, ValidationError) as exc:
        _emit_error("SummaryError", str(exc), json_output=json_output)
        raise typer.Exit(code=2) from exc

    if json_output:
        typer.echo(summary.model_dump_json(indent=2))
    else:
        typer.echo(f"{summary.notification_subject}\n\n{summary.fallback_body}")


if __name__ == "__main__":
    app()

"""Deterministic report compaction for Ollama triage and fallback notifications."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from cluster_upgrader.models import (
    CliErrorReport,
    ClusterUpgradeReport,
    CompactNodeSummary,
    CompactUpgradeSummary,
    FailureDiagnostics,
    GateStatus,
    NodeUpgradeReport,
    PreflightReport,
    UpgradeStatus,
)

_KEY_PACKAGE_PREFIXES = (
    "pve-manager",
    "proxmox-ve",
    "proxmox-kernel-",
    "pve-kernel-",
    "pve-qemu-kvm",
    "qemu-server",
    "pve-cluster",
    "pve-container",
    "base-files",
    "ceph-",
    "linux-image-",
)


def _filter_key_packages(packages: list[str]) -> list[str]:
    return [pkg for pkg in packages if pkg.startswith(_KEY_PACKAGE_PREFIXES)]


def _compute_steps_duration(report: NodeUpgradeReport) -> float:
    if not report.steps:
        return 0.0
    start = min(step.started_at for step in report.steps)
    end = max(step.finished_at for step in report.steps)
    return round(max((end - start).total_seconds(), 0.0), 1)


def _extract_kernel_change(details: dict[str, Any], packages: list[str]) -> str | None:
    running = details.get("running_kernel")
    latest = details.get("latest_installed_kernel")
    new_kernel_pkgs = [
        pkg
        for pkg in packages
        if pkg.startswith(("proxmox-kernel-", "pve-kernel-"))
        and any(char.isdigit() for char in pkg)
        and pkg.count("-") >= 3
    ]
    if running and new_kernel_pkgs:
        return f"{running} -> {new_kernel_pkgs[-1]}"
    if running and latest and running != latest:
        return f"{running} -> {latest}"
    if running:
        return str(running)
    return None


def summarize_node_report(report: NodeUpgradeReport) -> CompactNodeSummary:
    """Compact a single ``NodeUpgradeReport`` into a token-efficient node summary."""
    inspect_step = next((s for s in report.steps if s.step == "inspect_host_upgrade"), None)
    details = inspect_step.details if inspect_step is not None else {}

    packages = [str(p) for p in details.get("upgradable_packages") or []]
    pve_inst = details.get("pve_installed_version")
    pve_cand = details.get("pve_candidate_version")
    pve_change: str | None = None
    if pve_inst and pve_cand:
        pve_change = f"{pve_inst} -> {pve_cand}" if pve_inst != pve_cand else f"{pve_inst} (unchanged)"
    elif pve_inst:
        pve_change = str(pve_inst)

    migrated = [
        f"{g.name}({g.vmid})->{g.current_node}"
        + (" [rebalanced]" if g.rebalanced_back else "")
        for g in report.migrated_guests
    ]

    return CompactNodeSummary(
        node=report.node,
        status=report.status.value,
        duration_seconds=_compute_steps_duration(report),
        pve_version_change=pve_change,
        kernel_change=_extract_kernel_change(details, packages),
        upgradable_package_count=len(packages),
        key_packages=_filter_key_packages(packages),
        reboot_required=bool(details.get("reboot_required", False)),
        migrated_guests=migrated,
        restarted_vmids=list(report.restarted_vmids),
        skipped_stopped_vmids=list(report.skipped_stopped_vmids),
        failed_step=report.diagnostics.failed_step if report.diagnostics else None,
        error_message=report.diagnostics.error_message if report.diagnostics else None,
    )


def render_notification_subject(
    *,
    scope: str,
    dry_run: bool,
    status: str,
    updates_pending: bool,
    action_required: bool,
    node_count: int,
    halted_on_node: str | None,
) -> str:
    """Build a concise, deterministic subject/title for Email and Home Assistant."""
    mode = "Dry-Run" if dry_run else "Rolling Upgrade"
    if action_required:
        if halted_on_node:
            return f"[cluster-upgrader] ACTION REQUIRED: {mode} HALTED on {halted_on_node}"
        return f"[cluster-upgrader] ACTION REQUIRED: {scope} {status.upper()}"
    if dry_run:
        if updates_pending:
            return f"[cluster-upgrader] {mode}: Updates pending ({node_count} node(s))"
        return f"[cluster-upgrader] {mode}: All nodes up to date"
    if status == UpgradeStatus.UP_TO_DATE.value:
        return f"[cluster-upgrader] {mode}: All {node_count} node(s) already up to date"
    return f"[cluster-upgrader] {mode} {status.upper()} ({node_count} node(s))"


def render_fallback_body(
    *,
    scope: str,
    dry_run: bool,
    status: str,
    total_duration_seconds: float,
    nodes: list[CompactNodeSummary],
    halted_on_node: str | None,
    diagnostics: FailureDiagnostics | None,
    extra_lines: list[str] | None = None,
) -> str:
    """Render a clean deterministic notification body used when Ollama is unreachable."""
    mode = "DRY-RUN" if dry_run else "LIVE EXECUTE"
    lines = [
        f"Outcome: {status.upper()} ({scope}, {mode})",
        f"Duration: {total_duration_seconds:.1f}s",
    ]
    if halted_on_node:
        lines.append(f"Halted on node: {halted_on_node}")

    if nodes:
        lines.append("")
        lines.append("Nodes:")
        for item in nodes:
            parts = [f"{item.node}: {item.status.upper()}"]
            if item.pve_version_change:
                parts.append(f"PVE {item.pve_version_change}")
            if item.upgradable_package_count:
                parts.append(f"{item.upgradable_package_count} pkg(s)")
            if item.reboot_required:
                parts.append("reboot")
            if item.migrated_guests:
                parts.append(f"migrated={', '.join(item.migrated_guests)}")
            if item.restarted_vmids:
                parts.append(f"restarted={item.restarted_vmids}")
            lines.append("  - " + " | ".join(parts))
            if item.key_packages:
                lines.append(f"    key packages: {', '.join(item.key_packages)}")

    if extra_lines:
        lines.append("")
        lines.extend(extra_lines)

    if diagnostics is not None:
        lines.append("")
        lines.append("Failure Diagnostics (No Automated Rollback):")
        lines.append(f"  - Failed step: {diagnostics.failed_step} ({diagnostics.error_type})")
        lines.append(f"  - Error: {diagnostics.error_message}")
        lines.append(f"  - Ceph noout active: {diagnostics.ceph_noout_active}")
        if diagnostics.cordoned_k3s_nodes:
            lines.append(f"  - Cordoned K3s nodes: {', '.join(diagnostics.cordoned_k3s_nodes)}")
        if diagnostics.migrated_guests:
            peers = ", ".join(
                f"{g.name}({g.vmid}) on {g.current_node}" for g in diagnostics.migrated_guests
            )
            lines.append(f"  - Migrated guests on peers: {peers}")
        if diagnostics.snapshot_path:
            lines.append(f"  - Power-state snapshot: {diagnostics.snapshot_path}")
        if diagnostics.operator_guidance:
            lines.append("  - Operator guidance:")
            for tip in diagnostics.operator_guidance:
                lines.append(f"      * {tip}")

    return "\n".join(lines)


def summarize_node_upgrade(report: NodeUpgradeReport) -> CompactUpgradeSummary:
    """Build a ``CompactUpgradeSummary`` from a single ``NodeUpgradeReport``."""
    node_summary = summarize_node_report(report)
    updates_pending = (
        node_summary.upgradable_package_count > 0 or node_summary.reboot_required
    )
    action_required = report.status == UpgradeStatus.FAILED
    halted_on = report.node if action_required else None

    subject = render_notification_subject(
        scope="node",
        dry_run=report.dry_run,
        status=report.status.value,
        updates_pending=updates_pending,
        action_required=action_required,
        node_count=1,
        halted_on_node=halted_on,
    )
    body = render_fallback_body(
        scope="node",
        dry_run=report.dry_run,
        status=report.status.value,
        total_duration_seconds=node_summary.duration_seconds,
        nodes=[node_summary],
        halted_on_node=halted_on,
        diagnostics=report.diagnostics,
    )
    return CompactUpgradeSummary(
        timestamp=report.timestamp,
        scope="node",
        dry_run=report.dry_run,
        status=report.status.value,
        updates_pending=updates_pending,
        action_required=action_required,
        total_duration_seconds=node_summary.duration_seconds,
        planned_order=[report.node],
        nodes=[node_summary],
        halted_on_node=halted_on,
        diagnostics=report.diagnostics,
        notification_subject=subject,
        fallback_body=body,
    )


def summarize_cluster_upgrade(report: ClusterUpgradeReport) -> CompactUpgradeSummary:
    """Build a ``CompactUpgradeSummary`` from a ``ClusterUpgradeReport``."""
    node_summaries = [summarize_node_report(nr) for nr in report.node_reports]
    total_duration = round(sum(n.duration_seconds for n in node_summaries), 1)
    updates_pending = any(
        n.upgradable_package_count > 0 or n.reboot_required for n in node_summaries
    )
    action_required = report.status == UpgradeStatus.FAILED

    subject = render_notification_subject(
        scope="cluster",
        dry_run=report.dry_run,
        status=report.status.value,
        updates_pending=updates_pending,
        action_required=action_required,
        node_count=len(node_summaries) or len(report.planned_order),
        halted_on_node=report.halted_on_node,
    )
    body = render_fallback_body(
        scope="cluster",
        dry_run=report.dry_run,
        status=report.status.value,
        total_duration_seconds=total_duration,
        nodes=node_summaries,
        halted_on_node=report.halted_on_node,
        diagnostics=report.diagnostics,
    )
    return CompactUpgradeSummary(
        timestamp=report.timestamp,
        scope="cluster",
        dry_run=report.dry_run,
        status=report.status.value,
        updates_pending=updates_pending,
        action_required=action_required,
        total_duration_seconds=total_duration,
        planned_order=list(report.planned_order),
        nodes=node_summaries,
        halted_on_node=report.halted_on_node,
        diagnostics=report.diagnostics,
        notification_subject=subject,
        fallback_body=body,
    )


def summarize_preflight(report: PreflightReport) -> CompactUpgradeSummary:
    """Build a ``CompactUpgradeSummary`` from a ``PreflightReport``."""
    failed_checks = [c for c in report.checks if c.status == GateStatus.FAIL]
    action_required = not report.passed
    status = "passed" if report.passed else "blocked"
    extra_lines = [
        f"  [{c.status.value.upper()}] {c.name}: {c.message}" for c in report.checks
    ]
    diagnostics: FailureDiagnostics | None = None
    if failed_checks:
        diagnostics = FailureDiagnostics(
            failed_step="preflight",
            error_type="PreflightBlocked",
            error_message=" | ".join(f"{c.name}: {c.message}" for c in failed_checks),
            operator_guidance=[
                "Resolve failing preflight gate(s) before attempting a live rolling upgrade."
            ],
        )

    subject = render_notification_subject(
        scope="preflight",
        dry_run=True,
        status=status,
        updates_pending=False,
        action_required=action_required,
        node_count=len(report.node_eligibility),
        halted_on_node=report.target_node if action_required else None,
    )
    body = render_fallback_body(
        scope="preflight",
        dry_run=True,
        status=status,
        total_duration_seconds=0.0,
        nodes=[],
        halted_on_node=report.target_node if action_required else None,
        diagnostics=diagnostics,
        extra_lines=["Preflight Checks:", *extra_lines],
    )
    return CompactUpgradeSummary(
        timestamp=report.timestamp,
        scope="preflight",
        dry_run=True,
        status=status,
        updates_pending=False,
        action_required=action_required,
        planned_order=[e.node for e in report.node_eligibility],
        halted_on_node=report.target_node if action_required else None,
        diagnostics=diagnostics,
        notification_subject=subject,
        fallback_body=body,
    )


def summarize_cli_error(report: CliErrorReport) -> CompactUpgradeSummary:
    """Build a ``CompactUpgradeSummary`` from a fatal ``CliErrorReport``."""
    diagnostics = FailureDiagnostics(
        failed_step="cli_startup",
        error_type=report.error_type,
        error_message=report.message,
        operator_guidance=[
            "Check Proxmox API reachability, credentials in proxmox.env, and network connectivity."
        ],
    )
    subject = f"[cluster-upgrader] ACTION REQUIRED: {report.error_type}"
    body = render_fallback_body(
        scope="error",
        dry_run=False,
        status="error",
        total_duration_seconds=0.0,
        nodes=[],
        halted_on_node=None,
        diagnostics=diagnostics,
    )
    return CompactUpgradeSummary(
        timestamp=report.timestamp,
        scope="error",
        dry_run=False,
        status="error",
        updates_pending=False,
        action_required=True,
        diagnostics=diagnostics,
        notification_subject=subject,
        fallback_body=body,
    )


def summarize_any_json(raw_json: str) -> CompactUpgradeSummary:
    """Parse any ``cluster-upgrader --json`` report and return a ``CompactUpgradeSummary``."""
    try:
        payload = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Input is not valid JSON: {exc}") from exc

    if not isinstance(payload, dict):
        raise ValueError("Expected a JSON object from cluster-upgrader output.")

    if "node_reports" in payload:
        return summarize_cluster_upgrade(ClusterUpgradeReport.model_validate(payload))
    if "node" in payload and "steps" in payload:
        return summarize_node_upgrade(NodeUpgradeReport.model_validate(payload))
    if "checks" in payload and "node_eligibility" in payload:
        return summarize_preflight(PreflightReport.model_validate(payload))
    if "error_type" in payload and "message" in payload:
        return summarize_cli_error(CliErrorReport.model_validate(payload))

    raise ValueError(
        "Unrecognized cluster-upgrader JSON report schema "
        f"(top-level keys: {sorted(payload.keys())})."
    )

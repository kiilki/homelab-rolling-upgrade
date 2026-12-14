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
    CveAuditReport,
    FailureDiagnostics,
    GateStatus,
    K3sClusterUpgradeReport,
    K3sNodeUpgradeReport,
    K8sAuditReport,
    LxcContainerUpgradeReport,
    LxcUpgradeClusterReport,
    NodeUpgradeReport,
    PreflightReport,
    UpgradeStatus,
    UpgradeStepRecord,
    VmGuestUpgradeReport,
    VmUpgradeClusterReport,
    WeeklySupervisorReport,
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

_LXC_KEY_PACKAGE_PREFIXES = (
    "base-files",
    "proxmox-backup-server",
    "proxmox-backup-",
    "tailscale",
    "prometheus",
    "grafana",
    "openssl",
    "libc6",
    "systemd",
    "adguard",
    "busybox",
    "musl",
    "openssh",
)

_VM_KEY_PACKAGE_PREFIXES = (
    "linux-image-",
    "linux-headers-",
    "nvidia-",
    "base-files",
    "openssl",
    "libc6",
    "systemd",
    "containerd",
    "docker-",
    "openssh",
    "qemu-guest-agent",
)


def _filter_key_packages(packages: list[str]) -> list[str]:
    return [pkg for pkg in packages if pkg.startswith(_KEY_PACKAGE_PREFIXES)]


def _filter_lxc_key_packages(packages: list[str]) -> list[str]:
    return [pkg for pkg in packages if pkg.startswith(_LXC_KEY_PACKAGE_PREFIXES)]


def _filter_vm_key_packages(packages: list[str]) -> list[str]:
    return [pkg for pkg in packages if pkg.startswith(_VM_KEY_PACKAGE_PREFIXES)]


def _compute_steps_duration(steps: list[UpgradeStepRecord]) -> float:
    if not steps:
        return 0.0
    start = min(step.started_at for step in steps)
    end = max(step.finished_at for step in steps)
    return round(max((end - start).total_seconds(), 0.0), 1)


def _extract_kernel_change(details: dict[str, Any], packages: list[str]) -> str | None:
    running = details.get("running_kernel")
    latest = details.get("latest_installed_kernel")
    new_kernel_pkgs = [
        pkg
        for pkg in packages
        if pkg.startswith(("proxmox-kernel-", "pve-kernel-", "linux-image-"))
        and any(char.isdigit() for char in pkg)
        and pkg.count("-") >= 2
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
        duration_seconds=_compute_steps_duration(report.steps),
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


def summarize_lxc_container_report(report: LxcContainerUpgradeReport) -> CompactNodeSummary:
    """Compact a single ``LxcContainerUpgradeReport`` into a token-efficient summary."""
    inspect_step = next((s for s in report.steps if s.step == "inspect_lxc_upgrade"), None)
    details = inspect_step.details if inspect_step is not None else {}

    packages = [str(p) for p in details.get("upgradable_packages") or []]
    pbs_inst = details.get("pbs_installed")
    pbs_cand = details.get("pbs_candidate")
    os_id = details.get("os_id")
    os_ver = details.get("os_version_id")
    pkg_mgr = details.get("package_manager")

    version_label: str | None = None
    if pbs_inst and pbs_cand:
        version_label = (
            f"PBS {pbs_inst} -> {pbs_cand}"
            if pbs_inst != pbs_cand
            else f"PBS {pbs_inst} (unchanged)"
        )
    elif os_id and os_ver:
        version_label = f"{os_id} {os_ver}" + (f" ({pkg_mgr})" if pkg_mgr else "")
    elif os_id:
        version_label = str(os_id)

    return CompactNodeSummary(
        node=f"lxc/{report.vmid} ({report.name}@{report.node})",
        status=report.status.value,
        duration_seconds=_compute_steps_duration(report.steps),
        pve_version_change=version_label,
        upgradable_package_count=len(packages),
        key_packages=_filter_lxc_key_packages(packages),
        reboot_required=bool(details.get("reboot_required", False) or report.restarted),
        restarted_vmids=[report.vmid] if report.restarted else [],
        failed_step=report.diagnostics.failed_step if report.diagnostics else None,
        error_message=report.diagnostics.error_message if report.diagnostics else None,
    )


def summarize_vm_guest_report(report: VmGuestUpgradeReport) -> CompactNodeSummary:
    """Compact a single ``VmGuestUpgradeReport`` into a token-efficient summary."""
    inspect_step = next((s for s in report.steps if s.step == "inspect_vm_upgrade"), None)
    details = inspect_step.details if inspect_step is not None else {}

    packages = [str(p) for p in details.get("upgradable_packages") or []]
    os_id = details.get("os_id")
    os_ver = details.get("os_version_id")
    label_parts: list[str] = []
    if os_id and os_ver:
        label_parts.append(f"{os_id} {os_ver}")
    elif os_id:
        label_parts.append(str(os_id))
    if report.k3s_node_name:
        label_parts.append(f"K3s:{report.k3s_node_name}")
    if report.gpu_verified is True:
        label_parts.append("GPU OK")
    if report.ollama_verified is True:
        label_parts.append("Ollama OK")

    return CompactNodeSummary(
        node=f"vm/{report.vmid} ({report.name}@{report.node})",
        status=report.status.value,
        duration_seconds=_compute_steps_duration(report.steps),
        pve_version_change=" | ".join(label_parts) if label_parts else None,
        kernel_change=_extract_kernel_change(details, packages),
        upgradable_package_count=len(packages),
        key_packages=_filter_vm_key_packages(packages),
        reboot_required=bool(details.get("reboot_required", False) or report.rebooted),
        restarted_vmids=[report.vmid] if report.rebooted else [],
        failed_step=report.diagnostics.failed_step if report.diagnostics else None,
        error_message=report.diagnostics.error_message if report.diagnostics else None,
    )


def summarize_k3s_node_report(report: K3sNodeUpgradeReport) -> CompactNodeSummary:
    """Compact a single ``K3sNodeUpgradeReport`` into a token-efficient summary."""
    version_parts: list[str] = []
    has_change = bool(
        report.current_version
        and report.target_version
        and report.current_version != report.target_version
    )
    if report.current_version and report.target_version:
        if has_change:
            version_parts.append(f"{report.current_version} -> {report.target_version}")
        else:
            version_parts.append(f"{report.current_version} (unchanged)")
    elif report.current_version:
        version_parts.append(report.current_version)
    if report.service_name:
        version_parts.append(report.service_name)
    if report.etcd_snapshot_name:
        version_parts.append(f"etcd-snap:{report.etcd_snapshot_name}")

    return CompactNodeSummary(
        node=report.node_name,
        status=report.status.value,
        duration_seconds=_compute_steps_duration(report.steps),
        pve_version_change=" | ".join(version_parts) if version_parts else None,
        upgradable_package_count=1 if has_change else 0,
        key_packages=["k3s"] if has_change else [],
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
    if scope == "lxc":
        mode = "LXC Dry-Run" if dry_run else "LXC Rolling Upgrade"
        unit = "LXC(s)"
        all_plural = "LXCs"
    elif scope == "vm":
        mode = "VM Dry-Run" if dry_run else "VM Rolling Upgrade"
        unit = "VM(s)"
        all_plural = "VMs"
    elif scope == "k3s":
        mode = "K3s Dry-Run" if dry_run else "K3s Rolling Upgrade"
        unit = "K3s node(s)"
        all_plural = "K3s nodes"
    else:
        mode = "Dry-Run" if dry_run else "Rolling Upgrade"
        unit = "node(s)"
        all_plural = "nodes"

    if action_required:
        if halted_on_node:
            return f"[cluster-upgrader] ACTION REQUIRED: {mode} HALTED on {halted_on_node}"
        return f"[cluster-upgrader] ACTION REQUIRED: {scope} {status.upper()}"
    if dry_run:
        if updates_pending:
            return f"[cluster-upgrader] {mode}: Updates pending ({node_count} {unit})"
        return f"[cluster-upgrader] {mode}: All {all_plural} up to date"
    if status == UpgradeStatus.UP_TO_DATE.value:
        return f"[cluster-upgrader] {mode}: All {node_count} {unit} already up to date"
    return f"[cluster-upgrader] {mode} {status.upper()} ({node_count} {unit})"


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
    is_lxc = scope == "lxc"
    is_vm = scope == "vm"
    is_k3s = scope == "k3s"
    is_non_pve_scope = is_lxc or is_vm or is_k3s
    lines = [
        f"Outcome: {status.upper()} ({scope}, {mode})",
        f"Duration: {total_duration_seconds:.1f}s",
    ]
    if halted_on_node:
        target_label = "container" if is_lxc else ("VM" if is_vm else ("K3s node" if is_k3s else "node"))
        lines.append(f"Halted on {target_label}: {halted_on_node}")

    if nodes:
        lines.append("")
        lines.append(
            "Containers:"
            if is_lxc
            else ("VMs:" if is_vm else ("K3s Nodes:" if is_k3s else "Nodes:"))
        )
        for item in nodes:
            parts = [f"{item.node}: {item.status.upper()}"]
            if item.pve_version_change:
                parts.append(
                    item.pve_version_change if is_non_pve_scope else f"PVE {item.pve_version_change}"
                )
            if item.upgradable_package_count and not is_k3s:
                parts.append(f"{item.upgradable_package_count} pkg(s)")
            if item.reboot_required:
                parts.append("restart" if is_lxc else "reboot")
            if item.migrated_guests:
                parts.append(f"migrated={', '.join(item.migrated_guests)}")
            if item.restarted_vmids and not is_non_pve_scope:
                parts.append(f"restarted={item.restarted_vmids}")
            lines.append("  - " + " | ".join(parts))
            if item.key_packages and not is_k3s:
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


def summarize_lxc_cluster_upgrade(report: LxcUpgradeClusterReport) -> CompactUpgradeSummary:
    """Build a ``CompactUpgradeSummary`` from an ``LxcUpgradeClusterReport``."""
    container_summaries = [summarize_lxc_container_report(cr) for cr in report.container_reports]
    total_duration = round(sum(c.duration_seconds for c in container_summaries), 1)
    updates_pending = any(
        c.upgradable_package_count > 0 or c.reboot_required for c in container_summaries
    )
    action_required = report.status == UpgradeStatus.FAILED
    halted_label = f"lxc/{report.halted_on_vmid}" if report.halted_on_vmid is not None else None
    planned_order = [f"lxc/{vid}" for vid in report.planned_vmids]

    extra_lines: list[str] | None = None
    if report.skipped_stopped_vmids:
        extra_lines = [
            f"Skipped pre-stopped/template LXCs (Invariant 5): {report.skipped_stopped_vmids}"
        ]

    subject = render_notification_subject(
        scope="lxc",
        dry_run=report.dry_run,
        status=report.status.value,
        updates_pending=updates_pending,
        action_required=action_required,
        node_count=len(container_summaries) or len(planned_order),
        halted_on_node=halted_label,
    )
    body = render_fallback_body(
        scope="lxc",
        dry_run=report.dry_run,
        status=report.status.value,
        total_duration_seconds=total_duration,
        nodes=container_summaries,
        halted_on_node=halted_label,
        diagnostics=report.diagnostics,
        extra_lines=extra_lines,
    )
    return CompactUpgradeSummary(
        timestamp=report.timestamp,
        scope="lxc",
        dry_run=report.dry_run,
        status=report.status.value,
        updates_pending=updates_pending,
        action_required=action_required,
        total_duration_seconds=total_duration,
        planned_order=planned_order,
        nodes=container_summaries,
        halted_on_node=halted_label,
        diagnostics=report.diagnostics,
        notification_subject=subject,
        fallback_body=body,
    )


def summarize_vm_cluster_upgrade(report: VmUpgradeClusterReport) -> CompactUpgradeSummary:
    """Build a ``CompactUpgradeSummary`` from a ``VmUpgradeClusterReport``."""
    vm_summaries = [summarize_vm_guest_report(vr) for vr in report.vm_reports]
    total_duration = round(sum(v.duration_seconds for v in vm_summaries), 1)
    updates_pending = any(
        v.upgradable_package_count > 0 or v.reboot_required for v in vm_summaries
    )
    action_required = report.status == UpgradeStatus.FAILED
    halted_label = f"vm/{report.halted_on_vmid}" if report.halted_on_vmid is not None else None
    planned_order = [f"vm/{vid}" for vid in report.planned_vmids]

    extra_lines: list[str] = []
    if report.skipped_stopped_vmids:
        extra_lines.append(
            f"Skipped pre-stopped/template VMs (Invariant 5): {report.skipped_stopped_vmids}"
        )
    if report.skipped_untagged_vmids:
        tag_label = report.required_tag or "auto-upgrade"
        extra_lines.append(
            f"Skipped untagged VMs (missing '{tag_label}' tag): {report.skipped_untagged_vmids}"
        )

    subject = render_notification_subject(
        scope="vm",
        dry_run=report.dry_run,
        status=report.status.value,
        updates_pending=updates_pending,
        action_required=action_required,
        node_count=len(vm_summaries) or len(planned_order),
        halted_on_node=halted_label,
    )
    body = render_fallback_body(
        scope="vm",
        dry_run=report.dry_run,
        status=report.status.value,
        total_duration_seconds=total_duration,
        nodes=vm_summaries,
        halted_on_node=halted_label,
        diagnostics=report.diagnostics,
        extra_lines=extra_lines or None,
    )
    return CompactUpgradeSummary(
        timestamp=report.timestamp,
        scope="vm",
        dry_run=report.dry_run,
        status=report.status.value,
        updates_pending=updates_pending,
        action_required=action_required,
        total_duration_seconds=total_duration,
        planned_order=planned_order,
        nodes=vm_summaries,
        halted_on_node=halted_label,
        diagnostics=report.diagnostics,
        notification_subject=subject,
        fallback_body=body,
    )


def summarize_k3s_cluster_upgrade(report: K3sClusterUpgradeReport) -> CompactUpgradeSummary:
    """Build a ``CompactUpgradeSummary`` from a ``K3sClusterUpgradeReport``."""
    node_summaries = [summarize_k3s_node_report(nr) for nr in report.k3s_node_reports]
    total_duration = round(sum(n.duration_seconds for n in node_summaries), 1)
    updates_pending = any(n.upgradable_package_count > 0 for n in node_summaries)
    action_required = report.status == UpgradeStatus.FAILED

    extra_lines: list[str] = []
    if report.channel and report.current_version and report.target_version:
        extra_lines.append(
            f"K3s channel: {report.channel} ({report.current_version} -> {report.target_version})"
        )

    subject = render_notification_subject(
        scope="k3s",
        dry_run=report.dry_run,
        status=report.status.value,
        updates_pending=updates_pending,
        action_required=action_required,
        node_count=len(node_summaries) or len(report.planned_nodes),
        halted_on_node=report.halted_on_node,
    )
    body = render_fallback_body(
        scope="k3s",
        dry_run=report.dry_run,
        status=report.status.value,
        total_duration_seconds=total_duration,
        nodes=node_summaries,
        halted_on_node=report.halted_on_node,
        diagnostics=report.diagnostics,
        extra_lines=extra_lines or None,
    )
    return CompactUpgradeSummary(
        timestamp=report.timestamp,
        scope="k3s",
        dry_run=report.dry_run,
        status=report.status.value,
        updates_pending=updates_pending,
        action_required=action_required,
        total_duration_seconds=total_duration,
        planned_order=list(report.planned_nodes),
        nodes=node_summaries,
        halted_on_node=report.halted_on_node,
        diagnostics=report.diagnostics,
        notification_subject=subject,
        fallback_body=body,
    )


def summarize_k8s_audit(report: K8sAuditReport) -> CompactUpgradeSummary:
    """Build a ``CompactUpgradeSummary`` from a read-only ``K8sAuditReport``."""
    compact_items: list[CompactNodeSummary] = []
    body_lines: list[str] = []

    if report.k3s:
        k3s = report.k3s
        body_lines.append(
            f"K3s Cluster: {k3s.current_version} ({k3s.node_count} node(s), {k3s.architecture})"
        )
        if k3s.patch_update_available and k3s.latest_patch_version:
            compact_items.append(
                CompactNodeSummary(
                    node="k3s/cluster (patch)",
                    status="patch",
                    pve_version_change=f"{k3s.current_version} -> {k3s.latest_patch_version}",
                    upgradable_package_count=1,
                    key_packages=["k3s"],
                )
            )
            body_lines.append(
                f"  - K3s patch available: {k3s.current_version} -> {k3s.latest_patch_version}"
            )
        if k3s.minor_update_available:
            target_minor = k3s.next_minor_version or k3s.stable_version
            compact_items.append(
                CompactNodeSummary(
                    node="k3s/cluster (minor)",
                    status="minor",
                    pve_version_change=f"{k3s.current_version} -> {target_minor}",
                    upgradable_package_count=1,
                    key_packages=["k3s"],
                )
            )
            body_lines.append(
                f"  - K3s next minor available: {k3s.current_version} -> {target_minor}"
            )

    outdated = [
        w
        for w in report.workloads
        if w.update_status in ("patch", "minor", "major", "digest_update")
    ]
    if outdated:
        body_lines.append("")
        body_lines.append("Outdated Kubernetes Workloads:")
        for item in outdated:
            change = (
                f"{item.image} (new digest)"
                if item.update_status == "digest_update"
                else f"{item.image} -> {item.latest_tag} ({item.update_status})"
            )
            compact_items.append(
                CompactNodeSummary(
                    node=f"{item.namespace}/{item.workload_name} [{item.tier}, {item.install_method}]",
                    status=item.update_status,
                    pve_version_change=change,
                    upgradable_package_count=1,
                    key_packages=[item.container_name],
                )
            )
            body_lines.append(
                f"  - {item.namespace}/{item.workload_name} ({item.tier}, {item.install_method}): {change}"
            )
    else:
        body_lines.append("")
        body_lines.append("All audited Kubernetes workloads are up to date.")

    if report.unchecked_count:
        body_lines.append(f"Unchecked/local images skipped: {report.unchecked_count}")

    if report.updates_available and report.ai_upgrade_prompt:
        body_lines.append("")
        body_lines.append("--- Copy-Paste AI Upgrade Prompt ---")
        body_lines.append(report.ai_upgrade_prompt)

    subject = (
        f"[cluster-upgrader] K8s Update Advisor: {report.update_count} update(s) available"
        if report.updates_available
        else "[cluster-upgrader] K8s Update Advisor: All K8s components up to date"
    )
    return CompactUpgradeSummary(
        timestamp=report.timestamp,
        scope="k8s_audit",
        dry_run=True,
        status="updates_available" if report.updates_available else "up_to_date",
        updates_pending=report.updates_available,
        action_required=False,
        nodes=compact_items,
        notification_subject=subject,
        fallback_body="\n".join(body_lines),
        ai_upgrade_prompt=report.ai_upgrade_prompt,
    )


def summarize_weekly_supervisor(report: WeeklySupervisorReport) -> CompactUpgradeSummary:
    """Build a ``CompactUpgradeSummary`` from a ``WeeklySupervisorReport``."""
    compact_items: list[CompactNodeSummary] = []
    for sc in report.scorecards:
        compact_items.append(
            CompactNodeSummary(
                node=f"layer/{sc.layer}",
                status=sc.last_status or "missing",
                pve_version_change=(
                    f"{sc.runs_total} run(s): ok={sc.succeeded}, "
                    f"up_to_date={sc.up_to_date}, dry_run={sc.dry_run}, failed={sc.failed}"
                ),
                upgradable_package_count=sc.failed,
            )
        )
    for finding in report.findings:
        if finding.severity in ("warn", "critical"):
            compact_items.append(
                CompactNodeSummary(
                    node=f"finding/{finding.category}",
                    status=finding.severity,
                    pve_version_change=finding.title,
                    error_message=finding.details,
                )
            )

    body_lines = [
        f"Weekly Supervisor Digest ({report.window_days}d window): {report.overall_severity.upper()}",
        f"Archived reports scanned: {report.archived_files_scanned}",
        "",
        "Weekly Automation Scorecard:",
    ]
    for sc in report.scorecards:
        body_lines.append(
            f"  - {sc.layer}: {sc.runs_total} run(s) "
            f"(succeeded={sc.succeeded}, up_to_date={sc.up_to_date}, "
            f"dry_run={sc.dry_run}, failed={sc.failed})"
        )

    body_lines.append("")
    body_lines.append("Findings:")
    for finding in report.findings:
        body_lines.append(
            f"  - [{finding.severity.upper()}] ({finding.category}) {finding.title}: {finding.details}"
        )
        if finding.recommendation:
            body_lines.append(f"      -> {finding.recommendation}")

    if report.major_upgrade_backlog:
        body_lines.append("")
        body_lines.append("Major Upgrade & Lifecycle Backlog:")
        for item in report.major_upgrade_backlog:
            body_lines.append(f"  - {item}")

    if report.ai_upgrade_prompt:
        body_lines.append("")
        body_lines.append("--- Copy-Paste AI Architectural Review Prompt ---")
        body_lines.append(report.ai_upgrade_prompt)

    if report.overall_severity == "critical":
        subject = "[cluster-upgrader] ACTION REQUIRED: Weekly Supervisor CRITICAL"
    elif report.overall_severity == "warn":
        subject = "[cluster-upgrader] Weekly Supervisor Digest: Warnings & Review Items"
    else:
        subject = "[cluster-upgrader] Weekly Supervisor Digest: All Systems Healthy"

    return CompactUpgradeSummary(
        timestamp=report.timestamp,
        scope="weekly_supervisor",
        dry_run=True,
        status=report.overall_severity,
        updates_pending=report.overall_severity in ("warn", "critical"),
        action_required=report.overall_severity == "critical",
        nodes=compact_items,
        notification_subject=subject,
        fallback_body="\n".join(body_lines),
        ai_upgrade_prompt=report.ai_upgrade_prompt or None,
    )


def summarize_cve_audit(report: CveAuditReport) -> CompactUpgradeSummary:
    """Build a ``CompactUpgradeSummary`` from a read-only ``CveAuditReport``."""
    compact_items: list[CompactNodeSummary] = []
    downgraded_note = (
        f", {report.downgraded_count} downgraded for homelab"
        if report.downgraded_count
        else ""
    )
    body_lines = [
        f"CVE Security Watchdog (min_homelab_risk={report.min_severity.upper()}, "
        f"kev_window={report.kev_window_days}d): "
        f"{report.new_count} new match(es), {report.already_seen_count} previously seen{downgraded_note}",
        f"Homelab components scanned: {report.components_scanned}",
    ]

    if report.cve_findings:
        body_lines.append("")
        body_lines.append("Matched Vulnerabilities (ranked by Homelab Criticality):")
        for item in report.cve_findings:
            kev = " [CISA KEV]" if item.in_cisa_kev else ""
            score = f" CVSS {item.cvss_score:.1f}" if item.cvss_score is not None else ""
            ver = (
                f"{item.installed_version} -> {item.fixed_version}"
                if item.installed_version and item.fixed_version
                else (item.installed_version or "product match")
            )
            compact_items.append(
                CompactNodeSummary(
                    node=f"{item.cve_id} ({item.component})",
                    status=item.homelab_risk,
                    pve_version_change=f"{ver}{kev}",
                    error_message=item.summary,
                )
            )
            body_lines.append(
                f"  - [HOMELAB {item.homelab_risk.upper()} | Global: {item.severity.upper()}{score}{kev} | "
                f"{item.attack_vector}/{item.exposure}] {item.cve_id} on "
                f"{item.component} ({item.layer}, {ver}): {item.summary}"
            )
            if item.homelab_risk_reason:
                body_lines.append(f"      Homelab impact: {item.homelab_risk_reason}")
            body_lines.append(f"      -> {item.remediation_hint}")
    else:
        body_lines.append("")
        body_lines.append(
            f"No new homelab-{report.min_severity} vulnerabilities matched your live stack."
        )

    if report.feed_warnings:
        body_lines.append("")
        body_lines.append("Feed Warnings:")
        for warn in report.feed_warnings:
            body_lines.append(f"  - {warn}")

    if report.ai_remediation_prompt:
        body_lines.append("")
        body_lines.append("--- Copy-Paste AI Remediation Prompt ---")
        body_lines.append(report.ai_remediation_prompt)

    has_new = report.new_count > 0
    if has_new:
        kev_note = f" ({report.kev_match_count} CISA KEV)" if report.kev_match_count else ""
        subject = (
            f"[cluster-upgrader] SECURITY ALERT: {report.new_count} New Homelab-Critical CVE(s){kev_note}"
        )
    else:
        subject = "[cluster-upgrader] CVE Watchdog: No new Homelab-Critical vulnerabilities"

    return CompactUpgradeSummary(
        timestamp=report.timestamp,
        scope="cve_audit",
        dry_run=True,
        status="alert" if has_new else "clean",
        updates_pending=has_new,
        action_required=has_new,
        nodes=compact_items,
        notification_subject=subject,
        fallback_body="\n".join(body_lines),
        ai_upgrade_prompt=report.ai_remediation_prompt or None,
    )


def summarize_any_json(raw_json: str) -> CompactUpgradeSummary:
    """Parse any ``cluster-upgrader --json`` report and return a ``CompactUpgradeSummary``."""
    try:
        payload = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Input is not valid JSON: {exc}") from exc

    if not isinstance(payload, dict):
        raise ValueError("Expected a JSON object from cluster-upgrader output.")

    if "cve_findings" in payload:
        return summarize_cve_audit(CveAuditReport.model_validate(payload))
    if "scorecards" in payload and "findings" in payload:
        return summarize_weekly_supervisor(WeeklySupervisorReport.model_validate(payload))
    if "workloads" in payload and "ai_upgrade_prompt" in payload:
        return summarize_k8s_audit(K8sAuditReport.model_validate(payload))
    if "k3s_node_reports" in payload:
        return summarize_k3s_cluster_upgrade(K3sClusterUpgradeReport.model_validate(payload))
    if "vm_reports" in payload:
        return summarize_vm_cluster_upgrade(VmUpgradeClusterReport.model_validate(payload))
    if "container_reports" in payload:
        return summarize_lxc_cluster_upgrade(LxcUpgradeClusterReport.model_validate(payload))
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

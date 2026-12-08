"""Pure deterministic preflight safety gate evaluation."""

from __future__ import annotations

from collections import defaultdict

from cluster_upgrader.models import (
    ClusterDiscoveryReport,
    GateStatus,
    GuestInfo,
    MigrationDisposition,
    NodeInfo,
    NodeUpgradeEligibility,
    PreflightCheckResult,
    PreflightReport,
)


def _evaluate_quorum_gate(report: ClusterDiscoveryReport) -> PreflightCheckResult:
    quorum = report.quorum
    details = {
        "cluster_name": quorum.cluster_name,
        "quorate": quorum.quorate,
        "online_nodes": quorum.online_nodes,
        "total_nodes": quorum.total_nodes,
        "expected_votes": quorum.expected_votes,
    }
    if quorum.quorate:
        return PreflightCheckResult(
            name="cluster_quorum",
            status=GateStatus.PASS,
            message=(
                f"Cluster '{quorum.cluster_name}' is quorate "
                f"({quorum.online_nodes}/{quorum.total_nodes} nodes online)."
            ),
            details=details,
        )
    return PreflightCheckResult(
        name="cluster_quorum",
        status=GateStatus.FAIL,
        message=(
            f"Cluster '{quorum.cluster_name}' does NOT have quorum "
            f"({quorum.online_nodes}/{quorum.total_nodes} nodes online)."
        ),
        details=details,
    )


def _evaluate_ceph_gate(report: ClusterDiscoveryReport) -> PreflightCheckResult:
    ceph = report.ceph
    unclean_states = [
        {"state_name": pg.state_name, "count": pg.count}
        for pg in ceph.pgs_by_state
        if not pg.is_clean
    ]
    details = {
        "status": ceph.status,
        "source_node": ceph.source_node,
        "num_pgs": ceph.num_pgs,
        "clean_pgs": ceph.clean_pgs,
        "unclean_pgs": ceph.unclean_pgs,
        "all_pgs_active_clean": ceph.all_pgs_active_clean,
        "unclean_states": unclean_states,
        "checks": ceph.checks,
        "error": ceph.error,
    }
    if ceph.is_healthy:
        return PreflightCheckResult(
            name="ceph_health",
            status=GateStatus.PASS,
            message=(
                f"Ceph is {ceph.status} with {ceph.clean_pgs}/{ceph.num_pgs} PGs "
                "active+clean (scrubbing allowed)."
            ),
            details=details,
        )

    reasons: list[str] = []
    if ceph.error:
        reasons.append(ceph.error)
    if ceph.status != "HEALTH_OK":
        reasons.append(f"status={ceph.status}")
    if ceph.num_pgs == 0:
        reasons.append("num_pgs=0")
    elif not ceph.all_pgs_active_clean:
        reasons.append(f"{ceph.unclean_pgs}/{ceph.num_pgs} PGs not active+clean")

    return PreflightCheckResult(
        name="ceph_health",
        status=GateStatus.FAIL,
        message=f"Ceph health gate failed: {'; '.join(reasons)}.",
        details=details,
    )


def _evaluate_backup_lock_gate(report: ClusterDiscoveryReport) -> PreflightCheckResult:
    backups = report.active_backups
    details = {
        "active_backup_count": len(backups),
        "tasks": [
            {
                "upid": task.upid,
                "node": task.node,
                "vmid": task.vmid,
                "user": task.user,
                "starttime": task.starttime,
            }
            for task in backups
        ],
    }
    if not backups:
        return PreflightCheckResult(
            name="active_backups",
            status=GateStatus.PASS,
            message="No active vzdump backup tasks detected.",
            details=details,
        )

    nodes = sorted({task.node for task in backups})
    return PreflightCheckResult(
        name="active_backups",
        status=GateStatus.FAIL,
        message=(
            f"Abort: {len(backups)} active vzdump backup task(s) running on "
            f"{', '.join(nodes)}."
        ),
        details=details,
    )


def _build_node_eligibility(
    node: NodeInfo,
    node_guests: list[GuestInfo],
) -> NodeUpgradeEligibility:
    live_migrate: list[int] = []
    shutdown_and_restore: list[int] = []
    stay_stopped: list[int] = []
    critical_pinned_running: list[int] = []

    for guest in sorted(node_guests, key=lambda g: g.vmid):
        if guest.disposition == MigrationDisposition.LIVE_MIGRATE:
            live_migrate.append(guest.vmid)
        elif guest.disposition == MigrationDisposition.SHUTDOWN_AND_RESTORE:
            shutdown_and_restore.append(guest.vmid)
        elif guest.disposition == MigrationDisposition.BLOCK_HOST:
            critical_pinned_running.append(guest.vmid)
        else:
            stay_stopped.append(guest.vmid)

    blocked_reasons: list[str] = []
    if not node.is_online:
        blocked_reasons.append(f"Node '{node.name}' is not online (status={node.status}).")
    if critical_pinned_running:
        blocked_reasons.append(
            f"Running critical-pinned guest(s) on '{node.name}': {critical_pinned_running}."
        )

    return NodeUpgradeEligibility(
        node=node.name,
        online=node.is_online,
        eligible=len(blocked_reasons) == 0,
        blocked_reasons=blocked_reasons,
        live_migrate_vmids=live_migrate,
        shutdown_and_restore_vmids=shutdown_and_restore,
        stay_stopped_vmids=stay_stopped,
        critical_pinned_running_vmids=critical_pinned_running,
    )


def evaluate_preflight(
    report: ClusterDiscoveryReport,
    *,
    target_node: str | None = None,
) -> PreflightReport:
    """Evaluate all Phase 1 safety invariants against a cluster discovery report."""
    checks: list[PreflightCheckResult] = [
        _evaluate_quorum_gate(report),
        _evaluate_ceph_gate(report),
        _evaluate_backup_lock_gate(report),
    ]

    guests_by_node: dict[str, list[GuestInfo]] = defaultdict(list)
    for guest in report.guests:
        guests_by_node[guest.node].append(guest)

    nodes_by_name = {node.name: node for node in report.nodes}
    eligibility: list[NodeUpgradeEligibility] = []

    if target_node is not None:
        if target_node not in nodes_by_name:
            checks.append(
                PreflightCheckResult(
                    name="node_readiness",
                    status=GateStatus.FAIL,
                    message=f"Target node '{target_node}' was not found in cluster discovery.",
                    details={
                        "target_node": target_node,
                        "discovered_nodes": sorted(nodes_by_name.keys()),
                    },
                )
            )
        else:
            node_info = nodes_by_name[target_node]
            node_eval = _build_node_eligibility(node_info, guests_by_node.get(target_node, []))
            eligibility.append(node_eval)
            if node_eval.eligible:
                checks.append(
                    PreflightCheckResult(
                        name="node_readiness",
                        status=GateStatus.PASS,
                        message=f"Target node '{target_node}' is eligible for serial upgrade.",
                        details=node_eval.model_dump(),
                    )
                )
            else:
                checks.append(
                    PreflightCheckResult(
                        name="node_readiness",
                        status=GateStatus.FAIL,
                        message=(
                            f"Target node '{target_node}' is blocked: "
                            f"{' '.join(node_eval.blocked_reasons)}"
                        ),
                        details=node_eval.model_dump(),
                    )
                )
    else:
        for node_info in sorted(report.nodes, key=lambda n: n.name):
            eligibility.append(
                _build_node_eligibility(node_info, guests_by_node.get(node_info.name, []))
            )

        eligible_nodes = [entry.node for entry in eligibility if entry.eligible]
        blocked_nodes = [entry.node for entry in eligibility if not entry.eligible]
        if not eligibility:
            checks.append(
                PreflightCheckResult(
                    name="node_readiness",
                    status=GateStatus.FAIL,
                    message="No Proxmox nodes discovered in cluster.",
                    details={"eligible_nodes": [], "blocked_nodes": []},
                )
            )
        elif not eligible_nodes:
            checks.append(
                PreflightCheckResult(
                    name="node_readiness",
                    status=GateStatus.FAIL,
                    message="No eligible Proxmox nodes available for upgrade.",
                    details={
                        "eligible_nodes": eligible_nodes,
                        "blocked_nodes": blocked_nodes,
                    },
                )
            )
        elif blocked_nodes:
            checks.append(
                PreflightCheckResult(
                    name="node_readiness",
                    status=GateStatus.WARN,
                    message=(
                        f"{len(eligible_nodes)} node(s) eligible; "
                        f"{len(blocked_nodes)} node(s) must be skipped ({', '.join(blocked_nodes)})."
                    ),
                    details={
                        "eligible_nodes": eligible_nodes,
                        "blocked_nodes": blocked_nodes,
                    },
                )
            )
        else:
            checks.append(
                PreflightCheckResult(
                    name="node_readiness",
                    status=GateStatus.PASS,
                    message=f"All {len(eligible_nodes)} discovered node(s) are eligible.",
                    details={
                        "eligible_nodes": eligible_nodes,
                        "blocked_nodes": [],
                    },
                )
            )

    evaluated_node_names = {entry.node for entry in eligibility}
    scoped_guests = [g for g in report.guests if g.node in evaluated_node_names]
    hostpci_vmids = [g.vmid for g in scoped_guests if g.has_hostpci]
    usb_passthrough_vmids = [g.vmid for g in scoped_guests if g.has_usb_passthrough]
    shutdown_restore_vmids = [
        g.vmid for g in scoped_guests if g.disposition == MigrationDisposition.SHUTDOWN_AND_RESTORE
    ]
    stay_stopped_vmids = [
        g.vmid for g in scoped_guests if g.disposition == MigrationDisposition.STAY_STOPPED
    ]
    checks.append(
        PreflightCheckResult(
            name="guest_migration_plan",
            status=GateStatus.PASS,
            message=(
                f"Classified {len(scoped_guests)} guest(s): "
                f"{len(shutdown_restore_vmids)} shutdown-and-restore "
                f"({len(hostpci_vmids)} hostpci*, {len(usb_passthrough_vmids)} usb*), "
                f"{len(stay_stopped_vmids)} stay-stopped."
            ),
            details={
                "total_guests": len(scoped_guests),
                "hostpci_vmids": hostpci_vmids,
                "usb_passthrough_vmids": usb_passthrough_vmids,
                "shutdown_and_restore_vmids": shutdown_restore_vmids,
                "stay_stopped_vmids": stay_stopped_vmids,
            },
        )
    )

    passed = all(check.status != GateStatus.FAIL for check in checks)
    return PreflightReport(
        passed=passed,
        target_node=target_node,
        checks=checks,
        node_eligibility=eligibility,
        power_snapshot=report.power_snapshot,
    )

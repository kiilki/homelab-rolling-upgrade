"""Deterministic serial rolling upgrade orchestrator enforcing all 9 safety invariants."""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cluster_upgrader.k3s_client import K3sClient, K3sClientError
from cluster_upgrader.models import (
    ClusterUpgradeReport,
    FailureDiagnostics,
    GateStatus,
    GuestStatus,
    K3sNodeInfo,
    MigratedGuestRecord,
    MigrationDisposition,
    NodeUpgradeReport,
    PreUpgradePowerSnapshot,
    StepStatus,
    UpgradeStatus,
    UpgradeStepRecord,
)
from cluster_upgrader.preflight import evaluate_preflight
from cluster_upgrader.proxmox_client import ProxmoxClientError, ReadOnlyProxmoxClient
from cluster_upgrader.proxmox_mutator import (
    ProxmoxMutationError,
    ProxmoxMutator,
    select_migration_target,
)
from cluster_upgrader.ssh_executor import (
    MajorReleaseJumpError,
    SshExecutorError,
    SshHostExecutor,
)


class UpgradeOrchestrationError(RuntimeError):
    """Raised when a post-recovery verification or orchestration invariant fails."""


class RollingUpgradeOrchestrator:
    """Executes serial, zero-downtime rolling upgrades one Proxmox node at a time."""

    def __init__(
        self,
        *,
        read_client: ReadOnlyProxmoxClient,
        mutator: ProxmoxMutator,
        ssh_executor: SshHostExecutor,
        k3s_client: K3sClient | None = None,
        snapshot_dir: Path = Path("state/snapshots"),
        post_reboot_node_timeout: int = 600,
        post_reboot_ceph_timeout: int = 600,
        poll_interval: float = 5.0,
        sleep_fn: Callable[[float], None] = time.sleep,
        monotonic_fn: Callable[[], float] = time.monotonic,
        progress_callback: Callable[[str], None] | None = None,
    ) -> None:
        self._read_client = read_client
        self._mutator = mutator
        self._ssh = ssh_executor
        self._k3s = k3s_client
        self._snapshot_dir = snapshot_dir
        self._post_reboot_node_timeout = post_reboot_node_timeout
        self._post_reboot_ceph_timeout = post_reboot_ceph_timeout
        self._poll_interval = poll_interval
        self._sleep = sleep_fn
        self._monotonic = monotonic_fn
        self._progress_callback = progress_callback

    def _emit_progress(self, message: str) -> None:
        if self._progress_callback is not None:
            stamp = datetime.now(UTC).strftime("%H:%M:%SZ")
            self._progress_callback(f"[{stamp}] {message}")

    def _wait_for_proxmox_node_online(self, node_name: str) -> None:
        """Poll Proxmox API until ``node_name`` is online, quorate, and ``pvedaemon`` responds."""
        deadline = self._monotonic() + self._post_reboot_node_timeout
        last_reason = "not yet checked"
        while True:
            try:
                quorum = self._read_client.get_cluster_quorum()
                nodes = self._read_client.get_nodes()
                target = next((n for n in nodes if n.name == node_name), None)
                if quorum.quorate and target is not None and target.is_online:
                    # Corosync marks a node online before pvedaemon accepts proxied requests
                    # (which otherwise raises HTTP 595 Connection refused on guest start).
                    self._read_client.check_node_api_ready(node_name)
                    return
                if not quorum.quorate:
                    last_reason = "cluster not quorate"
                elif target is None:
                    last_reason = f"node '{node_name}' missing from /nodes"
                else:
                    last_reason = f"node '{node_name}' status={target.status}"
            except ProxmoxClientError as exc:
                last_reason = str(exc)

            if self._monotonic() >= deadline:
                raise UpgradeOrchestrationError(
                    f"Timed out after {self._post_reboot_node_timeout}s waiting for "
                    f"Proxmox node '{node_name}' online & quorate ({last_reason})."
                )
            self._sleep(self._poll_interval)

    def _wait_for_ceph_healthy(self) -> dict[str, Any]:
        """Poll Proxmox API until cluster is quorate and Ceph is HEALTH_OK + 100% clean."""
        deadline = self._monotonic() + self._post_reboot_ceph_timeout
        last_reason = "not yet checked"
        while True:
            try:
                quorum = self._read_client.get_cluster_quorum()
                ceph = self._read_client.get_ceph_health()
                if quorum.quorate and ceph.is_healthy:
                    return {
                        "status": ceph.status,
                        "clean_pgs": ceph.clean_pgs,
                        "num_pgs": ceph.num_pgs,
                        "source_node": ceph.source_node,
                    }
                if not quorum.quorate:
                    last_reason = "cluster not quorate"
                else:
                    last_reason = (
                        f"Ceph status={ceph.status}, "
                        f"clean_pgs={ceph.clean_pgs}/{ceph.num_pgs}, error={ceph.error}"
                    )
            except ProxmoxClientError as exc:
                last_reason = str(exc)

            if self._monotonic() >= deadline:
                raise UpgradeOrchestrationError(
                    f"Timed out after {self._post_reboot_ceph_timeout}s waiting for "
                    f"post-recovery Ceph HEALTH_OK + 100% active+clean ({last_reason})."
                )
            self._sleep(self._poll_interval)

    @staticmethod
    def _build_operator_guidance(
        *,
        node: str,
        failed_step: str,
        snapshot_path: str | None,
        migrated_guests: list[MigratedGuestRecord],
        cordoned_k3s_nodes: list[str],
        ceph_noout_active: bool,
    ) -> list[str]:
        guidance = [
            f"Upgrade halted immediately at step '{failed_step}' on node '{node}' (no automated rollback attempted).",
        ]
        if migrated_guests:
            summary = ", ".join(
                f"{g.name}({g.vmid}) on {g.current_node}" for g in migrated_guests
            )
            guidance.append(
                f"Migrated workloads remain running safely on healthy peer nodes: {summary}."
            )
        if ceph_noout_active:
            guidance.append(
                "Ceph 'noout' flag is still set to prevent unnecessary rebalancing. "
                "Inspect the host and run 'ceph osd unset noout' once OSDs are healthy."
            )
        if cordoned_k3s_nodes:
            guidance.append(
                "K3s nodes remain cordoned for safety: "
                f"{', '.join(cordoned_k3s_nodes)}. Run 'kubectl uncordon <node>' after manual verification."
            )
        if snapshot_path:
            guidance.append(
                f"Pre-upgrade guest power-state snapshot is preserved at '{snapshot_path}'."
            )
        return guidance

    def upgrade_node(
        self,
        target_node: str,
        *,
        dry_run: bool = True,
        rebalance_back: bool = True,
        force_reboot: bool = False,
    ) -> NodeUpgradeReport:
        """Execute a serial single-node rolling upgrade with halt-on-error semantics."""
        steps: list[UpgradeStepRecord] = []
        migrated_guests: list[MigratedGuestRecord] = []
        cordoned_k3s_nodes: list[str] = []
        restarted_vmids: list[int] = []
        skipped_stopped_vmids: list[int] = []
        snapshot_path: str | None = None
        ceph_noout_active = False
        preflight_passed = False
        current_step = "preflight"

        def record_step(
            step_name: str,
            status: StepStatus,
            message: str,
            details: dict[str, Any] | None = None,
            started_at: datetime | None = None,
        ) -> None:
            now = datetime.now(UTC)
            steps.append(
                UpgradeStepRecord(
                    step=step_name,
                    status=status,
                    started_at=started_at or now,
                    finished_at=now,
                    message=message,
                    details=details or {},
                )
            )
            self._emit_progress(f"[{target_node}] [{status.value.upper()}] {step_name}: {message}")

        def fail_and_halt(exc: Exception) -> NodeUpgradeReport:
            record_step(
                current_step,
                StepStatus.FAILED,
                str(exc),
                {"error_type": type(exc).__name__},
            )
            diagnostics = FailureDiagnostics(
                failed_step=current_step,
                error_type=type(exc).__name__,
                error_message=str(exc),
                snapshot_path=snapshot_path,
                migrated_guests=migrated_guests,
                cordoned_k3s_nodes=list(cordoned_k3s_nodes),
                ceph_noout_active=ceph_noout_active,
                operator_guidance=self._build_operator_guidance(
                    node=target_node,
                    failed_step=current_step,
                    snapshot_path=snapshot_path,
                    migrated_guests=migrated_guests,
                    cordoned_k3s_nodes=cordoned_k3s_nodes,
                    ceph_noout_active=ceph_noout_active,
                ),
            )
            return NodeUpgradeReport(
                node=target_node,
                dry_run=dry_run,
                status=UpgradeStatus.FAILED,
                snapshot_path=snapshot_path,
                preflight_passed=preflight_passed,
                steps=steps,
                migrated_guests=migrated_guests,
                restarted_vmids=restarted_vmids,
                skipped_stopped_vmids=skipped_stopped_vmids,
                diagnostics=diagnostics,
            )

        try:
            mode_label = "DRY-RUN" if dry_run else "EXECUTE"
            self._emit_progress(f"[{target_node}] Starting node upgrade ({mode_label})...")

            # 1. Live Discovery & Preflight Gates (Invariants 2, 3, 4)
            self._emit_progress(f"[{target_node}] Running preflight safety gates...")
            step_start = datetime.now(UTC)
            discovery = self._read_client.discover_cluster()
            preflight = evaluate_preflight(discovery, target_node=target_node)
            preflight_passed = preflight.passed

            if not preflight.passed:
                failed_checks = [
                    f"{c.name}: {c.message}"
                    for c in preflight.checks
                    if c.status == GateStatus.FAIL
                ]
                raise UpgradeOrchestrationError(
                    f"Preflight gates failed for '{target_node}': {' | '.join(failed_checks)}"
                )

            node_info = next(n for n in discovery.nodes if n.name == target_node)
            node_elig = preflight.node_eligibility[0]
            skipped_stopped_vmids = list(node_elig.stay_stopped_vmids)
            record_step(
                "preflight",
                StepStatus.OK,
                f"Preflight passed for '{target_node}'.",
                {
                    "live_migrate_vmids": node_elig.live_migrate_vmids,
                    "shutdown_and_restore_vmids": node_elig.shutdown_and_restore_vmids,
                    "stay_stopped_vmids": node_elig.stay_stopped_vmids,
                },
                started_at=step_start,
            )

            # 2. Persist Pre-Upgrade Guest Power-State Snapshot (Invariant 5)
            current_step = "persist_power_snapshot"
            step_start = datetime.now(UTC)
            snapshot_file = (
                self._snapshot_dir
                / f"{discovery.power_snapshot.snapshot_id}-{target_node}.json"
            )
            snapshot_path = str(snapshot_file)
            if dry_run:
                record_step(
                    current_step,
                    StepStatus.DRY_RUN,
                    f"Would persist pre-upgrade power-state snapshot to '{snapshot_path}'.",
                    {
                        "snapshot_id": discovery.power_snapshot.snapshot_id,
                        "running_on_node": [
                            g.vmid
                            for g in discovery.power_snapshot.guests_to_restart_on_node(target_node)
                        ],
                        "stopped_on_node": skipped_stopped_vmids,
                    },
                    started_at=step_start,
                )
            else:
                discovery.power_snapshot.save(snapshot_file)
                record_step(
                    current_step,
                    StepStatus.OK,
                    f"Persisted pre-upgrade power-state snapshot to '{snapshot_path}'.",
                    {
                        "snapshot_id": discovery.power_snapshot.snapshot_id,
                        "snapshot_path": snapshot_path,
                    },
                    started_at=step_start,
                )

            # 3. Host Package Inspection & Major Release Jump Guard (Invariant 9)
            current_step = "inspect_host_upgrade"
            step_start = datetime.now(UTC)
            ssh_host = self._ssh.resolve_ssh_host(node_info)
            self._emit_progress(
                f"[{target_node}] Inspecting OS/PVE packages via SSH ({ssh_host})..."
            )
            upgrade_plan = self._ssh.inspect_host_upgrade_plan(
                target_node,
                ssh_host,
                refresh_apt_cache=not dry_run,
            )
            if upgrade_plan.major_jump_detected:
                raise MajorReleaseJumpError(
                    upgrade_plan.major_jump_reason
                    or f"Major release jump detected on '{target_node}'."
                )

            record_step(
                current_step,
                StepStatus.OK,
                (
                    f"Inspected '{target_node}' ({ssh_host}): "
                    f"{len(upgrade_plan.upgradable_packages)} upgradable package(s), "
                    f"reboot_required={upgrade_plan.reboot_required}."
                ),
                upgrade_plan.model_dump(),
                started_at=step_start,
            )

            if (
                not upgrade_plan.upgradable_packages
                and not upgrade_plan.reboot_required
                and not force_reboot
            ):
                record_step(
                    "upgrade_complete",
                    StepStatus.SKIPPED,
                    f"Node '{target_node}' is already up to date; skipping evacuation and reboot.",
                )
                return NodeUpgradeReport(
                    node=target_node,
                    dry_run=dry_run,
                    status=UpgradeStatus.UP_TO_DATE,
                    snapshot_path=snapshot_path,
                    preflight_passed=True,
                    steps=steps,
                    migrated_guests=migrated_guests,
                    restarted_vmids=restarted_vmids,
                    skipped_stopped_vmids=skipped_stopped_vmids,
                )

            # 4. Discover K3s nodes (Invariant 6)
            node_guests = [g for g in discovery.guests if g.node == target_node]
            live_migrate_guests = [
                g for g in node_guests if g.disposition == MigrationDisposition.LIVE_MIGRATE
            ]
            shutdown_guests = [
                g
                for g in node_guests
                if g.disposition == MigrationDisposition.SHUTDOWN_AND_RESTORE
            ]

            k3s_nodes: list[K3sNodeInfo] = []
            if self._k3s is not None and (live_migrate_guests or shutdown_guests):
                current_step = "discover_k3s_nodes"
                step_start = datetime.now(UTC)
                k3s_nodes = self._k3s.list_nodes()
                record_step(
                    current_step,
                    StepStatus.OK,
                    f"Discovered {len(k3s_nodes)} live K3s node(s).",
                    {"k3s_nodes": [n.name for n in k3s_nodes]},
                    started_at=step_start,
                )

            # 5. Drain K3s & Live-Migrate Eligible Guests (Invariants 4 & 6)
            current_step = "evacuate_live_migrate_guests"
            step_start = datetime.now(UTC)
            if live_migrate_guests:
                reserved_mem: dict[str, int] = {}
                migrated_details: list[dict[str, Any]] = []
                for guest in live_migrate_guests:
                    matched_k3s = K3sClient.match_guest_to_k3s_node(guest.name, k3s_nodes)
                    k3s_name: str | None = None
                    if matched_k3s is not None and self._k3s is not None:
                        k3s_name = matched_k3s.name
                        self._emit_progress(f"[{target_node}] Draining K3s node '{k3s_name}'...")
                        self._k3s.drain_node(k3s_name, dry_run=dry_run)
                        cordoned_k3s_nodes.append(k3s_name)

                    peer = select_migration_target(
                        target_node,
                        discovery.nodes,
                        guest=guest,
                        reserved_mem_by_node=reserved_mem,
                    )
                    self._emit_progress(
                        f"[{target_node}] Live-migrating qemu/{guest.vmid} ({guest.name}) -> {peer.name}..."
                    )
                    upid = self._mutator.migrate_qemu_guest(
                        target_node,
                        guest.vmid,
                        peer.name,
                        online=True,
                        dry_run=dry_run,
                    )
                    # Reserve 4 GiB heuristic per migrated VM for subsequent peer picks in this batch
                    reserved_mem[peer.name] = reserved_mem.get(peer.name, 0) + (4 * 1024**3)
                    record = MigratedGuestRecord(
                        vmid=guest.vmid,
                        name=guest.name,
                        guest_type=guest.guest_type,
                        home_node=target_node,
                        current_node=peer.name,
                        k3s_node_name=k3s_name,
                    )
                    migrated_guests.append(record)
                    migrated_details.append(
                        {
                            "vmid": guest.vmid,
                            "name": guest.name,
                            "target_node": peer.name,
                            "k3s_drained": k3s_name,
                            "upid": upid,
                        }
                    )

                record_step(
                    current_step,
                    StepStatus.DRY_RUN if dry_run else StepStatus.OK,
                    f"{'Planned' if dry_run else 'Completed'} live migration for "
                    f"{len(migrated_guests)} guest(s) off '{target_node}'.",
                    {"migrations": migrated_details},
                    started_at=step_start,
                )
            else:
                record_step(
                    current_step,
                    StepStatus.SKIPPED,
                    f"No live-migratable running guests on '{target_node}'.",
                    started_at=step_start,
                )

            # 6. Clean Shutdown of Non-Migratable Running Guests (Invariants 4 & 5)
            current_step = "shutdown_non_migratable_guests"
            step_start = datetime.now(UTC)
            if shutdown_guests:
                shutdown_details: list[dict[str, Any]] = []
                for guest in shutdown_guests:
                    matched_k3s = K3sClient.match_guest_to_k3s_node(guest.name, k3s_nodes)
                    if (
                        matched_k3s is not None
                        and self._k3s is not None
                        and matched_k3s.name not in cordoned_k3s_nodes
                    ):
                        self._k3s.drain_node(matched_k3s.name, dry_run=dry_run)
                        cordoned_k3s_nodes.append(matched_k3s.name)

                    self._emit_progress(
                        f"[{target_node}] Shutting down {guest.guest_type.value}/{guest.vmid} ({guest.name})..."
                    )
                    upid = self._mutator.shutdown_guest(
                        target_node,
                        guest.guest_type,
                        guest.vmid,
                        dry_run=dry_run,
                    )
                    shutdown_details.append(
                        {
                            "vmid": guest.vmid,
                            "name": guest.name,
                            "guest_type": guest.guest_type.value,
                            "has_hostpci": guest.has_hostpci,
                            "has_usb_passthrough": guest.has_usb_passthrough,
                            "upid": upid,
                        }
                    )

                record_step(
                    current_step,
                    StepStatus.DRY_RUN if dry_run else StepStatus.OK,
                    f"{'Planned' if dry_run else 'Completed'} clean shutdown for "
                    f"{len(shutdown_guests)} non-migratable guest(s) on '{target_node}'.",
                    {"shutdowns": shutdown_details},
                    started_at=step_start,
                )
            else:
                record_step(
                    current_step,
                    StepStatus.SKIPPED,
                    f"No running non-migratable guests to shut down on '{target_node}'.",
                    started_at=step_start,
                )

            # 7. Non-Interactive OS Upgrade (Invariant 7)
            current_step = "os_dist_upgrade"
            step_start = datetime.now(UTC)
            if upgrade_plan.upgradable_packages:
                self._emit_progress(
                    f"[{target_node}] Running non-interactive apt-get dist-upgrade "
                    f"({len(upgrade_plan.upgradable_packages)} package(s))..."
                )
                upgrade_result = self._ssh.run_dist_upgrade(ssh_host, dry_run=dry_run)
                record_step(
                    current_step,
                    StepStatus.DRY_RUN if dry_run else StepStatus.OK,
                    f"{'Planned' if dry_run else 'Completed'} non-interactive apt-get dist-upgrade "
                    f"on '{target_node}' ({len(upgrade_plan.upgradable_packages)} package(s)).",
                    {
                        "ssh_host": ssh_host,
                        "packages": upgrade_plan.upgradable_packages,
                        "command": upgrade_result.command,
                    },
                    started_at=step_start,
                )
            else:
                record_step(
                    current_step,
                    StepStatus.SKIPPED,
                    f"No packages to upgrade on '{target_node}'; proceeding to reboot check.",
                    started_at=step_start,
                )

            # 8. Host Reboot with Ceph noout Bracketing (Invariant 2)
            current_step = "host_reboot_and_recovery"
            step_start = datetime.now(UTC)
            needs_reboot = upgrade_plan.reboot_required or force_reboot
            if not dry_run and not needs_reboot:
                post_upgrade_reboot, _ = self._ssh.check_reboot_required(ssh_host)
                needs_reboot = post_upgrade_reboot

            if needs_reboot:
                previous_boot_id: str | None = None
                if not dry_run:
                    previous_boot_id = self._ssh.get_boot_id(ssh_host)

                self._emit_progress(f"[{target_node}] Setting Ceph noout and rebooting host...")
                self._mutator.set_ceph_noout(True, dry_run=dry_run)
                if not dry_run:
                    ceph_noout_active = True

                avoid_hosts = {target_node, ssh_host}
                if node_info.ip:
                    avoid_hosts.add(node_info.ip)
                active_api_host = self._read_client.switch_api_host_avoiding(avoid_hosts)

                self._mutator.reboot_node(target_node, dry_run=dry_run)

                new_boot_id: str | None = None
                if not dry_run:
                    assert previous_boot_id is not None
                    self._emit_progress(
                        f"[{target_node}] Waiting for host to reboot and recover over SSH ({ssh_host})..."
                    )
                    new_boot_id = self._ssh.wait_for_reboot_recovery(
                        ssh_host,
                        previous_boot_id,
                        timeout_seconds=self._post_reboot_node_timeout,
                        poll_interval=self._poll_interval,
                    )
                    self._emit_progress(
                        f"[{target_node}] SSH recovered (new boot_id={new_boot_id}); waiting for Proxmox node online..."
                    )
                    self._wait_for_proxmox_node_online(target_node)

                self._emit_progress(f"[{target_node}] Unsetting Ceph noout...")
                self._mutator.set_ceph_noout(False, dry_run=dry_run)
                ceph_noout_active = False

                reboot_details: dict[str, Any] = {
                    "active_api_host": active_api_host,
                    "previous_boot_id": previous_boot_id,
                    "new_boot_id": new_boot_id,
                    "ceph_noout_unset": True,
                }
                if self._read_client.last_failover_error:
                    reboot_details["api_failover_warning"] = self._read_client.last_failover_error

                record_step(
                    current_step,
                    StepStatus.DRY_RUN if dry_run else StepStatus.OK,
                    f"{'Planned' if dry_run else 'Completed'} reboot of '{target_node}' "
                    "with Ceph noout bracketing.",
                    reboot_details,
                    started_at=step_start,
                )
            else:
                record_step(
                    current_step,
                    StepStatus.SKIPPED,
                    f"Reboot not required for '{target_node}'.",
                    started_at=step_start,
                )

            # 9. Post-Recovery Ceph & Quorum Health Gate (Invariant 2)
            current_step = "wait_post_recovery_ceph_health"
            step_start = datetime.now(UTC)
            if dry_run:
                record_step(
                    current_step,
                    StepStatus.DRY_RUN,
                    "Would wait for Proxmox quorum and Ceph HEALTH_OK + 100% active+clean PGs.",
                    started_at=step_start,
                )
            else:
                self._emit_progress(
                    f"[{target_node}] Waiting for post-recovery Ceph HEALTH_OK + 100% active+clean..."
                )
                ceph_summary = self._wait_for_ceph_healthy()
                record_step(
                    current_step,
                    StepStatus.OK,
                    f"Post-recovery Ceph healthy ({ceph_summary['status']}, "
                    f"{ceph_summary['clean_pgs']}/{ceph_summary['num_pgs']} PGs clean).",
                    ceph_summary,
                    started_at=step_start,
                )

            # 10. Restore ONLY Pre-Running Non-Migrated Guests (Invariant 5)
            current_step = "restore_pre_running_guests"
            step_start = datetime.now(UTC)
            snapshot = (
                discovery.power_snapshot
                if dry_run
                else PreUpgradePowerSnapshot.load(snapshot_file)
            )
            migrated_vmids = {g.vmid for g in migrated_guests}
            to_restart = [
                guest
                for guest in snapshot.guests_to_restart_on_node(target_node)
                if guest.vmid not in migrated_vmids
            ]

            if to_restart:
                started_details: list[dict[str, Any]] = []
                for guest in to_restart:
                    self._emit_progress(
                        f"[{target_node}] Starting pre-running {guest.guest_type.value}/{guest.vmid} ({guest.name})..."
                    )
                    upid = self._mutator.start_guest(
                        target_node,
                        guest.guest_type,
                        guest.vmid,
                        dry_run=dry_run,
                    )
                    restarted_vmids.append(guest.vmid)
                    started_details.append(
                        {
                            "vmid": guest.vmid,
                            "name": guest.name,
                            "guest_type": guest.guest_type.value,
                            "upid": upid,
                        }
                    )
                record_step(
                    current_step,
                    StepStatus.DRY_RUN if dry_run else StepStatus.OK,
                    f"{'Planned' if dry_run else 'Started'} {len(restarted_vmids)} "
                    f"previously-running guest(s) on '{target_node}' "
                    f"(kept {len(skipped_stopped_vmids)} pre-stopped guest(s) stopped).",
                    {
                        "restarted": started_details,
                        "skipped_stopped_vmids": skipped_stopped_vmids,
                    },
                    started_at=step_start,
                )
            else:
                record_step(
                    current_step,
                    StepStatus.SKIPPED,
                    f"No shut-down pre-running guests to restart on '{target_node}' "
                    f"(kept {len(skipped_stopped_vmids)} pre-stopped guest(s) stopped).",
                    {"skipped_stopped_vmids": skipped_stopped_vmids},
                    started_at=step_start,
                )

            # 11. Rebalance Live-Migrated Guests Back & Uncordon K3s Nodes (Invariant 6)
            current_step = "rebalance_and_uncordon_k3s"
            step_start = datetime.now(UTC)
            rebalanced_vmids: list[int] = []
            uncordoned_nodes: list[str] = []

            if rebalance_back and migrated_guests:
                for migrated in migrated_guests:
                    self._emit_progress(
                        f"[{target_node}] Rebalancing qemu/{migrated.vmid} ({migrated.name}) "
                        f"{migrated.current_node} -> {migrated.home_node}..."
                    )
                    self._mutator.migrate_qemu_guest(
                        migrated.current_node,
                        migrated.vmid,
                        migrated.home_node,
                        online=True,
                        dry_run=dry_run,
                    )
                    migrated.current_node = migrated.home_node
                    migrated.rebalanced_back = True
                    rebalanced_vmids.append(migrated.vmid)

            if cordoned_k3s_nodes and self._k3s is not None:
                for k3s_name in list(cordoned_k3s_nodes):
                    if not dry_run:
                        self._emit_progress(f"[{target_node}] Waiting for K3s node '{k3s_name}' Ready...")
                        self._k3s.wait_node_ready(
                            k3s_name,
                            poll_interval=self._poll_interval,
                        )
                    self._emit_progress(f"[{target_node}] Uncordoning K3s node '{k3s_name}'...")
                    self._k3s.uncordon_node(k3s_name, dry_run=dry_run)
                    cordoned_k3s_nodes.remove(k3s_name)
                    uncordoned_nodes.append(k3s_name)

            if rebalanced_vmids or uncordoned_nodes:
                record_step(
                    current_step,
                    StepStatus.DRY_RUN if dry_run else StepStatus.OK,
                    f"{'Planned' if dry_run else 'Completed'} rebalance "
                    f"({rebalanced_vmids}) and K3s uncordon ({uncordoned_nodes}).",
                    {
                        "rebalanced_vmids": rebalanced_vmids,
                        "uncordoned_k3s_nodes": uncordoned_nodes,
                    },
                    started_at=step_start,
                )
            else:
                record_step(
                    current_step,
                    StepStatus.SKIPPED,
                    "No migrated guests to rebalance or K3s nodes to uncordon.",
                    started_at=step_start,
                )

            return NodeUpgradeReport(
                node=target_node,
                dry_run=dry_run,
                status=UpgradeStatus.DRY_RUN if dry_run else UpgradeStatus.SUCCEEDED,
                snapshot_path=snapshot_path,
                preflight_passed=True,
                steps=steps,
                migrated_guests=migrated_guests,
                restarted_vmids=restarted_vmids,
                skipped_stopped_vmids=skipped_stopped_vmids,
            )

        except (
            ProxmoxClientError,
            ProxmoxMutationError,
            K3sClientError,
            SshExecutorError,
            MajorReleaseJumpError,
            UpgradeOrchestrationError,
            OSError,
        ) as exc:
            return fail_and_halt(exc)

    def upgrade_cluster(
        self,
        *,
        dry_run: bool = True,
        order: list[str] | None = None,
        skip_nodes: list[str] | None = None,
        rebalance_back: bool = True,
        force_reboot: bool = False,
    ) -> ClusterUpgradeReport:
        """Upgrade cluster nodes strictly serially (Invariant 1), halting on any failure."""
        discovery = self._read_client.discover_cluster()
        discovered_names = [n.name for n in discovery.nodes]
        skip_set = set(skip_nodes or [])

        if order:
            unknown = [name for name in order if name not in discovered_names]
            if unknown:
                diag = FailureDiagnostics(
                    failed_step="plan_cluster_order",
                    error_type="ValueError",
                    error_message=(
                        f"Requested node(s) not found in cluster discovery: {', '.join(unknown)}"
                    ),
                    operator_guidance=[
                        f"Discovered cluster nodes: {', '.join(discovered_names)}."
                    ],
                )
                return ClusterUpgradeReport(
                    dry_run=dry_run,
                    status=UpgradeStatus.FAILED,
                    planned_order=[],
                    node_reports=[],
                    diagnostics=diag,
                )
            planned_order = [name for name in order if name not in skip_set]
        else:
            planned_order = [name for name in discovered_names if name not in skip_set]

        node_reports: list[NodeUpgradeReport] = []
        total_nodes = len(planned_order)
        for index, node_name in enumerate(planned_order, start=1):
            self._emit_progress(
                f"[cluster] Node {index}/{total_nodes}: evaluating '{node_name}'..."
            )
            # Check if this node should be skipped cleanly due to a running critical-pinned guest
            # (Invariant 4) while cluster-wide gates (quorum, Ceph, active backups) are passing.
            node_discovery = self._read_client.discover_cluster()
            node_preflight = evaluate_preflight(node_discovery, target_node=node_name)
            cluster_gates_ok = all(
                c.status != GateStatus.FAIL
                for c in node_preflight.checks
                if c.name in ("cluster_quorum", "ceph_health", "active_backups")
            )
            node_elig = node_preflight.node_eligibility[0] if node_preflight.node_eligibility else None
            if (
                cluster_gates_ok
                and node_elig is not None
                and node_elig.online
                and node_elig.critical_pinned_running_vmids
            ):
                node_reports.append(
                    NodeUpgradeReport(
                        node=node_name,
                        dry_run=dry_run,
                        status=UpgradeStatus.SKIPPED,
                        preflight_passed=False,
                        steps=[
                            UpgradeStepRecord(
                                step="preflight",
                                status=StepStatus.SKIPPED,
                                message=(
                                    f"Skipping '{node_name}': running critical-pinned guest(s) "
                                    f"{node_elig.critical_pinned_running_vmids}."
                                ),
                                details={
                                    "critical_pinned_running_vmids": (
                                        node_elig.critical_pinned_running_vmids
                                    )
                                },
                            )
                        ],
                    )
                )
                continue

            report = self.upgrade_node(
                node_name,
                dry_run=dry_run,
                rebalance_back=rebalance_back,
                force_reboot=force_reboot,
            )
            node_reports.append(report)

            if report.status == UpgradeStatus.FAILED:
                return ClusterUpgradeReport(
                    dry_run=dry_run,
                    status=UpgradeStatus.FAILED,
                    planned_order=planned_order,
                    node_reports=node_reports,
                    halted_on_node=node_name,
                    diagnostics=report.diagnostics,
                )

        if not node_reports or all(r.status == UpgradeStatus.SKIPPED for r in node_reports):
            final_status = UpgradeStatus.SKIPPED
        elif all(r.status in (UpgradeStatus.UP_TO_DATE, UpgradeStatus.SKIPPED) for r in node_reports):
            final_status = UpgradeStatus.UP_TO_DATE
        elif dry_run:
            final_status = UpgradeStatus.DRY_RUN
        else:
            final_status = UpgradeStatus.SUCCEEDED

        return ClusterUpgradeReport(
            dry_run=dry_run,
            status=final_status,
            planned_order=planned_order,
            node_reports=node_reports,
        )

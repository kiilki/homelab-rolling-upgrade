"""Pydantic v2 domain models for discovery, preflight gates, and power-state snapshots."""

from __future__ import annotations

import os
import re
import tempfile
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

_TAG_SPLIT_RE = re.compile(r"[;,\s]+")
_REQUIRED_CLEAN_PG_FLAGS = frozenset({"active", "clean"})
_ALLOWED_CLEAN_PG_FLAGS = frozenset({"active", "clean", "scrubbing", "deep"})


class GuestType(StrEnum):
    """Supported Proxmox VE guest types."""

    QEMU = "qemu"
    LXC = "lxc"


class GuestStatus(StrEnum):
    """Observed Proxmox VE guest power states."""

    RUNNING = "running"
    STOPPED = "stopped"
    PAUSED = "paused"
    UNKNOWN = "unknown"


class MigrationDisposition(StrEnum):
    """Deterministic evacuation strategy for a Proxmox guest during node upgrade."""

    LIVE_MIGRATE = "live_migrate"
    SHUTDOWN_AND_RESTORE = "shutdown_and_restore"
    BLOCK_HOST = "block_host"
    STAY_STOPPED = "stay_stopped"


class GateStatus(StrEnum):
    """Outcome status for an individual preflight safety check."""

    PASS = "pass"
    FAIL = "fail"
    WARN = "warn"


def parse_proxmox_tags(raw: str | None) -> list[str]:
    """Normalize Proxmox tag strings into deduplicated lowercase tag lists."""
    if not raw:
        return []
    seen: set[str] = set()
    tags: list[str] = []
    for token in _TAG_SPLIT_RE.split(raw.strip()):
        normalized = token.strip().lower()
        if normalized and normalized not in seen:
            seen.add(normalized)
            tags.append(normalized)
    return tags


def infer_cpu_vendor(cpu_model: str | None, cpu_flags: str | None = None) -> str | None:
    """Infer normalized CPU vendor ('amd' or 'intel') from Proxmox cpuinfo metadata."""
    model_lower = (cpu_model or "").lower()
    if "amd" in model_lower or "authenticamd" in model_lower:
        return "amd"
    if "intel" in model_lower or "genuineintel" in model_lower:
        return "intel"

    flags = {flag.strip().lower() for flag in (cpu_flags or "").split() if flag.strip()}
    if "svm" in flags:
        return "amd"
    if "vmx" in flags:
        return "intel"
    return None


def is_pg_state_clean(state_name: str) -> bool:
    """Return True if a Ceph PG state is active+clean (scrubbing allowed).

    Any degraded, undersized, recovering, peering, remapped, inconsistent,
    stale, or backfilling flag returns False.
    """
    flags = {part.strip().lower() for part in state_name.split("+") if part.strip()}
    if not _REQUIRED_CLEAN_PG_FLAGS.issubset(flags):
        return False
    if not flags.issubset(_ALLOWED_CLEAN_PG_FLAGS):
        return False
    if "deep" in flags and "scrubbing" not in flags:
        return False
    return True


def classify_guest_disposition(
    *,
    guest_type: GuestType,
    status: GuestStatus,
    is_template: bool,
    tags: list[str],
    has_hostpci: bool,
    has_usb_passthrough: bool = False,
) -> MigrationDisposition:
    """Classify how a guest must be handled before upgrading its host node."""
    if is_template or status == GuestStatus.STOPPED:
        return MigrationDisposition.STAY_STOPPED

    tag_set = {tag.lower() for tag in tags}
    if "critical-pinned" in tag_set:
        return MigrationDisposition.BLOCK_HOST

    if (
        has_hostpci
        or has_usb_passthrough
        or "no-migrate" in tag_set
        or guest_type == GuestType.LXC
    ):
        return MigrationDisposition.SHUTDOWN_AND_RESTORE

    return MigrationDisposition.LIVE_MIGRATE


class ClusterQuorumInfo(BaseModel):
    """Corosync / Proxmox cluster quorum state."""

    model_config = ConfigDict(extra="forbid")

    cluster_name: str
    quorate: bool
    expected_votes: int = Field(default=0, ge=0)
    online_nodes: int = Field(default=0, ge=0)
    total_nodes: int = Field(default=0, ge=0)


class NodeInfo(BaseModel):
    """Discovered Proxmox VE cluster node metadata."""

    model_config = ConfigDict(extra="forbid")

    name: str
    status: str
    ip: str | None = None
    cpu_usage: float = Field(default=0.0, ge=0.0)
    maxcpu: int = Field(default=0, ge=0)
    mem_used: int = Field(default=0, ge=0)
    maxmem: int = Field(default=0, ge=0)
    uptime: int = Field(default=0, ge=0)
    pve_version: str | None = None
    cpu_model: str | None = None
    cpu_vendor: str | None = None

    @property
    def is_online(self) -> bool:
        """Return True when the node reports online status."""
        return self.status.lower() == "online"

    @property
    def free_mem(self) -> int:
        """Return estimated free memory in bytes."""
        return max(self.maxmem - self.mem_used, 0)


class GuestInfo(BaseModel):
    """Discovered QEMU VM or LXC container with migration classification."""

    model_config = ConfigDict(extra="forbid")

    vmid: int = Field(..., ge=1)
    name: str
    guest_type: GuestType
    node: str
    status: GuestStatus
    is_template: bool = False
    tags: list[str] = Field(default_factory=list)
    hostpci_devices: dict[str, str] = Field(default_factory=dict)
    has_hostpci: bool = False
    usb_devices: dict[str, str] = Field(default_factory=dict)
    has_usb_passthrough: bool = False
    cpu_type: str | None = None
    disposition: MigrationDisposition

    @property
    def uses_host_cpu(self) -> bool:
        """Return True if this QEMU guest is configured with ``cpu: host``."""
        if not self.cpu_type:
            return False
        base_cpu = self.cpu_type.strip().lower().split(",", 1)[0]
        return base_cpu == "host"

    @model_validator(mode="after")
    def _sync_passthrough_flags(self) -> GuestInfo:
        self.has_hostpci = bool(self.hostpci_devices) or self.has_hostpci
        self.has_usb_passthrough = bool(self.usb_devices) or self.has_usb_passthrough
        return self


class PgStateCount(BaseModel):
    """Count of Ceph placement groups in a specific PG state."""

    model_config = ConfigDict(extra="forbid")

    state_name: str
    count: int = Field(..., ge=0)
    is_clean: bool


class CephHealthInfo(BaseModel):
    """Parsed Ceph health and PG cleanliness summary."""

    model_config = ConfigDict(extra="forbid")

    status: str
    checks: dict[str, str] = Field(default_factory=dict)
    num_pgs: int = Field(default=0, ge=0)
    pgs_by_state: list[PgStateCount] = Field(default_factory=list)
    clean_pgs: int = Field(default=0, ge=0)
    unclean_pgs: int = Field(default=0, ge=0)
    all_pgs_active_clean: bool = False
    is_healthy: bool = False
    source_node: str | None = None
    error: str | None = None


class BackupTaskInfo(BaseModel):
    """Active or observed Proxmox backup task (vzdump)."""

    model_config = ConfigDict(extra="forbid")

    upid: str
    node: str
    task_type: str
    user: str = ""
    starttime: int | None = None
    vmid: str | None = None
    status: str | None = None
    active: bool


class GuestPowerRecord(BaseModel):
    """Snapshot record of a single guest's pre-upgrade power state and home node."""

    model_config = ConfigDict(extra="forbid")

    vmid: int = Field(..., ge=1)
    name: str
    guest_type: GuestType
    home_node: str
    initial_status: GuestStatus
    is_template: bool = False
    has_hostpci: bool = False
    has_usb_passthrough: bool = False
    tags: list[str] = Field(default_factory=list)
    disposition: MigrationDisposition


class PreUpgradePowerSnapshot(BaseModel):
    """Persisted run-state snapshot preserving pre-upgrade guest power states.

    Used to guarantee Invariant 5: after host recovery, start ONLY guests that
    were ``running`` beforehand and never start guests that were ``stopped``.
    """

    model_config = ConfigDict(extra="forbid")

    snapshot_id: str = Field(default_factory=lambda: uuid4().hex)
    captured_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    cluster_name: str
    guests: list[GuestPowerRecord] = Field(default_factory=list)

    @classmethod
    def from_guests(
        cls,
        *,
        cluster_name: str,
        guests: list[GuestInfo],
        captured_at: datetime | None = None,
    ) -> PreUpgradePowerSnapshot:
        """Build a power-state snapshot from discovered guest inventory."""
        records = [
            GuestPowerRecord(
                vmid=guest.vmid,
                name=guest.name,
                guest_type=guest.guest_type,
                home_node=guest.node,
                initial_status=guest.status,
                is_template=guest.is_template,
                has_hostpci=guest.has_hostpci,
                has_usb_passthrough=guest.has_usb_passthrough,
                tags=list(guest.tags),
                disposition=guest.disposition,
            )
            for guest in sorted(guests, key=lambda g: (g.node, g.vmid))
        ]
        return cls(
            cluster_name=cluster_name,
            captured_at=captured_at or datetime.now(UTC),
            guests=records,
        )

    def guests_on_node(self, node: str) -> list[GuestPowerRecord]:
        """Return all snapshotted guests whose home node matches ``node``."""
        return [guest for guest in self.guests if guest.home_node == node]

    def guests_to_restart_on_node(self, node: str) -> list[GuestPowerRecord]:
        """Return ONLY non-template guests on ``node`` that were running beforehand."""
        return [
            guest
            for guest in self.guests
            if guest.home_node == node
            and not guest.is_template
            and guest.initial_status == GuestStatus.RUNNING
        ]

    def save(self, path: Path) -> None:
        """Atomically persist the snapshot to ``path`` as formatted JSON."""
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = self.model_dump_json(indent=2) + "\n"
        fd, tmp_name = tempfile.mkstemp(
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
            os.replace(tmp_name, path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    @classmethod
    def load(cls, path: Path) -> PreUpgradePowerSnapshot:
        """Load and validate a persisted snapshot from ``path``."""
        return cls.model_validate_json(path.read_text(encoding="utf-8"))


class ClusterDiscoveryReport(BaseModel):
    """Top-level JSON output for ``cluster-upgrader discover --json``."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    quorum: ClusterQuorumInfo
    nodes: list[NodeInfo]
    guests: list[GuestInfo]
    ceph: CephHealthInfo
    active_backups: list[BackupTaskInfo]
    power_snapshot: PreUpgradePowerSnapshot


class PreflightCheckResult(BaseModel):
    """Result of an individual safety gate evaluated during preflight."""

    model_config = ConfigDict(extra="forbid")

    name: str
    status: GateStatus
    message: str
    details: dict[str, Any] = Field(default_factory=dict)


class NodeUpgradeEligibility(BaseModel):
    """Per-node upgrade readiness and guest evacuation classification."""

    model_config = ConfigDict(extra="forbid")

    node: str
    online: bool
    eligible: bool
    blocked_reasons: list[str] = Field(default_factory=list)
    live_migrate_vmids: list[int] = Field(default_factory=list)
    shutdown_and_restore_vmids: list[int] = Field(default_factory=list)
    stay_stopped_vmids: list[int] = Field(default_factory=list)
    critical_pinned_running_vmids: list[int] = Field(default_factory=list)


class PreflightReport(BaseModel):
    """Top-level JSON output for ``cluster-upgrader preflight --json``."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    passed: bool
    target_node: str | None = None
    checks: list[PreflightCheckResult]
    node_eligibility: list[NodeUpgradeEligibility]
    power_snapshot: PreUpgradePowerSnapshot


class CliErrorReport(BaseModel):
    """Structured error output emitted when ``--json`` is enabled and a fatal error occurs."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    error_type: str
    message: str


class TaskStatusInfo(BaseModel):
    """Proxmox asynchronous task status returned by GET /nodes/{node}/tasks/{upid}/status."""

    model_config = ConfigDict(extra="forbid")

    upid: str
    node: str
    status: str
    exitstatus: str | None = None
    task_type: str | None = None

    @property
    def is_complete(self) -> bool:
        """Return True once the Proxmox task has stopped running."""
        return self.status.lower() == "stopped"

    @property
    def succeeded(self) -> bool:
        """Return True when the task completed with OK or non-fatal WARNINGS."""
        normalized = (self.exitstatus or "").strip().upper()
        return self.is_complete and (normalized == "OK" or normalized.startswith("WARNINGS:"))


class K3sNodeInfo(BaseModel):
    """Live Kubernetes / K3s node status discovered via kubectl."""

    model_config = ConfigDict(extra="forbid")

    name: str
    ready: bool
    unschedulable: bool = False
    roles: list[str] = Field(default_factory=list)
    internal_ip: str | None = None
    boot_id: str | None = None
    kubelet_version: str | None = None
    architecture: str | None = None


class CommandResult(BaseModel):
    """Structured result of an external CLI or SSH command execution."""

    model_config = ConfigDict(extra="forbid")

    command: list[str]
    returncode: int
    stdout: str = ""
    stderr: str = ""
    dry_run: bool = False


class HostUpgradePlan(BaseModel):
    """Pre-upgrade OS & Proxmox package inspection for a single target host."""

    model_config = ConfigDict(extra="forbid")

    node: str
    ssh_host: str
    os_id: str | None = None
    os_version_id: str | None = None
    os_codename: str | None = None
    pve_installed_version: str | None = None
    pve_candidate_version: str | None = None
    base_files_installed_version: str | None = None
    base_files_candidate_version: str | None = None
    upgradable_packages: list[str] = Field(default_factory=list)
    running_kernel: str | None = None
    latest_installed_kernel: str | None = None
    reboot_required: bool = False
    major_jump_detected: bool = False
    major_jump_reason: str | None = None


class StepStatus(StrEnum):
    """Outcome of a single step within a node upgrade workflow."""

    OK = "ok"
    DRY_RUN = "dry_run"
    SKIPPED = "skipped"
    FAILED = "failed"


class UpgradeStatus(StrEnum):
    """Terminal status of a node or cluster rolling upgrade run."""

    SUCCEEDED = "succeeded"
    DRY_RUN = "dry_run"
    UP_TO_DATE = "up_to_date"
    SKIPPED = "skipped"
    FAILED = "failed"


class UpgradeStepRecord(BaseModel):
    """Structured audit entry for a single deterministic upgrade step."""

    model_config = ConfigDict(extra="forbid")

    step: str
    status: StepStatus
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    message: str
    details: dict[str, Any] = Field(default_factory=dict)


class MigratedGuestRecord(BaseModel):
    """Tracks a guest live-migrated away from its home node during an upgrade."""

    model_config = ConfigDict(extra="forbid")

    vmid: int = Field(..., ge=1)
    name: str
    guest_type: GuestType
    home_node: str
    current_node: str
    k3s_node_name: str | None = None
    rebalanced_back: bool = False


class FailureDiagnostics(BaseModel):
    """Structured halt-on-error handoff payload for n8n/Ollama and human operators."""

    model_config = ConfigDict(extra="forbid")

    failed_step: str
    error_type: str
    error_message: str
    snapshot_path: str | None = None
    migrated_guests: list[MigratedGuestRecord] = Field(default_factory=list)
    cordoned_k3s_nodes: list[str] = Field(default_factory=list)
    ceph_noout_active: bool = False
    operator_guidance: list[str] = Field(default_factory=list)


class NodeUpgradeReport(BaseModel):
    """Top-level JSON report emitted by ``cluster-upgrader upgrade-node --json``."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    node: str
    dry_run: bool
    status: UpgradeStatus
    snapshot_path: str | None = None
    preflight_passed: bool = False
    steps: list[UpgradeStepRecord] = Field(default_factory=list)
    migrated_guests: list[MigratedGuestRecord] = Field(default_factory=list)
    restarted_vmids: list[int] = Field(default_factory=list)
    skipped_stopped_vmids: list[int] = Field(default_factory=list)
    diagnostics: FailureDiagnostics | None = None


class ClusterUpgradeReport(BaseModel):
    """Top-level JSON report emitted by ``cluster-upgrader upgrade-cluster --json``."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    dry_run: bool
    status: UpgradeStatus
    planned_order: list[str] = Field(default_factory=list)
    node_reports: list[NodeUpgradeReport] = Field(default_factory=list)
    halted_on_node: str | None = None
    diagnostics: FailureDiagnostics | None = None


class CompactNodeSummary(BaseModel):
    """Token-efficient per-node summary designed for local Ollama triage."""

    model_config = ConfigDict(extra="forbid")

    node: str
    status: str
    duration_seconds: float = Field(default=0.0, ge=0.0)
    pve_version_change: str | None = None
    kernel_change: str | None = None
    upgradable_package_count: int = Field(default=0, ge=0)
    key_packages: list[str] = Field(default_factory=list)
    reboot_required: bool = False
    migrated_guests: list[str] = Field(default_factory=list)
    restarted_vmids: list[int] = Field(default_factory=list)
    skipped_stopped_vmids: list[int] = Field(default_factory=list)
    failed_step: str | None = None
    error_message: str | None = None


class CompactUpgradeSummary(BaseModel):
    """Compact JSON and deterministic fallback notification payload for n8n/Ollama."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    scope: Literal[
        "node",
        "cluster",
        "preflight",
        "error",
        "lxc",
        "vm",
        "k3s",
        "k8s_audit",
        "weekly_supervisor",
        "cve_audit",
    ]
    dry_run: bool
    status: str
    updates_pending: bool = False
    action_required: bool = False
    total_duration_seconds: float = Field(default=0.0, ge=0.0)
    planned_order: list[str] = Field(default_factory=list)
    nodes: list[CompactNodeSummary] = Field(default_factory=list)
    halted_on_node: str | None = None
    diagnostics: FailureDiagnostics | None = None
    notification_subject: str
    fallback_body: str
    ai_upgrade_prompt: str | None = None


class LxcUpgradePlan(BaseModel):
    """Pre-upgrade OS & package inspection for a single running LXC container."""

    model_config = ConfigDict(extra="forbid")

    vmid: int = Field(..., ge=1)
    name: str
    node: str
    ssh_host: str
    os_id: str | None = None
    os_version_id: str | None = None
    os_codename: str | None = None
    package_manager: Literal["apt", "apk", "unsupported"]
    base_files_installed: str | None = None
    base_files_candidate: str | None = None
    pbs_installed: str | None = None
    pbs_candidate: str | None = None
    upgradable_packages: list[str] = Field(default_factory=list)
    reboot_required: bool = False
    major_jump_detected: bool = False
    major_jump_reason: str | None = None


class LxcContainerUpgradeReport(BaseModel):
    """Structured report for a single LXC container upgrade run."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    vmid: int = Field(..., ge=1)
    name: str
    node: str
    dry_run: bool
    status: UpgradeStatus
    steps: list[UpgradeStepRecord] = Field(default_factory=list)
    restarted: bool = False
    diagnostics: FailureDiagnostics | None = None


class LxcUpgradeClusterReport(BaseModel):
    """Top-level JSON report emitted by ``cluster-upgrader upgrade-lxcs --json``."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    dry_run: bool
    status: UpgradeStatus
    planned_vmids: list[int] = Field(default_factory=list)
    container_reports: list[LxcContainerUpgradeReport] = Field(default_factory=list)
    skipped_stopped_vmids: list[int] = Field(default_factory=list)
    halted_on_vmid: int | None = None
    diagnostics: FailureDiagnostics | None = None


class VmUpgradePlan(BaseModel):
    """Pre-upgrade OS & package inspection for a single running Linux QEMU VM."""

    model_config = ConfigDict(extra="forbid")

    vmid: int = Field(..., ge=1)
    name: str
    node: str
    ssh_host: str
    ssh_user: str
    os_id: str | None = None
    os_version_id: str | None = None
    os_codename: str | None = None
    package_manager: Literal["apt", "unsupported"]
    base_files_installed: str | None = None
    base_files_candidate: str | None = None
    upgradable_packages: list[str] = Field(default_factory=list)
    running_kernel: str | None = None
    latest_installed_kernel: str | None = None
    reboot_required: bool = False
    has_gpu_passthrough: bool = False
    k3s_node_name: str | None = None
    major_jump_detected: bool = False
    major_jump_reason: str | None = None


class VmGuestUpgradeReport(BaseModel):
    """Structured report for a single Linux VM guest OS upgrade run."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    vmid: int = Field(..., ge=1)
    name: str
    node: str
    ssh_host: str | None = None
    dry_run: bool
    status: UpgradeStatus
    steps: list[UpgradeStepRecord] = Field(default_factory=list)
    rebooted: bool = False
    k3s_node_name: str | None = None
    gpu_verified: bool | None = None
    ollama_verified: bool | None = None
    diagnostics: FailureDiagnostics | None = None


class VmUpgradeClusterReport(BaseModel):
    """Top-level JSON report emitted by ``cluster-upgrader upgrade-vms --json``."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    dry_run: bool
    status: UpgradeStatus
    required_tag: str | None = "auto-upgrade"
    planned_vmids: list[int] = Field(default_factory=list)
    vm_reports: list[VmGuestUpgradeReport] = Field(default_factory=list)
    skipped_stopped_vmids: list[int] = Field(default_factory=list)
    skipped_untagged_vmids: list[int] = Field(default_factory=list)
    halted_on_vmid: int | None = None
    diagnostics: FailureDiagnostics | None = None


class K3sNodeUpgradeReport(BaseModel):
    """Structured report for a single K3s node binary upgrade run."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    node_name: str
    ssh_host: str | None = None
    roles: list[str] = Field(default_factory=list)
    service_name: str | None = None
    current_version: str | None = None
    target_version: str | None = None
    etcd_snapshot_name: str | None = None
    dry_run: bool
    status: UpgradeStatus
    steps: list[UpgradeStepRecord] = Field(default_factory=list)
    diagnostics: FailureDiagnostics | None = None


class K3sClusterUpgradeReport(BaseModel):
    """Top-level JSON report emitted by ``cluster-upgrader upgrade-k3s --json``."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    dry_run: bool
    status: UpgradeStatus
    channel: str | None = None
    current_version: str | None = None
    target_version: str | None = None
    planned_nodes: list[str] = Field(default_factory=list)
    k3s_node_reports: list[K3sNodeUpgradeReport] = Field(default_factory=list)
    halted_on_node: str | None = None
    diagnostics: FailureDiagnostics | None = None


class K3sVersionAudit(BaseModel):
    """Read-only comparison of live K3s cluster version against upstream channels."""

    model_config = ConfigDict(extra="forbid")

    current_version: str
    current_channel: str
    latest_patch_version: str | None = None
    patch_update_available: bool = False
    next_minor_channel: str | None = None
    next_minor_version: str | None = None
    stable_version: str | None = None
    minor_update_available: bool = False
    node_count: int = Field(default=0, ge=0)
    architecture: str = "amd64"


class K8sWorkloadImageAudit(BaseModel):
    """Read-only update audit for a single container image inside a K8s workload."""

    model_config = ConfigDict(extra="forbid")

    namespace: str
    workload_kind: str
    workload_name: str
    container_name: str
    tier: Literal["infrastructure", "application"]
    install_method: Literal["helm", "manifest"]
    helm_release: str | None = None
    image: str
    image_pull_policy: str | None = None
    tag: str
    tag_kind: Literal["semver", "floating"]
    update_status: Literal["up_to_date", "patch", "minor", "major", "digest_update", "unchecked"]
    latest_tag: str | None = None
    same_major_latest_tag: str | None = None
    running_digest: str | None = None
    remote_digest: str | None = None
    note: str | None = None


class K8sAuditReport(BaseModel):
    """Top-level read-only JSON report emitted by ``cluster-upgrader audit-k8s --json``."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    k3s: K3sVersionAudit | None = None
    workloads: list[K8sWorkloadImageAudit] = Field(default_factory=list)
    updates_available: bool = False
    update_count: int = Field(default=0, ge=0)
    unchecked_count: int = Field(default=0, ge=0)
    ai_upgrade_prompt: str = ""


class SupervisorFinding(BaseModel):
    """Single architectural, operational, or lifecycle finding from the weekly supervisor."""

    model_config = ConfigDict(extra="forbid")

    severity: Literal["ok", "info", "warn", "critical"]
    category: Literal[
        "schedule",
        "reliability",
        "drift",
        "ha_placement",
        "ceph",
        "k3s",
        "major_upgrade",
        "hygiene",
    ]
    title: str
    details: str
    recommendation: str | None = None


class LayerRunScorecard(BaseModel):
    """7-day execution summary for one automation layer."""

    model_config = ConfigDict(extra="forbid")

    layer: str
    runs_total: int = Field(default=0, ge=0)
    succeeded: int = Field(default=0, ge=0)
    up_to_date: int = Field(default=0, ge=0)
    dry_run: int = Field(default=0, ge=0)
    failed: int = Field(default=0, ge=0)
    last_run_at: datetime | None = None
    last_status: str | None = None


class WeeklySupervisorReport(BaseModel):
    """Top-level read-only JSON report emitted by ``cluster-upgrader weekly-digest --json``."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    window_days: int = Field(default=7, ge=1)
    runs_dir: str
    archived_files_scanned: int = Field(default=0, ge=0)
    overall_severity: Literal["ok", "info", "warn", "critical"]
    scorecards: list[LayerRunScorecard] = Field(default_factory=list)
    findings: list[SupervisorFinding] = Field(default_factory=list)
    major_upgrade_backlog: list[str] = Field(default_factory=list)
    ai_upgrade_prompt: str = ""


class DiscoveredComponent(BaseModel):
    """Live software component discovered across Proxmox, K3s, or workloads for CVE matching."""

    model_config = ConfigDict(extra="forbid")

    name: str
    layer: Literal["pve", "lxc", "vm", "k3s", "k8s_workload"]
    exposure: Literal["internet_exposed", "lan_core_infra", "lan_internal"] = "lan_internal"
    version: str | None = None
    osv_ecosystem: str | None = None
    osv_package: str | None = None
    kev_keywords: list[str] = Field(default_factory=list)
    remediation_hint: str


class CveFinding(BaseModel):
    """Single matched vulnerability with both global severity and homelab-adjusted risk."""

    model_config = ConfigDict(extra="forbid")

    cve_id: str
    advisory_id: str
    source: Literal["osv", "cisa_kev"]
    severity: Literal["critical", "high", "moderate", "low", "unknown"]
    cvss_score: float | None = None
    in_cisa_kev: bool = False
    attack_vector: Literal["network", "adjacent", "local", "physical", "unknown"] = "unknown"
    exposure: Literal["internet_exposed", "lan_core_infra", "lan_internal"] = "lan_internal"
    homelab_risk: Literal["critical", "high", "moderate", "low"] = "low"
    homelab_risk_reason: str = ""
    component: str
    layer: Literal["pve", "lxc", "vm", "k3s", "k8s_workload"]
    installed_version: str | None = None
    fixed_version: str | None = None
    summary: str
    reference_url: str | None = None
    remediation_hint: str
    is_new: bool = True


class CveAuditReport(BaseModel):
    """Top-level read-only JSON report emitted by ``cluster-upgrader audit-cves --json``."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    min_severity: Literal["critical", "high", "moderate", "low"] = "critical"
    kev_window_days: int = Field(default=30, ge=1)
    components_scanned: int = Field(default=0, ge=0)
    components: list[DiscoveredComponent] = Field(default_factory=list)
    cve_findings: list[CveFinding] = Field(default_factory=list)
    new_count: int = Field(default=0, ge=0)
    already_seen_count: int = Field(default=0, ge=0)
    downgraded_count: int = Field(default=0, ge=0)
    kev_match_count: int = Field(default=0, ge=0)
    feed_warnings: list[str] = Field(default_factory=list)
    ai_remediation_prompt: str = ""

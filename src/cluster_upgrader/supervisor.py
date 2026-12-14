"""Read-only weekly supervisor reviewing 7-day upgrade archives and live architectural health."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from cluster_upgrader.k3s_client import K3sClient, K3sClientError
from cluster_upgrader.models import (
    ClusterDiscoveryReport,
    GuestStatus,
    GuestType,
    K3sNodeInfo,
    LayerRunScorecard,
    SupervisorFinding,
    WeeklySupervisorReport,
)
from cluster_upgrader.proxmox_client import ProxmoxClientError, ReadOnlyProxmoxClient
from cluster_upgrader.ssh_executor import extract_major_version

_EXPECTED_WEEKLY_LAYERS = ("pve", "lxc", "vm", "k3s", "k8s_audit")
_SEVERITY_RANK: dict[str, int] = {"ok": 0, "info": 1, "warn": 2, "critical": 3}
_ARCHIVE_HYGIENE_THRESHOLD = 100


def _parse_iso_timestamp(raw: Any, fallback_path: Path) -> datetime:
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
            return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)
        except ValueError:
            pass
    try:
        return datetime.fromtimestamp(fallback_path.stat().st_mtime, tz=UTC)
    except OSError:
        return datetime.now(UTC)


def _classify_archive_payload(payload: dict[str, Any]) -> str | None:
    """Identify which automation layer produced a JSON archive payload."""
    if "scorecards" in payload and "findings" in payload:
        return None  # Previous weekly-digest report; do not self-count
    if "workloads" in payload and "ai_upgrade_prompt" in payload:
        return "k8s_audit"
    if "k3s_node_reports" in payload:
        return "k3s"
    if "vm_reports" in payload:
        return "vm"
    if "container_reports" in payload:
        return "lxc"
    if "node_reports" in payload or ("node" in payload and "steps" in payload):
        return "pve"
    if "checks" in payload and "node_eligibility" in payload:
        return "preflight"
    if "error_type" in payload and "message" in payload:
        return "error"
    return None


def _extract_os_records(
    layer: str,
    payload: dict[str, Any],
    ts: datetime,
    os_inventory: dict[str, tuple[datetime, str, str, str | None]],
) -> None:
    """Record latest observed ``(os_id, os_version_id, codename)`` per host/LXC/VM."""
    sub_reports: list[tuple[str, list[dict[str, Any]]]] = []
    if layer == "pve":
        if "node_reports" in payload:
            for nr in payload.get("node_reports") or []:
                if isinstance(nr, dict) and nr.get("node"):
                    sub_reports.append((f"host/{nr['node']}", nr.get("steps") or []))
        elif payload.get("node"):
            sub_reports.append((f"host/{payload['node']}", payload.get("steps") or []))
    elif layer == "lxc":
        for cr in payload.get("container_reports") or []:
            if isinstance(cr, dict) and cr.get("vmid"):
                label = f"lxc/{cr['vmid']} ({cr.get('name', 'unknown')})"
                sub_reports.append((label, cr.get("steps") or []))
    elif layer == "vm":
        for vr in payload.get("vm_reports") or []:
            if isinstance(vr, dict) and vr.get("vmid"):
                label = f"vm/{vr['vmid']} ({vr.get('name', 'unknown')})"
                sub_reports.append((label, vr.get("steps") or []))

    for target_label, steps in sub_reports:
        for step in steps:
            if not isinstance(step, dict):
                continue
            if step.get("step") not in (
                "inspect_host_upgrade",
                "inspect_lxc_upgrade",
                "inspect_vm_upgrade",
            ):
                continue
            details = step.get("details") or {}
            if not isinstance(details, dict):
                continue
            os_id = str(details.get("os_id") or "").strip().lower()
            os_ver = str(details.get("os_version_id") or "").strip()
            codename = str(details.get("os_codename") or "").strip() or None
            if os_id and os_ver:
                prev = os_inventory.get(target_label)
                if prev is None or ts >= prev[0]:
                    os_inventory[target_label] = (ts, os_id, os_ver, codename)


def render_supervisor_ai_prompt(report: WeeklySupervisorReport) -> str:
    """Build a sanitized, copy-paste-ready AI architectural review prompt when action is warranted."""
    actionable = [f for f in report.findings if f.severity in ("warn", "critical")]
    if not actionable and not report.major_upgrade_backlog:
        return ""

    lines = [
        f"I run an automated Proxmox VE + Ceph + K3s homelab cluster managed by deterministic weekly rolling-upgrade workflows (review window: last {report.window_days} days).",
        "",
        "### Weekly Automation Scorecard",
    ]
    for sc in report.scorecards:
        lines.append(
            f"- `{sc.layer}`: {sc.runs_total} run(s) "
            f"(succeeded={sc.succeeded}, up_to_date={sc.up_to_date}, "
            f"dry_run={sc.dry_run}, failed={sc.failed})"
        )

    if actionable:
        lines.append("")
        lines.append("### Operational & Architectural Findings")
        for finding in actionable:
            lines.append(
                f"- **[{finding.severity.upper()} / {finding.category}] {finding.title}:** "
                f"{finding.details}"
            )

    if report.major_upgrade_backlog:
        lines.append("")
        lines.append("### Major Upgrade & Lifecycle Backlog")
        for item in report.major_upgrade_backlog:
            lines.append(f"- {item}")

    lines.extend(
        [
            "",
            "Please act as a principal homelab infrastructure architect and help me review this week:",
            "1. Prioritize any reliability, HA placement, or drift issues and explain their likely root causes.",
            "2. Suggest schedule, configuration, or architecture improvements to prevent recurring failures or collisions.",
            "3. Recommend a safe, staged plan for the major-upgrade / OS-lifecycle backlog items (and note which ones are fine to defer).",
        ]
    )
    return "\n".join(lines)


class WeeklySupervisor:
    """Strictly read-only supervisor auditing 7-day run archives and live cluster architecture."""

    def __init__(
        self,
        *,
        runs_dir: Path,
        read_client: ReadOnlyProxmoxClient | None = None,
        k3s_client: K3sClient | None = None,
        expected_layers: tuple[str, ...] = _EXPECTED_WEEKLY_LAYERS,
        now_fn: Any = None,
    ) -> None:
        self._runs_dir = runs_dir.expanduser()
        self._read_client = read_client
        self._k3s = k3s_client
        self._expected_layers = expected_layers
        self._now_fn = now_fn or (lambda: datetime.now(UTC))

    def _scan_archives(
        self,
        *,
        window_days: int,
        now: datetime,
    ) -> tuple[
        int,
        list[LayerRunScorecard],
        list[SupervisorFinding],
        list[str],
    ]:
        cutoff = now - timedelta(days=window_days)
        findings: list[SupervisorFinding] = []
        backlog: list[str] = []

        scorecard_map: dict[str, LayerRunScorecard] = {
            layer: LayerRunScorecard(layer=layer) for layer in self._expected_layers
        }
        failure_patterns: Counter[tuple[str, str]] = Counter()
        backup_collisions = 0
        corrupt_files: list[str] = []
        os_inventory: dict[str, tuple[datetime, str, str, str | None]] = {}
        latest_k8s_audit: tuple[datetime, dict[str, Any]] | None = None
        total_archive_files = 0
        scanned_in_window = 0

        if self._runs_dir.exists() and self._runs_dir.is_dir():
            json_files = sorted(self._runs_dir.glob("*.json"))
            total_archive_files = len(json_files)
            for path in json_files:
                try:
                    raw_text = path.read_text(encoding="utf-8")
                    if not raw_text.strip():
                        continue
                    payload = json.loads(raw_text)
                except (OSError, json.JSONDecodeError):
                    corrupt_files.append(path.name)
                    continue
                if not isinstance(payload, dict):
                    continue

                layer = _classify_archive_payload(payload)
                if layer is None:
                    continue

                ts = _parse_iso_timestamp(payload.get("timestamp"), path)
                # Always harvest OS inventory & latest K8s audit from recent runs (up to 30d)
                if ts >= now - timedelta(days=max(window_days, 30)):
                    _extract_os_records(layer, payload, ts, os_inventory)
                    if layer == "k8s_audit":
                        if latest_k8s_audit is None or ts >= latest_k8s_audit[0]:
                            latest_k8s_audit = (ts, payload)

                if ts < cutoff:
                    continue

                scanned_in_window += 1
                sc = scorecard_map.setdefault(layer, LayerRunScorecard(layer=layer))
                sc.runs_total += 1

                if layer == "k8s_audit":
                    status_str = (
                        "updates_available" if payload.get("updates_available") else "up_to_date"
                    )
                    if payload.get("updates_available"):
                        sc.succeeded += 1
                    else:
                        sc.up_to_date += 1
                elif layer == "preflight":
                    status_str = "passed" if payload.get("passed") else "failed"
                    if payload.get("passed"):
                        sc.succeeded += 1
                    else:
                        sc.failed += 1
                        for chk in payload.get("checks") or []:
                            if isinstance(chk, dict) and chk.get("status") == "fail":
                                failure_patterns[("preflight", str(chk.get("name", "unknown")))] += 1
                                if chk.get("name") == "active_backups":
                                    backup_collisions += 1
                elif layer == "error":
                    status_str = "failed"
                    sc.failed += 1
                    failure_patterns[("error", str(payload.get("error_type", "CliError")))] += 1
                else:
                    status_str = str(payload.get("status", "unknown")).lower()
                    if status_str == "succeeded":
                        sc.succeeded += 1
                    elif status_str in ("up_to_date", "skipped"):
                        sc.up_to_date += 1
                    elif status_str == "dry_run":
                        sc.dry_run += 1
                    elif status_str == "failed":
                        sc.failed += 1
                        diag = payload.get("diagnostics") or {}
                        if isinstance(diag, dict):
                            fstep = str(diag.get("failed_step") or "unknown")
                            etype = str(diag.get("error_type") or "")
                            emsg = str(diag.get("error_message") or "")
                            failure_patterns[(layer, fstep)] += 1
                            if "active_backups" in emsg or "vzdump" in emsg.lower():
                                backup_collisions += 1
                            if etype == "MajorReleaseJumpError":
                                backlog.append(f"[{layer}] Blocked major jump: {emsg}")

                if sc.last_run_at is None or ts >= sc.last_run_at:
                    sc.last_run_at = ts
                    sc.last_status = status_str

        # 1. Missed weekly schedules
        missing_layers = [
            layer
            for layer in self._expected_layers
            if scorecard_map[layer].runs_total == 0
        ]
        if missing_layers:
            findings.append(
                SupervisorFinding(
                    severity="warn",
                    category="schedule",
                    title="Missing weekly workflow runs",
                    details=(
                        f"No archived runs found in the last {window_days} days for layer(s): "
                        f"{', '.join(missing_layers)}."
                    ),
                    recommendation=(
                        "Confirm these n8n workflows are Published and the external Linux host "
                        "remained powered on during their scheduled windows."
                    ),
                )
            )

        # 2. Failure & backup-window collision analysis
        if failure_patterns:
            summary_parts = [
                f"{layer}:{step} ({count}x)"
                for (layer, step), count in failure_patterns.most_common(5)
            ]
            findings.append(
                SupervisorFinding(
                    severity="warn",
                    category="reliability",
                    title="Upgrade failures recorded this week",
                    details="Failures detected in the review window: " + ", ".join(summary_parts) + ".",
                    recommendation="Review diagnostics in the archived JSON reports to eliminate recurring causes.",
                )
            )

        if backup_collisions >= 1:
            findings.append(
                SupervisorFinding(
                    severity="warn",
                    category="schedule",
                    title="Maintenance window collided with PBS vzdump backups",
                    details=(
                        f"Active vzdump backup lock blocked {backup_collisions} run(s) in the last "
                        f"{window_days} days."
                    ),
                    recommendation=(
                        "Shift either the Proxmox Backup Server schedule or the affected n8n "
                        "maintenance window so they do not overlap."
                    ),
                )
            )

        if corrupt_files:
            findings.append(
                SupervisorFinding(
                    severity="info",
                    category="hygiene",
                    title="Unreadable archive file(s) skipped",
                    details=f"Skipped {len(corrupt_files)} unreadable/invalid JSON file(s) in runs_dir.",
                )
            )

        if total_archive_files > _ARCHIVE_HYGIENE_THRESHOLD:
            findings.append(
                SupervisorFinding(
                    severity="info",
                    category="hygiene",
                    title="Run archive directory growing large",
                    details=f"{total_archive_files} archived JSON files exist in {self._runs_dir}.",
                    recommendation="Periodically prune JSON archives older than 90 days.",
                )
            )

        # 3. OS-generation debt (e.g. Debian 12 bookworm guests vs Debian 13 trixie hosts)
        debian_by_major: dict[int, list[str]] = defaultdict(list)
        for label, (_, os_id, os_ver, _codename) in sorted(os_inventory.items()):
            if os_id == "debian":
                major = extract_major_version(os_ver)
                if major is not None:
                    debian_by_major[major].append(label)
        if len(debian_by_major) > 1:
            highest_deb = max(debian_by_major.keys())
            for older_major in sorted(k for k in debian_by_major if k < highest_deb):
                older_targets = debian_by_major[older_major]
                msg = (
                    f"Debian {older_major} OS debt: {len(older_targets)} guest(s) still on "
                    f"Debian {older_major} while cluster hosts run Debian {highest_deb} "
                    f"({', '.join(older_targets)})."
                )
                backlog.append(msg)
                findings.append(
                    SupervisorFinding(
                        severity="info",
                        category="major_upgrade",
                        title=f"Older Debian {older_major} guests detected",
                        details=msg,
                        recommendation=(
                            f"Plan a manual major OS upgrade from Debian {older_major} to "
                            f"Debian {highest_deb} after verifying PBS backups."
                        ),
                    )
                )

        # 4. Latest K8s audit backlog (K3s next minor + infra minor/major + app major)
        if latest_k8s_audit is not None:
            _, audit_data = latest_k8s_audit
            k3s_info = audit_data.get("k3s") or {}
            if isinstance(k3s_info, dict) and k3s_info.get("minor_update_available"):
                cur_v = k3s_info.get("current_version")
                nxt_v = k3s_info.get("next_minor_version") or k3s_info.get("stable_version")
                backlog.append(
                    f"[k3s] Next Kubernetes minor release available: {cur_v} -> {nxt_v} "
                    "(requires manual release-note review + --allow-minor-jump)."
                )
            for wk in audit_data.get("workloads") or []:
                if not isinstance(wk, dict):
                    continue
                ustatus = wk.get("update_status")
                tier = wk.get("tier")
                if (tier == "infrastructure" and ustatus in ("minor", "major")) or ustatus == "major":
                    backlog.append(
                        f"[k8s/{wk.get('namespace')}/{wk.get('workload_name')}] "
                        f"{wk.get('image')} -> {wk.get('latest_tag')} ({ustatus}, {wk.get('install_method')})"
                    )

        ordered_scorecards = [
            scorecard_map[layer]
            for layer in [*self._expected_layers, *sorted(set(scorecard_map) - set(self._expected_layers))]
        ]
        return scanned_in_window, ordered_scorecards, findings, backlog

    def _audit_live_architecture(self) -> list[SupervisorFinding]:
        findings: list[SupervisorFinding] = []
        discovery: ClusterDiscoveryReport | None = None
        k3s_nodes: list[K3sNodeInfo] = []

        # Live Proxmox + Ceph checks
        if self._read_client is not None:
            try:
                discovery = self._read_client.discover_cluster()
            except ProxmoxClientError as exc:
                findings.append(
                    SupervisorFinding(
                        severity="critical",
                        category="drift",
                        title="Proxmox API unreachable during live health check",
                        details=str(exc),
                        recommendation="Verify Proxmox API connectivity and credentials in proxmox.env.",
                    )
                )
            else:
                if not discovery.quorum.quorate:
                    findings.append(
                        SupervisorFinding(
                            severity="critical",
                            category="drift",
                            title="Proxmox cluster has lost quorum",
                            details=(
                                f"Cluster '{discovery.quorum.cluster_name}' reports quorate=False "
                                f"({discovery.quorum.online_nodes}/{discovery.quorum.total_nodes} online)."
                            ),
                            recommendation="Investigate offline Proxmox nodes immediately.",
                        )
                    )
                offline_nodes = [n.name for n in discovery.nodes if not n.is_online]
                if offline_nodes:
                    findings.append(
                        SupervisorFinding(
                            severity="critical",
                            category="drift",
                            title="Offline Proxmox VE node(s) detected",
                            details=f"Offline node(s): {', '.join(offline_nodes)}.",
                            recommendation="Restore offline node(s) before the next rolling upgrade window.",
                        )
                    )

                if not discovery.ceph.is_healthy:
                    findings.append(
                        SupervisorFinding(
                            severity="critical",
                            category="ceph",
                            title="Ceph cluster is not HEALTH_OK / 100% clean",
                            details=(
                                f"Ceph reports {discovery.ceph.status} "
                                f"({discovery.ceph.clean_pgs}/{discovery.ceph.num_pgs} PGs clean)."
                            ),
                            recommendation="Inspect 'ceph health detail' on a Proxmox node.",
                        )
                    )

                try:
                    ceph_flags = self._read_client.get_ceph_flags()
                    if "noout" in ceph_flags:
                        findings.append(
                            SupervisorFinding(
                                severity="critical",
                                category="ceph",
                                title="Leftover Ceph 'noout' flag is still set",
                                details="Ceph OSD 'noout' flag is active outside of an active host reboot.",
                                recommendation="Run 'ceph osd unset noout' once all OSDs are confirmed healthy.",
                            )
                        )
                except ProxmoxClientError:
                    pass

                # PVE version skew across online nodes
                pve_versions: dict[str, list[str]] = defaultdict(list)
                for node in discovery.nodes:
                    if node.is_online and node.pve_version:
                        pve_versions[node.pve_version].append(node.name)
                if len(pve_versions) > 1:
                    breakdown = ", ".join(
                        f"{ver}: [{', '.join(sorted(names))}]"
                        for ver, names in sorted(pve_versions.items())
                    )
                    findings.append(
                        SupervisorFinding(
                            severity="warn",
                            category="drift",
                            title="Proxmox VE version skew across cluster nodes",
                            details=f"Online nodes are running different PVE versions: {breakdown}.",
                            recommendation="Run 'cluster-upgrader upgrade-node' on lagging node(s) to restore parity.",
                        )
                    )

        # Live K3s checks
        if self._k3s is not None:
            try:
                k3s_nodes = self._k3s.list_nodes()
            except K3sClientError as exc:
                findings.append(
                    SupervisorFinding(
                        severity="critical",
                        category="k3s",
                        title="K3s API unreachable during live health check",
                        details=str(exc),
                        recommendation="Verify K3s control-plane health and K3S_KUBECONFIG.",
                    )
                )
            else:
                not_ready = [n.name for n in k3s_nodes if not n.ready]
                if not_ready:
                    findings.append(
                        SupervisorFinding(
                            severity="critical",
                            category="k3s",
                            title="K3s node(s) NotReady",
                            details=f"Unhealthy K3s node(s): {', '.join(not_ready)}.",
                            recommendation="Inspect kubelet/k3s service logs on the affected node(s).",
                        )
                    )

                cordoned = [n.name for n in k3s_nodes if n.unschedulable]
                if cordoned:
                    findings.append(
                        SupervisorFinding(
                            severity="warn",
                            category="k3s",
                            title="Leftover cordoned K3s node(s)",
                            details=f"K3s node(s) currently unschedulable: {', '.join(cordoned)}.",
                            recommendation="Run 'kubectl uncordon <node>' after confirming node health.",
                        )
                    )

                k3s_versions: dict[str, list[str]] = defaultdict(list)
                for node in k3s_nodes:
                    if node.kubelet_version:
                        k3s_versions[node.kubelet_version].append(node.name)
                if len(k3s_versions) > 1:
                    breakdown = ", ".join(
                        f"{ver}: [{', '.join(sorted(names))}]"
                        for ver, names in sorted(k3s_versions.items())
                    )
                    findings.append(
                        SupervisorFinding(
                            severity="warn",
                            category="drift",
                            title="K3s version skew across Kubernetes nodes",
                            details=f"K3s nodes are running mismatched versions: {breakdown}.",
                            recommendation="Re-run 'cluster-upgrader upgrade-k3s' to align all nodes.",
                        )
                    )

        # Cross-layer HA placement symmetry check (K3s VMs stacked on same PVE host)
        if discovery is not None and k3s_nodes:
            online_pve_count = sum(1 for n in discovery.nodes if n.is_online)
            if online_pve_count >= 2:
                k3s_vms_by_host: dict[str, list[str]] = defaultdict(list)
                for guest in discovery.guests:
                    if guest.guest_type != GuestType.QEMU or guest.status != GuestStatus.RUNNING:
                        continue
                    matched = K3sClient.match_guest_to_k3s_node(guest.name, k3s_nodes)
                    if matched is not None:
                        k3s_vms_by_host[guest.node].append(f"{guest.name}(vm/{guest.vmid})")
                for host_node, vm_labels in sorted(k3s_vms_by_host.items()):
                    if len(vm_labels) >= 2:
                        findings.append(
                            SupervisorFinding(
                                severity="warn",
                                category="ha_placement",
                                title=f"Multiple K3s VMs co-located on '{host_node}'",
                                details=(
                                    f"{len(vm_labels)} running K3s VMs are currently hosted on "
                                    f"the same Proxmox node '{host_node}': {', '.join(sorted(vm_labels))}."
                                ),
                                recommendation=(
                                    "Live-migrate one K3s VM to a separate Proxmox host so a single "
                                    "host failure cannot take down multiple K3s nodes at once."
                                ),
                            )
                        )

        return findings

    def run_digest(
        self,
        *,
        window_days: int = 7,
        skip_live: bool = False,
    ) -> WeeklySupervisorReport:
        """Execute full read-only weekly supervisor review and generate AI review prompt."""
        now = self._now_fn()
        scanned, scorecards, archive_findings, backlog = self._scan_archives(
            window_days=window_days,
            now=now,
        )
        live_findings = [] if skip_live else self._audit_live_architecture()
        all_findings = [*live_findings, *archive_findings]

        if not all_findings:
            all_findings.append(
                SupervisorFinding(
                    severity="ok",
                    category="reliability",
                    title="All weekly checks passed",
                    details=(
                        f"All expected automation layers ran cleanly over the last {window_days} days "
                        "with zero drift, HA placement, or Ceph/K3s health issues."
                    ),
                )
            )

        all_findings.sort(key=lambda f: (-_SEVERITY_RANK[f.severity], f.category, f.title))
        overall: Literal["ok", "info", "warn", "critical"] = max(
            (f.severity for f in all_findings),
            key=lambda sev: _SEVERITY_RANK[sev],
        )

        # Deduplicate backlog preserving order
        dedup_backlog = list(dict.fromkeys(backlog))

        report = WeeklySupervisorReport(
            timestamp=now,
            window_days=window_days,
            runs_dir=str(self._runs_dir),
            archived_files_scanned=scanned,
            overall_severity=overall,
            scorecards=scorecards,
            findings=all_findings,
            major_upgrade_backlog=dedup_backlog,
        )
        report.ai_upgrade_prompt = render_supervisor_ai_prompt(report)
        return report

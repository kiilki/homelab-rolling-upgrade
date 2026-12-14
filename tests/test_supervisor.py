"""Unit tests for the read-only weekly supervisor and architectural drift analyzer."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cluster_upgrader.k3s_client import K3sClient
from cluster_upgrader.models import (
    ClusterUpgradeReport,
    FailureDiagnostics,
    K3sClusterUpgradeReport,
    K3sNodeUpgradeReport,
    K3sVersionAudit,
    K8sAuditReport,
    K8sWorkloadImageAudit,
    LxcContainerUpgradeReport,
    LxcUpgradeClusterReport,
    NodeUpgradeReport,
    StepStatus,
    UpgradeStatus,
    UpgradeStepRecord,
    VmGuestUpgradeReport,
    VmUpgradeClusterReport,
)
from cluster_upgrader.proxmox_client import ReadOnlyProxmoxClient
from cluster_upgrader.supervisor import WeeklySupervisor
from tests.conftest import FakeK3sRunner, build_writable_mock_proxmox_api


def _write_clean_week_archives(runs_dir: Path, now: datetime) -> None:
    runs_dir.mkdir(parents=True, exist_ok=True)
    ts = now - timedelta(days=1)

    pve_report = ClusterUpgradeReport(
        timestamp=ts,
        dry_run=False,
        status=UpgradeStatus.UP_TO_DATE,
        planned_order=["pve1", "pve02", "pve-calc"],
        node_reports=[
            NodeUpgradeReport(
                timestamp=ts,
                node="pve1",
                dry_run=False,
                status=UpgradeStatus.UP_TO_DATE,
                preflight_passed=True,
                steps=[
                    UpgradeStepRecord(
                        step="inspect_host_upgrade",
                        status=StepStatus.OK,
                        message="Inspected",
                        details={"os_id": "debian", "os_version_id": "13", "os_codename": "trixie"},
                    )
                ],
            )
        ],
    )
    (runs_dir / "live-pve.json").write_text(pve_report.model_dump_json(), encoding="utf-8")

    lxc_report = LxcUpgradeClusterReport(
        timestamp=ts,
        dry_run=False,
        status=UpgradeStatus.SUCCEEDED,
        planned_vmids=[201],
        container_reports=[
            LxcContainerUpgradeReport(
                timestamp=ts,
                vmid=201,
                name="dns-lxc",
                node="pve02",
                dry_run=False,
                status=UpgradeStatus.SUCCEEDED,
                steps=[
                    UpgradeStepRecord(
                        step="inspect_lxc_upgrade",
                        status=StepStatus.OK,
                        message="Inspected",
                        details={"os_id": "debian", "os_version_id": "13", "os_codename": "trixie"},
                    )
                ],
            )
        ],
    )
    (runs_dir / "lxc-run.json").write_text(lxc_report.model_dump_json(), encoding="utf-8")

    vm_report = VmUpgradeClusterReport(
        timestamp=ts,
        dry_run=False,
        status=UpgradeStatus.UP_TO_DATE,
        planned_vmids=[101],
        vm_reports=[
            VmGuestUpgradeReport(
                timestamp=ts,
                vmid=101,
                name="k8s-node-1",
                node="pve1",
                dry_run=False,
                status=UpgradeStatus.UP_TO_DATE,
                steps=[
                    UpgradeStepRecord(
                        step="inspect_vm_upgrade",
                        status=StepStatus.OK,
                        message="Inspected",
                        details={"os_id": "debian", "os_version_id": "13", "os_codename": "trixie"},
                    )
                ],
            )
        ],
    )
    (runs_dir / "vm-run.json").write_text(vm_report.model_dump_json(), encoding="utf-8")

    k3s_report = K3sClusterUpgradeReport(
        timestamp=ts,
        dry_run=False,
        status=UpgradeStatus.UP_TO_DATE,
        channel="v1.36",
        current_version="v1.36.7+k3s1",
        target_version="v1.36.7+k3s1",
        planned_nodes=["k8s-node-1"],
        k3s_node_reports=[
            K3sNodeUpgradeReport(
                timestamp=ts,
                node_name="k8s-node-1",
                current_version="v1.36.7+k3s1",
                target_version="v1.36.7+k3s1",
                dry_run=False,
                status=UpgradeStatus.UP_TO_DATE,
            )
        ],
    )
    (runs_dir / "k3s-run.json").write_text(k3s_report.model_dump_json(), encoding="utf-8")

    k8s_audit = K8sAuditReport(
        timestamp=ts,
        k3s=K3sVersionAudit(
            current_version="v1.36.7+k3s1",
            current_channel="v1.36",
            latest_patch_version="v1.36.7+k3s1",
            patch_update_available=False,
            minor_update_available=False,
            node_count=3,
        ),
        workloads=[],
        updates_available=False,
        update_count=0,
    )
    (runs_dir / "k8s-audit.json").write_text(k8s_audit.model_dump_json(), encoding="utf-8")


def test_weekly_supervisor_clean_green_week(tmp_path: Path) -> None:
    now = datetime(2026, 12, 20, 18, 0, 0, tzinfo=UTC)
    runs_dir = tmp_path / "runs"
    _write_clean_week_archives(runs_dir, now)

    api = build_writable_mock_proxmox_api()
    k3s_runner = FakeK3sRunner(node_names=["k8s-node-1", "k8s-node-2"])
    for payload in k3s_runner.nodes.values():
        payload["status"]["nodeInfo"] = {"kubeletVersion": "v1.36.7+k3s1"}

    supervisor = WeeklySupervisor(
        runs_dir=runs_dir,
        read_client=ReadOnlyProxmoxClient(api=api),
        k3s_client=K3sClient(runner=k3s_runner, sleep_fn=lambda _: None),
        now_fn=lambda: now,
    )

    report = supervisor.run_digest(window_days=7)

    assert report.overall_severity == "ok"
    assert report.archived_files_scanned == 5
    assert report.major_upgrade_backlog == []
    assert report.ai_upgrade_prompt == ""
    assert all(sc.runs_total == 1 for sc in report.scorecards)


def test_weekly_supervisor_detects_drift_ha_stacking_noout_cordon_and_backlog(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 12, 20, 18, 0, 0, tzinfo=UTC)
    runs_dir = tmp_path / "runs"
    runs_dir.mkdir(parents=True, exist_ok=True)
    ts = now - timedelta(days=2)

    # Write a failed LXC run (vzdump collision) + Debian 12 LXC + Debian 13 PVE host + K8s audit backlog
    pve_report = ClusterUpgradeReport(
        timestamp=ts,
        dry_run=False,
        status=UpgradeStatus.SUCCEEDED,
        planned_order=["pve1"],
        node_reports=[
            NodeUpgradeReport(
                timestamp=ts,
                node="pve1",
                dry_run=False,
                status=UpgradeStatus.SUCCEEDED,
                steps=[
                    UpgradeStepRecord(
                        step="inspect_host_upgrade",
                        status=StepStatus.OK,
                        message="Inspected",
                        details={"os_id": "debian", "os_version_id": "13", "os_codename": "trixie"},
                    )
                ],
            )
        ],
    )
    (runs_dir / "live-pve.json").write_text(pve_report.model_dump_json(), encoding="utf-8")

    lxc_fail = LxcUpgradeClusterReport(
        timestamp=ts,
        dry_run=False,
        status=UpgradeStatus.FAILED,
        planned_vmids=[105],
        halted_on_vmid=105,
        container_reports=[
            LxcContainerUpgradeReport(
                timestamp=ts,
                vmid=105,
                name="Adguard-Home-2",
                node="pve02",
                dry_run=False,
                status=UpgradeStatus.FAILED,
                steps=[
                    UpgradeStepRecord(
                        step="inspect_lxc_upgrade",
                        status=StepStatus.OK,
                        message="Inspected",
                        details={"os_id": "debian", "os_version_id": "12", "os_codename": "bookworm"},
                    )
                ],
            )
        ],
        diagnostics=FailureDiagnostics(
            failed_step="cluster_preflight",
            error_type="LxcUpgradeError",
            error_message="Cluster safety gate failed: active_backups: vzdump running",
        ),
    )
    (runs_dir / "lxc-fail.json").write_text(lxc_fail.model_dump_json(), encoding="utf-8")

    k8s_audit = K8sAuditReport(
        timestamp=ts,
        k3s=K3sVersionAudit(
            current_version="v1.36.7+k3s1",
            current_channel="v1.36",
            next_minor_channel="v1.37",
            next_minor_version="v1.37.3+k3s1",
            minor_update_available=True,
            node_count=3,
        ),
        workloads=[
            K8sWorkloadImageAudit(
                namespace="metallb-system",
                workload_kind="Deployment",
                workload_name="controller",
                container_name="controller",
                tier="infrastructure",
                install_method="manifest",
                image="quay.io/metallb/controller:v0.15.3",
                tag="v0.15.3",
                tag_kind="semver",
                update_status="minor",
                latest_tag="v0.16.2",
            )
        ],
        updates_available=True,
        update_count=2,
    )
    (runs_dir / "k8s-audit.json").write_text(k8s_audit.model_dump_json(), encoding="utf-8")

    # Old file outside 7-day window must NOT be counted in scorecards
    old_ts = now - timedelta(days=15)
    old_vm = VmUpgradeClusterReport(timestamp=old_ts, dry_run=False, status=UpgradeStatus.SUCCEEDED)
    (runs_dir / "vm-old.json").write_text(old_vm.model_dump_json(), encoding="utf-8")

    # Live state with:
    # 1. Leftover Ceph noout flag (critical)
    # 2. PVE version skew (pve02 lagging behind pve1)
    # 3. Two K3s VMs stacked on pve02 (HA placement warning!)
    # 4. Leftover cordoned K3s node + K3s version skew
    resources = [
        {"type": "qemu", "vmid": 108, "name": "K8s-node-1", "node": "pve02", "status": "running", "template": 0},
        {"type": "qemu", "vmid": 110, "name": "k8s-node-2", "node": "pve02", "status": "running", "template": 0},
    ]
    configs = {
        ("pve02", "qemu", 108): {"name": "K8s-node-1"},
        ("pve02", "qemu", 110): {"name": "k8s-node-2"},
    }
    api = build_writable_mock_proxmox_api(resources=resources, guest_configs=configs)
    api.ceph_flags.add("noout")
    api._routes["/nodes/pve02/version"] = {"version": "9.2.30", "release": "9.2"}

    k3s_runner = FakeK3sRunner(node_names=["k8s-node-1", "k8s-node-2"])
    k3s_runner.nodes["k8s-node-1"]["status"]["nodeInfo"] = {"kubeletVersion": "v1.36.7+k3s1"}
    k3s_runner.nodes["k8s-node-2"]["status"]["nodeInfo"] = {"kubeletVersion": "v1.36.4+k3s1"}
    k3s_runner.nodes["k8s-node-2"]["spec"]["unschedulable"] = True

    supervisor = WeeklySupervisor(
        runs_dir=runs_dir,
        read_client=ReadOnlyProxmoxClient(api=api),
        k3s_client=K3sClient(runner=k3s_runner, sleep_fn=lambda _: None),
        now_fn=lambda: now,
    )

    report = supervisor.run_digest(window_days=7)

    assert report.overall_severity == "critical"
    titles = [f.title for f in report.findings]
    assert any("noout" in t for t in titles)
    assert any("Proxmox VE version skew" in t for t in titles)
    assert any("K3s version skew" in t for t in titles)
    assert any("Leftover cordoned K3s" in t for t in titles)
    assert any("co-located on 'pve02'" in t for t in titles)
    assert any("Missing weekly workflow runs" in t for t in titles)
    assert any("vzdump" in t for t in titles)
    assert any("Debian 12" in t for t in titles)

    # Major upgrade backlog captures Debian 12 debt + K3s next minor + MetalLB minor
    assert any("Debian 12" in item for item in report.major_upgrade_backlog)
    assert any("v1.37.3+k3s1" in item for item in report.major_upgrade_backlog)
    assert any("metallb" in item for item in report.major_upgrade_backlog)

    # AI architectural review prompt generated cleanly without IPs
    assert "Operational & Architectural Findings" in report.ai_upgrade_prompt
    assert "Major Upgrade & Lifecycle Backlog" in report.ai_upgrade_prompt
    assert "198.51.100" not in report.ai_upgrade_prompt

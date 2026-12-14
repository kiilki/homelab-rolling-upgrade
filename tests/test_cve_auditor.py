"""Unit tests for the Critical CVE & CISA KEV security watchdog."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cluster_upgrader.cve_auditor import (
    CisaKevClient,
    CveWatchdogAuditor,
    OsvClient,
    assess_homelab_risk,
    compute_cvss_v3_base_score,
    extract_osv_attack_vector,
    extract_osv_fixed_version,
    extract_osv_severity,
    infer_kev_attack_vector,
)
from cluster_upgrader.k3s_client import K3sClient
from cluster_upgrader.models import DiscoveredComponent
from cluster_upgrader.proxmox_client import ReadOnlyProxmoxClient
from tests.conftest import build_writable_mock_proxmox_api
from tests.test_k8s_auditor import _FakeAuditKubectlRunner


class _FakeOsvClient(OsvClient):
    """In-memory OSV.dev client returning deterministic vulnerability records."""

    def __init__(
        self,
        vulns_by_pkg: dict[str, list[dict[str, Any]]],
        vulns_by_id: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        super().__init__()
        self._vulns_by_pkg = vulns_by_pkg
        self._vulns_by_id = vulns_by_id or {}

    def query_batch(
        self,
        components: list[DiscoveredComponent],
    ) -> dict[int, list[dict[str, Any]]]:
        results: dict[int, list[dict[str, Any]]] = {}
        for idx, comp in enumerate(components):
            if comp.osv_package and comp.osv_package in self._vulns_by_pkg:
                results[idx] = self._vulns_by_pkg[comp.osv_package]
        return results

    def fetch_vuln(self, vuln_id: str) -> dict[str, Any] | None:
        return self._vulns_by_id.get(vuln_id)


class _FakeKevClient(CisaKevClient):
    """In-memory CISA KEV catalog client."""

    def __init__(self, entries: list[dict[str, Any]]) -> None:
        super().__init__()
        self._entries = entries

    def fetch_catalog(self) -> list[dict[str, Any]]:
        return list(self._entries)


def test_cvss_v3_calculator_and_osv_helpers() -> None:
    # Classic network RCE: CVSS 9.8 (CRITICAL)
    score_crit = compute_cvss_v3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert score_crit == 9.8

    # Medium/Moderate vector
    score_med = compute_cvss_v3_base_score("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:N")
    assert score_med is not None and score_med < 5.0

    vuln = {
        "id": "GHSA-xxxx-yyyy-zzzz",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [
            {
                "package": {"name": "go.universe.tf/metallb"},
                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "0.15.4"}]}],
            }
        ],
    }
    sev, score = extract_osv_severity(vuln)
    assert sev == "critical"
    assert score == 9.8
    assert extract_osv_fixed_version(vuln, "go.universe.tf/metallb") == "0.15.4"


def test_cve_watchdog_filters_severity_matches_recent_kev_and_deduplicates(tmp_path: Path) -> None:
    now = datetime(2026, 12, 14, 8, 0, 0, tzinfo=UTC)
    seen_file = tmp_path / "seen_cves.json"

    api = build_writable_mock_proxmox_api()
    k3s_client = K3sClient(runner=_FakeAuditKubectlRunner(), sleep_fn=lambda _: None)

    osv = _FakeOsvClient(
        {
            "go.universe.tf/metallb": [
                {
                    "id": "GO-2026-9001",
                    "aliases": ["CVE-2026-90001"],
                    "summary": "Critical MetalLB speaker RCE",
                    "severity": [
                        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
                    ],
                    "affected": [
                        {
                            "package": {"name": "go.universe.tf/metallb"},
                            "ranges": [{"events": [{"introduced": "0"}, {"fixed": "0.15.4"}]}],
                        }
                    ],
                    "references": [{"url": "https://github.com/metallb/metallb/security/advisories/GHSA-1"}],
                },
                {
                    "id": "GO-2026-9002",
                    "aliases": ["CVE-2026-90002"],
                    "summary": "Moderate MetalLB info leak (should be filtered out)",
                    "database_specific": {"severity": "MODERATE"},
                },
            ],
            "k8s.io/kubernetes": [
                {
                    "id": "GO-2026-9003",
                    "aliases": ["CVE-2026-90003"],
                    "summary": "High K8s API issue listed in CISA KEV (must alert despite High)",
                    "database_specific": {"severity": "HIGH"},
                    "affected": [
                        {
                            "package": {"name": "k8s.io/kubernetes"},
                            "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.36.8"}]}],
                        }
                    ],
                }
            ],
        }
    )

    kev = _FakeKevClient(
        [
            # Cross-tags OSV's CVE-2026-90003 as CISA KEV
            {
                "cveID": "CVE-2026-90003",
                "vendorProject": "Kubernetes",
                "product": "Kubernetes",
                "vulnerabilityName": "K8s API server auth bypass",
                "dateAdded": "2026-12-10",
            },
            # Recent Proxmox zero-day matching our PVE hosts
            {
                "cveID": "CVE-2026-88888",
                "vendorProject": "Proxmox",
                "product": "Proxmox VE",
                "vulnerabilityName": "Proxmox VE API privilege escalation",
                "dateAdded": "2026-12-12",
            },
            # Old KEV outside 30-day window (ignored for keyword match)
            {
                "cveID": "CVE-2022-00001",
                "vendorProject": "Proxmox",
                "product": "Proxmox VE",
                "vulnerabilityName": "Ancient Proxmox bug",
                "dateAdded": "2022-01-01",
            },
            # Recent Windows KEV (irrelevant to our Linux/Proxmox/K3s homelab!)
            {
                "cveID": "CVE-2026-77777",
                "vendorProject": "Microsoft",
                "product": "Windows Print Spooler",
                "vulnerabilityName": "Windows Print Spooler RCE",
                "dateAdded": "2026-12-13",
            },
        ]
    )

    auditor = CveWatchdogAuditor(
        read_client=ReadOnlyProxmoxClient(api=api),
        k3s_client=k3s_client,
        osv_client=osv,
        kev_client=kev,
        seen_cves_file=seen_file,
        now_fn=lambda: now,
    )

    # First run with record_seen=True
    first = auditor.audit(min_severity="critical", kev_window_days=30, record_seen=True)

    found_cves = {f.cve_id for f in first.cve_findings}
    assert found_cves == {"CVE-2026-90001", "CVE-2026-90003", "CVE-2026-88888"}
    assert "CVE-2026-90002" not in found_cves  # Moderate filtered out
    assert "CVE-2026-77777" not in found_cves  # Windows irrelevant
    assert "CVE-2022-00001" not in found_cves  # Old KEV outside 30-day window
    assert first.new_count == 3
    assert first.already_seen_count == 0
    assert first.kev_match_count == 2
    assert seen_file.exists()
    assert "CVE-2026-90001" in first.ai_remediation_prompt
    assert "CISA KEV" in first.ai_remediation_prompt
    assert "198.51.100" not in first.ai_remediation_prompt

    # Second run next morning: all 3 already seen -> 0 new alerts (zero spam!)
    second = auditor.audit(min_severity="critical", kev_window_days=30, record_seen=True)
    assert second.new_count == 0
    assert second.already_seen_count == 3
    assert second.cve_findings == []
    assert second.ai_remediation_prompt == ""

    # With include_seen=True, all 3 are still inspectable on demand
    with_seen = auditor.audit(min_severity="critical", kev_window_days=30, include_seen=True)
    assert len(with_seen.cve_findings) == 3
    assert with_seen.new_count == 0
    assert all(not f.is_new for f in with_seen.cve_findings)


def test_homelab_ssvc_risk_downgrades_local_kernel_kev_and_lan_internal(tmp_path: Path) -> None:
    """Local Linux Kernel BPF KEV & LAN-only apps must not trigger Homelab-Critical alerts."""
    now = datetime(2026, 12, 14, 8, 0, 0, tzinfo=UTC)
    seen_file = tmp_path / "seen_cves.json"

    # Verify helper vector & SSVC classification directly
    assert (
        extract_osv_attack_vector(
            {"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}]}
        )
        == "local"
    )
    assert (
        infer_kev_attack_vector(
            {
                "vendorProject": "Linux",
                "product": "Kernel",
                "vulnerabilityName": "Linux Kernel BPF Reuseport Race Condition Vulnerability",
            }
        )
        == "local"
    )
    risk_local, reason_local = assess_homelab_risk(
        global_severity="high",
        in_cisa_kev=True,
        attack_vector="local",
        exposure="lan_core_infra",
        component_name="debian-linux-hosts",
    )
    assert risk_local == "low"
    assert "single-owner" in reason_local

    # Build a fake K8s runner that exposes 'npm/npm' via a LoadBalancer Service,
    # while 'energy-stack/grafana' stays LAN-only.
    import json
    from cluster_upgrader.models import CommandResult

    class _ExposureKubectlRunner(_FakeAuditKubectlRunner):
        def __call__(self, command: list[str], timeout: int) -> CommandResult:
            if "services" in command:
                return CommandResult(
                    command=command,
                    returncode=0,
                    stdout=json.dumps(
                        {
                            "items": [
                                {
                                    "metadata": {"namespace": "energy-stack", "name": "grafana-svc"},
                                    "spec": {"type": "ClusterIP", "selector": {"app": "grafana"}},
                                },
                                {
                                    "metadata": {"namespace": "npm", "name": "npm-svc"},
                                    "spec": {"type": "LoadBalancer", "selector": {"app": "npm"}},
                                },
                            ]
                        }
                    ),
                )
            if "ingresses" in command:
                return CommandResult(command=command, returncode=0, stdout=json.dumps({"items": []}))
            if "deployments,daemonsets,statefulsets" in command:
                return CommandResult(
                    command=command,
                    returncode=0,
                    stdout=json.dumps(
                        {
                            "items": [
                                {
                                    "kind": "Deployment",
                                    "metadata": {"namespace": "energy-stack", "name": "grafana"},
                                    "spec": {
                                        "template": {
                                            "metadata": {"labels": {"app": "grafana"}},
                                            "spec": {
                                                "containers": [
                                                    {"name": "grafana", "image": "grafana/grafana:11.4.0"}
                                                ]
                                            },
                                        }
                                    },
                                },
                                {
                                    "kind": "Deployment",
                                    "metadata": {"namespace": "npm", "name": "npm"},
                                    "spec": {
                                        "template": {
                                            "metadata": {"labels": {"app": "npm"}},
                                            "spec": {
                                                "containers": [
                                                    {"name": "npm", "image": "jc21/nginx-proxy-manager:latest"}
                                                ]
                                            },
                                        }
                                    },
                                },
                            ]
                        }
                    ),
                )
            return super().__call__(command, timeout)

    api = build_writable_mock_proxmox_api()
    k3s_client = K3sClient(runner=_ExposureKubectlRunner(), sleep_fn=lambda _: None)

    osv = _FakeOsvClient(
        {
            # Global Critical 9.8 RCE on LAN-only Grafana -> downgraded to Homelab HIGH
            "github.com/grafana/grafana": [
                {
                    "id": "GO-2026-5555",
                    "aliases": ["CVE-2026-55555"],
                    "summary": "Grafana remote code execution",
                    "severity": [
                        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
                    ],
                }
            ]
        }
    )
    kev = _FakeKevClient(
        [
            # Local Linux Kernel BPF KEV -> downgraded to Homelab LOW
            {
                "cveID": "CVE-2026-52910",
                "vendorProject": "Linux",
                "product": "Kernel",
                "vulnerabilityName": "Linux Kernel BPF Reuseport Race Condition Vulnerability",
                "dateAdded": "2026-12-09",
            },
            # Remote Auth Bypass on LoadBalancer-exposed NPM -> Homelab CRITICAL!
            {
                "cveID": "CVE-2026-66666",
                "vendorProject": "NGINX Proxy Manager",
                "product": "NGINX Proxy Manager",
                "vulnerabilityName": "NGINX Proxy Manager Pre-Auth Remote Code Execution",
                "dateAdded": "2026-12-13",
            },
        ]
    )

    auditor = CveWatchdogAuditor(
        read_client=ReadOnlyProxmoxClient(api=api),
        k3s_client=k3s_client,
        osv_client=osv,
        kev_client=kev,
        seen_cves_file=seen_file,
        now_fn=lambda: now,
    )

    # Default --min-severity critical: ONLY LoadBalancer-exposed NPM RCE alerts!
    crit_report = auditor.audit(min_severity="critical", kev_window_days=30, record_seen=False)
    assert [f.cve_id for f in crit_report.cve_findings] == ["CVE-2026-66666"]
    assert crit_report.cve_findings[0].homelab_risk == "critical"
    assert crit_report.cve_findings[0].exposure == "internet_exposed"
    assert crit_report.cve_findings[0].attack_vector == "network"
    assert crit_report.downgraded_count == 2  # Grafana (high) + Linux Kernel BPF (low)

    # With --min-severity low: all 3 are inspectable with accurate homelab risk ratings
    low_report = auditor.audit(min_severity="low", kev_window_days=30, record_seen=False)
    by_id = {f.cve_id: f for f in low_report.cve_findings}
    assert by_id["CVE-2026-66666"].homelab_risk == "critical"
    assert by_id["CVE-2026-55555"].homelab_risk == "high"
    assert by_id["CVE-2026-55555"].exposure == "lan_internal"
    assert by_id["CVE-2026-52910"].homelab_risk == "low"
    assert by_id["CVE-2026-52910"].attack_vector == "local"

    # Operator override: marking 'grafana' as internet-exposed promotes CVE-2026-55555 to CRITICAL
    override_auditor = CveWatchdogAuditor(
        read_client=ReadOnlyProxmoxClient(api=api),
        k3s_client=k3s_client,
        osv_client=osv,
        kev_client=kev,
        seen_cves_file=seen_file,
        internet_exposed_overrides=["grafana"],
        lan_only_overrides=["npm"],
        now_fn=lambda: now,
    )
    override_report = override_auditor.audit(min_severity="critical", kev_window_days=30)
    assert [f.cve_id for f in override_report.cve_findings] == ["CVE-2026-55555"]
    assert override_report.cve_findings[0].exposure == "internet_exposed"

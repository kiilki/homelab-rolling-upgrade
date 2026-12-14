"""Read-only Critical CVE & CISA KEV security watchdog for dynamic homelab SBOMs."""

from __future__ import annotations

import json
import math
import os
import re
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import requests

from cluster_upgrader.k3s_client import K3sClient, K3sClientError
from cluster_upgrader.k3s_upgrader import normalize_k3s_version, parse_k3s_version
from cluster_upgrader.k8s_auditor import parse_image_ref, parse_semver_tag
from cluster_upgrader.models import (
    CveAuditReport,
    CveFinding,
    DiscoveredComponent,
    GuestStatus,
)
from cluster_upgrader.proxmox_client import ProxmoxClientError, ReadOnlyProxmoxClient

_OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
_OSV_VULN_BASE_URL = "https://api.osv.dev/v1/vulns"
_CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)

_SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "moderate": 2,
    "low": 1,
    "unknown": 0,
}

ExposureTier = Literal["internet_exposed", "lan_core_infra", "lan_internal"]
AttackVector = Literal["network", "adjacent", "local", "physical", "unknown"]
HomelabRisk = Literal["critical", "high", "moderate", "low"]

# Mapping from container repository substring -> (osv_ecosystem, osv_package, kev_keywords, default_exposure)
_KNOWN_IMAGE_MAPPINGS: tuple[tuple[str, str | None, str | None, list[str], ExposureTier], ...] = (
    ("metallb/controller", "Go", "go.universe.tf/metallb", ["metallb"], "lan_core_infra"),
    ("metallb/speaker", "Go", "go.universe.tf/metallb", ["metallb"], "lan_core_infra"),
    ("cephcsi/cephcsi", "Go", "github.com/ceph/ceph-csi", ["ceph"], "lan_core_infra"),
    ("sig-storage/csi-provisioner", "Go", "github.com/kubernetes-csi/external-provisioner", [], "lan_core_infra"),
    ("sig-storage/csi-attacher", "Go", "github.com/kubernetes-csi/external-attacher", [], "lan_core_infra"),
    ("sig-storage/csi-resizer", "Go", "github.com/kubernetes-csi/external-resizer", [], "lan_core_infra"),
    ("sig-storage/csi-snapshotter", "Go", "github.com/kubernetes-csi/external-snapshotter", [], "lan_core_infra"),
    ("sig-storage/csi-node-driver-registrar", "Go", "github.com/kubernetes-csi/node-driver-registrar", [], "lan_core_infra"),
    ("grafana/grafana", "Go", "github.com/grafana/grafana", ["grafana"], "lan_internal"),
    ("portainer/portainer", "Go", "github.com/portainer/portainer", ["portainer"], "lan_internal"),
    ("library/influxdb", "Go", "github.com/influxdata/influxdb", ["influxdb"], "lan_internal"),
    ("home-assistant/home-assistant", "PyPI", "homeassistant", ["home assistant"], "internet_exposed"),
    ("nginx-proxy-manager", None, None, ["nginx proxy manager", "nginx"], "internet_exposed"),
    ("emhass", "PyPI", "emhass", [], "lan_internal"),
)

_GUEST_NAME_KEV_HINTS: tuple[tuple[str, str, list[str], ExposureTier, str], ...] = (
    ("pbs", "proxmox-backup-server", ["proxmox"], "lan_core_infra", "Run 'cluster-upgrader upgrade-lxcs --no-dry-run'."),
    ("tailscale", "tailscale", ["tailscale"], "internet_exposed", "Run 'cluster-upgrader upgrade-lxcs --no-dry-run'."),
    ("adguard", "adguard-home", ["adguard"], "lan_internal", "Run 'cluster-upgrader upgrade-lxcs --no-dry-run'."),
    ("prometheus", "prometheus", ["prometheus"], "lan_internal", "Run 'cluster-upgrader upgrade-lxcs --no-dry-run'."),
    ("ollama", "ollama", ["ollama", "nvidia"], "lan_internal", "Run 'cluster-upgrader upgrade-vms --no-dry-run'."),
    ("haos", "home-assistant-os", ["home assistant"], "internet_exposed", "Update Home Assistant OS via Home Assistant UI."),
)

_REMOTE_VECTOR_PATTERNS: tuple[str, ...] = (
    r"\bremote code execution\b",
    r"\brce\b",
    r"\bunauthenticated\b",
    r"\bpre-?auth\b",
    r"\bauthentication bypass\b",
    r"\bauth bypass\b",
    r"\bsql injection\b",
    r"\bcommand injection\b",
    r"\bcode injection\b",
    r"\bserver-side request forgery\b",
    r"\bssrf\b",
    r"\bpath traversal\b",
    r"\bdirectory traversal\b",
    r"\bremote attacker\b",
    r"\bcrafted http\b",
    r"\bcrafted request\b",
    r"\bdeserialization\b",
    r"\bapi\b",
    r"\bremote\b",
)

_LOCAL_VECTOR_PATTERNS: tuple[str, ...] = (
    r"\blocal privilege escalation\b",
    r"\blocal attacker\b",
    r"\blocal user\b",
    r"\be?bpf\b",
    r"\blinux kernel\b",
    r"\bkernel\b",
    r"\bsandbox escape\b",
)


def compute_cvss_v3_base_score(vector: str) -> float | None:
    """Compute the FIRST.org CVSS v3.0/v3.1 base score from a vector string."""
    cleaned = vector.strip()
    if not cleaned.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None
    metrics: dict[str, str] = {}
    for part in cleaned.split("/")[1:]:
        if ":" in part:
            k, v = part.split(":", 1)
            metrics[k] = v

    av_map = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
    ac_map = {"L": 0.77, "H": 0.44}
    ui_map = {"N": 0.85, "R": 0.62}
    cia_map = {"N": 0.0, "L": 0.22, "H": 0.56}
    scope = metrics.get("S")
    if scope not in ("U", "C"):
        return None
    pr_map = (
        {"N": 0.85, "L": 0.68, "H": 0.50}
        if scope == "C"
        else {"N": 0.85, "L": 0.62, "H": 0.27}
    )

    try:
        av = av_map[metrics["AV"]]
        ac = ac_map[metrics["AC"]]
        pr = pr_map[metrics["PR"]]
        ui = ui_map[metrics["UI"]]
        c = cia_map[metrics["C"]]
        i = cia_map[metrics["I"]]
        a = cia_map[metrics["A"]]
    except KeyError:
        return None

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if iss <= 0:
        return 0.0
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    if impact <= 0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui
    raw = impact + exploitability if scope == "U" else 1.08 * (impact + exploitability)
    capped = min(raw, 10.0)
    return math.ceil(capped * 10.0) / 10.0


def score_to_severity(score: float | None) -> Literal["critical", "high", "moderate", "low", "unknown"]:
    """Map a numeric CVSS score to a normalized severity label."""
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "moderate"
    return "low"


def extract_osv_severity(vuln: dict[str, Any]) -> tuple[Literal["critical", "high", "moderate", "low", "unknown"], float | None]:
    """Extract normalized severity and CVSS score from an OSV vulnerability object."""
    best_score: float | None = None
    for entry in vuln.get("severity") or []:
        if not isinstance(entry, dict):
            continue
        raw_score = str(entry.get("score") or "").strip()
        if not raw_score:
            continue
        computed = compute_cvss_v3_base_score(raw_score)
        if computed is None:
            try:
                computed = float(raw_score)
            except ValueError:
                computed = None
        if computed is not None and (best_score is None or computed > best_score):
            best_score = computed

    if best_score is not None:
        return score_to_severity(best_score), best_score

    db_spec = vuln.get("database_specific") or {}
    if isinstance(db_spec, dict):
        raw_label = str(db_spec.get("severity") or "").strip().upper()
        if raw_label == "CRITICAL":
            return "critical", None
        if raw_label == "HIGH":
            return "high", None
        if raw_label in ("MODERATE", "MEDIUM"):
            return "moderate", None
        if raw_label == "LOW":
            return "low", None

    return "unknown", None


def extract_osv_attack_vector(vuln: dict[str, Any]) -> AttackVector:
    """Extract the highest-reachability CVSS attack vector from an OSV vulnerability object."""
    rank = {"network": 4, "adjacent": 3, "local": 2, "physical": 1, "unknown": 0}
    av_codes: dict[str, AttackVector] = {
        "N": "network",
        "A": "adjacent",
        "L": "local",
        "P": "physical",
    }
    best: AttackVector = "unknown"
    for entry in vuln.get("severity") or []:
        if not isinstance(entry, dict):
            continue
        raw = str(entry.get("score") or "").strip()
        m = re.search(r"/AV:([NALP])(?:/|$)", raw)
        if m:
            candidate = av_codes[m.group(1)]
            if rank[candidate] > rank[best]:
                best = candidate
    return best


def infer_kev_attack_vector(entry: dict[str, Any]) -> AttackVector:
    """Heuristically classify a CISA KEV entry's attack vector when no CVSS vector is available."""
    text = " ".join(
        str(entry.get(k) or "")
        for k in ("vendorProject", "product", "vulnerabilityName", "shortDescription")
    ).lower()
    if any(re.search(pat, text) for pat in _REMOTE_VECTOR_PATTERNS):
        return "network"
    if any(re.search(pat, text) for pat in _LOCAL_VECTOR_PATTERNS):
        return "local"
    return "unknown"


def assess_homelab_risk(
    *,
    global_severity: Literal["critical", "high", "moderate", "low", "unknown"],
    in_cisa_kev: bool,
    attack_vector: AttackVector,
    exposure: ExposureTier,
    component_name: str,
) -> tuple[HomelabRisk, str]:
    """Compute SSVC-style homelab criticality from global severity, attack vector, and exposure."""
    global_tag = "CISA KEV" if in_cisa_kev else global_severity.upper()

    if attack_vector in ("local", "physical"):
        if exposure == "internet_exposed":
            return (
                "moderate",
                f"Local-only exploit vector on exposed component '{component_name}' "
                "(requires prior compromise to chain); patch on next maintenance window.",
            )
        return (
            "low",
            f"Local-only vulnerability ({global_tag}) on private single-owner homelab "
            "without untrusted local users; routine weekly rolling upgrades are sufficient.",
        )

    is_severe_global = in_cisa_kev or global_severity == "critical"
    is_high_global = global_severity == "high"

    if exposure == "internet_exposed":
        if is_severe_global:
            return (
                "critical",
                f"Network-reachable {global_tag} vulnerability on internet-exposed entry point "
                f"'{component_name}' — immediate patching recommended.",
            )
        if is_high_global:
            return (
                "high",
                f"Network-reachable HIGH vulnerability on internet-exposed entry point "
                f"'{component_name}' — prioritize patching.",
            )
        return (
            "moderate",
            f"Lower-severity vulnerability on internet-exposed component '{component_name}'.",
        )

    if exposure == "lan_core_infra":
        if is_severe_global:
            return (
                "critical",
                f"Network-reachable {global_tag} vulnerability on core cluster infrastructure "
                f"'{component_name}' — high cluster blast radius.",
            )
        if is_high_global:
            return (
                "high",
                f"Network-reachable HIGH vulnerability on core cluster infrastructure "
                f"'{component_name}'.",
            )
        return (
            "low",
            f"Lower-severity vulnerability on LAN-only core infrastructure '{component_name}'.",
        )

    # lan_internal
    if is_severe_global:
        return (
            "high",
            f"Global {global_tag} vulnerability downgraded to HIGH for homelab because "
            f"'{component_name}' is LAN-only (not internet-exposed).",
        )
    if is_high_global:
        return (
            "moderate",
            f"Global HIGH vulnerability downgraded to MODERATE for homelab because "
            f"'{component_name}' is LAN-only.",
        )
    return (
        "low",
        f"Low-risk LAN-only vulnerability on '{component_name}'.",
    )


def _apply_exposure_overrides(
    name: str,
    default_exposure: ExposureTier,
    *,
    internet_exposed_overrides: list[str],
    lan_only_overrides: list[str],
) -> ExposureTier:
    lowered = name.lower()
    if any(tok in lowered for tok in lan_only_overrides):
        return "lan_internal"
    if any(tok in lowered for tok in internet_exposed_overrides):
        return "internet_exposed"
    return default_exposure


def extract_osv_fixed_version(vuln: dict[str, Any], package_name: str | None) -> str | None:
    """Return the first fixed version string from OSV ``affected[].ranges``."""
    for aff in vuln.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package") or {}
        if package_name and isinstance(pkg, dict) and pkg.get("name") and pkg.get("name") != package_name:
            continue
        for rng in aff.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for evt in rng.get("events") or []:
                if isinstance(evt, dict) and evt.get("fixed"):
                    return str(evt["fixed"])
    return None


def load_seen_cves(path: Path) -> dict[str, str]:
    """Load previously alerted CVE IDs from ``path`` (returns empty dict if missing)."""
    resolved = path.expanduser()
    if not resolved.exists():
        return {}
    try:
        data = json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    seen = data.get("seen") if isinstance(data, dict) else None
    if not isinstance(seen, dict):
        return {}
    return {str(k): str(v) for k, v in seen.items()}


def save_seen_cves(path: Path, seen: dict[str, str]) -> None:
    """Atomically persist seen CVE IDs to ``path``."""
    resolved = path.expanduser()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps({"seen": dict(sorted(seen.items()))}, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        dir=str(resolved.parent),
        prefix=f".{resolved.name}.",
        suffix=".tmp",
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
        os.replace(tmp_name, resolved)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


class OsvClient:
    """Read-only client for Google's free OSV.dev vulnerability batch API."""

    def __init__(
        self,
        *,
        session: requests.Session | None = None,
        timeout: int = 15,
    ) -> None:
        self._session = session or requests.Session()
        self._timeout = timeout
        self._vuln_cache: dict[str, dict[str, Any]] = {}

    def query_batch(
        self,
        components: list[DiscoveredComponent],
    ) -> dict[int, list[dict[str, Any]]]:
        """Batch-query OSV.dev for components with exact ``(ecosystem, package, version)``."""
        indexed_queries: list[tuple[int, dict[str, Any]]] = []
        for idx, comp in enumerate(components):
            if comp.osv_ecosystem and comp.osv_package and comp.version:
                indexed_queries.append(
                    (
                        idx,
                        {
                            "version": comp.version,
                            "package": {
                                "name": comp.osv_package,
                                "ecosystem": comp.osv_ecosystem,
                            },
                        },
                    )
                )
        if not indexed_queries:
            return {}

        resp = self._session.post(
            _OSV_QUERYBATCH_URL,
            json={"queries": [q for _, q in indexed_queries]},
            timeout=self._timeout,
        )
        resp.raise_for_status()
        payload = resp.json()
        raw_results = payload.get("results") if isinstance(payload, dict) else None
        if not isinstance(raw_results, list):
            return {}

        vuln_ids_needed: set[str] = set()
        stubs_by_comp: dict[int, list[str]] = {}
        for (comp_idx, _), res in zip(indexed_queries, raw_results, strict=False):
            if not isinstance(res, dict):
                continue
            ids = [
                str(v["id"])
                for v in (res.get("vulns") or [])
                if isinstance(v, dict) and v.get("id")
            ]
            if ids:
                stubs_by_comp[comp_idx] = ids
                vuln_ids_needed.update(ids)

        for vid in sorted(vuln_ids_needed):
            self.fetch_vuln(vid)

        return {
            comp_idx: [self._vuln_cache[vid] for vid in ids if vid in self._vuln_cache]
            for comp_idx, ids in stubs_by_comp.items()
        }

    def fetch_vuln(self, vuln_id: str) -> dict[str, Any] | None:
        """Fetch and cache a single OSV/CVE vulnerability record by ID (best-effort)."""
        if vuln_id in self._vuln_cache:
            return self._vuln_cache[vuln_id]
        try:
            vresp = self._session.get(f"{_OSV_VULN_BASE_URL}/{vuln_id}", timeout=self._timeout)
            if vresp.status_code == 200:
                data = vresp.json()
                if isinstance(data, dict):
                    self._vuln_cache[vuln_id] = data
                    return data
        except (requests.RequestException, ValueError):
            return None
        return None


class CisaKevClient:
    """Read-only client for CISA's Known Exploited Vulnerabilities (KEV) catalog."""

    def __init__(
        self,
        *,
        session: requests.Session | None = None,
        timeout: int = 20,
    ) -> None:
        self._session = session or requests.Session()
        self._timeout = timeout

    def fetch_catalog(self) -> list[dict[str, Any]]:
        """Download and return the list of CISA KEV vulnerability entries."""
        resp = self._session.get(_CISA_KEV_URL, timeout=self._timeout)
        resp.raise_for_status()
        data = resp.json()
        vulns = data.get("vulnerabilities") if isinstance(data, dict) else None
        return [v for v in vulns if isinstance(v, dict)] if isinstance(vulns, list) else []


def render_cve_ai_prompt(report: CveAuditReport) -> str:
    """Build a sanitized, copy-paste-ready AI emergency remediation prompt for matched CVEs."""
    if not report.cve_findings:
        return ""

    lines = [
        "My homelab security watchdog (Proxmox VE + Ceph + LXC + Linux VMs + K3s) detected the following vulnerabilities ranked by HOMELAB criticality:",
        "",
    ]
    for item in report.cve_findings:
        kev_tag = " [CISA KEV - ACTIVELY EXPLOITED]" if item.in_cisa_kev else ""
        score_str = f" (CVSS {item.cvss_score:.1f})" if item.cvss_score is not None else ""
        ver_note = (
            f"installed=`{item.installed_version}`"
            + (f" -> fixed=`{item.fixed_version}`" if item.fixed_version else "")
            if item.installed_version
            else "floating tag / product match"
        )
        lines.append(
            f"- **{item.cve_id}** [HOMELAB {item.homelab_risk.upper()} | "
            f"Global: {item.severity.upper()}{score_str}{kev_tag} | "
            f"vector={item.attack_vector}, exposure={item.exposure}] "
            f"on `{item.component}` ({item.layer}, {ver_note}): {item.summary}"
        )
        if item.homelab_risk_reason:
            lines.append(f"  Homelab risk assessment: {item.homelab_risk_reason}")
        if item.reference_url:
            lines.append(f"  Advisory: {item.reference_url}")
        lines.append(f"  Suggested action: {item.remediation_hint}")

    lines.extend(
        [
            "",
            "Please help me triage and remediate these vulnerabilities safely:",
            "1. Confirm whether each CVE truly impacts my homelab configuration (or if a mitigation/exposure check applies).",
            "2. Prioritize remediation order starting with any internet-exposed or CISA KEV services.",
            "3. Give me exact verification checks and step-by-step remediation commands.",
        ]
    )
    return "\n".join(lines)


class CveWatchdogAuditor:
    """Discovers live homelab SBOM and polls OSV.dev + CISA KEV with homelab-aware SSVC risk scoring."""

    def __init__(
        self,
        *,
        read_client: ReadOnlyProxmoxClient | None = None,
        k3s_client: K3sClient | None = None,
        osv_client: OsvClient | None = None,
        kev_client: CisaKevClient | None = None,
        seen_cves_file: Path | None = None,
        internet_exposed_overrides: list[str] | None = None,
        lan_only_overrides: list[str] | None = None,
        now_fn: Any = None,
    ) -> None:
        self._read_client = read_client
        self._k3s = k3s_client
        self._osv = osv_client or OsvClient()
        self._kev = kev_client or CisaKevClient()
        self._seen_file = seen_cves_file
        self._internet_exposed = [s.strip().lower() for s in (internet_exposed_overrides or []) if s.strip()]
        self._lan_only = [s.strip().lower() for s in (lan_only_overrides or []) if s.strip()]
        self._now_fn = now_fn or (lambda: datetime.now(UTC))

    def _discover_exposed_k8s_selectors(self) -> list[tuple[str, dict[str, str]]]:
        """Discover (namespace, label_selector) pairs backed by a LoadBalancer Service or Ingress."""
        if self._k3s is None:
            return []
        ingress_services: set[tuple[str, str]] = set()
        try:
            ingresses = self._k3s.get_json(["ingresses", "-A"])
            for item in ingresses.get("items") or []:
                if not isinstance(item, dict):
                    continue
                ns = str((item.get("metadata") or {}).get("namespace") or "")
                spec = item.get("spec") or {}
                default_svc = ((spec.get("defaultBackend") or {}).get("service") or {}).get("name")
                if ns and default_svc:
                    ingress_services.add((ns, str(default_svc)))
                for rule in spec.get("rules") or []:
                    if not isinstance(rule, dict):
                        continue
                    for path in ((rule.get("http") or {}).get("paths") or []):
                        if not isinstance(path, dict):
                            continue
                        svc_name = ((path.get("backend") or {}).get("service") or {}).get("name")
                        if ns and svc_name:
                            ingress_services.add((ns, str(svc_name)))
        except K3sClientError:
            pass

        selectors: list[tuple[str, dict[str, str]]] = []
        try:
            services = self._k3s.get_json(["services", "-A"])
            for item in services.get("items") or []:
                if not isinstance(item, dict):
                    continue
                meta = item.get("metadata") or {}
                ns = str(meta.get("namespace") or "")
                name = str(meta.get("name") or "")
                spec = item.get("spec") or {}
                svc_type = str(spec.get("type") or "")
                selector = spec.get("selector") or {}
                if not isinstance(selector, dict) or not selector:
                    continue
                if svc_type == "LoadBalancer" or (ns, name) in ingress_services:
                    selectors.append((ns, {str(k): str(v) for k, v in selector.items()}))
        except K3sClientError:
            pass
        return selectors

    def collect_components(self) -> tuple[list[DiscoveredComponent], list[str]]:
        """Dynamically build the homelab software bill of materials (read-only)."""
        components: list[DiscoveredComponent] = []
        warnings: list[str] = []
        seen_keys: set[tuple[str, str | None, str | None]] = set()

        def add_comp(comp: DiscoveredComponent) -> None:
            comp.exposure = _apply_exposure_overrides(
                comp.name,
                comp.exposure,
                internet_exposed_overrides=self._internet_exposed,
                lan_only_overrides=self._lan_only,
            )
            key = (comp.name, comp.osv_package, comp.version)
            if key not in seen_keys:
                seen_keys.add(key)
                components.append(comp)

        if self._read_client is not None:
            try:
                discovery = self._read_client.discover_cluster()
            except ProxmoxClientError as exc:
                warnings.append(f"Proxmox discovery unavailable: {exc}")
            else:
                pve_ver = next((n.pve_version for n in discovery.nodes if n.pve_version), None)
                add_comp(
                    DiscoveredComponent(
                        name="proxmox-ve",
                        layer="pve",
                        exposure="lan_core_infra",
                        version=pve_ver,
                        kev_keywords=["proxmox", "qemu", "kvm"],
                        remediation_hint="Run 'cluster-upgrader upgrade-cluster --no-dry-run'.",
                    )
                )
                add_comp(
                    DiscoveredComponent(
                        name="debian-linux-hosts",
                        layer="pve",
                        exposure="lan_core_infra",
                        kev_keywords=["linux kernel", "openssh", "openssl"],
                        remediation_hint=(
                            "Verify whether your running kernel/package is already patched in "
                            "Debian/Proxmox repos; if a fix is available and urgent, run "
                            "'upgrade-cluster --no-dry-run' / 'upgrade-vms --no-dry-run', "
                            "otherwise let the next scheduled weekly upgrade apply it."
                        ),
                    )
                )
                for guest in discovery.guests:
                    if guest.is_template or guest.status != GuestStatus.RUNNING:
                        continue
                    gname_lower = guest.name.lower()
                    for needle, comp_name, kw, default_exp, hint in _GUEST_NAME_KEV_HINTS:
                        if needle in gname_lower:
                            add_comp(
                                DiscoveredComponent(
                                    name=comp_name,
                                    layer="lxc" if guest.guest_type.value == "lxc" else "vm",
                                    exposure=default_exp,
                                    kev_keywords=kw,
                                    remediation_hint=hint,
                                )
                            )

        if self._k3s is not None:
            try:
                k3s_nodes = self._k3s.list_nodes()
            except K3sClientError as exc:
                warnings.append(f"K3s discovery unavailable: {exc}")
            else:
                raw_ver = next((n.kubelet_version for n in k3s_nodes if n.kubelet_version), None)
                if raw_ver:
                    try:
                        norm = normalize_k3s_version(raw_ver)
                        maj, min_, pat, _ = parse_k3s_version(norm)
                        add_comp(
                            DiscoveredComponent(
                                name="k3s",
                                layer="k3s",
                                exposure="lan_core_infra",
                                version=norm,
                                osv_ecosystem="Go",
                                osv_package="github.com/k3s-io/k3s",
                                kev_keywords=["k3s"],
                                remediation_hint="Run 'cluster-upgrader upgrade-k3s --no-dry-run'.",
                            )
                        )
                        add_comp(
                            DiscoveredComponent(
                                name="kubernetes",
                                layer="k3s",
                                exposure="lan_core_infra",
                                version=f"{maj}.{min_}.{pat}",
                                osv_ecosystem="Go",
                                osv_package="k8s.io/kubernetes",
                                kev_keywords=["kubernetes"],
                                remediation_hint="Run 'cluster-upgrader upgrade-k3s --no-dry-run'.",
                            )
                        )
                    except Exception:
                        pass

                exposed_selectors = self._discover_exposed_k8s_selectors()
                try:
                    workloads = self._k3s.get_json(["deployments,daemonsets,statefulsets", "-A"])
                except K3sClientError as exc:
                    warnings.append(f"K8s workload discovery unavailable: {exc}")
                else:
                    for item in workloads.get("items") or []:
                        if not isinstance(item, dict):
                            continue
                        meta = item.get("metadata") or {}
                        ns = str(meta.get("namespace", ""))
                        if ns == "kube-system":
                            continue
                        wname = str(meta.get("name", ""))
                        tmpl = (item.get("spec") or {}).get("template") or {}
                        pod_labels = (tmpl.get("metadata") or {}).get("labels") or {}
                        if not isinstance(pod_labels, dict):
                            pod_labels = {}
                        is_k8s_exposed = any(
                            svc_ns == ns
                            and all(pod_labels.get(k) == v for k, v in sel.items())
                            for svc_ns, sel in exposed_selectors
                        )
                        pod_spec = tmpl.get("spec") or {}
                        for container in pod_spec.get("containers") or []:
                            if not isinstance(container, dict):
                                continue
                            image = str(container.get("image") or "").strip()
                            if not image:
                                continue
                            ref = parse_image_ref(image)
                            parsed_sv = parse_semver_tag(ref.tag)
                            exact_ver = (
                                f"{parsed_sv.major}.{parsed_sv.minor}.{parsed_sv.patch}"
                                if parsed_sv is not None and parsed_sv.precision == 3
                                else None
                            )
                            repo_lower = ref.repository.lower()
                            for substr, eco, pkg, kw, default_exp in _KNOWN_IMAGE_MAPPINGS:
                                if substr in repo_lower:
                                    # Go module versions in OSV use 'v' prefix for tagged Go modules
                                    osv_ver = (
                                        (f"v{exact_ver}" if eco == "Go" else exact_ver)
                                        if exact_ver is not None
                                        else None
                                    )
                                    exposure: ExposureTier = (
                                        "internet_exposed" if is_k8s_exposed else default_exp
                                    )
                                    add_comp(
                                        DiscoveredComponent(
                                            name=f"{ns}/{wname}",
                                            layer="k8s_workload",
                                            exposure=exposure,
                                            version=osv_ver,
                                            osv_ecosystem=eco if osv_ver else None,
                                            osv_package=pkg if osv_ver else None,
                                            kev_keywords=list(kw),
                                            remediation_hint=(
                                                f"Update Kubernetes workload '{ns}/{wname}' "
                                                f"({image}) after checking release notes."
                                            ),
                                        )
                                    )
                                    break

        return components, warnings

    def audit(
        self,
        *,
        min_severity: HomelabRisk = "critical",
        kev_window_days: int = 30,
        record_seen: bool = False,
        include_seen: bool = False,
    ) -> CveAuditReport:
        """Poll OSV.dev and CISA KEV, score homelab criticality, and apply deduplication."""
        now = self._now_fn()
        components, warnings = self.collect_components()
        min_rank = _SEVERITY_RANK[min_severity]

        # 1. Fetch CISA KEV catalog (for both cross-tagging OSV matches and recent zero-day matching)
        all_kev_cves: set[str] = set()
        recent_kevs: list[dict[str, Any]] = []
        kev_cutoff = (now - timedelta(days=kev_window_days)).date()
        try:
            catalog = self._kev.fetch_catalog()
            for entry in catalog:
                cve_id = str(entry.get("cveID") or "").strip().upper()
                if not cve_id:
                    continue
                all_kev_cves.add(cve_id)
                raw_added = str(entry.get("dateAdded") or "").strip()
                try:
                    added_date = datetime.strptime(raw_added, "%Y-%m-%d").date()
                except ValueError:
                    continue
                if added_date >= kev_cutoff:
                    recent_kevs.append(entry)
        except (requests.RequestException, ValueError) as exc:
            warnings.append(f"CISA KEV feed unavailable: {exc}")

        raw_findings: list[CveFinding] = []
        seen_finding_keys: set[tuple[str, str]] = set()
        downgraded_count = 0

        # 2. Query OSV.dev batch for exact pinned versions
        try:
            osv_matches = self._osv.query_batch(components)
        except (requests.RequestException, ValueError) as exc:
            warnings.append(f"OSV.dev API unavailable: {exc}")
            osv_matches = {}

        for comp_idx, vulns in osv_matches.items():
            comp = components[comp_idx]
            for vuln in vulns:
                advisory_id = str(vuln.get("id") or "")
                aliases = [str(a) for a in (vuln.get("aliases") or []) if isinstance(a, str)]
                cve_id = next((a for a in aliases if a.upper().startswith("CVE-")), advisory_id)
                severity, score = extract_osv_severity(vuln)
                attack_vector = extract_osv_attack_vector(vuln)
                in_kev = cve_id.upper() in all_kev_cves

                # Only consider High/Critical/KEV globally (ignore global Moderate/Low noise)
                if not in_kev and _SEVERITY_RANK[severity] < _SEVERITY_RANK["high"]:
                    continue

                dedup_key = (cve_id.upper(), comp.name)
                if dedup_key in seen_finding_keys:
                    continue
                seen_finding_keys.add(dedup_key)

                effective_global = (
                    ("high" if attack_vector == "local" else "critical")
                    if (in_kev and severity == "unknown")
                    else severity
                )
                homelab_risk, risk_reason = assess_homelab_risk(
                    global_severity=effective_global,
                    in_cisa_kev=in_kev,
                    attack_vector=attack_vector,
                    exposure=comp.exposure,
                    component_name=comp.name,
                )
                if _SEVERITY_RANK[homelab_risk] < min_rank:
                    downgraded_count += 1
                    continue

                refs = [
                    str(r.get("url"))
                    for r in (vuln.get("references") or [])
                    if isinstance(r, dict) and r.get("url")
                ]
                summary = str(vuln.get("summary") or vuln.get("details") or "Vulnerability reported in OSV.").strip()
                if len(summary) > 220:
                    summary = summary[:217].rstrip() + "..."

                raw_findings.append(
                    CveFinding(
                        cve_id=cve_id,
                        advisory_id=advisory_id,
                        source="osv",
                        severity=effective_global,
                        cvss_score=score,
                        in_cisa_kev=in_kev,
                        attack_vector=attack_vector,
                        exposure=comp.exposure,
                        homelab_risk=homelab_risk,
                        homelab_risk_reason=risk_reason,
                        component=comp.name,
                        layer=comp.layer,
                        installed_version=comp.version,
                        fixed_version=extract_osv_fixed_version(vuln, comp.osv_package),
                        summary=summary,
                        reference_url=refs[0] if refs else f"https://osv.dev/vulnerability/{advisory_id}",
                        remediation_hint=comp.remediation_hint,
                    )
                )

        # 3. Match recent CISA KEV zero-days against discovered product keywords
        fetch_osv_vuln = getattr(self._osv, "fetch_vuln", None)
        for entry in recent_kevs:
            cve_id = str(entry.get("cveID") or "").strip().upper()
            haystack = " ".join(
                str(entry.get(k) or "")
                for k in ("vendorProject", "product", "vulnerabilityName", "shortDescription")
            ).lower()
            for comp in components:
                if not comp.kev_keywords:
                    continue
                matched_kw = any(
                    re.search(rf"\b{re.escape(kw.lower())}\b", haystack)
                    for kw in comp.kev_keywords
                )
                if not matched_kw:
                    continue
                dedup_key = (cve_id, comp.name)
                if dedup_key in seen_finding_keys:
                    continue
                seen_finding_keys.add(dedup_key)

                # Enrich KEV entry with OSV CVSS/vector when available; fall back to KEV text heuristics
                osv_record = fetch_osv_vuln(cve_id) if callable(fetch_osv_vuln) else None
                kev_score: float | None = None
                kev_global_sev: Literal["critical", "high", "moderate", "low", "unknown"] = "unknown"
                attack_vector: AttackVector = "unknown"
                if isinstance(osv_record, dict):
                    kev_global_sev, kev_score = extract_osv_severity(osv_record)
                    attack_vector = extract_osv_attack_vector(osv_record)
                if attack_vector == "unknown":
                    attack_vector = infer_kev_attack_vector(entry)
                if kev_global_sev == "unknown":
                    kev_global_sev = "high" if attack_vector == "local" else "critical"

                homelab_risk, risk_reason = assess_homelab_risk(
                    global_severity=kev_global_sev,
                    in_cisa_kev=True,
                    attack_vector=attack_vector,
                    exposure=comp.exposure,
                    component_name=comp.name,
                )
                if _SEVERITY_RANK[homelab_risk] < min_rank:
                    downgraded_count += 1
                    continue

                desc = str(
                    entry.get("vulnerabilityName")
                    or entry.get("shortDescription")
                    or "Listed in CISA Known Exploited Vulnerabilities catalog."
                ).strip()
                raw_findings.append(
                    CveFinding(
                        cve_id=cve_id,
                        advisory_id=cve_id,
                        source="cisa_kev",
                        severity=kev_global_sev,
                        cvss_score=kev_score,
                        in_cisa_kev=True,
                        attack_vector=attack_vector,
                        exposure=comp.exposure,
                        homelab_risk=homelab_risk,
                        homelab_risk_reason=risk_reason,
                        component=comp.name,
                        layer=comp.layer,
                        installed_version=comp.version,
                        fixed_version=None,
                        summary=f"{desc} (added to CISA KEV {entry.get('dateAdded', 'recently')})",
                        reference_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                        remediation_hint=comp.remediation_hint,
                    )
                )

        # 4. Deduplicate against seen_cves.json
        seen_map = load_seen_cves(self._seen_file) if self._seen_file is not None else {}
        final_findings: list[CveFinding] = []
        new_count = 0
        already_seen_count = 0

        for finding in sorted(
            raw_findings,
            key=lambda f: (
                -_SEVERITY_RANK[f.homelab_risk],
                not f.in_cisa_kev,
                -_SEVERITY_RANK[f.severity],
                -(f.cvss_score or 0.0),
                f.cve_id,
                f.component,
            ),
        ):
            is_new = finding.cve_id.upper() not in seen_map
            finding.is_new = is_new
            if is_new:
                new_count += 1
                final_findings.append(finding)
            else:
                already_seen_count += 1
                if include_seen:
                    final_findings.append(finding)

        if record_seen and self._seen_file is not None and new_count > 0:
            stamp = now.isoformat().replace("+00:00", "Z")
            for finding in final_findings:
                if finding.is_new:
                    seen_map[finding.cve_id.upper()] = stamp
            save_seen_cves(self._seen_file, seen_map)

        kev_count = sum(1 for f in final_findings if f.in_cisa_kev)
        report = CveAuditReport(
            timestamp=now,
            min_severity=min_severity,
            kev_window_days=kev_window_days,
            components_scanned=len(components),
            components=components,
            cve_findings=final_findings,
            new_count=new_count,
            already_seen_count=already_seen_count,
            downgraded_count=downgraded_count,
            kev_match_count=kev_count,
            feed_warnings=warnings,
        )
        report.ai_remediation_prompt = render_cve_ai_prompt(report)
        return report

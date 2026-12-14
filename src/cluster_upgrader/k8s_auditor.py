"""Read-only Kubernetes/K3s update auditor and deterministic AI upgrade prompt generator."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

import requests

from cluster_upgrader.k3s_client import K3sClient
from cluster_upgrader.k3s_upgrader import (
    K3sUpgradeError,
    k3s_channel_for_version,
    normalize_k3s_version,
    parse_k3s_version,
    resolve_latest_k3s_patch_version,
)
from cluster_upgrader.models import (
    K3sVersionAudit,
    K8sAuditReport,
    K8sWorkloadImageAudit,
)

_SEMVER_TAG_RE = re.compile(r"^(v?)(\d+)\.(\d+)(?:\.(\d+))?$")
_WWW_AUTH_PARAM_RE = re.compile(r'([a-zA-Z0-9_-]+)="([^"]*)"')
_SHA256_RE = re.compile(r"(sha256:[0-9a-f]{64})")
_MANIFEST_ACCEPT = ", ".join(
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
)

_INFRA_NAMESPACES = frozenset(
    {
        "metallb-system",
        "cert-manager",
        "ingress-nginx",
        "traefik",
        "longhorn-system",
        "rook-ceph",
        "kube-system",
        "cilium",
        "calico-system",
        "kube-flannel",
    }
)
_INFRA_KEYWORDS = (
    "csi",
    "metallb",
    "cert-manager",
    "ingress",
    "provisioner",
    "external-dns",
    "sealed-secrets",
)

ChannelResolver = Callable[[str], str]


@dataclass(frozen=True)
class ParsedImageRef:
    """Normalized OCI container image reference."""

    raw: str
    registry: str
    repository: str
    tag: str
    pinned_digest: str | None = None
    is_docker_hub_library: bool = False


@dataclass(frozen=True)
class ParsedSemverTag:
    """Parsed clean numeric semantic version tag (excluding pre-releases)."""

    raw: str
    has_v_prefix: bool
    major: int
    minor: int
    patch: int
    precision: int  # 2 for "1.8", 3 for "v0.15.3"

    @property
    def version_tuple(self) -> tuple[int, int, int]:
        return (self.major, self.minor, self.patch)


def parse_image_ref(image: str) -> ParsedImageRef:
    """Parse any Docker/OCI image reference into registry, repository, and tag."""
    cleaned = image.strip()
    pinned_digest: str | None = None
    if "@" in cleaned:
        cleaned, pinned_digest = cleaned.split("@", 1)

    # Split tag from path (ignore colons inside a registry host:port)
    last_slash = cleaned.rfind("/")
    last_colon = cleaned.rfind(":")
    if last_colon > last_slash:
        name_part = cleaned[:last_colon]
        tag = cleaned[last_colon + 1 :]
    else:
        name_part = cleaned
        tag = "latest"

    segments = name_part.split("/")
    if len(segments) == 1:
        return ParsedImageRef(
            raw=image,
            registry="registry-1.docker.io",
            repository=f"library/{segments[0]}",
            tag=tag,
            pinned_digest=pinned_digest,
            is_docker_hub_library=True,
        )

    first = segments[0]
    if "." in first or ":" in first or first == "localhost":
        registry = "registry-1.docker.io" if first in ("docker.io", "index.docker.io") else first
        repository = "/".join(segments[1:])
        is_library = registry == "registry-1.docker.io" and "/" not in repository
        if is_library:
            repository = f"library/{repository}"
        return ParsedImageRef(
            raw=image,
            registry=registry,
            repository=repository,
            tag=tag,
            pinned_digest=pinned_digest,
            is_docker_hub_library=is_library,
        )

    return ParsedImageRef(
        raw=image,
        registry="registry-1.docker.io",
        repository=name_part,
        tag=tag,
        pinned_digest=pinned_digest,
        is_docker_hub_library=False,
    )


def parse_semver_tag(tag: str) -> ParsedSemverTag | None:
    """Parse a clean stable semver tag (e.g. ``v0.15.3``, ``1.8``); return ``None`` for floating/pre-release."""
    match = _SEMVER_TAG_RE.match(tag.strip())
    if not match:
        return None
    has_v = bool(match.group(1))
    major = int(match.group(2))
    minor = int(match.group(3))
    patch_raw = match.group(4)
    precision = 3 if patch_raw is not None else 2
    patch = int(patch_raw) if patch_raw is not None else 0
    return ParsedSemverTag(
        raw=tag.strip(),
        has_v_prefix=has_v,
        major=major,
        minor=minor,
        patch=patch,
        precision=precision,
    )


def classify_semver_update(
    current: ParsedSemverTag,
    available_tags: list[str],
) -> tuple[
    Literal["up_to_date", "patch", "minor", "major"],
    str | None,
    str | None,
]:
    """Compare ``current`` against ``available_tags`` and return ``(status, latest, same_major_latest)``."""
    candidates: list[ParsedSemverTag] = []
    for raw_tag in available_tags:
        parsed = parse_semver_tag(raw_tag)
        if parsed is None:
            continue
        # Preserve v-prefix convention if mixed tags exist
        if parsed.has_v_prefix != current.has_v_prefix and len(available_tags) > 1:
            continue
        candidates.append(parsed)

    if not candidates:
        return ("up_to_date", None, None)

    latest = max(candidates, key=lambda item: item.version_tuple)
    same_major = [c for c in candidates if c.major == current.major]
    same_major_best = max(same_major, key=lambda item: item.version_tuple) if same_major else None

    # For 2-part branch pins like "1.8", treat 1.8.x patches as part of the current branch
    effective_latest = latest
    if current.precision == 2 and latest.major == current.major and latest.minor == current.minor:
        return (
            "up_to_date",
            latest.raw,
            same_major_best.raw if same_major_best else None,
        )

    if effective_latest.version_tuple <= current.version_tuple:
        return (
            "up_to_date",
            effective_latest.raw,
            same_major_best.raw if same_major_best else None,
        )

    if effective_latest.major > current.major:
        status: Literal["patch", "minor", "major"] = "major"
    elif effective_latest.minor > current.minor:
        status = "minor"
    else:
        status = "patch"

    return (
        status,
        effective_latest.raw,
        same_major_best.raw if same_major_best else None,
    )


def extract_sha256_digest(image_id: str | None) -> str | None:
    """Extract a ``sha256:...`` digest from a Kubernetes pod ``imageID`` string."""
    if not image_id:
        return None
    match = _SHA256_RE.search(image_id)
    return match.group(1) if match else None


class OciRegistryClient:
    """Read-only OCI / Docker Registry v2 client with anonymous Bearer auth and caching."""

    def __init__(
        self,
        *,
        session: requests.Session | None = None,
        timeout: int = 12,
    ) -> None:
        self._session = session or requests.Session()
        self._timeout = timeout
        self._token_cache: dict[tuple[str, str], str] = {}
        self._digest_cache: dict[tuple[str, str, str, str], set[str] | None] = {}
        self._tags_cache: dict[tuple[str, str], list[str] | None] = {}

    def _fetch_bearer_token(self, www_authenticate: str) -> str | None:
        if not www_authenticate.lower().startswith("bearer "):
            return None
        params = dict(_WWW_AUTH_PARAM_RE.findall(www_authenticate))
        realm = params.pop("realm", None)
        if not realm:
            return None
        try:
            resp = self._session.get(realm, params=params, timeout=self._timeout)
        except requests.RequestException:
            return None
        if resp.status_code != 200:
            return None
        try:
            data = resp.json()
        except ValueError:
            return None
        token = data.get("token") or data.get("access_token")
        return str(token) if isinstance(token, str) and token else None

    def _oci_request(
        self,
        method: str,
        registry: str,
        repository: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> requests.Response | None:
        url = f"https://{registry}{path}"
        req_headers = dict(headers or {})
        cache_key = (registry, repository)
        if cache_key in self._token_cache:
            req_headers["Authorization"] = f"Bearer {self._token_cache[cache_key]}"

        try:
            resp = self._session.request(method, url, headers=req_headers, timeout=self._timeout)
        except requests.RequestException:
            return None

        if resp.status_code == 401:
            www_auth = resp.headers.get("WWW-Authenticate", "")
            token = self._fetch_bearer_token(www_auth)
            if not token:
                return resp
            self._token_cache[cache_key] = token
            req_headers["Authorization"] = f"Bearer {token}"
            try:
                resp = self._session.request(
                    method, url, headers=req_headers, timeout=self._timeout
                )
            except requests.RequestException:
                return None

        return resp

    def get_remote_digests(
        self,
        ref: ParsedImageRef,
        *,
        architecture: str = "amd64",
    ) -> set[str] | None:
        """Return matching remote manifest digests (top-level + platform-specific child)."""
        cache_key = (ref.registry, ref.repository, ref.tag, architecture)
        if cache_key in self._digest_cache:
            return self._digest_cache[cache_key]

        path = f"/v2/{ref.repository}/manifests/{ref.tag}"
        headers = {"Accept": _MANIFEST_ACCEPT}
        head_resp = self._oci_request("HEAD", ref.registry, ref.repository, path, headers=headers)
        if head_resp is None or head_resp.status_code != 200:
            self._digest_cache[cache_key] = None
            return None

        digests: set[str] = set()
        top_digest = head_resp.headers.get("Docker-Content-Digest", "").strip()
        if top_digest:
            digests.add(top_digest)

        # Fetch manifest index when content-type is a multi-arch list to also match platform digest
        content_type = head_resp.headers.get("Content-Type", "").lower()
        if "index" in content_type or "manifest.list" in content_type or not digests:
            get_resp = self._oci_request("GET", ref.registry, ref.repository, path, headers=headers)
            if get_resp is not None and get_resp.status_code == 200:
                get_digest = get_resp.headers.get("Docker-Content-Digest", "").strip()
                if get_digest:
                    digests.add(get_digest)
                try:
                    payload = get_resp.json()
                except ValueError:
                    payload = {}
                manifests = payload.get("manifests") if isinstance(payload, dict) else None
                if isinstance(manifests, list):
                    for entry in manifests:
                        if not isinstance(entry, dict):
                            continue
                        platform = entry.get("platform") or {}
                        if (
                            isinstance(platform, dict)
                            and str(platform.get("os", "")).lower() == "linux"
                            and str(platform.get("architecture", "")).lower() == architecture
                        ):
                            child_digest = str(entry.get("digest", "")).strip()
                            if child_digest:
                                digests.add(child_digest)

        result = digests or None
        self._digest_cache[cache_key] = result
        return result

    def list_tags(self, ref: ParsedImageRef) -> list[str] | None:
        """Fetch recent tags for ``ref`` using registry-native fast APIs or OCI v2."""
        cache_key = (ref.registry, ref.repository)
        if cache_key in self._tags_cache:
            return self._tags_cache[cache_key]

        tags: list[str] | None = None

        # Quay.io active-tags API (fast, newest-first, unauthenticated for public repos)
        if ref.registry == "quay.io":
            try:
                resp = self._session.get(
                    f"https://quay.io/api/v1/repository/{ref.repository}/tag/",
                    params={"onlyActiveTags": "true", "limit": 100},
                    timeout=self._timeout,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    raw_tags = data.get("tags") if isinstance(data, dict) else None
                    if isinstance(raw_tags, list):
                        tags = [str(t["name"]) for t in raw_tags if isinstance(t, dict) and t.get("name")]
            except (requests.RequestException, ValueError):
                tags = None

        # Docker Hub v2 tags API (fast, newest-first)
        elif ref.registry == "registry-1.docker.io":
            try:
                resp = self._session.get(
                    f"https://hub.docker.com/v2/repositories/{ref.repository}/tags",
                    params={"page_size": 100},
                    timeout=self._timeout,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    results = data.get("results") if isinstance(data, dict) else None
                    if isinstance(results, list):
                        tags = [str(t["name"]) for t in results if isinstance(t, dict) and t.get("name")]
            except (requests.RequestException, ValueError):
                tags = None

        # Generic OCI v2 /tags/list (registry.k8s.io, ghcr.io, or fallback)
        if tags is None:
            resp = self._oci_request(
                "GET",
                ref.registry,
                ref.repository,
                f"/v2/{ref.repository}/tags/list?n=500",
            )
            if resp is not None and resp.status_code == 200:
                try:
                    data = resp.json()
                    raw_list = data.get("tags") if isinstance(data, dict) else None
                    if isinstance(raw_list, list):
                        tags = [str(t) for t in raw_list if isinstance(t, str)]
                except ValueError:
                    tags = None

        self._tags_cache[cache_key] = tags
        return tags


def render_ai_upgrade_prompt(report: K8sAuditReport) -> str:
    """Build a sanitized, copy-paste-ready AI prompt guiding manual K8s/K3s upgrades."""
    has_k3s_updates = bool(
        report.k3s and (report.k3s.patch_update_available or report.k3s.minor_update_available)
    )
    outdated_workloads = [
        w
        for w in report.workloads
        if w.update_status in ("patch", "minor", "major", "digest_update")
    ]
    if not has_k3s_updates and not outdated_workloads:
        return "All audited K3s and Kubernetes components are up to date; no manual upgrade prompt needed."

    lines: list[str] = []
    if report.k3s:
        csi_versions = sorted(
            {
                f"{w.workload_name} ({w.tag})"
                for w in report.workloads
                if "csi" in w.image.lower() or "csi" in w.workload_name.lower()
            }
        )
        csi_note = f", storage CSI: {', '.join(csi_versions)}" if csi_versions else ""
        lines.append(
            f"I run a {report.k3s.node_count}-node K3s cluster ({report.k3s.architecture}) "
            f"currently on `{report.k3s.current_version}`{csi_note}."
        )
    else:
        lines.append("I run a K3s Kubernetes cluster with the following pending updates:")

    lines.append("")
    lines.append("The following Kubernetes components have updates available:")

    if report.k3s and has_k3s_updates:
        lines.append("")
        lines.append("### 1. K3s Cluster Version")
        if report.k3s.patch_update_available and report.k3s.latest_patch_version:
            lines.append(
                f"- K3s patch release ({report.k3s.current_channel}): "
                f"`{report.k3s.current_version}` -> `{report.k3s.latest_patch_version}` "
                "(can be applied automatically via `cluster-upgrader upgrade-k3s`)"
            )
        if report.k3s.minor_update_available:
            target_minor = report.k3s.next_minor_version or report.k3s.stable_version
            lines.append(
                f"- K3s next minor release: `{report.k3s.current_version}` -> `{target_minor}` "
                "(requires manual release-note review before `--allow-minor-jump`)"
            )

    infra_updates = [w for w in outdated_workloads if w.tier == "infrastructure"]
    if infra_updates:
        lines.append("")
        lines.append("### 2. Core Cluster Infrastructure Add-Ons")
        for item in infra_updates:
            mgmt = f"Helm release `{item.helm_release}`" if item.install_method == "helm" and item.helm_release else item.install_method
            if item.update_status == "digest_update":
                change = f"`{item.image}` (newer upstream image digest available)"
            else:
                same_maj = (
                    f"; same-major latest: `{item.same_major_latest_tag}`"
                    if item.update_status == "major" and item.same_major_latest_tag
                    else ""
                )
                change = f"`{item.image}` -> `{item.latest_tag}` ({item.update_status}{same_maj})"
            lines.append(
                f"- `{item.namespace}/{item.workload_name}` ({item.workload_kind}, {mgmt}): {change}"
            )

    app_updates = [w for w in outdated_workloads if w.tier == "application"]
    if app_updates:
        lines.append("")
        lines.append("### 3. Application Workloads")
        for item in app_updates:
            mgmt = f"Helm release `{item.helm_release}`" if item.install_method == "helm" and item.helm_release else item.install_method
            pull_note = f", pullPolicy={item.image_pull_policy}" if item.image_pull_policy else ""
            if item.update_status == "digest_update":
                change = f"`{item.image}` (newer upstream image digest available)"
            else:
                same_maj = (
                    f"; same-major latest: `{item.same_major_latest_tag}`"
                    if item.update_status == "major" and item.same_major_latest_tag
                    else ""
                )
                change = f"`{item.image}` -> `{item.latest_tag}` ({item.update_status}{same_maj})"
            lines.append(
                f"- `{item.namespace}/{item.workload_name}` ({item.workload_kind}, {mgmt}{pull_note}): {change}"
            )

    lines.extend(
        [
            "",
            "Please help me plan and execute these updates safely:",
            "1. Check upstream release notes for breaking changes, deprecated Kubernetes APIs, or CRD migrations (especially for infrastructure add-ons and major version jumps).",
            "2. Recommend the safest upgrade order and tell me which major bumps (if any) should stay pinned.",
            "3. Provide exact backup commands, step-by-step `kubectl` / `helm` upgrade commands, and post-upgrade verification checks.",
        ]
    )
    return "\n".join(lines)


class K8sClusterAuditor:
    """Strictly read-only auditor for K3s versions and in-cluster container workloads."""

    def __init__(
        self,
        *,
        k3s_client: K3sClient,
        registry_client: OciRegistryClient | None = None,
        channel_resolver: ChannelResolver | None = None,
    ) -> None:
        self._k3s = k3s_client
        self._registry = registry_client or OciRegistryClient()
        self._resolve_channel = channel_resolver or resolve_latest_k3s_patch_version

    def _audit_k3s_version(self) -> K3sVersionAudit | None:
        nodes = self._k3s.list_nodes()
        if not nodes:
            return None
        versions = [n.kubelet_version for n in nodes if n.kubelet_version]
        if not versions:
            return None
        current_norm = normalize_k3s_version(versions[0])
        major, minor, _, _ = parse_k3s_version(current_norm)
        current_channel = k3s_channel_for_version(current_norm)
        next_minor_channel = f"v{major}.{minor + 1}"
        arch = next((n.architecture for n in nodes if n.architecture), None) or "amd64"

        latest_patch: str | None = None
        patch_available = False
        try:
            latest_patch = self._resolve_channel(current_channel)
            patch_available = parse_k3s_version(latest_patch) > parse_k3s_version(current_norm)
        except K3sUpgradeError:
            latest_patch = None

        next_minor_version: str | None = None
        try:
            next_minor_version = self._resolve_channel(next_minor_channel)
        except K3sUpgradeError:
            next_minor_version = None

        stable_version: str | None = None
        try:
            stable_version = self._resolve_channel("stable")
        except K3sUpgradeError:
            stable_version = None

        minor_available = False
        if next_minor_version and parse_k3s_version(next_minor_version)[:2] > (major, minor):
            minor_available = True
        elif stable_version and parse_k3s_version(stable_version)[:2] > (major, minor):
            minor_available = True

        return K3sVersionAudit(
            current_version=current_norm,
            current_channel=current_channel,
            latest_patch_version=latest_patch,
            patch_update_available=patch_available,
            next_minor_channel=next_minor_channel,
            next_minor_version=next_minor_version,
            stable_version=stable_version,
            minor_update_available=minor_available,
            node_count=len(nodes),
            architecture=arch,
        )

    def _collect_pod_digests(self) -> dict[tuple[str, str], str]:
        """Map ``(namespace, image)`` to a running pod's ``sha256:...`` digest."""
        payload = self._k3s.get_json(["pods", "-A"])
        digests: dict[tuple[str, str], str] = {}
        for pod in payload.get("items") or []:
            if not isinstance(pod, dict):
                continue
            ns = str((pod.get("metadata") or {}).get("namespace", ""))
            status = pod.get("status") or {}
            spec_containers = {
                str(c.get("name", "")): str(c.get("image", ""))
                for c in (pod.get("spec") or {}).get("containers") or []
                if isinstance(c, dict)
            }
            for cstat in status.get("containerStatuses") or []:
                if not isinstance(cstat, dict):
                    continue
                cname = str(cstat.get("name", ""))
                image = spec_containers.get(cname) or str(cstat.get("image", ""))
                digest = extract_sha256_digest(str(cstat.get("imageID", "")))
                if ns and image and digest:
                    digests.setdefault((ns, image), digest)
        return digests

    def _collect_helm_namespaces(self) -> dict[str, list[str]]:
        """Map namespace -> list of Helm release names using read-only Helm secret metadata."""
        try:
            payload = self._k3s.get_json(["secrets", "-A", "-l", "owner=helm"])
        except Exception:
            return {}
        releases_by_ns: dict[str, set[str]] = {}
        for secret in payload.get("items") or []:
            if not isinstance(secret, dict):
                continue
            meta = secret.get("metadata") or {}
            ns = str(meta.get("namespace", ""))
            labels = meta.get("labels") or {}
            rel = str(labels.get("name", "")).strip()
            if ns and rel:
                releases_by_ns.setdefault(ns, set()).add(rel)
        return {ns: sorted(rels) for ns, rels in releases_by_ns.items()}

    @staticmethod
    def _classify_tier(namespace: str, workload_name: str, image: str) -> Literal["infrastructure", "application"]:
        ns_lower = namespace.lower()
        if ns_lower in _INFRA_NAMESPACES:
            return "infrastructure"
        combined = f"{workload_name} {image}".lower()
        if any(keyword in combined for keyword in _INFRA_KEYWORDS):
            return "infrastructure"
        return "application"

    def audit(
        self,
        *,
        include_kube_system: bool = False,
        skip_namespaces: list[str] | None = None,
    ) -> K8sAuditReport:
        """Run a full read-only K3s + workload image update audit and build an AI prompt."""
        k3s_audit = self._audit_k3s_version()
        arch = k3s_audit.architecture if k3s_audit else "amd64"

        excluded_ns = {ns.strip().lower() for ns in (skip_namespaces or []) if ns.strip()}
        if not include_kube_system:
            excluded_ns.add("kube-system")

        pod_digests = self._collect_pod_digests()
        helm_by_ns = self._collect_helm_namespaces()
        workloads_payload = self._k3s.get_json(["deployments,daemonsets,statefulsets", "-A"])

        audited: list[K8sWorkloadImageAudit] = []
        seen_keys: set[tuple[str, str, str, str]] = set()

        for item in workloads_payload.get("items") or []:
            if not isinstance(item, dict):
                continue
            kind = str(item.get("kind", "Workload"))
            meta = item.get("metadata") or {}
            ns = str(meta.get("namespace", "default"))
            if ns.lower() in excluded_ns:
                continue
            wname = str(meta.get("name", ""))
            labels = meta.get("labels") or {}
            annotations = meta.get("annotations") or {}

            managed_by = str(labels.get("app.kubernetes.io/managed-by", "")).lower()
            helm_release = (
                str(annotations.get("meta.helm.sh/release-name") or "").strip()
                or str(labels.get("app.kubernetes.io/instance") or "").strip()
                or None
            )
            if managed_by == "helm":
                install_method: Literal["helm", "manifest"] = "helm"
            elif ns in helm_by_ns and any(rel in wname for rel in helm_by_ns[ns]):
                install_method = "helm"
                helm_release = next(rel for rel in helm_by_ns[ns] if rel in wname)
            else:
                install_method = "manifest"
                helm_release = None

            pod_spec = ((item.get("spec") or {}).get("template") or {}).get("spec") or {}
            for container in pod_spec.get("containers") or []:
                if not isinstance(container, dict):
                    continue
                cname = str(container.get("name", ""))
                image = str(container.get("image", "")).strip()
                if not image:
                    continue
                dedup_key = (ns, kind, wname, image)
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)

                pull_policy = str(container.get("imagePullPolicy") or "") or None
                ref = parse_image_ref(image)
                tier = self._classify_tier(ns, wname, image)
                running_digest = pod_digests.get((ns, image))
                parsed_semver = parse_semver_tag(ref.tag)

                if parsed_semver is not None:
                    tags = self._registry.list_tags(ref)
                    if tags is None:
                        audited.append(
                            K8sWorkloadImageAudit(
                                namespace=ns,
                                workload_kind=kind,
                                workload_name=wname,
                                container_name=cname,
                                tier=tier,
                                install_method=install_method,
                                helm_release=helm_release,
                                image=image,
                                image_pull_policy=pull_policy,
                                tag=ref.tag,
                                tag_kind="semver",
                                update_status="unchecked",
                                running_digest=running_digest,
                                note="Could not list upstream registry tags (local, private, or rate-limited).",
                            )
                        )
                    else:
                        status, latest_tag, same_major_tag = classify_semver_update(
                            parsed_semver, tags
                        )
                        note = (
                            "Major version jump; review breaking changes before upgrading."
                            if status == "major"
                            else None
                        )
                        audited.append(
                            K8sWorkloadImageAudit(
                                namespace=ns,
                                workload_kind=kind,
                                workload_name=wname,
                                container_name=cname,
                                tier=tier,
                                install_method=install_method,
                                helm_release=helm_release,
                                image=image,
                                image_pull_policy=pull_policy,
                                tag=ref.tag,
                                tag_kind="semver",
                                update_status=status,
                                latest_tag=latest_tag,
                                same_major_latest_tag=same_major_tag,
                                running_digest=running_digest,
                                note=note,
                            )
                        )
                else:
                    remote_digests = self._registry.get_remote_digests(ref, architecture=arch)
                    if remote_digests is None or not running_digest:
                        reason = (
                            "Local or private image (not found on public registry)."
                            if remote_digests is None
                            else "Running pod digest unavailable."
                        )
                        audited.append(
                            K8sWorkloadImageAudit(
                                namespace=ns,
                                workload_kind=kind,
                                workload_name=wname,
                                container_name=cname,
                                tier=tier,
                                install_method=install_method,
                                helm_release=helm_release,
                                image=image,
                                image_pull_policy=pull_policy,
                                tag=ref.tag,
                                tag_kind="floating",
                                update_status="unchecked",
                                running_digest=running_digest,
                                note=reason,
                            )
                        )
                    else:
                        is_current = running_digest in remote_digests
                        audited.append(
                            K8sWorkloadImageAudit(
                                namespace=ns,
                                workload_kind=kind,
                                workload_name=wname,
                                container_name=cname,
                                tier=tier,
                                install_method=install_method,
                                helm_release=helm_release,
                                image=image,
                                image_pull_policy=pull_policy,
                                tag=ref.tag,
                                tag_kind="floating",
                                update_status="up_to_date" if is_current else "digest_update",
                                running_digest=running_digest,
                                remote_digest=sorted(remote_digests)[0],
                            )
                        )

        audited.sort(key=lambda w: (0 if w.tier == "infrastructure" else 1, w.namespace, w.workload_name, w.image))

        workload_updates = sum(
            1 for w in audited if w.update_status in ("patch", "minor", "major", "digest_update")
        )
        k3s_updates = int(bool(k3s_audit and k3s_audit.patch_update_available)) + int(
            bool(k3s_audit and k3s_audit.minor_update_available)
        )
        total_updates = workload_updates + k3s_updates
        unchecked_count = sum(1 for w in audited if w.update_status == "unchecked")

        report = K8sAuditReport(
            k3s=k3s_audit,
            workloads=audited,
            updates_available=total_updates > 0,
            update_count=total_updates,
            unchecked_count=unchecked_count,
        )
        report.ai_upgrade_prompt = render_ai_upgrade_prompt(report)
        return report

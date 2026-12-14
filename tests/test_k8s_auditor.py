"""Unit tests for read-only Kubernetes update auditing, OCI checks, and AI prompt generation."""

from __future__ import annotations

import json
from typing import Any

from cluster_upgrader.k3s_client import K3sClient
from cluster_upgrader.k8s_auditor import (
    K8sClusterAuditor,
    OciRegistryClient,
    ParsedImageRef,
    classify_semver_update,
    extract_sha256_digest,
    parse_image_ref,
    parse_semver_tag,
)
from cluster_upgrader.models import CommandResult


class _FakeOciRegistry(OciRegistryClient):
    """In-memory OCI registry test double for deterministic K8sClusterAuditor tests."""

    def __init__(
        self,
        *,
        tags_by_repo: dict[tuple[str, str], list[str] | None],
        digests_by_ref: dict[tuple[str, str, str], set[str] | None],
    ) -> None:
        super().__init__()
        self._fake_tags = tags_by_repo
        self._fake_digests = digests_by_ref

    def list_tags(self, ref: ParsedImageRef) -> list[str] | None:
        return self._fake_tags.get((ref.registry, ref.repository))

    def get_remote_digests(
        self,
        ref: ParsedImageRef,
        *,
        architecture: str = "amd64",
    ) -> set[str] | None:
        return self._fake_digests.get((ref.registry, ref.repository, ref.tag))


class _FakeAuditKubectlRunner:
    """Fake kubectl runner returning nodes, workloads, pods, and Helm secrets."""

    def __init__(self) -> None:
        self.commands: list[list[str]] = []

    def __call__(self, command: list[str], timeout: int) -> CommandResult:
        self.commands.append(list(command))
        joined = " ".join(command)

        if "get nodes" in joined:
            payload = {
                "items": [
                    {
                        "metadata": {"name": "k8s-node-1", "labels": {"node-role.kubernetes.io/control-plane": "true"}},
                        "spec": {},
                        "status": {
                            "conditions": [{"type": "Ready", "status": "True"}],
                            "addresses": [{"type": "InternalIP", "address": "198.51.100.41"}],
                            "nodeInfo": {"kubeletVersion": "v1.36.7+k3s1", "architecture": "amd64"},
                        },
                    },
                    {
                        "metadata": {"name": "k8s-node-2", "labels": {}},
                        "spec": {},
                        "status": {
                            "conditions": [{"type": "Ready", "status": "True"}],
                            "addresses": [{"type": "InternalIP", "address": "198.51.100.42"}],
                            "nodeInfo": {"kubeletVersion": "v1.36.7+k3s1", "architecture": "amd64"},
                        },
                    },
                ]
            }
            return CommandResult(command=command, returncode=0, stdout=json.dumps(payload))

        if "get deployments,daemonsets,statefulsets" in joined:
            payload = {
                "items": [
                    {
                        "kind": "Deployment",
                        "metadata": {"namespace": "kube-system", "name": "coredns"},
                        "spec": {
                            "template": {
                                "spec": {
                                    "containers": [
                                        {"name": "coredns", "image": "rancher/mirrored-coredns-coredns:1.15.0"}
                                    ]
                                }
                            }
                        },
                    },
                    {
                        "kind": "Deployment",
                        "metadata": {"namespace": "metallb-system", "name": "controller"},
                        "spec": {
                            "template": {
                                "spec": {
                                    "containers": [
                                        {"name": "controller", "image": "quay.io/metallb/controller:v0.15.3"}
                                    ]
                                }
                            }
                        },
                    },
                    {
                        "kind": "DaemonSet",
                        "metadata": {
                            "namespace": "default",
                            "name": "ceph-csi-rbd-nodeplugin",
                            "labels": {"app.kubernetes.io/managed-by": "Helm", "app.kubernetes.io/instance": "ceph-csi-rbd"},
                        },
                        "spec": {
                            "template": {
                                "spec": {
                                    "containers": [
                                        {"name": "csi-rbdplugin", "image": "quay.io/cephcsi/cephcsi:v3.17.0"}
                                    ]
                                }
                            }
                        },
                    },
                    {
                        "kind": "Deployment",
                        "metadata": {"namespace": "energy-stack", "name": "home-assistant"},
                        "spec": {
                            "template": {
                                "spec": {
                                    "containers": [
                                        {
                                            "name": "home-assistant",
                                            "image": "ghcr.io/home-assistant/home-assistant:stable",
                                            "imagePullPolicy": "Always",
                                        }
                                    ]
                                }
                            }
                        },
                    },
                    {
                        "kind": "Deployment",
                        "metadata": {"namespace": "energy-stack", "name": "grafana"},
                        "spec": {
                            "template": {
                                "spec": {
                                    "containers": [
                                        {"name": "grafana", "image": "grafana/grafana:latest"}
                                    ]
                                }
                            }
                        },
                    },
                    {
                        "kind": "Deployment",
                        "metadata": {"namespace": "energy-stack", "name": "influxdb"},
                        "spec": {
                            "template": {
                                "spec": {
                                    "containers": [
                                        {"name": "influxdb", "image": "influxdb:1.8"}
                                    ]
                                }
                            }
                        },
                    },
                    {
                        "kind": "Deployment",
                        "metadata": {"namespace": "energy-stack", "name": "waterheater-optimizer"},
                        "spec": {
                            "template": {
                                "spec": {
                                    "containers": [
                                        {"name": "optimizer", "image": "water-heater-optimizer:latest"}
                                    ]
                                }
                            }
                        },
                    },
                ]
            }
            return CommandResult(command=command, returncode=0, stdout=json.dumps(payload))

        if "get pods" in joined:
            ha_old = "sha256:" + "a" * 64
            grafana_cur = "sha256:" + "b" * 64
            payload = {
                "items": [
                    {
                        "metadata": {"namespace": "energy-stack", "name": "home-assistant-abc"},
                        "spec": {
                            "containers": [
                                {"name": "home-assistant", "image": "ghcr.io/home-assistant/home-assistant:stable"}
                            ]
                        },
                        "status": {
                            "containerStatuses": [
                                {
                                    "name": "home-assistant",
                                    "image": "ghcr.io/home-assistant/home-assistant:stable",
                                    "imageID": f"ghcr.io/home-assistant/home-assistant@{ha_old}",
                                }
                            ]
                        },
                    },
                    {
                        "metadata": {"namespace": "energy-stack", "name": "grafana-xyz"},
                        "spec": {
                            "containers": [{"name": "grafana", "image": "grafana/grafana:latest"}]
                        },
                        "status": {
                            "containerStatuses": [
                                {
                                    "name": "grafana",
                                    "image": "grafana/grafana:latest",
                                    "imageID": f"docker.io/grafana/grafana@{grafana_cur}",
                                }
                            ]
                        },
                    },
                ]
            }
            return CommandResult(command=command, returncode=0, stdout=json.dumps(payload))

        if "get secrets" in joined:
            payload = {
                "items": [
                    {
                        "metadata": {
                            "namespace": "default",
                            "name": "sh.helm.release.v1.ceph-csi-rbd.v1",
                            "labels": {"owner": "helm", "name": "ceph-csi-rbd"},
                        }
                    }
                ]
            }
            return CommandResult(command=command, returncode=0, stdout=json.dumps(payload))

        return CommandResult(command=command, returncode=1, stderr=f"Unexpected kubectl: {joined}")


def test_parse_image_ref_and_semver_classification() -> None:
    r1 = parse_image_ref("quay.io/metallb/controller:v0.15.3")
    assert (r1.registry, r1.repository, r1.tag) == ("quay.io", "metallb/controller", "v0.15.3")

    r2 = parse_image_ref("influxdb:1.8")
    assert (r2.registry, r2.repository, r2.tag) == ("registry-1.docker.io", "library/influxdb", "1.8")

    r3 = parse_image_ref("grafana/grafana:latest")
    assert (r3.registry, r3.repository, r3.tag) == ("registry-1.docker.io", "grafana/grafana", "latest")

    r4 = parse_image_ref("alpine/git")
    assert (r4.registry, r4.repository, r4.tag) == ("registry-1.docker.io", "alpine/git", "latest")

    assert parse_semver_tag("latest") is None
    assert parse_semver_tag("v0.16.0-rc1") is None

    # Patch, minor, major classification (ignoring pre-releases)
    cur = parse_semver_tag("v0.15.3")
    assert cur is not None
    status, latest, same_maj = classify_semver_update(
        cur, ["v0.15.3", "v0.15.4", "v0.16.2", "v0.17.0-rc1"]
    )
    assert status == "minor"
    assert latest == "v0.16.2"
    assert same_maj == "v0.16.2"

    # Major jump flagged cleanly for influxdb:1.8
    cur_influx = parse_semver_tag("1.8")
    assert cur_influx is not None
    status_inf, latest_inf, same_maj_inf = classify_semver_update(
        cur_influx, ["1.8.10", "2.7.11", "2.8.0-beta1"]
    )
    assert status_inf == "major"
    assert latest_inf == "2.7.11"
    assert same_maj_inf == "1.8.10"

    assert extract_sha256_digest(f"ghcr.io/x/y@sha256:{'c' * 64}") == f"sha256:{'c' * 64}"


def test_oci_registry_client_matches_multiarch_platform_child_digest() -> None:
    index_digest = "sha256:" + "1" * 64
    amd64_digest = "sha256:" + "2" * 64

    class _FakeResp:
        def __init__(self, status_code: int, headers: dict[str, str], body: dict[str, Any] | None = None) -> None:
            self.status_code = status_code
            self.headers = headers
            self._body = body or {}

        def json(self) -> dict[str, Any]:
            return self._body

    class _FakeSession:
        def request(self, method: str, url: str, headers: dict[str, str] | None = None, timeout: int = 12) -> _FakeResp:
            if method == "HEAD":
                return _FakeResp(
                    200,
                    {
                        "Content-Type": "application/vnd.oci.image.index.v1+json",
                        "Docker-Content-Digest": index_digest,
                    },
                )
            return _FakeResp(
                200,
                {"Docker-Content-Digest": index_digest},
                {
                    "manifests": [
                        {"digest": amd64_digest, "platform": {"os": "linux", "architecture": "amd64"}},
                        {"digest": "sha256:" + "3" * 64, "platform": {"os": "linux", "architecture": "arm64"}},
                    ]
                },
            )

    client = OciRegistryClient(session=_FakeSession())  # type: ignore[arg-type]
    digests = client.get_remote_digests(parse_image_ref("grafana/grafana:latest"), architecture="amd64")
    assert digests == {index_digest, amd64_digest}


def test_k8s_auditor_end_to_end_and_prompt_generation() -> None:
    kubectl_runner = _FakeAuditKubectlRunner()
    registry = _FakeOciRegistry(
        tags_by_repo={
            ("quay.io", "metallb/controller"): ["v0.15.3", "v0.16.2", "v0.17.0-rc1"],
            ("quay.io", "cephcsi/cephcsi"): ["v3.17.0"],
            ("registry-1.docker.io", "library/influxdb"): ["1.8.10", "2.7.11"],
        },
        digests_by_ref={
            ("ghcr.io", "home-assistant/home-assistant", "stable"): {"sha256:" + "f" * 64},  # newer!
            ("registry-1.docker.io", "grafana/grafana", "latest"): {"sha256:" + "b" * 64},  # matches running!
            ("registry-1.docker.io", "library/water-heater-optimizer", "latest"): None,  # local-only
        },
    )

    def fake_channel_resolver(channel: str) -> str:
        if channel == "v1.36":
            return "v1.36.7+k3s1"
        if channel == "v1.37":
            return "v1.37.1+k3s1"
        return "v1.37.1+k3s1"

    auditor = K8sClusterAuditor(
        k3s_client=K3sClient(runner=kubectl_runner, sleep_fn=lambda _: None),
        registry_client=registry,
        channel_resolver=fake_channel_resolver,
    )

    report = auditor.audit()

    # kube-system excluded by default
    assert all(w.namespace != "kube-system" for w in report.workloads)
    assert report.k3s is not None
    assert report.k3s.patch_update_available is False
    assert report.k3s.minor_update_available is True
    assert report.k3s.next_minor_version == "v1.37.1+k3s1"

    by_name = {w.workload_name: w for w in report.workloads}
    assert by_name["controller"].update_status == "minor"
    assert by_name["controller"].latest_tag == "v0.16.2"
    assert by_name["controller"].tier == "infrastructure"
    assert by_name["controller"].install_method == "manifest"

    assert by_name["ceph-csi-rbd-nodeplugin"].update_status == "up_to_date"
    assert by_name["ceph-csi-rbd-nodeplugin"].install_method == "helm"

    assert by_name["home-assistant"].update_status == "digest_update"
    assert by_name["grafana"].update_status == "up_to_date"
    assert by_name["influxdb"].update_status == "major"
    assert by_name["influxdb"].same_major_latest_tag == "1.8.10"
    assert by_name["waterheater-optimizer"].update_status == "unchecked"

    assert report.updates_available is True
    # 1 (K3s minor) + 3 workloads (metallb, home-assistant, influxdb) = 4
    assert report.update_count == 4
    assert report.unchecked_count == 1

    # Generated AI prompt includes exact versions & install methods, and zero IPs
    prompt = report.ai_upgrade_prompt
    assert "v1.36.7+k3s1" in prompt
    assert "v1.37.1+k3s1" in prompt
    assert "metallb-system/controller" in prompt
    assert "v0.16.2" in prompt
    assert "energy-stack/home-assistant" in prompt
    assert "same-major latest: `1.8.10`" in prompt
    assert "198.51.100" not in prompt

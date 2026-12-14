"""Unit tests for the K3s kubectl client (drain, readiness polling, uncordon)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cluster_upgrader.config import K3sSettings
from cluster_upgrader.k3s_client import K3sClient, K3sClientError
from cluster_upgrader.models import CommandResult, K3sNodeInfo
from tests.conftest import FakeK3sRunner


def test_list_nodes_and_case_insensitive_matching() -> None:
    runner = FakeK3sRunner(node_names=["k8s-node-1", "k8s-node-2", "k8s-node-3"])
    client = K3sClient(settings=K3sSettings(), runner=runner, sleep_fn=lambda _: None)

    nodes = client.list_nodes()
    assert [n.name for n in nodes] == ["k8s-node-1", "k8s-node-2", "k8s-node-3"]
    assert all(n.ready for n in nodes)

    # Matches real Pelto cluster mixed casing (K8s-node-1, k8s-node-2, K8s-node-3)
    assert K3sClient.match_guest_to_k3s_node("K8s-node-1", nodes) == nodes[0]
    assert K3sClient.match_guest_to_k3s_node("k8s-node-2", nodes) == nodes[1]
    assert K3sClient.match_guest_to_k3s_node("K8s-node-3", nodes) == nodes[2]
    assert K3sClient.match_guest_to_k3s_node("K8s-node-1.pelto.lan", nodes) == nodes[0]
    assert K3sClient.match_guest_to_k3s_node("haos17-3", nodes) is None


def test_drain_and_uncordon_exact_flags_and_dry_run() -> None:
    runner = FakeK3sRunner()
    settings = K3sSettings(kubeconfig=Path("/etc/k3s/kubeconfig.yaml"), drain_timeout_seconds=300)
    client = K3sClient(settings=settings, runner=runner, sleep_fn=lambda _: None)

    # Dry-run must NOT execute kubectl
    dry_drain = client.drain_node("k8s-node-1", dry_run=True)
    assert dry_drain.dry_run is True
    assert dry_drain.command == [
        "kubectl",
        "--kubeconfig",
        "/etc/k3s/kubeconfig.yaml",
        "drain",
        "k8s-node-1",
        "--ignore-daemonsets",
        "--delete-emptydir-data",
        "--timeout=300s",
    ]
    assert runner.commands == []

    # Live drain executes exact Invariant 6 flags
    live_drain = client.drain_node("k8s-node-1", dry_run=False)
    assert live_drain.returncode == 0
    assert runner.nodes["k8s-node-1"]["spec"]["unschedulable"] is True
    assert runner.commands[-1] == dry_drain.command

    # Live uncordon restores schedulability
    live_uncordon = client.uncordon_node("k8s-node-1", dry_run=False)
    assert live_uncordon.returncode == 0
    assert runner.nodes["k8s-node-1"]["spec"]["unschedulable"] is False
    assert runner.commands[-1] == [
        "kubectl",
        "--kubeconfig",
        "/etc/k3s/kubeconfig.yaml",
        "uncordon",
        "k8s-node-1",
    ]


def test_drain_failure_raises_k3s_client_error() -> None:
    runner = FakeK3sRunner(fail_drain=True)
    client = K3sClient(runner=runner, sleep_fn=lambda _: None)

    with pytest.raises(K3sClientError, match="kubectl drain"):
        client.drain_node("k8s-node-1", dry_run=False)


def test_wait_node_ready_polls_until_ready() -> None:
    attempts = {"count": 0}

    def flaky_runner(cmd: list[str], timeout: int) -> CommandResult:
        attempts["count"] += 1
        ready_status = "True" if attempts["count"] >= 3 else "False"
        payload = {
            "metadata": {"name": "k8s-node-1", "labels": {}},
            "spec": {"unschedulable": True},
            "status": {"conditions": [{"type": "Ready", "status": ready_status}]},
        }
        return CommandResult(command=cmd, returncode=0, stdout=json.dumps(payload))

    clock = {"now": 0.0}

    def fake_monotonic() -> float:
        return clock["now"]

    def fake_sleep(seconds: float) -> None:
        clock["now"] += seconds

    client = K3sClient(
        runner=flaky_runner,
        sleep_fn=fake_sleep,
        monotonic_fn=fake_monotonic,
    )
    info = client.wait_node_ready("k8s-node-1", timeout_seconds=30, poll_interval=5.0)
    assert isinstance(info, K3sNodeInfo)
    assert info.ready is True
    assert attempts["count"] == 3


def test_wait_node_ready_times_out() -> None:
    def not_ready_runner(cmd: list[str], timeout: int) -> CommandResult:
        payload = {
            "metadata": {"name": "k8s-node-1", "labels": {}},
            "spec": {},
            "status": {"conditions": [{"type": "Ready", "status": "False"}]},
        }
        return CommandResult(command=cmd, returncode=0, stdout=json.dumps(payload))

    clock = {"now": 0.0}
    client = K3sClient(
        runner=not_ready_runner,
        sleep_fn=lambda s: clock.__setitem__("now", clock["now"] + s),
        monotonic_fn=lambda: clock["now"],
    )

    with pytest.raises(K3sClientError, match="Timed out"):
        client.wait_node_ready("k8s-node-1", timeout_seconds=10, poll_interval=5.0)


def test_wait_node_ready_waits_for_expected_boot_id_after_fast_reboot() -> None:
    attempts = {"count": 0}

    def stale_then_new_boot_runner(cmd: list[str], timeout: int) -> CommandResult:
        attempts["count"] += 1
        # First 2 polls still show stale pre-reboot Ready=True with old bootID
        boot_id = "boot-new-uuid" if attempts["count"] >= 3 else "boot-old-uuid"
        payload = {
            "metadata": {"name": "k8s-node-2", "labels": {}},
            "spec": {"unschedulable": True},
            "status": {
                "conditions": [{"type": "Ready", "status": "True"}],
                "nodeInfo": {"bootID": boot_id},
            },
        }
        return CommandResult(command=cmd, returncode=0, stdout=json.dumps(payload))

    clock = {"now": 0.0}
    client = K3sClient(
        runner=stale_then_new_boot_runner,
        sleep_fn=lambda s: clock.__setitem__("now", clock["now"] + s),
        monotonic_fn=lambda: clock["now"],
    )
    info = client.wait_node_ready(
        "k8s-node-2",
        expected_boot_id="boot-new-uuid",
        timeout_seconds=30,
        poll_interval=5.0,
    )
    assert info.ready is True
    assert info.boot_id == "boot-new-uuid"
    assert attempts["count"] == 3


def test_wait_node_ready_waits_for_expected_kubelet_version() -> None:
    attempts = {"count": 0}

    def version_transition_runner(cmd: list[str], timeout: int) -> CommandResult:
        attempts["count"] += 1
        version = "v1.36.5+k3s1" if attempts["count"] >= 3 else "v1.36.4+k3s1"
        payload = {
            "metadata": {"name": "k8s-node-1", "labels": {}},
            "spec": {"unschedulable": True},
            "status": {
                "conditions": [{"type": "Ready", "status": "True"}],
                "nodeInfo": {"kubeletVersion": version},
            },
        }
        return CommandResult(command=cmd, returncode=0, stdout=json.dumps(payload))

    clock = {"now": 0.0}
    client = K3sClient(
        runner=version_transition_runner,
        sleep_fn=lambda s: clock.__setitem__("now", clock["now"] + s),
        monotonic_fn=lambda: clock["now"],
    )
    info = client.wait_node_ready(
        "k8s-node-1",
        expected_version="v1.36.5+k3s1",
        timeout_seconds=30,
        poll_interval=5.0,
    )
    assert info.ready is True
    assert info.kubelet_version == "v1.36.5+k3s1"
    assert attempts["count"] == 3

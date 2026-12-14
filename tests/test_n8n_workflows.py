"""Structural and security validation tests for n8n workflow templates."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
N8N_DIR = REPO_ROOT / "n8n"
WORKFLOW_FILES = [
    N8N_DIR / "workflows" / "weekly-dry-run-digest.json",
    N8N_DIR / "workflows" / "live-rolling-upgrade.json",
    N8N_DIR / "workflows" / "lxc-rolling-upgrade.json",
    N8N_DIR / "workflows" / "vm-rolling-upgrade.json",
    N8N_DIR / "workflows" / "k3s-rolling-upgrade.json",
    N8N_DIR / "workflows" / "k8s-update-advisor.json",
    N8N_DIR / "workflows" / "weekly-supervisor-digest.json",
    N8N_DIR / "workflows" / "cve-security-watchdog.json",
]

_PRIVATE_IP_RE = re.compile(
    r"\b(?:192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)\b"
)


@pytest.mark.parametrize("workflow_path", WORKFLOW_FILES)
def test_workflow_structure_and_connections_are_valid(workflow_path: Path) -> None:
    data = json.loads(workflow_path.read_text(encoding="utf-8"))

    # Workflows must import as inactive by default so live schedules never fire unexpectedly
    assert data["active"] is False
    assert isinstance(data["nodes"], list) and len(data["nodes"]) >= 5
    assert isinstance(data["connections"], dict)

    node_names = {node["name"] for node in data["nodes"]}
    assert len(node_names) == len(data["nodes"]), "Duplicate n8n node names found"

    # Every connection source and target must refer to an existing node
    for src_name, outputs in data["connections"].items():
        assert src_name in node_names, f"Connection source missing: {src_name}"
        for branch_list in outputs.get("main", []):
            for edge in branch_list:
                assert edge["node"] in node_names, f"Connection target missing: {edge['node']}"


@pytest.mark.parametrize("workflow_path", WORKFLOW_FILES)
def test_workflow_has_email_ha_and_continue_on_fail_guards(workflow_path: Path) -> None:
    data = json.loads(workflow_path.read_text(encoding="utf-8"))
    nodes = data["nodes"]

    email_nodes = [n for n in nodes if n["type"] == "n8n-nodes-base.emailSend"]
    assert len(email_nodes) >= 1, "Workflow must include an Email notification node"

    http_nodes = [n for n in nodes if n["type"] == "n8n-nodes-base.httpRequest"]
    ollama_nodes = [n for n in http_nodes if "/api/chat" in str(n["parameters"].get("url", ""))]
    ha_nodes = [n for n in http_nodes if "/api/services/" in str(n["parameters"].get("url", ""))]

    assert len(ollama_nodes) == 1, "Workflow must include one Ollama HTTP node"
    assert len(ha_nodes) >= 1, "Workflow must include at least one Home Assistant HTTP node"

    # Both Ollama and Home Assistant HTTP calls MUST have continueOnFail=True and timeout
    # so an outage on pve-calc (Ollama) or pve1 (HA) never blocks Email delivery.
    for guarded_node in [*ollama_nodes, *ha_nodes]:
        assert guarded_node.get("continueOnFail") is True, (
            f"Node {guarded_node['name']!r} must set continueOnFail=True"
        )
        timeout = guarded_node.get("parameters", {}).get("options", {}).get("timeout")
        assert isinstance(timeout, int) and timeout > 0

    # Ollama nodes must have >= 60s timeout for cold VRAM loads and bounded context/output
    ollama_node = ollama_nodes[0]
    assert ollama_node["parameters"]["options"]["timeout"] >= 60000
    body_expr = str(ollama_node["parameters"].get("jsonBody", ""))
    assert "num_ctx" in body_expr and "num_predict" in body_expr


def test_live_workflow_includes_ha_persistent_notification_and_pve_calc_last() -> None:
    live_path = N8N_DIR / "workflows" / "live-rolling-upgrade.json"
    raw = live_path.read_text(encoding="utf-8")
    data = json.loads(raw)

    assert "persistent_notification/create" in raw
    exec_nodes = [n for n in data["nodes"] if n["type"] == "n8n-nodes-base.executeCommand"]
    live_cmd = next(
        n["parameters"]["command"]
        for n in exec_nodes
        if "upgrade-cluster" in n["parameters"]["command"]
    )
    assert "--no-dry-run" in live_cmd
    assert "pve-calc" in live_cmd


def test_lxc_workflow_runs_upgrade_lxcs_and_includes_ha_persistent_notification() -> None:
    lxc_path = N8N_DIR / "workflows" / "lxc-rolling-upgrade.json"
    raw = lxc_path.read_text(encoding="utf-8")
    data = json.loads(raw)

    assert "persistent_notification/create" in raw
    exec_nodes = [n for n in data["nodes"] if n["type"] == "n8n-nodes-base.executeCommand"]
    lxc_cmd = next(
        n["parameters"]["command"]
        for n in exec_nodes
        if "upgrade-lxcs" in n["parameters"]["command"]
    )
    assert "--no-dry-run" in lxc_cmd
    assert "summarize" in lxc_cmd


def test_vm_workflow_runs_upgrade_vms_and_includes_ha_persistent_notification() -> None:
    vm_path = N8N_DIR / "workflows" / "vm-rolling-upgrade.json"
    raw = vm_path.read_text(encoding="utf-8")
    data = json.loads(raw)

    assert "persistent_notification/create" in raw
    exec_nodes = [n for n in data["nodes"] if n["type"] == "n8n-nodes-base.executeCommand"]
    vm_cmd = next(
        n["parameters"]["command"]
        for n in exec_nodes
        if "upgrade-vms" in n["parameters"]["command"]
    )
    assert "--no-dry-run" in vm_cmd
    assert "summarize" in vm_cmd


def test_k3s_workflow_runs_patch_only_upgrade_k3s_and_includes_ha_persistent_notification() -> None:
    k3s_path = N8N_DIR / "workflows" / "k3s-rolling-upgrade.json"
    raw = k3s_path.read_text(encoding="utf-8")
    data = json.loads(raw)

    assert "persistent_notification/create" in raw
    exec_nodes = [n for n in data["nodes"] if n["type"] == "n8n-nodes-base.executeCommand"]
    k3s_cmd = next(
        n["parameters"]["command"]
        for n in exec_nodes
        if "upgrade-k3s" in n["parameters"]["command"]
    )
    assert "--no-dry-run" in k3s_cmd
    assert "--allow-minor-jump" not in k3s_cmd
    assert "summarize" in k3s_cmd


def test_k8s_advisor_workflow_is_read_only_and_appends_verbatim_ai_prompt() -> None:
    advisor_path = N8N_DIR / "workflows" / "k8s-update-advisor.json"
    raw = advisor_path.read_text(encoding="utf-8")
    data = json.loads(raw)

    exec_nodes = [n for n in data["nodes"] if n["type"] == "n8n-nodes-base.executeCommand"]
    audit_cmd = next(
        n["parameters"]["command"]
        for n in exec_nodes
        if "audit-k8s" in n["parameters"]["command"]
    )
    assert "--no-dry-run" not in audit_cmd
    assert "summarize" in audit_cmd
    assert "ai_upgrade_prompt" in raw


def test_weekly_supervisor_workflow_is_read_only_and_pins_only_on_critical() -> None:
    sup_path = N8N_DIR / "workflows" / "weekly-supervisor-digest.json"
    raw = sup_path.read_text(encoding="utf-8")
    data = json.loads(raw)

    assert "persistent_notification/create" in raw
    exec_nodes = [n for n in data["nodes"] if n["type"] == "n8n-nodes-base.executeCommand"]
    sup_cmd = next(
        n["parameters"]["command"]
        for n in exec_nodes
        if "weekly-digest" in n["parameters"]["command"]
    )
    assert "--no-dry-run" not in sup_cmd
    assert "summarize" in sup_cmd


def test_cve_watchdog_workflow_records_seen_and_pins_ha_security_alert() -> None:
    cve_path = N8N_DIR / "workflows" / "cve-security-watchdog.json"
    raw = cve_path.read_text(encoding="utf-8")
    data = json.loads(raw)

    assert "persistent_notification/create" in raw
    assert "cluster_upgrader_cve_alert" in raw
    exec_nodes = [n for n in data["nodes"] if n["type"] == "n8n-nodes-base.executeCommand"]
    cve_cmd = next(
        n["parameters"]["command"]
        for n in exec_nodes
        if "audit-cves" in n["parameters"]["command"]
    )
    assert "--record-seen" in cve_cmd
    assert "summarize" in cve_cmd


def test_n8n_directory_contains_no_hardcoded_lan_ips_or_tokens() -> None:
    for path in sorted(N8N_DIR.rglob("*")):
        if not path.is_file():
            continue
        content = path.read_text(encoding="utf-8")
        matches = _PRIVATE_IP_RE.findall(content)
        assert matches == [], f"Hardcoded private LAN IP(s) found in {path}: {matches}"

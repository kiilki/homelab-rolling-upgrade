---
trigger: glob
globs: "**/*.py, pyproject.toml"
description: "Python coding, typing, security, and testing standards for cluster-upgrader."
---

# Python & Security Standards
- Use Python 3.12+ with full type hints and Pydantic v2 models for all JSON inputs/outputs.
- Never hardcode IP addresses, Proxmox API tokens, SSH keys, or passwords. Load all secrets from environment variables (`.env`) and ensure `.env` and `.venv/` are in `.gitignore`.
- Keep all Proxmox discovery/health checks strictly read-only (`GET`) in `proxmox_client.py` separate from mutation actions.
- Write `pytest` unit tests with mocked Proxmox/Ceph/K3s responses for every new module (covering Ceph degraded state, active backups, PCIe passthrough VMs, and pre-upgrade power-state restoration).
- Run `pytest` inside the workspace `.venv` after edits to verify all tests pass.
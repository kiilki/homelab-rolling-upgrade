# Homelab Rolling Upgrade Orchestrator

## 1. Project Goal
Build a deterministic Python CLI (`cluster-upgrader`) that executes safe, zero-downtime rolling upgrades across a Proxmox VE (Debian 13 `trixie`) + Ceph + K3s homelab cluster.
- **Execution Plane (this repo):** Deterministic Python scripts using `proxmoxer`, `pydantic`, `typer`, and SSH/pyinfra.
- **Control Plane (external):** n8n triggers these CLI commands on a schedule and sends structured JSON outputs/logs to local Ollama for triage and notifications. **LLMs never generate or execute raw shell commands against live infrastructure.**

## 2. Dynamic Cluster Topology
- Never hardcode VM placements, VM IDs, or target migration nodes. Always discover live node/VM/Ceph/K3s state at runtime via APIs.
- Target environment includes Proxmox VE nodes (`pve1`, `pve02`, `pve4`, `pve-storage`, `pve-calc`), Proxmox Backup Server (`pbs-server`), and K3s nodes (`k8s-node-*`).

## 3. Hard Safety Invariants (NEVER VIOLATE)
1. **Serial Execution Only:** Upgrade strictly **one Proxmox node at a time**.
2. **Ceph Quorum & Health Gate:** Ceph must report `HEALTH_OK` and 100% of PGs `active+clean` before starting and before advancing to the next node. Set `noout` during a host reboot and always unset it after recovery.
3. **Active Backup Lock:** Abort immediately if any `vzdump` backup task is running.
4. **GPU Passthrough & Non-Migratable VMs:** Detect `hostpci*` configs and `no-migrate` tags dynamically. Shut these guests down cleanly before host reboot instead of attempting live migration. Abort/skip the host if a running guest is tagged `critical-pinned`.
5. **Preserve Pre-Upgrade Guest Power State:** Before evacuating or shutting down a node, persist a run-state snapshot of every guest's power state (`running` vs. `stopped`) and home node. After host recovery, start **only** guests that were `running` beforehand (e.g., the Ollama VM). Never start guests that were already `stopped`.
6. **K3s Drain Before Move:** Run `kubectl drain <node> --ignore-daemonsets --delete-emptydir-data --timeout=300s` before migrating/rebooting a K3s guest host, and `kubectl uncordon` only after health verification passes.
7. **Non-Interactive OS Upgrades:** Always run `apt-get` with `DEBIAN_FRONTEND=noninteractive` and `-o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold"`.
8. **Failure & Recovery (No Blind Auto-Rollback):** On any failure, **halt immediately**, leave migrated workloads running on healthy peer nodes, emit structured diagnostics for n8n/Ollama, and hand recovery to the human operator (PBS backups, ZFS snapshots, or manual intervention). Never attempt automated cluster-wide rollbacks.
9. **No Automated Major Release Jumps:** Only automate point-release upgrades.

## 4. Development Workflow Rules
- Always start with an **Implementation Plan** before writing multi-file changes.
- Build and verify with `pytest` mocks before any code touches a live host.
- Every state-changing CLI command must support `--dry-run` (defaulting to safe/dry-run in tests) and `--json` for n8n consumption.
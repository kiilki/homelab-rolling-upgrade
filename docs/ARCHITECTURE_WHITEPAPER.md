# Homelab Rolling Upgrade Orchestrator (`cluster-upgrader`)
## Technical White Paper: System Architecture, Safety Invariants, and Autonomous Control-Plane Design

**Version:** 1.0  
**Scope:** Proxmox VE (Debian 13 `trixie`) + Ceph + LXC + Linux VMs + K3s + Local Ollama + n8n  
**Repository:** `homelab-rolling-upgrade`

---

## 1. Executive Summary

Operating a multi-node hyperconverged homelab—combining **Proxmox VE**, **Ceph distributed storage**, **LXC infrastructure services**, **GPU-passthrough Linux VMs**, and a **K3s Kubernetes cluster**—presents the same operational hazards as production enterprise infrastructure, but without a 24/7 SRE rotation. Manual patching is error-prone and tedious; naive automation (unattended cron scripts or LLM-generated shell commands) risks split-brain storage, dropped DNS/VPN quorum, broken GPU drivers, or accidental reboots of workstations and appliances.

`cluster-upgrader` solves this through a **strict two-plane architecture**:

1. **Deterministic Execution Plane (Python CLI):** A strongly typed Python 3.12+ CLI (`proxmoxer`, `pydantic` v2, `typer`, OpenSSH, `kubectl`) that discovers live cluster topology dynamically at runtime, enforces nine non-negotiable safety invariants, supports `--dry-run` on every mutating operation, and emits structured JSON reports and diagnostics.
2. **External Control Plane (n8n + Local Ollama + Out-of-Band Alerts):** Eight independent, staggered **n8n** workflows running on an **external Linux host outside the Proxmox cluster** trigger the CLI on daily and weekly schedules, archive every run's JSON output, pass clean summaries to a **local GPU-accelerated Ollama** instance for human-readable triage, and deliver resilient notifications via **Email (SMTP)** and **Home Assistant**.

> **Core Security Principle:** Large Language Models (LLMs) **never** generate, modify, or execute raw shell commands against live infrastructure. LLMs are strictly confined to read-only summarization of deterministic JSON/text reports and human-in-the-loop guidance for major upgrades.

---

## 2. System Architecture

### 2.1 High-Level Two-Plane Topology

Running the orchestrator and n8n on a lightweight **standalone external Linux host** ensures that rebooting any Proxmox hypervisor—including the GPU host running Ollama or the host running Home Assistant—never interrupts an in-flight upgrade.

```mermaid
flowchart LR
    subgraph External["External Control Host (Standalone Linux)"]
        N8N["n8n Workflow Engine<br/>(8 Staggered Workflows)"]
        CLI["cluster-upgrader CLI<br/>(Deterministic Python Execution Plane)"]
        ARCHIVE["Local State Store<br/>(Power Snapshots & Run JSON Archives)"]
        N8N -->|"Execute Command (--json)"| CLI
        CLI <-->|"Atomic JSON Read/Write"| ARCHIVE
    end

    subgraph Cluster["Hyperconverged Proxmox VE + Ceph + K3s Cluster"]
        PVE["Proxmox VE Nodes<br/>(API Failover + OpenSSH)"]
        CEPH["Ceph Storage<br/>(HEALTH_OK + noout Gate)"]
        LXC["LXC Containers<br/>(PBS, DNS, VPN, Monitoring)"]
        VMS["Linux QEMU VMs<br/>(Opt-in 'auto-upgrade')"]
        K3S["K3s Cluster<br/>(Control-Plane + Workers)"]
        GPU["GPU Passthrough VM<br/>(Ollama LLM Inference)"]

        PVE --- CEPH
        PVE --- LXC
        PVE --- VMS
        VMS --- K3S
        VMS --- GPU
    end

    subgraph Notify["Out-of-Band Notifications"]
        SMTP["Email (SMTP)<br/>Guaranteed Delivery"]
        HA["Home Assistant<br/>Mobile Push + Persistent Alerts"]
    end

    CLI -->|"REST API (HTTPS) + SSH"| PVE
    CLI -->|"kubectl (Drain/Ready/Uncordon)"| K3S
    CLI -->|"SSH + sudo -n"| VMS
    N8N -.->|"Fallback-Safe HTTP (/api/chat)"| GPU
    N8N -->|"Always Delivered"| SMTP
    N8N -.->|"continueOnFail HTTP"| HA
```

### 2.2 Target Homelab Architecture Stack

While Section 2.1 illustrates how the external control plane communicates with the cluster, the diagram below shows the **full target homelab stack** managed by `cluster-upgrader`—from bare-metal hypervisors and Ceph storage up through LXC infrastructure, QEMU VMs, K3s Kubernetes add-ons, and containerized applications, along with which automation policy governs each tier:

```mermaid
flowchart TB
    subgraph L4["Layer 4: Kubernetes Applications & Ingress (Read-Only Advisory + Daily CVE Watchdog)"]
        NPM["Ingress / Reverse Proxy<br/>NGINX Proxy Manager (LoadBalancer VIP)"]
        ENERGY["Energy & Smart Home Stack<br/>Home Assistant · EMHASS · Grafana · InfluxDB · Optimizer"]
        PORT["Cluster UI<br/>Portainer CE + Agent"]
        NPM --> ENERGY
    end

    subgraph L3["Layer 3: K3s Kubernetes Platform & Add-Ons (Fri 03:00 Patches · Sat 19:00 Advisor)"]
        K3S_CP["K3s Control Plane + Embedded Etcd<br/>(k8s-node-1 · SHA256 Binary + Etcd Snapshot)"]
        K3S_W["K3s Worker Nodes<br/>(k8s-node-2, k8s-node-3 · Drain/Ready/Uncordon)"]
        ADDONS["Core K8s Add-Ons (Advisor-Guided)<br/>Ceph-CSI RBD (Helm) · MetalLB L2 (Manifest)"]
        K3S_CP --- K3S_W
        K3S_W --- ADDONS
    end

    subgraph L2["Layer 2: Virtual Machines & LXC Infrastructure (Tue 03:00 LXCs · Thu 03:00 Opt-In VMs)"]
        LXC_NET["Redundant Infrastructure LXCs (Cross-Node Pairs)<br/>Tailscale VPN (x2) · AdGuard Home DNS (x2)"]
        LXC_OPS["Operations & Backup LXCs<br/>Proxmox Backup Server (PBS) · Prometheus"]
        VM_K3S["K3s Linux VMs (auto-upgrade)<br/>Live-Migratable Across Same-Vendor Hosts"]
        VM_GPU["GPU AI VM (auto-upgrade · hostpci)<br/>Ollama Inference (Shutdown/Restore · Verified Last)"]
        VM_EXCL["Appliances & Desktops (Untagged · OS Excluded)<br/>HAOS (USB) · Workstation VM (hostpci + USB)"]
    end

    subgraph L1["Layer 1: Hyperconverged Proxmox VE + Ceph Foundation (Sat 18:00 Dry-Run · Sun 03:00 Live)"]
        PVE_AMD["AMD Compute Hosts<br/>pve1 · pve02 · pve4 (Debian 13 / PVE 9.x)"]
        PVE_CALC["GPU Compute Host<br/>pve-calc (PCIe GPU Passthrough · Upgraded Last)"]
        PVE_STOR["Intel Storage & Backup Host<br/>pve-storage (PBS + Monitoring)"]
        CEPH_POOL[("Shared Ceph RBD Distributed Storage<br/>Quorum · HEALTH_OK · 100% Clean PGs · noout Gate")]
        PVE_AMD --- CEPH_POOL
        PVE_CALC --- CEPH_POOL
        PVE_STOR --- CEPH_POOL
    end

    L4 --> L3
    K3S_CP --> VM_K3S
    K3S_W --> VM_K3S
    ADDONS -.->|"Dynamic RBD Volumes"| CEPH_POOL
    VM_K3S --> PVE_AMD
    VM_GPU --> PVE_CALC
    LXC_NET --> PVE_AMD
    LXC_OPS --> PVE_STOR
    VM_EXCL --> PVE_AMD
```

#### Target Stack Responsibility & Automation Matrix

| Stack Layer | Target Components | Live Migration / Disruption Handling | Governing CLI & Cadence |
| :--- | :--- | :--- | :--- |
| **Layer 1: Hypervisor & Storage** | 5 Proxmox VE nodes (AMD compute, GPU compute, Intel storage) + shared Ceph RBD cluster | Serial 1 node at a time; sets Ceph `noout`; live-migrates eligible VMs to same-vendor hosts; shuts down passthrough/LXC guests and restores only previously running ones | `upgrade-cluster` (Sat 18:00 dry-run, Sun 03:00 live) |
| **Layer 2a: Infrastructure LXCs** | Redundant Tailscale VPN & AdGuard DNS pairs, PBS, Prometheus | Serial by `(node, vmid)` so redundant pairs on peer nodes stay online; restarts only if `/var/run/reboot-required` exists | `upgrade-lxcs` (Tue 03:00 live) |
| **Layer 2b: Linux QEMU VMs** | Opt-in `auto-upgrade` VMs (K3s nodes, Ollama GPU VM); untagged appliances/desktops skipped | K3s workers → control-plane → standard → GPU VM last; drains/uncordons K3s on reboot; verifies `nvidia-smi`, `nvidia_uvm`, and `ollama.service` | `upgrade-vms` (Thu 03:00 live) |
| **Layer 3a: K3s Platform** | K3s control-plane (`etcd`) + agent nodes | Control-plane first with `etcd-snapshot`, then workers; SHA256-verified direct binary swap (patch-only) + `kubeletVersion` readiness check | `upgrade-k3s` (Fri 03:00 live) |
| **Layer 3b & 4: K8s Add-Ons & Apps** | Ceph-CSI, MetalLB, NGINX Proxy Manager, Home Assistant, EMHASS, Grafana, InfluxDB, Portainer | **Never blindly auto-mutated** (protects CRDs & stateful schemas); audited read-only for OCI digests, semver tags, and SSVC homelab-critical CVEs | `audit-k8s` (Sat 19:00), `audit-cves` (Daily 08:00), `weekly-digest` (Sun 18:00) |

### 2.3 Python Execution Plane Module Map

The codebase separates read-only discovery, state-changing mutations, transport wrappers, layer-specific orchestrators, and presentation/compaction into cohesive, unit-testable modules under `src/cluster_upgrader/`:

| Module | Responsibility | Mutation Capability |
| :--- | :--- | :--- |
| `config.py` | Validated `pydantic-settings` loaders (`ProxmoxSettings`, `SshSettings`, `VmSshSettings`, `K3sSettings`, `UpgraderSettings`) with `SecretStr` and multi-host API failover. | None |
| `models.py` | Strict Pydantic v2 (`extra="forbid"`) schemas for discovery, preflight, power snapshots, diagnostics, all upgrade reports, audit reports, supervisor reports, and compact summaries. | None |
| `proxmox_client.py` | Strictly **read-only (`GET`-only)** Proxmox VE API client: quorum, dynamic node IP & CPU vendor discovery, guest hardware (`hostpci*`, `usb*`, `cpu`), QEMU guest agent IPv4 discovery, Ceph health/flags, active `vzdump` tasks, and API host failover. | **Strictly Read-Only** |
| `proxmox_mutator.py` | Dry-run-gated Proxmox writes (`noout`, live migration with CPU-vendor matching, idempotent guest shutdown/start, host reboot, UPID task polling with automatic task-log extraction on failure). | Gated (`dry_run=True` default) |
| `preflight.py` | Deterministic evaluator for cluster quorum, Ceph `HEALTH_OK` + 100% clean PGs, active `vzdump` backup lock, and per-node guest eligibility (`live_migrate`, `shutdown_and_restore`, `stay_stopped`, `critical_pinned`). | None |
| `ssh_executor.py` | Non-interactive OpenSSH transport (`BatchMode=yes`, normalized `C.UTF-8` locale env), Invariant 7 `apt-get` flags, Invariant 9 major-release jump detector, and `/proc/sys/kernel/random/boot_id` reboot verification. | Gated |
| `k3s_client.py` | `kubectl` wrapper for live node discovery (`roles`, `InternalIP`, `bootID`, `kubeletVersion`, `architecture`), read-only JSON queries, Invariant 6 `drain`, `bootID` + `kubeletVersion` readiness polling, and `uncordon`. | Gated |
| `orchestrator.py` | **Layer 1:** Serial Proxmox VE host rolling upgrade state machine (`upgrade-node`, `upgrade-cluster`). | Gated |
| `lxc_upgrader.py` | **Layer 2:** Serial LXC container OS upgrader via `pct exec` over host SSH (`upgrade-lxcs`). | Gated |
| `vm_upgrader.py` | **Layer 3:** Serial opt-in Linux VM guest OS upgrader with K3s drain and GPU/Ollama verification (`upgrade-vms`). | Gated |
| `k3s_upgrader.py` | **Layer 4:** Serial K3s Kubernetes patch upgrader with etcd snapshots and SHA256-verified binary swap (`upgrade-k3s`). | Gated |
| `k8s_auditor.py` | **Layer 5:** Read-only K3s channel + multi-arch OCI registry auditor and copy-paste AI prompt generator (`audit-k8s`). | **Strictly Read-Only** |
| `supervisor.py` | **Layer 6:** Read-only 7-day archive & live architectural drift/HA-placement supervisor (`weekly-digest`). | **Strictly Read-Only** |
| `cve_auditor.py` | **Layer 7:** Read-only Critical CVE & CISA KEV security watchdog using dynamic SBOM discovery + OSV.dev + CISA KEV (`audit-cves`). | **Strictly Read-Only** |
| `summary.py` | Deterministic JSON compaction and fallback plain-text renderer for Ollama and n8n notifications (`summarize`). | None |
| `cli.py` | Typer CLI entrypoint enforcing uniform `--dry-run`, `--json`, `-v`/`--verbose`, `--env-file`, and `0`/`1`/`2` exit codes. | Dispatches |

### 2.4 Least-Privilege Security Boundaries

- **Zero Secrets in Git:** All tokens, host IPs, SSH keys, kubeconfigs, and notification credentials live exclusively in `chmod 600` local files (`~/.config/cluster-upgrader/proxmox.env`, `n8n.env`, `k3s.yaml`, `~/.ssh/cluster_upgrader_ed25519`). Automated pytest tests scan `n8n/` to fail CI if any private RFC 1918 IP leaks into workflow JSONs.
- **Scoped Proxmox API Token:** Uses Proxmox Privilege Separation with a custom `RollingUpgrader` role (`Sys.Audit,Sys.Modify,Sys.PowerMgmt,VM.Audit,VM.Migrate,VM.PowerMgmt,Datastore.Audit`)—no storage deletion, no user/ACL modification, no VM destruction.
- **Scoped VM `sudo` Drop-Ins:** Non-root VM accounts use `sudo -n` (non-interactive fail-fast) restricted via `/etc/sudoers.d/cluster-upgrader` (apt-get + reboot) and `/etc/sudoers.d/cluster-upgrader-k3s` (etcd-snapshot + atomic `install` to `/usr/local/bin/k3s` + `systemctl restart k3s|k3s-agent`).
- **Clean SSH Environment:** `default_ssh_runner` strips client `LC_*` / `LANGUAGE` variables and sets `LANG=C.UTF-8` / `LC_ALL=C.UTF-8`, preventing noisy remote Perl locale warnings from polluting structured error diagnostics.

---

## 3. Hard Safety Invariants

Every execution layer is governed by nine hard invariants enforced directly in code and verified by mocked `pytest` tests:

| # | Safety Invariant | Architectural Enforcement |
| :--- | :--- | :--- |
| **1** | **Serial Execution Only** | Strictly one Proxmox node, one LXC container, one Linux VM, or one K3s node at a time. No parallel mutating loops exist anywhere in the codebase. |
| **2** | **Ceph Quorum & Health Gate** | Requires Proxmox quorum, Ceph `HEALTH_OK`, and 100% `active+clean` PGs (scrubbing allowed) before starting and before advancing. Host reboots are bracketed with `ceph osd set noout` and `unset noout`. |
| **3** | **Active Backup Lock** | Queries `GET /cluster/tasks` before every node, LXC, VM, and K3s node; halts immediately if any `vzdump` backup task is active. |
| **4** | **Passthrough, CPU & Pinned Guests** | Dynamically detects `hostpci*` (GPU), physical `usb*` (ignoring `spice`), `no-migrate`, and LXCs for clean shutdown/restore. Restricts `cpu: host` live migrations to same-vendor (`amd`/`intel`) peer hosts. Aborts/skips hosts with running `critical-pinned` guests. |
| **5** | **Preserve Guest Power State** | Atomically persists every guest's pre-upgrade power state (`running` vs. `stopped`) and home node to JSON before evacuating. Post-recovery restarts **only** previously `running` non-template guests. Stopped guests and templates are never started. |
| **6** | **K3s Drain Before Move/Reboot** | Matches Proxmox guests to live K3s nodes case-insensitively and executes `kubectl drain <node> --ignore-daemonsets --delete-emptydir-data --timeout=300s`. Uncordons only after `Ready=True` **plus** verified `bootID` (on reboot) or `kubeletVersion` (on K3s upgrade). |
| **7** | **Non-Interactive OS Upgrades** | All Debian/Ubuntu upgrades run `DEBIAN_FRONTEND=noninteractive apt-get -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" dist-upgrade` (via `sudo -n env ...` on non-root VMs). |
| **8** | **Halt on Failure (No Blind Rollback)** | Any error immediately terminates the run, leaves migrated workloads running safely on healthy peer nodes, preserves snapshots/etcd backups, and emits structured `FailureDiagnostics` for human/Ollama triage. Never attempts automated cluster-wide rollback. |
| **9** | **No Automated Major Jumps** | Blocks Proxmox VE (`9.x -> 10.x`), Debian (`12 -> 13`, `13 -> 14`), Ubuntu (`base-files` major), PBS (`3.x -> 4.x`), and K3s minor/major jumps automatically (K3s allows an explicit manual +1 minor step only with `--allow-minor-jump`). |

---

## 4. Layered Upgrade Architecture & Implementation

Rather than monolithic scripts, `cluster-upgrader` isolates infrastructure concerns into **four independent serial execution layers** plus **three read-only intelligence layers**.

### 4.1 Layer 1: Proxmox VE Hosts + Ceph (`upgrade-node`, `upgrade-cluster`)

```mermaid
sequenceDiagram
    participant CLI as cluster-upgrader
    participant PVE as Proxmox API (Multi-Host Failover)
    participant K3S as K3s API (kubectl)
    participant SSH as Target PVE Host (SSH)

    CLI->>PVE: 1. Discover topology, Ceph HEALTH_OK, vzdump lock
    CLI->>CLI: 2. Persist atomic PreUpgradePowerSnapshot JSON
    CLI->>SSH: 3. Inspect apt-get plan & check Invariant 9 (major jump)
    alt Up to date & no reboot needed
        CLI-->>CLI: Return UP_TO_DATE (skip evacuation)
    else Updates or reboot required
        CLI->>K3S: 4. kubectl drain (for live-migrated K3s VMs)
        CLI->>PVE: 5. Live-migrate eligible VMs (CPU-vendor matched)
        CLI->>PVE: 6. Clean shutdown of hostpci/USB/LXC guests
        CLI->>SSH: 7. Non-interactive apt-get dist-upgrade
        CLI->>PVE: 8. Failover API host away from target + set Ceph noout
        CLI->>PVE: 9. Trigger host reboot
        CLI->>SSH: 10. Poll SSH until /proc/sys/kernel/random/boot_id changes
        CLI->>PVE: 11. Wait PVE node online + unset Ceph noout
        CLI->>PVE: 12. Wait Ceph HEALTH_OK & 100% active+clean PGs
        CLI->>PVE: 13. Start ONLY pre-running guests (idempotent for onboot=1)
        CLI->>PVE: 14. Rebalance migrated VMs back to home node
        CLI->>K3S: 15. Wait K3s node Ready + kubectl uncordon
    end
```

**Key Engineering Details:**
- **API Failover:** Before rebooting the node currently serving Proxmox API requests, `switch_api_host_avoiding()` transparently switches to another healthy host from `PROXMOX_HOSTS`.
- **Heterogeneous CPU Safety:** `select_migration_target()` dynamically discovers CPU vendor (`amd` vs. `intel`) via `GET /nodes/{node}/status` and prevents live-migrating `cpu: host` VMs across incompatible silicon.
- **PCIe Passthrough Resilience:** `TaskStatusInfo.succeeded` accepts both `OK` and `WARNINGS:*` (handling benign PCIe FLR reset warnings on GPU VMs) while still verifying `GuestStatus.RUNNING`.
- **Ollama Ordering:** Cluster runs place the GPU/Ollama host last in `CLUSTER_UPGRADER_ORDER` so local AI triage remains online during all preceding nodes.

### 4.2 Layer 2: LXC Containers (`upgrade-lxcs`)

- **Zero Extra SSH Keys:** Executes commands inside containers via `pct exec <vmid> -- sh -c '...'` over the existing Proxmox host SSH connection.
- **Dynamic Pair Separation:** Automatically sorts running LXCs by `(node, vmid)`, which naturally separates redundant pairs hosted on different hypervisors (e.g., primary and secondary AdGuard DNS and Tailscale VPN containers) without hardcoding pair names.
- **Multi-Distro Support:** Auto-detects Debian/Ubuntu (`apt-get`) and Alpine (`apk`), skipping unsupported OSes cleanly.
- **Conditional Restart & Verification:** Checks `/var/run/reboot-required` post-upgrade, executes `pct reboot <vmid>` only when needed, and verifies `GuestStatus.RUNNING` plus `pct exec <vmid> -- true`.
- **Guards:** Re-checks quorum/Ceph/`vzdump` before every container, honors the `no-auto-upgrade` tag, never touches pre-stopped containers/templates, and blocks `base-files` and `proxmox-backup-server` major version jumps.

### 4.3 Layer 3: Opt-In Linux QEMU VMs (`upgrade-vms`)

- **Opt-In Safety Model (`auto-upgrade` Tag):** Unlike LXCs, QEMU VMs often include appliances (e.g., Home Assistant OS) or interactive desktop workstations. Scheduled runs target **only** running QEMU VMs tagged `auto-upgrade` (while always respecting `no-auto-upgrade`, `appliance`, and pre-stopped/template guards).
- **Dynamic IP Discovery (Zero Hardcoded IPs):** Resolves each VM's SSH target in priority order:
  1. Optional `VM_SSH_HOST_OVERRIDES`,
  2. Live K3s `InternalIP` (case-insensitive match via `kubectl get nodes`),
  3. Read-only Proxmox QEMU Guest Agent (`GET /nodes/{node}/qemu/{vmid}/agent/network-get-interfaces`), automatically filtering out loopback (`127.*`), link-local (`169.254.*`), and container/CNI bridges (`docker*`, `cni*`, `flannel*`, `veth*`, etc.).
- **Dynamic Serial Ordering:** Automatically upgrades **K3s workers first → K3s control-plane/etcd → standard Linux VMs → GPU passthrough VMs (`has_hostpci`) last**.
- **Fast-Reboot K3s `bootID` Verification:** Because fast VM reboots (~20s) can complete inside Kubernetes's 40s `node-monitor-grace-period`, `wait_node_ready(expected_boot_id=new_boot_id)` waits until kubelet reports **both** `Ready=True` **and** the post-reboot kernel `bootID` before uncordoning.
- **GPU & Ollama Post-Upgrade Gate:** On `has_hostpci` VMs, verifies `nvidia-smi`, confirms the CUDA kernel module `nvidia_uvm` is loaded (`lsmod`), and polls `systemctl is-active ollama`—catching broken DKMS builds or unsigned Secure Boot modules immediately.

### 4.4 Layer 4: K3s Kubernetes Patch Releases (`upgrade-k3s`)

- **Kubernetes Version-Skew Compliance:** Upgrades **control-plane/etcd nodes FIRST** (`k3s.service`), then **worker/agent nodes SECOND** (`k3s-agent.service`). Requires all K3s nodes to be `Ready=True` and uncordoned before starting.
- **Patch-Only Channel Resolution:** Derives the active minor channel (`v<major>.<minor>`) from live control-plane `kubeletVersion` and queries `https://update.k3s.io/v1-release/channels/v<major>.<minor>`. Blocks downgrades, minor jumps, and major jumps by default (manual single-minor-step `+1` requires explicit `--target-version ... --allow-minor-jump`).
- **Pre-Upgrade Etcd Snapshot:** Automatically saves a timestamped `k3s etcd-snapshot save --name pre-upgrade-<utc>` on `etcd` nodes before mutating the binary.
- **Tamper-Proof Direct Binary Replacement (No `curl | sh`):** Downloads the architecture-matched release binary (`k3s` / `k3s-arm64`) and `sha256sum-<arch>.txt`, verifies the SHA256 checksum **before draining**, atomically installs `/tmp/k3s-upgrade.bin` → `/usr/local/bin/k3s` via `install -o root -g root -m 0755`, restarts `k3s` or `k3s-agent`, and waits until `kubectl get node` confirms **both** `Ready=True` **and** `kubeletVersion == target_version` before uncordoning. All custom systemd flags and `/etc/rancher/k3s/config.yaml` remain untouched.

### 4.5 Layer 5: Read-Only Kubernetes Update Advisor (`audit-k8s`)

Cluster add-ons (e.g., MetalLB, Ceph-CSI) and stateful apps (e.g., Home Assistant, InfluxDB) carry CRD/schema breaking-change risk and should **not** be blindly auto-applied. `audit-k8s` solves this read-only:
- Compares live K3s against both the active minor channel and next minor / `stable` channels.
- Inspects all non-`kube-system` workloads (`deployments`, `daemonsets`, `statefulsets`), auto-detecting **Helm** vs. **raw manifest** installs via labels and Helm release secrets (no `helm` CLI required).
- For **pinned semver tags**, queries Quay.io / Docker Hub / OCI v2 tag APIs (filtering out pre-releases) and classifies updates as `patch`, `minor`, or `major` (reporting `same_major_latest_tag` alongside breaking major jumps).
- For **floating tags** (`:latest`, `:stable`, `:lts`), performs **multi-arch OCI digest resolution** (matching both top-level OCI index digest and `linux/<arch>` child manifest digest) against live pod `imageID` SHA256 digests—preventing multi-arch false positives while gracefully skipping local/private images.
- Deterministically generates a secret-free, IP-free **Copy-Paste AI Upgrade Prompt** (`--prompt-only`) to guide manual release-note checks and upgrade execution.

### 4.6 Layer 6: Weekly Supervisor & Architectural Digest (`weekly-digest`)

Acts as a weekly SRE heartbeat and cross-layer architectural auditor:
- **7-Day Archive Analysis:** Scans archived JSON outputs in `CLUSTER_UPGRADER_RUNS_DIR`, builds per-layer scorecards, detects **missed weekly schedules**, aggregates recurring failure steps and **`vzdump` backup-window collisions**, and harvests **OS-generation debt** (e.g., older Debian 12 containers running alongside Debian 13 hosts) plus blocked major jumps and pending K8s minor/major items.
- **Live Architectural & Drift Checks:** Audits live cluster quorum, offline nodes, Ceph `HEALTH_OK` and **leftover `noout` flags**, PVE version skew, K3s version skew, `NotReady` or **leftover cordoned K3s nodes**, and **K3s HA placement symmetry** (flagging if 2+ K3s VMs are stacked on the same Proxmox host).
- **Architectural Review Prompt:** When `warn`/`critical` findings or major-upgrade backlog items exist, generates a sanitized **Copy-Paste AI Architectural Review Prompt** for strategic planning.

### 4.7 Layer 7: Daily Critical CVE & CISA KEV Security Watchdog (`audit-cves`)

Provides continuous zero-API-key security awareness without global-CVSS alert fatigue:
- **Dynamic SBOM & Exposure Discovery:** Extracts exact versions of Proxmox VE, K3s (`v1.36.x`), Kubernetes, and pinned Kubernetes workloads (MetalLB, Ceph-CSI, CSI sidecars, etc.), plus product keywords for floating-tag services—while dynamically querying Kubernetes `services` (`LoadBalancer`) and `ingresses` to classify each component as `internet_exposed`, `lan_core_infra`, or `lan_internal`.
- **Dual Authoritative Feeds:** Batch-queries **OSV.dev** (`/v1/querybatch` + `/v1/vulns/<id>`) for exact version-range matches (computing CVSS v3.x base scores and extracting `AV:*` attack vectors locally) and cross-references **CISA KEV** (`known_exploited_vulnerabilities.json`) for actively exploited vulnerabilities added within the lookback window (`--kev-days 30`).
- **Homelab-Aware SSVC Risk Scoring:** Combines global severity/KEV status, attack vector (`network` vs `local`), and live exposure tier into a deterministic `homelab_risk` (`critical` / `high` / `moderate` / `low`). Local-only kernel privilege escalations on a single-owner private homelab are downgraded to `low` (left for normal weekly rolling upgrades), while network-reachable Critical/KEV flaws on internet-exposed entry points or core cluster infrastructure alert immediately.
- **Deduplication & Emergency Handoff:** Persists alerted CVE IDs atomically to `seen_cves.json` (when `--record-seen` is passed by n8n) so daily polls alert strictly once per new Homelab-Critical CVE and render a sanitized **Copy-Paste AI Remediation Prompt** showing both homelab risk and global severity.

---

## 5. Control Plane: n8n Workflows, Ollama Triage & Scheduling

### 5.1 Weekly Staggered Maintenance Schedule

Maintenance windows are staggered across separate days at `03:00` local time so no two infrastructure layers overlap, and read-only review digests frame the weekend:

```mermaid
flowchart LR
    TUE["Tue 03:00<br/>LXC Containers<br/>(Live Serial)"] --> THU["Thu 03:00<br/>Opt-In Linux VMs<br/>(Live Serial)"]
    THU --> FRI["Fri 03:00<br/>K3s Patches<br/>(Live Serial)"]
    FRI --> SAT1["Sat 18:00<br/>PVE Dry-Run Digest<br/>(Read-Only)"]
    SAT1 --> SAT2["Sat 19:00<br/>K8s Update Advisor<br/>(Read-Only)"]
    SAT2 --> SUN1["Sun 03:00<br/>Proxmox VE + Ceph<br/>(Live Serial)"]
    SUN1 --> SUN2["Sun 18:00<br/>Weekly Supervisor<br/>(Heartbeat + Drift)"]
```

| Schedule | Workflow File | CLI Command | Notification Policy |
| :--- | :--- | :--- | :--- |
| **Daily 08:00** | `n8n/workflows/cve-security-watchdog.json` | `audit-cves --min-severity critical --record-seen --json` | Silent when 0 new Critical/KEV CVEs match; Email + HA push + pinned HA Security Alert with verbatim AI remediation prompt on match. |
| **Tue 03:00** | `n8n/workflows/lxc-rolling-upgrade.json` | `upgrade-lxcs --no-dry-run --json` | Silent if all `up_to_date`; Email + HA push on upgrade or failure; HA Persistent Alert on failure. |
| **Thu 03:00** | `n8n/workflows/vm-rolling-upgrade.json` | `upgrade-vms --no-dry-run --json` | Silent if all `up_to_date`; 75s Ollama boot wait; Email + HA push; HA Persistent Alert on failure. |
| **Fri 03:00** | `n8n/workflows/k3s-rolling-upgrade.json` | `upgrade-k3s --no-dry-run --json` | Patch-only; silent if all `up_to_date`; Email + HA push; HA Persistent Alert on failure. |
| **Sat 18:00** | `n8n/workflows/weekly-dry-run-digest.json` | `upgrade-cluster --dry-run --json` | Silent if all `up_to_date`; Email + HA push when host updates or blockers exist. |
| **Sat 19:00** | `n8n/workflows/k8s-update-advisor.json` | `audit-k8s --json` | Silent if all current; Email (Ollama summary + **verbatim AI prompt**) + short HA push when updates exist. |
| **Sun 03:00** | `n8n/workflows/live-rolling-upgrade.json` | `preflight` → `upgrade-cluster --no-dry-run --json` | Always reports live run; 75s Ollama boot wait; Email + HA push; HA Persistent Alert on failure. |
| **Sun 18:00** | `n8n/workflows/weekly-supervisor-digest.json` | `weekly-digest --days 7 --json` | **Always sends Sunday heartbeat email** (Ollama review + scorecard + verbatim AI prompt); HA push only on `warn`/`critical`; HA Persistent Alert only on `critical`. |

### 5.2 Standard n8n Workflow Pipeline & Resilience Pattern

Every workflow imports as **`active: false`** (requiring explicit activation after SMTP credential binding) and implements a uniform fault-tolerant pipeline:

1. **Execute & Archive:** Runs `cluster-upgrader ... --json`, archives the full raw JSON to `$CLUSTER_UPGRADER_RUNS_DIR/<layer>-<utc-ts>.json` (preserving exit status cleanly), and pipes it through `cluster-upgrader summarize --input "$OUT" --json`.
2. **GPU Boot Wait & Retries (Host & VM Workflows):** Workflows that may reboot the Ollama GPU host wait **75 seconds** after execution and configure **3 retries** (5s backoff) on the Ollama HTTP node.
3. **Bounded, Deterministic-Safe Ollama Calls:** Every Ollama `/api/chat` node sets `continueOnFail: true`, `timeout: 120000` (accommodating cold VRAM model loads), `num_ctx: 2048`, `num_predict: 500`, and `temperature: 0.2`. For read-only advisor/supervisor workflows, Ollama receives clean plain-text scorecard summaries rather than overloaded node schemas, and copy-paste AI prompts are appended **verbatim** by deterministic JavaScript so the LLM can never alter or hallucinate inside them.
4. **Guaranteed Out-of-Band Delivery:** If Ollama is offline, n8n seamlessly falls back to the CLI's deterministic `fallback_body`. **Email (SMTP)** and **Home Assistant** run in parallel with `continueOnFail: true` on Home Assistant—guaranteeing Email delivery even if both the Ollama host and the Home Assistant host are unreachable simultaneously.

### 5.3 Live n8n Control Plane & Notification Experience

#### Published 8-Workflow Suite
All eight workflows are version-controlled under `n8n/workflows/`, imported inactive by default (`active: false`), tagged by infrastructure layer (`homelab`, `cluster-upgrader`, `lxc`, `vm`, `k3s`, `k8s-advisor`, `supervisor`, `security`), and published independently on the external n8n host:

![Published n8n workflows dashboard showing all eight active cluster-upgrader schedules](images/n8n-workflows-dashboard.jpg)

#### Visual Pipeline Layout & Fault-Tolerant Fan-Out
Each workflow follows the same compact two-row canvas pattern—triggering on schedule or manually, archiving raw JSON while piping compact JSON through `cluster-upgrader summarize`, suppressing silent no-op runs, calling local GPU Ollama with retries and fallback protection, and fanning out in parallel across notification channels:

![n8n workflow canvas for serial K3s Kubernetes patch upgrades showing fallback-safe Ollama triage and parallel notification fan-out](images/n8n-k3s-workflow-canvas.jpg)

#### Notification Channels, Escalation Tiers & Sample Output
Notifications are intentionally layered to prevent alert fatigue while guaranteeing visibility when human action is required:

| Channel | When It Fires | Purpose & Resilience |
| :--- | :--- | :--- |
| **Email (SMTP)** | Any applied upgrade, dry-run pending update, advisor/CVE alert, failure, or Sunday supervisor heartbeat | Primary durable audit trail containing the Ollama executive brief, deterministic node/package breakdown, and any verbatim copy-paste AI remediation/upgrade prompt. Runs independently of Home Assistant (`continueOnFail: true` on HA). |
| **Home Assistant Mobile Push** | Applied upgrades, dry-run pending updates, K8s advisor/CVE alerts, supervisor `warn`/`critical`, and any failure | Short, scannable mobile summary directing the operator to email only when deeper details or prompts are needed. |
| **Home Assistant Persistent Alert** | Strictly `action_required == true` (upgrade halts, supervisor `critical` drift/leftover `noout`, or new Homelab-Critical CVEs) | Pins a dismissible notification card on the Home Assistant dashboard (`cluster_upgrader_*` notification IDs) so high-priority incidents cannot be missed in a busy inbox. |

For every qualifying run, local GPU Ollama formats the deterministic `CompactUpgradeSummary` into three concise, scannable sections (**Outcome**, **Node Summary**, and **Operator Action**), while `cluster-upgrader`'s deterministic fallback body guarantees the exact same structured facts are delivered even if the GPU host is offline:

![Sample n8n and Ollama email notification summarizing Outcome, Node Summary, and Operator Action](images/n8n-email-notification-sample.png)

---

## 6. Failure Modes & Human Recovery Model

Per Invariant 8, `cluster-upgrader` never performs blind automated rollbacks. Instead, every failure halts deterministically and hands rich state to the human operator:

| Failure Scenario | Immediate Automated Behavior | Preserved State & Operator Recovery |
| :--- | :--- | :--- |
| **Active `vzdump` backup running** | Preflight fails before any mutation (exit `1`). | Zero cluster impact; retry after backup finishes or adjust schedule if weekly supervisor flags recurring collisions. |
| **Ceph degraded / unhealthy PGs** | Halts before starting or before advancing to next node. | Existing workloads untouched; run `ceph health detail` and let Ceph recover to `HEALTH_OK` + 100% clean PGs. |
| **Live migration fails** | Halts immediately; fetches Proxmox task log excerpt (`GET .../tasks/{upid}/log`); leaves K3s node cordoned. | Inspect `FailureDiagnostics.error_message` and `cordoned_k3s_nodes`; resolve issue and run `kubectl uncordon <node>`. |
| **Host reboot timeout** | Halts after SSH `boot_id` timeout; flags `ceph_noout_active: true`. | Migrated workloads stay running safely on healthy peer hosts; inspect host console/IPMI, restore host, and run `ceph osd unset noout`. |
| **GPU driver / `nvidia_uvm` breaks on VM kernel update** | `verify_gpu_and_services` fails post-reboot and halts immediately. | Diagnostics cite `nvidia-smi` / `nvidia_uvm` failure; inspect DKMS / Secure Boot MOK on the GPU VM. |
| **K3s binary SHA256 mismatch** | Halts at `download_and_verify_binary` **before** draining or replacing `/usr/local/bin/k3s`. | Running K3s node is 100% untouched; pre-upgrade `etcd-snapshot` remains saved. |
| **K3s service restart fails** | Halts immediately without touching remaining K3s nodes; leaves failed node cordoned. | Inspect `journalctl -u k3s` / `k3s-agent`; restore from the saved pre-upgrade `etcd-snapshot` if control-plane state was affected. |
| **Ollama or Home Assistant unreachable** | `continueOnFail: true` triggers deterministic fallback body and still delivers Email via SMTP. | Full alert and diagnostics still reach the operator's inbox out-of-band. |

---

## 7. Verification, Exit Codes & Operational Lifecycle

### 7.1 Deterministic Exit Code Contract

| Exit Code | Meaning | JSON Schema Emitted (`--json`) |
| :---: | :--- | :--- |
| **`0`** | Success (`discover`, `preflight` pass, `audit-k8s`, `weekly-digest`, `summarize`, or upgrade `succeeded` / `dry_run` / `up_to_date` / `skipped`) | Corresponding Pydantic v2 report model |
| **`1`** | Safety gate blocked or upgrade halted mid-run (`status: "failed"`) | Report model with populated `FailureDiagnostics` |
| **`2`** | Configuration validation error, parse error, or fatal API/auth connectivity failure | `CliErrorReport` |

### 7.2 Mocked Test Suite & Deployment Hygiene

- **170 Automated `pytest` Tests:** Every module, CLI subcommand, safety invariant, error-halt path, multi-arch OCI check, weekly drift check, SSVC homelab CVE criticality rule, and n8n workflow JSON structure/security guard is verified offline using stateful mocks and RFC 5737 documentation IPs (`198.51.100.x`) before any code touches live hardware.
- **Deliberate Deployment:** The external Linux host never auto-pulls `main` inside scheduled jobs. Tested updates are deployed explicitly via `git pull --ff-only origin main && .venv/bin/pip install .`, followed by a zero-mutation `--dry-run` verification before activating schedules.

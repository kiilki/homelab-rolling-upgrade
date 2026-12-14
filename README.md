# Homelab Rolling Upgrade Orchestrator (`cluster-upgrader`)

Deterministic Python CLI for safe, serial, zero-downtime rolling upgrades across a **Proxmox VE (Debian 13 `trixie`) + Ceph + K3s** homelab cluster.

- **Execution Plane (this repo):** Deterministic Python CLI (`proxmoxer`, `pydantic`, `typer`, OpenSSH, `kubectl`) that discovers live cluster topology dynamically at runtime.
- **Control Plane (external):** n8n invokes `cluster-upgrader` on a schedule and sends structured `--json` outputs/diagnostics to local Ollama for triage and notifications. **LLMs never generate or execute raw shell commands against live infrastructure.**
- **Architecture Deep Dive:** See the full [Technical Architecture White Paper](docs/ARCHITECTURE_WHITEPAPER.md) for system diagrams, all 9 safety invariants, layered upgrade flows, the 7-workflow weekly schedule, and failure-mode recovery tables.

---

## Core Safety Invariants

1. **Serial execution only:** Strictly one Proxmox VE node at a time.
2. **Ceph quorum & health gate:** Requires cluster quorum, `HEALTH_OK`, and 100% `active+clean` PGs (scrubbing allowed) before starting and before advancing. Brackets host reboots with Ceph `noout`.
3. **Active backup lock:** Aborts immediately if any `vzdump` backup task is running.
4. **Hardware passthrough, CPU compatibility & pinned guests:** Dynamically detects `hostpci*` (GPU), `usb*` (e.g., Zigbee dongles), `no-migrate`, and LXC guests for clean shutdown/restart instead of live migration. Matches CPU vendors (`amd` vs. `intel`) automatically for `cpu: host` VMs during live migration, and skips/aborts any host with a running `critical-pinned` guest.
5. **Pre-upgrade power-state snapshots:** Persists every guest's power state (`running` vs. `stopped`) and home node before evacuation, and restarts **only** guests that were `running` beforehand.
6. **K3s drain & uncordon:** Runs `kubectl drain <node> --ignore-daemonsets --delete-emptydir-data --timeout=300s` before moving/rebooting a K3s guest and `kubectl uncordon` only after post-recovery health verification passes.
7. **Non-interactive OS upgrades:** Always runs `apt-get dist-upgrade` with `DEBIAN_FRONTEND=noninteractive`, `--force-confdef`, and `--force-confold`.
8. **Halt on failure (no blind rollback):** On any failure, halts immediately, leaves migrated workloads running on healthy peers, and emits structured `FailureDiagnostics` JSON for human/Ollama triage.
9. **No automated major release jumps:** Blocks upgrades that cross a Proxmox VE or Debian major version (point releases only).

---

## Preparing the External Linux Device

Run `cluster-upgrader` (and n8n) on a **Linux machine outside your Proxmox cluster** (e.g., a mini-PC, Raspberry Pi, or standalone Linux box on the same LAN) so upgrading and rebooting any Proxmox node — including GPU/workstation or Ollama hosts — never terminates the orchestrator mid-run.

### 1. System Prerequisites

Install Python 3.12+, `venv`, `git`, OpenSSH client, and `kubectl`:

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv git openssh-client curl
```

Install `kubectl` (if not already present):

```bash
curl -LO "https://dl.k8s.io/release/$(curl -Ls https://dl.k8s.io/release/stable.txt)/bin/linux/$(dpkg --print-architecture)/kubectl"
sudo install -o root -g root -m 0755 kubectl /usr/local/bin/kubectl
rm -f kubectl
kubectl version --client
```

> **DNS tip:** If you run redundant DNS instances (e.g., two AdGuard instances on separate Proxmox nodes), configure **both** DNS server IPs on the external Linux device so name resolution continues uninterrupted while one host reboots.

### 2. Clone and Install `cluster-upgrader`

```bash
git clone <your-github-repo-url> ~/homelab-rolling-upgrade
cd ~/homelab-rolling-upgrade
python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install .
```

Verify installation:

```bash
.venv/bin/cluster-upgrader --help
```

### 3. Configure Proxmox VE API Token & Permissions

In the Proxmox Web UI under **Datacenter → Permissions**:

1. **Users → Add:** Create user `upgrader` in realm `pve` (`upgrader@pve`).
2. **API Tokens → Add:**
   - User: `upgrader@pve`
   - Token ID: `rolling-upgrade`
   - Keep **Privilege Separation** checked and save the generated secret immediately (shown once).
3. **Grant permissions on path `/` (with Propagate checked) to BOTH the user `upgrader@pve` and the token `upgrader@pve!rolling-upgrade`:**
   - **For read-only discovery, preflight, and `--dry-run`:** Role `PVEAuditor`.
   - **For live `--no-dry-run` rolling upgrades:** Create a least-privilege custom role (run once on any Proxmox node) and assign it on `/` to both the user and the token:
     ```bash
     pveum roleadd RollingUpgrader -privs "Sys.Audit,Sys.Modify,Sys.PowerMgmt,VM.Audit,VM.Migrate,VM.PowerMgmt,Datastore.Audit"
     pveum aclmod / -user upgrader@pve -role RollingUpgrader -propagate 1
     pveum aclmod / -token 'upgrader@pve!rolling-upgrade' -role RollingUpgrader -propagate 1
     ```

### 4. Set Up Passwordless SSH Key Access to Proxmox Nodes

Generate a dedicated SSH key on the external Linux device (without a passphrase for unattended `BatchMode=yes` execution, protected by `chmod 600`):

```bash
ssh-keygen -t ed25519 -f ~/.ssh/cluster_upgrader_ed25519 -N "" -C "cluster-upgrader"
chmod 600 ~/.ssh/cluster_upgrader_ed25519
cat ~/.ssh/cluster_upgrader_ed25519.pub
```

Because Proxmox/Debian typically keeps `PermitRootLogin prohibit-password` (blocking password-based `ssh-copy-id`), authorize the key through the **Proxmox Web UI → any single node → Shell** instead. On a Proxmox VE cluster, `/root/.ssh/authorized_keys` is symlinked to `/etc/pve/priv/authorized_keys` (`pmxcfs`), so adding the key **once** automatically replicates it to every cluster node:

```bash
# Run once in the Proxmox Web UI Shell on any single cluster node:
ls -l /root/.ssh/authorized_keys   # should symlink to /etc/pve/priv/authorized_keys
echo '<paste-entire-ssh-ed25519-pub-line-here>' >> /etc/pve/priv/authorized_keys
```

Back on the external Linux device, verify non-interactive SSH connectivity across all nodes (this also populates `~/.ssh/known_hosts`):

```bash
for host in <pve-node-1-ip> <pve-node-2-ip> <pve-node-3-ip> <pve-node-4-ip> <pve-node-5-ip>; do
  ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -i ~/.ssh/cluster_upgrader_ed25519 root@"$host" "hostname && uname -r"
done
```

> **Troubleshooting:** If a node rejects the key, confirm in `/etc/ssh/sshd_config` on that node that `PubkeyAuthentication yes` and `PermitRootLogin prohibit-password` (not `no`) are set.

### 5. Set Up K3s `kubeconfig`

Copy `/etc/rancher/k3s/k3s.yaml` from a K3s server node to the external Linux device. Because `root` SSH password login is typically disabled on Linux VMs, copy via your regular (non-root) SSH user with `sudo` (or push via `scp` from the K3s VM console):

```bash
mkdir -p ~/.config/cluster-upgrader ~/.local/state/cluster-upgrader/snapshots
ssh -t <k3s-user>@<k3s-server-ip> "sudo cat /etc/rancher/k3s/k3s.yaml" > ~/.config/cluster-upgrader/k3s.yaml
chmod 600 ~/.config/cluster-upgrader/k3s.yaml
```

Replace `127.0.0.1` with your K3s server IP (keeping the `https://` prefix!), then verify:

```bash
sed -i 's|https://127\.0\.0\.1:6443|https://<k3s-server-ip-or-vip>:6443|' ~/.config/cluster-upgrader/k3s.yaml
kubectl --kubeconfig ~/.config/cluster-upgrader/k3s.yaml get nodes
```

### 6. Create the Local Environment File (Never Commit to Git)

```bash
cp ~/homelab-rolling-upgrade/.env.example ~/.config/cluster-upgrader/proxmox.env
chmod 600 ~/.config/cluster-upgrader/proxmox.env
```

Edit `~/.config/cluster-upgrader/proxmox.env`:

```dotenv
# Primary Proxmox API host + comma-separated failover list across multiple PVE nodes
PROXMOX_HOST=<pve-node-1-ip>
PROXMOX_HOSTS=<pve-node-1-ip>,<pve-node-2-ip>,<pve-node-3-ip>
PROXMOX_PORT=8006
PROXMOX_USER=upgrader@pve
PROXMOX_TOKEN_NAME=rolling-upgrade
PROXMOX_TOKEN_VALUE=<your-api-token-secret>
# Set false if using Proxmox self-signed certificates, true with a trusted CA/ACME cert
PROXMOX_VERIFY_SSL=false
PROXMOX_TIMEOUT=15

# OpenSSH settings (node IPs are discovered dynamically from Proxmox /cluster/status)
SSH_USER=root
SSH_PORT=22
SSH_KEY_PATH=/home/<your-user>/.ssh/cluster_upgrader_ed25519
SSH_CONNECT_TIMEOUT=10
SSH_COMMAND_TIMEOUT=900
SSH_STRICT_HOST_KEY_CHECKING=accept-new
SSH_HOST_OVERRIDES={}

# K3s kubectl settings
K3S_KUBECONFIG=/home/<your-user>/.config/cluster-upgrader/k3s.yaml
K3S_KUBECTL_BIN=kubectl
K3S_DRAIN_TIMEOUT_SECONDS=300
K3S_READY_TIMEOUT_SECONDS=300

# Directory for persisted pre-upgrade guest power-state snapshots
CLUSTER_UPGRADER_SNAPSHOT_DIR=/home/<your-user>/.local/state/cluster-upgrader/snapshots

# Optional SSH settings for Linux VM guest OS upgrades (VM_SSH_KEY_PATH falls back to SSH_KEY_PATH)
VM_SSH_USER=<your-vm-linux-user>
VM_SSH_USE_SUDO=true
VM_SSH_HOST_OVERRIDES={}
VM_SSH_USER_OVERRIDES={}
```

> **Why `PROXMOX_HOSTS` matters:** When `cluster-upgrader` reboots the Proxmox node currently serving API requests, it automatically fails over to another healthy host listed in `PROXMOX_HOSTS` so status polling and Ceph `noout` cleanup never lose connectivity. Separate hosts with **commas** (no spaces); repeating `PROXMOX_HOST` inside `PROXMOX_HOSTS` is safe (deduplicated automatically).

---

## Running `cluster-upgrader`

All commands accept `--env-file` and `--json` (for n8n/Ollama consumption). State-changing commands **default to `--dry-run`**.

### 1. Read-Only Discovery & Preflight

```bash
ENV_FILE=~/.config/cluster-upgrader/proxmox.env
CLI=~/homelab-rolling-upgrade/.venv/bin/cluster-upgrader

# Inspect live cluster topology, Ceph health, passthrough devices, and guest dispositions
$CLI discover --env-file "$ENV_FILE"
$CLI discover --json --env-file "$ENV_FILE"

# Evaluate all preflight safety gates (cluster-wide or single node)
$CLI preflight --env-file "$ENV_FILE"
$CLI preflight --json --node pve4 --env-file "$ENV_FILE"
```

### 2. Dry-Run Simulation (Zero Mutations)

Always preview a node or cluster upgrade in `--dry-run` mode first:

```bash
# Single node dry-run
$CLI upgrade-node --node pve4 --dry-run --json --env-file "$ENV_FILE"

# Full cluster serial dry-run (example order placing the Ollama GPU node last)
$CLI upgrade-cluster \
  --order pve4,pve02,pve1,pve-storage,pve-calc \
  --dry-run \
  --json \
  --env-file "$ENV_FILE"
```

### 3. Live Serial Execution (`--no-dry-run`)

Start with a single non-critical node to validate the full workflow end-to-end. Add **`-v` / `--verbose`** to stream live timestamped progress to `stderr` while keeping `stdout` pure JSON:

```bash
$CLI upgrade-node \
  --node pve4 \
  --no-dry-run \
  --json -v \
  --env-file "$ENV_FILE" | tee ~/pve4-upgrade.json
```

Then run a serial rolling upgrade across the cluster (placing the Ollama GPU host last):

```bash
$CLI upgrade-cluster \
  --order pve4,pve02,pve-storage,pve1,pve-calc \
  --no-dry-run \
  --json -v \
  --env-file "$ENV_FILE" | tee ~/cluster-upgrade.json
```

Generate a compact Ollama-ready summary or plain-text digest from any saved JSON report:

```bash
$CLI summarize --input ~/cluster-upgrade.json         # human-readable digest
$CLI summarize --input ~/cluster-upgrade.json --json  # compact JSON for Ollama/n8n
```

Useful flags:
- `-v` / `--verbose` — stream live step-by-step progress to `stderr` (leaves `--json` on `stdout` untouched).
- `--skip-nodes pve1` — skip specific nodes during a cluster run.
- `--no-rebalance-back` — leave live-migrated guests on their healthy peer node instead of migrating them back to their home node after recovery.
- `--force-reboot` — reboot even if no new kernel or `/var/run/reboot-required` flag is detected.

### 4. Serial LXC Container OS Upgrades (`upgrade-lxcs`)

Upgrade running LXC containers (Debian/Ubuntu `apt-get` and Alpine `apk`) strictly one container at a time via `pct exec` over your existing Proxmox host SSH connection (no extra SSH keys needed inside containers):

```bash
# Preview pending updates across all running LXCs (zero mutations)
$CLI upgrade-lxcs --dry-run --json -v --env-file "$ENV_FILE"

# Upgrade all running LXCs serially (halting immediately on any error)
$CLI upgrade-lxcs --no-dry-run --json -v --env-file "$ENV_FILE" | tee ~/lxc-upgrade.json

# Compact summary of the LXC run
$CLI summarize --input ~/lxc-upgrade.json
```

LXC safety behavior & flags:
- **Serial ordering by `(node, vmid)`** naturally separates redundant LXC pairs hosted on different Proxmox nodes (e.g., primary and secondary DNS/VPN).
- **Cluster safety gates** (quorum, Ceph `HEALTH_OK`, and active `vzdump` lock) are re-verified before every container.
- **Pre-stopped containers & templates** are never started or modified (Invariant 5).
- **Opt-out tag:** Tag any LXC with `no-auto-upgrade` in Proxmox to skip it cleanly.
- **Restart policy:** Restarts an LXC (`pct reboot`) **only** when `/var/run/reboot-required` is present inside it (override with `--no-restart-if-required` or `--force-restart`), then verifies `running` status and `pct exec` responsiveness.
- **Major-release guard:** Blocks `base-files` and `proxmox-backup-server` major version jumps automatically.
- **Targeting:** Use `--vmids 101,107` to target specific LXCs or `--skip-vmids 103` to exclude specific LXCs.

> **PBS no-subscription tip:** On Debian 13 / PBS 4 containers without an Enterprise subscription, ensure `/etc/apt/sources.list.d/pbs-enterprise.sources` contains `Enabled: no` (and `pbs-no-subscription` is enabled) so `apt-get update` does not fail with `401 Unauthorized`.

### 5. Serial Linux VM Guest OS Upgrades (`upgrade-vms`)

Upgrade opt-in running Debian/Ubuntu QEMU VMs strictly serially over SSH — with dynamic IP discovery (K3s `InternalIP` → Proxmox QEMU Guest Agent → optional `VM_SSH_HOST_OVERRIDES`), K3s drain/uncordon before reboot, and post-reboot NVIDIA GPU / Ollama verification:

1. **Tag eligible VMs in Proxmox** with **`auto-upgrade`** (e.g., your K3s nodes and Ollama VM). Appliances (such as Home Assistant OS) and interactive desktops without `auto-upgrade` are skipped automatically.
2. **Authorize your SSH key & passwordless `sudo`** on each opt-in VM (reusing `~/.ssh/cluster_upgrader_ed25519.pub` from the external Linux device):
   ```bash
   # On each opt-in Linux VM (replace <user> with VM_SSH_USER):
   sudo tee /etc/sudoers.d/cluster-upgrader >/dev/null <<'EOF'
   <user> ALL=(root) NOPASSWD: /usr/bin/env DEBIAN_FRONTEND=noninteractive apt-get *, /usr/bin/apt-get *, /usr/bin/systemctl reboot, /usr/sbin/reboot, /usr/bin/true
   EOF
   sudo chmod 440 /etc/sudoers.d/cluster-upgrader
   ```
   *(And install `qemu-guest-agent` on non-K3s Linux VMs like Ollama so Proxmox reports their LAN IP dynamically.)*
3. **Preview with `--dry-run`, then execute live:**
   ```bash
   # Zero-mutation dry-run (checks sudo readiness, pending packages, and planned serial order)
   $CLI upgrade-vms --dry-run --json -v --env-file "$ENV_FILE" | tee ~/vm-dryrun.json
   $CLI summarize --input ~/vm-dryrun.json

   # Upgrade a single VM first (e.g. a K3s worker), or all 'auto-upgrade' tagged VMs
   $CLI upgrade-vms --vmids 111 --no-dry-run --json -v --env-file "$ENV_FILE"
   $CLI upgrade-vms --no-dry-run --json -v --env-file "$ENV_FILE" | tee ~/vm-live.json
   $CLI summarize --input ~/vm-live.json
   ```

VM safety behavior:
- **Dynamic ordering:** K3s workers → K3s control-plane/etcd → standard Linux VMs → GPU passthrough VMs last (keeps Ollama online to summarize earlier failures).
- **K3s drain/uncordon:** Drains before rebooting a K3s VM, waits for SSH `boot_id` change + `kubectl` `Ready=True`, and uncordons only after recovery.
- **GPU & Ollama post-check:** Verifies `nvidia-smi`, `nvidia_uvm` kernel module, and `ollama.service` after upgrading GPU VMs, halting immediately if a kernel update broke the driver.
- **Safety guards:** Re-verifies cluster quorum, Ceph `HEALTH_OK`, and active `vzdump` lock before every VM; never starts stopped VMs/templates (Invariant 5); blocks `base-files` major-release jumps (Invariant 9).

### 6. Serial K3s Kubernetes Version Rolling Upgrades (`upgrade-k3s`)

Upgrade K3s cluster nodes strictly serially (**control-plane first, workers second**) using SHA256-verified official K3s release binaries (no `curl | sh`, preserving all custom systemd flags and `/etc/rancher/k3s/config.yaml`):

1. **Add least-privilege K3s sudoers drop-in** on each K3s node (using the same `VM_SSH_USER` from Section 5):
   ```bash
   # On each K3s node (replace <user> with VM_SSH_USER):
   sudo tee /etc/sudoers.d/cluster-upgrader-k3s >/dev/null <<'EOF'
   <user> ALL=(root) NOPASSWD: /usr/local/bin/k3s etcd-snapshot save *, /usr/bin/install -o root -g root -m 0755 /tmp/k3s-upgrade.bin /usr/local/bin/k3s, /usr/bin/systemctl restart k3s, /usr/bin/systemctl restart k3s-agent
   EOF
   sudo chmod 440 /etc/sudoers.d/cluster-upgrader-k3s
   ```
2. **Preview with `--dry-run`, then execute live:**
   ```bash
   # Auto-discovers latest patch release in your cluster's current K3s minor channel (zero mutations)
   $CLI upgrade-k3s --dry-run --json -v --env-file "$ENV_FILE" | tee ~/k3s-dryrun.json
   $CLI summarize --input ~/k3s-dryrun.json

   # Apply safe patch-only rolling upgrade (control-plane first with etcd snapshot, then workers)
   $CLI upgrade-k3s --no-dry-run --json -v --env-file "$ENV_FILE" | tee ~/k3s-live.json
   $CLI summarize --input ~/k3s-live.json

   # Optional: explicit manual single-minor-step upgrade after reading Kubernetes release notes
   $CLI upgrade-k3s --target-version v1.37.1+k3s1 --allow-minor-jump --dry-run --json -v --env-file "$ENV_FILE"
   ```

K3s upgrade safety behavior:
- **Patch-only by default (Invariant 9):** Resolves the latest patch in the cluster's active minor channel and blocks minor/major jumps and downgrades automatically.
- **Pre-upgrade etcd snapshot:** Automatically runs `k3s etcd-snapshot save` on `etcd` nodes before replacing the binary.
- **SHA256 verification before drain:** Downloads and verifies the official `sha256sum-<arch>.txt` before draining or restarting any node.
- **Version-verified uncordon:** Waits until `kubectl get node` confirms **both** `Ready=True` **and** `kubeletVersion == target_version` before uncordoning.

### 7. Read-Only Kubernetes Update Advisor (`audit-k8s`)

Inspect live K3s versions (current patch + next minor/`stable`) and in-cluster workload images (pinned semver add-ons like MetalLB/Ceph-CSI + floating-tag apps like Home Assistant/Nginx Proxy Manager/Portainer/Grafana) without making any changes, and generate a sanitized copy-paste AI upgrade prompt:

```bash
# Full human-readable audit + copy-paste AI upgrade prompt
$CLI audit-k8s --env-file "$ENV_FILE"

# Print ONLY the copy-paste AI upgrade prompt (no IPs or secrets)
$CLI audit-k8s --prompt-only --env-file "$ENV_FILE"

# Structured JSON output for n8n/Ollama
$CLI audit-k8s --json --env-file "$ENV_FILE" | tee ~/k8s-audit.json
$CLI summarize --input ~/k8s-audit.json
```

### 8. Weekly Supervisor & Architectural Digest (`weekly-digest`)

Review the past 7 days of archived runs (`~/.local/state/cluster-upgrader/runs/`) alongside live Proxmox/Ceph/K3s cluster health to detect missed schedules, recurring failures, backup-window collisions, version skew, leftover `noout` / cordons, stacked K3s VMs (HA placement), and OS/major-upgrade debt:

```bash
# Full human-readable weekly scorecard + findings + AI architectural review prompt
$CLI weekly-digest --days 7 --env-file "$ENV_FILE"

# Print ONLY the copy-paste AI architectural review prompt (when findings/backlog exist)
$CLI weekly-digest --days 7 --prompt-only --env-file "$ENV_FILE"

# Structured JSON output for n8n/Ollama
$CLI weekly-digest --days 7 --json --env-file "$ENV_FILE" | tee ~/weekly-supervisor.json
$CLI summarize --input ~/weekly-supervisor.json
```

### 9. Critical CVE & CISA KEV Security Watchdog (`audit-cves`)

Dynamically build an SBOM of your running Proxmox VE, K3s, and Kubernetes workload stack, detect exposure dynamically (including Kubernetes `LoadBalancer` / `Ingress` services), and poll **OSV.dev** + **CISA KEV** using **homelab-adjusted SSVC criticality** (zero API keys):

- **Homelab Criticality vs. Global Severity:** Alerts default to `--min-severity critical` on **homelab risk** (network-reachable Critical/KEV flaws on internet-exposed services or core cluster infrastructure). Local-only kernel privilege escalations on a private single-owner homelab are automatically downgraded to `low` so routine weekly rolling upgrades handle them without waking you up.
- Optional `.env` exposure overrides: `CLUSTER_UPGRADER_CVE_INTERNET_EXPOSED` and `CLUSTER_UPGRADER_CVE_LAN_ONLY` (comma-separated component names/substrings).

```bash
# Read-only check for Homelab-Critical vulnerabilities matching your live stack
$CLI audit-cves --env-file "$ENV_FILE"

# Inspect downgraded local/LAN-only matches (or print only the AI remediation prompt)
$CLI audit-cves --min-severity low --env-file "$ENV_FILE"
$CLI audit-cves --prompt-only --env-file "$ENV_FILE"

# Deduplicated daily check (used by n8n to alert once per new Homelab-Critical CVE)
$CLI audit-cves --min-severity critical --record-seen --json --env-file "$ENV_FILE" | tee ~/cve-audit.json
$CLI summarize --input ~/cve-audit.json
```

---

## Exit Codes

| Exit Code | Meaning | JSON Output Model |
| :--- | :--- | :--- |
| `0` | Success (`discover`, `preflight` passed, `audit-k8s`, `audit-cves`, `weekly-digest`, `summarize`, or upgrade `succeeded` / `dry_run` / `up_to_date` / `skipped`) | `ClusterDiscoveryReport`, `PreflightReport`, `NodeUpgradeReport`, `ClusterUpgradeReport`, `LxcUpgradeClusterReport`, `VmUpgradeClusterReport`, `K3sClusterUpgradeReport`, `K8sAuditReport`, `CveAuditReport`, `WeeklySupervisorReport`, or `CompactUpgradeSummary` |
| `1` | Blocked by a preflight safety gate or halted mid-upgrade (`status: "failed"`) | `PreflightReport` or upgrade report with `diagnostics` |
| `2` | Configuration validation error, summary parse error, or fatal API connectivity/auth error | `CliErrorReport` |

---

## Optional: n8n + Ollama Automation (Home Assistant & Email)

You can run `cluster-upgrader` manually anytime **and/or** automate it through **n8n** on your external Linux device (e.g., Zorin OS on `kiilki-iMac`) with local **Ollama** summaries and dual notifications to **Home Assistant** and **Email (SMTP)**.

- **Native Node.js (`systemd`) is recommended on Zorin OS** so n8n's **Execute Command** node calls your existing `.venv/bin/cluster-upgrader`, `kubectl`, and `~/.ssh/cluster_upgrader_ed25519` directly with minimal RAM overhead.
- An optional `n8n/docker-compose.yml` is also included if you later move n8n to a dedicated Docker host.
- **Resilience design:**
  - `pve-calc` (Ollama) is placed last in `CLUSTER_UPGRADER_ORDER` so Ollama stays online during the first nodes.
  - Every Ollama HTTP node has `continueOnFail: true`, a 120s timeout (for cold VRAM loads), and bounded generation options (`num_ctx: 2048`, `num_predict: 500`) — if Ollama is unreachable, n8n falls back to the deterministic `fallback_body` from `cluster-upgrader summarize`.
  - **Email (SMTP)** and **Home Assistant** run in parallel with `continueOnFail: true` on Home Assistant — even if `pve1` (Home Assistant) and `pve-calc` (Ollama) are both down during a failure, your Email alert is still delivered.

### 1. Install Native n8n on External Linux (Zorin OS / Ubuntu / Debian)

Install **Node.js 24 LTS** (required by n8n 2.50+) and `n8n` (allowing the native binaries `isolated-vm` and `sqlite3`):

```bash
curl -fsSL https://deb.nodesource.com/setup_24.x | sudo -E bash -
sudo apt-get install -y nodejs build-essential
sudo npm install -g n8n \
  --allow-scripts=isolated-vm,sqlite3,@parcel/watcher,protobufjs,msgpackr-extract,ssh2,cpu-features
which n8n && n8n --version
```

### 2. Create the Local n8n Environment File (Never Commit to Git)

```bash
mkdir -p ~/.config/cluster-upgrader ~/.local/state/cluster-upgrader/runs
cat <<'EOF' > ~/.config/cluster-upgrader/n8n.env
# Allow n8n workflow expressions to read $env.* variables and enable Execute Command (n8n 2.x)
N8N_BLOCK_ENV_ACCESS_IN_NODE=false
NODES_EXCLUDE=[]
N8N_HOST=127.0.0.1
N8N_PORT=5678
N8N_SECURE_COOKIE=false
GENERIC_TIMEZONE=Europe/Helsinki
TZ=Europe/Helsinki

# cluster-upgrader paths & serial order (Ollama host last)
CLUSTER_UPGRADER_BIN=/home/<your-user>/homelab-rolling-upgrade/.venv/bin/cluster-upgrader
CLUSTER_UPGRADER_ENV_FILE=/home/<your-user>/.config/cluster-upgrader/proxmox.env
CLUSTER_UPGRADER_RUNS_DIR=/home/<your-user>/.local/state/cluster-upgrader/runs
CLUSTER_UPGRADER_ORDER=pve4,pve02,pve-storage,pve1,pve-calc
# Optional: comma-separated LXC VMIDs to skip during the scheduled LXC workflow
# CLUSTER_UPGRADER_LXC_SKIP_VMIDS=103

# Local Ollama API (GPU host — use exact tag from `ollama list`)
OLLAMA_BASE_URL=http://<ollama-vm-ip>:11434
OLLAMA_MODEL=llama3.1:latest

# Home Assistant notifications (no spaces around '='; omit ':8123' if behind HTTPS reverse proxy)
HA_BASE_URL=https://<home-assistant-host>
HA_NOTIFY_SERVICE=mobile_app_<your_phone>
HA_LONG_LIVED_TOKEN=<your-ha-long-lived-access-token>

# Email addresses (use the same authenticated address as your SMTP provider; no local SMTP server required)
NOTIFY_EMAIL_FROM=you@example.com
NOTIFY_EMAIL_TO=you@example.com
EOF
chmod 600 ~/.config/cluster-upgrader/n8n.env
```

> **Finding your Home Assistant values (no spaces around `=` in `.env`):**
> - **Long-Lived Access Token:** Home Assistant UI → user profile (bottom-left) → **Security** → **Long-Lived Access Tokens → Create Token**.
> - **Verify URL & list exact `HA_NOTIFY_SERVICE` names from the CLI:**
>   ```bash
>   source ~/.config/cluster-upgrader/n8n.env
>   curl -sS -H "Authorization: Bearer $HA_LONG_LIVED_TOKEN" "$HA_BASE_URL/api/services" \
>     | python3 -c 'import sys, json; data = json.load(sys.stdin); print("\n".join(sorted(next(d["services"] for d in data if d["domain"] == "notify").keys())))'
>   ```
>   Use the exact `mobile_app_...` line printed for your phone (or `persistent_notification` if no mobile app is registered).

### 3. Run n8n as a Lightweight `systemd` User Service

```bash
mkdir -p ~/.config/systemd/user
N8N_BIN="$(which n8n)"
cat <<EOF > ~/.config/systemd/user/n8n.service
[Unit]
Description=n8n workflow automation for cluster-upgrader
After=network-online.target

[Service]
Type=simple
EnvironmentFile=%h/.config/cluster-upgrader/n8n.env
ExecStart=${N8N_BIN} start
Restart=on-failure
RestartSec=10

[Install]
WantedBy=default.target
EOF

systemctl --user daemon-reload
systemctl --user enable --now n8n.service
systemctl --user status n8n.service
```

> **On-demand vs. 24/7 on Zorin OS:**
> - **On-demand:** Boot the iMac whenever you want to check or run upgrades, open `http://127.0.0.1:5678`, and click **Test workflow** / **Execute Workflow**.
> - **Scheduled overnight runs (24/7):** Set **Zorin Settings → Power → Automatic Suspend = Off** (screen blanking can remain on) and run `sudo loginctl enable-linger "$USER"` so `n8n.service` starts automatically at boot even without desktop login.

### 4. Import Workflows & Configure SMTP in n8n UI

1. Open `http://127.0.0.1:5678` in your browser (or access it cleanly from another workstation via an SSH tunnel without exposing n8n on the LAN: `ssh -L 5678:127.0.0.1:5678 <user>@<external-linux-ip>`, which also avoids Apple Magic Mouse horizontal-scroll canvas drift on Zorin OS).
2. Import the workflows from this repo (**Workflows → Import from File**):
   - [n8n/workflows/weekly-dry-run-digest.json](n8n/workflows/weekly-dry-run-digest.json) — scheduled weekly PVE host dry-run check → Ollama summary → Email + Home Assistant push (silent when all nodes are `up_to_date`).
   - [n8n/workflows/live-rolling-upgrade.json](n8n/workflows/live-rolling-upgrade.json) — preflight gate → live serial PVE host upgrade (Sun 03:00) → wait 75s for Ollama (with retries) → Ollama summary/triage → Email + Home Assistant push + pinned Home Assistant dashboard alert on failure.
   - [n8n/workflows/lxc-rolling-upgrade.json](n8n/workflows/lxc-rolling-upgrade.json) — separate maintenance window (Tue 03:00) for serial LXC container OS upgrades (`upgrade-lxcs --no-dry-run`) → Ollama summary/triage → Email + Home Assistant push + pinned Home Assistant dashboard alert on failure (silent when all LXCs are `up_to_date`).
   - [n8n/workflows/vm-rolling-upgrade.json](n8n/workflows/vm-rolling-upgrade.json) — separate maintenance window (Thu 03:00) for opt-in `auto-upgrade` Linux QEMU VM OS upgrades (`upgrade-vms --no-dry-run`) → wait 75s for Ollama VM boot (with retries) → Ollama summary/triage → Email + Home Assistant push + pinned Home Assistant dashboard alert on failure (silent when all VMs are `up_to_date`).
   - [n8n/workflows/k3s-rolling-upgrade.json](n8n/workflows/k3s-rolling-upgrade.json) — separate maintenance window (Fri 03:00) for patch-only serial K3s upgrades (`upgrade-k3s --no-dry-run`) → Ollama summary/triage → Email + Home Assistant push + pinned Home Assistant dashboard alert on failure (silent when all K3s nodes are `up_to_date`).
   - [n8n/workflows/k8s-update-advisor.json](n8n/workflows/k8s-update-advisor.json) — read-only weekly K8s update advisor (Sat 19:00) running `audit-k8s --json` → Ollama short summary + verbatim copy-paste AI upgrade prompt emailed when updates are waiting (silent when everything is current).
   - [n8n/workflows/weekly-supervisor-digest.json](n8n/workflows/weekly-supervisor-digest.json) — read-only Sunday evening supervisor (Sun 18:00) running `weekly-digest --days 7 --json` → always sends a calm Sunday heartbeat email (Ollama executive review + deterministic scorecard + verbatim AI Architectural Review Prompt when warranted); pings Home Assistant only on `warn`/`critical` and pins a dashboard alert on `critical`.
   - [n8n/workflows/cve-security-watchdog.json](n8n/workflows/cve-security-watchdog.json) — daily 08:00 Critical CVE & CISA KEV watchdog running `audit-cves --min-severity critical --record-seen --json` → silent when 0 new Critical/KEV vulnerabilities match your live stack; alerts via Ollama impact brief + Email + Home Assistant push + pinned HA Security Alert (`cluster_upgrader_cve_alert`) with a verbatim AI remediation prompt when a new match appears.
3. Configure SMTP directly inside the **Send Email** node (**Credential to connect with → Create new credential**):
   - Use your regular email provider's SMTP (e.g., Gmail `smtp.gmail.com`, port `465`, SSL/TLS `On`, with a 16-character App Password).
   - Leave **Client Host Name** blank, and set `NOTIFY_EMAIL_FROM` in `n8n.env` to the same email address you authenticate with.
   - Select that same saved SMTP credential in the other workflows' **Send Email Report** nodes.
4. **Test safely first:** Run **Weekly Dry-Run Digest** manually via **Execute Workflow** to verify `cluster-upgrader`, Ollama, Email, and Home Assistant end-to-end before activating any live schedule. *(All workflows import as inactive by default.)*

### 5. Ollama GPU Stability Checklist (For Passthrough GPU VMs)

If Ollama falls back to `100% CPU`, times out, or drops from `ollama ps` after a request:
1. **Use DKMS (`-open` for RTX 50-series / Blackwell) + `linux-headers-generic`** inside the Ollama VM so guest kernel updates never leave `nvidia` modules missing:
   ```bash
   sudo apt-get install -y linux-headers-generic nvidia-dkms-<ver>-open
   ```
   *(If UEFI Secure Boot is enabled in Proxmox, enroll the one-time MOK key on reboot.)*
2. **Confirm both `nvidia` and `nvidia_uvm` are loaded** (`lsmod | grep nvidia`) — `nvidia-smi` works with only `nvidia`, but CUDA/Ollama requires `nvidia_uvm` as well.
3. **Verify GPU offload and cgroup memory limits** inside the Ollama VM:
   ```bash
   ollama ps                                          # should show "100% GPU", not "100% CPU"
   systemctl cat ollama | grep -i -E "Memory|Limit"   # check for restrictive MemoryMax limits
   sudo dmesg | grep -i -E "oom|killed process"       # check if llama-server was OOM-killed
   ```
4. **Model storage speed:** Loading a 5+ GB model cold over a slow mount can take 30–45s; storing active models on local NVMe/SSD (or setting `OLLAMA_KEEP_ALIVE` appropriately) keeps inference under a few seconds.

---

## Updating from GitHub on the External Linux Device

Deploy tested updates deliberately rather than auto-pulling `main` inside a scheduled job:

```bash
cd ~/homelab-rolling-upgrade
git fetch origin
git pull --ff-only origin main
.venv/bin/pip install .
```

---

## Local Development & Mock Testing

Always build and verify changes with mocked `pytest` tests before touching live infrastructure:

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -v
```

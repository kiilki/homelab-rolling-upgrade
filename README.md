# Homelab Rolling Upgrade Orchestrator (`cluster-upgrader`)

Deterministic Python CLI for safe, serial, zero-downtime rolling upgrades across a **Proxmox VE (Debian 13 `trixie`) + Ceph + K3s** homelab cluster.

- **Execution Plane (this repo):** Deterministic Python CLI (`proxmoxer`, `pydantic`, `typer`, OpenSSH, `kubectl`) that discovers live cluster topology dynamically at runtime.
- **Control Plane (external):** n8n invokes `cluster-upgrader` on a schedule and sends structured `--json` outputs/diagnostics to local Ollama for triage and notifications. **LLMs never generate or execute raw shell commands against live infrastructure.**

---

## Core Safety Invariants

1. **Serial execution only:** Strictly one Proxmox VE node at a time.
2. **Ceph quorum & health gate:** Requires cluster quorum, `HEALTH_OK`, and 100% `active+clean` PGs (scrubbing allowed) before starting and before advancing. Brackets host reboots with Ceph `noout`.
3. **Active backup lock:** Aborts immediately if any `vzdump` backup task is running.
4. **Hardware passthrough & pinned guests:** Dynamically detects `hostpci*` (GPU), `usb*` (e.g., Zigbee dongles), `no-migrate`, and LXC guests for clean shutdown/restart instead of live migration. Skips/aborts any host with a running `critical-pinned` guest.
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

Copy `/etc/rancher/k3s/k3s.yaml` from a K3s server node to the external Linux device:

```bash
mkdir -p ~/.config/cluster-upgrader ~/.local/state/cluster-upgrader/snapshots
scp root@<k3s-server-ip>:/etc/rancher/k3s/k3s.yaml ~/.config/cluster-upgrader/k3s.yaml
chmod 600 ~/.config/cluster-upgrader/k3s.yaml
```

Edit `~/.config/cluster-upgrader/k3s.yaml` and replace `https://127.0.0.1:6443` with `https://<k3s-server-ip-or-vip>:6443`, then verify:

```bash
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
```

> **Why `PROXMOX_HOSTS` matters:** When `cluster-upgrader` reboots the Proxmox node currently serving API requests, it automatically fails over to another healthy host listed in `PROXMOX_HOSTS` so status polling and Ceph `noout` cleanup never lose connectivity.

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

Start with a single non-critical node to validate the full workflow end-to-end:

```bash
$CLI upgrade-node \
  --node pve4 \
  --no-dry-run \
  --json \
  --snapshot-dir ~/.local/state/cluster-upgrader/snapshots \
  --env-file "$ENV_FILE"
```

Then run a serial rolling upgrade across the cluster:

```bash
$CLI upgrade-cluster \
  --order pve4,pve02,pve1,pve-storage,pve-calc \
  --no-dry-run \
  --json \
  --snapshot-dir ~/.local/state/cluster-upgrader/snapshots \
  --env-file "$ENV_FILE"
```

Useful flags:
- `--skip-nodes pve1` — skip specific nodes during a cluster run.
- `--no-rebalance-back` — leave live-migrated guests on their healthy peer node instead of migrating them back to their home node after recovery.
- `--force-reboot` — reboot even if no new kernel or `/var/run/reboot-required` flag is detected.

---

## Exit Codes & n8n Integration

| Exit Code | Meaning | JSON Output Model |
| :--- | :--- | :--- |
| `0` | Success (`discover`, `preflight` passed, or upgrade `succeeded` / `dry_run` / `up_to_date` / `skipped`) | `ClusterDiscoveryReport`, `PreflightReport`, `NodeUpgradeReport`, or `ClusterUpgradeReport` |
| `1` | Blocked by a preflight safety gate or halted mid-upgrade (`status: "failed"`) | `PreflightReport` or upgrade report with `diagnostics` |
| `2` | Configuration validation error or fatal API connectivity/auth error | `CliErrorReport` |

### n8n Workflow Tips
- Invoke the CLI via an n8n **Execute Command** node with `--json` and parse stdout as JSON.
- Place your **Ollama GPU host** (e.g., `pve-calc`) last in `--order`, and add a fallback notification branch in n8n: if Ollama is unreachable (for instance, if `pve-calc` failed recovery), send the raw `diagnostics` JSON directly via email/Telegram/Discord/ntfy so alerts are never dropped.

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

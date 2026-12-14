"""Unit tests for serial Linux VM guest OS upgrades, K3s drain, and GPU/Ollama checks."""

from __future__ import annotations

from dataclasses import dataclass, field

from cluster_upgrader.config import VmSshSettings
from cluster_upgrader.k3s_client import K3sClient
from cluster_upgrader.models import CommandResult, UpgradeStatus
from cluster_upgrader.proxmox_client import ReadOnlyProxmoxClient
from cluster_upgrader.vm_upgrader import (
    VmUpgradeOrchestrator,
    detect_vm_major_release_jump,
)
from tests.conftest import FakeK3sRunner, build_writable_mock_proxmox_api


@dataclass
class FakeVmSpec:
    """Simulated Linux VM state for FakeVmSshRunner."""

    package_manager: str = "apt"
    os_id: str = "ubuntu"
    os_version_id: str = "26.04"
    os_codename: str = "resolute"
    base_files_installed: str = "13ubuntu10.1"
    base_files_candidate: str = "13ubuntu10.2"
    upgradable_packages: list[str] = field(default_factory=list)
    running_kernel: str = "6.14.0-10-generic"
    latest_kernel_before: str = "6.14.0-10-generic"
    latest_kernel_after: str = "6.14.0-10-generic"
    reboot_required_before: bool = False
    reboot_required_after: bool = False
    boot_id_sequence: list[str] = field(default_factory=lambda: ["vm-boot-1", "vm-boot-2"])
    sudo_ok: bool = True
    fail_upgrade: bool = False
    has_nvidia_smi: bool = False
    nvidia_smi_ok: bool = True
    nvidia_uvm_loaded: bool = True
    ollama_enabled: bool = False
    ollama_active: bool = True


class FakeVmSshRunner:
    """Deterministic fake SSH runner keyed by VM IP for VmUpgradeOrchestrator tests."""

    def __init__(self, specs_by_host: dict[str, FakeVmSpec]) -> None:
        self.specs = specs_by_host
        self._boot_indices: dict[str, int] = {host: 0 for host in specs_by_host}
        self.commands: list[tuple[str, str]] = []
        self.upgraded_hosts: list[str] = []
        self.rebooted_hosts: list[str] = []
        self.refreshed_hosts: list[str] = []

    def __call__(self, command: list[str], timeout: int) -> CommandResult:
        target = command[-2]
        host = target.split("@", 1)[1] if "@" in target else target
        remote_cmd = command[-1]
        self.commands.append((target, remote_cmd))

        if host not in self.specs:
            return CommandResult(command=list(command), returncode=255, stderr=f"Unreachable: {host}")
        spec = self.specs[host]

        if "command -v apt-get" in remote_cmd:
            return CommandResult(command=list(command), returncode=0, stdout=f"{spec.package_manager}\n")

        if "cat /etc/os-release" in remote_cmd:
            return CommandResult(
                command=list(command),
                returncode=0,
                stdout=(
                    f"ID={spec.os_id}\n"
                    f'VERSION_ID="{spec.os_version_id}"\n'
                    f"VERSION_CODENAME={spec.os_codename}\n"
                ),
            )

        if remote_cmd == "sudo -n true":
            return CommandResult(
                command=list(command),
                returncode=0 if spec.sudo_ok else 1,
                stderr="" if spec.sudo_ok else "sudo: a password is required",
            )

        if "apt-get update" in remote_cmd:
            self.refreshed_hosts.append(host)
            return CommandResult(command=list(command), returncode=0, stdout="Hit:1 archive.ubuntu.com\n")

        if remote_cmd == "apt-cache policy base-files":
            return CommandResult(
                command=list(command),
                returncode=0,
                stdout=(
                    "base-files:\n"
                    f"  Installed: {spec.base_files_installed}\n"
                    f"  Candidate: {spec.base_files_candidate}\n"
                ),
            )

        if remote_cmd == "apt-get -s dist-upgrade":
            lines = [f"Inst {pkg} [1.0] (1.1 Repo)" for pkg in spec.upgradable_packages]
            return CommandResult(command=list(command), returncode=0, stdout="\n".join(lines) + "\n")

        if remote_cmd == "uname -r":
            return CommandResult(command=list(command), returncode=0, stdout=f"{spec.running_kernel}\n")

        if "/boot/vmlinuz-*" in remote_cmd:
            kernel = (
                spec.latest_kernel_after if host in self.upgraded_hosts else spec.latest_kernel_before
            )
            return CommandResult(command=list(command), returncode=0, stdout=f"{kernel}\n")

        if "/var/run/reboot-required" in remote_cmd:
            flag = (
                spec.reboot_required_after
                if host in self.upgraded_hosts
                else spec.reboot_required_before
            )
            return CommandResult(command=list(command), returncode=0, stdout="yes\n" if flag else "no\n")

        if "dist-upgrade" in remote_cmd:
            if spec.fail_upgrade:
                return CommandResult(
                    command=list(command),
                    returncode=100,
                    stderr="E: Sub-process /usr/bin/dpkg returned an error code (1)",
                )
            self.upgraded_hosts.append(host)
            return CommandResult(command=list(command), returncode=0, stdout="Upgraded.\n")

        if remote_cmd == "cat /proc/sys/kernel/random/boot_id":
            idx = min(self._boot_indices[host], len(spec.boot_id_sequence) - 1)
            self._boot_indices[host] += 1
            val = spec.boot_id_sequence[idx]
            if val == "__SSH_DOWN__":
                return CommandResult(command=list(command), returncode=255, stderr="Connection refused")
            return CommandResult(command=list(command), returncode=0, stdout=f"{val}\n")

        if "systemctl reboot" in remote_cmd:
            self.rebooted_hosts.append(host)
            return CommandResult(command=list(command), returncode=255, stderr="Connection closed by remote host")

        if "command -v nvidia-smi" in remote_cmd:
            return CommandResult(
                command=list(command),
                returncode=0,
                stdout="yes\n" if spec.has_nvidia_smi else "no\n",
            )

        if "nvidia-smi --query-gpu=name" in remote_cmd:
            if spec.nvidia_smi_ok:
                return CommandResult(
                    command=list(command),
                    returncode=0,
                    stdout="NVIDIA GeForce RTX 5060 Ti\n",
                )
            return CommandResult(
                command=list(command),
                returncode=1,
                stderr="NVIDIA-SMI has failed because it couldn't communicate with the NVIDIA driver.",
            )

        if "lsmod | grep -q '^nvidia_uvm'" in remote_cmd:
            return CommandResult(
                command=list(command),
                returncode=0 if spec.nvidia_uvm_loaded else 1,
            )

        if "systemctl is-enabled ollama" in remote_cmd:
            return CommandResult(
                command=list(command),
                returncode=0,
                stdout="yes\n" if spec.ollama_enabled else "no\n",
            )

        if remote_cmd == "systemctl is-active ollama":
            return CommandResult(
                command=list(command),
                returncode=0 if spec.ollama_active else 3,
                stdout="active\n" if spec.ollama_active else "inactive\n",
            )

        return CommandResult(command=list(command), returncode=1, stderr=f"Unexpected VM SSH: {remote_cmd}")


def _build_vm_cluster_api():
    resources = [
        # K3s control-plane (tagged auto-upgrade)
        {"type": "qemu", "vmid": 108, "name": "K8s-node-1", "node": "pve1", "status": "running", "template": 0, "tags": "auto-upgrade;k3s"},
        # K3s worker (tagged auto-upgrade)
        {"type": "qemu", "vmid": 110, "name": "k8s-node-2", "node": "pve02", "status": "running", "template": 0, "tags": "auto-upgrade;k3s"},
        # GPU Ollama VM (tagged auto-upgrade, has hostpci0 -> should be ordered LAST)
        {"type": "qemu", "vmid": 104, "name": "Ollama", "node": "pve-calc", "status": "running", "template": 0, "tags": "auto-upgrade;gpu"},
        # HAOS appliance (untagged -> safely skipped!)
        {"type": "qemu", "vmid": 100, "name": "haos17-3", "node": "pve1", "status": "running", "template": 0, "tags": "community-script"},
        # User workstation (untagged -> safely skipped!)
        {"type": "qemu", "vmid": 109, "name": "VM 109", "node": "pve1", "status": "running", "template": 0, "tags": ""},
        # Pre-stopped VM (never touched - Invariant 5)
        {"type": "qemu", "vmid": 302, "name": "gpu-sandbox-off", "node": "pve-calc", "status": "stopped", "template": 0, "tags": "auto-upgrade"},
    ]
    configs = {
        ("pve1", "qemu", 108): {"name": "K8s-node-1", "tags": "auto-upgrade;k3s"},
        ("pve02", "qemu", 110): {"name": "k8s-node-2", "tags": "auto-upgrade;k3s"},
        ("pve-calc", "qemu", 104): {"name": "Ollama", "hostpci0": "0000:01:00,pcie=1", "tags": "auto-upgrade;gpu"},
        ("pve1", "qemu", 100): {"name": "haos17-3", "usb0": "host=10c4:ea60", "tags": "community-script"},
        ("pve1", "qemu", 109): {"name": "VM 109", "hostpci0": "0000:07:00,pcie=1"},
        ("pve-calc", "qemu", 302): {"name": "gpu-sandbox-off", "hostpci0": "0000:02:00,pcie=1", "tags": "auto-upgrade"},
    }
    api = build_writable_mock_proxmox_api(resources=resources, guest_configs=configs)
    # QEMU guest agent IP for Ollama VM (104), ignoring lo and docker0
    api._routes["/nodes/pve-calc/qemu/104/agent/network-get-interfaces"] = {
        "result": [
            {"name": "lo", "ip-addresses": [{"ip-address": "127.0.0.1", "ip-address-type": "ipv4"}]},
            {"name": "docker0", "ip-addresses": [{"ip-address": "172.17.0.1", "ip-address-type": "ipv4"}]},
            {"name": "ens18", "ip-addresses": [{"ip-address": "198.51.100.26", "ip-address-type": "ipv4"}]},
        ]
    }
    return api


def _build_k3s_runner_with_roles() -> FakeK3sRunner:
    runner = FakeK3sRunner(node_names=["k8s-node-1", "k8s-node-2"])
    # Mark k8s-node-1 as control-plane + etcd; k8s-node-2 remains worker
    runner.nodes["k8s-node-1"]["metadata"]["labels"] = {
        "node-role.kubernetes.io/control-plane": "true",
        "node-role.kubernetes.io/etcd": "true",
    }
    return runner


def test_detect_vm_major_release_jump_debian_and_ubuntu() -> None:
    # Ubuntu point release allowed (base-files 13ubuntu10.1 -> 13ubuntu10.2)
    assert detect_vm_major_release_jump(
        os_id="ubuntu",
        os_version_id="24.04",
        base_files_installed="13ubuntu10.1",
        base_files_candidate="13ubuntu10.2",
    ) == (False, None)

    # Ubuntu major release jump blocked (13ubuntu* -> 14ubuntu*)
    blocked, reason = detect_vm_major_release_jump(
        os_id="ubuntu",
        os_version_id="24.04",
        base_files_installed="13ubuntu10.2",
        base_files_candidate="14ubuntu1",
    )
    assert blocked is True
    assert reason is not None and "base-files" in reason

    # Debian major release jump blocked (12 -> 13)
    blocked_deb, _ = detect_vm_major_release_jump(
        os_id="debian",
        os_version_id="12",
        base_files_installed="12.4+deb12u7",
        base_files_candidate="13.0",
    )
    assert blocked_deb is True


def test_upgrade_vms_dry_run_orders_workers_cp_gpu_last_and_skips_untagged_and_stopped() -> None:
    api = _build_vm_cluster_api()
    k3s_runner = _build_k3s_runner_with_roles()
    # k8s-node-1 = 198.51.100.51, k8s-node-2 = 198.51.100.52, Ollama = 198.51.100.26
    ssh_runner = FakeVmSshRunner(
        {
            "198.51.100.51": FakeVmSpec(upgradable_packages=["openssl"]),
            "198.51.100.52": FakeVmSpec(upgradable_packages=["linux-image-6.14.0-11-generic"]),
            "198.51.100.26": FakeVmSpec(
                upgradable_packages=["nvidia-dkms-595-open"],
                has_nvidia_smi=True,
                ollama_enabled=True,
            ),
        }
    )
    orchestrator = VmUpgradeOrchestrator(
        read_client=ReadOnlyProxmoxClient(api=api),
        vm_ssh_settings=VmSshSettings(user="ops", use_sudo=True),
        k3s_client=K3sClient(runner=k3s_runner, sleep_fn=lambda _: None),
        runner=ssh_runner,
        sleep_fn=lambda _: None,
    )

    report = orchestrator.upgrade_vms(dry_run=True)

    assert report.status == UpgradeStatus.DRY_RUN
    # Dynamic serial order: K3s worker (110) -> K3s control-plane (108) -> GPU Ollama (104) LAST!
    assert report.planned_vmids == [110, 108, 104]
    # HAOS (100) and desktop (109) are untagged -> untouched!
    assert report.skipped_untagged_vmids == [100, 109]
    # Stopped VM (302) -> untouched (Invariant 5)!
    assert report.skipped_stopped_vmids == [302]
    # Zero mutations in dry-run
    assert api.recorded_writes == []
    assert ssh_runner.refreshed_hosts == []
    assert ssh_runner.upgraded_hosts == []
    assert ssh_runner.rebooted_hosts == []
    assert not any("drain" in cmd for cmd in k3s_runner.commands)


def test_upgrade_vms_live_drains_k3s_on_reboot_and_verifies_gpu_ollama() -> None:
    api = _build_vm_cluster_api()
    k3s_runner = _build_k3s_runner_with_roles()
    k3s_runner.nodes["k8s-node-2"]["status"]["nodeInfo"] = {"bootID": "b-new"}
    ssh_runner = FakeVmSshRunner(
        {
            # K3s worker needs reboot (new kernel) -> MUST drain, reboot, wait Ready, uncordon
            "198.51.100.52": FakeVmSpec(
                upgradable_packages=["linux-image-6.14.0-11-generic"],
                latest_kernel_after="6.14.0-11-generic",
                reboot_required_after=True,
                boot_id_sequence=["b-old", "__SSH_DOWN__", "b-new"],
            ),
            # K3s control-plane only upgrades curl (no reboot) -> no unnecessary drain/reboot
            "198.51.100.51": FakeVmSpec(upgradable_packages=["curl"]),
            # Ollama GPU VM upgrades kernel + reboots -> must pass nvidia-smi, nvidia_uvm, and ollama.service
            "198.51.100.26": FakeVmSpec(
                upgradable_packages=["linux-image-6.14.0-11-generic", "openssl"],
                latest_kernel_after="6.14.0-11-generic",
                reboot_required_after=True,
                boot_id_sequence=["gpu-b1", "gpu-b2"],
                has_nvidia_smi=True,
                nvidia_smi_ok=True,
                nvidia_uvm_loaded=True,
                ollama_enabled=True,
                ollama_active=True,
            ),
        }
    )
    orchestrator = VmUpgradeOrchestrator(
        read_client=ReadOnlyProxmoxClient(api=api),
        vm_ssh_settings=VmSshSettings(user="ops", use_sudo=True),
        k3s_client=K3sClient(runner=k3s_runner, sleep_fn=lambda _: None),
        runner=ssh_runner,
        sleep_fn=lambda _: None,
    )

    report = orchestrator.upgrade_vms(dry_run=False)

    assert report.status == UpgradeStatus.SUCCEEDED
    assert ssh_runner.upgraded_hosts == ["198.51.100.52", "198.51.100.51", "198.51.100.26"]
    assert ssh_runner.rebooted_hosts == ["198.51.100.52", "198.51.100.26"]
    # Verify non-interactive sudo -n env was used for non-root user
    assert any(
        "sudo -n env DEBIAN_FRONTEND=noninteractive" in cmd for _, cmd in ssh_runner.commands
    )
    # K3s worker 110 was drained and uncordoned cleanly
    assert any("drain" in cmd and "k8s-node-2" in cmd for cmd in k3s_runner.commands)
    assert any("uncordon" in cmd and "k8s-node-2" in cmd for cmd in k3s_runner.commands)

    by_vmid = {r.vmid: r for r in report.vm_reports}
    assert by_vmid[110].rebooted is True
    assert by_vmid[108].rebooted is False
    assert by_vmid[104].rebooted is True
    assert by_vmid[104].gpu_verified is True
    assert by_vmid[104].ollama_verified is True


def test_upgrade_vms_halts_when_nvidia_uvm_fails_after_gpu_vm_reboot() -> None:
    api = _build_vm_cluster_api()
    ssh_runner = FakeVmSshRunner(
        {
            "198.51.100.26": FakeVmSpec(
                upgradable_packages=["linux-image-6.14.0-11-generic"],
                reboot_required_after=True,
                has_nvidia_smi=True,
                nvidia_smi_ok=True,
                nvidia_uvm_loaded=False,  # Simulates missing nvidia_uvm module!
                ollama_enabled=True,
            )
        }
    )
    orchestrator = VmUpgradeOrchestrator(
        read_client=ReadOnlyProxmoxClient(api=api),
        vm_ssh_settings=VmSshSettings(user="ops", use_sudo=True),
        runner=ssh_runner,
        sleep_fn=lambda _: None,
    )

    report = orchestrator.upgrade_vms(dry_run=False, vmids=[104])

    assert report.status == UpgradeStatus.FAILED
    assert report.halted_on_vmid == 104
    assert report.diagnostics is not None
    assert report.diagnostics.failed_step == "verify_gpu_and_services"
    assert "nvidia_uvm" in report.diagnostics.error_message


def test_upgrade_vms_fails_fast_when_passwordless_sudo_missing() -> None:
    api = _build_vm_cluster_api()
    k3s_runner = _build_k3s_runner_with_roles()
    ssh_runner = FakeVmSshRunner({"198.51.100.52": FakeVmSpec(sudo_ok=False)})
    orchestrator = VmUpgradeOrchestrator(
        read_client=ReadOnlyProxmoxClient(api=api),
        vm_ssh_settings=VmSshSettings(user="ops", use_sudo=True),
        k3s_client=K3sClient(runner=k3s_runner, sleep_fn=lambda _: None),
        runner=ssh_runner,
        sleep_fn=lambda _: None,
    )

    report = orchestrator.upgrade_vms(dry_run=True, vmids=[110])

    assert report.status == UpgradeStatus.FAILED
    assert report.halted_on_vmid == 110
    assert report.diagnostics is not None
    assert "sudo -n true" in report.diagnostics.error_message


def test_upgrade_vms_keeps_k3s_node_cordoned_and_halts_on_reboot_timeout() -> None:
    api = _build_vm_cluster_api()
    k3s_runner = _build_k3s_runner_with_roles()
    ssh_runner = FakeVmSshRunner(
        {
            "198.51.100.52": FakeVmSpec(
                upgradable_packages=["linux-image-6.14.0-11-generic"],
                reboot_required_after=True,
                boot_id_sequence=["b-old", "__SSH_DOWN__"],
            ),
            "198.51.100.51": FakeVmSpec(upgradable_packages=["openssl"]),
        }
    )
    clock = {"now": 0.0}
    orchestrator = VmUpgradeOrchestrator(
        read_client=ReadOnlyProxmoxClient(api=api),
        vm_ssh_settings=VmSshSettings(user="root", use_sudo=False),
        k3s_client=K3sClient(runner=k3s_runner, sleep_fn=lambda _: None),
        runner=ssh_runner,
        reboot_timeout=15,
        poll_interval=5.0,
        sleep_fn=lambda s: clock.__setitem__("now", clock["now"] + s),
        monotonic_fn=lambda: clock["now"],
    )

    report = orchestrator.upgrade_vms(dry_run=False, vmids=[110, 108])

    assert report.status == UpgradeStatus.FAILED
    assert report.halted_on_vmid == 110
    assert [r.vmid for r in report.vm_reports] == [110]
    assert report.diagnostics is not None
    assert report.diagnostics.cordoned_k3s_nodes == ["k8s-node-2"]
    assert not any("uncordon" in cmd for cmd in k3s_runner.commands)
    # Control-plane VM 108 was never touched!
    assert "198.51.100.51" not in ssh_runner.upgraded_hosts

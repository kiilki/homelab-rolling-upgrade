"""Runtime configuration loaded from environment variables or a .env file."""

from __future__ import annotations

from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class ProxmoxSettings(BaseSettings):
    """Proxmox VE API connection settings.

    All hostnames, credentials, and tokens must come from environment variables
    or a gitignored ``.env`` file. Never hardcode secrets or cluster topology.
    """

    model_config = SettingsConfigDict(
        env_prefix="PROXMOX_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    host: str = Field(..., min_length=1, description="Primary Proxmox VE API hostname or IP")
    hosts: str = Field(
        default="",
        description="Optional comma-separated Proxmox VE API hosts for multi-node failover",
    )
    port: int = Field(default=8006, ge=1, le=65535, description="Proxmox VE API port")
    user: str = Field(..., min_length=1, description="Proxmox user (e.g. upgrader@pve)")
    token_name: str = Field(..., min_length=1, description="Proxmox API token name")
    token_value: SecretStr = Field(..., description="Proxmox API token secret value")
    verify_ssl: bool = Field(default=True, description="Verify TLS certificates")
    timeout: int = Field(default=15, ge=1, le=300, description="HTTP request timeout in seconds")

    def candidate_hosts(self) -> list[str]:
        """Return deduplicated ordered Proxmox API hosts starting with primary ``host``."""
        seen: set[str] = set()
        ordered: list[str] = []
        raw_items = [self.host, *(part.strip() for part in self.hosts.split(","))]
        for item in raw_items:
            cleaned = item.strip()
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                ordered.append(cleaned)
        return ordered

    @classmethod
    def from_env_file(cls, env_file: Path | None = None) -> ProxmoxSettings:
        """Load settings, optionally overriding the ``.env`` path."""
        if env_file is not None:
            return cls(_env_file=env_file)  # type: ignore[call-arg]
        return cls()


class SshSettings(BaseSettings):
    """OpenSSH transport settings for non-interactive Proxmox host OS upgrades."""

    model_config = SettingsConfigDict(
        env_prefix="SSH_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    user: str = Field(default="root", min_length=1, description="SSH username on Proxmox nodes")
    port: int = Field(default=22, ge=1, le=65535, description="SSH port")
    key_path: Path | None = Field(
        default=None,
        description="Optional path to dedicated SSH private key",
    )
    connect_timeout: int = Field(
        default=10,
        ge=1,
        le=120,
        description="SSH TCP connect timeout in seconds",
    )
    command_timeout: int = Field(
        default=900,
        ge=30,
        le=7200,
        description="Maximum duration for a remote apt-get command in seconds",
    )
    strict_host_key_checking: str = Field(
        default="accept-new",
        description="OpenSSH StrictHostKeyChecking option (yes, accept-new)",
    )
    host_overrides: dict[str, str] = Field(
        default_factory=dict,
        description="Optional mapping of Proxmox node name to SSH host/IP override",
    )

    @classmethod
    def from_env_file(cls, env_file: Path | None = None) -> SshSettings:
        """Load SSH settings, optionally overriding the ``.env`` path."""
        settings = cls(_env_file=env_file) if env_file is not None else cls()  # type: ignore[call-arg]
        if settings.key_path is not None:
            settings.key_path = settings.key_path.expanduser()
        return settings


class K3sSettings(BaseSettings):
    """kubectl settings for K3s node drain and uncordon operations."""

    model_config = SettingsConfigDict(
        env_prefix="K3S_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    kubeconfig: Path | None = Field(
        default=None,
        description="Optional explicit kubeconfig file path",
    )
    kubectl_bin: str = Field(
        default="kubectl",
        min_length=1,
        description="Path or binary name for kubectl",
    )
    drain_timeout_seconds: int = Field(
        default=300,
        ge=30,
        le=1800,
        description="kubectl drain timeout in seconds (Invariant 6 default: 300s)",
    )
    ready_timeout_seconds: int = Field(
        default=300,
        ge=30,
        le=1800,
        description="Timeout waiting for a K3s node to report Ready=True",
    )

    @classmethod
    def from_env_file(cls, env_file: Path | None = None) -> K3sSettings:
        """Load K3s settings, optionally overriding the ``.env`` path."""
        settings = cls(_env_file=env_file) if env_file is not None else cls()  # type: ignore[call-arg]
        if settings.kubeconfig is not None:
            settings.kubeconfig = settings.kubeconfig.expanduser()
        return settings


class UpgraderSettings(BaseSettings):
    """General cluster-upgrader runtime settings loaded from environment or .env."""

    model_config = SettingsConfigDict(
        env_prefix="CLUSTER_UPGRADER_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    snapshot_dir: Path = Field(
        default=Path("state/snapshots"),
        description="Directory for persisted pre-upgrade guest power-state snapshots",
    )
    runs_dir: Path = Field(
        default=Path("~/.local/state/cluster-upgrader/runs"),
        description="Directory containing archived JSON run reports for weekly supervisor digests",
    )
    seen_cves_file: Path = Field(
        default=Path("~/.local/state/cluster-upgrader/seen_cves.json"),
        description="State file tracking previously alerted CVE IDs for deduplication",
    )
    cve_internet_exposed: str = Field(
        default="",
        description=(
            "Optional comma-separated component names or substrings treated as "
            "internet-exposed for homelab CVE criticality scoring"
        ),
    )
    cve_lan_only: str = Field(
        default="",
        description=(
            "Optional comma-separated component names or substrings forced to "
            "LAN-internal exposure for homelab CVE criticality scoring"
        ),
    )

    def cve_internet_exposed_list(self) -> list[str]:
        """Return normalized list of operator-marked internet-exposed components."""
        return [item.strip().lower() for item in self.cve_internet_exposed.split(",") if item.strip()]

    def cve_lan_only_list(self) -> list[str]:
        """Return normalized list of operator-marked LAN-only components."""
        return [item.strip().lower() for item in self.cve_lan_only.split(",") if item.strip()]

    @classmethod
    def from_env_file(cls, env_file: Path | None = None) -> UpgraderSettings:
        """Load upgrader settings, optionally overriding the ``.env`` path."""
        settings = cls(_env_file=env_file) if env_file is not None else cls()  # type: ignore[call-arg]
        settings.snapshot_dir = settings.snapshot_dir.expanduser()
        settings.runs_dir = settings.runs_dir.expanduser()
        settings.seen_cves_file = settings.seen_cves_file.expanduser()
        return settings


class VmSshSettings(BaseSettings):
    """OpenSSH transport settings for non-interactive Linux VM guest OS upgrades."""

    model_config = SettingsConfigDict(
        env_prefix="VM_SSH_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    user: str = Field(default="root", min_length=1, description="Default SSH username on Linux VMs")
    port: int = Field(default=22, ge=1, le=65535, description="SSH port on Linux VMs")
    key_path: Path | None = Field(
        default=None,
        description="Optional SSH private key path for Linux VMs (falls back to SSH_KEY_PATH)",
    )
    use_sudo: bool = Field(
        default=True,
        description="Use non-interactive 'sudo -n' for privileged commands when user != 'root'",
    )
    connect_timeout: int = Field(
        default=10,
        ge=1,
        le=120,
        description="SSH TCP connect timeout in seconds",
    )
    command_timeout: int = Field(
        default=900,
        ge=30,
        le=7200,
        description="Maximum duration for a remote apt-get command in seconds",
    )
    strict_host_key_checking: str = Field(
        default="accept-new",
        description="OpenSSH StrictHostKeyChecking option (yes, accept-new)",
    )
    host_overrides: dict[str, str] = Field(
        default_factory=dict,
        description="Optional mapping of VM name or VMID string to SSH host/IP override",
    )
    user_overrides: dict[str, str] = Field(
        default_factory=dict,
        description="Optional mapping of VM name or VMID string to SSH username override",
    )

    @classmethod
    def from_env_file(
        cls,
        env_file: Path | None = None,
        *,
        fallback_key_path: Path | None = None,
    ) -> VmSshSettings:
        """Load VM SSH settings, optionally falling back to host SSH key path."""
        settings = cls(_env_file=env_file) if env_file is not None else cls()  # type: ignore[call-arg]
        if settings.key_path is not None:
            settings.key_path = settings.key_path.expanduser()
        elif fallback_key_path is not None:
            settings.key_path = fallback_key_path.expanduser()
        return settings

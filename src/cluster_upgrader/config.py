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

    host: str = Field(..., min_length=1, description="Proxmox VE API hostname or IP")
    port: int = Field(default=8006, ge=1, le=65535, description="Proxmox VE API port")
    user: str = Field(..., min_length=1, description="Proxmox user (e.g. upgrader@pve)")
    token_name: str = Field(..., min_length=1, description="Proxmox API token name")
    token_value: SecretStr = Field(..., description="Proxmox API token secret value")
    verify_ssl: bool = Field(default=True, description="Verify TLS certificates")
    timeout: int = Field(default=15, ge=1, le=300, description="HTTP request timeout in seconds")

    @classmethod
    def from_env_file(cls, env_file: Path | None = None) -> ProxmoxSettings:
        """Load settings, optionally overriding the ``.env`` path."""
        if env_file is not None:
            return cls(_env_file=env_file)  # type: ignore[call-arg]
        return cls()

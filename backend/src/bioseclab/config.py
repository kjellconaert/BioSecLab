"""Application settings loaded from environment variables and an optional .env file."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from bioseclab.domain import validate_executable_token


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="BIOSECLAB_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        frozen=True,
    )

    app_name: str = "BioSecLab"
    environment: Literal["development", "test", "production"] = "development"
    api_host: str = "127.0.0.1"
    api_port: int = Field(default=8000, ge=1, le=65535)
    api_max_request_bytes: int = Field(default=16_777_216, ge=1024, le=1_073_741_824)
    database_url: str = "sqlite:///./data/bioseclab.sqlite3"
    data_dir: Path = Path("./data")
    auto_migrate: bool = True
    log_level: str = "INFO"
    job_max_concurrency: int = Field(default=2, ge=1, le=16)
    job_max_queued: int = Field(default=256, ge=1, le=100_000)
    job_poll_interval_seconds: float = Field(default=0.05, gt=0, le=5)
    execution_mode: Literal["local", "podman"] = "local"
    execution_allowed_executables: str = ""
    execution_allowed_images: str = ""
    plugin_manifest_dir: Path | None = None
    frontend_dist_dir: Path = Path("frontend/dist")
    intake_max_bytes: int = Field(default=104_857_600, ge=1, le=10_737_418_240)
    archive_max_entries: int = Field(default=1_000, ge=1, le=100_000)
    archive_max_nesting_depth: int = Field(default=3, ge=1, le=16)
    archive_max_entry_bytes: int = Field(default=16_777_216, ge=1, le=4_294_967_296)
    archive_max_expanded_bytes: int = Field(default=67_108_864, ge=1, le=17_179_869_184)
    archive_max_compression_ratio: float = Field(default=100.0, gt=0.0, le=100_000.0)
    sentinel_max_decompressed_bytes: int = Field(default=134_217_728, ge=1, le=17_179_869_184)
    sentinel_max_line_bytes: int = Field(default=1_048_576, ge=64, le=67_108_864)
    sentinel_max_records: int = Field(default=1_000_000, ge=1, le=100_000_000)
    sentinel_tool_timeout_seconds: float = Field(default=30.0, gt=0.0, le=86_400.0)
    sentinel_tool_max_output_bytes: int = Field(default=1_048_576, ge=1, le=1_073_741_824)
    workflow_max_file_bytes: int = Field(default=5_000_000, ge=1, le=1_073_741_824)
    workflow_max_files: int = Field(default=1_000, ge=1, le=100_000)
    workflow_log_excerpt_chars: int = Field(default=4_000, ge=0, le=1_000_000)
    gate_policy_dir: Path | None = None
    gate_default_policy: str = Field(
        default="bioseclab-default@1.0.0", min_length=1, max_length=128
    )
    gate_trust_dir: Path | None = None
    gate_signing_executable: str = Field(default="openssl", min_length=1, max_length=128)
    gate_signing_certificate_path: Path | None = None
    gate_signing_private_key_path: Path | None = None
    gate_crypto_timeout_seconds: float = Field(default=30.0, gt=0.0, le=300.0)
    labrange_fixture_dir: Path | None = None
    chaos_default_seed: int = Field(default=20_261_220, ge=0, le=2_147_483_647)
    chaos_default_timeout_seconds: float = Field(default=10.0, gt=0.0, le=300.0)
    chaos_default_cpu_count: float = Field(default=1.0, gt=0.0, le=64.0)
    chaos_default_memory_mb: int = Field(default=128, ge=16, le=65_536)
    chaos_default_pids_limit: int = Field(default=32, ge=1, le=4096)
    chaos_default_max_output_bytes: int = Field(default=65_536, ge=256, le=1_048_576)
    chaos_python_executable: str | None = None
    chaos_container_image: str | None = None
    chaos_container_digest: str | None = None
    chaos_kill_switch_file: Path | None = None
    redaction_sample_ids: bool = True
    redaction_sensitive_metadata: bool = True
    redaction_host_paths: bool = True
    redaction_environment: bool = True
    redaction_extra_patterns: str = ""
    report_bundle_dir: Path | None = None

    @field_validator("api_host")
    @classmethod
    def loopback_only(cls, value: str) -> str:
        allowed = {"127.0.0.1", "localhost", "::1"}
        if value not in allowed:
            raise ValueError(
                "api_host must be a loopback address (127.0.0.1, localhost, or ::1) in v0.1"
            )
        return value

    @field_validator(
        "plugin_manifest_dir",
        "gate_policy_dir",
        "gate_trust_dir",
        "gate_signing_certificate_path",
        "gate_signing_private_key_path",
        "labrange_fixture_dir",
        "chaos_kill_switch_file",
        "report_bundle_dir",
        mode="before",
    )
    @classmethod
    def empty_path_to_none(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("gate_signing_executable")
    @classmethod
    def safe_signing_executable(cls, value: str) -> str:
        return validate_executable_token(value, "gate_signing_executable")

    @field_validator(
        "chaos_python_executable", "chaos_container_image", "chaos_container_digest", mode="before"
    )
    @classmethod
    def empty_optional_text_to_none(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("chaos_python_executable")
    @classmethod
    def safe_chaos_python_executable(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_executable_token(value, "chaos_python_executable")

    @field_validator("redaction_extra_patterns")
    @classmethod
    def valid_redaction_extra_patterns(cls, value: str) -> str:
        import re

        for line in value.splitlines():
            token = line.strip()
            if not token:
                continue
            try:
                re.compile(token)
            except re.error as exc:
                raise ValueError(
                    f"redaction_extra_patterns contains an invalid regex: {exc}"
                ) from exc
        return value

    @field_validator("chaos_container_digest")
    @classmethod
    def valid_chaos_container_digest(cls, value: str | None) -> str | None:
        if value is None:
            return None
        digest = value.strip().lower().removeprefix("sha256:")
        if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
            raise ValueError(
                "chaos_container_digest must be a 64-character lowercase SHA-256 hex digest"
            )
        return digest

    @field_validator("chaos_container_image")
    @classmethod
    def valid_chaos_container_image(cls, value: str | None) -> str | None:
        if value is None:
            return None
        token = value.strip()
        allowed = set("abcdefghijklmnopqrstuvwxyz0123456789._/:-")
        if not token or any(char not in allowed for char in token) or ".." in token.split("/"):
            raise ValueError("chaos_container_image must be a container repository reference")
        return token

    @property
    def allowed_executables(self) -> tuple[str, ...]:
        return tuple(
            item.strip() for item in self.execution_allowed_executables.split(",") if item.strip()
        )

    @property
    def allowed_images(self) -> tuple[str, ...]:
        return tuple(
            item.strip() for item in self.execution_allowed_images.split(",") if item.strip()
        )

    @property
    def artifact_store_dir(self) -> Path:
        return self.data_dir / "artifact-store"

    @property
    def effective_gate_trust_dir(self) -> Path:
        return self.gate_trust_dir if self.gate_trust_dir is not None else self.data_dir / "trust"

    @property
    def gate_workspace_dir(self) -> Path:
        return self.data_dir / "gate-workspaces"

    @property
    def chaos_workspace_dir(self) -> Path:
        return self.data_dir / "chaos-workspaces"

    @property
    def effective_chaos_kill_switch_file(self) -> Path:
        if self.chaos_kill_switch_file is not None:
            return self.chaos_kill_switch_file
        return self.data_dir / "chaos-kill-switch.json"

    @property
    def effective_report_bundle_dir(self) -> Path:
        if self.report_bundle_dir is not None:
            return self.report_bundle_dir
        return self.data_dir / "report-bundles"

    def ensure_data_dir(self) -> Path:
        self.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        return self.data_dir

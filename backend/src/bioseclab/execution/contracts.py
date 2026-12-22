"""Versioned contracts for safe external execution."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path

from pydantic import Field, field_validator, model_validator

from bioseclab.domain import (
    SCHEMA_VERSION,
    ContractModel,
    ResourceBudget,
    SchemaVersion,
    Sha256Digest,
    validate_executable_token,
)


class BackendKind(StrEnum):
    LOCAL_SUBPROCESS = "local_subprocess"
    PODMAN = "podman"


class IsolationLevel(StrEnum):
    PROCESS_LOCAL = "process_local"
    ROOTLESS_CONTAINER = "rootless_container"


class ExecutionInput(ContractModel):
    """Read-only input file copied into a disposable workspace.

    Placeholders in arguments: ``{inputs_dir}``, ``{work_dir}``, and
    ``{input:<target_name>}``. The backend resolves them without a shell.
    """

    source_path: Path
    target_name: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

    @field_validator("source_path")
    @classmethod
    def absolute_source(cls, value: Path) -> Path:
        if not value.is_absolute():
            raise ValueError("source_path must be absolute")
        if ".." in value.parts:
            raise ValueError("source_path must not contain '..'")
        return value


class ExecutionRequest(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    executable: str | None = Field(default=None, max_length=512)
    arguments: tuple[str, ...] = ()
    container_image: str | None = Field(
        default=None, pattern=r"^[a-z0-9][a-z0-9._/-]*(?::[0-9]+)?$", max_length=512
    )
    container_digest: Sha256Digest | None = None
    inputs: tuple[ExecutionInput, ...] = ()
    resource_budget: ResourceBudget

    @field_validator("executable")
    @classmethod
    def validate_executable(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_executable_token(value, "executable")

    @field_validator("arguments")
    @classmethod
    def validate_arguments(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if len(value) > 1024:
            raise ValueError("too many arguments")
        total = 0
        for argument in value:
            if "\x00" in argument:
                raise ValueError("arguments must not contain NUL bytes")
            total += len(argument.encode("utf-8"))
        if total > 256 * 1024:
            raise ValueError("arguments exceed total size limit")
        return value

    @model_validator(mode="after")
    def validate_target(self) -> ExecutionRequest:
        if self.executable is not None and (
            self.container_image is not None or self.container_digest is not None
        ):
            raise ValueError("request must target either an executable or a container, not both")
        if self.executable is None and self.container_image is None:
            raise ValueError("request must declare executable or container_image")
        if self.container_image is not None and self.container_digest is None:
            raise ValueError("container_image requires container_digest")
        if self.container_digest is not None and self.container_image is None:
            raise ValueError("container_digest requires container_image")
        names = [item.target_name for item in self.inputs]
        if len(set(names)) != len(names):
            raise ValueError("input target_name values must be unique")
        return self


class ExecutionOutput(ContractModel):
    """Digest metadata for a regular file captured from a disposable work directory."""

    path: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,511}$")
    sha256: Sha256Digest
    size_bytes: int = Field(ge=0)


class ExecutionResult(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    backend: BackendKind
    isolation_level: IsolationLevel
    isolation_warning: str | None = None
    target: str
    exit_code: int | None
    timed_out: bool = False
    cancelled: bool = False
    duration_seconds: float = Field(ge=0.0)
    stdout: str
    stderr: str
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    cleanup_ok: bool
    outputs: tuple[ExecutionOutput, ...] = ()

    @model_validator(mode="after")
    def validate_outcome(self) -> ExecutionResult:
        if self.timed_out and self.cancelled:
            raise ValueError("result cannot be both timed_out and cancelled")
        return self

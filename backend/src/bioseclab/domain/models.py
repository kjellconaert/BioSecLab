"""Versioned shared domain contracts.

These models are immutable and reject unknown fields. They are independent of
persistence rows and HTTP transport schemas.
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    StringConstraints,
    field_validator,
    model_validator,
)

from bioseclab.domain.enums import (
    TERMINAL_JOB_STATES,
    ApprovalStatus,
    AuditAction,
    FindingCategory,
    GateApprovalAction,
    GateState,
    JobState,
    PluginCapability,
    PluginExecutionKind,
    PluginPermission,
    PluginTrustLevel,
    PolicyOutcome,
    ProvenanceNodeType,
    ResultState,
    Severity,
    StorageNamespace,
    WorkflowPlatform,
)

SCHEMA_VERSION: Literal["1.0"] = "1.0"
SchemaVersion = Literal["1.0"]

EntityId = Annotated[
    str,
    StringConstraints(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$"),
]
Sha256Digest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
SemVer = Annotated[
    str,
    StringConstraints(
        pattern=r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
    ),
]
PluginId = Annotated[
    str,
    StringConstraints(min_length=3, max_length=64, pattern=r"^[a-z0-9][a-z0-9._-]*$"),
]
FindingCode = Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9_]{2,63}$")]
RelationName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{1,63}$")]
SafeName = Annotated[
    str, StringConstraints(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
]
UnsafeExecutablePattern = re.compile(r"^[A-Za-z0-9_./+-]+$")
ContainerImagePattern = re.compile(r"^[a-z0-9][a-z0-9._/-]*(?::[0-9]+)?$")
_FORBIDDEN_EXECUTABLE_CHARS = frozenset("'\"`;|&<>$%!^\n\r\t\x00")


def validate_executable_token(value: str, field_name: str = "executable") -> str:
    """Validate a host executable name or path used with argv-based execution.

    Spaces, backslashes, and drive letters are accepted so Windows paths work. Shell
    metacharacters, control characters, and ``..`` segments are rejected because
    commands run without a shell and only from explicit allow-lists.
    """
    token = value.strip()
    if not token or len(token) > 512:
        raise ValueError(f"{field_name} must be a non-empty executable name or path")
    if any(ord(char) < 32 for char in token) or any(
        char in _FORBIDDEN_EXECUTABLE_CHARS for char in token
    ):
        raise ValueError(f"{field_name} contains forbidden characters")
    if any(part == ".." for part in re.split(r"[\\/]", token)):
        raise ValueError(f"{field_name} must not contain '..' path segments")
    return token


def utc_now() -> datetime:
    return datetime.now(UTC)


def new_id() -> str:
    return str(uuid.uuid4())


def ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def replace_model[T: BaseModel](model: T, **updates: object) -> T:
    """Return a validated copy of a frozen model with selected fields replaced."""
    data = model.model_dump()
    data.update(updates)
    return type(model).model_validate(data)


class ContractModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        validate_default=True,
        str_strip_whitespace=True,
    )


class ResourceBudget(ContractModel):
    timeout_seconds: float = Field(gt=0, le=86_400)
    cpu_count: float = Field(gt=0, le=1024)
    memory_mb: int = Field(ge=1, le=4_000_000)
    pids_limit: int = Field(ge=1, le=1_000_000)
    max_output_bytes: int = Field(ge=1, le=1_073_741_824)


class JobError(ContractModel):
    code: FindingCode
    message: str = Field(min_length=1, max_length=4000)
    details: dict[str, JsonValue] = Field(default_factory=dict)


class Artifact(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    artifact_id: EntityId
    sha256: Sha256Digest
    size_bytes: int = Field(ge=0)
    original_filename: str | None = Field(default=None, max_length=512)
    detected_type: str | None = Field(default=None, max_length=128)
    storage_namespace: StorageNamespace = StorageNamespace.QUARANTINE
    storage_key: str = Field(min_length=1, max_length=1024)
    created_at: AwareDatetime
    metadata: dict[str, JsonValue] = Field(default_factory=dict)

    @field_validator("storage_key")
    @classmethod
    def validate_storage_key(cls, value: str) -> str:
        parts = value.split("/")
        if value.startswith("/") or "\\" in value or any(p in ("", ".", "..") for p in parts):
            raise ValueError("storage_key must be a safe relative path without '..' segments")
        return value


class AnalysisRun(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    analysis_run_id: EntityId
    artifact_ids: list[EntityId] = Field(min_length=1)
    job_id: EntityId | None = None
    analysis_type: str = Field(min_length=1, max_length=128)
    check_names: list[str] = Field(default_factory=list)
    result_state: ResultState = ResultState.NOT_RUN
    started_at: AwareDatetime
    completed_at: AwareDatetime | None = None
    evidence_refs: list[EntityId] = Field(default_factory=list)
    summary: str | None = Field(default=None, max_length=4000)

    @model_validator(mode="after")
    def validate_timestamps(self) -> AnalysisRun:
        if self.completed_at is not None and self.completed_at < self.started_at:
            raise ValueError("completed_at must not be before started_at")
        return self


class Job(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    job_id: EntityId
    job_type: str = Field(min_length=1, max_length=128)
    state: JobState = JobState.QUEUED
    progress: float = Field(default=0.0, ge=0.0, le=100.0)
    parameters: dict[str, JsonValue] = Field(default_factory=dict)
    resource_budget: ResourceBudget | None = None
    created_at: AwareDatetime
    started_at: AwareDatetime | None = None
    finished_at: AwareDatetime | None = None
    updated_at: AwareDatetime
    cancel_requested: bool = False
    result: dict[str, JsonValue] | None = None
    error: JobError | None = None

    @model_validator(mode="after")
    def validate_lifecycle(self) -> Job:
        if self.updated_at < self.created_at:
            raise ValueError("updated_at must not be before created_at")
        if self.started_at is not None and self.started_at < self.created_at:
            raise ValueError("started_at must not be before created_at")
        if self.finished_at is not None:
            floor = self.started_at or self.created_at
            if self.finished_at < floor:
                raise ValueError("finished_at must not be before start or creation")
        if self.state == JobState.QUEUED and (
            self.started_at is not None or self.finished_at is not None
        ):
            raise ValueError("queued jobs must not have started_at or finished_at")
        if (
            self.state in (JobState.RUNNING, JobState.SUCCEEDED, JobState.FAILED)
            and self.started_at is None
        ):
            raise ValueError("running or finished jobs require started_at")
        if self.state in TERMINAL_JOB_STATES and self.finished_at is None:
            raise ValueError("terminal jobs require finished_at")
        if self.state == JobState.FAILED and self.error is None:
            raise ValueError("failed jobs require a structured error")
        return self


class PluginExecution(ContractModel):
    kind: PluginExecutionKind
    executable: str | None = Field(default=None, max_length=512)
    executable_digest: Sha256Digest | None = None
    container_image: str | None = Field(default=None, max_length=512)
    container_digest: Sha256Digest | None = None

    @field_validator("executable")
    @classmethod
    def validate_executable(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_executable_token(value, "executable")

    @field_validator("container_image")
    @classmethod
    def validate_container_image(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not ContainerImagePattern.fullmatch(value) or ".." in value.split("/"):
            raise ValueError(
                "container_image must be a repository reference without tags or digest"
            )
        return value

    @model_validator(mode="after")
    def validate_kind_fields(self) -> PluginExecution:
        if self.kind == PluginExecutionKind.BUILTIN:
            if any(
                v is not None
                for v in (
                    self.executable,
                    self.executable_digest,
                    self.container_image,
                    self.container_digest,
                )
            ):
                raise ValueError("builtin plugins must not declare executable or container fields")
        elif self.kind == PluginExecutionKind.EXECUTABLE:
            if self.executable is None:
                raise ValueError("executable plugins require executable")
            if self.container_image is not None or self.container_digest is not None:
                raise ValueError("executable plugins must not declare container fields")
        elif self.kind == PluginExecutionKind.CONTAINER:
            if self.container_image is None or self.container_digest is None:
                raise ValueError("container plugins require container_image and container_digest")
            if self.executable is not None or self.executable_digest is not None:
                raise ValueError("container plugins must not declare executable fields")
        return self


class PluginProvenance(ContractModel):
    source_repository: str = Field(min_length=1, max_length=1024)
    release_id: str = Field(min_length=1, max_length=256)


class PluginDescriptor(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    plugin_id: PluginId
    version: SemVer
    contract_version: str = Field(min_length=1, max_length=32)
    capabilities: list[PluginCapability] = Field(min_length=1)
    supported_formats: list[str] = Field(default_factory=list)
    supported_tools: list[str] = Field(default_factory=list)
    input_schema: str = Field(min_length=1, max_length=256)
    output_schema: str = Field(min_length=1, max_length=256)
    execution: PluginExecution
    permissions: list[PluginPermission] = Field(default_factory=list)
    network_required: bool = False
    resource_limits: ResourceBudget
    trust_level: PluginTrustLevel
    provenance: PluginProvenance

    @field_validator("capabilities")
    @classmethod
    def unique_capabilities(cls, value: list[PluginCapability]) -> list[PluginCapability]:
        if len(set(value)) != len(value):
            raise ValueError("capabilities must not contain duplicates")
        return value

    @field_validator("permissions")
    @classmethod
    def unique_permissions(cls, value: list[PluginPermission]) -> list[PluginPermission]:
        if len(set(value)) != len(value):
            raise ValueError("permissions must not contain duplicates")
        return value

    @model_validator(mode="after")
    def validate_trust_and_execution(self) -> PluginDescriptor:
        if (
            self.trust_level == PluginTrustLevel.LOCAL
            and self.execution.kind == PluginExecutionKind.BUILTIN
        ):
            raise ValueError("local plugins must declare an executable or container boundary")
        if self.network_required and PluginPermission.PROCESS_EXECUTION not in self.permissions:
            raise ValueError("network_required plugins must declare process_execution permission")
        return self


class Finding(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    finding_id: EntityId
    analysis_run_id: EntityId | None = None
    artifact_sha256: Sha256Digest | None = None
    code: FindingCode
    category: FindingCategory = FindingCategory.FORMAT_VALIDITY
    severity: Severity
    status: ResultState
    message: str = Field(min_length=1, max_length=4000)
    explanation: str | None = Field(default=None, max_length=8000)
    evidence_refs: list[EntityId] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    created_at: AwareDatetime


class EvidenceRecord(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    evidence_id: EntityId
    artifact_sha256: Sha256Digest | None = None
    analysis_run_id: EntityId | None = None
    workflow_run_id: EntityId | None = None
    check_name: str = Field(min_length=1, max_length=256)
    plugin_id: str | None = Field(default=None, max_length=64)
    plugin_version: str | None = Field(default=None, max_length=64)
    tool_name: str | None = Field(default=None, max_length=256)
    tool_version: str | None = Field(default=None, max_length=128)
    configuration: dict[str, JsonValue] = Field(default_factory=dict)
    result_state: ResultState
    summary: str | None = Field(default=None, max_length=4000)
    details: dict[str, JsonValue] = Field(default_factory=dict)
    evidence_refs: list[EntityId] = Field(default_factory=list)
    started_at: AwareDatetime | None = None
    completed_at: AwareDatetime | None = None
    limitations: list[str] = Field(default_factory=list)
    created_at: AwareDatetime

    @model_validator(mode="after")
    def validate_evidence(self) -> EvidenceRecord:
        if self.plugin_id is None and self.tool_name is None:
            raise ValueError("evidence requires a plugin_id or tool_name identity")
        if self.plugin_id is not None and self.plugin_version is None:
            raise ValueError("plugin evidence requires plugin_version")
        if self.tool_name is not None and self.tool_version is None:
            raise ValueError("tool evidence requires tool_version")
        if (
            self.started_at is not None
            and self.completed_at is not None
            and self.completed_at < self.started_at
        ):
            raise ValueError("completed_at must not be before started_at")
        return self


class WorkflowRun(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    workflow_run_id: EntityId
    platform: WorkflowPlatform
    workflow_name: str | None = Field(default=None, max_length=256)
    source_revision: str | None = Field(default=None, max_length=256)
    config_fingerprint: Sha256Digest | None = None
    parameter_fingerprint: Sha256Digest | None = None
    exit_status: int | None = None
    started_at: AwareDatetime | None = None
    completed_at: AwareDatetime | None = None
    imported_at: AwareDatetime
    input_artifact_digests: list[Sha256Digest] = Field(default_factory=list)
    output_artifact_digests: list[Sha256Digest] = Field(default_factory=list)
    missing_fields: list[str] = Field(default_factory=list)
    metadata: dict[str, JsonValue] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_timestamps(self) -> WorkflowRun:
        if (
            self.started_at is not None
            and self.completed_at is not None
            and self.completed_at < self.started_at
        ):
            raise ValueError("completed_at must not be before started_at")
        return self


class ProvenanceEdge(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    edge_id: EntityId
    workflow_run_id: EntityId | None = None
    source_type: ProvenanceNodeType
    source_id: str = Field(min_length=1, max_length=512)
    target_type: ProvenanceNodeType
    target_id: str = Field(min_length=1, max_length=512)
    relation: RelationName
    inferred: bool = False
    evidence_refs: list[EntityId] = Field(default_factory=list)
    created_at: AwareDatetime


class PolicyDecision(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    decision_id: EntityId
    artifact_sha256: Sha256Digest
    policy_id: str = Field(min_length=1, max_length=128)
    policy_version: str = Field(min_length=1, max_length=64)
    outcome: PolicyOutcome
    evidence_refs: list[EntityId] = Field(default_factory=list)
    rationale: str | None = Field(default=None, max_length=8000)
    limitations: list[str] = Field(default_factory=list)
    decided_at: AwareDatetime
    approver: str | None = Field(default=None, max_length=256)
    approved_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def validate_approval(self) -> PolicyDecision:
        if self.approved_at is not None and self.approver is None:
            raise ValueError("approved_at requires an approver")
        if self.approved_at is not None and self.approved_at < self.decided_at:
            raise ValueError("approved_at must not be before decided_at")
        return self


class GateIntake(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    gate_id: EntityId
    artifact_id: EntityId
    artifact_sha256: Sha256Digest
    state: GateState = GateState.QUARANTINED
    policy_id: str = Field(min_length=1, max_length=128)
    policy_version: str = Field(min_length=1, max_length=64)
    decision_id: EntityId | None = None
    approval_id: EntityId | None = None
    import_context: dict[str, JsonValue] = Field(default_factory=dict)
    checks_completed_at: AwareDatetime | None = None
    policy_evaluated_at: AwareDatetime | None = None
    created_at: AwareDatetime
    updated_at: AwareDatetime

    @model_validator(mode="after")
    def validate_gate_timestamps(self) -> GateIntake:
        if self.updated_at < self.created_at:
            raise ValueError("updated_at must not be before created_at")
        return self


class GateApproval(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    approval_id: EntityId
    gate_id: EntityId
    artifact_id: EntityId
    artifact_sha256: Sha256Digest
    policy_id: str = Field(min_length=1, max_length=128)
    policy_version: str = Field(min_length=1, max_length=64)
    decision_id: EntityId
    policy_outcome: PolicyOutcome
    evidence_digest: Sha256Digest
    evidence_refs: list[EntityId] = Field(default_factory=list)
    approver: str = Field(min_length=1, max_length=256)
    action: GateApprovalAction
    rationale: str | None = Field(default=None, max_length=8000)
    status: ApprovalStatus = ApprovalStatus.ACTIVE
    invalidated_reason: str | None = Field(default=None, max_length=4000)
    invalidated_at: AwareDatetime | None = None
    decided_at: AwareDatetime

    @model_validator(mode="after")
    def validate_invalidation(self) -> GateApproval:
        if self.status == ApprovalStatus.INVALIDATED and self.invalidated_at is None:
            raise ValueError("invalidated approvals require invalidated_at")
        if self.invalidated_at is not None and self.invalidated_at < self.decided_at:
            raise ValueError("invalidated_at must not be before decided_at")
        return self


class ExportIncludedFile(ContractModel):
    path: str = Field(min_length=1, max_length=512)
    role: str = Field(min_length=1, max_length=64)
    sha256: Sha256Digest
    size_bytes: int = Field(ge=0)

    @field_validator("path")
    @classmethod
    def validate_path(cls, value: str) -> str:
        parts = value.split("/")
        if value.startswith("/") or "\\" in value or any(p in ("", ".", "..") for p in parts):
            raise ValueError("included file path must be a safe relative path")
        return value


class ExportRecord(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    export_id: EntityId
    gate_id: EntityId
    artifact_id: EntityId
    artifact_sha256: Sha256Digest
    approval_id: EntityId
    manifest_sha256: Sha256Digest
    signature_sha256: Sha256Digest
    in_toto_statement_sha256: Sha256Digest
    in_toto_signature_sha256: Sha256Digest
    signer_certificate_sha256: Sha256Digest
    signature_algorithm: str = Field(min_length=1, max_length=128)
    tool_name: str = Field(min_length=1, max_length=128)
    tool_version: str = Field(min_length=1, max_length=256)
    included_files: list[ExportIncludedFile] = Field(min_length=1)
    destination: str = Field(min_length=1, max_length=512)
    purpose: str = Field(min_length=1, max_length=512)
    export_context: dict[str, JsonValue] = Field(default_factory=dict)
    exported_by: str = Field(min_length=1, max_length=128)
    exported_at: AwareDatetime
    storage_key: str = Field(min_length=1, max_length=1024)

    @field_validator("storage_key")
    @classmethod
    def validate_export_storage_key(cls, value: str) -> str:
        parts = value.split("/")
        if value.startswith("/") or "\\" in value or any(p in ("", ".", "..") for p in parts):
            raise ValueError("storage_key must be a safe relative path")
        return value


class Experiment(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    experiment_id: EntityId
    scenario_id: str = Field(min_length=1, max_length=128)
    scenario_version: str = Field(min_length=1, max_length=64)
    seed: int = Field(ge=0)
    target_description: str = Field(min_length=1, max_length=512)
    baseline_job_id: EntityId | None = None
    faulted_job_id: EntityId | None = None
    resource_budget: ResourceBudget
    result_state: ResultState = ResultState.NOT_RUN
    differences: dict[str, JsonValue] = Field(default_factory=dict)
    cleanup_outcome: str | None = Field(default=None, max_length=512)
    created_at: AwareDatetime
    completed_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def validate_timestamps(self) -> Experiment:
        if self.completed_at is not None and self.completed_at < self.created_at:
            raise ValueError("completed_at must not be before created_at")
        return self


class AuditEvent(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    audit_event_id: EntityId
    sequence: int | None = Field(default=None, ge=1)
    action: AuditAction
    actor: str = Field(min_length=1, max_length=128)
    entity_type: str | None = Field(default=None, max_length=64)
    entity_id: str | None = Field(default=None, max_length=128)
    occurred_at: AwareDatetime
    details: dict[str, JsonValue] = Field(default_factory=dict)


def cas_storage_key(sha256: str) -> str:
    """Return a safe digest-derived storage key inside a CAS namespace."""
    return f"sha256/{sha256[:2]}/{sha256}"


SAFE_TARGET_NAME = SafeName
AbsoluteSourcePath = Annotated[Path, Field()]

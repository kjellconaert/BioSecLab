"""API transport schemas."""

from __future__ import annotations

from typing import Literal

from pydantic import Field, JsonValue

from bioseclab.domain import SCHEMA_VERSION, ContractModel, SchemaVersion
from bioseclab.modules.reporting.models import (
    BundleArtifactEntry,
    BundleReportEntry,
    BundleStandardEntry,
    ReportRedactionSummary,
)


class JobManagerHealth(ContractModel):
    running: bool
    max_concurrency: int


class HealthResponse(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    status: Literal["ok", "degraded"]
    service: str
    version: str
    api_version: str
    database: Literal["ok", "error"]
    execution_mode: Literal["local", "podman"]
    plugins_loaded: int
    job_manager: JobManagerHealth


class ErrorDetail(ContractModel):
    code: str
    message: str


class ErrorResponse(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    error: ErrorDetail


class ArtifactIntakeRequest(ContractModel):
    path: str = Field(min_length=1, max_length=4096)
    source: str = Field(default="local_file", max_length=256)
    context: dict[str, JsonValue] = Field(default_factory=dict)
    actor: str = Field(default="local-operator", min_length=1, max_length=128)


class AnalysisRequest(ContractModel):
    actor: str = Field(default="local-operator", min_length=1, max_length=128)


class WorkflowImportRequest(ContractModel):
    path: str = Field(min_length=1, max_length=4096)
    platform: Literal["nextflow", "snakemake"] | None = None
    actor: str = Field(default="local-operator", min_length=1, max_length=128)
    context: dict[str, JsonValue] = Field(default_factory=dict)


class GateIntakeRequest(ContractModel):
    path: str = Field(min_length=1, max_length=4096)
    policy_ref: str | None = Field(default=None, max_length=256)
    import_context: dict[str, JsonValue] = Field(default_factory=dict)
    actor: str = Field(default="local-operator", min_length=1, max_length=128)
    run_sentinel: bool = True
    source: str = Field(default="gate_intake", min_length=1, max_length=256)


class GateExistingArtifactIntakeRequest(ContractModel):
    policy_ref: str | None = Field(default=None, max_length=256)
    import_context: dict[str, JsonValue] = Field(default_factory=dict)
    actor: str = Field(default="local-operator", min_length=1, max_length=128)
    run_sentinel: bool = True
    source: str = Field(default="existing_artifact", min_length=1, max_length=256)


class GateEvaluateRequest(ContractModel):
    policy_ref: str | None = Field(default=None, max_length=256)
    actor: str = Field(default="local-operator", min_length=1, max_length=128)


class GateDecisionRequest(ContractModel):
    action: Literal["APPROVE", "REJECT"]
    approver: str = Field(min_length=1, max_length=256)
    rationale: str | None = Field(default=None, max_length=8000)
    actor: str | None = Field(default=None, max_length=128)


class GateExportRequest(ContractModel):
    destination: str = Field(min_length=1, max_length=512)
    purpose: str = Field(min_length=1, max_length=512)
    exported_by: str = Field(min_length=1, max_length=128)
    export_context: dict[str, JsonValue] = Field(default_factory=dict)


class ChaosExperimentRequest(ContractModel):
    scenario_id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,63}$")
    seed: int = Field(default=20_261_220, ge=0, le=2_147_483_647)
    target_id: Literal["labrange-python-demo"] = "labrange-python-demo"
    mode: Literal["synthetic"] = "synthetic"
    actor: str = Field(default="local-operator", min_length=1, max_length=128)


class ChaosKillSwitchRequest(ContractModel):
    reason: str = Field(
        default="Operator activated the Chaos Lab kill switch.", min_length=1, max_length=500
    )
    actor: str = Field(default="local-operator", min_length=1, max_length=128)


class ChaosKillSwitchResetRequest(ContractModel):
    actor: str = Field(default="local-operator", min_length=1, max_length=128)


class ReportBundleExportResponse(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    bundle_id: str
    bundle_schema_version: str
    manifest_sha256: str
    reports: list[BundleReportEntry] = Field(default_factory=list)
    standards: list[BundleStandardEntry] = Field(default_factory=list)
    artifacts: list[BundleArtifactEntry] = Field(default_factory=list)
    files_count: int = Field(ge=0)
    signed: bool = False
    export_verification_passed: bool = True
    redaction: ReportRedactionSummary = Field(default_factory=ReportRedactionSummary)
    limitations: list[str] = Field(default_factory=list)

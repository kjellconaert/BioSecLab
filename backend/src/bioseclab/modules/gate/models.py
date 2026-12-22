"""Versioned Airgap Scientific Gate result contracts."""

from __future__ import annotations

from typing import Literal

from pydantic import AwareDatetime, Field, JsonValue

from bioseclab.domain import (
    SCHEMA_VERSION,
    Artifact,
    ContractModel,
    EvidenceRecord,
    Finding,
    GateApproval,
    GateIntake,
    PolicyDecision,
    PolicyOutcome,
    ResultState,
    SchemaVersion,
    WorkflowRun,
)

GATE_PLUGIN_ID = "bioseclab.gate"
GATE_PLUGIN_VERSION = "0.1.0"
SIGNATURE_STATEMENT = (
    "A valid signature authenticates a relationship to a key under a trust model. "
    "It does not prove content is benign, valid, or scientifically correct."
)
POLICY_LIMITATIONS = [
    "Policy rules evaluate existing evidence and findings; they do not rerun checks.",
    "A PASS or WARNING policy outcome does not prove content is safe or scientifically correct.",
]
EXPORT_LIMITATIONS = [
    SIGNATURE_STATEMENT,
    "Trust in an exported artifact depends on how the verifier distributes and protects "
    "the signer certificate or local trust root.",
    "This export contains only the files listed in the export record.",
]


class RuleEvaluation(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    rule_id: str
    kind: str
    mandatory: bool
    satisfied: bool
    condition: Literal["pass", "missing", "error", "not_run", "failure"]
    outcome: PolicyOutcome
    detail: str
    evidence_refs: list[str] = Field(default_factory=list)


class GateEvaluationReport(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    report_type: Literal["gate_evaluation"] = "gate_evaluation"
    generated_at: AwareDatetime
    gate: GateIntake
    artifact: Artifact
    decision: PolicyDecision
    policy_id: str
    policy_version: str
    policy_fingerprint: str
    outcome: PolicyOutcome
    rule_results: list[RuleEvaluation] = Field(default_factory=list)
    evidence: list[EvidenceRecord] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    workflow_runs: list[WorkflowRun] = Field(default_factory=list)
    evidence_digest: str
    limitations: list[str] = Field(default_factory=list)


class GateApprovalReport(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    report_type: Literal["gate_approval"] = "gate_approval"
    generated_at: AwareDatetime
    gate: GateIntake
    artifact: Artifact
    approval: GateApproval
    decision: PolicyDecision
    evidence_digest: str
    limitations: list[str] = Field(default_factory=list)


class ApprovalValidation(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    generated_at: AwareDatetime
    gate_id: str
    valid: bool
    gate: GateIntake | None = None
    approval: GateApproval | None = None
    reasons: list[str] = Field(default_factory=list)


class ExportVerificationReport(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    report_type: Literal["gate_export_verification"] = "gate_export_verification"
    generated_at: AwareDatetime
    bundle_directory_name: str
    valid: bool
    reasons: list[str] = Field(default_factory=list)
    checks: dict[str, bool] = Field(default_factory=dict)
    manifest_sha256: str | None = None
    signature_sha256: str | None = None
    in_toto_statement_sha256: str | None = None
    in_toto_signature_sha256: str | None = None
    signer_certificate_sha256: str | None = None
    artifact_name: str | None = None
    artifact_sha256: str | None = None
    artifact_size_bytes: int | None = None
    tool_name: str | None = None
    tool_version: str | None = None
    signature_algorithm: str | None = None
    trust_root_count: int = 0
    limitations: list[str] = Field(default_factory=lambda: list(EXPORT_LIMITATIONS))


class PolicyRuleModel(ContractModel):
    """Portable rule shape exposed in policy listings."""

    schema_version: SchemaVersion = SCHEMA_VERSION
    rule_id: str
    kind: str
    mandatory: bool
    outcome: str
    description: str | None = None
    parameters: dict[str, JsonValue] = Field(default_factory=dict)


class GatePolicySummary(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    policy_schema_version: str
    policy_id: str
    version: str
    description: str | None = None
    fingerprint: str
    source: Literal["builtin", "directory"]
    rules: list[PolicyRuleModel] = Field(default_factory=list)


class GateDecisionState(ContractModel):
    """Compact state snapshot used by API and CLI output."""

    schema_version: SchemaVersion = SCHEMA_VERSION
    gate_id: str
    state: str
    artifact_id: str
    artifact_sha256: str
    policy_id: str
    policy_version: str
    decision_id: str | None = None
    outcome: PolicyOutcome | None = None
    approval_id: str | None = None
    approver: str | None = None
    evidence_digest: str | None = None
    result_state: ResultState | None = None

"""Airgap Scientific Gate lifecycle: intake, policy evaluation, decision, export, verify."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import Any, cast

from pydantic import JsonValue
from sqlalchemy.orm import Session, sessionmaker

from bioseclab.config import Settings
from bioseclab.core.audit import AuditService
from bioseclab.core.redaction import SecretRedactor
from bioseclab.domain import (
    ApprovalStatus,
    Artifact,
    AuditAction,
    EvidenceRecord,
    ExportIncludedFile,
    ExportRecord,
    Finding,
    GateApproval,
    GateApprovalAction,
    GateIntake,
    GateState,
    PolicyDecision,
    PolicyOutcome,
    ResultState,
    StorageNamespace,
    WorkflowRun,
    cas_storage_key,
    new_id,
    utc_now,
)
from bioseclab.errors import NotFoundError
from bioseclab.modules.gate.crypto import GateCrypto, SignerInfo, verify_export_bundle
from bioseclab.modules.gate.errors import GateCryptoError, GatePolicyError, GateStateError
from bioseclab.modules.gate.models import (
    EXPORT_LIMITATIONS,
    GATE_PLUGIN_ID,
    GATE_PLUGIN_VERSION,
    POLICY_LIMITATIONS,
    SIGNATURE_STATEMENT,
    ApprovalValidation,
    ExportVerificationReport,
    GateApprovalReport,
    GateEvaluationReport,
    GatePolicySummary,
    PolicyRuleModel,
    RuleEvaluation,
)
from bioseclab.modules.gate.policies import (
    GatePolicy,
    PolicyRegistry,
    evaluate_policy,
)
from bioseclab.modules.sentinel.errors import ArtifactStoreError
from bioseclab.modules.sentinel.intake import ArtifactIntakeService
from bioseclab.modules.sentinel.service import SentinelService
from bioseclab.modules.sentinel.store import ArtifactStore
from bioseclab.modules.workflow_assurance.service import WorkflowAssuranceService
from bioseclab.persistence.database import session_scope
from bioseclab.persistence.repositories import (
    ArtifactRepository,
    EvidenceRecordRepository,
    ExportRecordRepository,
    FindingRepository,
    GateApprovalRepository,
    GateIntakeRepository,
    PolicyDecisionRepository,
    WorkflowRunRepository,
)

_OUTCOME_TO_EVIDENCE_STATE = {
    PolicyOutcome.PASS: ResultState.PASS,
    PolicyOutcome.WARNING: ResultState.WARNING,
    PolicyOutcome.NEEDS_REVIEW: ResultState.NEEDS_REVIEW,
    PolicyOutcome.REJECT: ResultState.FAIL,
}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_sha256(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _redacted_dict(redactor: SecretRedactor, value: dict[str, Any] | None) -> dict[str, JsonValue]:
    redacted = redactor.redact_mapping(value or {})
    return cast("dict[str, JsonValue]", json.loads(json.dumps(redacted, default=str)))


def _evidence_canonical(record: EvidenceRecord) -> dict[str, Any]:
    return {
        "evidence_id": record.evidence_id,
        "artifact_sha256": record.artifact_sha256,
        "analysis_run_id": record.analysis_run_id,
        "workflow_run_id": record.workflow_run_id,
        "check_name": record.check_name,
        "plugin_id": record.plugin_id,
        "plugin_version": record.plugin_version,
        "tool_name": record.tool_name,
        "tool_version": record.tool_version,
        "configuration": record.configuration,
        "result_state": record.result_state.value,
        "summary": record.summary,
        "details": record.details,
        "evidence_refs": record.evidence_refs,
        "limitations": record.limitations,
        "created_at": record.created_at.isoformat(),
    }


def _finding_canonical(finding: Finding) -> dict[str, Any]:
    return {
        "finding_id": finding.finding_id,
        "analysis_run_id": finding.analysis_run_id,
        "artifact_sha256": finding.artifact_sha256,
        "code": str(finding.code),
        "category": finding.category.value,
        "severity": finding.severity.value,
        "status": finding.status.value,
        "message": finding.message,
        "explanation": finding.explanation,
        "evidence_refs": finding.evidence_refs,
        "created_at": finding.created_at.isoformat(),
    }


def compute_gate_evidence_digest(
    *,
    artifact_sha256: str,
    policy_id: str,
    policy_version: str,
    evidence: list[EvidenceRecord],
    findings: list[Finding],
    decision_id: str,
    outcome: PolicyOutcome,
    rationale: str | None,
    decided_at: datetime,
) -> str:
    """Canonical digest binding an approval to artifact, policy, evidence, and findings."""
    payload = {
        "artifact_sha256": artifact_sha256,
        "policy_id": policy_id,
        "policy_version": policy_version,
        "evidence": [
            _evidence_canonical(record)
            for record in sorted(evidence, key=lambda item: item.evidence_id)
        ],
        "findings": [
            _finding_canonical(finding)
            for finding in sorted(findings, key=lambda item: item.finding_id)
        ],
        "decision": {
            "decision_id": decision_id,
            "outcome": outcome.value,
            "rationale": rationale,
            "decided_at": decided_at.isoformat(),
        },
    }
    return _canonical_sha256(payload)


def _collect_artifact_context(
    session: Session, artifact_sha256: str
) -> tuple[list[EvidenceRecord], list[Finding], list[WorkflowRun]]:
    evidence_repo = EvidenceRecordRepository(session)
    seen: set[str] = set()
    evidence: list[EvidenceRecord] = []
    for record in evidence_repo.list_by_artifact(artifact_sha256, limit=1000):
        if record.plugin_id == GATE_PLUGIN_ID or record.evidence_id in seen:
            continue
        seen.add(record.evidence_id)
        evidence.append(record)
    workflow_runs = sorted(
        WorkflowRunRepository(session).list_by_artifact_digest(artifact_sha256, limit=1000),
        key=lambda run: run.workflow_run_id,
    )
    for run in workflow_runs:
        for record in evidence_repo.list_by_workflow(run.workflow_run_id, limit=1000):
            if record.plugin_id == GATE_PLUGIN_ID or record.evidence_id in seen:
                continue
            seen.add(record.evidence_id)
            evidence.append(record)
    evidence.sort(key=lambda item: item.evidence_id)
    findings = sorted(
        FindingRepository(session).list_by_artifact_sha256(artifact_sha256, limit=1000),
        key=lambda item: item.finding_id,
    )
    return evidence, findings, workflow_runs


def _detected_formats(artifact: Artifact, evidence: list[EvidenceRecord]) -> list[str]:
    formats: set[str] = set()
    if isinstance(artifact.detected_type, str) and artifact.detected_type.strip():
        formats.add(artifact.detected_type.strip())
    for record in evidence:
        if record.check_name == "sentinel.identification":
            identification = record.details.get("identification")
            if isinstance(identification, dict):
                detected = identification.get("detected_format")
                if isinstance(detected, str) and detected.strip():
                    formats.add(detected.strip())
        if record.check_name.startswith("external.") and record.check_name.endswith(
            "identification"
        ):
            detected = record.details.get("detected_format")
            if isinstance(detected, str) and detected.strip():
                formats.add(detected.strip())
    return sorted(formats) if formats else ["UNKNOWN"]


def _tool_plugin_versions(evidence: list[EvidenceRecord]) -> list[dict[str, str]]:
    seen: set[tuple[str, str, str]] = set()
    items: list[dict[str, str]] = []

    def add(kind: str, identifier: str, version: str) -> None:
        key = (kind, identifier, version)
        if key in seen:
            return
        seen.add(key)
        items.append({"kind": kind, "identifier": identifier, "version": version})

    add("plugin", GATE_PLUGIN_ID, GATE_PLUGIN_VERSION)
    for record in sorted(evidence, key=lambda item: item.evidence_id):
        if record.plugin_id:
            add("plugin", record.plugin_id, record.plugin_version or "unknown")
        if record.tool_name:
            add("tool", record.tool_name, record.tool_version or "unknown")
    return items


class GateService:
    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        store: ArtifactStore,
        audit: AuditService,
        intake: ArtifactIntakeService,
        settings: Settings,
        sentinel: SentinelService | None = None,
        workflow: WorkflowAssuranceService | None = None,
        crypto: GateCrypto | None = None,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._store = store
        self._audit = audit
        self._intake = intake
        self._settings = settings
        self._sentinel = sentinel
        self._workflow = workflow
        self._crypto = crypto
        self._redactor = redactor or SecretRedactor()

    @property
    def store(self) -> ArtifactStore:
        return self._store

    def _registry(self) -> PolicyRegistry:
        return PolicyRegistry(self._settings.gate_policy_dir)

    def _resolve_policy(self, reference: str | None = None) -> tuple[GatePolicy, str]:
        registry = self._registry()
        if reference is None:
            reference = self._settings.gate_default_policy
        return registry.resolve(reference)

    def _policy_by_id_version(self, policy_id: str, version: str) -> GatePolicy:
        policy, _source = self._registry().resolve(f"{policy_id}@{version}")
        return policy

    def list_policies(self) -> list[GatePolicySummary]:
        summaries: list[GatePolicySummary] = []
        for policy, source in self._registry().list_policies():
            rule_models = [
                PolicyRuleModel(
                    rule_id=rule.rule_id,
                    kind=rule.kind,
                    mandatory=rule.mandatory,
                    outcome=rule.outcome.value,
                    description=rule.description,
                    parameters=cast(
                        "dict[str, JsonValue]",
                        {
                            "plugin_ids": cast("list[JsonValue]", rule.plugin_ids),
                            "check_name_patterns": cast(
                                "list[JsonValue]", rule.check_name_patterns
                            ),
                            "check_names": cast("list[JsonValue]", rule.check_names),
                            "finding_codes": cast("list[JsonValue]", rule.finding_codes),
                            "match_categories": [
                                category.value for category in rule.match_categories
                            ],
                            "match_states": [state.value for state in rule.match_states],
                            "allowed_states": [state.value for state in rule.allowed_states],
                            "on_missing": rule.on_missing.value if rule.on_missing else None,
                            "on_error": rule.on_error.value if rule.on_error else None,
                            "on_not_run": rule.on_not_run.value if rule.on_not_run else None,
                            "on_failure": rule.on_failure.value if rule.on_failure else None,
                        },
                    ),
                )
                for rule in policy.rules
            ]
            summaries.append(
                GatePolicySummary(
                    policy_schema_version=policy.policy_schema_version,
                    policy_id=policy.policy_id,
                    version=policy.version,
                    description=policy.description,
                    fingerprint=policy.fingerprint,
                    source="builtin" if source == "builtin" else "directory",
                    rules=rule_models,
                )
            )
        return summaries

    def _crypto_adapter(self) -> GateCrypto:
        if self._crypto is not None:
            return self._crypto
        return GateCrypto(
            executable=self._settings.gate_signing_executable,
            certificate_path=self._settings.gate_signing_certificate_path,
            private_key_path=self._settings.gate_signing_private_key_path,
            trust_dir=self._settings.effective_gate_trust_dir,
            timeout_seconds=self._settings.gate_crypto_timeout_seconds,
        )

    def _create_gate(
        self,
        artifact: Artifact,
        *,
        policy: GatePolicy,
        policy_source: str,
        context: dict[str, Any] | None,
        actor: str,
        source: str,
        run_sentinel: bool,
    ) -> GateIntake:
        now = utc_now()
        gate_id = new_id()
        import_context = _redacted_dict(
            self._redactor,
            {
                "gate_import_version": "1.0",
                "source": source,
                "policy_ref": policy.reference,
                "policy_source": policy_source,
                "context": self._redactor.redact_mapping(context or {}),
            },
        )
        gate = GateIntake(
            gate_id=gate_id,
            artifact_id=artifact.artifact_id,
            artifact_sha256=artifact.sha256,
            state=GateState.QUARANTINED,
            policy_id=policy.policy_id,
            policy_version=policy.version,
            import_context=import_context,
            created_at=now,
            updated_at=now,
        )
        with session_scope(self._session_factory) as session:
            GateIntakeRepository(session).add(gate)
        self._audit.record(
            action=AuditAction.ARTIFACT_INTAKE,
            actor=actor[:128] or "local-operator",
            entity_type="gate_intake",
            entity_id=gate_id,
            details={
                "gate_id": gate_id,
                "artifact_id": artifact.artifact_id,
                "artifact_sha256": artifact.sha256,
                "policy_id": policy.policy_id,
                "policy_version": policy.version,
                "state": gate.state.value,
                "source": source,
            },
            occurred_at=now,
        )
        if run_sentinel and self._sentinel is not None:
            self._sentinel.run_analysis(artifact.artifact_id, actor=actor)
            completed_at = utc_now()
            gate = gate.model_copy(
                update={"checks_completed_at": completed_at, "updated_at": completed_at}
            )
            with session_scope(self._session_factory) as session:
                gate = GateIntakeRepository(session).update(gate)
        return gate

    def intake_file(
        self,
        source_path: Path | str,
        *,
        policy_ref: str | None = None,
        import_context: dict[str, Any] | None = None,
        actor: str = "local-operator",
        run_sentinel: bool = True,
        source: str = "gate_intake",
    ) -> GateIntake:
        policy, policy_source = self._resolve_policy(policy_ref)
        artifact = self._intake.intake_file(
            Path(source_path),
            source=source,
            context=import_context,
            actor=actor,
        )
        return self._create_gate(
            artifact,
            policy=policy,
            policy_source=policy_source,
            context=import_context,
            actor=actor,
            source=source,
            run_sentinel=run_sentinel,
        )

    def intake_artifact(
        self,
        artifact_id: str,
        *,
        policy_ref: str | None = None,
        import_context: dict[str, Any] | None = None,
        actor: str = "local-operator",
        run_sentinel: bool = True,
        source: str = "existing_artifact",
    ) -> GateIntake:
        policy, policy_source = self._resolve_policy(policy_ref)
        artifact = self._intake.get_artifact(artifact_id)
        return self._create_gate(
            artifact,
            policy=policy,
            policy_source=policy_source,
            context=import_context,
            actor=actor,
            source=source,
            run_sentinel=run_sentinel,
        )

    def get_gate(self, gate_id: str) -> GateIntake:
        with session_scope(self._session_factory) as session:
            gate = GateIntakeRepository(session).get(gate_id)
        if gate is None:
            raise NotFoundError(f"Gate intake '{gate_id}' was not found.")
        return gate

    def list_gates(self, *, limit: int = 1000, offset: int = 0) -> list[GateIntake]:
        with session_scope(self._session_factory) as session:
            return GateIntakeRepository(session).list_all(limit=limit, offset=offset)

    def get_evaluation(self, gate_id: str) -> GateEvaluationReport:
        """Return the stored policy evaluation report without rerunning checks or policies."""
        gate = self.get_gate(gate_id)
        if gate.decision_id is None:
            raise GateStateError(
                f"Gate '{gate_id}' has no stored policy evaluation.",
                code="GATE_EVALUATION_UNAVAILABLE",
            )
        with session_scope(self._session_factory) as session:
            decision = PolicyDecisionRepository(session).get(gate.decision_id)
            artifact = ArtifactRepository(session).get(gate.artifact_id)
            if decision is None or artifact is None:
                raise GateStateError(
                    f"Stored policy evaluation for gate '{gate_id}' is incomplete.",
                    code="GATE_EVALUATION_UNAVAILABLE",
                )
            evidence, findings, workflow_runs = _collect_artifact_context(session, artifact.sha256)
            gate_records = [
                record
                for record in EvidenceRecordRepository(session).list_by_artifact(
                    artifact.sha256, limit=1000
                )
                if record.plugin_id == GATE_PLUGIN_ID
                and record.check_name == "gate.policy.evaluation"
                and record.details.get("decision_id") == decision.decision_id
            ]
        if not gate_records:
            raise GateStateError(
                f"Stored policy evaluation evidence for gate '{gate_id}' is missing.",
                code="GATE_EVALUATION_UNAVAILABLE",
            )
        gate_evidence = gate_records[-1]
        raw_rules = gate_evidence.details.get("rule_results")
        rule_results = (
            [RuleEvaluation.model_validate(item) for item in raw_rules]
            if isinstance(raw_rules, list)
            else []
        )
        evaluation_context = gate.import_context.get("evaluation")
        context_map = evaluation_context if isinstance(evaluation_context, dict) else {}
        raw_fingerprint = context_map.get("policy_fingerprint")
        policy_fingerprint = (
            raw_fingerprint
            if isinstance(raw_fingerprint, str)
            else gate_evidence.configuration.get("policy_fingerprint")
        )
        if not isinstance(policy_fingerprint, str):
            policy_fingerprint = ""
        raw_digest = context_map.get("evidence_digest")
        evidence_digest = (
            raw_digest
            if isinstance(raw_digest, str)
            else gate_evidence.details.get("evidence_digest")
        )
        if not isinstance(evidence_digest, str):
            evidence_digest = ""
        return GateEvaluationReport(
            generated_at=decision.decided_at,
            gate=gate,
            artifact=artifact,
            decision=decision,
            policy_id=decision.policy_id,
            policy_version=decision.policy_version,
            policy_fingerprint=policy_fingerprint,
            outcome=decision.outcome,
            rule_results=rule_results,
            evidence=[*evidence, gate_evidence],
            findings=findings,
            workflow_runs=workflow_runs,
            evidence_digest=evidence_digest,
            limitations=list(decision.limitations or POLICY_LIMITATIONS),
        )

    def get_artifact(self, artifact_id: str) -> Artifact:
        with session_scope(self._session_factory) as session:
            artifact = ArtifactRepository(session).get(artifact_id)
        if artifact is None:
            raise NotFoundError(f"Artifact '{artifact_id}' was not found.")
        return artifact

    def _artifact_bytes_problem(self, artifact: Artifact) -> str | None:
        expected = artifact.sha256
        quarantine_path = self._store.quarantine_path(expected)
        try:
            self._store.verify_file(quarantine_path, expected)
        except ArtifactStoreError:
            return "Quarantined artifact bytes are missing or do not match the recorded digest."
        try:
            current_path = self._store.resolve(artifact.storage_namespace, artifact.storage_key)
            self._store.verify_file(current_path, expected)
        except (ArtifactStoreError, ValueError):
            return "Stored artifact bytes are missing or do not match the recorded digest."
        return None

    def evaluate(
        self,
        gate_id: str,
        *,
        policy_ref: str | None = None,
        actor: str = "local-operator",
    ) -> GateEvaluationReport:
        gate = self.get_gate(gate_id)
        if gate.state not in (GateState.QUARANTINED, GateState.EVALUATED):
            raise GateStateError(
                f"Gate '{gate_id}' cannot be evaluated in state {gate.state.value}.",
                code="GATE_STATE_INVALID",
            )
        reference = (
            policy_ref if policy_ref is not None else f"{gate.policy_id}@{gate.policy_version}"
        )
        policy, policy_source = self._resolve_policy(reference)
        with session_scope(self._session_factory) as session:
            artifact = ArtifactRepository(session).get(gate.artifact_id)
            if artifact is None:
                raise NotFoundError(f"Artifact '{gate.artifact_id}' was not found.")
            decision_id = new_id()
            gate_evidence_id = new_id()
            evidence, findings, workflow_runs = _collect_artifact_context(session, artifact.sha256)
            outcome, rule_results, rationale, _refs, decided_at = evaluate_policy(
                policy, evidence=evidence, findings=findings
            )
            integrity_problem = self._artifact_bytes_problem(artifact)
            rule_list = list(rule_results)
            if integrity_problem is not None:
                outcome = PolicyOutcome.REJECT
                rule_list.append(
                    RuleEvaluation(
                        rule_id="gate-artifact-integrity",
                        kind="integrity",
                        mandatory=True,
                        satisfied=False,
                        condition="failure",
                        outcome=PolicyOutcome.REJECT,
                        detail=integrity_problem,
                        evidence_refs=[],
                    )
                )
                rationale = (f"ARTIFACT INTEGRITY FAILURE: {integrity_problem}\n{rationale}")[:8000]
            if any(
                result.outcome == PolicyOutcome.REJECT and not result.satisfied
                for result in rule_list
            ):
                outcome = PolicyOutcome.REJECT
            elif any(
                result.outcome == PolicyOutcome.NEEDS_REVIEW and not result.satisfied
                for result in rule_list
            ) and outcome in (PolicyOutcome.PASS, PolicyOutcome.WARNING):
                outcome = PolicyOutcome.NEEDS_REVIEW
            elif (
                any(
                    result.outcome == PolicyOutcome.WARNING and not result.satisfied
                    for result in rule_list
                )
                and outcome == PolicyOutcome.PASS
            ):
                outcome = PolicyOutcome.WARNING
            decision = PolicyDecision(
                decision_id=decision_id,
                artifact_sha256=artifact.sha256,
                policy_id=policy.policy_id,
                policy_version=policy.version,
                outcome=outcome,
                evidence_refs=[record.evidence_id for record in evidence] + [gate_evidence_id],
                rationale=rationale[:8000],
                limitations=list(POLICY_LIMITATIONS),
                decided_at=decided_at,
            )
            evidence_digest = compute_gate_evidence_digest(
                artifact_sha256=artifact.sha256,
                policy_id=policy.policy_id,
                policy_version=policy.version,
                evidence=evidence,
                findings=findings,
                decision_id=decision.decision_id,
                outcome=decision.outcome,
                rationale=decision.rationale,
                decided_at=decision.decided_at,
            )
            gate_evidence = EvidenceRecord(
                evidence_id=gate_evidence_id,
                artifact_sha256=artifact.sha256,
                check_name="gate.policy.evaluation",
                plugin_id=GATE_PLUGIN_ID,
                plugin_version=GATE_PLUGIN_VERSION,
                configuration={
                    "policy_id": policy.policy_id,
                    "policy_version": policy.version,
                    "policy_fingerprint": policy.fingerprint,
                    "policy_source": policy_source,
                    "rule_count": len(rule_list),
                },
                result_state=_OUTCOME_TO_EVIDENCE_STATE[outcome],
                summary=(
                    f"Gate policy {policy.reference} evaluated {len(rule_list)} rule(s) "
                    f"with outcome {outcome.value}."
                )[:4000],
                details={
                    "gate_id": gate_id,
                    "decision_id": decision.decision_id,
                    "outcome": outcome.value,
                    "policy_id": policy.policy_id,
                    "policy_version": policy.version,
                    "policy_fingerprint": policy.fingerprint,
                    "rule_results": [result.model_dump(mode="json") for result in rule_list],
                    "evidence_digest": evidence_digest,
                    "artifact_integrity_problem": integrity_problem,
                    "collects_sentinel_and_workflow_evidence": True,
                    "reproducibility_not_assessed": True,
                },
                evidence_refs=[record.evidence_id for record in evidence],
                limitations=list(POLICY_LIMITATIONS),
                created_at=decided_at,
            )
            evaluation_context = {
                "decision_id": decision.decision_id,
                "policy_id": policy.policy_id,
                "policy_version": policy.version,
                "policy_fingerprint": policy.fingerprint,
                "evidence_digest": evidence_digest,
                "outcome": outcome.value,
                "evaluated_at": decided_at.isoformat(),
            }
            import_context = dict(gate.import_context)
            import_context["evaluation"] = cast("JsonValue", evaluation_context)
            updated_gate = gate.model_copy(
                update={
                    "state": GateState.EVALUATED,
                    "policy_id": policy.policy_id,
                    "policy_version": policy.version,
                    "decision_id": decision.decision_id,
                    "approval_id": None,
                    "checks_completed_at": gate.checks_completed_at or decided_at,
                    "policy_evaluated_at": decided_at,
                    "updated_at": decided_at,
                    "import_context": import_context,
                }
            )
            PolicyDecisionRepository(session).add(decision)
            EvidenceRecordRepository(session).add(gate_evidence)
            updated_gate = GateIntakeRepository(session).update(updated_gate)
        self._audit.record(
            action=AuditAction.POLICY_EVALUATION,
            actor=actor[:128] or "local-operator",
            entity_type="gate_decision",
            entity_id=decision.decision_id,
            details={
                "gate_id": gate_id,
                "decision_id": decision.decision_id,
                "policy_id": policy.policy_id,
                "policy_version": policy.version,
                "policy_fingerprint": policy.fingerprint,
                "outcome": outcome.value,
                "evidence_digest": evidence_digest,
                "evidence_count": len(evidence),
                "finding_count": len(findings),
                "workflow_run_count": len(workflow_runs),
            },
            occurred_at=decided_at,
        )
        return GateEvaluationReport(
            generated_at=decided_at,
            gate=updated_gate,
            artifact=artifact,
            decision=decision,
            policy_id=policy.policy_id,
            policy_version=policy.version,
            policy_fingerprint=policy.fingerprint,
            outcome=outcome,
            rule_results=rule_list,
            evidence=[*evidence, gate_evidence],
            findings=findings,
            workflow_runs=workflow_runs,
            evidence_digest=evidence_digest,
            limitations=list(POLICY_LIMITATIONS),
        )

    def get_decision(self, decision_id: str) -> PolicyDecision:
        with session_scope(self._session_factory) as session:
            decision = PolicyDecisionRepository(session).get(decision_id)
        if decision is None:
            raise NotFoundError(f"Policy decision '{decision_id}' was not found.")
        return decision

    def get_approval(self, approval_id: str) -> GateApproval:
        with session_scope(self._session_factory) as session:
            approval = GateApprovalRepository(session).get(approval_id)
        if approval is None:
            raise NotFoundError(f"Gate approval '{approval_id}' was not found.")
        return approval

    def list_approvals(self, gate_id: str) -> list[GateApproval]:
        with session_scope(self._session_factory) as session:
            return GateApprovalRepository(session).list_by_gate(gate_id)

    @staticmethod
    def _normalize_action(action: GateApprovalAction | str) -> GateApprovalAction:
        if isinstance(action, GateApprovalAction):
            return action
        text = str(action).strip().lower()
        if text in ("approve", "approved", "approval"):
            return GateApprovalAction.APPROVE
        if text in ("reject", "rejected", "rejection"):
            return GateApprovalAction.REJECT
        raise GateStateError(
            "Human decision action must be APPROVE or REJECT.",
            code="GATE_ACTION_INVALID",
        )

    def decide(
        self,
        gate_id: str,
        *,
        action: GateApprovalAction | str,
        approver: str,
        rationale: str | None = None,
        actor: str | None = None,
    ) -> GateApprovalReport:
        decision_action = self._normalize_action(action)
        clean_approver = self._redactor.redact_text(str(approver).strip())[:256]
        if not clean_approver:
            raise GateStateError("A named approver is required.", code="APPROVER_REQUIRED")
        clean_rationale = (
            self._redactor.redact_text(rationale.strip())[:8000]
            if isinstance(rationale, str) and rationale.strip()
            else None
        )
        gate = self.get_gate(gate_id)
        if gate.state != GateState.EVALUATED or gate.decision_id is None:
            raise GateStateError(
                f"Gate '{gate_id}' requires completed policy evaluation before a human decision.",
                code="GATE_EVALUATION_REQUIRED",
            )
        audit_actor = (actor or clean_approver)[:128] or clean_approver
        with session_scope(self._session_factory) as session:
            gate_row = GateIntakeRepository(session).get(gate_id)
            if gate_row is None:
                raise NotFoundError(f"Gate intake '{gate_id}' was not found.")
            gate = gate_row
            artifact = ArtifactRepository(session).get(gate.artifact_id)
            decision_id = gate.decision_id
            if decision_id is None:
                raise GateStateError(
                    "Gate evaluation state is incomplete; re-evaluate before deciding.",
                    code="GATE_EVALUATION_REQUIRED",
                )
            decision = PolicyDecisionRepository(session).get(decision_id)
            if artifact is None or decision is None:
                raise GateStateError(
                    "Gate evaluation state is incomplete; re-evaluate before deciding.",
                    code="GATE_EVALUATION_REQUIRED",
                )
            evaluation_context = gate.import_context.get("evaluation")
            if not isinstance(evaluation_context, dict):
                raise GateStateError(
                    "Gate evaluation context is missing; re-evaluate before deciding.",
                    code="GATE_EVALUATION_REQUIRED",
                )
            stored_fingerprint = evaluation_context.get("policy_fingerprint")
            stored_digest = evaluation_context.get("evidence_digest")
            if not isinstance(stored_fingerprint, str) or not isinstance(stored_digest, str):
                raise GateStateError(
                    "Gate evaluation context is incomplete; re-evaluate before deciding.",
                    code="GATE_EVALUATION_REQUIRED",
                )
            if artifact.sha256 != gate.artifact_sha256:
                raise GateStateError(
                    "Artifact digest does not match the gate intake record.",
                    code="ARTIFACT_CHANGED",
                )
            try:
                current_policy = self._policy_by_id_version(
                    decision.policy_id, decision.policy_version
                )
            except GatePolicyError as exc:
                raise GateStateError(
                    "The evaluated policy version is no longer available; re-evaluate.",
                    code="POLICY_VERSION_UNAVAILABLE",
                ) from exc
            if current_policy.fingerprint != stored_fingerprint:
                raise GateStateError(
                    "Policy content changed for this version; re-evaluate before deciding.",
                    code="POLICY_CHANGED",
                )
            evidence, findings, _workflow_runs = _collect_artifact_context(session, artifact.sha256)
            current_digest = compute_gate_evidence_digest(
                artifact_sha256=artifact.sha256,
                policy_id=decision.policy_id,
                policy_version=decision.policy_version,
                evidence=evidence,
                findings=findings,
                decision_id=decision.decision_id,
                outcome=decision.outcome,
                rationale=decision.rationale,
                decided_at=decision.decided_at,
            )
            if current_digest != stored_digest:
                raise GateStateError(
                    "Evidence or findings changed after policy evaluation; re-evaluate "
                    "before deciding.",
                    code="EVIDENCE_CHANGED",
                )
            if decision_action == GateApprovalAction.APPROVE:
                if decision.outcome not in (PolicyOutcome.PASS, PolicyOutcome.WARNING):
                    raise GateStateError(
                        f"Policy outcome {decision.outcome.value} does not permit approval.",
                        code="POLICY_OUTCOME_BLOCKS_APPROVAL",
                    )
                integrity_problem = self._artifact_bytes_problem(artifact)
                if integrity_problem is not None:
                    raise GateStateError(integrity_problem, code="ARTIFACT_CHANGED")
                if artifact.storage_namespace == StorageNamespace.QUARANTINE:
                    try:
                        self._store.promote_to_approved(
                            artifact.storage_key, expected_sha256=artifact.sha256
                        )
                    except ArtifactStoreError as exc:
                        raise GateStateError(
                            "Artifact bytes do not match the recorded digest.",
                            code="ARTIFACT_CHANGED",
                        ) from exc
            decided_at = utc_now()
            approval_id = new_id()
            approval = GateApproval(
                approval_id=approval_id,
                gate_id=gate.gate_id,
                artifact_id=artifact.artifact_id,
                artifact_sha256=artifact.sha256,
                policy_id=decision.policy_id,
                policy_version=decision.policy_version,
                decision_id=decision.decision_id,
                policy_outcome=decision.outcome,
                evidence_digest=current_digest,
                evidence_refs=list(decision.evidence_refs),
                approver=clean_approver,
                action=decision_action,
                rationale=clean_rationale,
                status=ApprovalStatus.ACTIVE,
                decided_at=decided_at,
            )
            new_state = (
                GateState.APPROVED
                if decision_action == GateApprovalAction.APPROVE
                else GateState.REJECTED
            )
            import_context = dict(gate.import_context)
            import_context["approval"] = cast(
                "JsonValue",
                {
                    "approval_id": approval_id,
                    "evidence_digest": current_digest,
                    "policy_fingerprint": stored_fingerprint,
                    "decided_at": decided_at.isoformat(),
                    "action": decision_action.value,
                },
            )
            updated_gate = gate.model_copy(
                update={
                    "state": new_state,
                    "approval_id": approval_id,
                    "updated_at": decided_at,
                    "import_context": import_context,
                }
            )
            GateApprovalRepository(session).add(approval)
            updated_gate = GateIntakeRepository(session).update(updated_gate)
            if decision_action == GateApprovalAction.APPROVE and (
                artifact.storage_namespace == StorageNamespace.QUARANTINE
            ):
                ArtifactRepository(session).update_storage_namespace(
                    artifact.artifact_id,
                    StorageNamespace.APPROVED,
                    cas_storage_key(artifact.sha256),
                )
                artifact = artifact.model_copy(
                    update={
                        "storage_namespace": StorageNamespace.APPROVED,
                        "storage_key": cas_storage_key(artifact.sha256),
                    }
                )
        self._audit.record(
            action=AuditAction.APPROVAL,
            actor=audit_actor,
            entity_type="gate_approval",
            entity_id=approval.approval_id,
            details={
                "gate_id": gate.gate_id,
                "approval_id": approval.approval_id,
                "artifact_id": artifact.artifact_id,
                "artifact_sha256": artifact.sha256,
                "action": decision_action.value,
                "policy_id": approval.policy_id,
                "policy_version": approval.policy_version,
                "policy_outcome": approval.policy_outcome.value,
                "evidence_digest": approval.evidence_digest,
                "approver": clean_approver,
                "gate_state": new_state.value,
            },
            occurred_at=decided_at,
        )
        return GateApprovalReport(
            generated_at=decided_at,
            gate=updated_gate,
            artifact=artifact,
            approval=approval,
            decision=decision,
            evidence_digest=current_digest,
            limitations=list(POLICY_LIMITATIONS),
        )

    def approve(
        self,
        gate_id: str,
        *,
        approver: str,
        rationale: str | None = None,
        actor: str | None = None,
    ) -> GateApprovalReport:
        return self.decide(
            gate_id,
            action=GateApprovalAction.APPROVE,
            approver=approver,
            rationale=rationale,
            actor=actor,
        )

    def reject(
        self,
        gate_id: str,
        *,
        approver: str,
        rationale: str | None = None,
        actor: str | None = None,
    ) -> GateApprovalReport:
        return self.decide(
            gate_id,
            action=GateApprovalAction.REJECT,
            approver=approver,
            rationale=rationale,
            actor=actor,
        )

    def check_approval(self, gate_id: str, *, invalidate: bool = True) -> ApprovalValidation:
        generated_at = utc_now()
        with session_scope(self._session_factory) as session:
            gate = GateIntakeRepository(session).get(gate_id)
            if gate is None:
                raise NotFoundError(f"Gate intake '{gate_id}' was not found.")
            if gate.approval_id is None:
                return ApprovalValidation(
                    generated_at=generated_at,
                    gate_id=gate_id,
                    valid=False,
                    gate=gate,
                    approval=None,
                    reasons=["No human decision is recorded for this gate."],
                )
            approval = GateApprovalRepository(session).get(gate.approval_id)
            if approval is None:
                return ApprovalValidation(
                    generated_at=generated_at,
                    gate_id=gate_id,
                    valid=False,
                    gate=gate,
                    approval=None,
                    reasons=["The recorded approval row is missing."],
                )
            if approval.action != GateApprovalAction.APPROVE:
                return ApprovalValidation(
                    generated_at=generated_at,
                    gate_id=gate_id,
                    valid=False,
                    gate=gate,
                    approval=approval,
                    reasons=["Recorded human action is a rejection, not an approval."],
                )
            if approval.status == ApprovalStatus.INVALIDATED:
                return ApprovalValidation(
                    generated_at=generated_at,
                    gate_id=gate_id,
                    valid=False,
                    gate=gate,
                    approval=approval,
                    reasons=[approval.invalidated_reason or "Approval was invalidated."],
                )
            reasons: list[str] = []
            if gate.state == GateState.INVALIDATED:
                reasons.append("Gate is already invalidated.")
            elif gate.state not in (GateState.APPROVED, GateState.EXPORTED):
                reasons.append(f"Gate state {gate.state.value} does not authorize export.")
            artifact = ArtifactRepository(session).get(gate.artifact_id)
            decision = PolicyDecisionRepository(session).get(approval.decision_id)
            if artifact is None:
                reasons.append("Artifact record is missing.")
            if decision is None:
                reasons.append("Policy decision record is missing.")
            if gate.artifact_sha256 != approval.artifact_sha256:
                reasons.append("Gate artifact digest does not match the approval digest.")
            if approval.artifact_id != gate.artifact_id:
                reasons.append("Approval artifact ID does not match the gate artifact ID.")
            if approval.gate_id != gate.gate_id:
                reasons.append("Approval gate ID does not match the gate intake.")
            if artifact is not None:
                if artifact.sha256 != approval.artifact_sha256:
                    reasons.append("Artifact record digest changed after approval.")
                if artifact.artifact_id != approval.artifact_id:
                    reasons.append("Artifact record ID does not match the approval.")
                bytes_problem = self._artifact_bytes_problem(artifact)
                if bytes_problem is not None:
                    reasons.append(bytes_problem)
            if (
                gate.policy_id != approval.policy_id
                or gate.policy_version != approval.policy_version
            ):
                reasons.append("Gate policy version does not match the approval policy version.")
            if gate.decision_id != approval.decision_id:
                reasons.append("Gate decision ID does not match the approval decision ID.")
            if decision is not None:
                if (
                    decision.policy_id != approval.policy_id
                    or decision.policy_version != approval.policy_version
                ):
                    reasons.append("Policy decision policy version does not match the approval.")
                if decision.decision_id != approval.decision_id:
                    reasons.append("Policy decision ID does not match the approval.")
                if decision.outcome != approval.policy_outcome:
                    reasons.append("Policy decision outcome does not match the approval outcome.")
                if decision.outcome not in (PolicyOutcome.PASS, PolicyOutcome.WARNING):
                    reasons.append(
                        f"Policy outcome {decision.outcome.value} does not permit approval."
                    )
                if decision.evidence_refs != approval.evidence_refs:
                    reasons.append("Approval evidence references differ from the policy decision.")
            evaluation_context = gate.import_context.get("evaluation")
            stored_fingerprint: str | None = None
            stored_digest: str | None = None
            if isinstance(evaluation_context, dict):
                raw_fingerprint = evaluation_context.get("policy_fingerprint")
                raw_digest = evaluation_context.get("evidence_digest")
                if isinstance(raw_fingerprint, str):
                    stored_fingerprint = raw_fingerprint
                if isinstance(raw_digest, str):
                    stored_digest = raw_digest
            if stored_fingerprint is None or stored_digest is None:
                reasons.append("Recorded policy evaluation context is incomplete.")
            elif stored_digest != approval.evidence_digest:
                reasons.append("Approval evidence digest does not match the recorded evaluation.")
            else:
                try:
                    current_policy = self._policy_by_id_version(
                        approval.policy_id, approval.policy_version
                    )
                except GatePolicyError:
                    reasons.append(
                        "Policy version is no longer available under the configured policy roots."
                    )
                else:
                    if current_policy.fingerprint != stored_fingerprint:
                        reasons.append("Policy content changed for this version after approval.")
            if decision is not None and artifact is not None:
                evidence, findings, _workflow_runs = _collect_artifact_context(
                    session, artifact.sha256
                )
                current_digest = compute_gate_evidence_digest(
                    artifact_sha256=artifact.sha256,
                    policy_id=decision.policy_id,
                    policy_version=decision.policy_version,
                    evidence=evidence,
                    findings=findings,
                    decision_id=decision.decision_id,
                    outcome=decision.outcome,
                    rationale=decision.rationale,
                    decided_at=decision.decided_at,
                )
                if current_digest != approval.evidence_digest:
                    reasons.append("Evidence or findings changed after approval.")
            if not reasons:
                return ApprovalValidation(
                    generated_at=generated_at,
                    gate_id=gate_id,
                    valid=True,
                    gate=gate,
                    approval=approval,
                    reasons=[],
                )
            if not invalidate:
                return ApprovalValidation(
                    generated_at=generated_at,
                    gate_id=gate_id,
                    valid=False,
                    gate=gate,
                    approval=approval,
                    reasons=reasons,
                )
            invalidated_at = utc_now()
            reason_text = "; ".join(reasons)[:4000]
            updated_approval = approval.model_copy(
                update={
                    "status": ApprovalStatus.INVALIDATED,
                    "invalidated_reason": reason_text,
                    "invalidated_at": invalidated_at,
                }
            )
            updated_gate = gate.model_copy(
                update={"state": GateState.INVALIDATED, "updated_at": invalidated_at}
            )
            updated_approval = GateApprovalRepository(session).update(updated_approval)
            updated_gate = GateIntakeRepository(session).update(updated_gate)
        self._audit.record(
            action=AuditAction.APPROVAL,
            actor="system",
            entity_type="gate_approval",
            entity_id=approval.approval_id,
            details={
                "event": "invalidated",
                "gate_id": gate_id,
                "approval_id": approval.approval_id,
                "reasons": reasons,
                "gate_state": GateState.INVALIDATED.value,
            },
            occurred_at=invalidated_at,
        )
        return ApprovalValidation(
            generated_at=invalidated_at,
            gate_id=gate_id,
            valid=False,
            gate=updated_gate,
            approval=updated_approval,
            reasons=reasons,
        )

    def get_export(self, export_id: str) -> ExportRecord:
        with session_scope(self._session_factory) as session:
            record = ExportRecordRepository(session).get(export_id)
        if record is None:
            raise NotFoundError(f"Export record '{export_id}' was not found.")
        return record

    def list_exports(self, gate_id: str) -> list[ExportRecord]:
        with session_scope(self._session_factory) as session:
            return ExportRecordRepository(session).list_by_gate(gate_id)

    def get_export_directory(self, export_id: str) -> Path:
        self.get_export(export_id)
        return self._store.export_directory(export_id)

    def export_artifact(
        self,
        gate_id: str,
        *,
        destination: str,
        purpose: str,
        exported_by: str,
        export_context: dict[str, Any] | None = None,
    ) -> ExportRecord:
        clean_destination = self._redactor.redact_text(str(destination).strip())[:512]
        clean_purpose = self._redactor.redact_text(str(purpose).strip())[:512]
        clean_exported_by = self._redactor.redact_text(str(exported_by).strip())[:128]
        if not clean_destination:
            raise GateStateError("An export destination is required.", code="EXPORT_FIELD_REQUIRED")
        if not clean_purpose:
            raise GateStateError("An export purpose is required.", code="EXPORT_FIELD_REQUIRED")
        if not clean_exported_by:
            raise GateStateError("An exporting operator is required.", code="EXPORT_FIELD_REQUIRED")
        validation = self.check_approval(gate_id, invalidate=True)
        if not validation.valid or validation.approval is None or validation.gate is None:
            reason = "; ".join(validation.reasons) if validation.reasons else "Approval is invalid."
            raise GateStateError(
                f"Export blocked because approval is not valid: {reason}",
                code="APPROVAL_INVALID",
            )
        approval = validation.approval
        gate = validation.gate
        if gate.state not in (GateState.APPROVED, GateState.EXPORTED):
            raise GateStateError(
                f"Gate state {gate.state.value} does not authorize export.",
                code="GATE_STATE_INVALID",
            )
        if approval.action != GateApprovalAction.APPROVE:
            raise GateStateError("Only an approved gate can be exported.", code="APPROVAL_INVALID")
        with session_scope(self._session_factory) as session:
            artifact = ArtifactRepository(session).get(gate.artifact_id)
            decision = PolicyDecisionRepository(session).get(approval.decision_id)
            if artifact is None or decision is None:
                raise GateStateError(
                    "Gate approval state is incomplete; export is blocked.",
                    code="APPROVAL_INVALID",
                )
            bytes_problem = self._artifact_bytes_problem(artifact)
            if bytes_problem is not None:
                raise GateStateError(bytes_problem, code="ARTIFACT_CHANGED")
            evidence_all = sorted(
                EvidenceRecordRepository(session).list_by_artifact(artifact.sha256, limit=1000),
                key=lambda item: item.evidence_id,
            )
            evidence_by_id = {record.evidence_id: record for record in evidence_all}
            referenced_evidence = [
                evidence_by_id[evidence_id]
                for evidence_id in decision.evidence_refs
                if evidence_id in evidence_by_id
            ]
            evidence_for_context, findings, workflow_runs = _collect_artifact_context(
                session, artifact.sha256
            )
            _ = evidence_for_context
        export_id = new_id()
        exported_at = utc_now()
        original_filename = artifact.original_filename or "artifact.bin"
        safe_payload_name = original_filename.replace("\\", "_").replace("/", "_")
        if not safe_payload_name or safe_payload_name in (".", ".."):
            safe_payload_name = "artifact.bin"
        if len(safe_payload_name) > 200:
            safe_payload_name = safe_payload_name[:200]
        payload_relative_path = f"payload/{safe_payload_name}"
        signer_info: SignerInfo = self._crypto_adapter().signer_info()
        formats = _detected_formats(artifact, referenced_evidence or evidence_for_context)
        evaluation_context = gate.import_context.get("evaluation")
        policy_fingerprint = (
            evaluation_context.get("policy_fingerprint")
            if isinstance(evaluation_context, dict)
            else None
        )
        redacted_export_context = _redacted_dict(self._redactor, export_context)
        timestamps = {
            "artifact_created_at": _iso(artifact.created_at),
            "gate_created_at": _iso(gate.created_at),
            "checks_completed_at": _iso(gate.checks_completed_at),
            "policy_evaluated_at": _iso(gate.policy_evaluated_at),
            "decision_decided_at": _iso(decision.decided_at),
            "approval_decided_at": _iso(approval.decided_at),
            "exported_at": exported_at.isoformat(),
        }
        evidence_details = [
            {
                "evidence_id": record.evidence_id,
                "check_name": record.check_name,
                "plugin_id": record.plugin_id,
                "plugin_version": record.plugin_version,
                "tool_name": record.tool_name,
                "tool_version": record.tool_version,
                "result_state": record.result_state.value,
                "summary": record.summary,
                "created_at": record.created_at.isoformat(),
            }
            for record in referenced_evidence
        ]
        findings_summary = [
            {
                "finding_id": finding.finding_id,
                "analysis_run_id": finding.analysis_run_id,
                "code": str(finding.code),
                "category": finding.category.value,
                "severity": finding.severity.value,
                "status": finding.status.value,
                "message": finding.message,
            }
            for finding in findings
        ]
        workflow_summary = [
            {
                "workflow_run_id": run.workflow_run_id,
                "platform": run.platform.value,
                "workflow_name": run.workflow_name,
                "source_revision": run.source_revision,
                "exit_status": run.exit_status,
                "missing_fields": cast("list[JsonValue]", run.missing_fields),
                "reproducibility_status": "NOT_ASSESSED",
            }
            for run in workflow_runs
        ]
        sbom_present = any("sbom" in record.check_name.lower() for record in referenced_evidence)
        manifest: dict[str, Any] = {
            "manifest_schema_version": "1.0",
            "manifest_type": "bioseclab.airgap_gate_export",
            "export_id": export_id,
            "generated_at": exported_at.isoformat(),
            "artifact": {
                "artifact_id": artifact.artifact_id,
                "name": original_filename,
                "sha256": artifact.sha256,
                "size_bytes": artifact.size_bytes,
                "detected_formats": formats,
                "path": payload_relative_path,
                "storage_namespace": artifact.storage_namespace.value,
            },
            "detected_formats": formats,
            "evidence_refs": list(decision.evidence_refs),
            "evidence": evidence_details,
            "findings": findings_summary,
            "workflow_runs": workflow_summary,
            "tool_plugin_versions": _tool_plugin_versions(referenced_evidence),
            "timestamps": timestamps,
            "policy_version": f"{decision.policy_id}@{decision.policy_version}",
            "policy": {
                "policy_id": decision.policy_id,
                "version": decision.policy_version,
                "fingerprint": policy_fingerprint,
                "decision_id": decision.decision_id,
                "outcome": decision.outcome.value,
                "rationale": decision.rationale,
            },
            "decision": {
                "decision_id": decision.decision_id,
                "approval_id": approval.approval_id,
                "action": approval.action.value,
                "outcome": approval.policy_outcome.value,
                "approver": approval.approver,
                "rationale": approval.rationale,
                "decided_at": approval.decided_at.isoformat(),
                "evidence_digest": approval.evidence_digest,
            },
            "approver": approval.approver,
            "import_context": gate.import_context,
            "export_context": {
                "export_id": export_id,
                "destination": clean_destination,
                "purpose": clean_purpose,
                "exported_by": clean_exported_by,
                "exported_at": exported_at.isoformat(),
                "context": redacted_export_context,
            },
            "signer": {
                "certificate_path": signer_info.certificate_path_name,
                "certificate_sha256": signer_info.certificate_sha256,
                "tool_name": signer_info.tool_name,
                "tool_version": signer_info.tool_version,
                "signature_algorithm": signer_info.signature_algorithm,
            },
            "bundle_layout": {
                "payload": payload_relative_path,
                "manifest": "manifest.json",
                "manifest_signature": "manifest.sig.pem",
                "signer_certificate": "signer-cert.pem",
                "in_toto_statement": "in-toto-statement.json",
                "in_toto_statement_signature": "in-toto-statement.sig.pem",
            },
            "standards": {
                "in_toto": {
                    "statement_type": "https://in-toto.io/Statement/v1",
                    "statement_path": "in-toto-statement.json",
                    "predicate_type": "https://bioseclab.local/attestation/airgap-gate-export/v1",
                },
                "sbom": {
                    "standard": "CycloneDX or SPDX only when SBOM data is present",
                    "sbom_evidence_present": sbom_present,
                    "included": False if not sbom_present else "derived_from_evidence_only",
                },
                "ro_crate": {
                    "included": False,
                    "note": "RO-Crate or Workflow Run RO-Crate packaging is optional and not "
                    "generated by this exporter.",
                },
            },
            "signature_statement": SIGNATURE_STATEMENT,
        }
        manifest = _redacted_dict(self._redactor, manifest)
        manifest_bytes = (
            json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        ).encode("utf-8")
        crypto = self._crypto_adapter()
        try:
            signed_manifest = crypto.sign(manifest_bytes)
            statement = {
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [
                    {
                        "name": original_filename,
                        "digest": {"sha256": artifact.sha256},
                    }
                ],
                "predicateType": "https://bioseclab.local/attestation/airgap-gate-export/v1",
                "predicate": manifest,
            }
            statement_bytes = (
                json.dumps(statement, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
            ).encode("utf-8")
            signed_statement = crypto.sign(statement_bytes)
        except GateCryptoError as exc:
            raise GateCryptoError(exc.message, code=exc.code) from exc
        manifest_sha256 = _sha256_bytes(manifest_bytes)
        signature_sha256 = _sha256_bytes(signed_manifest.signature)
        statement_sha256 = _sha256_bytes(statement_bytes)
        statement_signature_sha256 = _sha256_bytes(signed_statement.signature)
        source_path = self._store.resolve(artifact.storage_namespace, artifact.storage_key)
        try:
            self._store.copy_artifact_to_export(
                export_id,
                source_path,
                payload_relative_path,
                expected_sha256=artifact.sha256,
            )
            self._store.write_export_file(export_id, "manifest.json", manifest_bytes)
            self._store.write_export_file(export_id, "manifest.sig.pem", signed_manifest.signature)
            self._store.write_export_file(export_id, "signer-cert.pem", signed_manifest.certificate)
            self._store.write_export_file(export_id, "in-toto-statement.json", statement_bytes)
            self._store.write_export_file(
                export_id, "in-toto-statement.sig.pem", signed_statement.signature
            )
        except ArtifactStoreError as exc:
            raise GateStateError(
                "Export bundle could not be written safely.",
                code="EXPORT_WRITE_FAILED",
            ) from exc
        included_files = [
            ExportIncludedFile(
                path=payload_relative_path,
                role="artifact",
                sha256=artifact.sha256,
                size_bytes=artifact.size_bytes,
            ),
            ExportIncludedFile(
                path="manifest.json",
                role="manifest",
                sha256=manifest_sha256,
                size_bytes=len(manifest_bytes),
            ),
            ExportIncludedFile(
                path="manifest.sig.pem",
                role="manifest_signature",
                sha256=signature_sha256,
                size_bytes=len(signed_manifest.signature),
            ),
            ExportIncludedFile(
                path="in-toto-statement.json",
                role="in_toto_statement",
                sha256=statement_sha256,
                size_bytes=len(statement_bytes),
            ),
            ExportIncludedFile(
                path="in-toto-statement.sig.pem",
                role="in_toto_statement_signature",
                sha256=statement_signature_sha256,
                size_bytes=len(signed_statement.signature),
            ),
            ExportIncludedFile(
                path="signer-cert.pem",
                role="signer_certificate",
                sha256=signed_manifest.certificate_sha256,
                size_bytes=len(signed_manifest.certificate),
            ),
        ]
        record = ExportRecord(
            export_id=export_id,
            gate_id=gate.gate_id,
            artifact_id=artifact.artifact_id,
            artifact_sha256=artifact.sha256,
            approval_id=approval.approval_id,
            manifest_sha256=manifest_sha256,
            signature_sha256=signature_sha256,
            in_toto_statement_sha256=statement_sha256,
            in_toto_signature_sha256=statement_signature_sha256,
            signer_certificate_sha256=signed_manifest.certificate_sha256,
            signature_algorithm=signed_manifest.signature_algorithm,
            tool_name=signed_manifest.tool_name,
            tool_version=signed_manifest.tool_version,
            included_files=included_files,
            destination=clean_destination,
            purpose=clean_purpose,
            export_context=redacted_export_context,
            exported_by=clean_exported_by,
            exported_at=exported_at,
            storage_key=export_id,
        )
        with session_scope(self._session_factory) as session:
            gate_row = GateIntakeRepository(session).get(gate_id)
            if gate_row is None:
                raise NotFoundError(f"Gate intake '{gate_id}' was not found.")
            updated_gate = gate_row.model_copy(
                update={"state": GateState.EXPORTED, "updated_at": exported_at}
            )
            ExportRecordRepository(session).add(record)
            GateIntakeRepository(session).update(updated_gate)
        self._audit.record(
            action=AuditAction.MANIFEST_SIGNATURE,
            actor=clean_exported_by,
            entity_type="export_record",
            entity_id=export_id,
            details={
                "export_id": export_id,
                "gate_id": gate_id,
                "manifest_sha256": manifest_sha256,
                "signature_sha256": signature_sha256,
                "in_toto_statement_sha256": statement_sha256,
                "in_toto_signature_sha256": statement_signature_sha256,
                "signer_certificate_sha256": signed_manifest.certificate_sha256,
                "signature_algorithm": signed_manifest.signature_algorithm,
                "tool_name": signed_manifest.tool_name,
                "tool_version": signed_manifest.tool_version,
            },
            occurred_at=exported_at,
        )
        self._audit.record(
            action=AuditAction.EXPORT,
            actor=clean_exported_by,
            entity_type="export_record",
            entity_id=export_id,
            details={
                "export_id": export_id,
                "gate_id": gate_id,
                "artifact_id": artifact.artifact_id,
                "artifact_sha256": artifact.sha256,
                "approval_id": approval.approval_id,
                "destination": clean_destination,
                "purpose": clean_purpose,
                "included_files": [item.path for item in included_files],
                "file_count": len(included_files),
            },
            occurred_at=exported_at,
        )
        return record

    def verify_export(
        self,
        bundle_directory: Path | str,
        *,
        trust_paths: list[Path] | tuple[Path, ...] | None = None,
    ) -> ExportVerificationReport:
        if self._crypto is not None and trust_paths is None:
            return verify_export_bundle(
                bundle_directory,
                crypto=self._crypto,
                openssl_executable=self._settings.gate_signing_executable,
                timeout_seconds=self._settings.gate_crypto_timeout_seconds,
            )
        return verify_export_bundle(
            bundle_directory,
            trust_paths=trust_paths,
            trust_dir=self._settings.effective_gate_trust_dir,
            openssl_executable=self._settings.gate_signing_executable,
            timeout_seconds=self._settings.gate_crypto_timeout_seconds,
        )


__all__ = [
    "EXPORT_LIMITATIONS",
    "SIGNATURE_STATEMENT",
    "GateService",
    "compute_gate_evidence_digest",
]

"""Versioned Airgap Scientific Gate policies: loading and evaluation.

Rule outcomes are explicit. A missing, not-run, or errored mandatory check never
satisfies a rule, even if a configuration attempts to map that condition to PASS.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import AliasChoices, ConfigDict, Field, field_validator

from bioseclab.domain import (
    ContractModel,
    EvidenceRecord,
    Finding,
    FindingCategory,
    PolicyOutcome,
    ResultState,
    utc_now,
)
from bioseclab.modules.gate.errors import GatePolicyError
from bioseclab.modules.gate.models import RuleEvaluation

_OUTCOME_RANK: dict[PolicyOutcome, int] = {
    PolicyOutcome.PASS: 0,
    PolicyOutcome.WARNING: 1,
    PolicyOutcome.NEEDS_REVIEW: 2,
    PolicyOutcome.REJECT: 3,
}
_DEFAULT_FINDING_TRIGGERS = {
    ResultState.FAIL,
    ResultState.ERROR,
    ResultState.NOT_RUN,
    ResultState.NEEDS_REVIEW,
}
_MAX_POLICY_FILE_BYTES = 1_048_576


class PolicyRuleConfig(ContractModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    rule_id: str = Field(
        validation_alias=AliasChoices("rule_id", "id"), min_length=1, max_length=128
    )
    kind: Literal["evidence_required", "evidence_match", "findings_match"]
    description: str | None = Field(default=None, max_length=2000)
    mandatory: bool = True
    plugin_ids: list[str] = Field(default_factory=list)
    check_name_patterns: list[str] = Field(default_factory=list)
    check_names: list[str] = Field(default_factory=list)
    finding_codes: list[str] = Field(default_factory=list)
    match_categories: list[FindingCategory] = Field(default_factory=list)
    match_states: list[ResultState] = Field(default_factory=list)
    allowed_states: list[ResultState] = Field(default_factory=list)
    outcome: PolicyOutcome = PolicyOutcome.NEEDS_REVIEW
    on_missing: PolicyOutcome | None = None
    on_error: PolicyOutcome | None = None
    on_not_run: PolicyOutcome | None = None
    on_failure: PolicyOutcome | None = None

    @field_validator(
        "plugin_ids",
        "check_name_patterns",
        "check_names",
        "finding_codes",
        "match_categories",
        "match_states",
        "allowed_states",
        mode="before",
    )
    @classmethod
    def normalize_list(cls, value: Any) -> Any:
        if isinstance(value, str):
            return [value]
        return value


class GatePolicy(ContractModel):
    model_config = ConfigDict(extra="ignore")

    policy_schema_version: Literal["1.0"] = "1.0"
    policy_id: str = Field(min_length=1, max_length=128)
    version: str = Field(min_length=1, max_length=64)
    description: str | None = Field(default=None, max_length=4000)
    rules: list[PolicyRuleConfig] = Field(min_length=1)

    @field_validator("policy_id", "version")
    @classmethod
    def validate_identifier_token(cls, value: str) -> str:
        token = value.strip()
        if not token or any(ch.isspace() for ch in token) or "@" in token:
            raise ValueError("policy_id and version must not be empty, contain spaces, or '@'")
        return token

    def validate_unique_rules(self) -> None:
        seen: set[str] = set()
        for rule in self.rules:
            if rule.rule_id in seen:
                raise GatePolicyError(
                    f"Policy '{self.policy_id}@{self.version}' has duplicate rule_id "
                    f"'{rule.rule_id}'."
                )
            seen.add(rule.rule_id)

    def canonical_payload(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude_none=False)

    @property
    def reference(self) -> str:
        return f"{self.policy_id}@{self.version}"

    @property
    def fingerprint(self) -> str:
        data = json.dumps(
            self.canonical_payload(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        return hashlib.sha256(data.encode("utf-8")).hexdigest()


def _version_sort_key(version: str) -> tuple[tuple[int, int | str], ...]:
    parts = re.split(r"([0-9]+)", version)
    return tuple((0, int(part)) if part.isdigit() else (1, part) for part in parts if part != "")


def builtin_default_policy() -> GatePolicy:
    return GatePolicy(
        policy_schema_version="1.0",
        policy_id="bioseclab-default",
        version="1.0.0",
        description=(
            "Default local policy: require Sentinel identification and format evidence, "
            "reject failed findings, require review for unresolved or errored checks, "
            "warn on warning findings, and use Workflow Assurance evidence as optional context."
        ),
        rules=[
            PolicyRuleConfig(
                rule_id="sentinel-identification-mandatory",
                kind="evidence_required",
                description=(
                    "Sentinel built-in format identification evidence must be present and pass."
                ),
                plugin_ids=["bioseclab.sentinel"],
                check_name_patterns=["sentinel.identification"],
                allowed_states=[ResultState.PASS],
                mandatory=True,
                outcome=PolicyOutcome.NEEDS_REVIEW,
                on_missing=PolicyOutcome.NEEDS_REVIEW,
                on_error=PolicyOutcome.NEEDS_REVIEW,
                on_not_run=PolicyOutcome.NEEDS_REVIEW,
                on_failure=PolicyOutcome.NEEDS_REVIEW,
            ),
            PolicyRuleConfig(
                rule_id="external-libmagic-optional",
                kind="evidence_match",
                description=(
                    "External libmagic identification is optional and adds a warning when "
                    "unavailable or incomplete."
                ),
                plugin_ids=["bioseclab.sentinel"],
                check_name_patterns=["external.libmagic.identification"],
                allowed_states=[ResultState.PASS],
                mandatory=False,
                outcome=PolicyOutcome.WARNING,
                on_missing=PolicyOutcome.PASS,
                on_error=PolicyOutcome.WARNING,
                on_not_run=PolicyOutcome.WARNING,
                on_failure=PolicyOutcome.WARNING,
            ),
            PolicyRuleConfig(
                rule_id="sentinel-format-mandatory",
                kind="evidence_required",
                description=(
                    "Sentinel format validation evidence must exist for a supported format. "
                    "Unsupported formats are recorded separately as NOT_RUN evidence."
                ),
                plugin_ids=["bioseclab.sentinel"],
                check_name_patterns=["format.*.structure"],
                allowed_states=[ResultState.PASS, ResultState.WARNING],
                mandatory=True,
                outcome=PolicyOutcome.NEEDS_REVIEW,
                on_missing=PolicyOutcome.NEEDS_REVIEW,
                on_error=PolicyOutcome.NEEDS_REVIEW,
                on_not_run=PolicyOutcome.NEEDS_REVIEW,
                on_failure=PolicyOutcome.REJECT,
            ),
            PolicyRuleConfig(
                rule_id="sentinel-unsupported-format",
                kind="evidence_match",
                description="Unsupported formats are NOT_RUN evidence and require review.",
                plugin_ids=["bioseclab.sentinel"],
                check_name_patterns=["format.unsupported"],
                allowed_states=[ResultState.PASS],
                mandatory=False,
                outcome=PolicyOutcome.NEEDS_REVIEW,
                on_missing=PolicyOutcome.PASS,
                on_error=PolicyOutcome.NEEDS_REVIEW,
                on_not_run=PolicyOutcome.NEEDS_REVIEW,
                on_failure=PolicyOutcome.NEEDS_REVIEW,
            ),
            PolicyRuleConfig(
                rule_id="reject-failed-findings",
                kind="findings_match",
                description="Any finding with FAIL status rejects the artifact.",
                match_states=[ResultState.FAIL],
                mandatory=True,
                outcome=PolicyOutcome.REJECT,
                on_failure=PolicyOutcome.REJECT,
                on_error=PolicyOutcome.NEEDS_REVIEW,
                on_not_run=PolicyOutcome.NEEDS_REVIEW,
            ),
            PolicyRuleConfig(
                rule_id="review-findings",
                kind="findings_match",
                description="Unresolved or errored findings require review.",
                match_states=[ResultState.NEEDS_REVIEW, ResultState.ERROR],
                mandatory=False,
                outcome=PolicyOutcome.NEEDS_REVIEW,
                on_failure=PolicyOutcome.NEEDS_REVIEW,
                on_error=PolicyOutcome.NEEDS_REVIEW,
                on_not_run=PolicyOutcome.NEEDS_REVIEW,
            ),
            PolicyRuleConfig(
                rule_id="incomplete-findings",
                kind="findings_match",
                description="Not-run external or optional findings produce a warning.",
                match_states=[ResultState.NOT_RUN],
                mandatory=False,
                outcome=PolicyOutcome.WARNING,
                on_failure=PolicyOutcome.WARNING,
                on_error=PolicyOutcome.WARNING,
                on_not_run=PolicyOutcome.WARNING,
            ),
            PolicyRuleConfig(
                rule_id="warning-findings",
                kind="findings_match",
                description="Warning findings produce a WARNING policy outcome.",
                match_states=[ResultState.WARNING],
                mandatory=False,
                outcome=PolicyOutcome.WARNING,
                on_failure=PolicyOutcome.WARNING,
            ),
            PolicyRuleConfig(
                rule_id="workflow-evidence-optional",
                kind="evidence_required",
                description=(
                    "Workflow Assurance evidence is optional context. Present incomplete or "
                    "errored workflow evidence adds a warning but does not block intake."
                ),
                plugin_ids=["bioseclab.workflow-assurance"],
                check_name_patterns=["workflow.import"],
                allowed_states=[ResultState.PASS],
                mandatory=False,
                outcome=PolicyOutcome.WARNING,
                on_missing=PolicyOutcome.PASS,
                on_error=PolicyOutcome.WARNING,
                on_not_run=PolicyOutcome.WARNING,
                on_failure=PolicyOutcome.WARNING,
            ),
        ],
    )


class PolicyRegistry:
    """Loads built-in and directory policies. Files are versioned declarations."""

    def __init__(self, policy_dir: Path | None = None) -> None:
        self._policy_dir = policy_dir

    def _load_directory_policies(self) -> list[tuple[GatePolicy, str]]:
        if self._policy_dir is None:
            return []
        directory = Path(self._policy_dir)
        if not directory.exists():
            raise GatePolicyError("Configured gate policy directory does not exist.")
        if not directory.is_dir() or directory.is_symlink():
            raise GatePolicyError("Configured gate policy path must be a real directory.")
        loaded: list[tuple[GatePolicy, str]] = []
        for path in sorted(directory.iterdir()):
            if path.suffix.lower() != ".json":
                continue
            if path.is_symlink() or not path.is_file():
                raise GatePolicyError(
                    f"Policy file must be a regular non-symlink file: {path.name}."
                )
            size = path.stat().st_size
            if size > _MAX_POLICY_FILE_BYTES:
                raise GatePolicyError(f"Policy file exceeds size limit: {path.name}.")
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise GatePolicyError(f"Policy file is not valid JSON: {path.name}.") from exc
            items: list[Any]
            if isinstance(raw, list):
                items = raw
            elif isinstance(raw, dict) and isinstance(raw.get("policies"), list):
                items = raw["policies"]
            else:
                items = [raw]
            for index, item in enumerate(items):
                if not isinstance(item, dict):
                    raise GatePolicyError(f"Policy entry in {path.name} must be a JSON object.")
                try:
                    policy = GatePolicy.model_validate(item)
                    policy.validate_unique_rules()
                except GatePolicyError:
                    raise
                except Exception as exc:
                    raise GatePolicyError(
                        f"Policy entry {index + 1} in {path.name} is invalid: {path.name}."
                    ) from exc
                loaded.append((policy, "directory"))
        return loaded

    def load_all(self) -> dict[tuple[str, str], tuple[GatePolicy, str]]:
        result: dict[tuple[str, str], tuple[GatePolicy, str]] = {}
        default = builtin_default_policy()
        default.validate_unique_rules()
        result[(default.policy_id, default.version)] = (default, "builtin")
        for policy, source in self._load_directory_policies():
            key = (policy.policy_id, policy.version)
            if key in result:
                builtin = result[key][1] == "builtin"
                reason = "built-in policy" if builtin else "another policy file"
                raise GatePolicyError(
                    f"Duplicate policy version '{policy.policy_id}@{policy.version}' "
                    f"conflicts with {reason}."
                )
            result[key] = (policy, source)
        return result

    def resolve(self, reference: str | None) -> tuple[GatePolicy, str]:
        policies = self.load_all()
        if reference is None or not reference.strip():
            raise GatePolicyError("A policy reference is required.")
        ref = reference.strip()
        if "@" in ref:
            policy_id, version = ref.split("@", 1)
            key = (policy_id.strip(), version.strip())
            if key not in policies:
                raise GatePolicyError(f"Policy '{ref}' was not found.")
            policy, source = policies[key]
            return policy, source
        matches = sorted(
            (
                (version, policy, source)
                for (pid, version), (policy, source) in policies.items()
                if pid == ref
            ),
            key=lambda item: _version_sort_key(item[0]),
        )
        if not matches:
            raise GatePolicyError(f"Policy '{ref}' was not found.")
        _, policy, source = matches[-1]
        return policy, source

    def list_policies(self) -> list[tuple[GatePolicy, str]]:
        return sorted(
            self.load_all().values(), key=lambda item: (item[0].policy_id, item[0].version)
        )


def _matches_evidence(rule: PolicyRuleConfig, record: EvidenceRecord) -> bool:
    if rule.plugin_ids and record.plugin_id not in rule.plugin_ids:
        return False
    patterns = [*rule.check_name_patterns, *rule.check_names]
    if patterns:
        return any(fnmatch.fnmatchcase(record.check_name, pattern) for pattern in patterns)
    return True


def _matches_finding(rule: PolicyRuleConfig, finding: Finding) -> bool:
    if rule.match_categories and finding.category not in rule.match_categories:
        return False
    return not (
        rule.finding_codes
        and not any(
            fnmatch.fnmatchcase(str(finding.code), pattern) for pattern in rule.finding_codes
        )
    )


def _configured_outcome(rule: PolicyRuleConfig, condition: str) -> PolicyOutcome:
    override = {
        "missing": rule.on_missing,
        "error": rule.on_error,
        "not_run": rule.on_not_run,
        "failure": rule.on_failure,
    }.get(condition)
    outcome = override if override is not None else rule.outcome
    if rule.mandatory and condition != "pass" and outcome == PolicyOutcome.PASS:
        return PolicyOutcome.NEEDS_REVIEW
    return outcome


def _evaluate_evidence_rule(
    rule: PolicyRuleConfig, evidence: list[EvidenceRecord]
) -> RuleEvaluation:
    matched = [record for record in evidence if _matches_evidence(rule, record)]
    refs = [record.evidence_id for record in matched][:1000]
    if not matched:
        outcome = _configured_outcome(rule, "missing")
        return RuleEvaluation(
            rule_id=rule.rule_id,
            kind=rule.kind,
            mandatory=rule.mandatory,
            satisfied=False,
            condition="missing",
            outcome=outcome,
            detail=f"No matching evidence was found for rule '{rule.rule_id}'.",
            evidence_refs=[],
        )
    allowed = rule.allowed_states or rule.match_states or [ResultState.PASS]
    errors = [record for record in matched if record.result_state == ResultState.ERROR]
    not_runs = [record for record in matched if record.result_state == ResultState.NOT_RUN]
    disallowed = [
        record
        for record in matched
        if record.result_state not in allowed
        and record.result_state not in (ResultState.ERROR, ResultState.NOT_RUN)
    ]
    if errors:
        condition = "error"
        detail = f"Matched evidence for rule '{rule.rule_id}' has an ERROR state."
    elif not_runs:
        condition = "not_run"
        detail = f"Matched evidence for rule '{rule.rule_id}' has a NOT_RUN state."
    elif disallowed:
        condition = "failure"
        states = sorted({record.result_state.value for record in disallowed})
        detail = (
            f"Matched evidence for rule '{rule.rule_id}' has disallowed state(s): "
            f"{', '.join(states)}."
        )
    else:
        return RuleEvaluation(
            rule_id=rule.rule_id,
            kind=rule.kind,
            mandatory=rule.mandatory,
            satisfied=True,
            condition="pass",
            outcome=PolicyOutcome.PASS,
            detail=f"Rule '{rule.rule_id}' is satisfied by {len(matched)} evidence record(s).",
            evidence_refs=refs,
        )
    return RuleEvaluation(
        rule_id=rule.rule_id,
        kind=rule.kind,
        mandatory=rule.mandatory,
        satisfied=False,
        condition=condition,
        outcome=_configured_outcome(rule, condition),
        detail=detail,
        evidence_refs=refs,
    )


def _evaluate_findings_rule(rule: PolicyRuleConfig, findings: list[Finding]) -> RuleEvaluation:
    matched = [finding for finding in findings if _matches_finding(rule, finding)]
    refs = [evidence_id for finding in matched for evidence_id in finding.evidence_refs][:1000]
    triggers = set(rule.match_states) if rule.match_states else set(_DEFAULT_FINDING_TRIGGERS)
    triggering = [finding for finding in matched if finding.status in triggers]
    if not triggering:
        return RuleEvaluation(
            rule_id=rule.rule_id,
            kind=rule.kind,
            mandatory=rule.mandatory,
            satisfied=True,
            condition="pass",
            outcome=PolicyOutcome.PASS,
            detail=(
                f"Rule '{rule.rule_id}' found no matching findings in trigger state(s) "
                f"({len(matched)} finding(s) inspected)."
            ),
            evidence_refs=refs,
        )
    if any(finding.status == ResultState.ERROR for finding in triggering):
        condition = "error"
    elif any(finding.status == ResultState.NOT_RUN for finding in triggering):
        condition = "not_run"
    else:
        condition = "failure"
    codes = sorted({str(finding.code) for finding in triggering})[:20]
    return RuleEvaluation(
        rule_id=rule.rule_id,
        kind=rule.kind,
        mandatory=rule.mandatory,
        satisfied=False,
        condition=condition,
        outcome=_configured_outcome(rule, condition),
        detail=(
            f"Rule '{rule.rule_id}' matched {len(triggering)} finding(s) with codes "
            f"{', '.join(codes)}."
        ),
        evidence_refs=refs,
    )


def evaluate_rule(
    rule: PolicyRuleConfig,
    *,
    evidence: list[EvidenceRecord],
    findings: list[Finding],
) -> RuleEvaluation:
    if rule.kind in ("evidence_required", "evidence_match"):
        return _evaluate_evidence_rule(rule, evidence)
    return _evaluate_findings_rule(rule, findings)


def evaluate_policy(
    policy: GatePolicy,
    *,
    evidence: list[EvidenceRecord],
    findings: list[Finding],
) -> tuple[PolicyOutcome, list[RuleEvaluation], str, list[str], datetime]:
    policy.validate_unique_rules()
    results: list[RuleEvaluation] = []
    for rule in policy.rules:
        results.append(evaluate_rule(rule, evidence=evidence, findings=findings))
    outcome = PolicyOutcome.PASS
    for result in results:
        if result.satisfied:
            continue
        if _OUTCOME_RANK[result.outcome] > _OUTCOME_RANK[outcome]:
            outcome = result.outcome
    evidence_refs = sorted({ref for result in results for ref in result.evidence_refs})
    rationale_lines = [
        f"Policy {policy.reference} evaluated {len(results)} rule(s): overall {outcome.value}."
    ]
    for result in results:
        if not result.satisfied or result.outcome != PolicyOutcome.PASS:
            rationale_lines.append(
                f"- {result.rule_id} [{result.condition}]: outcome {result.outcome.value}. "
                f"{result.detail}"
            )
    rationale = "\n".join(rationale_lines)[:8000]
    return outcome, results, rationale, evidence_refs, utc_now()

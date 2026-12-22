"""Differential comparison of normalized parser observations."""

from __future__ import annotations

from dataclasses import dataclass

from bioseclab.domain import FindingCategory, ResultState, Severity
from bioseclab.modules.sentinel.external import (
    ExternalOutcome,
    ToolAdapter,
    adapter_for_format,
    adapter_for_tool,
)
from bioseclab.modules.sentinel.models import (
    SENTINEL_PLUGIN_ID,
    SENTINEL_PLUGIN_VERSION,
    FindingDraft,
    ParserComparisonResult,
    ParserObservation,
)
from bioseclab.modules.sentinel.parsers import ParseResult

BUILTIN_DEPENDENCIES = ["bioseclab-python-stdlib"]


@dataclass(frozen=True)
class ComparisonOutput:
    result: ParserComparisonResult
    findings: tuple[FindingDraft, ...]


def builtin_observation(result: ParseResult, *, evidence_id: str) -> ParserObservation:
    warnings = [
        f"{issue.code}: {issue.message}"
        for issue in result.issues
        if issue.status == ResultState.WARNING
    ]
    missing_fields: list[str] = []
    if result.record_count is None:
        missing_fields.append("record_count")
    if result.valid is None:
        missing_fields.append("valid")
    return ParserObservation(
        parser_id="bioseclab-builtin",
        kind="builtin",
        tool_name=SENTINEL_PLUGIN_ID,
        tool_version=SENTINEL_PLUGIN_VERSION,
        result_state=result.status,
        valid=result.valid,
        record_count=result.record_count,
        header_present=result.header_present,
        warnings=warnings,
        missing_fields=missing_fields,
        shared_dependencies=list(BUILTIN_DEPENDENCIES),
        evidence_id=evidence_id,
    )


def external_observation(outcome: ExternalOutcome, *, fmt: str) -> ParserObservation:
    candidate = adapter_for_format(fmt)
    adapter: ToolAdapter | None = (
        candidate if candidate is not None and candidate.tool_name == outcome.tool_name else None
    )
    if adapter is None:
        adapter = adapter_for_tool(outcome.tool_name)
    dependencies = list(adapter.shared_dependencies) if adapter is not None else []
    missing_fields: list[str] = []
    if outcome.valid is None:
        missing_fields.append("valid")
    if outcome.record_count is None:
        missing_fields.append("record_count")
    detail = outcome.evidence.summary
    if outcome.result_state == ResultState.NOT_RUN:
        missing_fields.extend(["valid", "record_count", "header_present"])
    return ParserObservation(
        parser_id=outcome.tool_name,
        kind="external",
        tool_name=outcome.tool_name,
        tool_version=outcome.tool_version,
        result_state=outcome.result_state,
        valid=outcome.valid,
        record_count=outcome.record_count,
        header_present=None,
        warnings=list(outcome.warnings),
        missing_fields=sorted(set(missing_fields)),
        shared_dependencies=dependencies,
        evidence_id=outcome.evidence.evidence_id,
        detail=detail,
    )


def compare_parsers(
    fmt: str,
    builtin: ParserObservation,
    external_outcomes: list[ExternalOutcome],
) -> ComparisonOutput:
    observations = [builtin, *(external_observation(item, fmt=fmt) for item in external_outcomes)]
    successful = [item for item in observations if item.valid is not None]
    missing_coverage: list[str] = []
    disagreements: list[str] = []
    agreements: list[str] = []
    compared_fields: list[str] = []
    warnings: list[str] = []
    findings: list[FindingDraft] = []

    for observation in observations:
        for warning in observation.warnings:
            warnings.append(f"{observation.parser_id}: {warning}")
        if observation.valid is None:
            reason = observation.detail or observation.result_state.value
            missing_coverage.append(
                f"{observation.parser_id}: {observation.result_state.value} ({reason})"
            )
    if len(successful) < 2:
        missing_coverage.append(
            f"only {len(successful)} compatible parser(s) produced normalized observations"
        )

    fields = ("valid", "record_count", "header_present")
    for field_name in fields:
        values = [
            (item.parser_id, getattr(item, field_name))
            for item in successful
            if getattr(item, field_name) is not None
        ]
        if any(getattr(item, field_name) is None for item in successful):
            for item in successful:
                if getattr(item, field_name) is None:
                    missing_coverage.append(f"{item.parser_id}: field '{field_name}' not reported")
        if len(values) < 2:
            continue
        compared_fields.append(field_name)
        rendered = ", ".join(f"{parser_id}={value!r}" for parser_id, value in values)
        distinct = {value for _parser_id, value in values}
        if len(distinct) == 1:
            agreements.append(f"{field_name} agrees: {rendered}")
        else:
            disagreements.append(f"{field_name} differs: {rendered}")

    success_count = len(successful)
    has_error = any(item.result_state == ResultState.ERROR for item in observations)
    if disagreements:
        status = ResultState.NEEDS_REVIEW
        findings.append(
            FindingDraft(
                code="PARSER_DISAGREEMENT",
                category=FindingCategory.FORMAT_VALIDITY,
                severity=Severity.MEDIUM,
                status=ResultState.NEEDS_REVIEW,
                message="Compatible parsers disagree on normalized observations.",
                explanation=(
                    "; ".join(disagreements)
                    + ". Disagreement is evidence requiring review, not proof of a vulnerability. "
                    "Majority vote does not establish the correct interpretation."
                ),
                limitations=(
                    "Comparison uses normalized fields only; raw parser detail may differ.",
                    "Disagreement alone does not classify the artifact as malicious.",
                ),
            )
        )
    elif has_error:
        status = ResultState.ERROR
    elif success_count < 2:
        status = ResultState.NOT_RUN
    elif warnings or any(item.result_state == ResultState.WARNING for item in successful):
        status = ResultState.WARNING
    else:
        status = ResultState.PASS

    if warnings:
        findings.append(
            FindingDraft(
                code="PARSER_WARNINGS",
                category=FindingCategory.FORMAT_VALIDITY,
                severity=Severity.LOW,
                status=ResultState.WARNING,
                message="One or more compatible parsers reported warnings.",
                explanation="; ".join(warnings)[:3000],
            )
        )
    if success_count < 2:
        findings.append(
            FindingDraft(
                code="PARSER_COVERAGE_MISSING",
                category=FindingCategory.FORMAT_VALIDITY,
                severity=Severity.LOW,
                status=ResultState.NOT_RUN,
                message="Differential parser comparison has incomplete compatible-parser coverage.",
                explanation="; ".join(missing_coverage)[:3000],
                limitations=("Missing coverage is not agreement and is not a pass.",),
            )
        )

    independence_assessment: list[str] = []
    declared_dependencies: dict[str, set[str]] = {
        item.parser_id: set(item.shared_dependencies) for item in observations
    }
    shared_between_any: set[str] = set()
    for index, first in enumerate(observations):
        for second in observations[index + 1 :]:
            first_deps = declared_dependencies[first.parser_id]
            second_deps = declared_dependencies[second.parser_id]
            shared = sorted(first_deps & second_deps)
            if shared:
                shared_between_any.update(shared)
                independence_assessment.append(
                    f"{first.parser_id} and {second.parser_id} are NOT independent: "
                    f"declared shared parser dependency {', '.join(shared)}."
                )
            else:
                independence_assessment.append(
                    f"{first.parser_id} and {second.parser_id} declare no shared parser "
                    "dependency in this adapter metadata."
                )
    limitations = [
        "Independence assessment uses declared adapter dependencies, not a full build or "
        "linking audit of each tool.",
        "Normalized observations cover validity, record count, and header presence only where "
        "the parser reports them.",
        "Disagreement is not automatically a vulnerability, and majority vote is not truth.",
    ]
    result = ParserComparisonResult(
        format=fmt,
        status=status,
        observations=observations,
        compared_fields=compared_fields,
        agreements=agreements,
        disagreements=disagreements,
        warnings=warnings,
        missing_coverage=missing_coverage,
        independence_assessment=independence_assessment,
        shared_dependencies=sorted(shared_between_any),
        limitations=limitations,
    )
    return ComparisonOutput(result=result, findings=tuple(findings))

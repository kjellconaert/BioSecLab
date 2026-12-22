"""BioFile Sentinel orchestration: identify, inspect archives, validate, compare, persist."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Any, cast

from pydantic import JsonValue
from sqlalchemy.orm import Session, sessionmaker

from bioseclab.config import Settings
from bioseclab.core.audit import AuditService
from bioseclab.core.jobs import JobCancelled, JobContext, JobHandlerError, JobManager
from bioseclab.core.redaction import SecretRedactor
from bioseclab.domain import (
    AnalysisRun,
    Artifact,
    AuditAction,
    EvidenceRecord,
    Finding,
    FindingCategory,
    Job,
    ResourceBudget,
    ResultState,
    Severity,
    new_id,
    utc_now,
)
from bioseclab.errors import NotFoundError
from bioseclab.execution import LocalSubprocessBackend, PodmanBackend
from bioseclab.modules.sentinel.archive import inspect_archive
from bioseclab.modules.sentinel.compare import builtin_observation, compare_parsers
from bioseclab.modules.sentinel.errors import SentinelError
from bioseclab.modules.sentinel.external import (
    ExternalOutcome,
    ExternalToolRunner,
    run_file_identification,
    run_format_validation,
    run_gzip_integrity,
)
from bioseclab.modules.sentinel.identify import SUPPORTED_FORMATS, identify_path
from bioseclab.modules.sentinel.models import (
    SENTINEL_PLUGIN_ID,
    SENTINEL_PLUGIN_VERSION,
    FindingDraft,
    IdentificationResult,
    ParserComparisonResult,
    SentinelReport,
)
from bioseclab.modules.sentinel.models import (
    ArchiveInspectionResult as ArchiveResultModel,
)
from bioseclab.modules.sentinel.models import (
    CheckSummary as ReportCheckSummary,
)
from bioseclab.modules.sentinel.parsers import FORMAT_PARSERS, ParseResult
from bioseclab.modules.sentinel.report import render_html_report
from bioseclab.modules.sentinel.store import ArtifactStore
from bioseclab.persistence.database import session_scope
from bioseclab.persistence.repositories import (
    AnalysisRunRepository,
    ArtifactRepository,
    EvidenceRecordRepository,
    FindingRepository,
)

ExecutionBackend = LocalSubprocessBackend | PodmanBackend
ProgressCallback = Callable[[float], None]
SENTINEL_JOB_TYPE = "sentinel.analysis"
_PROGRESS_STEPS = (5.0, 15.0, 30.0, 60.0, 85.0)


def _json_dict(value: Mapping[str, Any]) -> dict[str, JsonValue]:
    return cast("dict[str, JsonValue]", dict(value))


class SentinelService:
    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        store: ArtifactStore,
        audit: AuditService,
        backend: ExecutionBackend,
        settings: Settings,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._store = store
        self._audit = audit
        self._backend = backend
        self._settings = settings
        self._redactor = redactor or SecretRedactor()

    def submit_analysis(
        self,
        job_manager: JobManager,
        artifact_id: str,
        *,
        actor: str = "local-operator",
    ) -> Job:
        self.get_artifact(artifact_id)
        budget = ResourceBudget(
            timeout_seconds=max(60.0, self._settings.sentinel_tool_timeout_seconds * 10),
            cpu_count=1,
            memory_mb=512,
            pids_limit=64,
            max_output_bytes=self._settings.sentinel_tool_max_output_bytes,
        )
        return job_manager.submit(
            SENTINEL_JOB_TYPE,
            parameters={"artifact_id": artifact_id, "actor": actor[:128] or "local-operator"},
            resource_budget=budget,
        )

    def build_job_handler(self) -> Callable[[JobContext], Mapping[str, Any] | None]:
        def handler(context: JobContext) -> Mapping[str, Any] | None:
            artifact_id_value = context.parameters.get("artifact_id")
            if not isinstance(artifact_id_value, str) or not artifact_id_value:
                raise JobHandlerError(
                    "SENTINEL_INVALID_JOB",
                    "Sentinel analysis job requires an artifact_id parameter.",
                )
            actor_value = context.parameters.get("actor", "local-operator")
            actor = actor_value if isinstance(actor_value, str) else "local-operator"
            try:
                run = self.run_analysis(
                    artifact_id_value,
                    job_id=context.job_id,
                    actor=actor,
                    progress=context.update_progress,
                    cancellation_event=context.cancellation_event,
                )
            except JobCancelled:
                raise
            except SentinelError as exc:
                raise JobHandlerError(exc.code, exc.message) from exc
            report = self.get_report(run.analysis_run_id)
            return {
                "analysis_run_id": run.analysis_run_id,
                "artifact_id": artifact_id_value,
                "artifact_sha256": report.artifact_sha256,
                "detected_format": report.detected_format,
                "result_state": run.result_state.value,
                "evidence_count": len(report.checks),
                "finding_count": len(report.findings),
            }

        return handler

    def get_artifact(self, artifact_id: str) -> Artifact:
        with session_scope(self._session_factory) as session:
            artifact = ArtifactRepository(session).get(artifact_id)
        if artifact is None:
            raise NotFoundError(f"Artifact '{artifact_id}' was not found.")
        return artifact

    def get_analysis(self, analysis_run_id: str) -> AnalysisRun:
        with session_scope(self._session_factory) as session:
            run = AnalysisRunRepository(session).get(analysis_run_id)
        if run is None:
            raise NotFoundError(f"Analysis run '{analysis_run_id}' was not found.")
        return run

    def list_analyses(
        self, *, artifact_id: str | None = None, limit: int = 100, offset: int = 0
    ) -> list[AnalysisRun]:
        with session_scope(self._session_factory) as session:
            repo = AnalysisRunRepository(session)
            if artifact_id is None:
                return repo.list(limit=limit, offset=offset)
            runs = repo.list(limit=10000, offset=0)
        filtered = [run for run in runs if artifact_id in run.artifact_ids]
        return filtered[offset : offset + limit]

    def list_findings(self, *, limit: int = 100, offset: int = 0) -> list[Finding]:
        with session_scope(self._session_factory) as session:
            return FindingRepository(session).list_all(limit=limit, offset=offset)

    def run_analysis(
        self,
        artifact_id: str,
        *,
        job_id: str | None = None,
        actor: str = "local-operator",
        progress: ProgressCallback | None = None,
        cancellation_event: Any = None,
    ) -> AnalysisRun:
        artifact = self.get_artifact(artifact_id)
        analysis_run_id = new_id()
        started_at = utc_now()

        def _progress(value: float) -> None:
            if progress is not None:
                progress(value)

        def _cancel_check() -> None:
            if cancellation_event is not None and cancellation_event.is_set():
                raise JobCancelled

        evidence_records: list[EvidenceRecord] = []
        findings: list[Finding] = []
        _progress(_PROGRESS_STEPS[0])
        _cancel_check()

        validation_format: str | None = None
        coverage_missing = False
        observed_format: str = "UNKNOWN"

        def _add_finding(draft: FindingDraft, evidence_refs: list[str]) -> Finding:
            finding = Finding(
                finding_id=new_id(),
                analysis_run_id=analysis_run_id,
                artifact_sha256=artifact.sha256,
                code=draft.code,
                category=draft.category,
                severity=draft.severity,
                status=draft.status,
                message=draft.message[:4000],
                explanation=draft.explanation[:8000] if draft.explanation else None,
                evidence_refs=list(dict.fromkeys(evidence_refs)),
                limitations=list(draft.limitations),
                created_at=utc_now(),
            )
            findings.append(finding)
            return finding

        def _add_plugin_evidence(
            *,
            check_name: str,
            result_state: ResultState,
            summary: str,
            category: FindingCategory,
            configuration: Mapping[str, Any],
            details: Mapping[str, Any],
            started: datetime,
            completed: datetime,
            limitations: list[str],
            evidence_refs: list[str] | None = None,
        ) -> EvidenceRecord:
            merged_details = dict(details)
            merged_details["category"] = category.value
            record = EvidenceRecord(
                evidence_id=new_id(),
                artifact_sha256=artifact.sha256,
                analysis_run_id=analysis_run_id,
                check_name=check_name,
                plugin_id=SENTINEL_PLUGIN_ID,
                plugin_version=SENTINEL_PLUGIN_VERSION,
                configuration=_json_dict(configuration),
                result_state=result_state,
                summary=summary[:4000],
                details=_json_dict(merged_details),
                evidence_refs=evidence_refs or [],
                started_at=started,
                completed_at=completed,
                limitations=limitations,
                created_at=completed,
            )
            evidence_records.append(record)
            return record

        def _record_external(
            outcome: ExternalOutcome, version_refs: list[str] | None = None
        ) -> list[str]:
            refs: list[str] = list(version_refs or [])
            if outcome.version_evidence is not None:
                evidence_records.append(outcome.version_evidence)
                version_id = outcome.version_evidence.evidence_id
                _add_finding_list(outcome.version_findings, [version_id])
                refs.append(version_id)
            evidence_records.append(outcome.evidence)
            actual_refs = [outcome.evidence.evidence_id, *refs]
            _add_finding_list(outcome.findings, actual_refs)
            return actual_refs

        def _add_finding_list(
            drafts: tuple[FindingDraft, ...] | list[FindingDraft], refs: list[str]
        ) -> None:
            for draft in drafts:
                _add_finding(draft, refs)

        try:
            with self._store.working_copy(
                artifact.storage_key,
                expected_sha256=artifact.sha256,
                namespace=artifact.storage_namespace,
            ) as working_copy:
                identification = identify_path(
                    working_copy, original_filename=artifact.original_filename
                )
                observed_format = identification.detected_format
                _progress(_PROGRESS_STEPS[1])
                _cancel_check()

                identification_state = (
                    ResultState.NEEDS_REVIEW
                    if identification.detected_format in ("UNKNOWN", "ACTIVE_CONTENT")
                    else ResultState.PASS
                )
                identification_started = utc_now()
                identification_evidence = _add_plugin_evidence(
                    check_name="sentinel.identification",
                    result_state=identification_state,
                    summary=(
                        f"Detected format {identification.detected_format} "
                        f"({identification.confidence} confidence)."
                    ),
                    category=FindingCategory.IDENTIFICATION,
                    configuration={
                        "extension_format": identification.extension_format,
                        "extension_compression": identification.extension_compression,
                        "probe_policy": (
                            "magic bytes plus bounded content clues; extension is not trusted"
                        ),
                    },
                    details={"identification": identification.model_dump(mode="json")},
                    started=identification_started,
                    completed=utc_now(),
                    limitations=[
                        "Extension and magic/content clues can disagree; content clues take "
                        "priority.",
                        "Identification is not proof that a file is safe or that its content "
                        "is valid.",
                    ],
                )
                ident_refs = [identification_evidence.evidence_id]
                if identification.extension_mismatch:
                    _add_finding(
                        FindingDraft(
                            code="FORMAT_EXTENSION_MISMATCH",
                            category=FindingCategory.IDENTIFICATION,
                            severity=Severity.MEDIUM,
                            status=ResultState.WARNING,
                            message="File extension disagrees with detected content.",
                            explanation=(
                                "Extension indicates "
                                f"{identification.extension_format or 'unknown'}; "
                                f"content indicates {identification.detected_format}. "
                                "The extension is not trusted for validation selection."
                            ),
                        ),
                        ident_refs,
                    )
                if identification.compression_mismatch:
                    _add_finding(
                        FindingDraft(
                            code="FORMAT_COMPRESSION_MISMATCH",
                            category=FindingCategory.IDENTIFICATION,
                            severity=Severity.MEDIUM,
                            status=ResultState.WARNING,
                            message="File extension suggests different compression than detected.",
                            explanation=(
                                f"Extension suggests {identification.extension_compression}; "
                                "content suggests "
                                f"{identification.compression or 'no compression'}."
                            ),
                        ),
                        ident_refs,
                    )
                if identification.active_content_suspected:
                    _add_finding(
                        FindingDraft(
                            code="ACTIVE_CONTENT_SUSPECTED",
                            category=FindingCategory.SECURITY,
                            severity=Severity.MEDIUM,
                            status=ResultState.NEEDS_REVIEW,
                            message="Active-content or executable signature was detected.",
                            explanation=(
                                f"Magic signature: {identification.magic_description}. "
                                "The file was not executed, installed, or opened by native "
                                "applications during intake or analysis."
                            ),
                            limitations=(
                                "Detection is signature-based and does not prove malicious intent.",
                            ),
                        ),
                        ident_refs,
                    )
                if identification.detected_format == "UNKNOWN":
                    _add_finding(
                        FindingDraft(
                            code="FORMAT_UNIDENTIFIED",
                            category=FindingCategory.IDENTIFICATION,
                            severity=Severity.MEDIUM,
                            status=ResultState.NEEDS_REVIEW,
                            message=(
                                "File content could not be identified as a supported "
                                "scientific format."
                            ),
                            explanation="; ".join(identification.notes)[:2000] or None,
                            limitations=("Unidentified content was not executed.",),
                        ),
                        ident_refs,
                    )

                runner = ExternalToolRunner(
                    self._backend,
                    settings=self._settings,
                    analysis_run_id=analysis_run_id,
                    artifact_sha256=artifact.sha256,
                    working_copy=working_copy,
                    redactor=self._redactor,
                )
                file_outcome = run_file_identification(runner)
                _record_external(file_outcome)

                archive_result: ArchiveResultModel | None = None
                if identification.is_archive or identification.corrupt_compression:
                    _progress(_PROGRESS_STEPS[2])
                    _cancel_check()
                    archive_started = utc_now()
                    archive_result = inspect_archive(
                        working_copy,
                        settings=self._settings,
                        kind_hint=identification.archive_kind,
                    )
                    archive_evidence = _add_plugin_evidence(
                        check_name="archive.inspection",
                        result_state=archive_result.status,
                        summary=(
                            f"Archive kind {archive_result.archive_kind}: "
                            f"{archive_result.entries_inspected} entr(y/ies) inspected, "
                            f"status {archive_result.status.value}."
                        ),
                        category=FindingCategory.SECURITY,
                        configuration={
                            "max_entries": self._settings.archive_max_entries,
                            "max_depth": self._settings.archive_max_nesting_depth,
                            "max_entry_bytes": self._settings.archive_max_entry_bytes,
                            "max_expanded_bytes": self._settings.archive_max_expanded_bytes,
                            "max_compression_ratio": self._settings.archive_max_compression_ratio,
                            "extraction": "disabled",
                        },
                        details={"archive": archive_result.model_dump(mode="json")},
                        started=archive_started,
                        completed=utc_now(),
                        limitations=list(archive_result.limitations),
                    )
                    archive_refs = [archive_evidence.evidence_id]
                    for archive_issue in archive_result.issues:
                        _add_finding(
                            FindingDraft(
                                code=archive_issue.code,
                                category=archive_issue.category,
                                severity=archive_issue.severity,
                                status=archive_issue.status,
                                message=archive_issue.message,
                                explanation=(
                                    f"Archive entry: {archive_issue.entry_path[:500]}"
                                    if archive_issue.entry_path
                                    else None
                                ),
                            ),
                            archive_refs,
                        )
                if (
                    identification.compression == "gzip" and identification.detected_format != "BAM"
                ) or identification.archive_kind == "gzip":
                    gzip_outcome = run_gzip_integrity(runner)
                    _record_external(gzip_outcome)

                _cancel_check()
                if identification.detected_format in FORMAT_PARSERS:
                    validation_format = identification.detected_format
                    format_source = "detected_content"
                elif (
                    identification.detected_format == "UNKNOWN"
                    and identification.extension_format in FORMAT_PARSERS
                ):
                    validation_format = identification.extension_format
                    format_source = "extension_candidate_when_content_unidentified"
                else:
                    validation_format = None
                    format_source = "unsupported_or_not_identified"

                if validation_format is None:
                    unsupported_started = utc_now()
                    unsupported_evidence = _add_plugin_evidence(
                        check_name="format.unsupported",
                        result_state=ResultState.NOT_RUN,
                        summary=(
                            f"No supported format validator was run for detected type "
                            f"{identification.detected_format}."
                        ),
                        category=FindingCategory.FORMAT_VALIDITY,
                        configuration={
                            "detected_format": identification.detected_format,
                            "supported_formats": list(SUPPORTED_FORMATS),
                        },
                        details={
                            "detected_format": identification.detected_format,
                            "supported_formats": list(SUPPORTED_FORMATS),
                            "validation_run": False,
                        },
                        started=unsupported_started,
                        completed=utc_now(),
                        limitations=[
                            "Unsupported formats are not validated and never receive a PASS state."
                        ],
                    )
                    _add_finding(
                        FindingDraft(
                            code="FORMAT_UNSUPPORTED",
                            category=FindingCategory.FORMAT_VALIDITY,
                            severity=Severity.LOW,
                            status=ResultState.NOT_RUN,
                            message=(
                                "No structural format validator is available for this file type."
                            ),
                            explanation=(
                                f"Detected type: {identification.detected_format}. "
                                "Supported formats: FASTQ, FASTA, VCF, BAM."
                            ),
                            limitations=("A NOT_RUN state is not a pass.",),
                        ),
                        [unsupported_evidence.evidence_id],
                    )
                else:
                    _progress(_PROGRESS_STEPS[3])
                    _cancel_check()
                    parser_started = utc_now()
                    parser = FORMAT_PARSERS[validation_format]
                    parse_result: ParseResult = parser(working_copy, self._settings)
                    format_evidence = _add_plugin_evidence(
                        check_name=f"format.{validation_format.lower()}.structure",
                        result_state=parse_result.status,
                        summary=(
                            f"{validation_format} structural check {parse_result.status.value}; "
                            f"records={parse_result.record_count}."
                        ),
                        category=FindingCategory.FORMAT_VALIDITY,
                        configuration={
                            "format": validation_format,
                            "format_source": format_source,
                            "compressed": parse_result.compressed,
                            "max_decompressed_bytes": (
                                self._settings.sentinel_max_decompressed_bytes
                            ),
                            "max_line_bytes": self._settings.sentinel_max_line_bytes,
                            "max_records": self._settings.sentinel_max_records,
                        },
                        details={
                            "format": validation_format,
                            "format_source": format_source,
                            "valid": parse_result.valid,
                            "record_count": parse_result.record_count,
                            "header_present": parse_result.header_present,
                            "metrics": _json_dict(parse_result.metrics),
                            "issues": [
                                {
                                    "code": issue.code,
                                    "category": issue.category.value,
                                    "severity": issue.severity.value,
                                    "status": issue.status.value,
                                    "message": issue.message,
                                }
                                for issue in parse_result.issues
                            ],
                            "duration_seconds": round(parse_result.runtime_seconds, 6),
                            "exit_code": None,
                        },
                        started=parser_started,
                        completed=utc_now(),
                        limitations=list(parse_result.limitations),
                    )
                    format_refs = [format_evidence.evidence_id]
                    for issue in parse_result.issues:
                        _add_finding(issue, format_refs)

                    compression_for_tool = (
                        identification.compression
                        if identification.detected_format == validation_format
                        else identification.compression or identification.extension_compression
                    )
                    external_format = run_format_validation(
                        runner, validation_format, compression_for_tool
                    )
                    external_refs: list[str] = []
                    if external_format is not None:
                        external_refs = _record_external(external_format)
                        if external_format.result_state == ResultState.NOT_RUN:
                            coverage_missing = True

                    builtin_obs = builtin_observation(
                        parse_result, evidence_id=format_evidence.evidence_id
                    )
                    comparison_outcomes = [external_format] if external_format is not None else []
                    comparison = compare_parsers(
                        validation_format, builtin_obs, comparison_outcomes
                    )
                    if comparison.result.status == ResultState.NOT_RUN:
                        coverage_missing = True
                    comparison_started = utc_now()
                    comparison_refs = [format_evidence.evidence_id, *external_refs]
                    comparison_evidence = _add_plugin_evidence(
                        check_name="parser.comparison",
                        result_state=comparison.result.status,
                        summary=(
                            f"Differential comparison for {validation_format}: "
                            f"{comparison.result.status.value}; "
                            f"{len(comparison.result.agreements)} agreement(s), "
                            f"{len(comparison.result.disagreements)} disagreement(s)."
                        ),
                        category=FindingCategory.FORMAT_VALIDITY,
                        configuration={
                            "format": validation_format,
                            "parser_ids": [
                                observation.parser_id
                                for observation in comparison.result.observations
                            ],
                            "dependency_metadata": [
                                {
                                    "parser_id": observation.parser_id,
                                    "shared_dependencies": observation.shared_dependencies,
                                }
                                for observation in comparison.result.observations
                            ],
                        },
                        details={"comparison": comparison.result.model_dump(mode="json")},
                        started=comparison_started,
                        completed=utc_now(),
                        limitations=list(comparison.result.limitations),
                        evidence_refs=comparison_refs,
                    )
                    _add_finding_list(
                        comparison.findings,
                        [comparison_evidence.evidence_id, *comparison_refs],
                    )

                _progress(_PROGRESS_STEPS[4])
                _cancel_check()
        except JobCancelled:
            raise

        completed_at = utc_now()
        aggregate_states = [record.result_state for record in evidence_records] + [
            finding.status for finding in findings
        ]
        if any(state == ResultState.FAIL for state in aggregate_states):
            overall_state = ResultState.FAIL
        elif any(state == ResultState.ERROR for state in aggregate_states):
            overall_state = ResultState.ERROR
        elif any(state == ResultState.NEEDS_REVIEW for state in aggregate_states):
            overall_state = ResultState.NEEDS_REVIEW
        elif validation_format is None:
            overall_state = ResultState.NOT_RUN
        elif any(state == ResultState.WARNING for state in aggregate_states) or (coverage_missing):
            overall_state = ResultState.WARNING
        else:
            overall_state = ResultState.PASS

        if coverage_missing and overall_state == ResultState.WARNING:
            not_run_refs = [
                record.evidence_id
                for record in evidence_records
                if record.result_state == ResultState.NOT_RUN
            ]
            coverage_finding = Finding(
                finding_id=new_id(),
                analysis_run_id=analysis_run_id,
                artifact_sha256=artifact.sha256,
                code="VALIDATION_COVERAGE_PARTIAL",
                category=FindingCategory.FORMAT_VALIDITY,
                severity=Severity.LOW,
                status=ResultState.WARNING,
                message=(
                    "Some external validator coverage was not available; validation is partial."
                ),
                explanation=(
                    "Built-in structure checks completed, but external differential validator "
                    "coverage was not run. Missing coverage is not agreement and not a pass."
                ),
                evidence_refs=list(dict.fromkeys(not_run_refs)),
                limitations=[
                    "Install and allow-list compatible external validators for fuller coverage."
                ],
                created_at=completed_at,
            )
            findings.append(coverage_finding)

        analysis_run = AnalysisRun(
            analysis_run_id=analysis_run_id,
            artifact_ids=[artifact.artifact_id],
            job_id=job_id,
            analysis_type="sentinel",
            check_names=[record.check_name for record in evidence_records],
            result_state=overall_state,
            started_at=started_at,
            completed_at=completed_at,
            evidence_refs=[record.evidence_id for record in evidence_records],
            summary=(
                f"Detected {observed_format}; overall state {overall_state.value}; "
                f"{len(findings)} finding(s); {len(evidence_records)} evidence record(s)."
            ),
        )
        with session_scope(self._session_factory) as session:
            AnalysisRunRepository(session).add(analysis_run)
            evidence_repo = EvidenceRecordRepository(session)
            for record in evidence_records:
                evidence_repo.add(record)
            finding_repo = FindingRepository(session)
            for finding in findings:
                finding_repo.add(finding)
            ArtifactRepository(session).update_detected_type(artifact.artifact_id, observed_format)
        self._audit.record(
            action=AuditAction.ANALYSIS,
            actor=actor[:128] or "local-operator",
            entity_type="analysis_run",
            entity_id=analysis_run.analysis_run_id,
            details={
                "artifact_id": artifact.artifact_id,
                "artifact_sha256": artifact.sha256,
                "detected_format": observed_format,
                "result_state": overall_state.value,
                "evidence_count": len(evidence_records),
                "finding_count": len(findings),
            },
        )
        return analysis_run

    def get_report(self, analysis_run_id: str) -> SentinelReport:
        with session_scope(self._session_factory) as session:
            run = AnalysisRunRepository(session).get(analysis_run_id)
            if run is None:
                raise NotFoundError(f"Analysis run '{analysis_run_id}' was not found.")
            artifact = ArtifactRepository(session).get(run.artifact_ids[0])
            if artifact is None:
                raise NotFoundError("Artifact for this analysis run was not found.")
            findings = FindingRepository(session).list_by_analysis(analysis_run_id)
            evidence = EvidenceRecordRepository(session).list_by_analysis(analysis_run_id)
        identification: IdentificationResult | None = None
        archive: ArchiveResultModel | None = None
        comparison: ParserComparisonResult | None = None
        checks: list[ReportCheckSummary] = []
        limitations: list[str] = []
        for record in evidence:
            details = record.details
            category = details.get("category")
            category_text = category if isinstance(category, str) else "EXECUTION"
            exit_code_raw = details.get("exit_code")
            exit_code = (
                exit_code_raw
                if isinstance(exit_code_raw, int) and not isinstance(exit_code_raw, bool)
                else None
            )
            duration_raw = details.get("duration_seconds")
            duration = (
                float(duration_raw)
                if isinstance(duration_raw, (int, float)) and not isinstance(duration_raw, bool)
                else None
            )
            checks.append(
                ReportCheckSummary(
                    evidence_id=record.evidence_id,
                    check_name=record.check_name,
                    category=category_text,
                    result_state=record.result_state,
                    tool_name=record.tool_name,
                    tool_version=record.tool_version,
                    plugin_id=record.plugin_id,
                    plugin_version=record.plugin_version,
                    summary=record.summary,
                    exit_code=exit_code,
                    duration_seconds=duration,
                    configuration=record.configuration,
                    limitations=record.limitations,
                )
            )
            limitations.extend(record.limitations)
            if record.check_name == "sentinel.identification":
                raw_identification = details.get("identification")
                if isinstance(raw_identification, dict):
                    identification = IdentificationResult.model_validate(raw_identification)
            elif record.check_name == "archive.inspection":
                raw_archive = details.get("archive")
                if isinstance(raw_archive, dict):
                    archive = ArchiveResultModel.model_validate(raw_archive)
            elif record.check_name == "parser.comparison":
                raw_comparison = details.get("comparison")
                if isinstance(raw_comparison, dict):
                    comparison = ParserComparisonResult.model_validate(raw_comparison)
        if identification is None:
            raise SentinelError("Sentinel identification evidence is missing from this analysis.")
        report_limitations = [
            "Selected checks do not prove that the file is safe, scientifically correct, "
            "or compliant.",
            "Integrity, format validity, scientific plausibility, and security findings "
            "are separate categories.",
            "External tools ran only when explicitly allow-listed and capture their own "
            "versions and limits.",
            *limitations,
        ]
        return SentinelReport(
            generated_at=run.completed_at or run.started_at,
            analysis_run_id=run.analysis_run_id,
            artifact_id=artifact.artifact_id,
            artifact_sha256=artifact.sha256,
            artifact_size_bytes=artifact.size_bytes,
            detected_format=identification.detected_format,
            result_state=run.result_state,
            identification=identification,
            archive=archive,
            parser_comparison=comparison,
            checks=checks,
            findings=findings,
            limitations=list(dict.fromkeys(report_limitations)),
        )

    def get_report_json(self, analysis_run_id: str) -> str:
        return self.get_report(analysis_run_id).model_dump_json(indent=2)

    def get_report_html(self, analysis_run_id: str) -> str:
        return render_html_report(self.get_report(analysis_run_id))

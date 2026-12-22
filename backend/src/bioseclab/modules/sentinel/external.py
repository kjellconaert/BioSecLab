"""External validator and parser adapters run only through the safe execution boundary."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Literal

from pydantic import JsonValue

from bioseclab.config import Settings
from bioseclab.core.redaction import SecretRedactor
from bioseclab.domain import (
    EvidenceRecord,
    FindingCategory,
    ResourceBudget,
    ResultState,
    Severity,
    new_id,
    utc_now,
)
from bioseclab.errors import BioSecLabError
from bioseclab.execution import (
    BackendKind,
    ExecutionError,
    ExecutionInput,
    ExecutionRequest,
    ExecutionResult,
    LocalSubprocessBackend,
    PodmanBackend,
)
from bioseclab.modules.sentinel.models import (
    SENTINEL_PLUGIN_ID,
    SENTINEL_PLUGIN_VERSION,
    FindingDraft,
)

ExecutionBackend = LocalSubprocessBackend | PodmanBackend
ToolMode = Literal["identify", "validate", "integrity"]


@dataclass(frozen=True)
class ToolAdapter:
    tool_name: str
    parser_id: str
    version_args: tuple[str, ...]
    arguments: tuple[str, ...]
    shared_dependencies: tuple[str, ...]
    mode: ToolMode
    requires_complete_output: bool = True

    def render_arguments(self, target_name: str) -> tuple[str, ...]:
        """Bind the logical sample placeholder to the declared input target name."""
        placeholder = f"{{input:{target_name}}}"
        return tuple(argument.replace("{input:sample}", placeholder) for argument in self.arguments)


FILE_ADAPTER = ToolAdapter(
    tool_name="file",
    parser_id="libmagic-file",
    version_args=("--version",),
    arguments=("--brief", "--mime-type", "{input:sample}"),
    shared_dependencies=("libmagic",),
    mode="identify",
)

GZIP_ADAPTER = ToolAdapter(
    tool_name="gzip",
    parser_id="gzip",
    version_args=("--version",),
    arguments=("-t", "{input:sample}"),
    shared_dependencies=("zlib",),
    mode="integrity",
    requires_complete_output=False,
)

FORMAT_ADAPTERS: dict[str, ToolAdapter] = {
    "FASTQ": ToolAdapter(
        tool_name="seqkit",
        parser_id="seqkit",
        version_args=("version",),
        arguments=("stats", "-T", "{input:sample}"),
        shared_dependencies=("seqkit-go",),
        mode="validate",
    ),
    "FASTA": ToolAdapter(
        tool_name="seqkit",
        parser_id="seqkit",
        version_args=("version",),
        arguments=("stats", "-T", "{input:sample}"),
        shared_dependencies=("seqkit-go",),
        mode="validate",
    ),
    "VCF": ToolAdapter(
        tool_name="bcftools",
        parser_id="bcftools",
        version_args=("--version",),
        # `bcftools stats` reports the total record count in a small summary.
        # Streaming every record (`bcftools view -H`) exceeded the bounded
        # output limit on real whole-genome VCFs with millions of records.
        arguments=("stats", "{input:sample}"),
        shared_dependencies=("htslib",),
        mode="validate",
    ),
    "BAM": ToolAdapter(
        tool_name="samtools",
        parser_id="samtools",
        version_args=("--version",),
        arguments=("view", "-c", "{input:sample}"),
        shared_dependencies=("htslib",),
        mode="validate",
    ),
}


def adapter_for_format(fmt: str) -> ToolAdapter | None:
    return FORMAT_ADAPTERS.get(fmt)


def adapter_for_tool(tool_name: str) -> ToolAdapter | None:
    """Find declared dependency metadata for a known tool name."""
    for adapter in (*FORMAT_ADAPTERS.values(), FILE_ADAPTER, GZIP_ADAPTER):
        if adapter.tool_name == tool_name:
            return adapter
    return None


def input_target_name(fmt: str, compression: str | None) -> str:
    compressed = compression in ("gzip", "bgzf", "bzip2", "xz")
    suffixes = {
        "FASTQ": ".fastq.gz" if compressed else ".fastq",
        "FASTA": ".fasta.gz" if compressed else ".fasta",
        "VCF": ".vcf.gz" if compressed else ".vcf",
        "BAM": ".bam",
    }
    return f"sample{suffixes.get(fmt, '.bin')}"


@dataclass(frozen=True)
class ExternalOutcome:
    tool_name: str
    tool_version: str
    check_name: str
    evidence: EvidenceRecord
    version_evidence: EvidenceRecord | None
    result_state: ResultState
    valid: bool | None
    record_count: int | None
    warnings: tuple[str, ...]
    findings: tuple[FindingDraft, ...]
    version_findings: tuple[FindingDraft, ...] = ()
    mime_type: str | None = None
    reason: str | None = None


def _excerpt(text: str, limit: int = 2000) -> str:
    stripped = text.strip()
    if len(stripped) <= limit:
        return stripped
    return stripped[:limit] + "\n[truncated]"


class ExternalToolRunner:
    """Runs allow-listed external validators with evidence capture."""

    def __init__(
        self,
        backend: ExecutionBackend,
        *,
        settings: Settings,
        analysis_run_id: str,
        artifact_sha256: str,
        working_copy: Path,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self._backend = backend
        self._settings = settings
        self._analysis_run_id = analysis_run_id
        self._artifact_sha256 = artifact_sha256
        self._working_copy = working_copy.resolve()
        self._redactor = redactor or SecretRedactor()

    def _budget(self, *, timeout_seconds: float | None = None) -> ResourceBudget:
        return ResourceBudget(
            timeout_seconds=timeout_seconds or self._settings.sentinel_tool_timeout_seconds,
            cpu_count=1,
            memory_mb=512,
            pids_limit=64,
            max_output_bytes=self._settings.sentinel_tool_max_output_bytes,
        )

    def _make_evidence(
        self,
        *,
        check_name: str,
        tool_name: str,
        tool_version: str,
        result_state: ResultState,
        summary: str,
        configuration: dict[str, JsonValue],
        details: dict[str, JsonValue],
        started_at: datetime,
        completed_at: datetime,
        evidence_refs: list[str],
        limitations: list[str],
    ) -> EvidenceRecord:
        return EvidenceRecord(
            evidence_id=new_id(),
            artifact_sha256=self._artifact_sha256,
            analysis_run_id=self._analysis_run_id,
            check_name=check_name,
            plugin_id=SENTINEL_PLUGIN_ID,
            plugin_version=SENTINEL_PLUGIN_VERSION,
            tool_name=tool_name,
            tool_version=tool_version,
            configuration=configuration,
            result_state=result_state,
            summary=summary[:4000],
            details=details,
            evidence_refs=evidence_refs,
            started_at=started_at,
            completed_at=completed_at,
            limitations=limitations,
            created_at=completed_at,
        )

    def _availability_reason(self, tool_name: str) -> str | None:
        if self._backend.backend_kind != BackendKind.LOCAL_SUBPROCESS:
            return (
                "External executable adapters require local execution mode; no compatible "
                "container adapter is configured for this tool."
            )
        if not isinstance(self._backend, LocalSubprocessBackend):
            return "Execution backend cannot run allow-listed executables."
        if tool_name not in self._backend.allowed_executables:
            return (
                f"Executable '{tool_name}' is not on the configured allow-list, so this "
                "external check was not run."
            )
        return None

    def _not_run_outcome(
        self,
        adapter: ToolAdapter,
        *,
        check_name: str,
        category: FindingCategory,
        reason: str,
        tool_not_allowed: bool,
        target_name: str,
    ) -> ExternalOutcome:
        now = utc_now()
        budget = self._budget()
        arguments = adapter.render_arguments(target_name)
        details: dict[str, JsonValue] = {
            "category": category.value,
            "reason": reason,
            "exit_code": None,
            "duration_seconds": 0.0,
            "executed": False,
            "resource_budget": budget.model_dump(mode="json"),
        }
        configuration: dict[str, JsonValue] = {
            "tool": adapter.tool_name,
            "arguments": list(arguments),
            "input_target": target_name,
            "execution_backend": self._backend.backend_kind.value,
            "execution_mode": self._settings.execution_mode,
        }
        evidence = self._make_evidence(
            check_name=check_name,
            tool_name=adapter.tool_name,
            tool_version="unavailable",
            result_state=ResultState.NOT_RUN,
            summary=reason,
            configuration=configuration,
            details=details,
            started_at=now,
            completed_at=now,
            evidence_refs=[],
            limitations=[reason],
        )
        code = "TOOL_NOT_ALLOWED" if tool_not_allowed else "CHECK_NOT_RUN"
        finding = FindingDraft(
            code=code,
            category=FindingCategory.EXECUTION,
            severity=Severity.LOW,
            status=ResultState.NOT_RUN,
            message=f"External check '{adapter.tool_name}' was not run.",
            explanation=reason,
            limitations=("Missing coverage is not a pass.",),
        )
        return ExternalOutcome(
            tool_name=adapter.tool_name,
            tool_version="unavailable",
            check_name=check_name,
            evidence=evidence,
            version_evidence=None,
            result_state=ResultState.NOT_RUN,
            valid=None,
            record_count=None,
            warnings=(),
            findings=(finding,),
            reason=reason,
        )

    def _execute(
        self,
        adapter: ToolAdapter,
        *,
        arguments: tuple[str, ...],
        budget: ResourceBudget,
        input_target: str | None,
    ) -> ExecutionResult:
        inputs: tuple[ExecutionInput, ...] = ()
        if input_target is not None:
            inputs = (ExecutionInput(source_path=self._working_copy, target_name=input_target),)
        request = ExecutionRequest(
            executable=adapter.tool_name,
            arguments=arguments,
            inputs=inputs,
            resource_budget=budget,
        )
        return self._backend.run(request)

    def _execution_details(
        self,
        result: ExecutionResult | None,
        *,
        category: FindingCategory,
        reason: str | None = None,
        extra: dict[str, JsonValue] | None = None,
    ) -> dict[str, JsonValue]:
        details: dict[str, JsonValue] = {"category": category.value}
        if result is None:
            details.update(
                {
                    "exit_code": None,
                    "duration_seconds": 0.0,
                    "executed": False,
                }
            )
            if reason is not None:
                details["reason"] = reason
            if extra:
                details.update(extra)
            return details
        details.update(
            {
                "backend": result.backend.value,
                "isolation_level": result.isolation_level.value,
                "isolation_warning": result.isolation_warning,
                "exit_code": result.exit_code,
                "duration_seconds": round(result.duration_seconds, 6),
                "timed_out": result.timed_out,
                "cancelled": result.cancelled,
                "cleanup_ok": result.cleanup_ok,
                "stdout_truncated": result.stdout_truncated,
                "stderr_truncated": result.stderr_truncated,
                "stdout_excerpt": _excerpt(self._redactor.redact_text(result.stdout)),
                "stderr_excerpt": _excerpt(self._redactor.redact_text(result.stderr)),
            }
        )
        if reason is not None:
            details["reason"] = reason
        if extra:
            details.update(extra)
        return details

    def _run_version(
        self,
        adapter: ToolAdapter,
        *,
        budget: ResourceBudget,
    ) -> tuple[str, EvidenceRecord, tuple[FindingDraft, ...]]:
        started_at = utc_now()
        version_budget = budget.model_copy(
            update={"timeout_seconds": min(5.0, budget.timeout_seconds)}
        )
        configuration: dict[str, JsonValue] = {
            "tool": adapter.tool_name,
            "arguments": list(adapter.version_args),
            "execution_backend": self._backend.backend_kind.value,
            "execution_mode": self._settings.execution_mode,
            "resource_budget": version_budget.model_dump(mode="json"),
        }
        result: ExecutionResult | None = None
        error_reason: str | None = None
        try:
            result = self._execute(
                adapter,
                arguments=adapter.version_args,
                budget=version_budget,
                input_target=None,
            )
        except (ExecutionError, BioSecLabError, OSError) as exc:
            error_reason = self._redactor.redact_text(str(exc))[:1000]
        completed_at = utc_now()
        parsed = "unknown"
        state = ResultState.ERROR
        limit_reason: str | None = None
        if result is not None:
            if result.timed_out:
                limit_reason = "Tool version command timed out."
            elif result.cancelled:
                limit_reason = "Tool version command was cancelled."
            else:
                output = "\n".join(part for part in (result.stdout, result.stderr) if part)
                first_line = next(
                    (line.strip() for line in output.splitlines() if line.strip()), ""
                )
                if first_line:
                    parsed = self._redactor.redact_text(first_line)[:128]
                if result.exit_code == 0:
                    state = ResultState.PASS if parsed != "unknown" else ResultState.WARNING
                else:
                    limit_reason = f"Tool version command exited with status {result.exit_code}."
        else:
            limit_reason = error_reason or "Tool version command could not be started."
        findings: tuple[FindingDraft, ...] = ()
        if state != ResultState.PASS:
            findings = (
                FindingDraft(
                    code="TOOL_VERSION_UNKNOWN",
                    category=FindingCategory.EXECUTION,
                    severity=Severity.LOW,
                    status=ResultState.WARNING,
                    message=(
                        f"Version for external tool '{adapter.tool_name}' could not be captured."
                    ),
                    explanation=limit_reason,
                    limitations=(
                        "Tool provenance is incomplete when a version cannot be captured.",
                    ),
                ),
            )
        summary = (
            f"Captured {adapter.tool_name} version: {parsed}"
            if state == ResultState.PASS
            else limit_reason or "Version unavailable."
        )
        evidence = self._make_evidence(
            check_name=f"tool.version.{adapter.tool_name}",
            tool_name=adapter.tool_name,
            tool_version=parsed,
            result_state=state,
            summary=summary,
            configuration=configuration,
            details=self._execution_details(
                result, category=FindingCategory.EXECUTION, reason=limit_reason
            ),
            started_at=started_at,
            completed_at=completed_at,
            evidence_refs=[],
            limitations=[] if state == ResultState.PASS else [summary],
        )
        return parsed, evidence, findings

    def run_tool(
        self,
        adapter: ToolAdapter,
        *,
        check_name: str,
        category: FindingCategory,
        target_name: str,
    ) -> ExternalOutcome:
        availability_reason = self._availability_reason(adapter.tool_name)
        if availability_reason is not None:
            tool_not_allowed = "allow-list" in availability_reason
            return self._not_run_outcome(
                adapter,
                check_name=check_name,
                category=category,
                reason=availability_reason,
                tool_not_allowed=tool_not_allowed,
                target_name=target_name,
            )

        budget = self._budget()
        tool_version, version_evidence, version_findings = self._run_version(adapter, budget=budget)
        arguments = adapter.render_arguments(target_name)
        configuration: dict[str, JsonValue] = {
            "tool": adapter.tool_name,
            "arguments": list(arguments),
            "input_target": target_name,
            "execution_backend": self._backend.backend_kind.value,
            "execution_mode": self._settings.execution_mode,
            "resource_budget": budget.model_dump(mode="json"),
        }
        started_at = utc_now()
        result: ExecutionResult | None = None
        execution_error: str | None = None
        try:
            result = self._execute(
                adapter,
                arguments=arguments,
                budget=budget,
                input_target=target_name,
            )
        except (ExecutionError, BioSecLabError, OSError) as exc:
            execution_error = self._redactor.redact_text(str(exc))[:1000]
        completed_at = utc_now()

        findings: list[FindingDraft] = []
        normalized_valid: bool | None = None
        record_count: int | None = None
        warnings: list[str] = []
        mime_type: str | None = None
        state = ResultState.ERROR
        summary = ""
        reason: str | None = None
        extra: dict[str, JsonValue] = {}
        limitations: list[str] = []

        if result is None:
            reason = execution_error or "External tool could not be started."
            findings.append(
                FindingDraft(
                    code="TOOL_EXECUTION_FAILED",
                    category=FindingCategory.EXECUTION,
                    severity=Severity.MEDIUM,
                    status=ResultState.ERROR,
                    message=f"External tool '{adapter.tool_name}' could not be executed.",
                    explanation=reason,
                )
            )
            summary = reason
        elif result.timed_out:
            state = ResultState.ERROR
            reason = "tool_timeout"
            findings.append(
                FindingDraft(
                    code="TOOL_TIMEOUT",
                    category=FindingCategory.EXECUTION,
                    severity=Severity.MEDIUM,
                    status=ResultState.ERROR,
                    message=f"External tool '{adapter.tool_name}' timed out.",
                    explanation=(
                        f"Tool exceeded the configured timeout of "
                        f"{budget.timeout_seconds:g} seconds."
                    ),
                    limitations=("Timed-out checks provide no validation result.",),
                )
            )
            summary = "External tool timed out."
        elif result.cancelled:
            state = ResultState.NOT_RUN
            reason = "cancelled"
            findings.append(
                FindingDraft(
                    code="CHECK_NOT_RUN",
                    category=FindingCategory.EXECUTION,
                    severity=Severity.LOW,
                    status=ResultState.NOT_RUN,
                    message=f"External check '{adapter.tool_name}' was cancelled.",
                )
            )
            summary = "External check was cancelled."
        elif result.stdout_truncated and adapter.requires_complete_output:
            state = ResultState.ERROR
            reason = "output_limit"
            findings.append(
                FindingDraft(
                    code="TOOL_OUTPUT_LIMIT",
                    category=FindingCategory.EXECUTION,
                    severity=Severity.MEDIUM,
                    status=ResultState.ERROR,
                    message=(
                        f"External tool '{adapter.tool_name}' exceeded the output capture limit."
                    ),
                    explanation=(
                        "Normalized parser observations are incomplete when stdout is truncated."
                    ),
                )
            )
            summary = "Tool output was truncated."
        else:
            stderr_lines = [
                line.strip()[:300] for line in result.stderr.splitlines() if line.strip()
            ]
            warnings = [self._redactor.redact_text(line) for line in stderr_lines[:10]]
            exit_code = result.exit_code
            if adapter.mode == "integrity":
                if exit_code == 0:
                    state = ResultState.PASS if not warnings else ResultState.WARNING
                    normalized_valid = True
                    summary = f"{adapter.tool_name} integrity check completed."
                else:
                    state = ResultState.FAIL
                    normalized_valid = False
                    lower = result.stderr.lower()
                    code = (
                        "COMPRESSION_TRUNCATED"
                        if "unexpected end" in lower or "truncated" in lower
                        else "COMPRESSION_CORRUPT"
                    )
                    findings.append(
                        FindingDraft(
                            code=code,
                            category=FindingCategory.INTEGRITY,
                            severity=Severity.HIGH,
                            status=ResultState.FAIL,
                            message=(
                                f"{adapter.tool_name} reported corrupt or truncated "
                                "compressed data."
                            ),
                            explanation=_excerpt(self._redactor.redact_text(result.stderr), 1000),
                        )
                    )
                    summary = f"{adapter.tool_name} reported a compression integrity failure."
            elif exit_code != 0:
                if adapter.mode == "identify":
                    state = ResultState.ERROR
                    reason = "tool_exit_nonzero"
                    findings.append(
                        FindingDraft(
                            code="TOOL_EXECUTION_FAILED",
                            category=FindingCategory.EXECUTION,
                            severity=Severity.LOW,
                            status=ResultState.ERROR,
                            message=(
                                f"External libmagic tool '{adapter.tool_name}' returned an error."
                            ),
                            explanation=_excerpt(self._redactor.redact_text(result.stderr), 1000),
                        )
                    )
                    summary = "Libmagic identification check failed."
                else:
                    state = ResultState.FAIL
                    normalized_valid = False
                    findings.append(
                        FindingDraft(
                            code="EXTERNAL_VALIDATOR_FAILED",
                            category=FindingCategory.FORMAT_VALIDITY,
                            severity=Severity.HIGH,
                            status=ResultState.FAIL,
                            message=f"External validator '{adapter.tool_name}' rejected the file.",
                            explanation=(
                                f"Exit status {exit_code}. "
                                + _excerpt(self._redactor.redact_text(result.stderr), 1500)
                            ),
                        )
                    )
                    summary = f"{adapter.tool_name} exited with status {exit_code}."
            else:
                state = ResultState.WARNING if warnings else ResultState.PASS
                if adapter.mode == "identify":
                    first_line = next(
                        (line.strip() for line in result.stdout.splitlines() if line.strip()), ""
                    )
                    mime_type = self._redactor.redact_text(first_line)[:128] or None
                    extra["mime_type"] = mime_type
                    summary = f"libmagic MIME observation: {mime_type or 'empty'}."
                elif adapter.parser_id == "seqkit":
                    parsed_count, parse_error = self._parse_seqkit(result.stdout)
                    if parse_error is not None:
                        state = ResultState.ERROR
                        reason = "tool_output_invalid"
                        findings.append(self._output_invalid_finding(adapter, parse_error))
                        summary = parse_error
                    else:
                        normalized_valid = True
                        record_count = parsed_count
                        extra["record_count"] = record_count
                        summary = f"seqkit reported {record_count} sequences."
                elif adapter.parser_id == "bcftools":
                    parsed_count, parse_error = self._parse_bcftools_stats(result.stdout)
                    if parse_error is not None:
                        state = ResultState.ERROR
                        reason = "tool_output_invalid"
                        findings.append(self._output_invalid_finding(adapter, parse_error))
                        summary = parse_error
                    else:
                        normalized_valid = True
                        record_count = parsed_count
                        extra["record_count"] = record_count
                        summary = f"bcftools reported {record_count} VCF records."
                else:
                    parsed_count, parse_error = self._parse_samtools_count(result.stdout)
                    if parse_error is not None:
                        state = ResultState.ERROR
                        reason = "tool_output_invalid"
                        findings.append(self._output_invalid_finding(adapter, parse_error))
                        summary = parse_error
                    else:
                        normalized_valid = True
                        record_count = parsed_count
                        extra["record_count"] = record_count
                        summary = f"samtools reported {record_count} BAM alignments."

        if result is not None and not result.cleanup_ok:
            limitations.append("Execution workspace cleanup reported a failure.")
            if state in (ResultState.PASS, ResultState.WARNING):
                state = ResultState.WARNING
                findings.append(
                    FindingDraft(
                        code="EXECUTION_CLEANUP_FAILED",
                        category=FindingCategory.EXECUTION,
                        severity=Severity.LOW,
                        status=ResultState.WARNING,
                        message="External tool workspace cleanup reported a failure.",
                    )
                )

        extra.update(
            {
                "valid": normalized_valid,
                "record_count": record_count,
                "warnings": cast_json_list(warnings),
                "parser_id": adapter.parser_id,
                "shared_dependencies": cast_json_list(list(adapter.shared_dependencies)),
                "target_name": target_name,
            }
        )
        details = self._execution_details(
            result,
            category=category,
            reason=reason,
            extra=extra,
        )
        evidence = self._make_evidence(
            check_name=check_name,
            tool_name=adapter.tool_name,
            tool_version=tool_version,
            result_state=state,
            summary=summary,
            configuration=configuration,
            details=details,
            started_at=started_at,
            completed_at=completed_at,
            evidence_refs=[version_evidence.evidence_id],
            limitations=limitations,
        )
        return ExternalOutcome(
            tool_name=adapter.tool_name,
            tool_version=tool_version,
            check_name=check_name,
            evidence=evidence,
            version_evidence=version_evidence,
            result_state=state,
            valid=normalized_valid,
            record_count=record_count,
            warnings=tuple(warnings),
            findings=tuple(findings),
            version_findings=version_findings,
            mime_type=mime_type,
            reason=reason,
        )

    @staticmethod
    def _output_invalid_finding(adapter: ToolAdapter, message: str) -> FindingDraft:
        return FindingDraft(
            code="TOOL_OUTPUT_INVALID",
            category=FindingCategory.EXECUTION,
            severity=Severity.MEDIUM,
            status=ResultState.ERROR,
            message=f"Could not normalize output from external tool '{adapter.tool_name}'.",
            explanation=message,
        )

    @staticmethod
    def _parse_bcftools_stats(stdout: str) -> tuple[int | None, str | None]:
        for line in stdout.splitlines():
            parts = [part.strip() for part in line.split("\t")]
            if len(parts) >= 4 and parts[0] == "SN" and parts[2] == "number of records:":
                try:
                    count = int(parts[3])
                except ValueError:
                    break
                if count < 0:
                    break
                return count, None
        return None, "bcftools stats output did not include a 'number of records' summary line."

    @staticmethod
    def _parse_seqkit(stdout: str) -> tuple[int | None, str | None]:
        lines = [line for line in stdout.splitlines() if line.strip()]
        if len(lines) < 2:
            return None, "seqkit stats output did not include a header and data row."
        header = lines[0].split("\t")
        if "num_seqs" not in header:
            return None, "seqkit stats output has no num_seqs column."
        index = header.index("num_seqs")
        values = lines[1].split("\t")
        if index >= len(values):
            return None, "seqkit stats row has too few columns."
        try:
            count = int(values[index].replace(",", ""))
            if count < 0:
                raise ValueError
        except ValueError:
            return None, "seqkit num_seqs value is not a non-negative integer."
        return count, None

    @staticmethod
    def _parse_samtools_count(stdout: str) -> tuple[int | None, str | None]:
        lines = [line.strip() for line in stdout.splitlines() if line.strip()]
        if len(lines) != 1:
            return None, "samtools view -c output must contain exactly one integer line."
        try:
            count = int(lines[0])
            if count < 0:
                raise ValueError
        except ValueError:
            return None, "samtools view -c output is not a non-negative integer."
        return count, None


def cast_json_list(values: list[str]) -> list[JsonValue]:
    return list(values)


def run_file_identification(runner: ExternalToolRunner) -> ExternalOutcome:
    return runner.run_tool(
        FILE_ADAPTER,
        check_name="external.libmagic.identification",
        category=FindingCategory.IDENTIFICATION,
        target_name="sample.bin",
    )


def run_format_validation(
    runner: ExternalToolRunner, fmt: str, compression: str | None
) -> ExternalOutcome | None:
    adapter = adapter_for_format(fmt)
    if adapter is None:
        return None
    return runner.run_tool(
        adapter,
        check_name=f"external.{adapter.tool_name}.validation",
        category=FindingCategory.FORMAT_VALIDITY,
        target_name=input_target_name(fmt, compression),
    )


def run_gzip_integrity(runner: ExternalToolRunner) -> ExternalOutcome:
    return runner.run_tool(
        GZIP_ADAPTER,
        check_name="external.gzip.integrity",
        category=FindingCategory.INTEGRITY,
        target_name="sample.gz",
    )

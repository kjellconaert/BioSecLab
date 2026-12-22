"""Versioned BioFile Sentinel result contracts and internal finding drafts."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from pydantic import AwareDatetime, Field, JsonValue

from bioseclab.domain import (
    SCHEMA_VERSION,
    ContractModel,
    Finding,
    FindingCategory,
    ResultState,
    SchemaVersion,
    Severity,
)

SENTINEL_REPORT_SCHEMA_VERSION: SchemaVersion = SCHEMA_VERSION
SENTINEL_PLUGIN_ID = "bioseclab.sentinel"
SENTINEL_PLUGIN_VERSION = "0.1.0"


@dataclass(frozen=True)
class FindingDraft:
    """An issue produced by a check before it is bound to evidence and an analysis run."""

    code: str
    category: FindingCategory
    severity: Severity
    status: ResultState
    message: str
    explanation: str | None = None
    limitations: tuple[str, ...] = ()


class IdentificationResult(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    original_extension: str | None = None
    extension_format: str | None = None
    extension_compression: str | None = None
    magic_description: str = "unknown"
    content_format: str | None = None
    detected_format: str = "UNKNOWN"
    compression: str | None = None
    is_archive: bool = False
    archive_kind: str | None = None
    active_content_suspected: bool = False
    corrupt_compression: bool = False
    extension_mismatch: bool = False
    compression_mismatch: bool = False
    confidence: Literal["high", "medium", "low"] = "low"
    notes: list[str] = Field(default_factory=list)


class ArchiveIssue(ContractModel):
    code: str
    category: FindingCategory = FindingCategory.SECURITY
    severity: Severity
    status: ResultState
    message: str
    entry_path: str | None = None


class ArchiveEntry(ContractModel):
    path: str
    kind: str = "file"
    size_bytes: int | None = None
    compressed_size_bytes: int | None = None
    depth: int = 1
    issues: list[str] = Field(default_factory=list)


class ArchiveInspectionResult(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    is_archive: bool = True
    archive_kind: str
    status: ResultState
    entries_total: int = 0
    entries_inspected: int = 0
    total_uncompressed_bytes: int = 0
    max_depth: int = 0
    max_compression_ratio: float = 0.0
    bounded: bool = True
    entries: list[ArchiveEntry] = Field(default_factory=list)
    issues: list[ArchiveIssue] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class ParserObservation(ContractModel):
    parser_id: str
    kind: Literal["builtin", "external"]
    tool_name: str
    tool_version: str
    result_state: ResultState
    valid: bool | None = None
    record_count: int | None = None
    header_present: bool | None = None
    warnings: list[str] = Field(default_factory=list)
    missing_fields: list[str] = Field(default_factory=list)
    shared_dependencies: list[str] = Field(default_factory=list)
    evidence_id: str | None = None
    detail: str | None = None


class ParserComparisonResult(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    format: str
    status: ResultState
    observations: list[ParserObservation] = Field(default_factory=list)
    compared_fields: list[str] = Field(default_factory=list)
    agreements: list[str] = Field(default_factory=list)
    disagreements: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    missing_coverage: list[str] = Field(default_factory=list)
    independence_assessment: list[str] = Field(default_factory=list)
    shared_dependencies: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    notice: str = (
        "Parser disagreement is evidence for review, not proof of a vulnerability. "
        "Majority vote does not establish the correct interpretation."
    )


class CheckSummary(ContractModel):
    evidence_id: str
    check_name: str
    category: str = "EXECUTION"
    result_state: ResultState
    tool_name: str | None = None
    tool_version: str | None = None
    plugin_id: str | None = None
    plugin_version: str | None = None
    summary: str | None = None
    exit_code: int | None = None
    duration_seconds: float | None = None
    configuration: dict[str, JsonValue] = Field(default_factory=dict)
    limitations: list[str] = Field(default_factory=list)


class SentinelReport(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    report_type: Literal["sentinel"] = "sentinel"
    generated_at: AwareDatetime
    analysis_run_id: str
    artifact_id: str
    artifact_sha256: str
    artifact_size_bytes: int
    detected_format: str
    result_state: ResultState
    identification: IdentificationResult
    archive: ArchiveInspectionResult | None = None
    parser_comparison: ParserComparisonResult | None = None
    checks: list[CheckSummary] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    safety_notice: str = (
        "Selected checks passed or completed with findings. No result proves a file is safe, "
        "scientifically correct, or compliant."
    )

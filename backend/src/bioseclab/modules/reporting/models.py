"""Versioned contracts for reporting envelopes, evidence bundles, and verification."""

from __future__ import annotations

from typing import Literal

from pydantic import AwareDatetime, Field, JsonValue

from bioseclab.domain import (
    SCHEMA_VERSION,
    ContractModel,
    ResultState,
    SchemaVersion,
    Sha256Digest,
)

REPORT_ENVELOPE_SCHEMA_VERSION = "1.0"
REPORT_TEMPLATE_VERSION = "1.0"
BUNDLE_SCHEMA_VERSION = "1.0"
BUNDLE_TYPE = "bioseclab.evidence_bundle"
EVIDENCE_INDEX_TYPE = "bioseclab.evidence_index"

ReportKind = Literal["sentinel", "parser_comparison", "workflow", "chaos", "gate"]
StandardKey = Literal["cyclonedx", "spdx", "in-toto", "ro-crate", "sarif"]

REPORT_KINDS: tuple[ReportKind, ...] = (
    "sentinel",
    "parser_comparison",
    "workflow",
    "chaos",
    "gate",
)
STANDARD_KEYS: tuple[StandardKey, ...] = ("cyclonedx", "spdx", "in-toto", "ro-crate", "sarif")

STANDARD_FILES: dict[StandardKey, tuple[str, str]] = {
    "cyclonedx": ("cyclonedx-1.5", "standards/sbom.cdx.json"),
    "spdx": ("spdx-2.3", "standards/sbom.spdx.json"),
    "in-toto": ("in-toto-statement-v1", "standards/attestation.intoto.json"),
    "ro-crate": ("ro-crate-1.1", "standards/provenance.ro-crate.json"),
    "sarif": ("sarif-2.1.0", "standards/findings.sarif"),
}

REPORT_SAFETY_NOTICE = (
    "Selected checks and policy outcomes do not prove that a file, workflow, or package is "
    "safe, scientifically correct, or compliant. A valid signature authenticates a key "
    "relationship under a trust model only."
)

SIGNATURE_LIMITATION = (
    "A valid signature authenticates a relationship to a key under a trust model. "
    "It does not prove content is benign, valid, or scientifically correct."
)

REDACTION_NOTE = (
    "Report text, metadata, manifests, and generated standard files are redacted with the "
    "configured policy. Original artifact bytes included on explicit request are copied "
    "unchanged and are not redacted."
)

BUNDLE_LIMITATIONS = [
    REPORT_SAFETY_NOTICE,
    SIGNATURE_LIMITATION,
    "Bundle integrity verification checks listed file digests and structure only. An "
    "unsigned bundle provides no signer authenticity.",
    "A bundle contains selected evidence references, not a copy of the BioSecLab database.",
    "External standard files are best-effort mappings within their intended scope and are "
    "not certifications or complete inventories.",
    REDACTION_NOTE,
]


class ReportArtifactRef(ContractModel):
    artifact_id: str | None = Field(default=None, max_length=128)
    name: str | None = Field(default=None, max_length=512)
    sha256: Sha256Digest | None = None
    size_bytes: int | None = Field(default=None, ge=0)
    detected_formats: list[str] = Field(default_factory=list)
    role: str = Field(default="subject", min_length=1, max_length=64)


class ReportToolRef(ContractModel):
    kind: Literal["plugin", "tool", "generator", "scenario", "signer"]
    identifier: str = Field(min_length=1, max_length=256)
    version: str = Field(min_length=1, max_length=256)


class ReportConfigurationRef(ContractModel):
    kind: str = Field(min_length=1, max_length=64)
    identifier: str = Field(min_length=1, max_length=256)
    version: str = Field(min_length=1, max_length=128)
    fingerprint: str | None = Field(default=None, max_length=128)


class ReportRedactionSummary(ContractModel):
    policy_version: str = "1.0"
    secrets: bool = True
    sample_ids: bool = True
    sensitive_metadata: bool = True
    host_paths: bool = True
    environment: bool = True
    custom_pattern_count: int = Field(default=0, ge=0)
    note: str = REDACTION_NOTE


class ReportMetadata(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    report_kind: ReportKind
    report_id: str = Field(min_length=1, max_length=256)
    template_version: str = Field(min_length=1, max_length=32)
    source_schema_version: str = Field(min_length=1, max_length=32)
    generated_at: AwareDatetime
    artifact_digests: list[Sha256Digest] = Field(default_factory=list)
    artifacts: list[ReportArtifactRef] = Field(default_factory=list)
    tool_plugin_versions: list[ReportToolRef] = Field(default_factory=list)
    configuration_versions: list[ReportConfigurationRef] = Field(default_factory=list)
    timestamps: dict[str, str] = Field(default_factory=dict)
    result_state: ResultState
    evidence_refs: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    safety_notice: str = REPORT_SAFETY_NOTICE
    redaction: ReportRedactionSummary = Field(default_factory=ReportRedactionSummary)


class ReportEnvelope(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    envelope_type: Literal["bioseclab.report_envelope"] = "bioseclab.report_envelope"
    report_kind: ReportKind
    report_id: str = Field(min_length=1, max_length=256)
    template_version: str = Field(min_length=1, max_length=32)
    metadata: ReportMetadata
    payload_digest: Sha256Digest
    payload: dict[str, JsonValue] = Field(default_factory=dict)


class BundleRequest(ContractModel):
    report_kind: ReportKind
    report_id: str = Field(min_length=1, max_length=256)
    include_html: bool = True
    include_artifact: bool = False
    standards: list[StandardKey] = Field(default_factory=list)
    sign: bool = False


class BundleFileEntry(ContractModel):
    path: str = Field(min_length=1, max_length=512)
    role: str = Field(min_length=1, max_length=64)
    media_type: str = Field(min_length=1, max_length=128)
    sha256: Sha256Digest
    size_bytes: int = Field(ge=0)


class BundleReportEntry(ContractModel):
    report_kind: ReportKind
    report_id: str = Field(min_length=1, max_length=256)
    schema_version: str = Field(min_length=1, max_length=32)
    template_version: str = Field(min_length=1, max_length=32)
    json_path: str = Field(min_length=1, max_length=512)
    json_sha256: Sha256Digest
    html_path: str | None = Field(default=None, max_length=512)
    html_sha256: Sha256Digest | None = None
    payload_digest: Sha256Digest


class BundleArtifactEntry(ContractModel):
    artifact_id: str | None = Field(default=None, max_length=128)
    name: str | None = Field(default=None, max_length=512)
    sha256: Sha256Digest
    size_bytes: int | None = Field(default=None, ge=0)
    role: str = Field(default="subject", min_length=1, max_length=64)
    included: bool = False
    path: str | None = Field(default=None, max_length=512)


class BundleStandardEntry(ContractModel):
    standard: str = Field(min_length=1, max_length=64)
    path: str = Field(min_length=1, max_length=512)
    sha256: Sha256Digest
    size_bytes: int = Field(ge=0)
    semantics_note: str = Field(min_length=1, max_length=2000)


class BundleSignatureInfo(ContractModel):
    signed: bool = False
    signature_scheme: str = "openssl-cms-detached-pem"
    manifest_signature_path: str | None = Field(default=None, max_length=256)
    attestation_signature_path: str | None = Field(default=None, max_length=256)
    signer_certificate_path: str | None = Field(default=None, max_length=256)
    signer_certificate_sha256: Sha256Digest | None = None
    signature_algorithm: str | None = Field(default=None, max_length=128)
    tool_name: str | None = Field(default=None, max_length=128)
    tool_version: str | None = Field(default=None, max_length=256)
    limitations: list[str] = Field(default_factory=lambda: [SIGNATURE_LIMITATION])


class EvidenceIndexEntry(ContractModel):
    evidence_id: str = Field(min_length=1, max_length=128)
    check_name: str | None = Field(default=None, max_length=256)
    result_state: ResultState | None = None
    plugin_id: str | None = Field(default=None, max_length=128)
    plugin_version: str | None = Field(default=None, max_length=128)
    tool_name: str | None = Field(default=None, max_length=256)
    tool_version: str | None = Field(default=None, max_length=256)
    source: str = Field(default="report_payload", min_length=1, max_length=64)


class EvidenceIndex(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    index_type: Literal["bioseclab.evidence_index"] = "bioseclab.evidence_index"
    report_kind: ReportKind
    report_id: str = Field(min_length=1, max_length=256)
    evidence_refs: list[str] = Field(default_factory=list)
    entries: list[EvidenceIndexEntry] = Field(default_factory=list)
    note: str = (
        "Evidence references identify records in the source system. This index lists "
        "identifiers, states, and tool identity, not full evidence records or database rows."
    )


class EvidenceBundleManifest(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    bundle_schema_version: str = BUNDLE_SCHEMA_VERSION
    bundle_type: Literal["bioseclab.evidence_bundle"] = "bioseclab.evidence_bundle"
    bundle_id: str = Field(min_length=1, max_length=128)
    created_at: AwareDatetime
    generator: ReportToolRef
    reports: list[BundleReportEntry] = Field(min_length=1)
    evidence_index_path: str = Field(min_length=1, max_length=512)
    evidence_index_sha256: Sha256Digest
    evidence_index_size_bytes: int = Field(ge=0)
    evidence_refs: list[str] = Field(default_factory=list)
    artifacts: list[BundleArtifactEntry] = Field(default_factory=list)
    files: list[BundleFileEntry] = Field(default_factory=list)
    standards: list[BundleStandardEntry] = Field(default_factory=list)
    signatures: BundleSignatureInfo = Field(default_factory=BundleSignatureInfo)
    redaction: ReportRedactionSummary = Field(default_factory=ReportRedactionSummary)
    limitations: list[str] = Field(default_factory=lambda: list(BUNDLE_LIMITATIONS))
    signature_statement: str = REPORT_SAFETY_NOTICE


class BundleExportResult(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    bundle_id: str = Field(min_length=1, max_length=128)
    bundle_schema_version: str = BUNDLE_SCHEMA_VERSION
    bundle_directory: str = Field(min_length=1, max_length=4096)
    manifest_sha256: Sha256Digest
    reports: list[BundleReportEntry] = Field(default_factory=list)
    standards: list[BundleStandardEntry] = Field(default_factory=list)
    artifacts: list[BundleArtifactEntry] = Field(default_factory=list)
    files_count: int = Field(ge=0)
    signed: bool = False
    export_verification_passed: bool = True
    redaction: ReportRedactionSummary = Field(default_factory=ReportRedactionSummary)
    limitations: list[str] = Field(default_factory=lambda: list(BUNDLE_LIMITATIONS))


class BundleFileVerification(ContractModel):
    path: str = Field(min_length=1, max_length=512)
    role: str = Field(min_length=1, max_length=64)
    ok: bool
    expected_sha256: str | None = None
    actual_sha256: str | None = None
    expected_size_bytes: int | None = None
    actual_size_bytes: int | None = None
    detail: str | None = None


class BundleVerificationReport(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    report_type: Literal["evidence_bundle_verification"] = "evidence_bundle_verification"
    generated_at: AwareDatetime
    bundle_directory_name: str = Field(min_length=1, max_length=512)
    bundle_schema_version: str | None = None
    valid: bool
    integrity_valid: bool
    signature_status: Literal["NOT_SIGNED", "VALID", "INVALID", "UNVERIFIED_NO_TRUST"]
    reasons: list[str] = Field(default_factory=list)
    checks: dict[str, bool] = Field(default_factory=dict)
    file_results: list[BundleFileVerification] = Field(default_factory=list)
    file_count: int = Field(ge=0)
    report_count: int = Field(ge=0)
    artifact_digests: list[str] = Field(default_factory=list)
    included_artifact_count: int = Field(ge=0)
    manifest_sha256: str | None = None
    trusted_root_count: int = 0
    signature_algorithm: str | None = None
    tool_name: str | None = None
    tool_version: str | None = None
    limitations: list[str] = Field(
        default_factory=lambda: [
            *BUNDLE_LIMITATIONS,
            "Verification checks only the supplied bundle files and local trust material. It "
            "does not query networks, databases, revocation services, or timestamp authorities.",
        ]
    )

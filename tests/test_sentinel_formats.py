from __future__ import annotations

import gzip
from pathlib import Path

import pytest

from bioseclab.domain import FindingCategory, ResultState
from bioseclab.modules.sentinel import (
    ArtifactIntakeService,
    ArtifactStore,
    SentinelService,
)
from bioseclab.persistence.database import session_scope
from bioseclab.persistence.repositories import EvidenceRecordRepository

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "sentinel"


def _analyze(
    intake: ArtifactIntakeService,
    sentinel: SentinelService,
    name: str,
):
    source = FIXTURES / name
    artifact = intake.intake_file(source)
    run = sentinel.run_analysis(artifact.artifact_id)
    report = sentinel.get_report(run.analysis_run_id)
    return artifact, run, report, source


def _codes(report) -> set[str]:
    return {finding.code for finding in report.findings}


def _check(report, name: str):
    matches = [check for check in report.checks if check.check_name == name]
    assert len(matches) == 1, name
    return matches[0]


@pytest.mark.parametrize(
    ("name", "fmt", "record_count"),
    [
        ("valid.fastq", "FASTQ", 2),
        ("valid.fasta", "FASTA", 2),
        ("valid.vcf", "VCF", 2),
        ("valid.bam", "BAM", 1),
        ("gzip_valid.fastq.gz", "FASTQ", 2),
    ],
)
def test_valid_supported_formats_pass_structural_checks(
    intake_service: ArtifactIntakeService,
    sentinel_service: SentinelService,
    artifact_store: ArtifactStore,
    name: str,
    fmt: str,
    record_count: int,
) -> None:
    artifact, run, report, source = _analyze(intake_service, sentinel_service, name)
    assert report.detected_format == fmt
    assert _check(report, f"format.{fmt.lower()}.structure").result_state == ResultState.PASS
    assert report.parser_comparison is not None
    assert report.parser_comparison.format == fmt
    builtin = report.parser_comparison.observations[0]
    assert builtin.parser_id == "bioseclab-builtin"
    assert builtin.valid is True
    assert builtin.record_count == record_count
    assert report.result_state == ResultState.WARNING
    assert "VALIDATION_COVERAGE_PARTIAL" in _codes(report)
    assert not [finding for finding in report.findings if finding.status == ResultState.FAIL]
    assert _check(report, "parser.comparison").result_state == ResultState.NOT_RUN
    external = [
        check
        for check in report.checks
        if check.check_name.startswith("external.") and check.check_name.endswith(".validation")
    ]
    assert len(external) == 1
    assert external[0].result_state == ResultState.NOT_RUN
    assert (
        source.read_bytes()
        == artifact_store.resolve(artifact.storage_namespace, artifact.storage_key).read_bytes()
    )
    assert not any(artifact_store.working_root.rglob("*.fastq"))
    assert not any(artifact_store.working_root.rglob("*.bam"))
    assert report.artifact_sha256 == artifact.sha256
    assert run.result_state == ResultState.WARNING


@pytest.mark.parametrize(
    ("name", "expected_code", "category", "fmt"),
    [
        (
            "malformed_length.fastq",
            "FASTQ_LENGTH_MISMATCH",
            FindingCategory.FORMAT_VALIDITY,
            "FASTQ",
        ),
        (
            "malformed_quality.fastq",
            "FASTQ_INVALID_QUALITY",
            FindingCategory.FORMAT_VALIDITY,
            "FASTQ",
        ),
        ("truncated.fastq", "FASTQ_TRUNCATED_RECORD", FindingCategory.FORMAT_VALIDITY, "FASTQ"),
        ("malformed.fasta", "FASTA_INVALID_HEADER", FindingCategory.FORMAT_VALIDITY, None),
        ("malformed.vcf", "VCF_INVALID_POS", FindingCategory.FORMAT_VALIDITY, "VCF"),
        ("truncated.bam", "BAM_TRUNCATED", FindingCategory.INTEGRITY, "BAM"),
        ("missing_eof.bam", "BAM_EOF_MARKER_MISSING", FindingCategory.INTEGRITY, "BAM"),
        ("invalid_magic.bam", "BAM_INVALID_MAGIC", FindingCategory.FORMAT_VALIDITY, "BAM"),
        (
            "gzip_truncated.fastq.gz",
            "COMPRESSION_TRUNCATED",
            FindingCategory.INTEGRITY,
            None,
        ),
    ],
)
def test_malformed_truncated_and_corrupt_files_fail_with_categorized_findings(
    intake_service: ArtifactIntakeService,
    sentinel_service: SentinelService,
    artifact_store: ArtifactStore,
    name: str,
    expected_code: str,
    category: FindingCategory,
    fmt: str | None,
) -> None:
    artifact, run, report, source = _analyze(intake_service, sentinel_service, name)
    if fmt is not None:
        assert report.detected_format == fmt
    matches = [finding for finding in report.findings if finding.code == expected_code]
    assert matches, sorted(_codes(report))
    finding = matches[0]
    assert finding.category == category
    assert finding.status == ResultState.FAIL
    assert finding.artifact_sha256 == artifact.sha256
    assert finding.evidence_refs
    evidence_ids = {check.evidence_id for check in report.checks}
    assert set(finding.evidence_refs) <= evidence_ids
    assert report.result_state == ResultState.FAIL
    assert run.result_state == ResultState.FAIL
    assert (
        source.read_bytes()
        == artifact_store.resolve(artifact.storage_namespace, artifact.storage_key).read_bytes()
    )
    assert not any(path.is_file() for path in artifact_store.working_root.rglob("*"))


def test_malformed_vcf_reports_multiple_structural_findings(
    intake_service: ArtifactIntakeService,
    sentinel_service: SentinelService,
) -> None:
    _, _, report, _ = _analyze(intake_service, sentinel_service, "malformed.vcf")
    codes = _codes(report)
    assert {
        "VCF_INVALID_POS",
        "VCF_INVALID_REF",
        "VCF_INVALID_QUAL",
        "VCF_INVALID_INFO",
    } <= codes
    assert _check(report, "format.vcf.structure").result_state == ResultState.FAIL


def test_corrupt_gzip_crc_fixture_is_detected(
    intake_service: ArtifactIntakeService,
    sentinel_service: SentinelService,
    tmp_path: Path,
) -> None:
    payload = bytearray(gzip.compress((FIXTURES / "valid.fastq").read_bytes(), mtime=0))
    payload[-8] ^= 0xFF  # corrupt the gzip CRC32 trailer
    corrupt = tmp_path / "corrupt.fastq.gz"
    corrupt.write_bytes(bytes(payload))
    artifact = intake_service.intake_file(corrupt)
    run = sentinel_service.run_analysis(artifact.artifact_id)
    report = sentinel_service.get_report(run.analysis_run_id)
    codes = _codes(report)
    assert {"COMPRESSION_CORRUPT", "COMPRESSION_TRUNCATED"} & codes or "FORMAT_UNDECODABLE" in codes
    assert report.result_state == ResultState.FAIL
    integrity = [
        finding for finding in report.findings if finding.category == FindingCategory.INTEGRITY
    ]
    assert integrity
    assert corrupt.read_bytes() == bytes(payload)


def test_extension_content_mismatch_is_reported_not_trusted(
    intake_service: ArtifactIntakeService,
    sentinel_service: SentinelService,
) -> None:
    _, _, report, _ = _analyze(intake_service, sentinel_service, "mismatch.fastq")
    assert report.identification.extension_format == "FASTQ"
    assert report.identification.content_format == "FASTA"
    assert report.detected_format == "FASTA"
    assert report.identification.extension_mismatch is True
    mismatch = [f for f in report.findings if f.code == "FORMAT_EXTENSION_MISMATCH"]
    assert len(mismatch) == 1
    assert mismatch[0].category == FindingCategory.IDENTIFICATION
    assert mismatch[0].status == ResultState.WARNING
    assert "FASTQ" in mismatch[0].explanation and "FASTA" in mismatch[0].explanation
    assert _check(report, "format.fasta.structure").result_state == ResultState.PASS
    assert not [check for check in report.checks if check.check_name == "format.fastq.structure"]
    assert report.parser_comparison is not None
    assert report.parser_comparison.format == "FASTA"
    assert report.result_state == ResultState.WARNING


def test_unsupported_and_unidentified_formats_never_pass(
    intake_service: ArtifactIntakeService,
    sentinel_service: SentinelService,
) -> None:
    _, _, report, _ = _analyze(intake_service, sentinel_service, "unsupported.gff")
    assert report.detected_format == "UNKNOWN"
    assert report.result_state in (ResultState.NOT_RUN, ResultState.NEEDS_REVIEW)
    assert report.result_state != ResultState.PASS
    unsupported = [f for f in report.findings if f.code == "FORMAT_UNSUPPORTED"]
    assert len(unsupported) == 1
    assert unsupported[0].status == ResultState.NOT_RUN
    assert _check(report, "format.unsupported").result_state == ResultState.NOT_RUN
    assert report.parser_comparison is None


def test_scientific_plausibility_findings_are_distinct_from_format_errors(
    intake_service: ArtifactIntakeService,
    sentinel_service: SentinelService,
    tmp_path: Path,
) -> None:
    low_quality = tmp_path / "low_quality.fastq"
    low_quality.write_text("@r1\nNNNNNNNN\n+\n!!!!!!!!\n", encoding="utf-8")
    artifact = intake_service.intake_file(low_quality)
    run = sentinel_service.run_analysis(artifact.artifact_id)
    report = sentinel_service.get_report(run.analysis_run_id)
    plausibility = [
        finding
        for finding in report.findings
        if finding.category == FindingCategory.SCIENTIFIC_PLAUSIBILITY
    ]
    assert {"FASTQ_HIGH_N_FRACTION", "FASTQ_LOW_MEAN_QUALITY"} <= {
        finding.code for finding in plausibility
    }
    assert all(finding.status == ResultState.WARNING for finding in plausibility)
    assert _check(report, "format.fastq.structure").result_state == ResultState.WARNING
    assert report.parser_comparison is not None
    assert report.parser_comparison.observations[0].valid is True
    assert report.result_state == ResultState.WARNING
    assert report.result_state != ResultState.PASS


def test_report_evidence_contains_identification_and_tool_metadata(
    intake_service: ArtifactIntakeService,
    sentinel_service: SentinelService,
    session_factory,
) -> None:
    _artifact, run, report, _ = _analyze(intake_service, sentinel_service, "valid.bam")
    assert report.safety_notice
    assert report.limitations
    assert report.schema_version == "1.0"
    identification = _check(report, "sentinel.identification")
    assert identification.result_state == ResultState.PASS
    for check in report.checks:
        assert check.evidence_id
        assert check.result_state in set(ResultState)
    with session_scope(session_factory) as session:
        evidence = EvidenceRecordRepository(session).list_by_analysis(run.analysis_run_id)
    by_id = {record.evidence_id: record for record in evidence}
    id_record = by_id[identification.evidence_id]
    assert id_record.plugin_id == "bioseclab.sentinel"
    assert id_record.plugin_version == "0.1.0"
    assert id_record.details["identification"]["detected_format"] == "BAM"
    external = _check(report, "external.samtools.validation")
    ext_record = by_id[external.evidence_id]
    assert ext_record.details["executed"] is False
    assert ext_record.details["exit_code"] is None
    assert ext_record.tool_version == "unavailable"
    assert any(
        finding.code == "TOOL_NOT_ALLOWED" and finding.category == FindingCategory.EXECUTION
        for finding in report.findings
    )

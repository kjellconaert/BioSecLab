from __future__ import annotations

import html as html_lib
import os
import time
from pathlib import Path

import pytest
from sqlalchemy.orm import Session, sessionmaker

from bioseclab.config import Settings
from bioseclab.core.audit import AuditService
from bioseclab.core.redaction import SecretRedactor
from bioseclab.domain import (
    EvidenceRecord,
    FindingCategory,
    ResultState,
    new_id,
    utc_now,
)
from bioseclab.execution import LocalSubprocessBackend
from bioseclab.modules.sentinel import (
    ArtifactIntakeService,
    ArtifactStore,
    SentinelService,
)
from bioseclab.modules.sentinel.compare import compare_parsers
from bioseclab.modules.sentinel.external import (
    ExternalOutcome,
    adapter_for_format,
    adapter_for_tool,
)
from bioseclab.modules.sentinel.models import ParserObservation
from bioseclab.modules.sentinel.report import REPORT_CSP
from bioseclab.persistence.database import session_scope
from bioseclab.persistence.repositories import EvidenceRecordRepository

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "sentinel"


def _fake_tool(tmp_path: Path, monkeypatch, name: str, body: str) -> None:
    if os.name == "nt":
        pytest.skip("POSIX shell-script tool stubs are not available on Windows.")
    bin_dir = tmp_path / "fake-bin"
    bin_dir.mkdir(exist_ok=True)
    path = bin_dir / name
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    os.chmod(path, 0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")


def _service(
    settings: Settings,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    redactor: SecretRedactor,
    tmp_path: Path,
    allowed: list[str],
) -> SentinelService:
    backend = LocalSubprocessBackend(
        allowed,
        workspace_root=tmp_path / "execution-workspaces",
        redactor=redactor,
    )
    return SentinelService(
        session_factory,
        store=artifact_store,
        audit=audit_service,
        backend=backend,
        settings=settings,
        redactor=redactor,
    )


def _analyze(
    intake: ArtifactIntakeService,
    sentinel: SentinelService,
    name: str,
):
    artifact = intake.intake_file(FIXTURES / name)
    run = sentinel.run_analysis(artifact.artifact_id)
    report = sentinel.get_report(run.analysis_run_id)
    return artifact, run, report


def _evidence_by_id(session_factory: sessionmaker[Session], run_id: str):
    with session_scope(session_factory) as session:
        records = EvidenceRecordRepository(session).list_by_analysis(run_id)
    return {record.evidence_id: record for record in records}


SAMTOOLS_AGREE = """
case "$1" in
  --version) echo "samtools 1.99-synthetic"; exit 0 ;;
  view) echo "1"; exit 0 ;;
  *) exit 2 ;;
esac
"""


def test_samtools_agreement_captures_tool_evidence_and_versions(
    settings: Settings,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    redactor: SecretRedactor,
    intake_service: ArtifactIntakeService,
    tmp_path: Path,
    monkeypatch,
) -> None:
    _fake_tool(tmp_path, monkeypatch, "samtools", SAMTOOLS_AGREE)
    sentinel = _service(
        settings, session_factory, artifact_store, audit_service, redactor, tmp_path, ["samtools"]
    )
    artifact, run, report = _analyze(intake_service, sentinel, "valid.bam")
    comparison = report.parser_comparison
    assert comparison is not None
    assert comparison.format == "BAM"
    assert comparison.status == ResultState.PASS
    assert comparison.disagreements == []
    assert {"record_count", "valid"} <= {
        agreement.split(" ", 1)[0] for agreement in comparison.agreements
    }
    assert comparison.shared_dependencies == []
    assert any(
        "declare no shared parser dependency" in item for item in comparison.independence_assessment
    )
    assert report.result_state == ResultState.PASS
    assert not [f for f in report.findings if f.code == "PARSER_DISAGREEMENT"]

    checks = {check.check_name: check for check in report.checks}
    external_check = checks["external.samtools.validation"]
    assert external_check.result_state == ResultState.PASS
    version_check = checks["tool.version.samtools"]
    assert version_check.result_state == ResultState.PASS
    assert version_check.tool_version == "samtools 1.99-synthetic"
    records = _evidence_by_id(session_factory, run.analysis_run_id)
    external = records[external_check.evidence_id]
    assert external.tool_name == "samtools"
    assert external.tool_version == "samtools 1.99-synthetic"
    assert external.result_state == ResultState.PASS
    assert external.configuration["tool"] == "samtools"
    assert external.configuration["arguments"] == ["view", "-c", "{input:sample.bam}"]
    assert external.configuration["execution_backend"] == "local_subprocess"
    assert external.configuration["resource_budget"]["timeout_seconds"] > 0
    assert external.details["exit_code"] == 0
    assert external.details["duration_seconds"] >= 0
    assert external.details["timed_out"] is False
    assert external.details["valid"] is True
    assert external.details["record_count"] == 1
    assert external.details["shared_dependencies"] == ["htslib"]
    version = records[version_check.evidence_id]
    assert version.check_name == "tool.version.samtools"
    assert version.tool_version == "samtools 1.99-synthetic"
    assert version.configuration["arguments"] == ["--version"]
    assert version.details["exit_code"] == 0
    assert external.evidence_refs == [version.evidence_id]
    assert artifact.sha256 == report.artifact_sha256


def test_samtools_disagreement_is_review_evidence_not_vulnerability(
    settings: Settings,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    redactor: SecretRedactor,
    intake_service: ArtifactIntakeService,
    tmp_path: Path,
    monkeypatch,
) -> None:
    _fake_tool(
        tmp_path,
        monkeypatch,
        "samtools",
        """
case "$1" in
  --version) echo "samtools 1.99-synthetic"; exit 0 ;;
  view) echo "999"; exit 0 ;;
  *) exit 2 ;;
esac
""",
    )
    sentinel = _service(
        settings, session_factory, artifact_store, audit_service, redactor, tmp_path, ["samtools"]
    )
    _, _, report = _analyze(intake_service, sentinel, "valid.bam")
    comparison = report.parser_comparison
    assert comparison is not None
    assert comparison.status == ResultState.NEEDS_REVIEW
    assert any(item.startswith("record_count differs") for item in comparison.disagreements)
    assert any(item.startswith("valid agrees") for item in comparison.agreements)
    assert report.result_state == ResultState.NEEDS_REVIEW
    finding = next(f for f in report.findings if f.code == "PARSER_DISAGREEMENT")
    assert finding.category == FindingCategory.FORMAT_VALIDITY
    assert finding.status == ResultState.NEEDS_REVIEW
    assert finding.evidence_refs
    assert "not proof of a vulnerability" in (finding.explanation or "")
    assert "Majority vote" in (finding.explanation or "")
    assert comparison.notice.startswith("Parser disagreement is evidence for review")
    assert comparison.observations[0].record_count == 1
    assert comparison.observations[1].record_count == 999


def test_samtools_timeout_returns_tool_timeout_error(
    settings: Settings,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    redactor: SecretRedactor,
    intake_service: ArtifactIntakeService,
    tmp_path: Path,
    monkeypatch,
) -> None:
    _fake_tool(
        tmp_path,
        monkeypatch,
        "samtools",
        """
case "$1" in
  --version) echo "samtools 1.99-synthetic"; exit 0 ;;
  view) sleep 10; echo "1"; exit 0 ;;
  *) exit 2 ;;
esac
""",
    )
    short_settings = settings.model_copy(update={"sentinel_tool_timeout_seconds": 0.3})
    sentinel = _service(
        short_settings,
        session_factory,
        artifact_store,
        audit_service,
        redactor,
        tmp_path,
        ["samtools"],
    )
    started = time.monotonic()
    _, run, report = _analyze(intake_service, sentinel, "valid.bam")
    elapsed = time.monotonic() - started
    assert elapsed < 5.0
    assert report.result_state == ResultState.ERROR
    assert run.result_state == ResultState.ERROR
    timeout_finding = next(f for f in report.findings if f.code == "TOOL_TIMEOUT")
    assert timeout_finding.category == FindingCategory.EXECUTION
    assert timeout_finding.status == ResultState.ERROR
    assert timeout_finding.status != ResultState.PASS
    assert report.parser_comparison is not None
    assert report.parser_comparison.status == ResultState.ERROR
    checks = {check.check_name: check for check in report.checks}
    external_check = checks["external.samtools.validation"]
    assert external_check.result_state == ResultState.ERROR
    external = _evidence_by_id(session_factory, run.analysis_run_id)[external_check.evidence_id]
    assert external.details["timed_out"] is True
    assert external.details["cleanup_ok"] is True
    assert external.configuration["resource_budget"]["timeout_seconds"] == 0.3
    assert not any(path.is_file() for path in artifact_store.working_root.rglob("*"))


def test_samtools_invalid_output_is_error(
    settings: Settings,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    redactor: SecretRedactor,
    intake_service: ArtifactIntakeService,
    tmp_path: Path,
    monkeypatch,
) -> None:
    _fake_tool(
        tmp_path,
        monkeypatch,
        "samtools",
        """
case "$1" in
  --version) echo "samtools 1.99-synthetic"; exit 0 ;;
  view) echo "not-an-integer"; exit 0 ;;
  *) exit 2 ;;
esac
""",
    )
    sentinel = _service(
        settings, session_factory, artifact_store, audit_service, redactor, tmp_path, ["samtools"]
    )
    _, _, report = _analyze(intake_service, sentinel, "valid.bam")
    assert report.result_state == ResultState.ERROR
    finding = next(f for f in report.findings if f.code == "TOOL_OUTPUT_INVALID")
    assert finding.status == ResultState.ERROR
    assert finding.category == FindingCategory.EXECUTION


def test_external_rejection_and_html_escaping(
    settings: Settings,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    redactor: SecretRedactor,
    intake_service: ArtifactIntakeService,
    tmp_path: Path,
    monkeypatch,
) -> None:
    _fake_tool(
        tmp_path,
        monkeypatch,
        "samtools",
        """
case "$1" in
  --version) echo "samtools 1.99-synthetic"; exit 0 ;;
  view) echo '<script>alert("x")</script> synthetic rejection' >&2; exit 1 ;;
  *) exit 2 ;;
esac
""",
    )
    sentinel = _service(
        settings, session_factory, artifact_store, audit_service, redactor, tmp_path, ["samtools"]
    )
    _, run, report = _analyze(intake_service, sentinel, "valid.bam")
    assert report.result_state == ResultState.FAIL
    finding = next(f for f in report.findings if f.code == "EXTERNAL_VALIDATOR_FAILED")
    assert finding.status == ResultState.FAIL
    assert finding.category == FindingCategory.FORMAT_VALIDITY
    assert report.parser_comparison is not None
    assert report.parser_comparison.status == ResultState.NEEDS_REVIEW
    html = sentinel.get_report_html(run.analysis_run_id)
    assert "&lt;script&gt;alert" in html
    assert "<script>alert" not in html
    assert '<meta http-equiv="Content-Security-Policy"' in html
    assert html_lib.escape(REPORT_CSP, quote=True) in html
    assert "default-src" in html
    assert "No result proves a file is safe" in html


def test_bcftools_vcf_agreement_and_declared_shared_dependency(
    settings: Settings,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    redactor: SecretRedactor,
    intake_service: ArtifactIntakeService,
    tmp_path: Path,
    monkeypatch,
) -> None:
    _fake_tool(
        tmp_path,
        monkeypatch,
        "bcftools",
        """
case "$1" in
  --version) echo "bcftools 1.99-synthetic"; exit 0 ;;
  stats)
    printf '# SN, Summary numbers:\n'
    printf 'SN\\t0\\tnumber of samples:\\t1\n'
    printf 'SN\\t0\\tnumber of records:\\t2\n'
    exit 0 ;;
  *) exit 2 ;;
esac
""",
    )
    sentinel = _service(
        settings, session_factory, artifact_store, audit_service, redactor, tmp_path, ["bcftools"]
    )
    _, run, report = _analyze(intake_service, sentinel, "valid.vcf")
    comparison = report.parser_comparison
    assert comparison is not None
    assert comparison.format == "VCF"
    assert comparison.status == ResultState.PASS
    assert comparison.shared_dependencies == []
    assert comparison.observations[0].shared_dependencies == ["bioseclab-python-stdlib"]
    assert comparison.observations[1].parser_id == "bcftools"
    assert comparison.observations[1].record_count == 2
    assert comparison.observations[1].shared_dependencies == ["htslib"]
    assert any(
        "declare no shared parser dependency" in item for item in comparison.independence_assessment
    )
    assert report.result_state == ResultState.PASS
    checks = {check.check_name: check for check in report.checks}
    external = _evidence_by_id(session_factory, run.analysis_run_id)[
        checks["external.bcftools.validation"].evidence_id
    ]
    assert external.tool_version == "bcftools 1.99-synthetic"
    assert external.configuration["arguments"] == [
        "stats",
        "{input:sample.vcf}",
    ]
    assert external.details["record_count"] == 2


def test_bcftools_stats_parse_error_is_reported(
    settings: Settings,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    redactor: SecretRedactor,
    intake_service: ArtifactIntakeService,
    tmp_path: Path,
    monkeypatch,
) -> None:
    _fake_tool(
        tmp_path,
        monkeypatch,
        "bcftools",
        """
case "$1" in
  --version) echo "bcftools 1.99-synthetic"; exit 0 ;;
  stats) echo "unexpected summary"; exit 0 ;;
  *) exit 2 ;;
esac
""",
    )
    sentinel = _service(
        settings, session_factory, artifact_store, audit_service, redactor, tmp_path, ["bcftools"]
    )
    _, _, report = _analyze(intake_service, sentinel, "valid.vcf")
    checks = {check.check_name: check for check in report.checks}
    assert checks["external.bcftools.validation"].result_state == ResultState.ERROR
    assert any(finding.code == "TOOL_OUTPUT_INVALID" for finding in report.findings)


def test_missing_tool_is_not_run_with_evidence_and_partial_coverage_warning(
    session_factory: sessionmaker[Session],
    intake_service: ArtifactIntakeService,
    sentinel_service: SentinelService,
) -> None:
    _, run, report = _analyze(intake_service, sentinel_service, "valid.fastq")
    assert report.result_state == ResultState.WARNING
    external_check = next(
        check for check in report.checks if check.check_name == "external.seqkit.validation"
    )
    assert external_check.result_state == ResultState.NOT_RUN
    assert external_check.tool_name == "seqkit"
    assert external_check.tool_version == "unavailable"
    evidence = _evidence_by_id(session_factory, run.analysis_run_id)[external_check.evidence_id]
    assert evidence.result_state == ResultState.NOT_RUN
    assert evidence.details["executed"] is False
    assert evidence.details["exit_code"] is None
    assert "allow-list" in (evidence.summary or "")
    finding = next(f for f in report.findings if f.code == "TOOL_NOT_ALLOWED")
    assert finding.status == ResultState.NOT_RUN
    assert finding.category == FindingCategory.EXECUTION
    partial = next(f for f in report.findings if f.code == "VALIDATION_COVERAGE_PARTIAL")
    assert partial.status == ResultState.WARNING
    assert partial.category == FindingCategory.FORMAT_VALIDITY
    comparison = report.parser_comparison
    assert comparison is not None
    assert comparison.status == ResultState.NOT_RUN
    assert comparison.missing_coverage


def test_libmagic_adapter_reports_mime_observation(
    settings: Settings,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    redactor: SecretRedactor,
    intake_service: ArtifactIntakeService,
    tmp_path: Path,
    monkeypatch,
) -> None:
    _fake_tool(
        tmp_path,
        monkeypatch,
        "file",
        """
case "$1" in
  --version) echo "file-5.99-synthetic"; exit 0 ;;
  --brief) echo "text/plain; charset=us-ascii"; exit 0 ;;
  *) exit 2 ;;
esac
""",
    )
    sentinel = _service(
        settings, session_factory, artifact_store, audit_service, redactor, tmp_path, ["file"]
    )
    _, run, report = _analyze(intake_service, sentinel, "valid.fastq")
    check = next(
        check for check in report.checks if check.check_name == "external.libmagic.identification"
    )
    assert check.result_state == ResultState.PASS
    assert check.tool_version == "file-5.99-synthetic"
    evidence = _evidence_by_id(session_factory, run.analysis_run_id)[check.evidence_id]
    assert evidence.configuration["arguments"] == [
        "--brief",
        "--mime-type",
        "{input:sample.bin}",
    ]
    assert evidence.details["mime_type"] == "text/plain; charset=us-ascii"
    assert evidence.details["exit_code"] == 0
    assert report.result_state == ResultState.WARNING


def test_shared_htslib_dependency_is_reported_as_not_independent() -> None:
    assert adapter_for_format("BAM") is not None
    assert adapter_for_format("BAM").shared_dependencies == ("htslib",)
    assert adapter_for_format("VCF").shared_dependencies == ("htslib",)
    assert adapter_for_tool("samtools") is adapter_for_format("BAM")
    assert adapter_for_tool("bcftools") is adapter_for_format("VCF")
    assert adapter_for_format("FASTQ").shared_dependencies == ("seqkit-go",)
    now = utc_now()

    def external(tool_name: str) -> ExternalOutcome:
        return ExternalOutcome(
            tool_name=tool_name,
            tool_version="synthetic-1.0",
            check_name=f"external.{tool_name}.validation",
            evidence=EvidenceRecord(
                evidence_id=new_id(),
                analysis_run_id="analysis-synthetic",
                artifact_sha256="a" * 64,
                check_name=f"external.{tool_name}.validation",
                tool_name=tool_name,
                tool_version="synthetic-1.0",
                result_state=ResultState.PASS,
                summary="synthetic observation",
                created_at=now,
            ),
            version_evidence=None,
            result_state=ResultState.PASS,
            valid=True,
            record_count=1,
            warnings=(),
            findings=(),
        )

    builtin = ParserObservation(
        parser_id="bioseclab-builtin",
        kind="builtin",
        tool_name="bioseclab.sentinel",
        tool_version="0.1.0",
        result_state=ResultState.PASS,
        valid=True,
        record_count=1,
        header_present=True,
        shared_dependencies=["bioseclab-python-stdlib"],
        evidence_id=new_id(),
    )
    output = compare_parsers("BAM", builtin, [external("bcftools"), external("samtools")])
    assert output.result.status == ResultState.PASS
    assert output.result.shared_dependencies == ["htslib"]
    assert any(
        "bcftools and samtools are NOT independent" in item and "htslib" in item
        for item in output.result.independence_assessment
    )
    assert any("not a full build or linking audit" in item for item in output.result.limitations)

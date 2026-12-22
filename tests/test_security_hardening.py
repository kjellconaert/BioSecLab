"""Safe synthetic security tests for the v0.1 security review.

Every fixture, payload, executable stub, and certificate in this file is synthetic or
locally generated for tests. No external network access is used.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import shutil
import stat
import subprocess
import threading
import time
import zipfile
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.orm import Session, sessionmaker
from typer.testing import CliRunner

from bioseclab import API_VERSION
from bioseclab.api import create_app
from bioseclab.cli import app as cli_app
from bioseclab.config import Settings
from bioseclab.core.audit import AuditService
from bioseclab.core.jobs import JobContext, JobManager
from bioseclab.core.redaction import SecretRedactor
from bioseclab.domain import (
    GateState,
    Job,
    JobState,
    PluginDescriptor,
    ResourceBudget,
    ResultState,
    StorageNamespace,
    cas_storage_key,
    utc_now,
)
from bioseclab.errors import ConflictError
from bioseclab.execution import (
    ExecutableNotAllowedError,
    ExecutionInput,
    ExecutionRequest,
    InvalidExecutionRequestError,
    LocalSubprocessBackend,
)
from bioseclab.execution.workspace import ExecutionWorkspace
from bioseclab.modules.gate import (
    GateService,
    GateStateError,
    verify_export_bundle,
)
from bioseclab.modules.reporting import verify_evidence_bundle
from bioseclab.modules.sentinel import (
    ArtifactIntakeService,
    ArtifactStore,
    IntakeSizeLimitError,
    SentinelService,
    sanitize_display_filename,
)
from bioseclab.modules.sentinel.archive import inspect_archive
from bioseclab.modules.sentinel.parsers import parse_fastq
from bioseclab.modules.workflow_assurance import WorkflowAssuranceService
from bioseclab.persistence.database import session_scope
from bioseclab.persistence.repositories import JobRepository
from bioseclab.plugins import (
    PluginManifestError,
    PluginPermissionExpansionError,
    PluginRegistrationError,
    PluginRegistry,
)
from support import POSIX_ONLY, make_symlink_or_skip, resolve_openssl_or_skip

ROOT = Path(__file__).resolve().parents[1]
SENTINEL_FIXTURES = ROOT / "tests" / "fixtures" / "sentinel"
WORKFLOW_FIXTURES = ROOT / "tests" / "fixtures" / "workflow"
EXAMPLE_PLUGIN = ROOT / "docs" / "plugins" / "example-plugin.json"
EXAMPLE_BUNDLE = ROOT / "examples" / "reports" / "example-bundle"
VALID_FASTQ = SENTINEL_FIXTURES / "valid.fastq"
VALID_BAM = SENTINEL_FIXTURES / "valid.bam"


def _budget(*, timeout: float = 5.0, max_output: int = 4096) -> ResourceBudget:
    return ResourceBudget(
        timeout_seconds=timeout,
        cpu_count=1,
        memory_mb=128,
        pids_limit=32,
        max_output_bytes=max_output,
    )


def _issues(result: Any) -> dict[str, Any]:
    return {issue.code: issue for issue in result.issues}


def _make_executable(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    os.chmod(path, 0o755)
    return path


def _openssl() -> str:
    return resolve_openssl_or_skip()


def _make_certificate(directory: Path, name: str = "signer") -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    cert_path = directory / f"{name}-cert.pem"
    key_path = directory / f"{name}-key.pem"
    result = subprocess.run(
        [
            _openssl(),
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "1",
            "-nodes",
            "-subj",
            f"/CN=BioSecLab Security Test {name}",
        ],
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    return cert_path, key_path


def _writable_copy(source: Path, destination: Path) -> Path:
    shutil.copytree(source, destination)
    for dirpath, _dirnames, filenames in os.walk(destination):
        os.chmod(dirpath, 0o700)
        for filename in filenames:
            os.chmod(Path(dirpath) / filename, 0o600)
    return destination


def _write_zip(path: Path, files: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o600) << 16
            archive.writestr(info, data)
    return path


@pytest.fixture(scope="module")
def signing_material(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path, Path]:
    directory = tmp_path_factory.mktemp("signing-material")
    cert_path, key_path = _make_certificate(directory)
    trust_dir = directory / "trust"
    trust_dir.mkdir()
    shutil.copy(cert_path, trust_dir / "signer.pem")
    return cert_path, key_path, trust_dir


def _gate_service(
    settings: Settings,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    sentinel_service: SentinelService,
    redactor: SecretRedactor,
    signing: tuple[Path, Path, Path],
) -> GateService:
    cert_path, key_path, trust_dir = signing
    gate_settings = settings.model_copy(
        update={
            "gate_signing_certificate_path": cert_path,
            "gate_signing_private_key_path": key_path,
            "gate_trust_dir": trust_dir,
        }
    )
    intake = ArtifactIntakeService(
        session_factory,
        store=artifact_store,
        audit=audit_service,
        settings=gate_settings,
        redactor=redactor,
    )
    return GateService(
        session_factory,
        store=artifact_store,
        audit=audit_service,
        intake=intake,
        settings=gate_settings,
        sentinel=sentinel_service,
        redactor=redactor,
    )


def test_cli_serve_rejects_non_loopback_host(monkeypatch: pytest.MonkeyPatch) -> None:
    def _unexpected(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("uvicorn.run must not be called for a non-loopback host")

    monkeypatch.setattr("bioseclab.cli.uvicorn.run", _unexpected)
    runner = CliRunner()
    result = runner.invoke(cli_app, ["serve", "--host", "0.0.0.0", "--port", "8765"])
    assert result.exit_code == 2
    assert "loopback" in result.output
    with pytest.raises(ValidationError):
        Settings(_env_file=None, api_host="0.0.0.0")


def test_settings_reject_invalid_bounds_and_redaction_patterns() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, redaction_extra_patterns="([unclosed")
    with pytest.raises(ValidationError):
        Settings(_env_file=None, api_max_request_bytes=10)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, job_max_queued=0)


def test_cleanup_never_chmods_symlink_targets(
    tmp_path: Path,
    artifact_store: ArtifactStore,
    intake_service: ArtifactIntakeService,
) -> None:
    outside_file = tmp_path / "outside.txt"
    outside_file.write_text("important", encoding="utf-8")
    os.chmod(outside_file, 0o400)
    outside_dir = tmp_path / "outside-dir"
    outside_dir.mkdir()
    os.chmod(outside_dir, 0o500)

    workspace = ExecutionWorkspace.create(tmp_path / "ws-root", [])
    make_symlink_or_skip(outside_file, workspace.work_dir / "file-link")
    make_symlink_or_skip(outside_dir, workspace.work_dir / "dir-link")
    assert workspace.cleanup() is True
    assert stat.S_IMODE(outside_file.stat().st_mode) == 0o400
    assert stat.S_IMODE(outside_dir.stat().st_mode) == 0o500
    assert not workspace.root.exists()

    artifact = intake_service.intake_file(VALID_FASTQ)
    with artifact_store.working_copy(
        artifact.storage_key,
        expected_sha256=artifact.sha256,
        namespace=artifact.storage_namespace,
    ) as copy:
        link = copy.parent / "store-evil-link"
        make_symlink_or_skip(outside_file, link)
        os.chmod(copy, 0o400)
    assert stat.S_IMODE(outside_file.stat().st_mode) == 0o400
    assert not os.path.lexists(link)
    os.chmod(outside_dir, 0o700)


def test_zip_declared_entry_limit_is_checked_before_listing(
    settings: Settings, tmp_path: Path
) -> None:
    path = _write_zip(tmp_path / "small.zip", {"one.txt": b"x"})
    original = path.read_bytes()
    eocd = original.rfind(b"PK\x05\x06")
    assert eocd > 0
    limited = settings.model_copy(update={"archive_max_entries": 5})

    forged_count = bytearray(original)
    forged_count[eocd + 10 : eocd + 12] = (50_000).to_bytes(2, "little")
    forged_count_path = tmp_path / "forged-count.zip"
    forged_count_path.write_bytes(bytes(forged_count))
    count_result = inspect_archive(forged_count_path, settings=limited)
    assert "ARCHIVE_TOO_MANY_ENTRIES" in _issues(count_result)
    assert count_result.entries_inspected == 0
    assert count_result.status == ResultState.FAIL

    forged_size = bytearray(original)
    forged_size[eocd + 12 : eocd + 16] = (10_000).to_bytes(4, "little")
    forged_size_path = tmp_path / "forged-size.zip"
    forged_size_path.write_bytes(bytes(forged_size))
    size_result = inspect_archive(forged_size_path, settings=limited)
    assert "ARCHIVE_TOO_MANY_ENTRIES" in _issues(size_result)
    assert size_result.entries_inspected == 0

    normal = inspect_archive(path, settings=limited)
    assert normal.status == ResultState.PASS
    assert normal.entries_inspected == 1

    truncated_path = tmp_path / "truncated.zip"
    truncated_path.write_bytes(original[:-10])
    truncated = inspect_archive(truncated_path, settings=settings)
    assert truncated.status in (ResultState.FAIL, ResultState.NEEDS_REVIEW)


def test_decompression_and_parser_scan_limits(settings: Settings, tmp_path: Path) -> None:
    bomb = tmp_path / "zeros.gz"
    bomb.write_bytes(gzip.compress(b"\x00" * 200_000, mtime=0))
    gzip_limited = settings.model_copy(
        update={"archive_max_expanded_bytes": 1024, "archive_max_compression_ratio": 50.0}
    )
    gzip_result = inspect_archive(bomb, settings=gzip_limited)
    assert "ARCHIVE_EXPANDED_SIZE_LIMIT" in _issues(gzip_result)
    assert gzip_result.status == ResultState.FAIL
    assert gzip_result.total_uncompressed_bytes <= 1024

    inner = gzip.compress(b"A" * 100_000, mtime=0)
    outer = _write_zip(tmp_path / "nested-bomb.zip", {"inner.gz": inner})
    nested_limited = settings.model_copy(
        update={
            "archive_max_expanded_bytes": 4096,
            "archive_max_entry_bytes": 16_777_216,
            "archive_max_compression_ratio": 1000.0,
        }
    )
    nested = inspect_archive(outer, settings=nested_limited)
    assert "ARCHIVE_EXPANDED_SIZE_LIMIT" in _issues(nested)
    assert nested.status == ResultState.FAIL
    assert nested.total_uncompressed_bytes <= 4096

    fastq = tmp_path / "records.fastq"
    fastq.write_text("".join("@r\nACGT\n+\nIIII\n" for _ in range(10)), encoding="utf-8")
    record_limited = settings.model_copy(
        update={"sentinel_max_records": 3, "sentinel_max_decompressed_bytes": 10_000}
    )
    parsed = parse_fastq(fastq, record_limited)
    assert parsed.status == ResultState.NEEDS_REVIEW
    assert any(issue.code == "FORMAT_SCAN_LIMIT" for issue in parsed.issues)

    gz_fastq = tmp_path / "records.fastq.gz"
    gz_fastq.write_bytes(
        gzip.compress(("".join("@r\nACGT\n+\nIIII\n" for _ in range(200))).encode(), mtime=0)
    )
    size_limited = settings.model_copy(
        update={"sentinel_max_decompressed_bytes": 1024, "sentinel_max_records": 10_000}
    )
    gz_parsed = parse_fastq(gz_fastq, size_limited)
    assert gz_parsed.status == ResultState.NEEDS_REVIEW
    assert any(issue.code == "FORMAT_SCAN_LIMIT" for issue in gz_parsed.issues)


def test_malicious_filenames_are_sanitized_and_storage_is_digest_addressed(
    intake_service: ArtifactIntakeService,
    artifact_store: ArtifactStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert sanitize_display_filename("/etc/passwd") == "passwd"
    assert sanitize_display_filename("..\\..\\evil.fastq") == "evil.fastq"
    control = sanitize_display_filename("a\x00b\nc\te.fastq")
    assert all(ord(character) >= 32 for character in control)
    assert "/" not in control and "\\" not in control
    rtl = sanitize_display_filename("evil\u202efastq.txt")
    assert "\u202e" not in rtl
    long_name = sanitize_display_filename("x" * 600 + ".fastq")
    assert len(long_name) <= 512
    assert sanitize_display_filename("...") == "unnamed"

    monkeypatch.chdir(tmp_path)
    hostile = tmp_path / "x; touch pwned-marker; $(touch pwned-marker2) `id`.fastq"
    hostile.write_bytes((VALID_FASTQ.read_bytes()) + b"@extra\nACGT\n+\nIIII\n")
    artifact = intake_service.intake_file(hostile)
    assert not (tmp_path / "pwned-marker").exists()
    assert not (tmp_path / "pwned-marker2").exists()
    assert artifact.storage_key == cas_storage_key(artifact.sha256)
    assert "pwned" not in artifact.storage_key
    assert "touch" not in artifact.storage_key
    stored = artifact_store.resolve(StorageNamespace.QUARANTINE, artifact.storage_key)
    assert stored.is_relative_to(artifact_store.quarantine_root)
    assert hashlib.sha256(stored.read_bytes()).hexdigest() == artifact.sha256


@POSIX_ONLY
def test_command_injection_arguments_stay_literal_and_shells_are_not_allowed(
    tmp_path: Path,
) -> None:
    marker = tmp_path / "injected-marker"
    stub = _make_executable(
        tmp_path / "bin" / "argv-stub",
        'for a in "$@"; do printf "ARG:%s\\n" "$a"; done\n',
    )
    backend = LocalSubprocessBackend([str(stub)], workspace_root=tmp_path / "ws")
    hostile_arguments = (
        "; touch " + str(marker) + "; #",
        "$(touch " + str(marker) + ")",
        "`touch " + str(marker) + "`",
        "| cat /etc/passwd",
        "a b c",
        "*",
        "&& rm -rf /",
    )
    request = ExecutionRequest(
        executable=str(stub),
        arguments=hostile_arguments,
        resource_budget=_budget(),
    )
    result = backend.run(request)
    assert result.exit_code == 0
    assert result.cleanup_ok is True
    assert not marker.exists()
    assert result.stdout.splitlines() == [f"ARG:{value}" for value in hostile_arguments]

    with pytest.raises(ExecutableNotAllowedError):
        backend.run(
            ExecutionRequest(
                executable="/bin/sh",
                arguments=("-c", "echo pwned"),
                resource_budget=_budget(),
            )
        )

    source = tmp_path / "sample.txt"
    source.write_text("synthetic", encoding="utf-8")
    with pytest.raises(InvalidExecutionRequestError):
        backend.run(
            ExecutionRequest(
                executable=str(stub),
                arguments=("{input:../escape}",),
                inputs=(ExecutionInput(source_path=source, target_name="sample.txt"),),
                resource_budget=_budget(),
            )
        )
    assert list((tmp_path / "ws").iterdir()) == []


def test_plugin_manifest_validation_never_executes_plugins(tmp_path: Path) -> None:
    marker = tmp_path / "plugin-executed"
    fake_tool = _make_executable(tmp_path / "bin" / "sample-tool", f"touch {marker}\n")
    manifest = json.loads(EXAMPLE_PLUGIN.read_text(encoding="utf-8"))
    manifest["execution"]["executable"] = str(fake_tool)
    manifest["supported_tools"] = ["sample-tool"]
    plugin_dir = tmp_path / "plugins"
    plugin_dir.mkdir()
    valid_path = plugin_dir / "plugin.json"
    valid_path.write_text(json.dumps(manifest), encoding="utf-8")

    registry = PluginRegistry()
    result = registry.discover_local(plugin_dir)
    assert len(result.loaded) == 1
    assert result.errors == ()
    assert not marker.exists()

    bad = json.loads(json.dumps(manifest))
    bad["execution"]["executable"] = "sh -c 'touch pwned'"
    bad_path = tmp_path / "bad.json"
    bad_path.write_text(json.dumps(bad), encoding="utf-8")
    with pytest.raises(PluginManifestError):
        registry.load_manifest_file(bad_path)

    builtin_claim = PluginDescriptor.model_validate({**manifest, "trust_level": "builtin"})
    with pytest.raises(PluginRegistrationError):
        PluginRegistry().register_local(builtin_claim)

    expand_registry = PluginRegistry()
    expand_registry.register_local(
        PluginDescriptor.model_validate({**manifest, "plugin_id": "expand-test"})
    )
    expanded = PluginDescriptor.model_validate(
        {
            **manifest,
            "plugin_id": "expand-test",
            "version": "1.0.1",
            "permissions": ["filesystem_read", "process_execution"],
        }
    )
    with pytest.raises(PluginPermissionExpansionError):
        expand_registry.register_local(expanded)
    assert not marker.exists()


def test_job_queue_backpressure_bounded_concurrency_and_recovery(
    session_factory: sessionmaker[Session],
) -> None:
    manager = JobManager(
        session_factory,
        max_concurrency=1,
        max_queued=2,
        poll_interval_seconds=0.01,
    )
    release = threading.Event()
    started = threading.Event()
    lock = threading.Lock()
    state = {"active": 0, "max_active": 0}

    def handler(_context: JobContext) -> dict[str, Any]:
        with lock:
            state["active"] += 1
            state["max_active"] = max(state["max_active"], state["active"])
        started.set()
        release.wait(timeout=5.0)
        with lock:
            state["active"] -= 1
        return {"ok": True}

    manager.register_handler("blocking", handler)
    try:
        manager.start()
        running = manager.submit("blocking")
        assert started.wait(timeout=5.0)
        queued_one = manager.submit("blocking")
        queued_two = manager.submit("blocking")
        with pytest.raises(ConflictError) as exc_info:
            manager.submit("blocking")
        assert exc_info.value.code == "JOB_QUEUE_FULL"
        assert state["active"] == 1
        assert state["max_active"] == 1
        release.set()
        for job in (running, queued_one, queued_two):
            finished = manager.wait_for_job(job.job_id, timeout_seconds=5.0)
            assert finished.state == JobState.SUCCEEDED
        assert state["max_active"] == 1
    finally:
        release.set()
        manager.shutdown(cancel_running=True)

    now = utc_now()
    with session_scope(session_factory) as session:
        JobRepository(session).add(
            Job(
                job_id="interrupted-security-job",
                job_type="blocking",
                state=JobState.RUNNING,
                started_at=now,
                created_at=now,
                updated_at=now,
            )
        )
    restarted = JobManager(
        session_factory,
        max_concurrency=1,
        max_queued=2,
        poll_interval_seconds=0.01,
    )
    assert restarted.recover_interrupted() == 1
    recovered = restarted.get_job("interrupted-security-job")
    assert recovered.state == JobState.FAILED
    assert recovered.error is not None
    assert recovered.error.code == "JOB_INTERRUPTED"


def _sentinel_with_tool(
    settings: Settings,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    redactor: SecretRedactor,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    name: str,
    body: str,
) -> SentinelService:
    bin_dir = tmp_path / f"bin-{name}-{time.monotonic_ns()}"
    _make_executable(bin_dir / name, body)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    backend = LocalSubprocessBackend(
        [name],
        workspace_root=tmp_path / "execution-ws",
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


@POSIX_ONLY
def test_tool_timeout_output_limit_malformed_output_and_missing_tool(
    settings: Settings,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    redactor: SecretRedactor,
    intake_service: ArtifactIntakeService,
    sentinel_service: SentinelService,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    artifact = intake_service.intake_file(VALID_BAM)

    timeout_settings = settings.model_copy(update={"sentinel_tool_timeout_seconds": 0.3})
    timeout_service = _sentinel_with_tool(
        timeout_settings,
        session_factory,
        artifact_store,
        audit_service,
        redactor,
        tmp_path,
        monkeypatch,
        name="samtools",
        body="""
case "$1" in
  --version) echo "samtools 1.99-synthetic"; exit 0 ;;
  view) sleep 10; echo "1"; exit 0 ;;
  *) exit 2 ;;
esac
""",
    )
    started = time.monotonic()
    timeout_run = timeout_service.run_analysis(artifact.artifact_id)
    elapsed = time.monotonic() - started
    timeout_report = timeout_service.get_report(timeout_run.analysis_run_id)
    assert elapsed < 5.0
    assert any(
        finding.code == "TOOL_TIMEOUT" and finding.status == ResultState.ERROR
        for finding in timeout_report.findings
    )
    assert not any(path.is_file() for path in artifact_store.working_root.rglob("*"))

    output_settings = settings.model_copy(update={"sentinel_tool_max_output_bytes": 64})
    output_service = _sentinel_with_tool(
        output_settings,
        session_factory,
        artifact_store,
        audit_service,
        redactor,
        tmp_path,
        monkeypatch,
        name="samtools",
        body="""
case "$1" in
  --version) echo "samtools 1.99-synthetic"; exit 0 ;;
  view) i=0; while [ "$i" -lt 400 ]; do printf 'x'; i=$((i+1)); done; echo; exit 0 ;;
  *) exit 2 ;;
esac
""",
    )
    output_run = output_service.run_analysis(artifact.artifact_id)
    output_report = output_service.get_report(output_run.analysis_run_id)
    assert any(
        finding.code == "TOOL_OUTPUT_LIMIT" and finding.status == ResultState.ERROR
        for finding in output_report.findings
    )

    malformed_service = _sentinel_with_tool(
        settings,
        session_factory,
        artifact_store,
        audit_service,
        redactor,
        tmp_path,
        monkeypatch,
        name="samtools",
        body="""
case "$1" in
  --version) echo "samtools 1.99-synthetic"; exit 0 ;;
  view) echo "not-an-integer"; exit 0 ;;
  *) exit 2 ;;
esac
""",
    )
    malformed_run = malformed_service.run_analysis(artifact.artifact_id)
    malformed_report = malformed_service.get_report(malformed_run.analysis_run_id)
    assert any(
        finding.code == "TOOL_OUTPUT_INVALID" and finding.status == ResultState.ERROR
        for finding in malformed_report.findings
    )

    missing_run = sentinel_service.run_analysis(artifact.artifact_id)
    missing_report = sentinel_service.get_report(missing_run.analysis_run_id)
    assert any(
        finding.code == "TOOL_NOT_ALLOWED" and finding.status == ResultState.NOT_RUN
        for finding in missing_report.findings
    )


def test_workflow_import_does_not_follow_symlinks(
    settings: Settings,
    session_factory: sessionmaker[Session],
    audit_service: AuditService,
    redactor: SecretRedactor,
    tmp_path: Path,
) -> None:
    run_dir = tmp_path / "nextflow-copy"
    shutil.copytree(WORKFLOW_FIXTURES / "nextflow_complete", run_dir)
    outside = tmp_path / "outside-metadata.json"
    outside.write_text(
        json.dumps(
            {
                "workflow_name": "LEAKMARKER_WORKFLOW",
                "source_revision": "LEAKMARKER_REVISION",
                "exit_status": 0,
            }
        ),
        encoding="utf-8",
    )
    metadata = run_dir / "run-metadata.json"
    metadata.unlink()
    make_symlink_or_skip(outside, metadata)

    service = WorkflowAssuranceService(
        session_factory,
        audit=audit_service,
        settings=settings,
        redactor=redactor,
    )
    report = service.import_run(run_dir, platform="nextflow")
    assert "LEAKMARKER" not in report.model_dump_json()
    assert report.workflow_run.source_revision != "LEAKMARKER_REVISION"
    assert report.workflow_run.workflow_name != "LEAKMARKER_WORKFLOW"


def test_bundle_verifiers_reject_traversal_unlisted_and_oversized_inputs(
    tmp_path: Path,
) -> None:
    clean = _writable_copy(EXAMPLE_BUNDLE, tmp_path / "clean-bundle")
    baseline = verify_evidence_bundle(clean)
    assert baseline.integrity_valid is True
    assert baseline.valid is True
    assert baseline.signature_status == "NOT_SIGNED"

    extra = _writable_copy(EXAMPLE_BUNDLE, tmp_path / "extra-bundle")
    (extra / "extra.txt").write_text("unlisted", encoding="utf-8")
    extra_report = verify_evidence_bundle(extra)
    assert extra_report.valid is False
    assert extra_report.checks["no_unexpected_files"] is False

    traversal = _writable_copy(EXAMPLE_BUNDLE, tmp_path / "traversal-bundle")
    manifest_path = traversal / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["files"].append(
        {
            "path": "../escape.txt",
            "role": "artifact",
            "media_type": "text/plain",
            "sha256": "0" * 64,
            "size_bytes": 1,
        }
    )
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    traversal_report = verify_evidence_bundle(traversal)
    assert traversal_report.valid is False
    assert any("unsafe file path" in reason.lower() for reason in traversal_report.reasons)

    oversized = _writable_copy(EXAMPLE_BUNDLE, tmp_path / "oversized-bundle")
    (oversized / "manifest.json").write_text(
        '{"schema_version":"1.0","files":[],"pad":"' + "x" * (9 * 1024 * 1024) + '"}',
        encoding="utf-8",
    )
    oversized_report = verify_evidence_bundle(oversized)
    assert oversized_report.valid is False
    assert any("size limit" in reason.lower() for reason in oversized_report.reasons)

    fake_gate = tmp_path / "fake-gate"
    fake_gate.mkdir()
    (fake_gate / "manifest.json").write_text("x" * (9 * 1024 * 1024), encoding="utf-8")
    gate_report = verify_export_bundle(fake_gate)
    assert gate_report.valid is False
    assert any("size limit" in reason.lower() for reason in gate_report.reasons)


def test_gate_export_redacts_secrets_and_never_exposes_private_key(
    settings: Settings,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    sentinel_service: SentinelService,
    redactor: SecretRedactor,
    signing_material: tuple[Path, Path, Path],
    tmp_path: Path,
) -> None:
    _cert_path, key_path, _trust_dir = signing_material
    service = _gate_service(
        settings,
        session_factory,
        artifact_store,
        audit_service,
        sentinel_service,
        redactor,
        signing_material,
    )
    secret = "PLANTED_SECRET_VALUE_98765"
    gate = service.intake_file(
        VALID_FASTQ,
        import_context={"password": secret, "note": f"token={secret}"},
    )
    service.evaluate(gate.gate_id)
    approved = service.approve(
        gate.gate_id,
        approver="Reviewer",
        rationale=f"Reviewed with password={secret}",
    )
    assert approved.gate.state == GateState.APPROVED
    record = service.export_artifact(
        gate.gate_id,
        destination="Offline archive",
        purpose="Synthetic demo",
        exported_by="operator",
        export_context={"api_key": secret, "note": f"token={secret}"},
    )
    export_dir = service.store.export_directory(record.export_id)
    key_bytes = key_path.read_bytes()
    combined_text = ""
    for path in export_dir.rglob("*"):
        if not path.is_file():
            continue
        data = path.read_bytes()
        assert key_bytes not in data
        assert b"PRIVATE KEY" not in data
        combined_text += data.decode("utf-8", errors="ignore")
    assert secret not in combined_text
    assert secret not in record.model_dump_json()
    assert secret not in approved.model_dump_json()
    evaluation = service.get_evaluation(gate.gate_id)
    assert secret not in evaluation.model_dump_json()
    audit_text = " ".join(event.model_dump_json() for event in audit_service.list_events(limit=50))
    assert secret not in audit_text
    assert str(key_path) not in combined_text


def test_signed_gate_bundle_tampering_is_detected(
    settings: Settings,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    sentinel_service: SentinelService,
    redactor: SecretRedactor,
    signing_material: tuple[Path, Path, Path],
    tmp_path: Path,
) -> None:
    cert_path, _key_path, _trust_dir = signing_material
    service = _gate_service(
        settings,
        session_factory,
        artifact_store,
        audit_service,
        sentinel_service,
        redactor,
        signing_material,
    )
    gate = service.intake_file(VALID_FASTQ)
    service.evaluate(gate.gate_id)
    service.approve(gate.gate_id, approver="Reviewer", rationale="Synthetic approval")
    record = service.export_artifact(
        gate.gate_id,
        destination="Offline",
        purpose="Synthetic demo",
        exported_by="operator",
    )
    export_dir = service.store.export_directory(record.export_id)
    valid = verify_export_bundle(export_dir, trust_paths=[cert_path])
    assert valid.valid is True
    assert valid.checks["manifest_signature"] is True
    assert valid.checks["in_toto_signature"] is True
    assert valid.checks["no_unexpected_files"] is True

    empty_trust = tmp_path / "empty-trust"
    empty_trust.mkdir()
    unverified = verify_export_bundle(export_dir, trust_dir=empty_trust)
    assert unverified.valid is False

    other_cert, _other_key = _make_certificate(tmp_path / "other-signer", name="other")
    wrong_trust = verify_export_bundle(export_dir, trust_paths=[other_cert])
    assert wrong_trust.valid is False

    def append_byte(path: Path) -> None:
        os.chmod(path, 0o600)
        with path.open("ab") as handle:
            handle.write(b" ")

    def replace_cert(path: Path) -> None:
        os.chmod(path, 0o600)
        path.write_bytes(other_cert.read_bytes())

    def tamper(name: str, mutate: Any) -> Any:
        copy = _writable_copy(export_dir, tmp_path / f"tamper-{name}")
        mutate(copy)
        return verify_export_bundle(copy, trust_paths=[cert_path])

    reports = {
        "manifest": tamper("manifest", lambda directory: append_byte(directory / "manifest.json")),
        "payload": tamper(
            "payload", lambda directory: append_byte(next((directory / "payload").iterdir()))
        ),
        "statement": tamper(
            "statement", lambda directory: append_byte(directory / "in-toto-statement.json")
        ),
        "certificate": tamper(
            "certificate", lambda directory: replace_cert(directory / "signer-cert.pem")
        ),
        "extra": tamper(
            "extra",
            lambda directory: (directory / "extra.txt").write_text("extra", encoding="utf-8"),
        ),
        "missing": tamper("missing", lambda directory: (directory / "manifest.json").unlink()),
    }
    for name, report in reports.items():
        assert report.valid is False, name
    assert reports["extra"].checks["no_unexpected_files"] is False
    assert reports["payload"].checks["artifact_payload"] is False
    assert reports["certificate"].checks["signer_certificate_matches_manifest"] is False


def test_approval_is_invalidated_when_approved_bytes_change(
    settings: Settings,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    sentinel_service: SentinelService,
    redactor: SecretRedactor,
    signing_material: tuple[Path, Path, Path],
) -> None:
    service = _gate_service(
        settings,
        session_factory,
        artifact_store,
        audit_service,
        sentinel_service,
        redactor,
        signing_material,
    )
    gate = service.intake_file(VALID_FASTQ)
    service.evaluate(gate.gate_id)
    approved = service.approve(gate.gate_id, approver="Reviewer", rationale="Synthetic approval")
    artifact = approved.artifact
    assert artifact.storage_namespace == StorageNamespace.APPROVED
    approved_path = service.store.approved_path(artifact.sha256)
    os.chmod(approved_path, 0o600)
    approved_path.write_bytes(b"changed-after-approval")
    os.chmod(approved_path, 0o400)

    validation = service.check_approval(gate.gate_id, invalidate=True)
    assert validation.valid is False
    assert validation.gate is not None
    assert validation.gate.state == GateState.INVALIDATED
    assert any("digest" in reason.lower() for reason in validation.reasons)
    with pytest.raises(GateStateError) as exc_info:
        service.export_artifact(
            gate.gate_id,
            destination="Offline",
            purpose="Synthetic demo",
            exported_by="operator",
        )
    assert exc_info.value.code == "APPROVAL_INVALID"


def test_intake_size_limit_boundary(
    settings: Settings,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    redactor: SecretRedactor,
    tmp_path: Path,
) -> None:
    limited_settings = settings.model_copy(update={"intake_max_bytes": 16})
    limited = ArtifactIntakeService(
        session_factory,
        store=artifact_store,
        audit=audit_service,
        settings=limited_settings,
        redactor=redactor,
    )
    exact = tmp_path / "exact.fastq"
    exact.write_bytes(b"x" * 16)
    artifact = limited.intake_file(exact)
    assert artifact.size_bytes == 16

    oversized = tmp_path / "oversized.fastq"
    oversized.write_bytes(b"x" * 17)
    with pytest.raises(IntakeSizeLimitError) as exc_info:
        limited.intake_file(oversized)
    assert exc_info.value.code == "FILE_TOO_LARGE"
    files = [
        path
        for path in artifact_store.quarantine_root.rglob("*")
        if path.is_file() and ".incoming" not in path.parts
    ]
    assert len(files) == 1


def test_api_body_limit_and_validation_errors(settings: Settings) -> None:
    limited = settings.model_copy(update={"api_max_request_bytes": 1024})
    app = create_app(limited)
    with TestClient(app) as client:
        health = client.get(f"/api/{API_VERSION}/health")
        assert health.status_code == 200

        oversized = client.post(
            f"/api/{API_VERSION}/artifacts",
            json={"path": "x", "source": "test", "context": {"blob": "A" * 4000}},
        )
        assert oversized.status_code == 413
        assert oversized.json()["error"]["code"] == "REQUEST_TOO_LARGE"

        missing_path = client.post(f"/api/{API_VERSION}/artifacts", json={"source": "test"})
        assert missing_path.status_code == 422

        bad_decision = client.post(
            f"/api/{API_VERSION}/gate/intakes/none/decisions",
            json={"action": "MAYBE", "approver": "x"},
        )
        assert bad_decision.status_code == 422

        bad_scenario = client.post(
            f"/api/{API_VERSION}/chaos/experiments",
            json={"scenario_id": "../bad", "seed": 1},
        )
        assert bad_scenario.status_code == 422

        not_found = client.post(f"/api/{API_VERSION}/jobs/does-not-exist/cancel")
        assert not_found.status_code == 404

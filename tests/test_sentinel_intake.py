from __future__ import annotations

import hashlib
import os
import shlex
import shutil
import stat
from pathlib import Path

import pytest
from sqlalchemy.orm import Session, sessionmaker

from bioseclab.config import Settings
from bioseclab.core.audit import AuditService
from bioseclab.core.redaction import REDACTED, SecretRedactor
from bioseclab.domain import AuditAction, StorageNamespace, cas_storage_key
from bioseclab.modules.sentinel import (
    ArtifactIntakeService,
    ArtifactStore,
    IntakeSizeLimitError,
    IntakeSourceError,
    SentinelService,
    build_sentinel_plugin_descriptor,
    sanitize_display_filename,
)
from bioseclab.plugins import PluginRegistry

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "sentinel"


def test_intake_hashes_quarantines_preserves_and_deduplicates(
    intake_service: ArtifactIntakeService,
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    tmp_path: Path,
) -> None:
    source = tmp_path / "sample.fastq"
    shutil.copyfile(FIXTURES / "valid.fastq", source)
    before = source.read_bytes()
    artifact = intake_service.intake_file(
        source,
        source="unit-test",
        context={"purpose": "synthetic", "access_token": "secret-token-123"},
    )
    digest = hashlib.sha256(before).hexdigest()
    assert artifact.sha256 == digest
    assert artifact.size_bytes == len(before)
    assert artifact.original_filename == "sample.fastq"
    assert artifact.storage_namespace == StorageNamespace.QUARANTINE
    assert artifact.storage_key == cas_storage_key(digest)
    assert artifact.metadata["source"] == "unit-test"
    assert artifact.metadata["context"] == {
        "purpose": "synthetic",
        "access_token": REDACTED,
    }
    assert artifact.metadata["intake_version"] == "1.0"
    assert artifact.metadata["size_limit_bytes"] > len(before)
    stored = artifact_store.resolve(StorageNamespace.QUARANTINE, artifact.storage_key)
    assert stored.read_bytes() == before
    if os.name == "nt":
        assert not os.access(stored, os.W_OK)
    else:
        assert stat.S_IMODE(stored.stat().st_mode) == 0o400
    assert artifact_store.working_root.is_dir()
    assert artifact_store.approved_root.is_dir()
    assert artifact_store.working_root != artifact_store.quarantine_root
    assert artifact_store.approved_root != artifact_store.quarantine_root
    assert source.read_bytes() == before

    again = intake_service.intake_file(source, source="unit-test", context={"purpose": "second"})
    assert again.artifact_id == artifact.artifact_id
    assert again.sha256 == digest
    assert again.metadata == artifact.metadata
    files = [
        path
        for path in artifact_store.quarantine_root.rglob("*")
        if path.is_file() and ".incoming" not in path.parts
    ]
    assert files == [stored]

    events = audit_service.list_events(limit=10)
    assert [event.action for event in events] == [
        AuditAction.ARTIFACT_INTAKE,
        AuditAction.ARTIFACT_INTAKE,
    ]
    assert events[0].details["sha256"] == digest
    assert events[0].details["deduplicated"] is False
    assert events[1].details["deduplicated"] is True
    assert "secret-token-123" not in str([event.model_dump() for event in events])


def test_intake_preserves_binary_bytes_including_ctrl_z_and_crlf(
    intake_service: ArtifactIntakeService,
    artifact_store: ArtifactStore,
    tmp_path: Path,
) -> None:
    payload = (
        b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff"
        b"\r\n\x00\x1a\x1a\x00\r\n" + bytes(range(256)) * 8 + b"\x1aTAIL-AFTER-CTRL-Z\r\n"
    )
    source = tmp_path / "binary.fastq.gz"
    source.write_bytes(payload)
    artifact = intake_service.intake_file(source)
    digest = hashlib.sha256(payload).hexdigest()
    assert artifact.sha256 == digest
    assert artifact.size_bytes == len(payload)
    stored = artifact_store.resolve(StorageNamespace.QUARANTINE, artifact.storage_key)
    assert stored.read_bytes() == payload


def test_intake_rejects_size_limit_symlink_and_directory(
    settings: Settings,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    redactor: SecretRedactor,
    tmp_path: Path,
) -> None:
    limited_settings = settings.model_copy(update={"intake_max_bytes": 10})
    limited = ArtifactIntakeService(
        session_factory,
        store=artifact_store,
        audit=audit_service,
        settings=limited_settings,
        redactor=redactor,
    )
    big = tmp_path / "big.fastq"
    big.write_bytes(b"x" * 20)
    with pytest.raises(IntakeSizeLimitError) as exc_info:
        limited.intake_file(big)
    assert exc_info.value.code == "FILE_TOO_LARGE"
    assert [
        path
        for path in artifact_store.quarantine_root.rglob("*")
        if path.is_file() and ".incoming" not in path.parts
    ] == []

    small = tmp_path / "small.fastq"
    small.write_bytes(b"12345")
    from support import make_symlink_or_skip

    link = tmp_path / "link.fastq"
    make_symlink_or_skip(small, link)
    with pytest.raises(IntakeSourceError):
        limited.intake_file(link)
    with pytest.raises(IntakeSourceError):
        limited.intake_file(tmp_path)
    with pytest.raises(IntakeSourceError):
        limited.intake_file(tmp_path / "missing.fastq")


def test_safe_filename_and_storage_path_never_use_user_name(
    intake_service: ArtifactIntakeService,
    artifact_store: ArtifactStore,
    tmp_path: Path,
) -> None:
    assert sanitize_display_filename("../../evil.fastq") == "evil.fastq"
    assert "\n" not in sanitize_display_filename("bad\nname.fastq")
    assert "<" not in sanitize_display_filename("<img src=x>.fastq")
    assert sanitize_display_filename("...") == "unnamed"

    hostile = (
        tmp_path / "\uff42\uff41\uff44\uff1cimg\uff1e.fastq"
        if os.name == "nt"
        else tmp_path / "bad\nname<script>.fastq"
    )
    hostile.write_bytes((FIXTURES / "valid.fastq").read_bytes() + b"@read3\nACGT\n+\nIIII\n")
    artifact = intake_service.intake_file(hostile)
    assert artifact.original_filename is not None
    assert "\n" not in artifact.original_filename
    assert "<" not in artifact.original_filename and ">" not in artifact.original_filename
    assert artifact.metadata["filename_sanitized"] is True
    assert "bad" not in artifact.storage_key
    assert artifact.storage_key == cas_storage_key(artifact.sha256)
    stored = artifact_store.resolve(StorageNamespace.QUARANTINE, artifact.storage_key)
    assert stored.is_relative_to(artifact_store.quarantine_root)
    assert stored.is_file()


def test_intake_and_analysis_never_execute_imported_script(
    intake_service: ArtifactIntakeService,
    sentinel_service: SentinelService,
    tmp_path: Path,
) -> None:
    marker = tmp_path / "executed-marker"
    script = tmp_path / "payload.fastq"
    script.write_text(f"#!/bin/sh\ntouch {shlex.quote(str(marker))}\n", encoding="utf-8")
    os.chmod(script, 0o755)
    before = script.read_bytes()
    artifact = intake_service.intake_file(script)
    assert not marker.exists()
    run = sentinel_service.run_analysis(artifact.artifact_id)
    report = sentinel_service.get_report(run.analysis_run_id)
    assert not marker.exists()
    assert script.read_bytes() == before
    assert report.detected_format == "ACTIVE_CONTENT"
    assert report.identification.active_content_suspected is True
    active = [finding for finding in report.findings if finding.code == "ACTIVE_CONTENT_SUSPECTED"]
    assert len(active) == 1
    assert active[0].category.value == "SECURITY"
    assert active[0].status.value == "NEEDS_REVIEW"
    assert report.result_state.value == "NEEDS_REVIEW"


def test_sentinel_builtin_plugin_descriptor(settings: Settings) -> None:
    descriptor = build_sentinel_plugin_descriptor(settings)
    assert descriptor.plugin_id == "bioseclab.sentinel"
    assert descriptor.execution.kind.value == "builtin"
    assert descriptor.network_required is False
    assert descriptor.supported_formats == ["FASTQ", "FASTA", "VCF", "BAM"]
    registry = PluginRegistry()
    registered = registry.register_builtin(descriptor)
    assert registry.get("bioseclab.sentinel") == registered
    assert registry.register_builtin(descriptor) == registered
    assert len(registry) == 1

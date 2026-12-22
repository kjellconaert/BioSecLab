from __future__ import annotations

import gzip
import io
import stat
import tarfile
import zipfile
from pathlib import Path

from bioseclab.config import Settings
from bioseclab.domain import FindingCategory, ResultState, Severity
from bioseclab.modules.sentinel import ArtifactIntakeService, SentinelService
from bioseclab.modules.sentinel.archive import inspect_archive


def _zip_bytes(entries: list[tuple[zipfile.ZipInfo, bytes]]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for info, data in entries:
            if info.external_attr == 0:
                info.create_system = 3
                info.external_attr = (stat.S_IFREG | 0o600) << 16
            archive.writestr(info, data)
    return buffer.getvalue()


def _zip_file(path: Path, files: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return path


def _tar_bytes(members: list[tarfile.TarInfo], payloads: dict[str, bytes] | None = None) -> bytes:
    payloads = payloads or {}
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for member in members:
            data = payloads.get(member.name)
            if data is not None:
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
            else:
                archive.addfile(member)
    return buffer.getvalue()


def _issues(result) -> dict[str, object]:
    return {issue.code: issue for issue in result.issues}


def test_zip_traversal_absolute_paths_and_symlinks_are_detected_without_extraction(
    settings: Settings,
    intake_service: ArtifactIntakeService,
    sentinel_service: SentinelService,
    tmp_path: Path,
) -> None:
    work = tmp_path / "archive-work"
    work.mkdir()
    traversal = zipfile.ZipInfo("../escape.txt")
    absolute = zipfile.ZipInfo("/abs/evil.txt")
    symlink = zipfile.ZipInfo("link")
    symlink.create_system = 3
    symlink.external_attr = (stat.S_IFLNK | 0o777) << 16
    normal = zipfile.ZipInfo("ok.txt")
    archive_path = work / "unsafe.zip"
    archive_path.write_bytes(
        _zip_bytes(
            [
                (traversal, b"escape"),
                (absolute, b"absolute"),
                (symlink, b"/etc/passwd"),
                (normal, b"safe"),
            ]
        )
    )
    original_archive = archive_path.read_bytes()
    result = inspect_archive(archive_path, settings=settings)
    issues = _issues(result)
    assert {"ARCHIVE_PATH_TRAVERSAL", "ARCHIVE_ABSOLUTE_PATH", "ARCHIVE_SYMLINK"} <= set(issues)
    for code in ("ARCHIVE_PATH_TRAVERSAL", "ARCHIVE_ABSOLUTE_PATH", "ARCHIVE_SYMLINK"):
        issue = issues[code]
        assert issue.category == FindingCategory.SECURITY
        assert issue.status == ResultState.FAIL
        assert issue.severity in (Severity.HIGH, Severity.CRITICAL)
    assert result.status == ResultState.FAIL
    assert result.bounded is True
    assert sorted(path.name for path in work.iterdir()) == ["unsafe.zip"]
    assert not (work.parent / "escape.txt").exists()

    artifact = intake_service.intake_file(archive_path)
    run = sentinel_service.run_analysis(artifact.artifact_id)
    report = sentinel_service.get_report(run.analysis_run_id)
    assert report.result_state == ResultState.FAIL
    assert report.archive is not None
    assert report.archive.status == ResultState.FAIL
    codes = {finding.code for finding in report.findings}
    assert "ARCHIVE_PATH_TRAVERSAL" in codes
    traversal_finding = next(
        finding for finding in report.findings if finding.code == "ARCHIVE_PATH_TRAVERSAL"
    )
    assert traversal_finding.category == FindingCategory.SECURITY
    assert traversal_finding.status == ResultState.FAIL
    assert traversal_finding.artifact_sha256 == artifact.sha256
    assert traversal_finding.evidence_refs
    assert not (work / "escape.txt").exists()
    assert not (work / "abs").exists()
    assert not (work.parent / "escape.txt").exists()
    assert sorted(path.name for path in work.iterdir()) == ["unsafe.zip"]
    assert archive_path.read_bytes() == original_archive


def test_zip_duplicate_entry_and_limits(
    settings: Settings,
    tmp_path: Path,
) -> None:
    duplicate_path = tmp_path / "duplicate.zip"
    duplicate_path.write_bytes(
        _zip_bytes(
            [
                (zipfile.ZipInfo("dir/./file.txt"), b"one"),
                (zipfile.ZipInfo("dir/file.txt"), b"two"),
            ]
        )
    )
    duplicate = inspect_archive(duplicate_path, settings=settings)
    assert "ARCHIVE_DUPLICATE_ENTRY" in _issues(duplicate)
    assert duplicate.status == ResultState.FAIL

    many = _zip_file(tmp_path / "many.zip", {f"file-{index}.txt": b"x" for index in range(4)})
    entry_limit = settings.model_copy(update={"archive_max_entries": 2})
    limited = inspect_archive(many, settings=entry_limit)
    assert "ARCHIVE_TOO_MANY_ENTRIES" in _issues(limited)
    assert limited.status == ResultState.FAIL

    expanded = _zip_file(tmp_path / "expanded.zip", {"big.bin": b"x" * 200})
    expanded_limit = settings.model_copy(
        update={"archive_max_expanded_bytes": 100, "archive_max_entry_bytes": 1000}
    )
    expanded_result = inspect_archive(expanded, settings=expanded_limit)
    assert "ARCHIVE_EXPANDED_SIZE_LIMIT" in _issues(expanded_result)
    assert expanded_result.status == ResultState.FAIL

    bomb = _zip_file(tmp_path / "bomb.zip", {"zeros.bin": b"\x00" * 200_000})
    ratio_limit = settings.model_copy(
        update={
            "archive_max_compression_ratio": 5.0,
            "archive_max_expanded_bytes": 1_000_000,
            "archive_max_entry_bytes": 1_000_000,
        }
    )
    ratio_result = inspect_archive(bomb, settings=ratio_limit)
    assert "ARCHIVE_COMPRESSION_RATIO" in _issues(ratio_result)
    assert ratio_result.status == ResultState.FAIL
    assert ratio_result.max_compression_ratio > 5.0


def test_nested_archive_depth_limit(
    settings: Settings,
    tmp_path: Path,
) -> None:
    level_three = _zip_bytes([(zipfile.ZipInfo("leaf.txt"), b"leaf")])
    level_two = _zip_bytes([(zipfile.ZipInfo("level3.zip"), level_three)])
    level_one = _zip_bytes([(zipfile.ZipInfo("level2.zip"), level_two)])
    nested = tmp_path / "nested.zip"
    nested.write_bytes(level_one)
    depth_limit = settings.model_copy(update={"archive_max_nesting_depth": 2})
    result = inspect_archive(nested, settings=depth_limit)
    assert "ARCHIVE_TOO_DEEP" in _issues(result)
    assert _issues(result)["ARCHIVE_TOO_DEEP"].entry_path is not None
    assert result.status == ResultState.FAIL

    allowed = inspect_archive(nested, settings=settings)
    assert "ARCHIVE_TOO_DEEP" not in _issues(allowed)
    assert allowed.status == ResultState.PASS
    assert allowed.max_depth == 3


def test_tar_traversal_absolute_paths_symlinks_and_compressed_archive(
    settings: Settings,
    tmp_path: Path,
) -> None:
    traversal = tarfile.TarInfo("../tar-escape.txt")
    absolute = tarfile.TarInfo("/abs/tar-evil.txt")
    symlink = tarfile.TarInfo("tar-link")
    symlink.type = tarfile.SYMTYPE
    symlink.linkname = "/etc/passwd"
    normal = tarfile.TarInfo("ok.txt")
    tar_path = tmp_path / "unsafe.tar"
    tar_path.write_bytes(
        _tar_bytes(
            [traversal, absolute, symlink, normal],
            {"../tar-escape.txt": b"x", "ok.txt": b"ok"},
        )
    )
    result = inspect_archive(tar_path, settings=settings)
    issues = _issues(result)
    assert {"ARCHIVE_PATH_TRAVERSAL", "ARCHIVE_ABSOLUTE_PATH", "ARCHIVE_SYMLINK"} <= set(issues)
    assert result.status == ResultState.FAIL
    assert sorted(path.name for path in tmp_path.iterdir()) == ["unsafe.tar"]

    clean = _tar_bytes([tarfile.TarInfo("one.txt")], {"one.txt": b"hello"})
    tar_gz = tmp_path / "clean.tar.gz"
    tar_gz.write_bytes(gzip.compress(clean, mtime=0))
    compressed = inspect_archive(tar_gz, settings=settings)
    assert compressed.status == ResultState.PASS
    assert compressed.archive_kind == "gzip"
    assert compressed.entries_inspected == 1


def test_malformed_and_unsupported_archives(
    settings: Settings,
    tmp_path: Path,
) -> None:
    malformed_zip = tmp_path / "malformed.zip"
    malformed_zip.write_bytes(b"PK\x03\x04" + b"garbage" * 10)
    zip_result = inspect_archive(malformed_zip, settings=settings)
    assert "ARCHIVE_MALFORMED" in _issues(zip_result)
    assert _issues(zip_result)["ARCHIVE_MALFORMED"].category == FindingCategory.INTEGRITY
    assert zip_result.status == ResultState.FAIL

    truncated_gzip = tmp_path / "truncated.gz"
    truncated_gzip.write_bytes(gzip.compress(b"x" * 500, mtime=0)[:-12])
    gzip_result = inspect_archive(truncated_gzip, settings=settings)
    gzip_issues = _issues(gzip_result)
    assert {"COMPRESSION_TRUNCATED", "COMPRESSION_CORRUPT"} & set(gzip_issues)
    assert gzip_result.status == ResultState.FAIL

    unsupported = tmp_path / "archive.7z"
    unsupported.write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\x00" * 32)
    unsupported_result = inspect_archive(unsupported, settings=settings)
    assert "ARCHIVE_UNSUPPORTED" in _issues(unsupported_result)
    assert unsupported_result.status == ResultState.NEEDS_REVIEW

    malformed_tar = tmp_path / "malformed.tar"
    malformed_tar.write_bytes(b"\x00" * 257 + b"ustar" + b"\x00" * 1024)
    tar_result = inspect_archive(malformed_tar, settings=settings)
    assert "ARCHIVE_MALFORMED" in _issues(tar_result)
    assert tar_result.status == ResultState.FAIL

"""Bounded, path-safe archive inspection without extraction or execution."""

from __future__ import annotations

import bz2
import contextlib
import gzip
import io
import lzma
import re
import stat
import tarfile
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from bioseclab.config import Settings
from bioseclab.domain import FindingCategory, ResultState, Severity
from bioseclab.modules.sentinel.models import (
    ArchiveEntry,
    ArchiveInspectionResult,
    ArchiveIssue,
)

_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_TAR_OFFSET = 257
_CHUNK = 65_536
_ZIP_EOCD_SIG = b"PK\x05\x06"
_ZIP64_LOCATOR_SIG = b"PK\x06\x07"
_ZIP64_EOCD_SIG = b"PK\x06\x06"
_ZIP_MIN_CENTRAL_DIRECTORY_ENTRY = 46


@dataclass(frozen=True)
class ArchiveLimits:
    max_entries: int
    max_depth: int
    max_entry_bytes: int
    max_expanded_bytes: int
    max_compression_ratio: float

    @classmethod
    def from_settings(cls, settings: Settings) -> ArchiveLimits:
        return cls(
            max_entries=settings.archive_max_entries,
            max_depth=settings.archive_max_nesting_depth,
            max_entry_bytes=settings.archive_max_entry_bytes,
            max_expanded_bytes=settings.archive_max_expanded_bytes,
            max_compression_ratio=settings.archive_max_compression_ratio,
        )


@dataclass
class _Budget:
    limits: ArchiveLimits
    total_entries: int = 0
    total_expanded: int = 0
    max_depth: int = 0
    max_ratio: float = 0.0
    entries: list[ArchiveEntry] = field(default_factory=list)
    issues: list[ArchiveIssue] = field(default_factory=list)
    _issue_keys: set[tuple[str, str | None]] = field(default_factory=set)
    _expanded_limit_reported: bool = False
    _entry_limit_reported: bool = False
    _ratio_limit_reported: bool = False

    def add_issue(
        self,
        code: str,
        *,
        message: str,
        severity: Severity = Severity.HIGH,
        status: ResultState = ResultState.FAIL,
        category: FindingCategory = FindingCategory.SECURITY,
        entry_path: str | None = None,
    ) -> None:
        key = (code, entry_path)
        if key in self._issue_keys or len(self.issues) >= 500:
            return
        self._issue_keys.add(key)
        self.issues.append(
            ArchiveIssue(
                code=code,
                category=category,
                severity=severity,
                status=status,
                message=message,
                entry_path=entry_path,
            )
        )

    def add_expanded(self, amount: int, *, entry_path: str | None = None) -> bool:
        if amount < 0:
            return False
        if self.total_expanded + amount > self.limits.max_expanded_bytes:
            if not self._expanded_limit_reported:
                self._expanded_limit_reported = True
                self.add_issue(
                    "ARCHIVE_EXPANDED_SIZE_LIMIT",
                    message=(
                        "Archive expanded size exceeds the configured limit of "
                        f"{self.limits.max_expanded_bytes} bytes."
                    ),
                    entry_path=entry_path,
                )
            return False
        self.total_expanded += amount
        return True

    def observe_ratio(self, ratio: float, *, entry_path: str | None = None) -> None:
        if ratio == float("inf") or ratio > self.max_ratio:
            self.max_ratio = ratio if ratio != float("inf") else 0.0
        if ratio > self.limits.max_compression_ratio and (
            not self._ratio_limit_reported or entry_path is not None
        ):
            self._ratio_limit_reported = True
            self.add_issue(
                "ARCHIVE_COMPRESSION_RATIO",
                message=(
                    "Archive member has a compression ratio above the configured limit "
                    f"of {self.limits.max_compression_ratio:g}."
                ),
                entry_path=entry_path,
            )


def archive_magic(data: bytes) -> tuple[str | None, str | None]:
    if data.startswith(b"\x1f\x8b"):
        return "gzip", "gzip"
    if (
        data.startswith(b"PK\x03\x04")
        or data.startswith(b"PK\x05\x06")
        or data.startswith(b"PK\x07\x08")
    ):
        return "zip", "zip"
    if data.startswith(b"BZh"):
        return "bzip2", "bzip2"
    if data.startswith(b"\xfd7zXZ\x00"):
        return "xz", "xz"
    if len(data) >= _TAR_OFFSET + 5 and data[_TAR_OFFSET : _TAR_OFFSET + 5] == b"ustar":
        return "tar", "tar"
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "unsupported", "7z"
    if data.startswith(b"Rar!\x1a\x07"):
        return "unsupported", "rar"
    return None, None


def _zip_entry_upper_bound(handle: Any) -> int | None:
    """Return a bounded upper bound on ZIP entries from end-of-central-directory data.

    This guard rejects archives that already declare more entries than the configured
    limit before ``zipfile.ZipFile.infolist`` materializes every entry in memory.
    """
    handle.seek(0, io.SEEK_END)
    size = handle.tell()
    if size < 22:
        return None
    tail_len = min(size, 65_557)
    tail_start = size - tail_len
    handle.seek(tail_start)
    tail = handle.read(tail_len)
    index = tail.rfind(_ZIP_EOCD_SIG)
    if index < 0 or index + 22 > len(tail):
        return None
    eocd = tail[index : index + 22]
    total_entries = int.from_bytes(eocd[10:12], "little")
    central_size = int.from_bytes(eocd[12:16], "little")
    if total_entries == 0xFFFF or central_size == 0xFFFFFFFF:
        locator_offset = tail_start + index - 20
        if locator_offset >= 0:
            handle.seek(locator_offset)
            locator = handle.read(20)
            if len(locator) == 20 and locator[:4] == _ZIP64_LOCATOR_SIG:
                zip64_offset = int.from_bytes(locator[8:16], "little")
                if 0 <= zip64_offset <= size - 56:
                    handle.seek(zip64_offset)
                    record = handle.read(56)
                    if len(record) == 56 and record[:4] == _ZIP64_EOCD_SIG:
                        total_entries = int.from_bytes(record[32:40], "little")
                        central_size = int.from_bytes(record[40:48], "little")
    central_bound = central_size // _ZIP_MIN_CENTRAL_DIRECTORY_ENTRY
    return max(total_entries, central_bound)


def _zip_declared_entry_count(source: Path | io.BytesIO) -> int | None:
    try:
        if isinstance(source, Path):
            with source.open("rb") as handle:
                return _zip_entry_upper_bound(handle)
        source.seek(0)
        return _zip_entry_upper_bound(source)
    except OSError:
        return None


def _validate_entry_path(
    budget: _Budget, raw_name: str, prefix: str, depth: int
) -> tuple[str, list[str]]:
    issues: list[str] = []
    name = raw_name.replace("\x00", "")
    display_name = name[:512]
    entry_path = f"{prefix}{display_name}" if prefix else display_name
    if _DRIVE_RE.match(name) or name.startswith("/") or name.startswith("\\"):
        budget.add_issue(
            "ARCHIVE_ABSOLUTE_PATH",
            message="Archive entry uses an absolute path.",
            entry_path=entry_path,
        )
        issues.append("ARCHIVE_ABSOLUTE_PATH")
    normalized_separators = name.replace("\\", "/")
    parts = normalized_separators.split("/")
    if any(part == ".." for part in parts):
        budget.add_issue(
            "ARCHIVE_PATH_TRAVERSAL",
            message="Archive entry path contains a '..' traversal segment.",
            entry_path=entry_path,
        )
        issues.append("ARCHIVE_PATH_TRAVERSAL")
    if "\x00" in raw_name or any(ord(character) < 32 for character in raw_name):
        budget.add_issue(
            "ARCHIVE_UNSAFE_PATH",
            message="Archive entry name contains NUL or control characters.",
            severity=Severity.MEDIUM,
            entry_path=entry_path,
        )
        issues.append("ARCHIVE_UNSAFE_PATH")
    normalized = "/".join(part for part in parts if part not in ("", "."))
    if not normalized and not name.endswith("/"):
        budget.add_issue(
            "ARCHIVE_UNSAFE_PATH",
            message="Archive entry name is empty after normalization.",
            severity=Severity.MEDIUM,
            entry_path=entry_path,
        )
        issues.append("ARCHIVE_UNSAFE_PATH")
    full_path = f"{prefix}{normalized}" if prefix else normalized
    budget.max_depth = max(budget.max_depth, depth)
    return full_path or entry_path, issues


def _record_entry(
    budget: _Budget,
    *,
    path: str,
    kind: str,
    size: int | None,
    compressed_size: int | None,
    depth: int,
    issues: list[str],
) -> None:
    budget.total_entries += 1
    if len(budget.entries) < 1_000:
        budget.entries.append(
            ArchiveEntry(
                path=path[:1024],
                kind=kind,
                size_bytes=size,
                compressed_size_bytes=compressed_size,
                depth=depth,
                issues=sorted(set(issues)),
            )
        )


def _decompress_bounded(
    source: Path | io.BytesIO,
    kind: str,
    max_bytes: int,
) -> tuple[bytes, str | None, str | None]:
    """Decompress at most max_bytes+1. Returns (data, error_kind, message)."""
    raw: Any
    try:
        if isinstance(source, Path):
            raw = source.open("rb")
        else:
            source.seek(0)
            raw = source
        opener = {"gzip": gzip.GzipFile, "bzip2": bz2.BZ2File, "xz": lzma.LZMAFile}[kind]
        stream = opener(fileobj=raw) if kind == "gzip" else opener(raw)
        collected = bytearray()
        try:
            while len(collected) <= max_bytes:
                chunk = stream.read(min(_CHUNK, max_bytes + 1 - len(collected)))
                if not chunk:
                    break
                collected.extend(chunk)
        finally:
            with contextlib.suppress(Exception):
                stream.close()
            if isinstance(source, Path):
                raw.close()
        if len(collected) > max_bytes:
            return bytes(collected[: max_bytes + 1]), "limit", None
        return bytes(collected), None, None
    except EOFError as exc:
        message = str(exc)
        error_kind = "truncated" if "ended before" in message.lower() else "corrupt"
        return b"", error_kind, message
    except (OSError, zlib.error, lzma.LZMAError) as exc:
        message = str(exc)
        error_kind = "truncated" if "ended before" in message.lower() else "corrupt"
        return b"", error_kind, message


def _compression_issue(budget: _Budget, error_kind: str, entry_path: str | None) -> None:
    if error_kind == "truncated":
        budget.add_issue(
            "COMPRESSION_TRUNCATED",
            message="Compressed archive stream is truncated.",
            category=FindingCategory.INTEGRITY,
            entry_path=entry_path,
        )
    else:
        budget.add_issue(
            "COMPRESSION_CORRUPT",
            message="Compressed archive stream failed integrity checks.",
            category=FindingCategory.INTEGRITY,
            entry_path=entry_path,
        )


def _inspect_zip_source(
    source: Path | io.BytesIO,
    *,
    depth: int,
    prefix: str,
    budget: _Budget,
) -> None:
    if depth > budget.limits.max_depth:
        budget.add_issue(
            "ARCHIVE_TOO_DEEP",
            message=(f"Archive nesting exceeds the configured limit of {budget.limits.max_depth}."),
            entry_path=prefix.rstrip("!") or None,
        )
        return
    declared_entries = _zip_declared_entry_count(source)
    if (
        declared_entries is not None
        and budget.total_entries + declared_entries > budget.limits.max_entries
    ):
        if not budget._entry_limit_reported:
            budget._entry_limit_reported = True
            budget.add_issue(
                "ARCHIVE_TOO_MANY_ENTRIES",
                message=(
                    "Archive entry count exceeds the configured limit of "
                    f"{budget.limits.max_entries}."
                ),
            )
        return
    try:
        with zipfile.ZipFile(source, "r") as archive:
            infos = archive.infolist()
            if budget.total_entries + len(infos) > budget.limits.max_entries:
                if not budget._entry_limit_reported:
                    budget._entry_limit_reported = True
                    budget.add_issue(
                        "ARCHIVE_TOO_MANY_ENTRIES",
                        message=(
                            "Archive entry count exceeds the configured limit of "
                            f"{budget.limits.max_entries}."
                        ),
                    )
                remaining = max(0, budget.limits.max_entries - budget.total_entries)
                infos = infos[:remaining]
            seen_names: set[str] = set()
            for info in infos:
                entry_path, path_issues = _validate_entry_path(budget, info.filename, prefix, depth)
                mode = info.external_attr >> 16
                kind = "dir" if info.is_dir() else "file"
                if stat.S_ISLNK(mode):
                    kind = "symlink"
                    budget.add_issue(
                        "ARCHIVE_SYMLINK",
                        message="ZIP archive contains a symbolic link entry.",
                        entry_path=entry_path,
                    )
                    path_issues.append("ARCHIVE_SYMLINK")
                elif mode and not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                    kind = "special"
                    budget.add_issue(
                        "ARCHIVE_SPECIAL_FILE",
                        message="ZIP archive contains a special file entry.",
                        entry_path=entry_path,
                    )
                    path_issues.append("ARCHIVE_SPECIAL_FILE")
                if info.flag_bits & 0x1:
                    budget.add_issue(
                        "ARCHIVE_ENCRYPTED",
                        message="Encrypted archive entry cannot be inspected.",
                        severity=Severity.MEDIUM,
                        status=ResultState.NEEDS_REVIEW,
                        entry_path=entry_path,
                    )
                    path_issues.append("ARCHIVE_ENCRYPTED")
                if entry_path in seen_names:
                    budget.add_issue(
                        "ARCHIVE_DUPLICATE_ENTRY",
                        message="Archive contains duplicate normalized entry paths.",
                        severity=Severity.MEDIUM,
                        entry_path=entry_path,
                    )
                    path_issues.append("ARCHIVE_DUPLICATE_ENTRY")
                seen_names.add(entry_path)
                size = max(0, int(info.file_size))
                compressed_size = max(0, int(info.compress_size))
                if size > budget.limits.max_entry_bytes:
                    budget.add_issue(
                        "ARCHIVE_ENTRY_TOO_LARGE",
                        message=(
                            "Archive entry declared size exceeds the configured per-entry limit "
                            f"of {budget.limits.max_entry_bytes} bytes."
                        ),
                        entry_path=entry_path,
                    )
                    path_issues.append("ARCHIVE_ENTRY_TOO_LARGE")
                if kind != "dir" and size > 0:
                    ratio = float("inf") if compressed_size == 0 else size / compressed_size
                    budget.observe_ratio(ratio, entry_path=entry_path)
                    if ratio > budget.limits.max_compression_ratio:
                        path_issues.append("ARCHIVE_COMPRESSION_RATIO")
                if not budget.add_expanded(size if kind != "dir" else 0, entry_path=entry_path):
                    path_issues.append("ARCHIVE_EXPANDED_SIZE_LIMIT")
                _record_entry(
                    budget,
                    path=entry_path,
                    kind=kind,
                    size=size,
                    compressed_size=compressed_size,
                    depth=depth,
                    issues=path_issues,
                )
                if (
                    kind == "file"
                    and size <= budget.limits.max_entry_bytes
                    and not (info.flag_bits & 0x1)
                    and not budget._expanded_limit_reported
                ):
                    read_limit = min(budget.limits.max_entry_bytes, 2 * 1024 * 1024)
                    try:
                        with archive.open(info, "r") as handle:
                            payload = handle.read(read_limit + 1)
                    except (OSError, RuntimeError, zipfile.BadZipFile, zlib.error):
                        budget.add_issue(
                            "ARCHIVE_MALFORMED",
                            message="ZIP archive entry could not be read for bounded inspection.",
                            category=FindingCategory.INTEGRITY,
                            entry_path=entry_path,
                        )
                        continue
                    if len(payload) > read_limit:
                        budget.add_issue(
                            "ARCHIVE_ENTRY_TOO_LARGE",
                            message="ZIP archive entry expanded beyond the bounded read size.",
                            entry_path=entry_path,
                        )
                        continue
                    nested_kind, _nested_name = archive_magic(payload)
                    if nested_kind is not None:
                        if nested_kind == "unsupported":
                            budget.add_issue(
                                "ARCHIVE_UNSUPPORTED",
                                message="Nested archive format is not supported for inspection.",
                                severity=Severity.MEDIUM,
                                status=ResultState.NEEDS_REVIEW,
                                entry_path=entry_path,
                            )
                        else:
                            _inspect_bytes(
                                payload,
                                depth=depth + 1,
                                prefix=f"{entry_path}!",
                                budget=budget,
                            )
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, ValueError) as exc:
        budget.add_issue(
            "ARCHIVE_MALFORMED",
            message="ZIP archive is malformed and could not be inspected.",
            category=FindingCategory.INTEGRITY,
            entry_path=prefix.rstrip("!") or None,
        )
        _ = exc


def _inspect_tar_source(
    source: Path | io.BytesIO,
    *,
    depth: int,
    prefix: str,
    budget: _Budget,
) -> None:
    if depth > budget.limits.max_depth:
        budget.add_issue(
            "ARCHIVE_TOO_DEEP",
            message=(f"Archive nesting exceeds the configured limit of {budget.limits.max_depth}."),
            entry_path=prefix.rstrip("!") or None,
        )
        return
    try:
        with (
            tarfile.open(source, mode="r:")
            if isinstance(source, Path)
            else tarfile.open(fileobj=source, mode="r:")
        ) as archive:
            seen_names: set[str] = set()
            for member in archive:
                if budget.total_entries >= budget.limits.max_entries:
                    if not budget._entry_limit_reported:
                        budget._entry_limit_reported = True
                        budget.add_issue(
                            "ARCHIVE_TOO_MANY_ENTRIES",
                            message=(
                                "Archive entry count exceeds the configured limit of "
                                f"{budget.limits.max_entries}."
                            ),
                        )
                    break
                entry_path, path_issues = _validate_entry_path(budget, member.name, prefix, depth)
                kind = "file"
                if member.isdir():
                    kind = "dir"
                elif member.issym():
                    kind = "symlink"
                    budget.add_issue(
                        "ARCHIVE_SYMLINK",
                        message="TAR archive contains a symbolic link entry.",
                        entry_path=entry_path,
                    )
                    path_issues.append("ARCHIVE_SYMLINK")
                elif member.islnk():
                    kind = "hardlink"
                    budget.add_issue(
                        "ARCHIVE_HARDLINK",
                        message="TAR archive contains a hard link entry.",
                        entry_path=entry_path,
                    )
                    path_issues.append("ARCHIVE_HARDLINK")
                elif member.ischr() or member.isblk() or member.isfifo() or member.isdev():
                    kind = "special"
                    budget.add_issue(
                        "ARCHIVE_SPECIAL_FILE",
                        message="TAR archive contains a device or special file entry.",
                        entry_path=entry_path,
                    )
                    path_issues.append("ARCHIVE_SPECIAL_FILE")
                if entry_path in seen_names:
                    budget.add_issue(
                        "ARCHIVE_DUPLICATE_ENTRY",
                        message="Archive contains duplicate normalized entry paths.",
                        severity=Severity.MEDIUM,
                        entry_path=entry_path,
                    )
                    path_issues.append("ARCHIVE_DUPLICATE_ENTRY")
                seen_names.add(entry_path)
                size = max(0, int(member.size))
                if size > budget.limits.max_entry_bytes:
                    budget.add_issue(
                        "ARCHIVE_ENTRY_TOO_LARGE",
                        message=(
                            "Archive entry declared size exceeds the configured per-entry limit "
                            f"of {budget.limits.max_entry_bytes} bytes."
                        ),
                        entry_path=entry_path,
                    )
                    path_issues.append("ARCHIVE_ENTRY_TOO_LARGE")
                if not budget.add_expanded(size if kind == "file" else 0, entry_path=entry_path):
                    path_issues.append("ARCHIVE_EXPANDED_SIZE_LIMIT")
                _record_entry(
                    budget,
                    path=entry_path,
                    kind=kind,
                    size=size,
                    compressed_size=None,
                    depth=depth,
                    issues=path_issues,
                )
                if (
                    kind == "file"
                    and size <= budget.limits.max_entry_bytes
                    and not budget._expanded_limit_reported
                ):
                    handle = archive.extractfile(member)
                    if handle is None:
                        continue
                    try:
                        read_limit = min(budget.limits.max_entry_bytes, 2 * 1024 * 1024)
                        payload = handle.read(read_limit + 1)
                    finally:
                        handle.close()
                    if len(payload) > read_limit:
                        budget.add_issue(
                            "ARCHIVE_ENTRY_TOO_LARGE",
                            message="TAR archive entry expanded beyond the bounded read size.",
                            entry_path=entry_path,
                        )
                        continue
                    nested_kind, _nested_name = archive_magic(payload)
                    if nested_kind is not None:
                        if nested_kind == "unsupported":
                            budget.add_issue(
                                "ARCHIVE_UNSUPPORTED",
                                message="Nested archive format is not supported for inspection.",
                                severity=Severity.MEDIUM,
                                status=ResultState.NEEDS_REVIEW,
                                entry_path=entry_path,
                            )
                        else:
                            _inspect_bytes(
                                payload,
                                depth=depth + 1,
                                prefix=f"{entry_path}!",
                                budget=budget,
                            )
    except (tarfile.TarError, OSError, EOFError, ValueError):
        budget.add_issue(
            "ARCHIVE_MALFORMED",
            message="TAR archive is malformed and could not be inspected.",
            category=FindingCategory.INTEGRITY,
            entry_path=prefix.rstrip("!") or None,
        )


def _inspect_compressed_source(
    source: Path | io.BytesIO,
    *,
    kind: str,
    depth: int,
    prefix: str,
    budget: _Budget,
    compressed_size: int,
) -> None:
    remaining = budget.limits.max_expanded_bytes - budget.total_expanded
    cap = max(1, min(budget.limits.max_expanded_bytes, remaining + 1))
    data, error_kind, _message = _decompress_bounded(source, kind, cap)
    if error_kind in ("corrupt", "truncated"):
        _compression_issue(budget, error_kind, prefix.rstrip("!") or None)
        return
    if error_kind == "limit":
        budget.add_issue(
            "ARCHIVE_EXPANDED_SIZE_LIMIT",
            message=(
                "Compressed archive expands beyond the configured limit of "
                f"{budget.limits.max_expanded_bytes} bytes."
            ),
            entry_path=prefix.rstrip("!") or None,
        )
        if compressed_size > 0:
            budget.observe_ratio(len(data) / compressed_size, entry_path=prefix.rstrip("!") or None)
        return
    if compressed_size > 0:
        budget.observe_ratio(len(data) / compressed_size, entry_path=prefix.rstrip("!") or None)
    nested_kind, nested_name = archive_magic(data)
    if nested_kind is not None:
        if nested_kind == "unsupported":
            budget.add_issue(
                "ARCHIVE_UNSUPPORTED",
                message=f"Nested {nested_name} archive format is not supported for inspection.",
                severity=Severity.MEDIUM,
                status=ResultState.NEEDS_REVIEW,
                entry_path=prefix.rstrip("!") or None,
            )
            return
        _inspect_bytes(
            data,
            depth=depth + 1,
            prefix=prefix,
            budget=budget,
            compressed_size=None,
        )
        return
    entry_path, path_issues = _validate_entry_path(budget, f"{prefix}<{kind}-payload>", "", depth)
    if not budget.add_expanded(len(data), entry_path=entry_path):
        path_issues.append("ARCHIVE_EXPANDED_SIZE_LIMIT")
    _record_entry(
        budget,
        path=entry_path,
        kind=f"{kind}-payload",
        size=len(data),
        compressed_size=compressed_size,
        depth=depth,
        issues=path_issues,
    )


def _inspect_bytes(
    data: bytes,
    *,
    depth: int,
    prefix: str,
    budget: _Budget,
    compressed_size: int | None = None,
) -> None:
    if depth > budget.limits.max_depth:
        budget.add_issue(
            "ARCHIVE_TOO_DEEP",
            message=(f"Archive nesting exceeds the configured limit of {budget.limits.max_depth}."),
            entry_path=prefix.rstrip("!") or None,
        )
        return
    kind, _name = archive_magic(data)
    if kind is None:
        return
    if kind == "unsupported":
        budget.add_issue(
            "ARCHIVE_UNSUPPORTED",
            message="Nested archive format is not supported for inspection.",
            severity=Severity.MEDIUM,
            status=ResultState.NEEDS_REVIEW,
            entry_path=prefix.rstrip("!") or None,
        )
        return
    if kind == "zip":
        _inspect_zip_source(io.BytesIO(data), depth=depth, prefix=prefix, budget=budget)
    elif kind == "tar":
        _inspect_tar_source(io.BytesIO(data), depth=depth, prefix=prefix, budget=budget)
    elif kind in ("gzip", "bzip2", "xz"):
        _inspect_compressed_source(
            io.BytesIO(data),
            kind=kind,
            depth=depth,
            prefix=prefix,
            budget=budget,
            compressed_size=compressed_size if compressed_size is not None else len(data),
        )


def inspect_archive(
    path: Path,
    *,
    settings: Settings,
    kind_hint: str | None = None,
) -> ArchiveInspectionResult:
    """Inspect an archive or compression wrapper without extracting or executing it."""
    file_path = Path(path)
    budget = _Budget(limits=ArchiveLimits.from_settings(settings))
    head = file_path.open("rb").read(1024)
    kind, nested_name = archive_magic(head)
    archive_kind = kind_hint or kind or "unknown"
    if kind == "unsupported":
        budget.add_issue(
            "ARCHIVE_UNSUPPORTED",
            message=f"Archive format {nested_name or 'unknown'} is not supported for inspection.",
            severity=Severity.MEDIUM,
            status=ResultState.NEEDS_REVIEW,
        )
    elif kind == "zip":
        _inspect_zip_source(file_path, depth=1, prefix="", budget=budget)
    elif kind == "tar":
        archive_kind = "tar"
        _inspect_tar_source(file_path, depth=1, prefix="", budget=budget)
    elif kind in ("gzip", "bzip2", "xz"):
        archive_kind = kind_hint or kind
        compressed_size = file_path.stat().st_size
        _inspect_compressed_source(
            file_path,
            kind=kind,
            depth=1,
            prefix="",
            budget=budget,
            compressed_size=compressed_size,
        )
    else:
        budget.add_issue(
            "ARCHIVE_UNSUPPORTED",
            message="Archive format could not be recognized for bounded inspection.",
            severity=Severity.MEDIUM,
            status=ResultState.NEEDS_REVIEW,
        )
    if any(issue.status == ResultState.FAIL for issue in budget.issues):
        status = ResultState.FAIL
    elif any(issue.status == ResultState.NEEDS_REVIEW for issue in budget.issues):
        status = ResultState.NEEDS_REVIEW
    else:
        status = ResultState.PASS
    return ArchiveInspectionResult(
        is_archive=True,
        archive_kind=archive_kind,
        status=status,
        entries_total=budget.total_entries,
        entries_inspected=len(budget.entries),
        total_uncompressed_bytes=budget.total_expanded,
        max_depth=budget.max_depth,
        max_compression_ratio=round(budget.max_ratio, 4),
        bounded=True,
        entries=budget.entries,
        issues=budget.issues,
        limitations=[
            "Archive inspection lists and probes entries without extracting them to disk "
            "or executing archived content.",
            "Encrypted, unsupported, or deeply nested content may hide additional entries.",
            "Compression and size limits are configurable and can reject legitimate "
            "large archives.",
        ],
    )

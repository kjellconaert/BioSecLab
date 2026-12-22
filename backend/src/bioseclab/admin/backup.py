"""Consistent SQLite snapshot plus data-directory backup and safe restore.

Backups are self-describing gzip-compressed tar archives with a SHA-256 manifest.
Restore validates every member, path, size, and digest before writing, uses a
staging directory, and refuses to overwrite a non-empty target directory.

Scope: the SQLite database (consistent snapshot), artifact store, report bundles,
local trust roots, kill-switch state, and other durable files under the data
directory. Signing keys, policy directories, plugin manifests, and environment
files outside the data directory are administrator-managed and must be backed up
separately.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sqlite3
import tarfile
import tempfile
import uuid
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

from sqlalchemy.engine import make_url

from bioseclab import __version__
from bioseclab.config import Settings
from bioseclab.errors import BioSecLabError

BACKUP_FORMAT = "bioseclab-backup"
BACKUP_SCHEMA_VERSION = "1.0"
_MANIFEST_NAME = "manifest.json"
_DATABASE_MEMBER = "database/bioseclab.sqlite3"
_DATA_PREFIX = "data/"
_MAX_MEMBERS = 200_000
_MAX_TOTAL_BYTES = 64 * 1024 * 1024 * 1024
_MAX_MANIFEST_BYTES = 16 * 1024 * 1024
_EXCLUDED_TOP_LEVEL_DIRS = {
    "gate-workspaces",
    "chaos-workspaces",
    "execution-workspaces",
}
_EXCLUDED_SUFFIXES = ("-wal", "-shm", "-journal")
_CHUNK = 1024 * 1024


class BackupError(BioSecLabError):
    """Raised when a backup or restore operation cannot continue safely."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message, code=code)


@dataclass(frozen=True)
class BackupSummary:
    archive_path: str
    created_at: str
    bioseclab_version: str
    database_sha256: str
    file_count: int
    total_bytes: int

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RestoreSummary:
    target_data_dir: str
    database_path: str
    created_at: str
    bioseclab_version: str
    file_count: int
    total_bytes: int

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _sqlite_path(settings: Settings) -> Path:
    url = make_url(settings.database_url)
    if url.get_backend_name() != "sqlite":
        raise BackupError(
            "BACKUP_UNSUPPORTED_DATABASE",
            "Backup and restore support the SQLite local deployment only.",
        )
    if not url.database or url.database == ":memory:":
        raise BackupError(
            "BACKUP_UNSUPPORTED_DATABASE",
            "Backup requires a file-backed SQLite database URL.",
        )
    return Path(url.database)


def _sha256_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _should_skip(relative: PurePosixPath, database_path: Path, data_dir: Path) -> bool:
    parts = relative.parts
    if not parts:
        return True
    if parts[0] in _EXCLUDED_TOP_LEVEL_DIRS:
        return True
    if parts[0] == "artifact-store" and len(parts) > 1 and parts[1] == "working":
        return True
    if "artifact-store" in parts and ".incoming" in parts:
        return True
    name = parts[-1]
    if name.endswith(_EXCLUDED_SUFFIXES) or name.startswith("bioseclab-restore-"):
        return True
    candidate = data_dir.joinpath(*parts)
    try:
        if candidate.resolve() == database_path.resolve():
            return True
    except OSError:
        return False
    return False


def _collect_data_files(data_dir: Path, database_path: Path) -> list[tuple[str, Path]]:
    entries: list[tuple[str, Path]] = []
    if not data_dir.exists():
        return entries
    if data_dir.is_symlink() or not data_dir.is_dir():
        raise BackupError(
            "BACKUP_DATA_DIR_INVALID",
            "Configured data directory must be a real directory (not a symlink).",
        )
    for dirpath, dirnames, filenames in os.walk(data_dir, followlinks=False):
        current = Path(dirpath)
        relative_dir = current.relative_to(data_dir)
        kept_dirs: list[str] = []
        for name in sorted(dirnames):
            child = current / name
            relative = PurePosixPath(relative_dir.as_posix(), name)
            if child.is_symlink():
                raise BackupError(
                    "BACKUP_SYMLINK_FOUND",
                    f"Refusing to back up symlinked directory: {relative}.",
                )
            if not _should_skip(relative, database_path, data_dir):
                kept_dirs.append(name)
        dirnames[:] = kept_dirs
        for name in sorted(filenames):
            child = current / name
            relative = PurePosixPath(relative_dir.as_posix(), name)
            if _should_skip(relative, database_path, data_dir):
                continue
            if child.is_symlink():
                raise BackupError(
                    "BACKUP_SYMLINK_FOUND",
                    f"Refusing to back up symlinked file: {relative}.",
                )
            if not child.is_file():
                raise BackupError(
                    "BACKUP_UNSUPPORTED_ENTRY",
                    f"Refusing to back up non-regular file: {relative}.",
                )
            if relative_dir == Path("."):
                entries.append((f"{_DATA_PREFIX}{name}", child))
            else:
                entries.append((f"{_DATA_PREFIX}{relative.as_posix()}", child))
    return entries


def _snapshot_sqlite(database_path: Path, destination: Path) -> None:
    if not database_path.is_file():
        raise BackupError(
            "BACKUP_DATABASE_MISSING",
            "Database file does not exist. Run `bioseclab db upgrade` first.",
        )
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    source = sqlite3.connect(database_path.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        target = sqlite3.connect(str(destination))
        try:
            source.backup(target)
            target.execute("PRAGMA journal_mode=DELETE")
        finally:
            target.close()
    except sqlite3.Error as exc:
        raise BackupError("BACKUP_DATABASE_FAILED", f"SQLite backup failed: {exc}") from exc
    finally:
        source.close()
    os.chmod(destination, 0o600)


def create_backup(settings: Settings, output_path: Path) -> BackupSummary:
    """Create a consistent local backup archive."""
    database_path = _sqlite_path(settings)
    output = Path(output_path).expanduser().resolve()
    if output.exists():
        raise BackupError(
            "BACKUP_OUTPUT_EXISTS", "Backup output path already exists; choose a new path."
        )
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    data_dir = settings.data_dir
    created_at = datetime.now(UTC).isoformat()
    with tempfile.TemporaryDirectory(prefix="bioseclab-backup-", dir=output.parent) as raw:
        staging = Path(raw)
        database_snapshot = staging / "bioseclab.sqlite3"
        _snapshot_sqlite(database_path, database_snapshot)
        entries: list[tuple[str, Path]] = [(_DATABASE_MEMBER, database_snapshot)]
        entries.extend(_collect_data_files(data_dir, database_path))
        manifest_entries: list[dict[str, Any]] = []
        for member, source in entries:
            sha256, size = _sha256_file(source)
            manifest_entries.append({"path": member, "sha256": sha256, "size_bytes": size})
        manifest = {
            "format": BACKUP_FORMAT,
            "schema_version": BACKUP_SCHEMA_VERSION,
            "bioseclab_version": __version__,
            "created_at": created_at,
            "entries": manifest_entries,
        }
        manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
        partial = output.with_name(output.name + f".partial-{uuid.uuid4().hex}")
        try:
            with tarfile.open(partial, "w:gz") as archive:
                info = tarfile.TarInfo(_MANIFEST_NAME)
                info.size = len(manifest_bytes)
                info.mode = 0o600
                info.mtime = 0
                archive.addfile(info, io.BytesIO(manifest_bytes))
                for member, source in entries:
                    info = archive.gettarinfo(str(source), arcname=member)
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    info.mode = 0o600
                    info.mtime = 0
                    with source.open("rb") as handle:
                        archive.addfile(info, handle)
            os.chmod(partial, 0o600)
            os.replace(partial, output)
        finally:
            if partial.exists():
                partial.unlink()
    database_sha256 = next(
        entry["sha256"] for entry in manifest_entries if entry["path"] == _DATABASE_MEMBER
    )
    total_bytes = sum(entry["size_bytes"] for entry in manifest_entries)
    return BackupSummary(
        archive_path=str(output),
        created_at=created_at,
        bioseclab_version=__version__,
        database_sha256=database_sha256,
        file_count=len(manifest_entries),
        total_bytes=total_bytes,
    )


def _safe_member_path(name: str) -> PurePosixPath:
    if not name or "\\" in name or "\x00" in name:
        raise BackupError("RESTORE_UNSAFE_PATH", "Archive contains an unsafe member path.")
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or path.parts[0] == "":
        raise BackupError("RESTORE_UNSAFE_PATH", "Archive contains a path traversal member.")
    if name != path.as_posix():
        raise BackupError("RESTORE_UNSAFE_PATH", "Archive contains a non-canonical path.")
    return path


def _parse_manifest(raw: bytes) -> dict[str, Any]:
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupError("RESTORE_MANIFEST_INVALID", "Backup manifest is not valid JSON.") from exc
    if not isinstance(manifest, dict) or manifest.get("format") != BACKUP_FORMAT:
        raise BackupError("RESTORE_MANIFEST_INVALID", "Archive is not a BioSecLab backup.")
    if manifest.get("schema_version") != BACKUP_SCHEMA_VERSION:
        raise BackupError("RESTORE_MANIFEST_INVALID", "Unsupported backup schema version.")
    entries = manifest.get("entries")
    if not isinstance(entries, list) or not entries:
        raise BackupError("RESTORE_MANIFEST_INVALID", "Backup manifest has no entries.")
    return manifest


def restore_backup(archive_path: Path, target_data_dir: Path) -> RestoreSummary:
    """Verify and restore a backup into a new or empty data directory."""
    archive_file = Path(archive_path).expanduser().resolve()
    if not archive_file.is_file():
        raise BackupError("RESTORE_ARCHIVE_MISSING", "Backup archive does not exist.")
    target = Path(target_data_dir).expanduser().absolute()
    if target.exists():
        if target.is_symlink() or not target.is_dir():
            raise BackupError(
                "RESTORE_TARGET_INVALID", "Restore target must be a real directory path."
            )
        if any(target.iterdir()):
            raise BackupError(
                "RESTORE_TARGET_NOT_EMPTY",
                "Restore target directory is not empty; choose a new directory.",
            )
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    staging = target.parent / f".bioseclab-restore-{uuid.uuid4().hex}"
    staging.mkdir(mode=0o700)
    file_count = 0
    total_bytes = 0
    created_at = ""
    backup_version = ""
    try:
        with tarfile.open(archive_file, "r:gz") as archive:
            members = archive.getmembers()
            if len(members) > _MAX_MEMBERS:
                raise BackupError(
                    "RESTORE_LIMIT_EXCEEDED", "Backup archive contains too many members."
                )
            seen: set[str] = set()
            manifest: dict[str, Any] | None = None
            manifest_entries: dict[str, dict[str, Any]] = {}
            extracted: set[str] = set()
            staging_data = staging
            for member in members:
                relative = _safe_member_path(member.name)
                canonical = relative.as_posix()
                if canonical in seen:
                    raise BackupError(
                        "RESTORE_DUPLICATE_MEMBER",
                        "Backup archive contains duplicate member paths.",
                    )
                seen.add(canonical)
                if not member.isreg():
                    raise BackupError(
                        "RESTORE_UNSUPPORTED_MEMBER",
                        "Backup archive contains a non-regular file.",
                    )
                if member.size < 0 or member.size > _MAX_TOTAL_BYTES:
                    raise BackupError("RESTORE_LIMIT_EXCEEDED", "Backup member size is invalid.")
                stream = archive.extractfile(member)
                if stream is None:
                    raise BackupError("RESTORE_ARCHIVE_INVALID", "Backup member is unreadable.")
                if canonical == _MANIFEST_NAME:
                    manifest_bytes = stream.read(_MAX_MANIFEST_BYTES + 1)
                    if len(manifest_bytes) > _MAX_MANIFEST_BYTES:
                        raise BackupError(
                            "RESTORE_LIMIT_EXCEEDED", "Backup manifest exceeds size limit."
                        )
                    total_bytes += len(manifest_bytes)
                    manifest = _parse_manifest(manifest_bytes)
                    created_at = str(manifest.get("created_at", ""))
                    backup_version = str(manifest.get("bioseclab_version", ""))
                    for entry in manifest["entries"]:
                        if not isinstance(entry, dict):
                            raise BackupError(
                                "RESTORE_MANIFEST_INVALID",
                                "Backup manifest entry is invalid.",
                            )
                        entry_path = _safe_member_path(str(entry.get("path", ""))).as_posix()
                        if entry_path in manifest_entries or entry_path == _MANIFEST_NAME:
                            raise BackupError(
                                "RESTORE_MANIFEST_INVALID",
                                "Backup manifest contains duplicate entries.",
                            )
                        sha = entry.get("sha256")
                        size = entry.get("size_bytes")
                        if (
                            not isinstance(sha, str)
                            or len(sha) != 64
                            or any(ch not in "0123456789abcdef" for ch in sha)
                            or not isinstance(size, int)
                            or size < 0
                        ):
                            raise BackupError(
                                "RESTORE_MANIFEST_INVALID",
                                "Backup manifest entry has invalid digest or size.",
                            )
                        if entry_path == _DATABASE_MEMBER:
                            pass
                        elif entry_path == f"{_DATA_PREFIX}bioseclab.sqlite3":
                            raise BackupError(
                                "RESTORE_UNSAFE_PATH",
                                "Backup manifest lists a reserved database path.",
                            )
                        elif not entry_path.startswith(_DATA_PREFIX):
                            raise BackupError(
                                "RESTORE_UNSAFE_PATH",
                                "Backup manifest lists an unsupported path.",
                            )
                        manifest_entries[entry_path] = entry
                    continue
                if manifest is None:
                    raise BackupError("RESTORE_MANIFEST_MISSING", "Backup manifest must be first.")
                if canonical not in manifest_entries:
                    raise BackupError(
                        "RESTORE_UNLISTED_MEMBER",
                        "Backup archive contains a file not listed in the manifest.",
                    )
                expected = manifest_entries[canonical]
                if member.size != expected["size_bytes"]:
                    raise BackupError(
                        "RESTORE_DIGEST_MISMATCH",
                        f"Backup member failed size verification: {canonical}.",
                    )
                if canonical == _DATABASE_MEMBER:
                    destination = staging / "bioseclab.sqlite3"
                else:
                    destination = staging_data.joinpath(*relative.parts[1:])
                destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                digest = hashlib.sha256()
                written = 0
                with destination.open("wb") as handle:
                    while True:
                        chunk = stream.read(_CHUNK)
                        if not chunk:
                            break
                        written += len(chunk)
                        total_bytes += len(chunk)
                        if written > expected["size_bytes"] or total_bytes > _MAX_TOTAL_BYTES:
                            raise BackupError(
                                "RESTORE_LIMIT_EXCEEDED",
                                "Backup archive exceeds restore size limits.",
                            )
                        digest.update(chunk)
                        handle.write(chunk)
                os.chmod(destination, 0o600)
                if written != expected["size_bytes"] or digest.hexdigest() != expected["sha256"]:
                    raise BackupError(
                        "RESTORE_DIGEST_MISMATCH",
                        f"Backup member failed digest verification: {canonical}.",
                    )
                extracted.add(canonical)
                file_count += 1
            if manifest is None:
                raise BackupError("RESTORE_MANIFEST_MISSING", "Backup archive has no manifest.")
            missing = set(manifest_entries) - extracted
            if missing:
                raise BackupError(
                    "RESTORE_MEMBER_MISSING",
                    "Backup archive is missing files listed in the manifest.",
                )
            database_file = staging / "bioseclab.sqlite3"
            if not database_file.is_file():
                raise BackupError(
                    "RESTORE_DATABASE_MISSING", "Backup archive has no database snapshot."
                )
            connection = sqlite3.connect(str(database_file))
            try:
                row = connection.execute("PRAGMA integrity_check").fetchone()
            finally:
                connection.close()
            if row is None or row[0] != "ok":
                raise BackupError(
                    "RESTORE_DATABASE_INVALID", "Restored database failed integrity check."
                )
            os.chmod(staging, 0o700)
            if target.exists():
                target.rmdir()
            os.replace(staging, target)
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise BackupError(
            "RESTORE_ARCHIVE_INVALID", f"Backup archive is unreadable: {exc}"
        ) from exc
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
    return RestoreSummary(
        target_data_dir=str(target),
        database_path=str(target / "bioseclab.sqlite3"),
        created_at=created_at,
        bioseclab_version=backup_version,
        file_count=file_count,
        total_bytes=total_bytes,
    )

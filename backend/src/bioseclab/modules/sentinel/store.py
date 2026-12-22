"""Separate quarantine, working, approved, and export storage namespaces."""

from __future__ import annotations

import contextlib
import hashlib
import os
import shutil
import stat
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from bioseclab.core.fs import make_tree_removable
from bioseclab.domain import StorageNamespace, cas_storage_key
from bioseclab.modules.sentinel.errors import (
    ArtifactStoreError,
    IntakeSizeLimitError,
    IntakeSourceError,
)

_COPY_CHUNK = 1024 * 1024


@dataclass(frozen=True)
class StoredObject:
    namespace: StorageNamespace
    storage_key: str
    path: Path
    sha256: str
    size_bytes: int
    deduplicated: bool


class ArtifactStore:
    """Local content-addressed artifact store with separated storage namespaces."""

    def __init__(self, root: Path) -> None:
        self._root = Path(root).expanduser().resolve()
        self._root.mkdir(parents=True, exist_ok=True, mode=0o700)
        for namespace in StorageNamespace:
            directory = self._root / namespace.value
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)

    @property
    def root(self) -> Path:
        return self._root

    @property
    def quarantine_root(self) -> Path:
        return self._root / StorageNamespace.QUARANTINE.value

    @property
    def working_root(self) -> Path:
        return self._root / StorageNamespace.WORKING.value

    @property
    def approved_root(self) -> Path:
        return self._root / StorageNamespace.APPROVED.value

    @property
    def exports_root(self) -> Path:
        return self._root / StorageNamespace.EXPORTS.value

    def resolve(self, namespace: StorageNamespace, storage_key: str) -> Path:
        base = (self._root / namespace.value).resolve()
        if storage_key.startswith("/") or "\\" in storage_key:
            raise ArtifactStoreError("Storage key must be a safe relative path.")
        parts = storage_key.split("/")
        if any(part in ("", ".", "..") for part in parts):
            raise ArtifactStoreError("Storage key contains an unsafe path segment.")
        candidate = (base / Path(*parts)).resolve(strict=False)
        if not candidate.is_relative_to(base):
            raise ArtifactStoreError("Storage key escapes its storage namespace.")
        return candidate

    def quarantine_path(self, sha256: str) -> Path:
        return self.resolve(StorageNamespace.QUARANTINE, cas_storage_key(sha256))

    def approved_path(self, sha256: str) -> Path:
        return self.resolve(StorageNamespace.APPROVED, cas_storage_key(sha256))

    def export_directory(self, export_id: str) -> Path:
        if not export_id or any(ch in export_id for ch in "/\\") or export_id in (".", ".."):
            raise ArtifactStoreError("Export ID is not a safe directory name.")
        directory = self.resolve(StorageNamespace.EXPORTS, export_id)
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        return directory

    @staticmethod
    def compute_sha256(path: Path) -> str:
        """Compute the digest of a regular non-symlink file."""
        target = Path(path)
        target_stat = os.lstat(target)
        if not stat.S_ISREG(target_stat.st_mode):
            raise ArtifactStoreError("Artifact path must be a regular non-symlink file.")
        digest = hashlib.sha256()
        with target.open("rb") as handle:
            while True:
                chunk = handle.read(_COPY_CHUNK)
                if not chunk:
                    break
                digest.update(chunk)
        return digest.hexdigest()

    def verify_file(self, path: Path, expected_sha256: str) -> str:
        """Verify a stored file against an expected digest and return the actual digest."""
        try:
            actual = self.compute_sha256(path)
        except OSError as exc:
            raise ArtifactStoreError("Stored artifact file is missing or unreadable.") from exc
        if actual != expected_sha256:
            raise ArtifactStoreError("Stored artifact digest does not match the expected digest.")
        return actual

    def promote_to_approved(self, quarantine_storage_key: str, *, expected_sha256: str) -> Path:
        """Copy verified quarantine bytes into the approved namespace with read-only mode."""
        source = self.resolve(StorageNamespace.QUARANTINE, quarantine_storage_key)
        self.verify_file(source, expected_sha256)
        destination = self.approved_path(expected_sha256)
        destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if destination.exists():
            self.verify_file(destination, expected_sha256)
            return destination
        temporary: Path | None = None
        try:
            fd, raw_path = tempfile.mkstemp(prefix=".promote-", dir=destination.parent)
            temporary = Path(raw_path)
            digest = hashlib.sha256()
            with os.fdopen(fd, "wb") as dst, source.open("rb") as src:
                while True:
                    chunk = src.read(_COPY_CHUNK)
                    if not chunk:
                        break
                    digest.update(chunk)
                    dst.write(chunk)
                dst.flush()
                os.fsync(dst.fileno())
            if digest.hexdigest() != expected_sha256:
                raise ArtifactStoreError("Quarantined artifact digest changed before promotion.")
            os.chmod(temporary, 0o400)
            try:
                os.link(temporary, destination)
            except FileExistsError:
                self.verify_file(destination, expected_sha256)
            else:
                self._fsync_directory(destination.parent)
        finally:
            if temporary is not None:
                with contextlib.suppress(OSError):
                    temporary.unlink()
        return destination

    def write_export_file(self, export_id: str, relative_path: str, data: bytes) -> Path:
        """Write one export bundle file inside its export directory."""
        directory = self.export_directory(export_id)
        parts = relative_path.split("/")
        if (
            not relative_path
            or relative_path.startswith("/")
            or "\\" in relative_path
            or any(part in ("", ".", "..") for part in parts)
        ):
            raise ArtifactStoreError("Export file path must be a safe relative path.")
        destination = (directory / Path(*parts)).resolve(strict=False)
        if not destination.is_relative_to(directory.resolve()):
            raise ArtifactStoreError("Export file path escapes the export directory.")
        destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, raw_path = tempfile.mkstemp(prefix=".export-", dir=destination.parent)
        temporary = Path(raw_path)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary, 0o400)
            temporary.replace(destination)
        finally:
            temporary.unlink(missing_ok=True)
        return destination

    def copy_artifact_to_export(
        self,
        export_id: str,
        source_path: Path,
        relative_path: str,
        *,
        expected_sha256: str,
    ) -> Path:
        """Copy verified artifact bytes into an export bundle and return the written path."""
        self.verify_file(source_path, expected_sha256)
        directory = self.export_directory(export_id)
        parts = relative_path.split("/")
        if (
            not relative_path
            or relative_path.startswith("/")
            or "\\" in relative_path
            or any(part in ("", ".", "..") for part in parts)
        ):
            raise ArtifactStoreError("Export file path must be a safe relative path.")
        destination = (directory / Path(*parts)).resolve(strict=False)
        if not destination.is_relative_to(directory.resolve()):
            raise ArtifactStoreError("Export file path escapes the export directory.")
        destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, raw_path = tempfile.mkstemp(prefix=".export-", dir=destination.parent)
        temporary = Path(raw_path)
        digest = hashlib.sha256()
        try:
            with os.fdopen(fd, "wb") as dst, source_path.open("rb") as src:
                while True:
                    chunk = src.read(_COPY_CHUNK)
                    if not chunk:
                        break
                    digest.update(chunk)
                    dst.write(chunk)
                dst.flush()
                os.fsync(dst.fileno())
            if digest.hexdigest() != expected_sha256:
                raise ArtifactStoreError("Artifact digest changed while copying to export.")
            os.chmod(temporary, 0o400)
            temporary.replace(destination)
        finally:
            temporary.unlink(missing_ok=True)
        return destination

    def ingest(
        self,
        source_path: Path,
        *,
        max_bytes: int,
    ) -> StoredObject:
        """Copy a regular file into quarantine, enforcing a byte limit while hashing."""
        source = Path(source_path)
        # O_BINARY is required on Windows: without it os.open uses text mode,
        # which stops at a Ctrl-Z (0x1A) byte and rewrites CRLF pairs, corrupting
        # compressed and binary artifacts.
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        try:
            source_fd = os.open(source, flags)
        except OSError as exc:
            raise IntakeSourceError(
                "Source must be an existing regular, non-symlink file that can be read."
            ) from exc
        tmp_path: Path | None = None
        try:
            source_stat = os.fstat(source_fd)
            if not stat.S_ISREG(source_stat.st_mode):
                raise IntakeSourceError("Source must be a regular file.")
            if source_stat.st_size > max_bytes:
                raise IntakeSizeLimitError(
                    f"Source file exceeds the configured intake limit of {max_bytes} bytes."
                )
            tmp_dir = self.quarantine_root / ".incoming"
            tmp_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            tmp_fd, tmp_name = tempfile.mkstemp(prefix="intake-", dir=tmp_dir)
            tmp_path = Path(tmp_name)
            digest = hashlib.sha256()
            total = 0
            try:
                with os.fdopen(tmp_fd, "wb") as handle:
                    while True:
                        chunk = os.read(source_fd, _COPY_CHUNK)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > max_bytes:
                            raise IntakeSizeLimitError(
                                "Source file grew beyond the configured intake limit "
                                f"of {max_bytes} bytes."
                            )
                        digest.update(chunk)
                        handle.write(chunk)
                    handle.flush()
                    os.fsync(handle.fileno())
            except Exception:
                tmp_path.unlink(missing_ok=True)
                raise
        finally:
            os.close(source_fd)

        if tmp_path is None:  # pragma: no cover - defensive guard
            raise ArtifactStoreError("Intake temporary file was not created.")
        sha256 = digest.hexdigest()
        storage_key = cas_storage_key(sha256)
        destination = self.resolve(StorageNamespace.QUARANTINE, storage_key)
        os.chmod(tmp_path, 0o400)
        deduplicated = False
        try:
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            try:
                os.link(tmp_path, destination)
            except FileExistsError:
                deduplicated = True
                self._verify_existing(destination, sha256=sha256, size_bytes=total)
            else:
                self._fsync_directory(destination.parent)
        finally:
            with contextlib.suppress(OSError):
                tmp_path.unlink()
        return StoredObject(
            namespace=StorageNamespace.QUARANTINE,
            storage_key=storage_key,
            path=destination,
            sha256=sha256,
            size_bytes=total,
            deduplicated=deduplicated,
        )

    @contextlib.contextmanager
    def working_copy(
        self,
        quarantine_storage_key: str,
        *,
        expected_sha256: str | None = None,
        namespace: StorageNamespace = StorageNamespace.QUARANTINE,
    ) -> Iterator[Path]:
        """Yield a read-only disposable working copy and always clean it up."""
        source = self.resolve(namespace, quarantine_storage_key)
        self._verify_readable_source(source)
        work_dir = Path(tempfile.mkdtemp(prefix="analysis-", dir=self.working_root))
        os.chmod(work_dir, 0o700)
        copy_path = work_dir / "input"
        try:
            digest = hashlib.sha256()
            with source.open("rb") as src, copy_path.open("wb") as dst:
                while True:
                    chunk = src.read(_COPY_CHUNK)
                    if not chunk:
                        break
                    digest.update(chunk)
                    dst.write(chunk)
            if expected_sha256 is not None and digest.hexdigest() != expected_sha256:
                raise ArtifactStoreError("Quarantined artifact digest does not match its record.")
            os.chmod(copy_path, 0o400)
            yield copy_path
        finally:
            self._remove_tree(work_dir)

    def _verify_readable_source(self, source: Path) -> None:
        try:
            source_stat = os.lstat(source)
        except OSError as exc:
            raise ArtifactStoreError("Quarantined artifact is missing.") from exc
        if not stat.S_ISREG(source_stat.st_mode):
            raise ArtifactStoreError("Quarantined artifact must be a regular non-symlink file.")

    def _verify_existing(self, path: Path, *, sha256: str, size_bytes: int) -> None:
        self._verify_readable_source(path)
        existing_stat = os.lstat(path)
        if existing_stat.st_size != size_bytes:
            raise ArtifactStoreError("Stored quarantine object has an unexpected size.")
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(_COPY_CHUNK)
                if not chunk:
                    break
                digest.update(chunk)
        if digest.hexdigest() != sha256:
            raise ArtifactStoreError("Stored quarantine object has an unexpected digest.")

    def _remove_tree(self, directory: Path) -> None:
        try:
            if not directory.exists():
                return
            make_tree_removable(directory)
            shutil.rmtree(directory, ignore_errors=False)
        except OSError as exc:
            raise ArtifactStoreError("Could not clean up the disposable working copy.") from exc

    @staticmethod
    def _fsync_directory(directory: Path) -> None:
        with contextlib.suppress(OSError):
            fd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)

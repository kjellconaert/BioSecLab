"""LabRange catalogue loading and bounded fixture verification."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

from pydantic import ValidationError

from bioseclab.domain import utc_now
from bioseclab.modules.labrange.errors import LabRangeCatalogueError
from bioseclab.modules.labrange.models import (
    LabRangeCatalogue,
    LabRangeVerificationReport,
)

MANIFEST_NAME = "manifest.json"
_NON_FIXTURE_FILES = {MANIFEST_NAME, "README.md", "generate_fixtures.py"}


def default_labrange_root() -> Path:
    """Return the fixture catalogue path for a source checkout or installed wheel."""
    repository = Path(__file__).resolve().parents[5] / "tests" / "fixtures" / "labrange"
    if (repository / MANIFEST_NAME).is_file():
        return repository
    bundled = Path(__file__).resolve().parents[2] / "_bundled" / "labrange"
    if (bundled / MANIFEST_NAME).is_file():
        return bundled
    return repository


def _has_symlink_component(root: Path, relative: str) -> bool:
    current = root
    for part in relative.split("/"):
        current = current / part
        try:
            info = os.lstat(current)
        except OSError:
            return False
        if stat.S_ISLNK(info.st_mode):
            return True
    return False


def _sha256_file(path: Path) -> str:
    import hashlib

    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def load_catalogue(root: Path) -> LabRangeCatalogue:
    base = Path(root).expanduser().resolve()
    manifest_path = base / MANIFEST_NAME
    try:
        info = os.lstat(manifest_path)
    except OSError as exc:
        raise LabRangeCatalogueError("LabRange fixture manifest is missing.") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise LabRangeCatalogueError("LabRange fixture manifest must be a regular file.")
    if info.st_size > 1_048_576:
        raise LabRangeCatalogueError("LabRange fixture manifest exceeds the size limit.")
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LabRangeCatalogueError("LabRange fixture manifest is not valid JSON.") from exc
    try:
        catalogue = LabRangeCatalogue.model_validate(raw)
    except ValidationError as exc:
        raise LabRangeCatalogueError("LabRange fixture manifest failed validation.") from exc
    paths = [entry.path for entry in catalogue.fixtures]
    if len(paths) != len(set(paths)):
        raise LabRangeCatalogueError("LabRange fixture manifest contains duplicate paths.")
    return catalogue


def verify_catalogue(root: Path) -> LabRangeVerificationReport:
    base = Path(root).expanduser().resolve()
    errors: list[str] = []
    digests: dict[str, str] = {}
    catalogue: LabRangeCatalogue | None = None
    try:
        catalogue = load_catalogue(base)
    except LabRangeCatalogueError as exc:
        return LabRangeVerificationReport(
            generated_at=utc_now(),
            errors=[f"{exc.code}: {exc.message}"],
        )
    listed = {entry.path: entry for entry in catalogue.fixtures}
    for entry in catalogue.fixtures:
        relative = entry.path
        if _has_symlink_component(base, relative):
            errors.append(f"{relative}: symlink components are not allowed")
            continue
        path = base / Path(*relative.split("/"))
        if not path.resolve(strict=False).is_relative_to(base):
            errors.append(f"{relative}: fixture path escapes the catalogue root")
            continue
        try:
            info = os.lstat(path)
        except OSError:
            errors.append(f"{relative}: fixture file is missing")
            continue
        if not stat.S_ISREG(info.st_mode):
            errors.append(f"{relative}: fixture must be a regular non-symlink file")
            continue
        if info.st_size != entry.size_bytes:
            errors.append(f"{relative}: size does not match the manifest")
        try:
            actual = _sha256_file(path)
        except OSError:
            errors.append(f"{relative}: fixture file cannot be read")
            continue
        digests[relative] = actual
        if actual != entry.sha256:
            errors.append(f"{relative}: SHA-256 digest does not match the manifest")

    if base.is_dir():
        for current, dirnames, filenames in os.walk(base, followlinks=False):
            current_path = Path(current)
            dirnames[:] = sorted(
                name
                for name in dirnames
                if name != "__pycache__" and not (current_path / name).is_symlink()
            )
            for name in sorted(filenames):
                if name in _NON_FIXTURE_FILES and current_path == base:
                    continue
                path = current_path / name
                relative = path.relative_to(base).as_posix()
                if relative not in listed:
                    errors.append(f"{relative}: file is not listed in the manifest")
    else:
        errors.append("LabRange fixture directory is missing")

    return LabRangeVerificationReport(
        generated_at=utc_now(),
        catalogue_id=catalogue.catalogue_id,
        catalogue_version=catalogue.version,
        seed=catalogue.seed,
        fixture_count=len(catalogue.fixtures),
        valid=not errors,
        errors=errors,
        verified_digests=digests,
    )


class LabRangeService:
    """Read-only access to the deterministic LabRange fixture catalogue."""

    def __init__(self, root: Path | None = None) -> None:
        self._root = (
            Path(root).expanduser().resolve() if root is not None else default_labrange_root()
        )

    @property
    def root(self) -> Path:
        return self._root

    def get_catalogue(self) -> LabRangeCatalogue:
        return load_catalogue(self._root)

    def verify(self) -> LabRangeVerificationReport:
        return verify_catalogue(self._root)

    def fixture_path(self, relative_path: str) -> Path:
        catalogue = self.get_catalogue()
        entry = next((item for item in catalogue.fixtures if item.path == relative_path), None)
        if entry is None:
            raise LabRangeCatalogueError(f"Fixture '{relative_path}' is not in the catalogue.")
        if _has_symlink_component(self._root, entry.path):
            raise LabRangeCatalogueError("Fixture path contains a symlink component.")
        path = (self._root / Path(*entry.path.split("/"))).resolve(strict=False)
        if not path.is_relative_to(self._root):
            raise LabRangeCatalogueError("Fixture path escapes the catalogue root.")
        return path

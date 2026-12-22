"""Disposable workspace creation, placeholder resolution, and cleanup."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from bioseclab.core.fs import make_tree_removable
from bioseclab.execution.contracts import ExecutionInput, ExecutionOutput
from bioseclab.execution.errors import InvalidExecutionRequestError, WorkspaceError

_UNRESOLVED_PLACEHOLDER = re.compile(r"\{input:[^}]+\}")
MAX_COLLECTED_OUTPUT_FILES = 64
MAX_COLLECTED_OUTPUT_BYTES = 16 * 1024 * 1024


@dataclass
class ExecutionWorkspace:
    root: Path
    inputs_dir: Path
    work_dir: Path
    tmp_dir: Path
    home_dir: Path

    @classmethod
    def create(
        cls, workspace_root: Path | None, inputs: Sequence[ExecutionInput]
    ) -> ExecutionWorkspace:
        base = workspace_root or Path(tempfile.gettempdir()) / "bioseclab-workspaces"
        try:
            base.mkdir(parents=True, exist_ok=True, mode=0o700)
            root = Path(tempfile.mkdtemp(prefix="job-", dir=base))
            os.chmod(root, 0o700)
            inputs_dir = root / "inputs"
            work_dir = root / "work"
            tmp_dir = root / "tmp"
            home_dir = root / "home"
            for directory in (inputs_dir, work_dir, tmp_dir):
                directory.mkdir(mode=0o700)
            home_dir.mkdir(mode=0o700)
            for item in inputs:
                source = item.source_path
                if source.is_symlink() or not source.is_file():
                    raise WorkspaceError(
                        f"Execution input source must be a regular, non-symlink file: {source}"
                    )
                destination = inputs_dir / item.target_name
                with source.open("rb") as src, destination.open("wb") as dst:
                    shutil.copyfileobj(src, dst, length=1024 * 1024)
                os.chmod(destination, 0o400)
            os.chmod(inputs_dir, 0o500)
            return cls(
                root=root,
                inputs_dir=inputs_dir,
                work_dir=work_dir,
                tmp_dir=tmp_dir,
                home_dir=home_dir,
            )
        except WorkspaceError:
            raise
        except OSError as exc:
            raise WorkspaceError("Could not create isolated execution workspace.") from exc

    def cleanup(self) -> bool:
        try:
            if not self.root.exists():
                return True
            make_tree_removable(self.root)
            shutil.rmtree(self.root, ignore_errors=False)
            return not self.root.exists()
        except OSError:
            return False


def collect_workspace_outputs(work_dir: Path) -> tuple[ExecutionOutput, ...]:
    """Collect digest metadata for regular files in a disposable work directory.

    Symlinks and special files are skipped. Collection is bounded by file count and total
    bytes, so an untrusted workflow cannot make result capture unbounded.
    """
    if not work_dir.is_dir() or work_dir.is_symlink():
        return ()
    collected: list[ExecutionOutput] = []
    total_bytes = 0
    for current, dirnames, filenames in os.walk(work_dir, followlinks=False):
        current_path = Path(current)
        dirnames[:] = sorted(
            name
            for name in dirnames
            if not (current_path / name).is_symlink() and not (current_path / name).is_absolute()
        )
        for name in sorted(filenames):
            if len(collected) >= MAX_COLLECTED_OUTPUT_FILES:
                return tuple(collected)
            path = current_path / name
            try:
                info = os.lstat(path)
            except OSError:
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_size < 0:
                continue
            if total_bytes + info.st_size > MAX_COLLECTED_OUTPUT_BYTES:
                continue
            digest = hashlib.sha256()
            read_bytes = 0
            try:
                with path.open("rb") as handle:
                    while True:
                        chunk = handle.read(1024 * 1024)
                        if not chunk:
                            break
                        read_bytes += len(chunk)
                        if (
                            read_bytes > info.st_size
                            or total_bytes + read_bytes > MAX_COLLECTED_OUTPUT_BYTES
                        ):
                            raise OSError("output grew beyond capture limit")
                        digest.update(chunk)
            except OSError:
                continue
            relative = path.relative_to(work_dir).as_posix()
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,511}", relative):
                continue
            total_bytes += read_bytes
            collected.append(
                ExecutionOutput(path=relative, sha256=digest.hexdigest(), size_bytes=read_bytes)
            )
    return tuple(sorted(collected, key=lambda item: item.path))


def resolve_arguments(
    arguments: Sequence[str],
    *,
    inputs_dir: str,
    work_dir: str,
    input_paths: Mapping[str, str],
) -> tuple[str, ...]:
    resolved: list[str] = []
    for argument in arguments:
        value = argument.replace("{inputs_dir}", inputs_dir).replace("{work_dir}", work_dir)
        for name, path in input_paths.items():
            value = value.replace(f"{{input:{name}}}", path)
        if _UNRESOLVED_PLACEHOLDER.search(value):
            raise InvalidExecutionRequestError(
                "Argument references an undeclared input placeholder."
            )
        resolved.append(value)
    return tuple(resolved)

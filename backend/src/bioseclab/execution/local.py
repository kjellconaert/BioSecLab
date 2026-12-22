"""Local subprocess backend. Weak isolation: only for explicitly trusted development tools."""

from __future__ import annotations

import os
import shutil
import threading
from collections.abc import Iterable
from pathlib import Path

from bioseclab.core.redaction import SecretRedactor
from bioseclab.execution.contracts import (
    BackendKind,
    ExecutionOutput,
    ExecutionRequest,
    ExecutionResult,
    IsolationLevel,
)
from bioseclab.execution.errors import (
    ExecutableNotAllowedError,
    InvalidExecutionRequestError,
    ProcessStartError,
)
from bioseclab.execution.process import run_process
from bioseclab.execution.workspace import (
    ExecutionWorkspace,
    collect_workspace_outputs,
    resolve_arguments,
)


def build_local_environment(
    workspace: ExecutionWorkspace,
    executable: Path,
    *,
    windows: bool | None = None,
) -> dict[str, str]:
    """Build a minimal environment for an allow-listed local tool."""
    is_windows = os.name == "nt" if windows is None else windows
    if is_windows:
        env: dict[str, str] = {}
        for key in (
            "SYSTEMROOT",
            "WINDIR",
            "COMSPEC",
            "PATHEXT",
            "NUMBER_OF_PROCESSORS",
            "PROCESSOR_ARCHITECTURE",
            "OS",
        ):
            value = os.environ.get(key)
            if value:
                env[key] = value
        path_entries = [str(executable.parent)]
        system_root = os.environ.get("SYSTEMROOT")
        if system_root:
            path_entries.append(str(Path(system_root) / "System32"))
        host_path = os.environ.get("PATH")
        if host_path:
            path_entries.append(host_path)
        env["PATH"] = os.pathsep.join(path_entries)
        env.update(
            {
                "HOME": str(workspace.home_dir),
                "USERPROFILE": str(workspace.home_dir),
                "APPDATA": str(workspace.home_dir),
                "LOCALAPPDATA": str(workspace.home_dir),
                "TEMP": str(workspace.tmp_dir),
                "TMP": str(workspace.tmp_dir),
            }
        )
        return env
    return {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": str(workspace.home_dir),
        "TMPDIR": str(workspace.tmp_dir),
        "TMP": str(workspace.tmp_dir),
        "TEMP": str(workspace.tmp_dir),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }


LOCAL_ISOLATION_WARNING = (
    "Local subprocess backend provides weak isolation for explicitly trusted development "
    "tools only. Host network is not blocked, and CPU, memory, and PID limits are not "
    "enforced. Timeout, output capture limits, workspace cleanup, and argument arrays are "
    "enforced. Containers alone also do not guarantee complete isolation."
)


class LocalSubprocessBackend:
    backend_kind = BackendKind.LOCAL_SUBPROCESS
    isolation_level = IsolationLevel.PROCESS_LOCAL
    isolation_warning: str | None = LOCAL_ISOLATION_WARNING

    def __init__(
        self,
        allowed_executables: Iterable[str],
        *,
        workspace_root: Path | None = None,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self._allowed: dict[str, Path] = {}
        for entry in allowed_executables:
            token = entry.strip()
            if not token:
                continue
            resolved = self._resolve_host_executable(token)
            if resolved is None:
                raise ValueError(f"Allow-listed executable was not found: {token}")
            self._allowed[token] = resolved
            self._allowed[str(resolved)] = resolved

            # Allow adapters that request a tool by its plain name (for example
            # "seqkit") to use an executable that was allow-listed by path.
            # Register aliases from both the original token and the resolved
            # executable, because symlinks on Linux can change the basename
            # (for example .venv/bin/python -> python3.13).
            aliases: set[str] = set()
            for name in (Path(token).name, resolved.name):
                if not name:
                    continue
                aliases.add(name)
                if name.lower().endswith(".exe"):
                    stripped = name[:-4]
                    if stripped:
                        aliases.add(stripped)
            for alias in aliases:
                self._allowed.setdefault(alias, resolved)

        self._workspace_root = workspace_root
        self._redactor = redactor or SecretRedactor()

    @property
    def allowed_executables(self) -> frozenset[str]:
        return frozenset(self._allowed.keys())

    @staticmethod
    def _resolve_host_executable(token: str) -> Path | None:
        candidate = Path(token)
        if candidate.is_absolute():
            return candidate.resolve() if candidate.is_file() else None
        found = shutil.which(token)
        return Path(found).resolve() if found else None

    def run(
        self,
        request: ExecutionRequest,
        *,
        cancellation_event: threading.Event | None = None,
    ) -> ExecutionResult:
        if request.executable is None:
            raise InvalidExecutionRequestError("Local backend requires an executable target.")
        resolved = self._allowed.get(request.executable)
        if resolved is None:
            raise ExecutableNotAllowedError(
                "The requested executable is not on the explicit allow-list."
            )
        workspace = ExecutionWorkspace.create(self._workspace_root, request.inputs)
        outputs: tuple[ExecutionOutput, ...] = ()
        try:
            input_paths = {
                item.target_name: str(workspace.inputs_dir / item.target_name)
                for item in request.inputs
            }
            args = resolve_arguments(
                request.arguments,
                inputs_dir=str(workspace.inputs_dir),
                work_dir=str(workspace.work_dir),
                input_paths=input_paths,
            )
            env = build_local_environment(workspace, resolved)
            try:
                outcome = run_process(
                    (str(resolved), *args),
                    cwd=workspace.work_dir,
                    env=env,
                    timeout_seconds=request.resource_budget.timeout_seconds,
                    max_capture_bytes=request.resource_budget.max_output_bytes,
                    cancellation_event=cancellation_event,
                )
            except OSError as exc:
                raise ProcessStartError("Could not start the allow-listed executable.") from exc
            outputs = collect_workspace_outputs(workspace.work_dir)
        finally:
            cleanup_ok = workspace.cleanup()
        return ExecutionResult(
            backend=self.backend_kind,
            isolation_level=self.isolation_level,
            isolation_warning=self.isolation_warning,
            target=str(resolved),
            exit_code=outcome.exit_code,
            timed_out=outcome.timed_out,
            cancelled=outcome.cancelled,
            duration_seconds=outcome.duration_seconds,
            stdout=self._redactor.redact_text(outcome.stdout),
            stderr=self._redactor.redact_text(outcome.stderr),
            stdout_truncated=outcome.stdout_truncated,
            stderr_truncated=outcome.stderr_truncated,
            cleanup_ok=cleanup_ok,
            outputs=outputs,
        )

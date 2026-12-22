"""Rootless Podman execution backend. Containers are a defence layer, not proof of isolation."""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import threading
import uuid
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
    ExecutionBackendUnavailableError,
    ImageNotAllowedError,
    InvalidExecutionRequestError,
    ProcessStartError,
)
from bioseclab.execution.process import run_process
from bioseclab.execution.workspace import (
    ExecutionWorkspace,
    collect_workspace_outputs,
    resolve_arguments,
)

PODMAN_ISOLATION_WARNING = (
    "Rootless container execution is a defence layer, not proof of complete isolation. "
    "Kernel, runtime, or configuration flaws can still break containment."
)
_DIGEST_PINNED_IMAGE = re.compile(r"^[a-z0-9][a-z0-9._/-]*(?::[0-9]+)?@sha256:[0-9a-f]{64}$")
_IS_WINDOWS = os.name == "nt"


def build_podman_run_argv(
    *,
    podman_binary: str,
    request: ExecutionRequest,
    image_ref: str,
    workspace: ExecutionWorkspace,
    container_name: str,
    uid: int,
    gid: int,
) -> tuple[str, ...]:
    if request.container_image is None or request.container_digest is None:
        raise InvalidExecutionRequestError("Podman backend requires container_image and digest.")
    input_paths = {item.target_name: f"/inputs/{item.target_name}" for item in request.inputs}
    resolved_args = resolve_arguments(
        request.arguments,
        inputs_dir="/inputs",
        work_dir="/workspace",
        input_paths=input_paths,
    )
    budget = request.resource_budget
    cpus = f"{budget.cpu_count:g}"
    return (
        podman_binary,
        "run",
        "--rm",
        "--name",
        container_name,
        "--pull=never",
        "--network=none",
        "--read-only",
        "--userns=keep-id",
        "--user",
        f"{uid}:{gid}",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--workdir",
        "/workspace",
        "--cpus",
        cpus,
        "--memory",
        f"{budget.memory_mb}m",
        "--pids-limit",
        str(budget.pids_limit),
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,nodev",
        "-v",
        f"{workspace.inputs_dir}:/inputs:ro",
        "-v",
        f"{workspace.work_dir}:/workspace:rw",
        "--env",
        "HOME=/tmp",
        "--env",
        "TMPDIR=/tmp",
        "--env",
        "LANG=C.UTF-8",
        "--env",
        "BIOSECLAB_INPUT_DIR=/inputs",
        "--env",
        "BIOSECLAB_WORK_DIR=/workspace",
        image_ref,
        *resolved_args,
    )


class PodmanBackend:
    backend_kind = BackendKind.PODMAN
    isolation_level = IsolationLevel.ROOTLESS_CONTAINER
    isolation_warning: str | None = PODMAN_ISOLATION_WARNING

    def __init__(
        self,
        allowed_images: Iterable[str],
        *,
        podman_binary: str = "podman",
        workspace_root: Path | None = None,
        redactor: SecretRedactor | None = None,
    ) -> None:
        if _IS_WINDOWS:
            raise ExecutionBackendUnavailableError(
                "Rootless Podman execution is supported on Linux only in v0.1. "
                "Use the local backend on Windows."
            )
        images: set[str] = set()
        for image in allowed_images:
            entry = image.strip()
            if not entry:
                continue
            if not _DIGEST_PINNED_IMAGE.fullmatch(entry):
                raise ValueError(
                    "Allow-listed container images must be digest-pinned as name@sha256:<64 hex>"
                )
            images.add(entry)
        self._allowed_images = frozenset(images)
        found = shutil.which(podman_binary)
        if found is None:
            binary_path = Path(podman_binary)
            if not binary_path.is_file():
                raise ExecutionBackendUnavailableError(
                    "Podman binary was not found; install rootless Podman or use the local backend."
                )
            found = str(binary_path.resolve())
        self._podman = str(Path(found).resolve())
        self._workspace_root = workspace_root
        self._redactor = redactor or SecretRedactor()

    @property
    def allowed_images(self) -> frozenset[str]:
        return self._allowed_images

    @staticmethod
    def _host_ids() -> tuple[int, int]:
        getuid = getattr(os, "getuid", None)
        getgid = getattr(os, "getgid", None)
        if getuid is None or getgid is None:
            raise ExecutionBackendUnavailableError(
                "Rootless Podman execution requires POSIX user IDs."
            )
        return int(getuid()), int(getgid())

    def run(
        self,
        request: ExecutionRequest,
        *,
        cancellation_event: threading.Event | None = None,
    ) -> ExecutionResult:
        if request.container_image is None or request.container_digest is None:
            raise InvalidExecutionRequestError("Podman backend requires a container target.")
        image_ref = f"{request.container_image}@sha256:{request.container_digest}"
        if image_ref not in self._allowed_images:
            raise ImageNotAllowedError("The requested container image is not on the allow-list.")
        container_name = f"bioseclab-{uuid.uuid4().hex[:12]}"
        workspace = ExecutionWorkspace.create(self._workspace_root, request.inputs)
        outputs: tuple[ExecutionOutput, ...] = ()
        try:
            uid, gid = self._host_ids()
            argv = build_podman_run_argv(
                podman_binary=self._podman,
                request=request,
                image_ref=image_ref,
                workspace=workspace,
                container_name=container_name,
                uid=uid,
                gid=gid,
            )
            env = self._podman_environment(workspace)
            try:
                outcome = run_process(
                    argv,
                    cwd=workspace.root,
                    env=env,
                    timeout_seconds=request.resource_budget.timeout_seconds,
                    max_capture_bytes=request.resource_budget.max_output_bytes,
                    cancellation_event=cancellation_event,
                )
            except OSError as exc:
                raise ProcessStartError("Could not start the rootless Podman process.") from exc
            if outcome.timed_out or outcome.cancelled:
                self._force_remove_container(container_name, env)
            outputs = collect_workspace_outputs(workspace.work_dir)
        finally:
            cleanup_ok = workspace.cleanup()
        return ExecutionResult(
            backend=self.backend_kind,
            isolation_level=self.isolation_level,
            isolation_warning=self.isolation_warning,
            target=image_ref,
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

    def _force_remove_container(self, container_name: str, env: dict[str, str]) -> None:
        with contextlib.suppress(Exception):  # pragma: no cover - best effort cleanup
            run_process(
                (self._podman, "rm", "--force", "--time", "1", container_name),
                cwd=Path.home(),
                env=env,
                timeout_seconds=10.0,
                max_capture_bytes=16 * 1024,
            )

    @staticmethod
    def _podman_environment(workspace: ExecutionWorkspace) -> dict[str, str]:
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": str(Path.home()),
            "LANG": "C.UTF-8",
            "TMPDIR": str(workspace.tmp_dir),
        }
        xdg = os.environ.get("XDG_RUNTIME_DIR")
        if xdg:
            env["XDG_RUNTIME_DIR"] = xdg
        return env

from __future__ import annotations

import os
import stat
import sys
import threading
import time
from pathlib import Path

import pytest
from pydantic import ValidationError

from bioseclab.core.redaction import REDACTED
from bioseclab.domain import ResourceBudget
from bioseclab.execution import (
    BackendKind,
    ExecutableNotAllowedError,
    ExecutionInput,
    ExecutionRequest,
    ImageNotAllowedError,
    InvalidExecutionRequestError,
    IsolationLevel,
    LocalSubprocessBackend,
    PodmanBackend,
    WorkspaceError,
    build_podman_run_argv,
)
from bioseclab.execution.workspace import ExecutionWorkspace
from support import make_symlink_or_skip


def make_budget(
    *, timeout: float = 5.0, max_output: int = 4096, memory_mb: int = 128
) -> ResourceBudget:
    return ResourceBudget(
        timeout_seconds=timeout,
        cpu_count=1,
        memory_mb=memory_mb,
        pids_limit=32,
        max_output_bytes=max_output,
    )


def local_request(*arguments: str, **kwargs: object) -> ExecutionRequest:
    return ExecutionRequest(
        executable=sys.executable,
        arguments=tuple(arguments),
        resource_budget=kwargs.get("budget") or make_budget(),  # type: ignore[arg-type]
        inputs=kwargs.get("inputs") or (),  # type: ignore[arg-type]
    )


def test_local_backend_runs_allowlisted_tool_with_minimal_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SECRET_HOST_VALUE", "must-not-leak")
    backend = LocalSubprocessBackend([sys.executable], workspace_root=tmp_path / "ws")
    result = backend.run(
        local_request(
            "-c",
            "import os, sys; print('hello-out'); print('hello-err', file=sys.stderr); "
            "print(os.environ.get('SECRET_HOST_VALUE')); print(os.environ.get('HOME')); "
            "print(os.getcwd())",
        )
    )
    assert result.backend == BackendKind.LOCAL_SUBPROCESS
    assert result.isolation_level == IsolationLevel.PROCESS_LOCAL
    assert result.isolation_warning is not None
    assert "weak isolation" in result.isolation_warning
    assert result.exit_code == 0
    assert result.timed_out is False
    assert result.cancelled is False
    assert "hello-out" in result.stdout
    assert "hello-err" in result.stderr
    lines = result.stdout.splitlines()
    assert lines[0] == "hello-out"
    assert lines[1] == "None"
    assert lines[2] != str(Path.home())
    assert "job-" in lines[2]
    assert Path(lines[2]).name == "home"
    assert result.cleanup_ok is True
    assert list((tmp_path / "ws").iterdir()) == []


def test_local_backend_rejects_non_allowlisted_executable(tmp_path: Path) -> None:
    backend = LocalSubprocessBackend([sys.executable], workspace_root=tmp_path / "ws")
    request = ExecutionRequest(
        executable="/bin/echo",
        arguments=("hello",),
        resource_budget=make_budget(),
    )
    with pytest.raises(ExecutableNotAllowedError):
        backend.run(request)
    with pytest.raises(ValueError):
        LocalSubprocessBackend(["definitely-not-a-real-executable-xyz"])


def test_local_backend_returns_nonzero_exit_as_result(tmp_path: Path) -> None:
    backend = LocalSubprocessBackend([sys.executable], workspace_root=tmp_path / "ws")
    result = backend.run(local_request("-c", "import sys; sys.exit(3)"))
    assert result.exit_code == 3
    assert result.timed_out is False


def test_local_backend_resolves_plain_tool_name_for_path_allow_list(tmp_path: Path) -> None:
    alias = Path(sys.executable).name
    if alias.lower().endswith(".exe"):
        alias = alias[:-4]
    backend = LocalSubprocessBackend([sys.executable], workspace_root=tmp_path / "ws")
    assert alias in backend.allowed_executables
    request = ExecutionRequest(
        executable=alias,
        arguments=("-c", "print('alias-ok')"),
        resource_budget=make_budget(),
    )
    result = backend.run(request)
    assert result.exit_code == 0
    assert "alias-ok" in result.stdout


def test_local_backend_copies_inputs_read_only_and_resolves_placeholders(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source.txt"
    source.write_text("synthetic-input")
    ws_root = tmp_path / "ws"
    backend = LocalSubprocessBackend([sys.executable], workspace_root=ws_root)
    request = local_request(
        "-c",
        "import os, stat, sys; p=sys.argv[1]; print(open(p).read()); "
        "print(oct(stat.S_IMODE(os.stat(p).st_mode))); "
        "print('writable' if os.access(p, os.W_OK) else 'readonly'); print(p)",
        "{input:sample.txt}",
        inputs=(ExecutionInput(source_path=source, target_name="sample.txt"),),
    )
    result = backend.run(request)
    assert result.exit_code == 0
    lines = result.stdout.splitlines()
    assert lines[0] == "synthetic-input"
    if os.name == "nt":
        assert lines[2] == "readonly"
    else:
        assert lines[1] == "0o400"
    assert Path(lines[3]).parts[-2:] == ("inputs", "sample.txt")
    assert str(source) not in result.stdout
    assert list(ws_root.iterdir()) == []
    assert source.read_text() == "synthetic-input"


def test_local_backend_rejects_unknown_placeholder_and_symlink_input(tmp_path: Path) -> None:
    backend = LocalSubprocessBackend([sys.executable], workspace_root=tmp_path / "ws")
    with pytest.raises(InvalidExecutionRequestError):
        backend.run(local_request("-c", "pass", "{input:missing.txt}"))

    real = tmp_path / "real.txt"
    real.write_text("x")
    link = tmp_path / "link.txt"
    make_symlink_or_skip(real, link)
    request = local_request(
        "-c",
        "pass",
        inputs=(ExecutionInput(source_path=link, target_name="link.txt"),),
    )
    with pytest.raises(WorkspaceError):
        backend.run(request)
    with pytest.raises(ValidationError):
        ExecutionInput(source_path=real, target_name="../escape")
    with pytest.raises(ValidationError):
        ExecutionInput(source_path=Path("relative.txt"), target_name="ok.txt")


def test_local_backend_timeout_and_cleanup(tmp_path: Path) -> None:
    backend = LocalSubprocessBackend([sys.executable], workspace_root=tmp_path / "ws")
    started = time.monotonic()
    result = backend.run(
        local_request(
            "-c",
            "import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', "
            "'import time; time.sleep(30)']); time.sleep(30)",
            budget=make_budget(timeout=0.4),
        )
    )
    elapsed = time.monotonic() - started
    assert result.timed_out is True
    assert result.cancelled is False
    assert result.cleanup_ok is True
    assert elapsed < 5.0
    assert list((tmp_path / "ws").iterdir()) == []


def test_local_backend_output_limit_and_redaction(tmp_path: Path) -> None:
    backend = LocalSubprocessBackend([sys.executable], workspace_root=tmp_path / "ws")
    truncated = backend.run(
        local_request(
            "-c",
            "print('x' * 200)",
            budget=make_budget(max_output=20),
        )
    )
    assert truncated.stdout_truncated is True
    assert len(truncated.stdout.encode("utf-8")) <= 20

    redacted = backend.run(local_request("-c", "print('password=topsecret token=abc123')"))
    assert "topsecret" not in redacted.stdout
    assert "abc123" not in redacted.stdout
    assert REDACTED in redacted.stdout


def test_local_backend_cancellation_before_and_during_run(tmp_path: Path) -> None:
    backend = LocalSubprocessBackend([sys.executable], workspace_root=tmp_path / "ws")
    event = threading.Event()
    event.set()
    pre = backend.run(local_request("-c", "print('never')"), cancellation_event=event)
    assert pre.cancelled is True
    assert pre.exit_code is None
    assert pre.stdout == ""
    assert list((tmp_path / "ws").iterdir()) == []

    cancel_event = threading.Event()
    holder: list[object] = []

    def run_slow() -> None:
        holder.append(
            backend.run(
                local_request(
                    "-c",
                    "import time; time.sleep(10)",
                    budget=make_budget(timeout=10.0),
                ),
                cancellation_event=cancel_event,
            )
        )

    thread = threading.Thread(target=run_slow)
    thread.start()
    time.sleep(0.3)
    cancel_event.set()
    thread.join(timeout=5.0)
    assert not thread.is_alive()
    result = holder[0]
    assert result.cancelled is True
    assert result.timed_out is False
    assert result.cleanup_ok is True


def test_podman_argv_is_hardened(tmp_path: Path) -> None:
    source = tmp_path / "sample.fastq"
    source.write_text("@read\nACGT\n+\nIIII\n")
    workspace = ExecutionWorkspace.create(
        tmp_path / "ws",
        (ExecutionInput(source_path=source, target_name="sample.fastq"),),
    )
    try:
        digest = "d" * 64
        request = ExecutionRequest(
            container_image="quay.io/example/validator",
            container_digest=digest,
            arguments=("--input", "{input:sample.fastq}", "--work", "{work_dir}"),
            inputs=(ExecutionInput(source_path=source, target_name="sample.fastq"),),
            resource_budget=make_budget(memory_mb=256),
        )
        image_ref = f"quay.io/example/validator@sha256:{digest}"
        argv = build_podman_run_argv(
            podman_binary="/usr/bin/podman",
            request=request,
            image_ref=image_ref,
            workspace=workspace,
            container_name="bioseclab-test",
            uid=1000,
            gid=1000,
        )
        assert "--network=none" in argv
        assert "--read-only" in argv
        assert "--pull=never" in argv
        assert "--userns=keep-id" in argv
        assert "--cap-drop" in argv and "ALL" in argv
        assert "--security-opt" in argv and "no-new-privileges" in argv
        assert "--user" in argv and "1000:1000" in argv
        assert "--cpus" in argv
        assert "--memory" in argv and "256m" in argv
        assert "--pids-limit" in argv
        assert f"{workspace.inputs_dir}:/inputs:ro" in argv
        assert f"{workspace.work_dir}:/workspace:rw" in argv
        assert image_ref in argv
        image_index = argv.index(image_ref)
        assert argv[image_index + 1 :] == (
            "--input",
            "/inputs/sample.fastq",
            "--work",
            "/workspace",
        )
        assert not any("shell" in item for item in argv)
    finally:
        assert workspace.cleanup() is True


@pytest.mark.skipif(os.name == "nt", reason="Rootless Podman is Linux-only in v0.1.")
def test_podman_backend_validates_images_and_requests(tmp_path: Path) -> None:
    fake_podman = tmp_path / "fake-podman"
    fake_podman.write_text("#!/bin/sh\nexit 0\n")
    fake_podman.chmod(0o755)
    digest = "e" * 64
    allowed_ref = f"quay.io/example/validator@sha256:{digest}"
    backend = PodmanBackend(
        [allowed_ref],
        podman_binary=str(fake_podman),
        workspace_root=tmp_path / "ws",
    )
    assert allowed_ref in backend.allowed_images
    assert backend.isolation_level == IsolationLevel.ROOTLESS_CONTAINER
    assert backend.isolation_warning is not None
    assert "not proof of complete isolation" in backend.isolation_warning

    with pytest.raises(ValueError):
        PodmanBackend(["quay.io/example/validator:latest"], podman_binary=str(fake_podman))

    not_allowed = ExecutionRequest(
        container_image="quay.io/example/other",
        container_digest=digest,
        resource_budget=make_budget(),
    )
    with pytest.raises(ImageNotAllowedError):
        backend.run(not_allowed)

    executable_request = ExecutionRequest(
        executable=sys.executable,
        resource_budget=make_budget(),
    )
    with pytest.raises(InvalidExecutionRequestError):
        backend.run(executable_request)

    with pytest.raises(ValidationError):
        ExecutionRequest(
            executable=sys.executable,
            container_image="quay.io/example/validator",
            container_digest=digest,
            resource_budget=make_budget(),
        )


def test_budget_and_argument_validation() -> None:
    with pytest.raises(ValidationError):
        ResourceBudget(
            timeout_seconds=0,
            cpu_count=1,
            memory_mb=64,
            pids_limit=10,
            max_output_bytes=100,
        )
    with pytest.raises(ValidationError):
        ExecutionRequest(
            executable=sys.executable,
            arguments=("bad\x00arg",),
            resource_budget=make_budget(),
        )
    if os.name != "nt":
        assert os.getuid() >= 0
    mode = stat.S_IMODE(0o400)
    assert mode == 0o400

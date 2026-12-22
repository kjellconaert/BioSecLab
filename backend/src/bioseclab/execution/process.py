"""Bounded subprocess execution with process-group cleanup, timeout, and cancellation."""

from __future__ import annotations

import contextlib
import os
import shutil
import signal
import subprocess
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ProcessOutcome:
    exit_code: int | None
    timed_out: bool
    cancelled: bool
    duration_seconds: float
    stdout: str
    stderr: str
    stdout_truncated: bool
    stderr_truncated: bool


def _drain(stream: object, max_bytes: int) -> tuple[bytes, bool]:
    buffer = bytearray()
    truncated = False
    while True:
        chunk = stream.read(8192)  # type: ignore[attr-defined]
        if not chunk:
            break
        if len(buffer) < max_bytes:
            take = min(max_bytes - len(buffer), len(chunk))
            buffer.extend(chunk[:take])
            if take < len(chunk):
                truncated = True
        else:
            truncated = True
    return bytes(buffer), truncated


_SIGKILL = getattr(signal, "SIGKILL", signal.SIGTERM)


def _group_exists(pgid: int) -> bool:
    killpg = getattr(os, "killpg", None)
    if killpg is None:
        return False
    try:
        killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _signal_group(pgid: int, sig: int) -> None:
    killpg = getattr(os, "killpg", None)
    if killpg is None:
        return
    with contextlib.suppress(ProcessLookupError):
        killpg(pgid, sig)


def _taskkill_tree(pid: int) -> None:
    executable = shutil.which("taskkill")
    if executable is None:
        system_root = os.environ.get("SYSTEMROOT", "C:\\Windows")
        executable = str(Path(system_root) / "System32" / "taskkill.exe")
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        subprocess.run(
            [executable, "/F", "/T", "/PID", str(pid)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5.0,
            shell=False,
            check=False,
            creationflags=creationflags,
        )


def _cleanup_windows_process(proc: subprocess.Popen[bytes], *, grace_seconds: float) -> None:
    if proc.poll() is not None:
        return
    _taskkill_tree(proc.pid)
    try:
        proc.wait(timeout=grace_seconds)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(OSError):
            proc.kill()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=2.0)


def _cleanup_process_group(proc: subprocess.Popen[bytes], *, grace_seconds: float = 0.5) -> None:
    if os.name == "nt":
        _cleanup_windows_process(proc, grace_seconds=grace_seconds)
        return
    pgid = proc.pid
    if proc.poll() is None:
        _signal_group(pgid, signal.SIGTERM)
        try:
            proc.wait(timeout=grace_seconds)
        except subprocess.TimeoutExpired:
            _signal_group(pgid, _SIGKILL)
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=2.0)
    if _group_exists(pgid):
        _signal_group(pgid, signal.SIGTERM)
        deadline = time.monotonic() + 0.2
        while _group_exists(pgid) and time.monotonic() < deadline:
            time.sleep(0.02)
        if _group_exists(pgid):
            _signal_group(pgid, _SIGKILL)


def run_process(
    argv: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    timeout_seconds: float,
    max_capture_bytes: int,
    cancellation_event: threading.Event | None = None,
) -> ProcessOutcome:
    started = time.monotonic()
    if cancellation_event is not None and cancellation_event.is_set():
        return ProcessOutcome(
            exit_code=None,
            timed_out=False,
            cancelled=True,
            duration_seconds=0.0,
            stdout="",
            stderr="",
            stdout_truncated=False,
            stderr_truncated=False,
        )

    creationflags = 0
    if os.name == "nt":
        creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(
            subprocess, "CREATE_NO_WINDOW", 0
        )
    proc = subprocess.Popen(
        list(argv),
        cwd=str(cwd),
        env=dict(env),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        start_new_session=os.name != "nt",
        creationflags=creationflags,
        close_fds=True,
    )
    stdout_result: list[tuple[bytes, bool]] = [(b"", False)]
    stderr_result: list[tuple[bytes, bool]] = [(b"", False)]

    def _reader(stream: object, target: list[tuple[bytes, bool]]) -> None:
        try:
            target[0] = _drain(stream, max_capture_bytes)
        finally:
            with contextlib.suppress(OSError):
                stream.close()  # type: ignore[attr-defined]

    stdout_thread = threading.Thread(target=_reader, args=(proc.stdout, stdout_result), daemon=True)
    stderr_thread = threading.Thread(target=_reader, args=(proc.stderr, stderr_result), daemon=True)
    stdout_thread.start()
    stderr_thread.start()

    timed_out = False
    cancelled = False
    deadline = started + timeout_seconds
    try:
        while True:
            if cancellation_event is not None and cancellation_event.is_set():
                cancelled = True
                _cleanup_process_group(proc)
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                _cleanup_process_group(proc)
                break
            try:
                proc.wait(timeout=min(remaining, 0.05))
                _cleanup_process_group(proc, grace_seconds=0.2)
                break
            except subprocess.TimeoutExpired:
                continue
    finally:
        if proc.poll() is None:
            _cleanup_process_group(proc)
        stdout_thread.join(timeout=2.0)
        stderr_thread.join(timeout=2.0)

    duration = max(0.0, time.monotonic() - started)
    stdout_bytes, stdout_truncated = stdout_result[0]
    stderr_bytes, stderr_truncated = stderr_result[0]
    return ProcessOutcome(
        exit_code=proc.returncode,
        timed_out=timed_out,
        cancelled=cancelled,
        duration_seconds=duration,
        stdout=stdout_bytes.decode("utf-8", errors="replace"),
        stderr=stderr_bytes.decode("utf-8", errors="replace"),
        stdout_truncated=stdout_truncated,
        stderr_truncated=stderr_truncated,
    )

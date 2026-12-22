from __future__ import annotations

import threading
import time
from typing import Any

import pytest
from sqlalchemy.orm import Session, sessionmaker

from bioseclab.core.jobs import (
    JobContext,
    JobHandlerError,
    JobManager,
    UnknownJobTypeError,
)
from bioseclab.core.redaction import REDACTED
from bioseclab.domain import Job, JobState, new_id, utc_now
from bioseclab.errors import NotFoundError
from bioseclab.persistence.database import session_scope
from bioseclab.persistence.repositories import JobRepository


def wait_until(predicate: Any, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError("Condition was not met in time")


def test_submit_run_progress_result_and_redaction(
    session_factory: sessionmaker[Session],
) -> None:
    manager = JobManager(
        session_factory,
        max_concurrency=1,
        poll_interval_seconds=0.01,
    )
    seen_progress: list[float] = []

    def handler(context: JobContext) -> dict[str, Any]:
        context.update_progress(40.0)
        seen_progress.append(manager.get_job(context.job_id).progress)
        return {"ok": True, "access_token": "super-secret-value"}

    manager.register_handler("demo", handler)
    try:
        job = manager.submit(
            "demo",
            parameters={"sample": "S1", "password": "hunter2"},
        )
        assert job.state == JobState.QUEUED
        assert job.parameters["password"] == REDACTED
        assert job.parameters["sample"] == "S1"

        manager.start()
        assert manager.running
        finished = manager.wait_for_job(job.job_id, timeout_seconds=5.0)
        assert finished.state == JobState.SUCCEEDED
        assert finished.progress == 100.0
        assert finished.started_at is not None
        assert finished.finished_at is not None
        assert finished.started_at >= finished.created_at
        assert finished.finished_at >= finished.started_at
        assert finished.result is not None
        assert finished.result["ok"] is True
        assert finished.result["access_token"] == REDACTED
        assert "super-secret-value" not in str(manager.get_job(job.job_id).model_dump())
        assert seen_progress == [40.0]
    finally:
        manager.shutdown(cancel_running=True)


def test_bounded_concurrency(session_factory: sessionmaker[Session]) -> None:
    manager = JobManager(
        session_factory,
        max_concurrency=2,
        poll_interval_seconds=0.01,
    )
    release = threading.Event()
    lock = threading.Lock()
    state = {"active": 0, "max_active": 0, "started": 0}

    def handler(context: JobContext) -> dict[str, Any]:
        with lock:
            state["active"] += 1
            state["started"] += 1
            state["max_active"] = max(state["max_active"], state["active"])
        release.wait(timeout=5.0)
        with lock:
            state["active"] -= 1
        return {"job": context.job_id}

    manager.register_handler("slow", handler)
    try:
        jobs = [manager.submit("slow") for _ in range(5)]
        manager.start()
        wait_until(lambda: state["started"] == 2)
        time.sleep(0.1)
        assert state["active"] == 2
        assert state["max_active"] == 2
        running = manager.list_jobs(state=JobState.RUNNING)
        assert len(running) == 2
        queued = manager.list_jobs(state=JobState.QUEUED)
        assert len(queued) == 3
        release.set()
        for job in jobs:
            finished = manager.wait_for_job(job.job_id, timeout_seconds=5.0)
            assert finished.state == JobState.SUCCEEDED
        assert state["max_active"] == 2
    finally:
        release.set()
        manager.shutdown(cancel_running=True)


def test_structured_error_and_generic_error_redaction(
    session_factory: sessionmaker[Session],
) -> None:
    manager = JobManager(session_factory, max_concurrency=1, poll_interval_seconds=0.01)

    def structured(_context: JobContext) -> None:
        raise JobHandlerError(
            "TOOL_FAILED",
            "validator failed with password=topsecret",
            details={"api_key": "key-value", "count": 2},
        )

    def generic(_context: JobContext) -> None:
        raise RuntimeError("crashed with token=abc123")

    manager.register_handler("structured", structured)
    manager.register_handler("generic", generic)
    try:
        manager.start()
        first = manager.submit("structured")
        second = manager.submit("generic")
        done_first = manager.wait_for_job(first.job_id, timeout_seconds=5.0)
        done_second = manager.wait_for_job(second.job_id, timeout_seconds=5.0)

        assert done_first.state == JobState.FAILED
        assert done_first.error is not None
        assert done_first.error.code == "TOOL_FAILED"
        assert "topsecret" not in done_first.error.message
        assert REDACTED in done_first.error.message
        assert done_first.error.details["api_key"] == REDACTED
        assert done_first.error.details["count"] == 2
        assert done_first.finished_at is not None

        assert done_second.state == JobState.FAILED
        assert done_second.error is not None
        assert done_second.error.code == "JOB_HANDLER_ERROR"
        assert "abc123" not in done_second.error.message
    finally:
        manager.shutdown(cancel_running=True)


def test_cancel_queued_job_never_runs(session_factory: sessionmaker[Session]) -> None:
    manager = JobManager(session_factory, max_concurrency=1, poll_interval_seconds=0.01)
    calls: list[str] = []

    def handler(context: JobContext) -> dict[str, Any]:
        calls.append(context.job_id)
        return {}

    manager.register_handler("demo", handler)
    try:
        first = manager.submit("demo")
        second = manager.submit("demo")
        cancelled = manager.request_cancel(first.job_id)
        assert cancelled.state == JobState.CANCELLED
        assert cancelled.cancel_requested is True
        assert cancelled.finished_at is not None

        manager.start()
        done = manager.wait_for_job(second.job_id, timeout_seconds=5.0)
        assert done.state == JobState.SUCCEEDED
        assert calls == [second.job_id]
        assert manager.get_job(first.job_id).state == JobState.CANCELLED
    finally:
        manager.shutdown(cancel_running=True)


def test_cancel_running_job_cooperatively(session_factory: sessionmaker[Session]) -> None:
    manager = JobManager(session_factory, max_concurrency=1, poll_interval_seconds=0.01)
    started = threading.Event()

    def handler(context: JobContext) -> None:
        started.set()
        while not context.cancelled:
            time.sleep(0.01)
        context.raise_if_cancelled()

    manager.register_handler("waiting", handler)
    try:
        job = manager.submit("waiting")
        manager.start()
        assert started.wait(timeout=5.0)
        wait_until(lambda: manager.get_job(job.job_id).state == JobState.RUNNING)
        requested = manager.request_cancel(job.job_id)
        assert requested.cancel_requested is True
        done = manager.wait_for_job(job.job_id, timeout_seconds=5.0)
        assert done.state == JobState.CANCELLED
        assert done.finished_at is not None
        assert done.cancel_requested is True
        # Cancelling a terminal job is idempotent.
        again = manager.request_cancel(job.job_id)
        assert again.state == JobState.CANCELLED
    finally:
        manager.shutdown(cancel_running=True)


def test_recover_interrupted_jobs_and_errors(session_factory: sessionmaker[Session]) -> None:
    now = utc_now()
    with session_scope(session_factory) as session:
        JobRepository(session).add(
            Job(
                job_id="interrupted-job",
                job_type="demo",
                state=JobState.RUNNING,
                started_at=now,
                created_at=now,
                updated_at=now,
            )
        )
    manager = JobManager(session_factory, max_concurrency=1, poll_interval_seconds=0.01)
    assert manager.recover_interrupted() == 1
    recovered = manager.get_job("interrupted-job")
    assert recovered.state == JobState.FAILED
    assert recovered.error is not None
    assert recovered.error.code == "JOB_INTERRUPTED"
    assert recovered.finished_at is not None
    assert manager.recover_interrupted() == 0

    with pytest.raises(UnknownJobTypeError):
        manager.submit("missing-handler")
    with pytest.raises(NotFoundError):
        manager.get_job("does-not-exist")
    with pytest.raises(NotFoundError):
        manager.request_cancel("does-not-exist")

    job_id = new_id()
    assert isinstance(job_id, str)

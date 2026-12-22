"""Durable single-node job manager with bounded concurrency and safe cancellation."""

from __future__ import annotations

import logging
import math
import threading
import time
from collections.abc import Callable, Mapping
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, cast

from pydantic import JsonValue
from sqlalchemy.orm import Session, sessionmaker

from bioseclab.core.redaction import SecretRedactor
from bioseclab.domain import (
    TERMINAL_JOB_STATES,
    Job,
    JobError,
    JobState,
    ResourceBudget,
    new_id,
    replace_model,
    utc_now,
)
from bioseclab.errors import ConflictError, NotFoundError
from bioseclab.persistence.database import session_scope
from bioseclab.persistence.repositories import JobRepository

logger = logging.getLogger(__name__)

JobHandler = Callable[["JobContext"], Mapping[str, Any] | None]
ProgressCallback = Callable[[float], None]


class JobCancelled(Exception):
    """Raised by a job handler when cooperative cancellation is observed."""


class JobHandlerError(Exception):
    """Structured error raised by a job handler."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = dict(details or {})


class UnknownJobTypeError(NotFoundError):
    code = "JOB_TYPE_UNKNOWN"


@dataclass(frozen=True)
class JobContext:
    job_id: str
    job_type: str
    parameters: dict[str, JsonValue]
    resource_budget: ResourceBudget | None
    cancellation_event: threading.Event = field(repr=False)
    _progress_callback: ProgressCallback = field(repr=False)

    @property
    def cancelled(self) -> bool:
        return self.cancellation_event.is_set()

    def raise_if_cancelled(self) -> None:
        if self.cancellation_event.is_set():
            raise JobCancelled

    def update_progress(self, percent: float) -> None:
        if not math.isfinite(percent) or percent < 0.0 or percent > 100.0:
            raise ValueError("progress must be a finite number between 0 and 100")
        self._progress_callback(float(percent))


class JobManager:
    """Runs registered job handlers with bounded concurrency and durable state."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        max_concurrency: int = 2,
        max_queued: int = 256,
        poll_interval_seconds: float = 0.05,
        handlers: Mapping[str, JobHandler] | None = None,
        redactor: SecretRedactor | None = None,
    ) -> None:
        if max_concurrency < 1:
            raise ValueError("max_concurrency must be at least 1")
        if max_queued < 1:
            raise ValueError("max_queued must be at least 1")
        self._max_queued = max_queued
        self._session_factory = session_factory
        self._max_concurrency = max_concurrency
        self._poll_interval = poll_interval_seconds
        self._handlers: dict[str, JobHandler] = dict(handlers or {})
        self._redactor = redactor or SecretRedactor()
        self._lock = threading.RLock()
        self._state_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._dispatcher: threading.Thread | None = None
        self._executor: ThreadPoolExecutor | None = None
        self._futures: dict[str, Future[None]] = {}
        self._cancel_events: dict[str, threading.Event] = {}
        self._started = False

    @property
    def max_concurrency(self) -> int:
        return self._max_concurrency

    @property
    def running(self) -> bool:
        thread = self._dispatcher
        return bool(self._started and thread is not None and thread.is_alive())

    def register_handler(self, job_type: str, handler: JobHandler) -> None:
        if not job_type.strip():
            raise ValueError("job_type must not be empty")
        with self._lock:
            self._handlers[job_type] = handler

    def submit(
        self,
        job_type: str,
        *,
        parameters: Mapping[str, Any] | None = None,
        resource_budget: ResourceBudget | None = None,
        job_id: str | None = None,
    ) -> Job:
        now = utc_now()
        redacted = cast("dict[str, JsonValue]", self._redactor.redact_mapping(parameters))
        with self._lock:
            if job_type not in self._handlers:
                raise UnknownJobTypeError(f"No handler is registered for job type '{job_type}'.")
            job = Job(
                job_id=job_id or new_id(),
                job_type=job_type,
                state=JobState.QUEUED,
                progress=0.0,
                parameters=redacted,
                resource_budget=resource_budget,
                created_at=now,
                updated_at=now,
            )
            with session_scope(self._session_factory) as session:
                repository = JobRepository(session)
                queued = repository.list(state=JobState.QUEUED, limit=self._max_queued)
                if len(queued) >= self._max_queued:
                    raise ConflictError(
                        f"Job queue is full ({self._max_queued} queued jobs). Wait for jobs to "
                        "finish or raise BIOSECLAB_JOB_MAX_QUEUED.",
                        code="JOB_QUEUE_FULL",
                    )
                saved = repository.add(job)
        self._wake_event.set()
        return saved

    def get_job(self, job_id: str) -> Job:
        with session_scope(self._session_factory) as session:
            job = JobRepository(session).get(job_id)
        if job is None:
            raise NotFoundError(f"Job '{job_id}' was not found.")
        return job

    def list_jobs(
        self, *, state: JobState | None = None, limit: int = 100, offset: int = 0
    ) -> list[Job]:
        with session_scope(self._session_factory) as session:
            return JobRepository(session).list(state=state, limit=limit, offset=offset)

    def recover_interrupted(self) -> int:
        """Mark jobs left RUNNING by a previous process as FAILED."""
        now = utc_now()
        recovered = 0
        with self._lock, session_scope(self._session_factory) as session:
            repo = JobRepository(session)
            for job in repo.list(state=JobState.RUNNING, limit=10_000):
                failed = replace_model(
                    job,
                    state=JobState.FAILED,
                    finished_at=now,
                    updated_at=now,
                    error=JobError(
                        code="JOB_INTERRUPTED",
                        message="Job was interrupted by a backend restart.",
                    ),
                )
                repo.update(failed)
                recovered += 1
        return recovered

    def start(self) -> None:
        with self._lock:
            if self._started:
                raise ConflictError("Job manager is already running.")
            self.recover_interrupted()
            self._started = True
            self._stop_event.clear()
            self._wake_event.clear()
            self._executor = ThreadPoolExecutor(
                max_workers=self._max_concurrency,
                thread_name_prefix="bioseclab-job",
            )
            self._dispatcher = threading.Thread(
                target=self._dispatch_loop,
                name="bioseclab-job-dispatcher",
                daemon=True,
            )
            self._dispatcher.start()

    def shutdown(self, *, cancel_running: bool = True) -> None:
        with self._lock:
            if not self._started:
                return
            self._started = False
            self._stop_event.set()
            self._wake_event.set()
            dispatcher = self._dispatcher
            if cancel_running:
                for job_id, event in self._cancel_events.items():
                    event.set()
                    if self._executor is not None:
                        self._mark_cancel_requested(job_id)
        if dispatcher is not None:
            dispatcher.join(timeout=5.0)
        if cancel_running:
            with self._lock:
                running = [job for job in self.list_jobs(state=JobState.RUNNING, limit=10_000)]
                for job in running:
                    self._finalize(job.job_id, JobState.CANCELLED)
        with self._lock:
            executor = self._executor
            self._executor = None
            self._dispatcher = None
        if executor is not None:
            executor.shutdown(wait=True, cancel_futures=True)
        with self._lock:
            self._futures.clear()
            self._cancel_events.clear()

    def request_cancel(self, job_id: str) -> Job:
        with self._lock, session_scope(self._session_factory) as session:
            repo = JobRepository(session)
            job = repo.get(job_id)
            if job is None:
                raise NotFoundError(f"Job '{job_id}' was not found.")
            now = utc_now()
            if job.state == JobState.QUEUED:
                cancelled = replace_model(
                    job,
                    state=JobState.CANCELLED,
                    cancel_requested=True,
                    finished_at=now,
                    updated_at=now,
                )
                repo.update(cancelled)
                result = cancelled
            elif job.state == JobState.RUNNING:
                updated = replace_model(job, cancel_requested=True, updated_at=now)
                repo.update(updated)
                event = self._cancel_events.get(job_id)
                if event is not None:
                    event.set()
                result = updated
            else:
                result = job
        self._wake_event.set()
        return result

    def wait_for_job(self, job_id: str, *, timeout_seconds: float = 10.0) -> Job:
        deadline = time.monotonic() + timeout_seconds
        while True:
            job = self.get_job(job_id)
            if job.state in TERMINAL_JOB_STATES or time.monotonic() >= deadline:
                return job
            time.sleep(0.02)

    def _dispatch_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self._dispatch_available()
            except Exception as exc:  # pragma: no cover - defensive dispatcher guard
                logger.error("Job dispatcher error: %s", type(exc).__name__)
            self._wake_event.wait(self._poll_interval)
            self._wake_event.clear()

    def _dispatch_available(self) -> None:
        with self._lock:
            if not self._started or self._executor is None:
                return
            self._futures = {
                job_id: future for job_id, future in self._futures.items() if not future.done()
            }
            capacity = self._max_concurrency - len(self._futures)
            if capacity <= 0:
                return
            claimed: list[
                tuple[str, str, dict[str, JsonValue], ResourceBudget | None, threading.Event]
            ] = []
            now = utc_now()
            with session_scope(self._session_factory) as session:
                repo = JobRepository(session)
                for job in repo.list(state=JobState.QUEUED, limit=capacity):
                    running = replace_model(
                        job,
                        state=JobState.RUNNING,
                        started_at=now,
                        updated_at=now,
                        progress=0.0,
                    )
                    repo.update(running)
                    event = threading.Event()
                    self._cancel_events[job.job_id] = event
                    claimed.append(
                        (job.job_id, job.job_type, job.parameters, job.resource_budget, event)
                    )
                    capacity -= 1
                    if capacity <= 0:
                        break
            for job_id, _job_type, _parameters, _budget, _event in claimed:
                self._futures[job_id] = self._executor.submit(self._execute_job, job_id)

    def _execute_job(self, job_id: str) -> None:
        job = self.get_job(job_id)
        cancel_event = self._cancel_events.get(job_id, threading.Event())
        handler = self._handlers.get(job.job_type)
        context = JobContext(
            job_id=job.job_id,
            job_type=job.job_type,
            parameters=dict(job.parameters),
            resource_budget=job.resource_budget,
            cancellation_event=cancel_event,
            _progress_callback=lambda percent: self._update_progress(job_id, percent),
        )
        try:
            if cancel_event.is_set():
                raise JobCancelled
            if handler is None:
                raise JobHandlerError(
                    "JOB_TYPE_UNKNOWN", f"No handler is registered for job type '{job.job_type}'."
                )
            result = handler(context)
            if cancel_event.is_set() or context.cancelled:
                self._finalize(job_id, JobState.CANCELLED)
            else:
                self._finalize(job_id, JobState.SUCCEEDED, result=result)
        except JobCancelled:
            self._finalize(job_id, JobState.CANCELLED)
        except Exception as exc:
            if cancel_event.is_set() or context.cancelled:
                self._finalize(job_id, JobState.CANCELLED)
            else:
                self._finalize(job_id, JobState.FAILED, error=self._to_job_error(exc))
        finally:
            with self._lock:
                self._futures.pop(job_id, None)
                self._cancel_events.pop(job_id, None)
            self._wake_event.set()

    def _update_progress(self, job_id: str, percent: float) -> None:
        with self._lock, session_scope(self._session_factory) as session:
            repo = JobRepository(session)
            job = repo.get(job_id)
            if job is None or job.state != JobState.RUNNING:
                return
            updated = replace_model(
                job,
                progress=percent,
                updated_at=max(utc_now(), job.updated_at),
            )
            repo.update(updated)

    def _mark_cancel_requested(self, job_id: str) -> None:
        with session_scope(self._session_factory) as session:
            repo = JobRepository(session)
            job = repo.get(job_id)
            if job is None or job.state != JobState.RUNNING or job.cancel_requested:
                return
            updated = replace_model(job, cancel_requested=True, updated_at=utc_now())
            repo.update(updated)

    def _finalize(
        self,
        job_id: str,
        state: JobState,
        *,
        result: Mapping[str, Any] | None = None,
        error: JobError | None = None,
    ) -> None:
        with self._lock, session_scope(self._session_factory) as session:
            repo = JobRepository(session)
            job = repo.get(job_id)
            if job is None or job.state in TERMINAL_JOB_STATES:
                return
            now = max(utc_now(), job.updated_at)
            if state == JobState.SUCCEEDED and job.cancel_requested:
                state = JobState.CANCELLED
            if state == JobState.SUCCEEDED:
                redacted_result = cast(
                    "dict[str, JsonValue]",
                    self._redactor.redact_mapping(result),
                )
                updated = replace_model(
                    job,
                    state=state,
                    progress=100.0,
                    result=redacted_result,
                    error=None,
                    finished_at=now,
                    updated_at=now,
                )
            elif state == JobState.FAILED:
                updated = replace_model(
                    job,
                    state=state,
                    error=error
                    or JobError(code="JOB_FAILED", message="Job failed without error details."),
                    finished_at=now,
                    updated_at=now,
                )
            else:
                updated = replace_model(
                    job,
                    state=JobState.CANCELLED,
                    finished_at=now,
                    updated_at=now,
                )
            repo.update(updated)

    def _to_job_error(self, exc: Exception) -> JobError:
        if isinstance(exc, JobHandlerError):
            code = exc.code if self._valid_code(exc.code) else "JOB_HANDLER_ERROR"
            message = exc.message
            raw_details: Mapping[str, Any] = exc.details
        else:
            code = "JOB_HANDLER_ERROR"
            message = f"{type(exc).__name__}: {exc}"
            raw_details = {}
        redacted_details = cast("dict[str, JsonValue]", self._redactor.redact_mapping(raw_details))
        safe_message = self._redactor.redact_text(message)[:4000] or "Job handler failed."
        return JobError(code=code, message=safe_message, details=redacted_details)

    @staticmethod
    def _valid_code(code: str) -> bool:
        import re

        return bool(re.fullmatch(r"^[A-Z][A-Z0-9_]{2,63}$", code))

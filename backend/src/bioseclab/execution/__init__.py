"""Safe execution abstraction for approved external tools and containers."""

from bioseclab.execution.contracts import (
    BackendKind,
    ExecutionInput,
    ExecutionOutput,
    ExecutionRequest,
    ExecutionResult,
    IsolationLevel,
)
from bioseclab.execution.errors import (
    ExecutableNotAllowedError,
    ExecutionBackendUnavailableError,
    ExecutionError,
    ImageNotAllowedError,
    InvalidExecutionRequestError,
    ProcessStartError,
    WorkspaceError,
)
from bioseclab.execution.local import LOCAL_ISOLATION_WARNING, LocalSubprocessBackend
from bioseclab.execution.podman import (
    PODMAN_ISOLATION_WARNING,
    PodmanBackend,
    build_podman_run_argv,
)

__all__ = [
    "LOCAL_ISOLATION_WARNING",
    "PODMAN_ISOLATION_WARNING",
    "BackendKind",
    "ExecutableNotAllowedError",
    "ExecutionBackendUnavailableError",
    "ExecutionError",
    "ExecutionInput",
    "ExecutionOutput",
    "ExecutionRequest",
    "ExecutionResult",
    "ImageNotAllowedError",
    "InvalidExecutionRequestError",
    "IsolationLevel",
    "LocalSubprocessBackend",
    "PodmanBackend",
    "ProcessStartError",
    "WorkspaceError",
    "build_podman_run_argv",
]

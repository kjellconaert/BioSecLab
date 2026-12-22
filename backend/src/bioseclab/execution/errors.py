"""Execution layer errors."""

from __future__ import annotations

from bioseclab.errors import BioSecLabError


class ExecutionError(BioSecLabError):
    code = "EXECUTION_ERROR"


class ExecutableNotAllowedError(ExecutionError):
    code = "EXECUTABLE_NOT_ALLOWED"


class ImageNotAllowedError(ExecutionError):
    code = "IMAGE_NOT_ALLOWED"


class ExecutionBackendUnavailableError(ExecutionError):
    code = "EXECUTION_BACKEND_UNAVAILABLE"


class InvalidExecutionRequestError(ExecutionError):
    code = "INVALID_EXECUTION_REQUEST"


class WorkspaceError(ExecutionError):
    code = "WORKSPACE_ERROR"


class ProcessStartError(ExecutionError):
    code = "EXECUTION_START_FAILED"

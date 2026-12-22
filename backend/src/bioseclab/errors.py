"""Shared application error types with stable error codes."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


class BioSecLabError(Exception):
    """Base error with a stable code and a safe, actionable message."""

    code: str = "BIOSECLAB_ERROR"

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        if code is not None:
            self.code = code
        self.details: dict[str, Any] = dict(details or {})


class NotFoundError(BioSecLabError):
    code = "NOT_FOUND"


class ConflictError(BioSecLabError):
    code = "CONFLICT"


class InputValidationError(BioSecLabError):
    code = "INVALID_INPUT"


class PayloadTooLargeError(BioSecLabError):
    code = "FILE_TOO_LARGE"

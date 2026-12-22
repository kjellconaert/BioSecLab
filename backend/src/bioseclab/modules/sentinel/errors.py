"""Sentinel and intake error types."""

from __future__ import annotations

from bioseclab.errors import BioSecLabError


class SentinelError(BioSecLabError):
    code = "SENTINEL_ERROR"


class IntakeError(SentinelError):
    code = "INTAKE_FAILED"


class IntakeSourceError(IntakeError):
    code = "INTAKE_SOURCE_INVALID"


class IntakeSizeLimitError(IntakeError):
    code = "FILE_TOO_LARGE"


class ArtifactStoreError(SentinelError):
    code = "ARTIFACT_STORE_ERROR"


class ScanLimitError(SentinelError):
    code = "SCAN_LIMIT_EXCEEDED"

"""Reporting and evidence-export errors."""

from __future__ import annotations

from bioseclab.errors import BioSecLabError


class ReportingError(BioSecLabError):
    code = "REPORTING_ERROR"


class BundleVerificationError(ReportingError):
    code = "BUNDLE_VERIFICATION_ERROR"

"""LabRange fixture catalogue errors."""

from __future__ import annotations

from bioseclab.errors import BioSecLabError


class LabRangeError(BioSecLabError):
    code = "LABRANGE_ERROR"


class LabRangeCatalogueError(LabRangeError):
    code = "LABRANGE_CATALOGUE_INVALID"

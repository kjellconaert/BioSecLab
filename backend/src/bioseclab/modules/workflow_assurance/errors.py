"""Workflow Assurance errors."""

from __future__ import annotations

from bioseclab.errors import BioSecLabError


class WorkflowAssuranceError(BioSecLabError):
    code = "WORKFLOW_ASSURANCE_ERROR"


class WorkflowImportError(WorkflowAssuranceError):
    code = "WORKFLOW_IMPORT_INVALID"

"""Versioned JSON Schema generation for BioSecLab report and bundle contracts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from bioseclab.modules.chaos_lab.models import ExperimentReport
from bioseclab.modules.gate.models import GateEvaluationReport
from bioseclab.modules.reporting.models import (
    BundleExportResult,
    BundleRequest,
    BundleVerificationReport,
    EvidenceBundleManifest,
    ReportEnvelope,
)
from bioseclab.modules.sentinel.models import ParserComparisonResult, SentinelReport
from bioseclab.modules.workflow_assurance.models import WorkflowImportReport

SCHEMA_DRAFT = "https://json-schema.org/draft/2020-12/schema"


def report_schema_documents() -> dict[str, dict[str, Any]]:
    """Return deterministic JSON Schema documents keyed by file name."""
    models: dict[str, type[Any]] = {
        "report-envelope.v1.json": ReportEnvelope,
        "report-bundle-request.v1.json": BundleRequest,
        "report-bundle-export-result.v1.json": BundleExportResult,
        "evidence-bundle-manifest.v1.json": EvidenceBundleManifest,
        "evidence-bundle-verification.v1.json": BundleVerificationReport,
        "sentinel-report.v1.json": SentinelReport,
        "parser-comparison.v1.json": ParserComparisonResult,
        "workflow-assurance-report.v1.json": WorkflowImportReport,
        "chaos-experiment-report.v1.json": ExperimentReport,
        "gate-evaluation-report.v1.json": GateEvaluationReport,
    }
    documents: dict[str, dict[str, Any]] = {}
    for filename, model in sorted(models.items()):
        schema = model.model_json_schema()
        schema.setdefault("$schema", SCHEMA_DRAFT)
        documents[filename] = schema
    return documents


def serialize_schema(schema: dict[str, Any]) -> str:
    return json.dumps(schema, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def write_report_schemas(output_dir: Path | str, *, version: str = "v1") -> list[Path]:
    root = Path(output_dir) / version
    root.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for filename, schema in report_schema_documents().items():
        target = root / filename
        target.write_text(serialize_schema(schema), encoding="utf-8", newline="\n")
        written.append(target)
    return written

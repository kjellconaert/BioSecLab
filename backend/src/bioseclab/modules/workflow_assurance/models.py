"""Versioned Workflow Assurance result contracts."""

from __future__ import annotations

from typing import Literal

from pydantic import AwareDatetime, Field, JsonValue

from bioseclab.domain import (
    SCHEMA_VERSION,
    ContractModel,
    EvidenceRecord,
    ProvenanceEdge,
    ProvenanceNodeType,
    ResultState,
    SchemaVersion,
    WorkflowRun,
)

WORKFLOW_PLUGIN_ID = "bioseclab.workflow-assurance"
WORKFLOW_PLUGIN_VERSION = "0.1.0"
REPRODUCIBILITY_STATEMENT = (
    "Imported provenance fields do not demonstrate reproducibility. Reproducibility needs "
    "a controlled re-execution comparison and is not assessed by this import."
)


class ProvenanceNode(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    node_id: str = Field(min_length=1, max_length=512)
    node_type: ProvenanceNodeType
    attributes: dict[str, JsonValue] = Field(default_factory=dict)


class ProvenanceGraph(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    workflow_run_id: str
    nodes: list[ProvenanceNode] = Field(default_factory=list)
    edges: list[ProvenanceEdge] = Field(default_factory=list)
    missing_fields: list[str] = Field(default_factory=list)
    inferred_fields: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    reproducibility_status: Literal["NOT_ASSESSED"] = "NOT_ASSESSED"
    reproducibility_statement: str = REPRODUCIBILITY_STATEMENT


class ProvenancePath(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    workflow_run_id: str
    start_node_id: str
    target_node_id: str | None = None
    found: bool
    node_ids: list[str] = Field(default_factory=list)
    edges: list[ProvenanceEdge] = Field(default_factory=list)


class WorkflowFieldComparison(ContractModel):
    field: str = Field(min_length=1, max_length=128)
    equal: bool
    left: JsonValue | None = None
    right: JsonValue | None = None


class WorkflowComparisonReport(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    report_type: Literal["workflow_comparison"] = "workflow_comparison"
    generated_at: AwareDatetime
    left_run_id: str
    right_run_id: str
    comparison_state: Literal["MATCH", "DIFFERENCES"]
    compared_fields: list[str] = Field(default_factory=list)
    differences: list[WorkflowFieldComparison] = Field(default_factory=list)
    left_missing_fields: list[str] = Field(default_factory=list)
    right_missing_fields: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    notice: str = (
        "Comparison checks stored import fields only. Matching fields do not demonstrate "
        "reproducibility; reproducibility remains NOT_ASSESSED."
    )


class WorkflowImportReport(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    report_type: Literal["workflow_assurance"] = "workflow_assurance"
    generated_at: AwareDatetime
    workflow_run: WorkflowRun
    evidence: list[EvidenceRecord] = Field(default_factory=list)
    nodes: list[ProvenanceNode] = Field(default_factory=list)
    edges: list[ProvenanceEdge] = Field(default_factory=list)
    missing_fields: list[str] = Field(default_factory=list)
    inferred_fields: list[str] = Field(default_factory=list)
    inferred_edge_count: int = 0
    result_state: ResultState = ResultState.NOT_RUN
    reproducibility_status: Literal["NOT_ASSESSED"] = "NOT_ASSESSED"
    reproducibility_statement: str = REPRODUCIBILITY_STATEMENT
    limitations: list[str] = Field(default_factory=list)

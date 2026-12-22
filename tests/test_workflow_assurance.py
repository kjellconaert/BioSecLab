from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy.orm import Session, sessionmaker

from bioseclab.config import Settings
from bioseclab.core.audit import AuditService
from bioseclab.core.redaction import SecretRedactor
from bioseclab.domain import ProvenanceNodeType, ResultState
from bioseclab.modules.workflow_assurance import (
    REPRODUCIBILITY_STATEMENT,
    WorkflowAssuranceService,
    WorkflowImportError,
)
from bioseclab.persistence.database import session_scope
from bioseclab.persistence.repositories import AuditEventRepository

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "workflow"
_SECRETS = (
    "NEXTFLOW_SECRET_PASSWORD_123",
    "NEXTFLOW_SECRET_API_KEY_456",
    "NEXTFLOW_SECRET_LOG_PASSWORD_789",
    "SNAKEMAKE_SECRET_TOKEN_123",
    "SNAKEMAKE_SECRET_PASSWORD_456",
    "SNAKEMAKE_SECRET_LOG_789",
    "METADATA_SECRET_PASSWORD",
)


@pytest.fixture
def workflow_service(
    session_factory: sessionmaker[Session],
    audit_service: AuditService,
    settings: Settings,
    redactor: SecretRedactor,
) -> WorkflowAssuranceService:
    return WorkflowAssuranceService(
        session_factory, audit=audit_service, settings=settings, redactor=redactor
    )


def _node_id(report, node_type: ProvenanceNodeType, *, contains: str = "") -> str:
    for node in report.nodes:
        if node.node_type == node_type and contains in node.node_id:
            return node.node_id
    raise AssertionError(f"Missing {node_type.value} node containing {contains!r}")


def test_nextflow_import_captures_metadata_graph_and_redacts_secrets(
    workflow_service: WorkflowAssuranceService,
    session_factory: sessionmaker[Session],
) -> None:
    report = workflow_service.import_run(
        FIXTURES / "nextflow_complete",
        actor="workflow-test",
        context={"pipeline": "demo", "api_token": "IMPORT_CONTEXT_SECRET"},
    )
    run = report.workflow_run
    assert report.result_state == ResultState.PASS
    assert report.missing_fields == []
    assert report.inferred_fields == []
    assert run.platform.value == "nextflow"
    assert run.workflow_name == "nf-core/demo"
    assert run.source_revision == "abc1234def5678"
    assert run.exit_status == 0
    assert run.config_fingerprint is not None and len(run.config_fingerprint) == 64
    assert run.parameter_fingerprint is not None and len(run.parameter_fingerprint) == 64
    assert len(run.input_artifact_digests) == 1
    assert len(run.output_artifact_digests) == 1
    assert run.started_at is not None and run.completed_at is not None

    metadata = run.metadata
    assert metadata["parameters"]["password"] == "[REDACTED]"
    assert metadata["params"]["password"] == "[REDACTED]"
    tools = {(item["name"], item["version"]) for item in metadata["tools"]}
    assert ("samtools", "1.18") in tools
    assert ("nextflow", "24.10.0") in tools
    containers = metadata["containers"]
    assert len(containers) == 1
    assert containers[0]["pinned"] is True
    assert len(containers[0]["digest"]) == 64
    references = metadata["references"]
    assert references and references[0]["sha256"]
    assert metadata["execution"]["sources"]
    assert "password=[REDACTED]" in "\n".join(metadata["execution"]["log_excerpts"])
    assert metadata["reproducibility_status"] == "NOT_ASSESSED"
    assert metadata["reproducibility_statement"] == REPRODUCIBILITY_STATEMENT
    assert report.reproducibility_status == "NOT_ASSESSED"
    assert "not assessed" in report.reproducibility_statement.lower()

    serialized = report.model_dump_json()
    for secret in (*_SECRETS, "IMPORT_CONTEXT_SECRET"):
        assert secret not in serialized

    evidence = report.evidence[0]
    assert evidence.check_name == "workflow.import"
    assert evidence.plugin_id == "bioseclab.workflow-assurance"
    assert evidence.result_state == ResultState.PASS
    assert evidence.details["reproducibility_status"] == "NOT_ASSESSED"
    assert "NOT assessed" in (evidence.summary or "")

    node_types = {node.node_type for node in report.nodes}
    assert {
        ProvenanceNodeType.ARTIFACT,
        ProvenanceNodeType.WORKFLOW,
        ProvenanceNodeType.TASK,
        ProvenanceNodeType.TOOL,
        ProvenanceNodeType.ENVIRONMENT,
        ProvenanceNodeType.OUTPUT,
        ProvenanceNodeType.REFERENCE,
    } <= node_types
    relations = {edge.relation for edge in report.edges}
    assert {
        "consumed_by",
        "instantiated_as",
        "contains_task",
        "uses_tool",
        "runs_in",
        "available_in",
        "declares_tool",
        "declares_environment",
        "uses_reference",
        "produces_output",
        "produces",
    } <= relations
    assert all(edge.inferred is False for edge in report.edges)
    assert report.inferred_edge_count == 0

    input_node = _node_id(report, ProvenanceNodeType.ARTIFACT, contains="sha256:")
    output_node = _node_id(report, ProvenanceNodeType.OUTPUT, contains="sha256:")
    task_node = _node_id(report, ProvenanceNodeType.TASK)
    tool_node = _node_id(report, ProvenanceNodeType.TOOL, contains="samtools")
    path = workflow_service.trace(run.workflow_run_id, input_node, output_node)
    assert path.found is True
    assert path.node_ids[0] == input_node
    assert path.node_ids[-1] == output_node
    assert any(edge.relation == "consumed_by" for edge in path.edges)
    assert any(edge.relation == "produces_output" for edge in path.edges)
    task_path = workflow_service.trace(run.workflow_run_id, task_node, output_node)
    assert task_path.found is True
    assert any(edge.relation == "produces" for edge in task_path.edges)
    component = workflow_service.trace(run.workflow_run_id, tool_node)
    assert component.found is True
    assert len(component.edges) == len(report.edges)

    stored_report = workflow_service.get_report(run.workflow_run_id)
    assert stored_report.workflow_run.workflow_run_id == run.workflow_run_id
    stored_graph = workflow_service.get_provenance(run.workflow_run_id)
    assert len(stored_graph.nodes) == len(report.nodes)
    assert len(stored_graph.edges) == len(report.edges)
    assert workflow_service.get_run(run.workflow_run_id).workflow_name == "nf-core/demo"

    with session_scope(session_factory) as session:
        events = AuditEventRepository(session).list_events(limit=20)
    import_events = [event for event in events if event.action.value == "workflow.import"]
    assert import_events
    assert import_events[-1].details["workflow_run_id"] == run.workflow_run_id
    assert import_events[-1].details["context"]["api_token"] == "[REDACTED]"
    assert "IMPORT_CONTEXT_SECRET" not in import_events[-1].model_dump_json()


def test_snakemake_import_parses_config_params_and_logs(
    workflow_service: WorkflowAssuranceService,
) -> None:
    report = workflow_service.import_run(FIXTURES / "snakemake_complete")
    run = report.workflow_run
    assert report.result_state == ResultState.PASS
    assert report.missing_fields == []
    assert report.inferred_fields == []
    assert run.platform.value == "snakemake"
    assert run.workflow_name == "snakemake-demo"
    assert run.source_revision == "def5678abc123"
    assert run.exit_status == 0
    assert run.config_fingerprint is not None
    assert run.parameter_fingerprint is not None
    assert run.metadata["parameters"]["api_token"] == "[REDACTED]"
    assert run.metadata["parameters"]["password"] == "[REDACTED]"
    assert run.metadata["parameters"]["threads"] == 2
    tools = {(item["name"], item["version"]) for item in run.metadata["tools"]}
    assert ("samtools", "1.18") in tools
    assert len(run.metadata["containers"]) == 1
    assert run.metadata["containers"][0]["pinned"] is True
    assert run.input_artifact_digests
    assert run.output_artifact_digests
    assert run.metadata["references"]
    assert "password=[REDACTED]" in "\n".join(run.metadata["execution"]["log_excerpts"])
    serialized = report.model_dump_json()
    for secret in _SECRETS:
        assert secret not in serialized
    node_types = {node.node_type for node in report.nodes}
    assert ProvenanceNodeType.TASK in node_types
    assert ProvenanceNodeType.TOOL in node_types
    assert ProvenanceNodeType.ENVIRONMENT in node_types
    assert ProvenanceNodeType.REFERENCE in node_types


def test_snakemake_nested_config_directory_is_imported(
    workflow_service: WorkflowAssuranceService,
    tmp_path: Path,
) -> None:
    run_dir = tmp_path / "snakemake_nested_config"
    (run_dir / "workflow").mkdir(parents=True)
    (run_dir / "workflow" / "Snakefile").write_text(
        'rule all:\n    input: "results/done.txt"\n', encoding="utf-8"
    )
    (run_dir / "config").mkdir()
    (run_dir / "config" / "config.yaml").write_text(
        "samples: samples.tsv\nthreads: 4\ncontainer: docker://biocontainers/star:2.7.11a\n",
        encoding="utf-8",
    )
    report = workflow_service.import_run(run_dir)
    run = report.workflow_run
    assert run.platform.value == "snakemake"
    assert run.config_fingerprint is not None
    assert "config_fingerprint" not in report.missing_fields
    containers = run.metadata.get("containers") or []
    assert "star" in str(containers)


def test_nextflow_manifest_contributors_do_not_override_workflow_name(
    workflow_service: WorkflowAssuranceService,
    tmp_path: Path,
) -> None:
    run_dir = tmp_path / "nextflow_contributors"
    run_dir.mkdir()
    (run_dir / "main.nf").write_text(
        (FIXTURES / "nextflow_complete" / "main.nf").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (run_dir / "nextflow.config").write_text(
        "manifest {\n"
        "    name = 'nf-core/rnaseq'\n"
        "    contributors = [\n"
        "        [\n"
        "            name: 'Harshil Patel',\n"
        "            contribution: ['author'],\n"
        "        ],\n"
        "        [\n"
        "            name: 'Robert Syme',\n"
        "            contribution: ['author'],\n"
        "        ]\n"
        "    ]\n"
        '    description = """\n'
        "    Long description line.\n"
        "    name: 'Not The Workflow Name'\n"
        '    """\n'
        "}\n",
        encoding="utf-8",
    )
    report = workflow_service.import_run(run_dir)
    run = report.workflow_run
    assert run.platform.value == "nextflow"
    assert run.workflow_name == "nf-core/rnaseq"
    assert "workflow_name" in report.inferred_fields


def test_snakemake_metadata_adapter_marks_inferred_evidence_explicitly(
    workflow_service: WorkflowAssuranceService,
) -> None:
    report = workflow_service.import_run(FIXTURES / "snakemake_metadata")
    run = report.workflow_run
    assert report.result_state == ResultState.WARNING
    assert "config_fingerprint" in run.missing_fields
    assert "parameter_fingerprint" in run.missing_fields
    assert "tools" in run.missing_fields
    assert "workflow_definition" in run.missing_fields
    assert {"exit_status", "task_tools", "task_environments", "tool_environments"} <= set(
        report.inferred_fields
    )
    inferred_edges = [edge for edge in report.edges if edge.inferred]
    assert inferred_edges
    assert any(edge.relation == "uses_tool" and edge.inferred for edge in inferred_edges)
    assert any(edge.relation == "runs_in" and edge.inferred for edge in inferred_edges)
    assert any(edge.relation == "available_in" and edge.inferred for edge in inferred_edges)
    assert any(edge.relation == "produces" and not edge.inferred for edge in report.edges)
    tasks = run.metadata["tasks"]
    assert tasks and tasks[0]["command_sha256"]
    assert "shellcmd" not in tasks[0]
    serialized = report.model_dump_json()
    assert "METADATA_SECRET_PASSWORD" not in serialized
    assert "samtools sort" not in serialized
    assert report.evidence[0].result_state == ResultState.WARNING


def test_missing_provenance_is_explicit_and_not_a_reproducibility_claim(
    workflow_service: WorkflowAssuranceService,
) -> None:
    report = workflow_service.import_run(FIXTURES / "missing_provenance")
    run = report.workflow_run
    assert report.result_state == ResultState.WARNING
    expected_missing = {
        "source_revision",
        "config_fingerprint",
        "parameter_fingerprint",
        "exit_status",
        "started_at",
        "completed_at",
        "input_artifacts",
        "output_artifacts",
        "tools",
        "containers",
        "references",
        "tasks",
        "workflow_definition",
    }
    assert expected_missing <= set(run.missing_fields)
    assert report.missing_fields == run.missing_fields
    assert report.reproducibility_status == "NOT_ASSESSED"
    assert report.reproducibility_statement == REPRODUCIBILITY_STATEMENT
    assert report.evidence[0].result_state == ResultState.WARNING
    assert report.evidence[0].details["reproducibility_status"] == "NOT_ASSESSED"
    assert {node.node_type for node in report.nodes} == {ProvenanceNodeType.WORKFLOW}
    assert [edge.relation for edge in report.edges] == ["instantiated_as"]


def test_workflow_import_rejects_bad_paths_and_unknown_platform(
    workflow_service: WorkflowAssuranceService, tmp_path: Path
) -> None:
    with pytest.raises(WorkflowImportError):
        workflow_service.import_run(tmp_path / "missing-directory")
    empty = tmp_path / "empty-run"
    empty.mkdir()
    with pytest.raises(WorkflowImportError):
        workflow_service.import_run(empty)
    real = tmp_path / "real-run"
    real.mkdir()
    (real / "run-metadata.json").write_text('{"platform":"nextflow"}', encoding="utf-8")
    from support import make_symlink_or_skip

    symlink = tmp_path / "link-run"
    make_symlink_or_skip(real, symlink)
    with pytest.raises(WorkflowImportError):
        workflow_service.import_run(symlink)
    with pytest.raises(WorkflowImportError):
        workflow_service.import_run(real, platform="galaxy")

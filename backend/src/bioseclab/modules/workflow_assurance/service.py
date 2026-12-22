"""Workflow Assurance orchestration: import, provenance graph, and traversal."""

from __future__ import annotations

import os
import stat
from datetime import datetime
from pathlib import Path
from typing import Any, cast

from pydantic import JsonValue
from sqlalchemy.orm import Session, sessionmaker

from bioseclab.config import Settings
from bioseclab.core.audit import AuditService
from bioseclab.core.redaction import SecretRedactor
from bioseclab.domain import (
    AuditAction,
    EvidenceRecord,
    ProvenanceEdge,
    ProvenanceNodeType,
    ResultState,
    WorkflowPlatform,
    WorkflowRun,
    new_id,
    utc_now,
)
from bioseclab.errors import NotFoundError
from bioseclab.modules.workflow_assurance.adapters import (
    ParsedWorkflow,
    detect_platform,
    parse_workflow_run,
)
from bioseclab.modules.workflow_assurance.errors import WorkflowImportError
from bioseclab.modules.workflow_assurance.models import (
    REPRODUCIBILITY_STATEMENT,
    WORKFLOW_PLUGIN_ID,
    WORKFLOW_PLUGIN_VERSION,
    ProvenanceGraph,
    ProvenanceNode,
    ProvenancePath,
    WorkflowComparisonReport,
    WorkflowFieldComparison,
    WorkflowImportReport,
)
from bioseclab.persistence.database import session_scope
from bioseclab.persistence.repositories import (
    EvidenceRecordRepository,
    ProvenanceEdgeRepository,
    WorkflowRunRepository,
)

_GRAPH_LIMITATIONS = [
    "Provenance links come from imported run metadata and reports; missing links stay absent.",
    "Marked inferred links are guesses from names or log lines, not verified execution facts.",
    REPRODUCIBILITY_STATEMENT,
]


def _node_token(value: Any, *, fallback: str = "unknown", limit: int = 180) -> str:
    text = str(value or "").strip()
    cleaned = "".join(ch if ch.isalnum() or ch in "._:@+-" else "_" for ch in text)
    cleaned = cleaned.strip("_")[:limit]
    return cleaned or fallback


def _env_id_for_reference(reference: str) -> str:
    base = reference.split("@", 1)[0]
    return f"environment:container:{_node_token(base)}"


def _match_container(reference: str, containers: list[dict[str, Any]]) -> dict[str, Any] | None:
    base = reference.split("@", 1)[0]
    for item in containers:
        if str(item.get("reference", "")).split("@", 1)[0] == base:
            return item
    return None


def _match_tool(name: str, tools: list[dict[str, Any]]) -> dict[str, Any] | None:
    target = name.strip().lower()
    for item in tools:
        if str(item.get("name", "")).strip().lower() == target:
            return item
    return None


def _build_provenance_graph(
    parsed: ParsedWorkflow,
    *,
    workflow_run_id: str,
    evidence_id: str,
    timestamp: datetime,
) -> tuple[list[ProvenanceNode], list[ProvenanceEdge], list[str]]:
    metadata = parsed.metadata
    platform = parsed.platform.value
    nodes: dict[str, ProvenanceNode] = {}
    edges: dict[tuple[str, str, str, str, str], ProvenanceEdge] = {}
    inferred_fields: set[str] = set()

    def add_node(
        node_id: str,
        node_type: ProvenanceNodeType,
        attributes: dict[str, Any],
    ) -> str:
        clean_id = node_id[:512]
        clean_attrs: dict[str, JsonValue] = {k: v for k, v in attributes.items()}
        if clean_id in nodes:
            current = dict(nodes[clean_id].attributes)
            for key, value in clean_attrs.items():
                if key not in current or current[key] is None:
                    current[key] = value
            nodes[clean_id] = nodes[clean_id].model_copy(update={"attributes": current})
        else:
            nodes[clean_id] = ProvenanceNode(
                node_id=clean_id, node_type=node_type, attributes=clean_attrs
            )
        return clean_id

    def add_edge(
        source_type: ProvenanceNodeType,
        source_id: str,
        target_type: ProvenanceNodeType,
        target_id: str,
        relation: str,
        *,
        inferred: bool = False,
    ) -> None:
        key = (source_type.value, source_id, target_type.value, target_id, relation)
        existing = edges.get(key)
        if existing is not None:
            if existing.inferred and not inferred:
                edges[key] = existing.model_copy(update={"inferred": False})
            return
        edges[key] = ProvenanceEdge(
            edge_id=new_id(),
            workflow_run_id=workflow_run_id,
            source_type=source_type,
            source_id=source_id,
            target_type=target_type,
            target_id=target_id,
            relation=relation,
            inferred=inferred,
            evidence_refs=[evidence_id],
            created_at=timestamp,
        )

    definition = metadata.get("workflow_definition")
    definition_dict = definition if isinstance(definition, dict) else {}
    definition_name = parsed.workflow_name or "unknown-workflow"
    definition_rev = parsed.source_revision or "norev"
    definition_id = add_node(
        f"workflow_definition:{platform}:{_node_token(definition_name)}:{_node_token(definition_rev)}",
        ProvenanceNodeType.WORKFLOW,
        {
            "node_kind": "workflow_definition",
            "platform": platform,
            "name": definition_name,
            "revision": parsed.source_revision,
            "files": definition_dict.get("files", []),
        },
    )
    run_node_id = add_node(
        f"workflow_run:{workflow_run_id}",
        ProvenanceNodeType.WORKFLOW,
        {
            "node_kind": "workflow_run",
            "platform": platform,
            "workflow_name": parsed.workflow_name,
            "source_revision": parsed.source_revision,
            "exit_status": parsed.exit_status,
        },
    )
    add_edge(
        ProvenanceNodeType.WORKFLOW,
        definition_id,
        ProvenanceNodeType.WORKFLOW,
        run_node_id,
        "instantiated_as",
    )

    output_nodes_by_digest: dict[str, str] = {}
    output_nodes_by_name: dict[str, str] = {}
    for detail in metadata.get("input_artifacts", []):
        if not isinstance(detail, dict):
            continue
        digest = detail.get("sha256")
        detail_name = detail.get("name")
        if isinstance(digest, str) and len(digest) == 64:
            input_id = add_node(
                f"artifact:sha256:{digest}",
                ProvenanceNodeType.ARTIFACT,
                {
                    "sha256": digest,
                    "name": detail_name,
                    "size_bytes": detail.get("size_bytes"),
                    "direction": "input",
                    "source": detail.get("source"),
                },
            )
            add_edge(
                ProvenanceNodeType.ARTIFACT,
                input_id,
                ProvenanceNodeType.WORKFLOW,
                definition_id,
                "consumed_by",
            )
        else:
            input_id = add_node(
                f"artifact:name:{_node_token(detail_name, fallback='unknown-input')}",
                ProvenanceNodeType.ARTIFACT,
                {
                    "sha256": None,
                    "name": detail_name,
                    "size_bytes": detail.get("size_bytes"),
                    "direction": "input",
                    "source": detail.get("source"),
                },
            )
            add_edge(
                ProvenanceNodeType.ARTIFACT,
                input_id,
                ProvenanceNodeType.WORKFLOW,
                definition_id,
                "consumed_by",
                inferred=True,
            )
            inferred_fields.add("input_artifacts")

    for detail in metadata.get("output_artifacts", []):
        if not isinstance(detail, dict):
            continue
        digest = detail.get("sha256")
        detail_name = detail.get("name")
        if isinstance(digest, str) and len(digest) == 64:
            output_id = add_node(
                f"output:sha256:{digest}",
                ProvenanceNodeType.OUTPUT,
                {
                    "sha256": digest,
                    "name": detail_name,
                    "size_bytes": detail.get("size_bytes"),
                    "direction": "output",
                    "source": detail.get("source"),
                },
            )
            output_nodes_by_digest[digest] = output_id
            add_edge(
                ProvenanceNodeType.WORKFLOW,
                run_node_id,
                ProvenanceNodeType.OUTPUT,
                output_id,
                "produces_output",
            )
        else:
            token = _node_token(detail_name, fallback="unknown-output")
            output_id = add_node(
                f"output:name:{token}",
                ProvenanceNodeType.OUTPUT,
                {
                    "sha256": None,
                    "name": detail_name,
                    "size_bytes": detail.get("size_bytes"),
                    "direction": "output",
                    "source": detail.get("source"),
                },
            )
            output_nodes_by_name[token] = output_id
            add_edge(
                ProvenanceNodeType.WORKFLOW,
                run_node_id,
                ProvenanceNodeType.OUTPUT,
                output_id,
                "produces_output",
                inferred=True,
            )
            inferred_fields.add("output_artifacts")

    tools = [item for item in metadata.get("tools", []) if isinstance(item, dict)]
    containers = [item for item in metadata.get("containers", []) if isinstance(item, dict)]
    references = [item for item in metadata.get("references", []) if isinstance(item, dict)]

    for container in containers:
        reference = str(container.get("reference") or "unknown-container")
        env_id = add_node(
            _env_id_for_reference(reference),
            ProvenanceNodeType.ENVIRONMENT,
            {
                "node_kind": "container",
                "name": reference,
                "reference": reference,
                "tag": container.get("tag"),
                "digest": container.get("digest"),
                "pinned": bool(container.get("pinned")),
                "source": container.get("source"),
            },
        )
        add_edge(
            ProvenanceNodeType.WORKFLOW,
            definition_id,
            ProvenanceNodeType.ENVIRONMENT,
            env_id,
            "declares_environment",
        )

    for tool in tools:
        tool_name = str(tool.get("name") or "unknown-tool")
        tool_version = tool.get("version")
        tool_id = add_node(
            f"tool:{_node_token(tool_name)}@{_node_token(tool_version or 'unknown')}",
            ProvenanceNodeType.TOOL,
            {
                "name": tool_name,
                "version": tool_version,
                "source": tool.get("source"),
                "inferred": bool(tool.get("inferred", False)),
            },
        )
        add_edge(
            ProvenanceNodeType.WORKFLOW,
            definition_id,
            ProvenanceNodeType.TOOL,
            tool_id,
            "declares_tool",
            inferred=bool(tool.get("inferred", False)),
        )
        if tool.get("inferred"):
            inferred_fields.add("tools")

    for ref_item in references:
        ref_name = str(ref_item.get("name") or "reference")
        ref_identity = str(ref_item.get("identity") or ref_item.get("sha256") or "unknown")
        ref_token = _node_token(ref_identity)
        ref_id = add_node(
            f"reference:{_node_token(ref_name)}@{ref_token}",
            ProvenanceNodeType.REFERENCE,
            {
                "name": ref_name,
                "identity": ref_item.get("identity"),
                "sha256": ref_item.get("sha256"),
                "size_bytes": ref_item.get("size_bytes"),
                "source": ref_item.get("source"),
            },
        )
        ref_inferred = bool(ref_item.get("inferred", False))
        add_edge(
            ProvenanceNodeType.WORKFLOW,
            definition_id,
            ProvenanceNodeType.REFERENCE,
            ref_id,
            "uses_reference",
            inferred=ref_inferred,
        )
        if ref_inferred:
            inferred_fields.add("references")

    used_task_ids: set[str] = set()
    for index, task in enumerate(metadata.get("tasks", [])):
        if not isinstance(task, dict):
            continue
        base_task_token = _node_token(task.get("task_id"), fallback=f"task-{index + 1}")
        task_token = base_task_token
        suffix = 2
        while task_token in used_task_ids:
            task_token = f"{base_task_token}-{suffix}"
            suffix += 1
        used_task_ids.add(task_token)
        task_node_id = add_node(
            f"task:{platform}:{task_token}",
            ProvenanceNodeType.TASK,
            {
                "task_id": task.get("task_id"),
                "name": task.get("name"),
                "status": task.get("status"),
                "exit_status": task.get("exit_status"),
                "started_at": task.get("started_at"),
                "completed_at": task.get("completed_at"),
                "source": task.get("source"),
            },
        )
        add_edge(
            ProvenanceNodeType.WORKFLOW,
            run_node_id,
            ProvenanceNodeType.TASK,
            task_node_id,
            "contains_task",
        )

        explicit_tool = task.get("tool")
        tool_inferred = not (isinstance(explicit_tool, str) and explicit_tool.strip())
        tool_name_raw = explicit_tool if not tool_inferred else (task.get("name") or "unknown-tool")
        tool_name = str(tool_name_raw).strip() or "unknown-tool"
        matched_tool = _match_tool(tool_name, tools)
        tool_version = matched_tool.get("version") if matched_tool else None
        if tool_inferred:
            inferred_fields.add("task_tools")
        tool_id = add_node(
            f"tool:{_node_token(tool_name)}@{_node_token(tool_version or 'unknown')}",
            ProvenanceNodeType.TOOL,
            {
                "name": tool_name,
                "version": tool_version,
                "source": "task" if not tool_inferred else "inferred_from_task_name",
                "inferred": tool_inferred,
            },
        )
        add_edge(
            ProvenanceNodeType.TASK,
            task_node_id,
            ProvenanceNodeType.TOOL,
            tool_id,
            "uses_tool",
            inferred=tool_inferred,
        )

        raw_environment = task.get("environment") or task.get("container")
        env_inferred = not (isinstance(raw_environment, str) and raw_environment.strip())
        if not env_inferred:
            env_text = str(raw_environment).strip()
            container_match = _match_container(env_text, containers)
            if container_match is not None or "/" in env_text or "@sha256:" in env_text:
                env_id = add_node(
                    _env_id_for_reference(env_text),
                    ProvenanceNodeType.ENVIRONMENT,
                    {
                        "node_kind": "container",
                        "name": env_text.split("@", 1)[0],
                        "reference": env_text.split("@", 1)[0],
                        "digest": (container_match.get("digest") if container_match else None),
                        "pinned": bool(container_match and container_match.get("pinned")),
                    },
                )
            else:
                env_id = add_node(
                    f"environment:{_node_token(env_text)}",
                    ProvenanceNodeType.ENVIRONMENT,
                    {"node_kind": "named_environment", "name": env_text},
                )
        else:
            env_id = add_node(
                "environment:local",
                ProvenanceNodeType.ENVIRONMENT,
                {"node_kind": "local_unspecified", "name": "local"},
            )
            inferred_fields.add("task_environments")
        add_edge(
            ProvenanceNodeType.TASK,
            task_node_id,
            ProvenanceNodeType.ENVIRONMENT,
            env_id,
            "runs_in",
            inferred=env_inferred,
        )
        availability_inferred = tool_inferred or env_inferred
        add_edge(
            ProvenanceNodeType.TOOL,
            tool_id,
            ProvenanceNodeType.ENVIRONMENT,
            env_id,
            "available_in",
            inferred=availability_inferred,
        )
        if availability_inferred:
            inferred_fields.add("tool_environments")

        for task_output in task.get("outputs", []) if isinstance(task.get("outputs"), list) else []:
            if not isinstance(task_output, dict):
                continue
            output_digest = task_output.get("sha256")
            if isinstance(output_digest, str) and len(output_digest) == 64:
                existing_output_id = output_nodes_by_digest.get(output_digest)
                if existing_output_id is None:
                    existing_output_id = add_node(
                        f"output:sha256:{output_digest}",
                        ProvenanceNodeType.OUTPUT,
                        {
                            "sha256": output_digest,
                            "name": task_output.get("name"),
                            "size_bytes": task_output.get("size_bytes"),
                            "direction": "output",
                            "source": task_output.get("source"),
                        },
                    )
                    output_nodes_by_digest[output_digest] = existing_output_id
                    add_edge(
                        ProvenanceNodeType.WORKFLOW,
                        run_node_id,
                        ProvenanceNodeType.OUTPUT,
                        existing_output_id,
                        "produces_output",
                        inferred=True,
                    )
                add_edge(
                    ProvenanceNodeType.TASK,
                    task_node_id,
                    ProvenanceNodeType.OUTPUT,
                    existing_output_id,
                    "produces",
                )
            else:
                token = _node_token(task_output.get("name"), fallback="unknown-output")
                existing_named_output_id = output_nodes_by_name.get(token)
                if existing_named_output_id is None:
                    existing_named_output_id = add_node(
                        f"output:name:{token}",
                        ProvenanceNodeType.OUTPUT,
                        {
                            "sha256": None,
                            "name": task_output.get("name"),
                            "size_bytes": task_output.get("size_bytes"),
                            "direction": "output",
                            "source": task_output.get("source"),
                        },
                    )
                    output_nodes_by_name[token] = existing_named_output_id
                add_edge(
                    ProvenanceNodeType.TASK,
                    task_node_id,
                    ProvenanceNodeType.OUTPUT,
                    existing_named_output_id,
                    "produces",
                    inferred=True,
                )
                inferred_fields.add("output_artifacts")

    return list(nodes.values()), list(edges.values()), sorted(inferred_fields)


class WorkflowAssuranceService:
    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        audit: AuditService,
        settings: Settings,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._audit = audit
        self._settings = settings
        self._redactor = redactor or SecretRedactor()

    def import_run(
        self,
        run_directory: Path | str,
        *,
        platform: WorkflowPlatform | str | None = None,
        actor: str = "local-operator",
        context: dict[str, Any] | None = None,
    ) -> WorkflowImportReport:
        base = Path(run_directory)
        try:
            info = os.lstat(base)
        except OSError as exc:
            raise WorkflowImportError(
                "Workflow run directory does not exist or is not readable.",
                code="WORKFLOW_RUN_DIRECTORY_MISSING",
            ) from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise WorkflowImportError(
                "Workflow run path must be a real directory, not a symlink or file.",
                code="WORKFLOW_RUN_DIRECTORY_INVALID",
            )
        base = base.resolve()
        if platform is None:
            resolved_platform = detect_platform(base, self._settings, self._redactor)
        elif isinstance(platform, WorkflowPlatform):
            resolved_platform = platform
        else:
            try:
                resolved_platform = WorkflowPlatform(str(platform).strip().lower())
            except ValueError as exc:
                raise WorkflowImportError(
                    f"Unsupported workflow platform '{platform}'.",
                    code="WORKFLOW_PLATFORM_UNSUPPORTED",
                ) from exc
        parsed = parse_workflow_run(
            base,
            platform=resolved_platform,
            settings=self._settings,
            redactor=self._redactor,
        )
        imported_at = utc_now()
        workflow_run_id = new_id()
        evidence_id = new_id()
        nodes, edges, graph_inferred = _build_provenance_graph(
            parsed,
            workflow_run_id=workflow_run_id,
            evidence_id=evidence_id,
            timestamp=imported_at,
        )
        inferred_fields = sorted(set(parsed.inferred_fields) | set(graph_inferred))
        metadata = dict(parsed.metadata)
        metadata["inferred_fields"] = cast("list[JsonValue]", inferred_fields)
        metadata["missing_fields"] = cast("list[JsonValue]", parsed.missing_fields)
        metadata["provenance_nodes"] = cast(
            "list[JsonValue]",
            [node.model_dump(mode="json") for node in nodes],
        )
        metadata["graph_summary"] = {
            "node_count": len(nodes),
            "edge_count": len(edges),
            "inferred_edge_count": sum(1 for edge in edges if edge.inferred),
        }
        parse_errors = metadata.get("parse_errors")
        warnings = metadata.get("warnings")
        if isinstance(parse_errors, list) and parse_errors:
            result_state = ResultState.ERROR
        elif parsed.missing_fields or inferred_fields:
            result_state = ResultState.WARNING
        else:
            result_state = ResultState.PASS
        workflow_run = WorkflowRun(
            workflow_run_id=workflow_run_id,
            platform=parsed.platform,
            workflow_name=parsed.workflow_name,
            source_revision=parsed.source_revision,
            config_fingerprint=parsed.config_fingerprint,
            parameter_fingerprint=parsed.parameter_fingerprint,
            exit_status=parsed.exit_status,
            started_at=parsed.started_at,
            completed_at=parsed.completed_at,
            imported_at=imported_at,
            input_artifact_digests=parsed.input_artifact_digests,
            output_artifact_digests=parsed.output_artifact_digests,
            missing_fields=parsed.missing_fields,
            metadata=cast("dict[str, JsonValue]", metadata),
        )
        summary = (
            f"Imported read-only {parsed.platform.value} metadata: "
            f"{len(nodes)} nodes, {len(edges)} edges, {len(parsed.missing_fields)} missing fields. "
            "Reproducibility is NOT assessed."
        )
        limitations = list(_GRAPH_LIMITATIONS)
        evidence = EvidenceRecord(
            evidence_id=evidence_id,
            workflow_run_id=workflow_run_id,
            check_name="workflow.import",
            plugin_id=WORKFLOW_PLUGIN_ID,
            plugin_version=WORKFLOW_PLUGIN_VERSION,
            configuration={
                "adapter": f"{parsed.platform.value}:read_only",
                "max_file_bytes": self._settings.workflow_max_file_bytes,
                "max_files": self._settings.workflow_max_files,
                "selected_platform": parsed.platform.value,
            },
            result_state=result_state,
            summary=summary[:4000],
            details={
                "workflow_run_id": workflow_run_id,
                "platform": parsed.platform.value,
                "workflow_name": parsed.workflow_name,
                "source_revision": parsed.source_revision,
                "config_fingerprint": parsed.config_fingerprint,
                "parameter_fingerprint": parsed.parameter_fingerprint,
                "exit_status": parsed.exit_status,
                "started_at": (
                    parsed.started_at.isoformat() if parsed.started_at is not None else None
                ),
                "completed_at": (
                    parsed.completed_at.isoformat() if parsed.completed_at is not None else None
                ),
                "missing_fields": cast("list[JsonValue]", parsed.missing_fields),
                "inferred_fields": cast("list[JsonValue]", inferred_fields),
                "input_artifact_digests": cast("list[JsonValue]", parsed.input_artifact_digests),
                "output_artifact_digests": cast("list[JsonValue]", parsed.output_artifact_digests),
                "sources": cast(
                    "list[JsonValue]", metadata.get("execution", {}).get("sources", [])
                ),
                "task_count": len(parsed.metadata.get("tasks", [])),
                "tool_count": len(parsed.metadata.get("tools", [])),
                "container_count": len(parsed.metadata.get("containers", [])),
                "reference_count": len(parsed.metadata.get("references", [])),
                "node_count": len(nodes),
                "edge_count": len(edges),
                "inferred_edge_count": sum(1 for edge in edges if edge.inferred),
                "parse_errors": cast(
                    "list[JsonValue]",
                    parse_errors if isinstance(parse_errors, list) else [],
                ),
                "warnings": cast("list[JsonValue]", warnings if isinstance(warnings, list) else []),
                "reproducibility_status": "NOT_ASSESSED",
                "reproducibility_statement": REPRODUCIBILITY_STATEMENT,
            },
            limitations=limitations,
            created_at=imported_at,
        )
        with session_scope(self._session_factory) as session:
            WorkflowRunRepository(session).add(workflow_run)
            EvidenceRecordRepository(session).add(evidence)
            edge_repo = ProvenanceEdgeRepository(session)
            for edge in edges:
                edge_repo.add(edge)
        self._audit.record(
            action=AuditAction.WORKFLOW_IMPORT,
            actor=actor[:128] or "local-operator",
            entity_type="workflow_run",
            entity_id=workflow_run_id,
            details={
                "workflow_run_id": workflow_run_id,
                "platform": parsed.platform.value,
                "evidence_id": evidence_id,
                "result_state": result_state.value,
                "missing_fields": parsed.missing_fields,
                "inferred_fields": inferred_fields,
                "context": self._redactor.redact_mapping(context or {}),
                "workflow_directory": base.name,
            },
            occurred_at=imported_at,
        )
        return WorkflowImportReport(
            generated_at=imported_at,
            workflow_run=workflow_run,
            evidence=[evidence],
            nodes=nodes,
            edges=edges,
            missing_fields=parsed.missing_fields,
            inferred_fields=inferred_fields,
            inferred_edge_count=sum(1 for edge in edges if edge.inferred),
            result_state=result_state,
            limitations=limitations,
        )

    def get_run(self, workflow_run_id: str) -> WorkflowRun:
        with session_scope(self._session_factory) as session:
            run = WorkflowRunRepository(session).get(workflow_run_id)
        if run is None:
            raise NotFoundError(f"Workflow run '{workflow_run_id}' was not found.")
        return run

    def list_runs(self, *, limit: int = 1000, offset: int = 0) -> list[WorkflowRun]:
        with session_scope(self._session_factory) as session:
            return WorkflowRunRepository(session).list_all(limit=limit, offset=offset)

    def compare_runs(self, left_run_id: str, right_run_id: str) -> WorkflowComparisonReport:
        left = self.get_run(left_run_id)
        right = self.get_run(right_run_id)
        fields = [
            "platform",
            "workflow_name",
            "source_revision",
            "config_fingerprint",
            "parameter_fingerprint",
            "exit_status",
            "input_artifact_digests",
            "output_artifact_digests",
            "missing_fields",
            "tools",
            "containers",
            "references",
        ]

        def comparable(run: WorkflowRun) -> dict[str, Any]:
            metadata = run.metadata
            return {
                "platform": run.platform.value,
                "workflow_name": run.workflow_name,
                "source_revision": run.source_revision,
                "config_fingerprint": run.config_fingerprint,
                "parameter_fingerprint": run.parameter_fingerprint,
                "exit_status": run.exit_status,
                "input_artifact_digests": sorted(run.input_artifact_digests),
                "output_artifact_digests": sorted(run.output_artifact_digests),
                "missing_fields": sorted(run.missing_fields),
                "tools": metadata.get("tools", []),
                "containers": metadata.get("containers", []),
                "references": metadata.get("references", []),
            }

        left_values = comparable(left)
        right_values = comparable(right)
        differences: list[WorkflowFieldComparison] = []
        for field in fields:
            left_value = left_values[field]
            right_value = right_values[field]
            if left_value != right_value:
                differences.append(
                    WorkflowFieldComparison(
                        field=field,
                        equal=False,
                        left=cast("JsonValue", left_value),
                        right=cast("JsonValue", right_value),
                    )
                )
        return WorkflowComparisonReport(
            generated_at=utc_now(),
            left_run_id=left.workflow_run_id,
            right_run_id=right.workflow_run_id,
            comparison_state="MATCH" if not differences else "DIFFERENCES",
            compared_fields=fields,
            differences=differences,
            left_missing_fields=list(left.missing_fields),
            right_missing_fields=list(right.missing_fields),
            limitations=list(_GRAPH_LIMITATIONS),
        )

    def get_report(self, workflow_run_id: str) -> WorkflowImportReport:
        with session_scope(self._session_factory) as session:
            run = WorkflowRunRepository(session).get(workflow_run_id)
            if run is None:
                raise NotFoundError(f"Workflow run '{workflow_run_id}' was not found.")
            evidence = EvidenceRecordRepository(session).list_by_workflow(workflow_run_id)
            edges = ProvenanceEdgeRepository(session).list_by_workflow(workflow_run_id)
        raw_nodes = run.metadata.get("provenance_nodes")
        nodes = (
            [ProvenanceNode.model_validate(item) for item in raw_nodes]
            if isinstance(raw_nodes, list)
            else []
        )
        inferred_fields = run.metadata.get("inferred_fields")
        inferred_list = (
            [item for item in inferred_fields if isinstance(item, str)]
            if isinstance(inferred_fields, list)
            else []
        )
        result_state = evidence[-1].result_state if evidence else ResultState.NOT_RUN
        return WorkflowImportReport(
            generated_at=run.imported_at,
            workflow_run=run,
            evidence=evidence,
            nodes=nodes,
            edges=edges,
            missing_fields=run.missing_fields,
            inferred_fields=inferred_list,
            inferred_edge_count=sum(1 for edge in edges if edge.inferred),
            result_state=result_state,
            limitations=list(_GRAPH_LIMITATIONS),
        )

    def get_provenance(self, workflow_run_id: str) -> ProvenanceGraph:
        with session_scope(self._session_factory) as session:
            run = WorkflowRunRepository(session).get(workflow_run_id)
            if run is None:
                raise NotFoundError(f"Workflow run '{workflow_run_id}' was not found.")
            edges = ProvenanceEdgeRepository(session).list_by_workflow(workflow_run_id)
        raw_nodes = run.metadata.get("provenance_nodes")
        nodes = (
            [ProvenanceNode.model_validate(item) for item in raw_nodes]
            if isinstance(raw_nodes, list)
            else []
        )
        inferred_fields = run.metadata.get("inferred_fields")
        inferred_list = (
            [item for item in inferred_fields if isinstance(item, str)]
            if isinstance(inferred_fields, list)
            else []
        )
        return ProvenanceGraph(
            workflow_run_id=workflow_run_id,
            nodes=nodes,
            edges=edges,
            missing_fields=run.missing_fields,
            inferred_fields=inferred_list,
            limitations=list(_GRAPH_LIMITATIONS),
        )

    def trace(
        self,
        workflow_run_id: str,
        start_node_id: str,
        target_node_id: str | None = None,
    ) -> ProvenancePath:
        graph = self.get_provenance(workflow_run_id)
        node_ids = {node.node_id for node in graph.nodes}
        if start_node_id not in node_ids:
            return ProvenancePath(
                workflow_run_id=workflow_run_id,
                start_node_id=start_node_id,
                target_node_id=target_node_id,
                found=False,
            )
        adjacency: dict[str, list[tuple[str, ProvenanceEdge]]] = {}
        for edge in graph.edges:
            adjacency.setdefault(edge.source_id, []).append((edge.target_id, edge))
            adjacency.setdefault(edge.target_id, []).append((edge.source_id, edge))
        if target_node_id is not None and target_node_id not in node_ids:
            return ProvenancePath(
                workflow_run_id=workflow_run_id,
                start_node_id=start_node_id,
                target_node_id=target_node_id,
                found=False,
            )
        if target_node_id is not None and target_node_id == start_node_id:
            return ProvenancePath(
                workflow_run_id=workflow_run_id,
                start_node_id=start_node_id,
                target_node_id=target_node_id,
                found=True,
                node_ids=[start_node_id],
            )
        queue: list[str] = [start_node_id]
        visited: list[str] = [start_node_id]
        parent: dict[str, tuple[str, ProvenanceEdge]] = {}
        while queue:
            current = queue.pop(0)
            if target_node_id is not None and current == target_node_id:
                break
            for neighbor, edge in adjacency.get(current, []):
                if neighbor in parent or neighbor == start_node_id:
                    continue
                parent[neighbor] = (current, edge)
                visited.append(neighbor)
                queue.append(neighbor)
        if target_node_id is not None:
            if target_node_id not in parent:
                return ProvenancePath(
                    workflow_run_id=workflow_run_id,
                    start_node_id=start_node_id,
                    target_node_id=target_node_id,
                    found=False,
                )
            path_nodes: list[str] = [target_node_id]
            path_edges: list[ProvenanceEdge] = []
            cursor = target_node_id
            while cursor != start_node_id:
                previous, edge = parent[cursor]
                path_edges.append(edge)
                path_nodes.append(previous)
                cursor = previous
            path_nodes.reverse()
            path_edges.reverse()
            return ProvenancePath(
                workflow_run_id=workflow_run_id,
                start_node_id=start_node_id,
                target_node_id=target_node_id,
                found=True,
                node_ids=path_nodes,
                edges=path_edges,
            )
        reachable = set(visited)
        component_edges = [
            edge
            for edge in graph.edges
            if edge.source_id in reachable and edge.target_id in reachable
        ]
        return ProvenancePath(
            workflow_run_id=workflow_run_id,
            start_node_id=start_node_id,
            target_node_id=None,
            found=bool(visited),
            node_ids=visited,
            edges=component_edges,
        )

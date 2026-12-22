"""Unified reporting and evidence-export service for all BioSecLab modules."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, cast

from pydantic import JsonValue

from bioseclab import __version__
from bioseclab.config import Settings
from bioseclab.core.redaction import SecretRedactor, build_redactor
from bioseclab.domain import ResultState
from bioseclab.errors import BioSecLabError, NotFoundError
from bioseclab.modules.chaos_lab.service import ChaosLabService
from bioseclab.modules.gate.crypto import GateCrypto
from bioseclab.modules.gate.models import GATE_PLUGIN_ID, GATE_PLUGIN_VERSION
from bioseclab.modules.gate.service import GateService
from bioseclab.modules.reporting.bundle import (
    BundleArtifactSource,
    redact_envelope,
    verify_evidence_bundle,
    write_evidence_bundle,
)
from bioseclab.modules.reporting.errors import ReportingError
from bioseclab.modules.reporting.html import render_report_html
from bioseclab.modules.reporting.models import (
    BUNDLE_SCHEMA_VERSION,
    REPORT_ENVELOPE_SCHEMA_VERSION,
    REPORT_KINDS,
    REPORT_SAFETY_NOTICE,
    REPORT_TEMPLATE_VERSION,
    STANDARD_FILES,
    STANDARD_KEYS,
    BundleExportResult,
    BundleRequest,
    BundleVerificationReport,
    ReportArtifactRef,
    ReportConfigurationRef,
    ReportEnvelope,
    ReportKind,
    ReportMetadata,
    ReportRedactionSummary,
    ReportToolRef,
    StandardKey,
)
from bioseclab.modules.reporting.schemas import report_schema_documents
from bioseclab.modules.reporting.standards import (
    STANDARD_SEMANTICS,
    StandardArtifact,
    build_standard,
)
from bioseclab.modules.sentinel.errors import ArtifactStoreError
from bioseclab.modules.sentinel.models import (
    SENTINEL_PLUGIN_ID,
    SENTINEL_PLUGIN_VERSION,
)
from bioseclab.modules.sentinel.service import SentinelService
from bioseclab.modules.sentinel.store import ArtifactStore
from bioseclab.modules.workflow_assurance.models import REPRODUCIBILITY_STATEMENT
from bioseclab.modules.workflow_assurance.service import WorkflowAssuranceService

_SAFE_BUNDLE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_POLICY_OUTCOME_TO_RESULT = {
    "PASS": ResultState.PASS,
    "WARNING": ResultState.WARNING,
    "NEEDS_REVIEW": ResultState.NEEDS_REVIEW,
    "REJECT": ResultState.FAIL,
}
_DEFAULT_LIMITATION = (
    "Selected checks and policy outcomes do not prove content is safe, scientifically "
    "correct, or compliant."
)
_SIGNATURE_STATEMENT = (
    "A valid signature authenticates a relationship to a key under a trust model. "
    "It does not prove content is benign, valid, or scientifically correct."
)


def _canonical_sha256(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _dict(value: Any) -> dict[str, Any]:
    return cast("dict[str, Any]", value) if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _text(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _int_or_none(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return None


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _dedupe_strings(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in values:
        if item and item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _normalize_kind(kind: str) -> ReportKind:
    normalized = str(kind).strip().lower()
    if normalized not in REPORT_KINDS:
        raise ReportingError(
            "Report kind must be one of: " + ", ".join(REPORT_KINDS) + ".",
            code="REPORT_KIND_INVALID",
        )
    return normalized


def _normalize_standard(standard: str) -> StandardKey:
    normalized = str(standard).strip().lower()
    if normalized not in STANDARD_KEYS:
        raise ReportingError(
            "Standard must be one of: " + ", ".join(STANDARD_KEYS) + ".",
            code="STANDARD_INVALID",
        )
    return normalized


class ReportingService:
    """Builds consistent envelopes and bundles across all BioSecLab modules."""

    def __init__(
        self,
        *,
        sentinel: SentinelService,
        workflow: WorkflowAssuranceService,
        chaos: ChaosLabService,
        gate: GateService,
        store: ArtifactStore,
        settings: Settings,
        redactor: SecretRedactor | None = None,
        crypto: GateCrypto | None = None,
    ) -> None:
        self._sentinel = sentinel
        self._workflow = workflow
        self._chaos = chaos
        self._gate = gate
        self._store = store
        self._settings = settings
        self._redactor = redactor or build_redactor(settings)
        self._crypto = crypto

    @property
    def redactor(self) -> SecretRedactor:
        return self._redactor

    # ------------------------------------------------------------------ envelopes

    def build_envelope(self, kind: str, report_id: str) -> ReportEnvelope:
        normalized = _normalize_kind(kind)
        if normalized == "sentinel":
            return self._sentinel_envelope(report_id)
        if normalized == "parser_comparison":
            return self._parser_comparison_envelope(report_id)
        if normalized == "workflow":
            return self._workflow_envelope(report_id)
        if normalized == "chaos":
            return self._chaos_envelope(report_id)
        return self._gate_envelope(report_id)

    def _finalize(
        self,
        *,
        kind: ReportKind,
        report_id: str,
        source_schema_version: str,
        generated_at: datetime,
        timestamps: dict[str, str],
        artifacts: list[ReportArtifactRef],
        artifact_digests: list[str],
        tools: list[ReportToolRef],
        configurations: list[ReportConfigurationRef],
        result_state: ResultState,
        evidence_refs: list[str],
        limitations: list[str],
        raw_payload: dict[str, Any],
        safety_notice: str = REPORT_SAFETY_NOTICE,
    ) -> ReportEnvelope:
        redactor = self._redactor
        redacted_payload = redactor.redact_value(raw_payload)
        if not isinstance(redacted_payload, dict):
            raise ReportingError("Report payload must be a JSON object.")
        payload = cast("dict[str, JsonValue]", redacted_payload)

        cleaned_artifacts: dict[tuple[str, str | None, str | None], ReportArtifactRef] = {}
        for artifact_ref in artifacts:
            name = redactor.redact_text(artifact_ref.name) if artifact_ref.name else None
            candidate_artifact = ReportArtifactRef(
                artifact_id=artifact_ref.artifact_id,
                name=name,
                sha256=artifact_ref.sha256,
                size_bytes=artifact_ref.size_bytes,
                detected_formats=[
                    redactor.redact_text(item) for item in artifact_ref.detected_formats
                ],
                role=artifact_ref.role,
            )
            artifact_key = (
                candidate_artifact.role,
                candidate_artifact.sha256,
                candidate_artifact.name,
            )
            cleaned_artifacts.setdefault(artifact_key, candidate_artifact)
        digest_set = {
            digest
            for digest in [
                *artifact_digests,
                *(a.sha256 for a in cleaned_artifacts.values() if a.sha256),
            ]
            if digest and _HEX64.fullmatch(digest)
        }
        covered = {a.sha256 for a in cleaned_artifacts.values() if a.sha256}
        for digest in sorted(digest_set - covered):
            cleaned_artifacts[("referenced", digest, None)] = ReportArtifactRef(
                sha256=digest, role="referenced"
            )
        ordered_artifacts = sorted(
            cleaned_artifacts.values(),
            key=lambda item: (
                item.role,
                item.sha256 or "",
                item.name or "",
                item.artifact_id or "",
            ),
        )
        artifact_digests_sorted = sorted(
            digest_set | {a.sha256 for a in ordered_artifacts if a.sha256}
        )

        tool_map: dict[tuple[str, str, str], ReportToolRef] = {}
        for tool_ref in [
            *tools,
            ReportToolRef(kind="generator", identifier="bioseclab", version=__version__),
        ]:
            candidate_tool = ReportToolRef(
                kind=tool_ref.kind,
                identifier=redactor.redact_text(tool_ref.identifier),
                version=redactor.redact_text(tool_ref.version),
            )
            tool_map[(candidate_tool.kind, candidate_tool.identifier, candidate_tool.version)] = (
                candidate_tool
            )
        ordered_tools = [tool_map[tool_key] for tool_key in sorted(tool_map)]

        config_map: dict[tuple[str, str, str, str], ReportConfigurationRef] = {}
        for config_ref in [
            *configurations,
            ReportConfigurationRef(
                kind="report_schema",
                identifier=kind,
                version=REPORT_ENVELOPE_SCHEMA_VERSION,
            ),
            ReportConfigurationRef(
                kind="template",
                identifier="bioseclab.report_template",
                version=REPORT_TEMPLATE_VERSION,
            ),
        ]:
            candidate_config = ReportConfigurationRef(
                kind=redactor.redact_text(config_ref.kind),
                identifier=redactor.redact_text(config_ref.identifier),
                version=redactor.redact_text(config_ref.version),
                fingerprint=config_ref.fingerprint,
            )
            config_map[
                (
                    candidate_config.kind,
                    candidate_config.identifier,
                    candidate_config.version,
                    candidate_config.fingerprint or "",
                )
            ] = candidate_config
        ordered_configs = [config_map[config_key] for config_key in sorted(config_map)]

        cleaned_timestamps = {
            redactor.redact_text(key): redactor.redact_text(value)
            for key, value in sorted(timestamps.items())
            if value
        }
        cleaned_refs = sorted({redactor.redact_text(ref) for ref in evidence_refs if ref})
        cleaned_limitations = _dedupe_strings(
            [redactor.redact_text(item) for item in limitations if item]
        )
        if not cleaned_limitations:
            cleaned_limitations = [_DEFAULT_LIMITATION]
        metadata = ReportMetadata(
            report_kind=kind,
            report_id=report_id,
            template_version=REPORT_TEMPLATE_VERSION,
            source_schema_version=source_schema_version,
            generated_at=generated_at,
            artifact_digests=artifact_digests_sorted,
            artifacts=ordered_artifacts,
            tool_plugin_versions=ordered_tools,
            configuration_versions=ordered_configs,
            timestamps=cleaned_timestamps,
            result_state=result_state,
            evidence_refs=cleaned_refs,
            limitations=cleaned_limitations,
            safety_notice=redactor.redact_text(safety_notice),
            redaction=ReportRedactionSummary.model_validate(redactor.policy_summary()),
        )
        return ReportEnvelope(
            report_kind=kind,
            report_id=report_id,
            template_version=REPORT_TEMPLATE_VERSION,
            metadata=metadata,
            payload_digest=_canonical_sha256(payload),
            payload=payload,
        )

    @staticmethod
    def _evidence_tools(
        records: list[dict[str, Any]],
    ) -> tuple[list[ReportToolRef], list[ReportConfigurationRef]]:
        tools: list[ReportToolRef] = []
        configs: list[ReportConfigurationRef] = []
        for record in records:
            plugin_id = _text(record.get("plugin_id"))
            plugin_version = _text(record.get("plugin_version"))
            if plugin_id and plugin_version:
                tools.append(
                    ReportToolRef(kind="plugin", identifier=plugin_id, version=plugin_version)
                )
            tool_name = _text(record.get("tool_name"))
            tool_version = _text(record.get("tool_version"))
            if tool_name and tool_version:
                tools.append(ReportToolRef(kind="tool", identifier=tool_name, version=tool_version))
            configuration = _dict(record.get("configuration"))
            if configuration:
                configs.append(
                    ReportConfigurationRef(
                        kind="evidence_configuration",
                        identifier=_text(record.get("check_name")) or "unknown_check",
                        version=plugin_version or tool_version or "unknown",
                        fingerprint=_canonical_sha256(configuration),
                    )
                )
        return tools, configs

    def _sentinel_envelope(self, analysis_run_id: str) -> ReportEnvelope:
        report = self._sentinel.get_report(analysis_run_id)
        try:
            run = self._sentinel.get_analysis(report.analysis_run_id)
        except BioSecLabError:
            run = None
        try:
            artifact = self._sentinel.get_artifact(report.artifact_id)
        except BioSecLabError:
            artifact = None
        checks = [check.model_dump(mode="json") for check in report.checks]
        tools, configs = self._evidence_tools(checks)
        evidence_refs = [check.evidence_id for check in report.checks]
        for finding in report.findings:
            evidence_refs.extend(finding.evidence_refs)
        if report.parser_comparison is not None:
            evidence_refs.extend(
                observation.evidence_id
                for observation in report.parser_comparison.observations
                if observation.evidence_id
            )
        timestamps = {"report_generated_at": report.generated_at.isoformat()}
        if run is not None:
            timestamps["analysis_started_at"] = run.started_at.isoformat()
            if run.completed_at is not None:
                timestamps["analysis_completed_at"] = run.completed_at.isoformat()
        artifacts = [
            ReportArtifactRef(
                artifact_id=report.artifact_id,
                name=artifact.original_filename if artifact is not None else None,
                sha256=report.artifact_sha256,
                size_bytes=report.artifact_size_bytes,
                detected_formats=[report.detected_format],
                role="subject",
            )
        ]
        return self._finalize(
            kind="sentinel",
            report_id=report.analysis_run_id,
            source_schema_version=report.schema_version,
            generated_at=report.generated_at,
            timestamps=timestamps,
            artifacts=artifacts,
            artifact_digests=[report.artifact_sha256],
            tools=tools,
            configurations=configs,
            result_state=report.result_state,
            evidence_refs=evidence_refs,
            limitations=list(report.limitations),
            raw_payload=report.model_dump(mode="json"),
            safety_notice=report.safety_notice,
        )

    def _parser_comparison_envelope(self, analysis_run_id: str) -> ReportEnvelope:
        report = self._sentinel.get_report(analysis_run_id)
        comparison = report.parser_comparison
        if comparison is None:
            raise ReportingError(
                "No parser comparison was recorded for this analysis run.",
                code="PARSER_COMPARISON_UNAVAILABLE",
            )
        try:
            run = self._sentinel.get_analysis(report.analysis_run_id)
        except BioSecLabError:
            run = None
        try:
            artifact = self._sentinel.get_artifact(report.artifact_id)
        except BioSecLabError:
            artifact = None
        observations = [item.model_dump(mode="json") for item in comparison.observations]
        tools, _ = self._evidence_tools(observations)
        tools.append(
            ReportToolRef(
                kind="plugin", identifier=SENTINEL_PLUGIN_ID, version=SENTINEL_PLUGIN_VERSION
            )
        )
        configs = [
            ReportConfigurationRef(
                kind="comparison_notice",
                identifier="parser_comparison",
                version=comparison.schema_version,
                fingerprint=_canonical_sha256(comparison.shared_dependencies),
            )
        ]
        timestamps = {"report_generated_at": report.generated_at.isoformat()}
        if run is not None:
            timestamps["analysis_started_at"] = run.started_at.isoformat()
            if run.completed_at is not None:
                timestamps["analysis_completed_at"] = run.completed_at.isoformat()
        artifacts = [
            ReportArtifactRef(
                artifact_id=report.artifact_id,
                name=artifact.original_filename if artifact is not None else None,
                sha256=report.artifact_sha256,
                size_bytes=report.artifact_size_bytes,
                detected_formats=[comparison.format],
                role="subject",
            )
        ]
        evidence_refs = [
            observation.evidence_id
            for observation in comparison.observations
            if observation.evidence_id
        ]
        limitations = [
            comparison.notice,
            *comparison.limitations,
            "Parser disagreement is review evidence, not proof of a vulnerability.",
        ]
        return self._finalize(
            kind="parser_comparison",
            report_id=report.analysis_run_id,
            source_schema_version=comparison.schema_version,
            generated_at=report.generated_at,
            timestamps=timestamps,
            artifacts=artifacts,
            artifact_digests=[report.artifact_sha256],
            tools=tools,
            configurations=configs,
            result_state=comparison.status,
            evidence_refs=evidence_refs,
            limitations=limitations,
            raw_payload=comparison.model_dump(mode="json"),
        )

    def _workflow_envelope(self, workflow_run_id: str) -> ReportEnvelope:
        report = self._workflow.get_report(workflow_run_id)
        run = report.workflow_run
        metadata = cast("dict[str, Any]", run.metadata)
        artifacts: list[ReportArtifactRef] = []
        for item in _list(metadata.get("tasks")):
            task = _dict(item)
            for field, role in (("inputs", "input"), ("outputs", "output")):
                for artifact_item in _list(task.get(field)):
                    entry = _dict(artifact_item)
                    sha = _text(entry.get("sha256"))
                    if sha and _HEX64.fullmatch(sha):
                        artifacts.append(
                            ReportArtifactRef(
                                name=_text(entry.get("name")) or _text(entry.get("path")),
                                sha256=sha,
                                size_bytes=_int_or_none(entry.get("size_bytes")),
                                role=role,
                            )
                        )
        for item in _list(metadata.get("references")):
            entry = _dict(item)
            sha = _text(entry.get("sha256"))
            if sha and _HEX64.fullmatch(sha):
                artifacts.append(
                    ReportArtifactRef(
                        name=_text(entry.get("name")) or _text(entry.get("identity")),
                        sha256=sha,
                        size_bytes=_int_or_none(entry.get("size_bytes")),
                        role="reference",
                    )
                )
        definition = _dict(metadata.get("workflow_definition"))
        for item in _list(definition.get("files")):
            entry = _dict(item)
            sha = _text(entry.get("sha256"))
            if sha and _HEX64.fullmatch(sha):
                artifacts.append(
                    ReportArtifactRef(
                        name=_text(entry.get("path")),
                        sha256=sha,
                        size_bytes=_int_or_none(entry.get("size_bytes")),
                        role="workflow_definition",
                    )
                )
        for item in _list(metadata.get("containers")):
            entry = _dict(item)
            digest = _text(entry.get("digest"))
            if digest and _HEX64.fullmatch(digest):
                artifacts.append(
                    ReportArtifactRef(
                        name=_text(entry.get("reference")),
                        sha256=digest,
                        role="container",
                    )
                )
        for digest in run.input_artifact_digests:
            artifacts.append(ReportArtifactRef(sha256=digest, role="input"))
        for digest in run.output_artifact_digests:
            artifacts.append(ReportArtifactRef(sha256=digest, role="output"))
        evidence_records = [record.model_dump(mode="json") for record in report.evidence]
        tools, configs = self._evidence_tools(evidence_records)
        tools.append(
            ReportToolRef(
                kind="plugin",
                identifier="bioseclab.workflow-assurance",
                version="0.1.0",
            )
        )
        for item in _list(metadata.get("tools")):
            entry = _dict(item)
            name = _text(entry.get("name"))
            if name:
                tools.append(
                    ReportToolRef(
                        kind="tool",
                        identifier=name,
                        version=_text(entry.get("version")) or "unknown",
                    )
                )
        if run.config_fingerprint:
            configs.append(
                ReportConfigurationRef(
                    kind="workflow_configuration",
                    identifier=run.workflow_name or run.platform.value,
                    version=run.source_revision or "unknown",
                    fingerprint=run.config_fingerprint,
                )
            )
        if run.parameter_fingerprint:
            configs.append(
                ReportConfigurationRef(
                    kind="workflow_parameters",
                    identifier=run.workflow_name or run.platform.value,
                    version="redacted_fingerprint",
                    fingerprint=run.parameter_fingerprint,
                )
            )
        timestamps = {
            "report_generated_at": report.generated_at.isoformat(),
            "workflow_imported_at": run.imported_at.isoformat(),
        }
        if run.started_at is not None:
            timestamps["workflow_started_at"] = run.started_at.isoformat()
        if run.completed_at is not None:
            timestamps["workflow_completed_at"] = run.completed_at.isoformat()
        evidence_refs = [record.evidence_id for record in report.evidence]
        for edge in report.edges:
            evidence_refs.extend(edge.evidence_refs)
        limitations = [*report.limitations, REPRODUCIBILITY_STATEMENT]
        return self._finalize(
            kind="workflow",
            report_id=run.workflow_run_id,
            source_schema_version=report.schema_version,
            generated_at=report.generated_at,
            timestamps=timestamps,
            artifacts=artifacts,
            artifact_digests=[
                *run.input_artifact_digests,
                *run.output_artifact_digests,
            ],
            tools=tools,
            configurations=configs,
            result_state=report.result_state,
            evidence_refs=evidence_refs,
            limitations=limitations,
            raw_payload=report.model_dump(mode="json"),
        )

    def _chaos_envelope(self, experiment_id: str) -> ReportEnvelope:
        report = self._chaos.get_report(experiment_id)
        experiment = report.experiment
        artifacts: list[ReportArtifactRef] = []
        for path, digest in sorted(report.target.input_fixture_digests.items()):
            if _HEX64.fullmatch(digest):
                artifacts.append(ReportArtifactRef(name=path, sha256=digest, role="fixture"))
        if _HEX64.fullmatch(report.target.pipeline_fixture_sha256):
            artifacts.append(
                ReportArtifactRef(
                    name="pipeline_fixture",
                    sha256=report.target.pipeline_fixture_sha256,
                    role="fixture",
                )
            )
        for observation in (report.baseline, report.faulted, report.recovery):
            for output in observation.outputs:
                artifacts.append(
                    ReportArtifactRef(
                        name=output.path,
                        sha256=output.sha256,
                        size_bytes=output.size_bytes,
                        role="output",
                    )
                )
        evidence_records = [
            {
                "evidence_id": experiment.differences.get("evidence_id"),
                "check_name": "chaos.experiment",
                "plugin_id": report.scenario.plugin_id,
                "plugin_version": report.scenario.scenario_version,
                "configuration": {
                    "declared_limits": report.declared_limits.model_dump(mode="json"),
                    "faulted_limits": report.faulted_limits.model_dump(mode="json"),
                },
            }
        ]
        tools, configs = self._evidence_tools(evidence_records)
        tools.append(
            ReportToolRef(
                kind="scenario",
                identifier=report.scenario.plugin_id,
                version=report.scenario.scenario_version,
            )
        )
        configs.extend(
            [
                ReportConfigurationRef(
                    kind="scenario",
                    identifier=report.scenario.scenario_id,
                    version=report.scenario.scenario_version,
                ),
                ReportConfigurationRef(
                    kind="fixture_catalogue",
                    identifier=report.target.fixture_catalogue_id,
                    version=report.target.fixture_catalogue_version,
                ),
                ReportConfigurationRef(
                    kind="resource_budget",
                    identifier="declared_limits",
                    version="1.0",
                    fingerprint=_canonical_sha256(report.declared_limits.model_dump(mode="json")),
                ),
            ]
        )
        timestamps = {"report_generated_at": report.generated_at.isoformat()}
        timestamps["experiment_created_at"] = experiment.created_at.isoformat()
        if experiment.completed_at is not None:
            timestamps["experiment_completed_at"] = experiment.completed_at.isoformat()
        evidence_refs: list[str] = []
        raw_evidence_id = experiment.differences.get("evidence_id")
        if isinstance(raw_evidence_id, str):
            evidence_refs.append(raw_evidence_id)
        for item in _list(experiment.differences.get("evidence_refs")):
            if isinstance(item, str):
                evidence_refs.append(item)
        limitations = [report.notice, *report.limitations]
        return self._finalize(
            kind="chaos",
            report_id=experiment.experiment_id,
            source_schema_version=report.schema_version,
            generated_at=report.generated_at,
            timestamps=timestamps,
            artifacts=artifacts,
            artifact_digests=[],
            tools=tools,
            configurations=configs,
            result_state=report.result_state,
            evidence_refs=evidence_refs,
            limitations=limitations,
            raw_payload=report.model_dump(mode="json"),
        )

    def _gate_envelope(self, gate_id: str) -> ReportEnvelope:
        report = self._gate.get_evaluation(gate_id)
        artifact = report.artifact
        artifacts: list[ReportArtifactRef] = [
            ReportArtifactRef(
                artifact_id=artifact.artifact_id,
                name=artifact.original_filename,
                sha256=artifact.sha256,
                size_bytes=artifact.size_bytes,
                detected_formats=[artifact.detected_type] if artifact.detected_type else [],
                role="subject",
            )
        ]
        evidence_records = [record.model_dump(mode="json") for record in report.evidence]
        for record in evidence_records:
            digest = _text(record.get("artifact_sha256"))
            if digest and _HEX64.fullmatch(digest):
                artifacts.append(
                    ReportArtifactRef(
                        name=_text(record.get("check_name")),
                        sha256=digest,
                        role="evidence_reference",
                    )
                )
        for run in report.workflow_runs:
            for digest in run.input_artifact_digests:
                artifacts.append(
                    ReportArtifactRef(
                        name=run.workflow_name or run.workflow_run_id,
                        sha256=digest,
                        role="input",
                    )
                )
            for digest in run.output_artifact_digests:
                artifacts.append(
                    ReportArtifactRef(
                        name=run.workflow_name or run.workflow_run_id,
                        sha256=digest,
                        role="output",
                    )
                )
        tools, configs = self._evidence_tools(evidence_records)
        tools.append(
            ReportToolRef(kind="plugin", identifier=GATE_PLUGIN_ID, version=GATE_PLUGIN_VERSION)
        )
        configs.append(
            ReportConfigurationRef(
                kind="policy",
                identifier=report.policy_id,
                version=report.policy_version,
                fingerprint=report.policy_fingerprint or None,
            )
        )
        timestamps = {
            "report_generated_at": report.generated_at.isoformat(),
            "gate_created_at": report.gate.created_at.isoformat(),
            "decision_decided_at": report.decision.decided_at.isoformat(),
        }
        if report.gate.checks_completed_at is not None:
            timestamps["checks_completed_at"] = report.gate.checks_completed_at.isoformat()
        if report.gate.policy_evaluated_at is not None:
            timestamps["policy_evaluated_at"] = report.gate.policy_evaluated_at.isoformat()
        evidence_refs = [
            *report.decision.evidence_refs,
            *(record.evidence_id for record in report.evidence),
        ]
        limitations = list(report.limitations) or [_DEFAULT_LIMITATION]
        return self._finalize(
            kind="gate",
            report_id=report.gate.gate_id,
            source_schema_version=report.schema_version,
            generated_at=report.generated_at,
            timestamps=timestamps,
            artifacts=artifacts,
            artifact_digests=[artifact.sha256],
            tools=tools,
            configurations=configs,
            result_state=_POLICY_OUTCOME_TO_RESULT[report.outcome.value],
            evidence_refs=evidence_refs,
            limitations=limitations,
            raw_payload=report.model_dump(mode="json"),
        )

    # ------------------------------------------------------------------ rendering

    def render_json(self, envelope: ReportEnvelope) -> str:
        redacted = redact_envelope(envelope, self._redactor)
        return (
            json.dumps(
                redacted.model_dump(mode="json"), indent=2, sort_keys=True, ensure_ascii=False
            )
            + "\n"
        )

    def render_html(self, envelope: ReportEnvelope) -> str:
        redacted = redact_envelope(envelope, self._redactor)
        return render_report_html(redacted, redactor=self._redactor)

    def export_report_text(self, kind: str, report_id: str, report_format: str) -> str:
        normalized_format = str(report_format).strip().lower()
        if normalized_format not in ("json", "html"):
            raise ReportingError(
                "Report format must be json or html.", code="REPORT_FORMAT_INVALID"
            )
        envelope = self.build_envelope(kind, report_id)
        if normalized_format == "json":
            return self.render_json(envelope)
        return self.render_html(envelope)

    # ------------------------------------------------------------------ standards

    def adapt(self, kind: str, report_id: str, standard: str) -> StandardArtifact:
        key = _normalize_standard(standard)
        envelope = self.build_envelope(kind, report_id)
        artifact = build_standard(redact_envelope(envelope, self._redactor), key)
        redacted_data = self._redactor.redact_value(artifact.data)
        data = cast("dict[str, Any]", redacted_data) if isinstance(redacted_data, dict) else {}
        return StandardArtifact(
            key=artifact.key,
            standard=artifact.standard,
            path=artifact.path,
            data=data,
            semantics_note=artifact.semantics_note,
        )

    # ------------------------------------------------------------------ bundles

    def _crypto_adapter(self) -> GateCrypto:
        if self._crypto is not None:
            return self._crypto
        return GateCrypto(
            executable=self._settings.gate_signing_executable,
            certificate_path=self._settings.gate_signing_certificate_path,
            private_key_path=self._settings.gate_signing_private_key_path,
            trust_dir=self._settings.effective_gate_trust_dir,
            timeout_seconds=self._settings.gate_crypto_timeout_seconds,
        )

    def _artifact_source_for(self, kind: ReportKind, report_id: str) -> BundleArtifactSource:
        if kind in ("sentinel", "parser_comparison"):
            report = self._sentinel.get_report(report_id)
            artifact = self._sentinel.get_artifact(report.artifact_id)
        elif kind == "gate":
            gate_report = self._gate.get_evaluation(report_id)
            artifact = gate_report.artifact
        else:
            raise ReportingError(
                "Original artifact bytes are only available for sentinel, parser_comparison, "
                "and gate reports.",
                code="BUNDLE_ARTIFACT_UNAVAILABLE",
            )
        try:
            path = self._store.resolve(artifact.storage_namespace, artifact.storage_key)
            self._store.verify_file(path, artifact.sha256)
        except ArtifactStoreError as exc:
            raise ReportingError(
                "Stored original artifact bytes are missing or do not match the recorded digest.",
                code="BUNDLE_ARTIFACT_CHANGED",
            ) from exc
        return BundleArtifactSource(
            artifact_id=artifact.artifact_id,
            name=artifact.original_filename,
            sha256=artifact.sha256,
            size_bytes=artifact.size_bytes,
            path=path,
        )

    def export_bundle(
        self,
        request: BundleRequest,
        *,
        output_directory: Path | str | None = None,
    ) -> BundleExportResult:
        kind = _normalize_kind(request.report_kind)
        if kind != request.report_kind:
            raise ReportingError(
                "Bundle request report kind is invalid.", code="REPORT_KIND_INVALID"
            )
        envelope = self.build_envelope(kind, request.report_id)
        artifact_source: BundleArtifactSource | None = None
        if request.include_artifact:
            artifact_source = self._artifact_source_for(kind, request.report_id)
        crypto = self._crypto_adapter() if request.sign else None
        bundle_id: str | None = None
        if output_directory is None:
            from bioseclab.domain import new_id

            bundle_id = new_id()
            self._settings.ensure_data_dir()
            root = self._settings.effective_report_bundle_dir
            root.mkdir(parents=True, exist_ok=True, mode=0o700)
            destination = root / bundle_id
        else:
            destination = Path(output_directory)
        return write_evidence_bundle(
            envelope,
            request=request.model_copy(update={"report_kind": kind}),
            output_directory=destination,
            redactor=self._redactor,
            artifact_source=artifact_source,
            crypto=crypto,
            bundle_id=bundle_id,
        )

    def verify_bundle(
        self,
        bundle_directory: Path | str,
        *,
        trust_paths: list[Path] | tuple[Path, ...] | None = None,
    ) -> BundleVerificationReport:
        if self._crypto is not None and trust_paths is None:
            return verify_evidence_bundle(
                bundle_directory,
                crypto=self._crypto,
                openssl_executable=self._settings.gate_signing_executable,
                timeout_seconds=self._settings.gate_crypto_timeout_seconds,
            )
        return verify_evidence_bundle(
            bundle_directory,
            trust_paths=trust_paths,
            trust_dir=self._settings.effective_gate_trust_dir,
            openssl_executable=self._settings.gate_signing_executable,
            timeout_seconds=self._settings.gate_crypto_timeout_seconds,
        )

    def get_bundle_directory(self, bundle_id: str) -> Path:
        if not _SAFE_BUNDLE_ID.fullmatch(bundle_id):
            raise NotFoundError(f"Report bundle '{bundle_id}' was not found.")
        directory = self._settings.effective_report_bundle_dir / bundle_id
        if directory.is_symlink() or not directory.is_dir():
            raise NotFoundError(f"Report bundle '{bundle_id}' was not found.")
        return directory

    def get_bundle_manifest(self, bundle_id: str) -> dict[str, Any]:
        directory = self.get_bundle_directory(bundle_id)
        manifest_path = directory / "manifest.json"
        import os
        import stat as stat_module

        try:
            info = os.lstat(manifest_path)
        except OSError as exc:
            raise NotFoundError(f"Report bundle '{bundle_id}' manifest was not found.") from exc
        if not stat_module.S_ISREG(info.st_mode):
            raise NotFoundError(f"Report bundle '{bundle_id}' manifest was not found.")
        if info.st_size > 8 * 1024 * 1024:
            raise ReportingError(
                f"Report bundle '{bundle_id}' manifest exceeds the size limit.",
                code="BUNDLE_MANIFEST_INVALID",
            )
        try:
            loaded = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
            raise ReportingError(
                f"Report bundle '{bundle_id}' manifest is unreadable or invalid.",
                code="BUNDLE_MANIFEST_INVALID",
            ) from exc
        if not isinstance(loaded, dict):
            raise ReportingError(
                f"Report bundle '{bundle_id}' manifest must be a JSON object.",
                code="BUNDLE_MANIFEST_INVALID",
            )
        return cast("dict[str, Any]", loaded)

    # ------------------------------------------------------------------ schemas/info

    @staticmethod
    def schema_documents() -> dict[str, dict[str, Any]]:
        return report_schema_documents()

    @staticmethod
    def describe() -> dict[str, Any]:
        return {
            "schema_version": REPORT_ENVELOPE_SCHEMA_VERSION,
            "template_version": REPORT_TEMPLATE_VERSION,
            "bundle_schema_version": BUNDLE_SCHEMA_VERSION,
            "envelope_type": "bioseclab.report_envelope",
            "bundle_type": "bioseclab.evidence_bundle",
            "report_kinds": list(REPORT_KINDS),
            "standards": {
                key: {
                    "standard": STANDARD_FILES[key][0],
                    "path": STANDARD_FILES[key][1],
                    "semantics_note": STANDARD_SEMANTICS[key],
                }
                for key in STANDARD_KEYS
            },
            "signature_scheme": "openssl-cms-detached-pem",
            "supported_signature_types": ["OpenSSL CMS detached PEM signatures"],
            "supported_trust_material": [
                "PEM-encoded X.509 certificates supplied as --trust files or a trust directory"
            ],
            "signature_statement": _SIGNATURE_STATEMENT,
            "bundle_limitations": [
                "Bundle integrity checks validate listed file digests and structure only.",
                "A valid signature does not prove content is benign or scientifically correct.",
            ],
        }


__all__ = ["ReportingService"]

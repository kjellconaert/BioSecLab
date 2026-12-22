"""Interoperability adapters that map report data to external standards.

Each adapter uses a standard only where its semantics fit. Internal BioSecLab schemas
remain the source of truth; these files are derived projections with explicit notes.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass
from typing import Any, cast
from urllib.parse import quote

from bioseclab import __version__
from bioseclab.modules.reporting.errors import ReportingError
from bioseclab.modules.reporting.models import (
    REPORT_ENVELOPE_SCHEMA_VERSION,
    STANDARD_FILES,
    ReportEnvelope,
    StandardKey,
)

STANDARD_SEMANTICS: dict[StandardKey, str] = {
    "cyclonedx": (
        "CycloneDX 1.5 JSON SBOM derived only from imported workflow tool and container "
        "metadata. It is not a complete software inventory; absence of a component does not "
        "prove absence, and no vulnerability claim is made."
    ),
    "spdx": (
        "SPDX 2.3 JSON document derived only from imported workflow tool and container "
        "metadata. Packages are inventory entries, not a licence or vulnerability statement."
    ),
    "in-toto": (
        "in-toto Statement v1 claim about artifact digests and the BioSecLab report metadata. "
        "It is unsigned unless a detached CMS signature accompanies it. A valid signature "
        "does not prove the content is benign or scientifically correct."
    ),
    "ro-crate": (
        "RO-Crate 1.1 JSON-LD subset packaging imported workflow provenance fields. It is not "
        "a certified Workflow Run RO-Crate profile implementation and does not assess "
        "reproducibility."
    ),
    "sarif": (
        "SARIF 2.1.0 mapping for compatible BioSecLab findings. Severity levels are a lossy "
        "mapping; original states and categories stay in properties. SARIF output is not a "
        "vulnerability assessment."
    ),
}

_SARIF_LEVELS: dict[str, tuple[str, str]] = {
    "PASS": ("none", "pass"),
    "WARNING": ("warning", "open"),
    "FAIL": ("error", "fail"),
    "ERROR": ("error", "fail"),
    "NOT_RUN": ("note", "informational"),
    "NEEDS_REVIEW": ("warning", "review"),
}


@dataclass(frozen=True)
class StandardArtifact:
    key: StandardKey
    standard: str
    path: str
    data: dict[str, Any]
    semantics_note: str

    def to_json_bytes(self) -> bytes:
        return (json.dumps(self.data, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode(
            "utf-8"
        )


def _dict(value: Any) -> dict[str, Any]:
    return cast("dict[str, Any]", value) if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _text(value: Any) -> str | None:
    if isinstance(value, str):
        stripped = value.strip()
        return stripped or None
    return None


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _short_token(value: str, length: int = 12) -> str:
    return _sha256_text(value)[:length]


def _safe_slug(value: str, *, fallback: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._-")
    return (cleaned or fallback)[:80]


def _workflow_run(envelope: ReportEnvelope) -> dict[str, Any]:
    if envelope.report_kind != "workflow":
        raise ReportingError(
            "This standard adapter is only available for workflow reports.",
            code="STANDARD_UNSUPPORTED",
        )
    run = _dict(envelope.payload.get("workflow_run"))
    if not run:
        raise ReportingError(
            "The workflow report payload does not contain workflow_run data.",
            code="STANDARD_UNSUPPORTED",
        )
    return run


def _workflow_inventory(
    envelope: ReportEnvelope,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    run = _workflow_run(envelope)
    metadata = _dict(run.get("metadata"))
    tools: dict[tuple[str, str], dict[str, Any]] = {}
    containers: dict[tuple[str, str], dict[str, Any]] = {}
    for item in _list(metadata.get("tools")):
        entry = _dict(item)
        name = _text(entry.get("name"))
        if not name:
            continue
        version = _text(entry.get("version")) or "unknown"
        tools.setdefault((name, version), entry)
    for item in _list(metadata.get("containers")):
        entry = _dict(item)
        reference = _text(entry.get("reference")) or _text(entry.get("name"))
        if not reference:
            continue
        digest = _text(entry.get("digest")) or ""
        containers.setdefault((reference, digest), entry)
    sorted_tools = [tools[key] for key in sorted(tools)]
    sorted_containers = [containers[key] for key in sorted(containers)]
    return sorted_tools, sorted_containers


def _envelope_timestamp(envelope: ReportEnvelope) -> str:
    return envelope.metadata.generated_at.isoformat()


def build_in_toto_statement(envelope: ReportEnvelope) -> StandardArtifact:
    subjects: list[dict[str, Any]] = []
    seen_digests: set[str] = set()
    for artifact in envelope.metadata.artifacts:
        if artifact.sha256 is None or artifact.sha256 in seen_digests:
            continue
        seen_digests.add(artifact.sha256)
        subjects.append(
            {
                "name": artifact.name or artifact.artifact_id or f"sha256:{artifact.sha256}",
                "digest": {"sha256": artifact.sha256},
            }
        )
    if not subjects:
        subjects.append(
            {
                "name": f"bioseclab-report:{envelope.report_kind}:{envelope.report_id}",
                "digest": {"sha256": envelope.payload_digest},
            }
        )
    metadata = envelope.metadata.model_dump(mode="json")
    predicate = {
        "report_kind": envelope.report_kind,
        "report_id": envelope.report_id,
        "template_version": envelope.template_version,
        "envelope_schema_version": REPORT_ENVELOPE_SCHEMA_VERSION,
        "payload_digest": envelope.payload_digest,
        "report_metadata": metadata,
    }
    data: dict[str, Any] = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": subjects,
        "predicateType": f"https://bioseclab.local/attestation/{envelope.report_kind}/v1",
        "predicate": predicate,
    }
    standard, path = STANDARD_FILES["in-toto"]
    return StandardArtifact(
        key="in-toto",
        standard=standard,
        path=path,
        data=data,
        semantics_note=STANDARD_SEMANTICS["in-toto"],
    )


def build_cyclonedx_sbom(envelope: ReportEnvelope) -> StandardArtifact:
    run = _workflow_run(envelope)
    tools, containers = _workflow_inventory(envelope)
    components: list[dict[str, Any]] = []
    for entry in tools:
        name = _text(entry.get("name")) or "unknown-tool"
        version = _text(entry.get("version")) or "unknown"
        components.append(
            {
                "type": "application",
                "bom-ref": f"tool:{name}@{version}",
                "name": name,
                "version": version,
                "properties": [
                    {"name": "bioseclab:inventory_source", "value": "workflow_assurance.tools"},
                    {
                        "name": "bioseclab:inferred_from_adapter",
                        "value": "true" if entry.get("inferred") is True else "false",
                    },
                ],
            }
        )
    for entry in containers:
        reference = _text(entry.get("reference")) or "unknown-container"
        digest = _text(entry.get("digest"))
        component: dict[str, Any] = {
            "type": "container",
            "bom-ref": f"container:{reference}@{digest or 'unpinned'}",
            "name": reference,
            "properties": [
                {"name": "bioseclab:inventory_source", "value": "workflow_assurance.containers"},
                {
                    "name": "bioseclab:pinned",
                    "value": "true" if entry.get("pinned") is True else "false",
                },
            ],
        }
        if digest:
            if len(digest) == 64 and all(ch in "0123456789abcdef" for ch in digest):
                component["hashes"] = [{"alg": "SHA-256", "content": digest}]
            else:
                component["properties"].append(
                    {"name": "bioseclab:unparsed_digest", "value": digest}
                )
        components.append(component)
    serial = uuid.uuid5(
        uuid.NAMESPACE_URL,
        f"bioseclab:{envelope.report_kind}:{envelope.report_id}:cyclonedx:{envelope.payload_digest}",
    )
    workflow_name = _text(run.get("workflow_name")) or "workflow-run"
    data: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": _envelope_timestamp(envelope),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "BioSecLab",
                        "version": __version__,
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": workflow_name,
                "version": _text(run.get("source_revision")) or "unknown",
                "bom-ref": f"workflow:{run.get('workflow_run_id', envelope.report_id)}",
            },
            "properties": [
                {
                    "name": "bioseclab:inventory_scope",
                    "value": "imported workflow metadata only; not a complete SBOM",
                },
                {
                    "name": "bioseclab:limitations",
                    "value": (
                        "Absence of a component does not prove absence; no vulnerability claim."
                    ),
                },
            ],
        },
        "components": components,
    }
    standard, path = STANDARD_FILES["cyclonedx"]
    return StandardArtifact(
        key="cyclonedx",
        standard=standard,
        path=path,
        data=data,
        semantics_note=STANDARD_SEMANTICS["cyclonedx"],
    )


def build_spdx_sbom(envelope: ReportEnvelope) -> StandardArtifact:
    tools, containers = _workflow_inventory(envelope)
    packages: list[dict[str, Any]] = []
    relationships: list[dict[str, Any]] = []
    for entry in tools:
        name = _text(entry.get("name")) or "unknown-tool"
        version = _text(entry.get("version")) or "unknown"
        spdx_id = f"SPDXRef-Package-tool-{_short_token(f'{name}|{version}')}"
        package: dict[str, Any] = {
            "SPDXID": spdx_id,
            "name": name,
            "versionInfo": version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "primaryPackagePurpose": "APPLICATION",
            "supplier": "NOASSERTION",
        }
        packages.append(package)
        relationships.append(
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": spdx_id,
            }
        )
    for entry in containers:
        reference = _text(entry.get("reference")) or "unknown-container"
        digest = _text(entry.get("digest")) or ""
        spdx_id = f"SPDXRef-Package-container-{_short_token(f'{reference}|{digest}')}"
        package = {
            "SPDXID": spdx_id,
            "name": reference,
            "versionInfo": digest or "unknown",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "primaryPackagePurpose": "CONTAINER",
            "supplier": "NOASSERTION",
        }
        if len(digest) == 64 and all(ch in "0123456789abcdef" for ch in digest):
            package["checksums"] = [{"algorithm": "SHA256", "checksumValue": digest}]
        packages.append(package)
        relationships.append(
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": spdx_id,
            }
        )
    namespace = (
        "https://bioseclab.local/spdx/"
        f"{quote(envelope.report_kind, safe='')}/{quote(envelope.report_id, safe='')}/"
        f"{envelope.payload_digest}"
    )
    data: dict[str, Any] = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"bioseclab-workflow-inventory-{envelope.report_id}",
        "documentNamespace": namespace,
        "creationInfo": {
            "created": _envelope_timestamp(envelope),
            "creators": [f"Tool: bioseclab-{__version__}"],
            "comment": (
                "Derived from imported workflow tool and container metadata only. "
                "Not a complete SBOM and not a licence or vulnerability statement."
            ),
        },
        "packages": packages,
        "relationships": relationships,
    }
    standard, path = STANDARD_FILES["spdx"]
    return StandardArtifact(
        key="spdx",
        standard=standard,
        path=path,
        data=data,
        semantics_note=STANDARD_SEMANTICS["spdx"],
    )


def build_sarif(envelope: ReportEnvelope) -> StandardArtifact:
    if envelope.report_kind not in ("sentinel", "gate"):
        raise ReportingError(
            "SARIF is only produced for Sentinel and Gate reports with findings.",
            code="STANDARD_UNSUPPORTED",
        )
    raw_findings = _list(envelope.payload.get("findings"))
    fallback_digest = (
        envelope.metadata.artifact_digests[0] if envelope.metadata.artifact_digests else None
    )
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for index, item in enumerate(raw_findings):
        finding = _dict(item)
        code = _text(finding.get("code"))
        if not code:
            continue
        category = _text(finding.get("category")) or "UNKNOWN"
        severity = _text(finding.get("severity")) or "INFO"
        state = _text(finding.get("status")) or "NEEDS_REVIEW"
        message = _text(finding.get("message")) or "Finding recorded without a message."
        explanation = _text(finding.get("explanation"))
        digest = _text(finding.get("artifact_sha256")) or fallback_digest
        level, kind = _SARIF_LEVELS.get(state, ("warning", "review"))
        if code not in rules:
            rules[code] = {
                "id": code,
                "shortDescription": {"text": f"{category} finding {code}"},
                "properties": {
                    "bioseclab:category": category,
                    "bioseclab:severity": severity,
                },
            }
        fingerprint_source = "|".join([code, digest or envelope.report_id, state, message])
        text = message if not explanation else f"{message} {explanation}"
        location_uri = (
            f"urn:sha256:{digest}"
            if digest
            else f"urn:bioseclab:report:{quote(envelope.report_id, safe='')}"
        )
        result: dict[str, Any] = {
            "ruleId": code,
            "ruleIndex": sorted(rules).index(code),
            "kind": kind,
            "level": level,
            "message": {"text": text},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": location_uri},
                    }
                }
            ],
            "partialFingerprints": {
                "bioseclabFindingV1": _sha256_text(fingerprint_source),
            },
            "properties": {
                "bioseclab:result_state": state,
                "bioseclab:category": category,
                "bioseclab:severity": severity,
                "bioseclab:evidence_refs": [
                    ref for ref in _list(finding.get("evidence_refs")) if isinstance(ref, str)
                ],
                "bioseclab:limitations": [
                    str(entry) for entry in _list(finding.get("limitations"))
                ],
                "bioseclab:finding_id": _text(finding.get("finding_id")) or f"finding-{index + 1}",
            },
        }
        results.append(result)
    ordered_rules = [rules[key] for key in sorted(rules)]
    for result in results:
        result["ruleIndex"] = [rule["id"] for rule in ordered_rules].index(result["ruleId"])
    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "BioSecLab",
                "version": __version__,
                "rules": ordered_rules,
            }
        },
        "automationDetails": {
            "id": f"bioseclab/{envelope.report_kind}/{envelope.report_id}",
        },
        "results": results,
        "properties": {
            "bioseclab:report_kind": envelope.report_kind,
            "bioseclab:report_id": envelope.report_id,
            "bioseclab:template_version": envelope.template_version,
            "bioseclab:mapping_note": STANDARD_SEMANTICS["sarif"],
            "bioseclab:limitations": list(envelope.metadata.limitations),
        },
    }
    data: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }
    standard, path = STANDARD_FILES["sarif"]
    return StandardArtifact(
        key="sarif",
        standard=standard,
        path=path,
        data=data,
        semantics_note=STANDARD_SEMANTICS["sarif"],
    )


def _file_entity(
    *,
    name: str,
    role: str,
    sha256: str | None,
    size_bytes: int | None,
    seen: set[tuple[str, str | None]],
    parts: list[dict[str, Any]],
    role_buckets: dict[str, list[dict[str, str]]],
) -> None:
    if not name:
        return
    key = (name, sha256)
    if key in seen:
        return
    seen.add(key)
    digest_token = (sha256 or _sha256_text(f"{role}:{name}"))[:16]
    entity_id = f"files/{digest_token}-{_safe_slug(name, fallback='artifact')}"
    entity: dict[str, Any] = {
        "@id": entity_id,
        "@type": "File",
        "name": name,
        "description": f"Workflow {role} recorded by BioSecLab Workflow Assurance.",
    }
    if sha256:
        entity["sha256"] = sha256
    if size_bytes is not None and size_bytes >= 0:
        entity["contentSize"] = size_bytes
    parts.append(entity)
    role_buckets.setdefault(role, []).append({"@id": entity_id})


def build_ro_crate(envelope: ReportEnvelope) -> StandardArtifact:
    run = _workflow_run(envelope)
    run_id = _text(run.get("workflow_run_id")) or envelope.report_id
    metadata = _dict(run.get("metadata"))
    parts: list[dict[str, Any]] = []
    seen: set[tuple[str, str | None]] = set()
    role_buckets: dict[str, list[dict[str, str]]] = {}

    definition = _dict(metadata.get("workflow_definition"))
    for item in _list(definition.get("files")):
        entry = _dict(item)
        _file_entity(
            name=_text(entry.get("path")) or "workflow-definition",
            role="workflow_definition",
            sha256=_text(entry.get("sha256")),
            size_bytes=entry.get("size_bytes")
            if isinstance(entry.get("size_bytes"), int)
            and not isinstance(entry.get("size_bytes"), bool)
            else None,
            seen=seen,
            parts=parts,
            role_buckets=role_buckets,
        )
    for item in _list(metadata.get("tasks")):
        task = _dict(item)
        for field, role in (("inputs", "input"), ("outputs", "output")):
            for artifact_item in _list(task.get(field)):
                entry = _dict(artifact_item)
                _file_entity(
                    name=_text(entry.get("name")) or f"{role}-artifact",
                    role=role,
                    sha256=_text(entry.get("sha256")),
                    size_bytes=entry.get("size_bytes")
                    if isinstance(entry.get("size_bytes"), int)
                    and not isinstance(entry.get("size_bytes"), bool)
                    else None,
                    seen=seen,
                    parts=parts,
                    role_buckets=role_buckets,
                )
    for item in _list(metadata.get("references")):
        entry = _dict(item)
        _file_entity(
            name=_text(entry.get("name")) or "reference",
            role="reference",
            sha256=_text(entry.get("sha256")),
            size_bytes=entry.get("size_bytes")
            if isinstance(entry.get("size_bytes"), int)
            and not isinstance(entry.get("size_bytes"), bool)
            else None,
            seen=seen,
            parts=parts,
            role_buckets=role_buckets,
        )
    for item in _list(metadata.get("containers")):
        entry = _dict(item)
        reference = _text(entry.get("reference"))
        if not reference:
            continue
        token = _short_token(reference)
        parts.append(
            {
                "@id": f"#environment-{token}",
                "@type": "SoftwareApplication",
                "name": reference,
                "description": "Container image reference recorded by Workflow Assurance.",
                "identifier": _text(entry.get("digest")) or "unpinned",
                "softwareVersion": _text(entry.get("tag")) or "unknown",
            }
        )
    tool_ids: list[dict[str, str]] = []
    for item in _list(metadata.get("tools")):
        entry = _dict(item)
        name = _text(entry.get("name"))
        if not name:
            continue
        version = _text(entry.get("version")) or "unknown"
        token = _short_token(f"{name}|{version}")
        tool_id = f"#tool-{token}"
        parts.append(
            {
                "@id": tool_id,
                "@type": "SoftwareApplication",
                "name": name,
                "softwareVersion": version,
                "description": "Tool recorded by Workflow Assurance import.",
            }
        )
        tool_ids.append({"@id": tool_id})
    action_id = f"#workflow-run-{_safe_slug(run_id, fallback='run')}"
    agent_id = "#bioseclab"
    action: dict[str, Any] = {
        "@id": action_id,
        "@type": "CreateAction",
        "name": _text(run.get("workflow_name")) or "imported workflow run",
        "description": (
            "Workflow run assembled from imported read-only evidence. Reproducibility is "
            "NOT_ASSESSED; this RO-Crate is a subset packaging adapter."
        ),
        "agent": [{"@id": agent_id}],
        "instrument": tool_ids,
        "object": role_buckets.get("input", [])
        + role_buckets.get("workflow_definition", [])
        + role_buckets.get("reference", []),
        "result": role_buckets.get("output", []),
        "identifier": run_id,
    }
    if _text(run.get("started_at")):
        action["startTime"] = _text(run.get("started_at"))
    if _text(run.get("completed_at")):
        action["endTime"] = _text(run.get("completed_at"))
    root_id = "./"
    root: dict[str, Any] = {
        "@id": root_id,
        "@type": "Dataset",
        "name": f"BioSecLab Workflow Assurance Report - {run_id}",
        "description": (
            "RO-Crate 1.1 subset generated by BioSecLab from imported workflow evidence. "
            "Imported provenance fields do not demonstrate reproducibility."
        ),
        "datePublished": _envelope_timestamp(envelope),
        "conformsTo": [{"@id": "https://w3id.org/ro/crate/1.1"}],
        "hasPart": [{"@id": part["@id"]} for part in parts],
        "mentions": [{"@id": action_id}, {"@id": agent_id}],
    }
    data: dict[str, Any] = {
        "@context": "https://w3id.org/ro/crate/1.1/context",
        "@graph": [
            {
                "@id": "ro-crate-metadata.json",
                "@type": "CreativeWork",
                "conformsTo": {"@id": "https://w3id.org/ro/crate/1.1"},
                "about": {"@id": root_id},
            },
            root,
            {
                "@id": agent_id,
                "@type": "SoftwareApplication",
                "name": "BioSecLab",
                "softwareVersion": __version__,
                "description": "Local-first scientific pipeline assurance workbench.",
            },
            *parts,
            action,
        ],
    }
    standard, path = STANDARD_FILES["ro-crate"]
    return StandardArtifact(
        key="ro-crate",
        standard=standard,
        path=path,
        data=data,
        semantics_note=STANDARD_SEMANTICS["ro-crate"],
    )


def build_standard(envelope: ReportEnvelope, key: StandardKey) -> StandardArtifact:
    """Build one standard-format artifact from a report envelope."""
    if key == "in-toto":
        return build_in_toto_statement(envelope)
    if key == "cyclonedx":
        return build_cyclonedx_sbom(envelope)
    if key == "spdx":
        return build_spdx_sbom(envelope)
    if key == "ro-crate":
        return build_ro_crate(envelope)
    if key == "sarif":
        return build_sarif(envelope)
    raise ReportingError(f"Unsupported standard adapter '{key}'.", code="STANDARD_UNSUPPORTED")

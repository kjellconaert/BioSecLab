#!/usr/bin/env python3
"""Validate BioSecLab report schemas and examples using only the Python standard library.

This script does not import BioSecLab Python code. It demonstrates that external tools can
parse the versioned schemas, report envelope, evidence bundle manifest, and external
standard files directly from JSON.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_DIR = ROOT / "schemas" / "v1"
EXAMPLES = ROOT / "examples" / "reports"
BUNDLE = EXAMPLES / "example-bundle"


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _resolve_ref(root: dict[str, Any], ref: str) -> dict[str, Any]:
    if not ref.startswith("#/"):
        raise ValueError(f"Unsupported $ref: {ref}")
    node: Any = root
    for part in ref[2:].split("/"):
        node = node[part.replace("~1", "/").replace("~0", "~")]
    if not isinstance(node, dict):
        raise ValueError(f"$ref does not resolve to a schema object: {ref}")
    return node


def _type_matches(instance: Any, kind: str) -> bool:
    if kind == "null":
        return instance is None
    if kind == "string":
        return isinstance(instance, str)
    if kind == "integer":
        return isinstance(instance, int) and not isinstance(instance, bool)
    if kind == "number":
        return isinstance(instance, int | float) and not isinstance(instance, bool)
    if kind == "boolean":
        return isinstance(instance, bool)
    if kind == "array":
        return isinstance(instance, list)
    if kind == "object":
        return isinstance(instance, dict)
    return True


def validate(instance: Any, schema: dict[str, Any], root: dict[str, Any], path: str = "$") -> list[str]:
    """Validate the JSON Schema subset used by BioSecLab Pydantic schemas."""
    errors: list[str] = []
    if not isinstance(schema, dict):
        return errors
    if "$ref" in schema:
        return validate(instance, _resolve_ref(root, schema["$ref"]), root, path)
    if "allOf" in schema:
        for sub in schema["allOf"]:
            errors.extend(validate(instance, sub, root, path))
    if "anyOf" in schema:
        branches = schema["anyOf"]
        if not any(not validate(instance, sub, root, path) for sub in branches):
            errors.append(f"{path}: value does not match any allowed type")
    if "oneOf" in schema:
        matches = sum(1 for sub in schema["oneOf"] if not validate(instance, sub, root, path))
        if matches != 1:
            errors.append(f"{path}: value does not match exactly one schema")
    if "const" in schema and instance != schema["const"]:
        errors.append(f"{path}: value does not equal required constant")
    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: value is not in the allowed enum")
    if "type" in schema:
        kinds = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_type_matches(instance, kind) for kind in kinds):
            errors.append(f"{path}: expected type {kinds}, got {type(instance).__name__}")
            return errors
    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(f"{path}: string is shorter than minLength")
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errors.append(f"{path}: string is longer than maxLength")
        if "pattern" in schema and re.search(schema["pattern"], instance) is None:
            errors.append(f"{path}: string does not match pattern")
    if isinstance(instance, int | float) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: number below minimum")
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(f"{path}: number above maximum")
        if "exclusiveMinimum" in schema and instance <= schema["exclusiveMinimum"]:
            errors.append(f"{path}: number not above exclusiveMinimum")
        if "exclusiveMaximum" in schema and instance >= schema["exclusiveMaximum"]:
            errors.append(f"{path}: number not below exclusiveMaximum")
    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(f"{path}: array has too few items")
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            errors.append(f"{path}: array has too many items")
        if schema.get("uniqueItems") and len(instance) != len(
            {json.dumps(item, sort_keys=True) for item in instance}
        ):
            errors.append(f"{path}: array items are not unique")
        if isinstance(schema.get("items"), dict):
            for index, item in enumerate(instance):
                errors.extend(validate(item, schema["items"], root, f"{path}[{index}]"))
    if isinstance(instance, dict):
        for required in schema.get("required", []):
            if required not in instance:
                errors.append(f"{path}: missing required property '{required}'")
        properties = schema.get("properties", {})
        additional = schema.get("additionalProperties", True)
        for key, value in instance.items():
            if key in properties:
                errors.extend(validate(value, properties[key], root, f"{path}.{key}"))
            elif additional is False:
                errors.append(f"{path}: unexpected property '{key}'")
            elif isinstance(additional, dict):
                errors.extend(validate(value, additional, root, f"{path}.{key}"))
    return errors


def _check_schemas() -> list[str]:
    errors: list[str] = []
    expected = {
        "report-envelope.v1.json",
        "report-bundle-request.v1.json",
        "report-bundle-export-result.v1.json",
        "evidence-bundle-manifest.v1.json",
        "evidence-bundle-verification.v1.json",
        "sentinel-report.v1.json",
        "parser-comparison.v1.json",
        "workflow-assurance-report.v1.json",
        "chaos-experiment-report.v1.json",
        "gate-evaluation-report.v1.json",
    }
    files = {path.name for path in SCHEMA_DIR.glob("*.json")}
    if files != expected:
        errors.append(f"Schema directory files differ from expected: {sorted(files ^ expected)}")
    for path in sorted(SCHEMA_DIR.glob("*.json")):
        schema = _load(path)
        if not isinstance(schema, dict):
            errors.append(f"{path.name}: schema is not a JSON object")
            continue
        if not str(schema.get("$schema", "")).startswith(
            "https://json-schema.org/draft/2020-12/schema"
        ):
            errors.append(f"{path.name}: missing draft 2020-12 $schema")
        if not isinstance(schema.get("properties"), dict) or not schema.get("required"):
            errors.append(f"{path.name}: schema lacks properties or required fields")
    return errors


def _check_bundle() -> list[str]:
    errors: list[str] = []
    manifest_path = BUNDLE / "manifest.json"
    manifest = _load(manifest_path)
    manifest_schema = _load(SCHEMA_DIR / "evidence-bundle-manifest.v1.json")
    errors.extend(validate(manifest, manifest_schema, manifest_schema))
    if manifest.get("bundle_type") != "bioseclab.evidence_bundle":
        errors.append("manifest.json: unexpected bundle_type")
    for entry in manifest.get("files", []):
        path = BUNDLE / entry["path"]
        if not path.is_file():
            errors.append(f"manifest lists missing file: {entry['path']}")
            continue
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != entry["sha256"]:
            errors.append(f"digest mismatch: {entry['path']}")
        if len(data) != entry["size_bytes"]:
            errors.append(f"size mismatch: {entry['path']}")
    report_entry = manifest["reports"][0]
    report = _load(BUNDLE / report_entry["json_path"])
    envelope_schema = _load(SCHEMA_DIR / "report-envelope.v1.json")
    errors.extend(validate(report, envelope_schema, envelope_schema))
    if report.get("envelope_type") != "bioseclab.report_envelope":
        errors.append("report envelope: unexpected envelope_type")
    if report.get("report_kind") != report_entry["report_kind"]:
        errors.append("report envelope: report_kind differs from manifest")
    canonical_payload = json.dumps(
        report["payload"], sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    if hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest() != report["payload_digest"]:
        errors.append("report envelope: payload_digest mismatch")
    metadata = report["metadata"]
    for field in (
        "artifact_digests",
        "tool_plugin_versions",
        "configuration_versions",
        "timestamps",
        "result_state",
        "evidence_refs",
        "limitations",
    ):
        if field not in metadata:
            errors.append(f"report metadata: missing {field}")
    evidence_index = _load(BUNDLE / manifest["evidence_index_path"])
    if evidence_index.get("schema_version") != "1.0":
        errors.append("evidence index: unexpected schema_version")
    if set(metadata["evidence_refs"]) - set(evidence_index["evidence_refs"]):
        errors.append("evidence index: report evidence references are missing")
    standards = {entry["standard"]: entry for entry in manifest["standards"]}
    cyclonedx = _load(BUNDLE / standards["cyclonedx-1.5"]["path"])
    if cyclonedx.get("bomFormat") != "CycloneDX" or cyclonedx.get("specVersion") != "1.5":
        errors.append("CycloneDX example: unexpected bomFormat or specVersion")
    spdx = _load(BUNDLE / standards["spdx-2.3"]["path"])
    if spdx.get("spdxVersion") != "SPDX-2.3":
        errors.append("SPDX example: unexpected spdxVersion")
    ro_crate = _load(BUNDLE / standards["ro-crate-1.1"]["path"])
    if "ro/crate/1.1" not in str(ro_crate.get("@context", "")):
        errors.append("RO-Crate example: unexpected @context")
    statement = _load(BUNDLE / standards["in-toto-statement-v1"]["path"])
    if statement.get("_type") != "https://in-toto.io/Statement/v1":
        errors.append("in-toto example: unexpected _type")
    if not str(statement.get("predicateType", "")).startswith(
        "https://bioseclab.local/attestation/"
    ):
        errors.append("in-toto example: unexpected predicateType")
    return errors


def _check_sarif() -> list[str]:
    errors: list[str] = []
    sarif = _load(EXAMPLES / "sarif.example.json")
    if sarif.get("version") != "2.1.0":
        errors.append("SARIF example: version is not 2.1.0")
    if "sarif-2.1.0" not in str(sarif.get("$schema", "")):
        errors.append("SARIF example: missing 2.1.0 $schema")
    runs = sarif.get("runs")
    if not isinstance(runs, list) or not runs:
        errors.append("SARIF example: runs are missing")
    else:
        driver = runs[0].get("tool", {}).get("driver", {})
        if driver.get("name") != "BioSecLab":
            errors.append("SARIF example: unexpected tool driver")
        if not isinstance(runs[0].get("results"), list) or not runs[0]["results"]:
            errors.append("SARIF example: results are missing")
    return errors


def main() -> int:
    errors: list[str] = []
    errors.extend(_check_schemas())
    errors.extend(_check_bundle())
    errors.extend(_check_sarif())
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(
        json.dumps(
            {
                "ok": True,
                "schemas_checked": len(list(SCHEMA_DIR.glob("*.json"))),
                "bundle_manifest": "example-bundle/manifest.json",
                "sarif_example": "sarif.example.json",
                "bioseclab_imports": 0,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

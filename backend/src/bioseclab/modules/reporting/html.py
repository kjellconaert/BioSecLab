"""Deterministic, escaped HTML rendering for BioSecLab report envelopes."""

from __future__ import annotations

import html
import json
from typing import Any

from bioseclab.core.redaction import SecretRedactor
from bioseclab.modules.reporting.models import ReportEnvelope
from bioseclab.modules.sentinel.report import REPORT_CSP

_MAX_INLINE_DEPTH = 6


def _esc(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _redact(value: str, redactor: SecretRedactor | None) -> str:
    return redactor.redact_text(value) if redactor is not None else value


def _badge(status: object) -> str:
    token = _esc(status).lower().replace("_", "-")
    return f'<span class="status status-{token}">{_esc(status)}</span>'


def _render_scalar(value: Any, redactor: SecretRedactor | None) -> str:
    if value is None:
        return '<span class="muted">none</span>'
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, str):
        text = _redact(value, redactor)
        if "\n" in text or len(text) > 160:
            return f'<pre class="text">{_esc(text)}</pre>'
        return _esc(text)
    return _esc(value)


def _column_order(items: list[dict[str, Any]]) -> list[str]:
    columns: list[str] = []
    for item in items:
        for key in item:
            if key not in columns:
                columns.append(key)
    return columns


def _render_value(value: Any, redactor: SecretRedactor | None, depth: int = 0) -> str:
    if depth >= _MAX_INLINE_DEPTH:
        return (
            f'<pre class="text">{_esc(_redact(json.dumps(value, sort_keys=True), redactor))}</pre>'
        )
    if isinstance(value, dict):
        if not value:
            return '<span class="muted">none</span>'
        rows: list[str] = []
        for key, item in value.items():
            rows.append(
                f"<tr><th>{_esc(_redact(str(key), redactor))}</th>"
                f"<td>{_render_value(item, redactor, depth + 1)}</td></tr>"
            )
        return f'<table class="kv"><tbody>{"".join(rows)}</tbody></table>'
    if isinstance(value, list):
        if not value:
            return '<span class="muted">none</span>'
        if all(not isinstance(item, dict | list) for item in value):
            items = "".join(f"<li>{_render_scalar(item, redactor)}</li>" for item in value)
            return f"<ul>{items}</ul>"
        if all(isinstance(item, dict) for item in value):
            dictionaries = [item for item in value if isinstance(item, dict)]
            columns = _column_order(dictionaries)
            header = "".join(f"<th>{_esc(_redact(column, redactor))}</th>" for column in columns)
            body: list[str] = []
            for item in dictionaries:
                cells = "".join(
                    f"<td>{_render_value(item.get(column), redactor, depth + 1)}</td>"
                    for column in columns
                )
                body.append(f"<tr>{cells}</tr>")
            return (
                '<div class="scroll"><table class="nested">'
                f"<thead><tr>{header}</tr></thead><tbody>{''.join(body)}</tbody>"
                "</table></div>"
            )
        items = "".join(f"<li>{_render_value(item, redactor, depth + 1)}</li>" for item in value)
        return f"<ul>{items}</ul>"
    return _render_scalar(value, redactor)


def render_report_html(envelope: ReportEnvelope, *, redactor: SecretRedactor | None = None) -> str:
    """Render a report envelope to a deterministic standalone HTML document."""
    metadata = envelope.metadata
    lines: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{_esc(REPORT_CSP)}">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>BioSecLab {_esc(envelope.report_kind)} report - "
        f"{_esc(envelope.report_id)}</title>",
        "<style>",
        "body{font-family:system-ui,sans-serif;margin:2rem;line-height:1.45;"
        "color:#182026;background:#fff;}",
        "h1,h2,h3{line-height:1.2;} table{border-collapse:collapse;width:100%;margin:1rem 0;}",
        "th,td{border:1px solid #c7d0d9;padding:.45rem;text-align:left;vertical-align:top;",
        "font-size:.9rem;word-break:break-word;} th{background:#eef2f6;}",
        ".kv th{width:24%;} .scroll{overflow-x:auto;} table.nested td table{margin:.25rem 0;}",
        ".status{display:inline-block;padding:.1rem .45rem;border:1px solid #556;",
        "border-radius:.25rem;font-weight:600;font-size:.8rem;}",
        ".notice{border-left:5px solid #9a6700;background:#fff8e5;padding:.75rem 1rem;}",
        ".muted{color:#52606d;font-size:.9rem;} code{background:#eef2f6;padding:.1rem .25rem;}",
        "pre.text{white-space:pre-wrap;word-break:break-word;background:#eef2f6;",
        "padding:.5rem;margin:0;font-size:.82rem;}",
        "ul{margin:.25rem 0;padding-left:1.25rem;}",
        "</style>",
        "</head>",
        "<body>",
        f"<h1>BioSecLab {_esc(envelope.report_kind.replace('_', ' ').title())} Report</h1>",
        f'<p class="notice">{_esc(metadata.safety_notice)}</p>',
        f"<p><strong>Result state:</strong> {_badge(metadata.result_state)}</p>",
        "<h2>Report metadata</h2>",
        '<table class="kv"><tbody>',
        f"<tr><th>Report kind</th><td>{_esc(envelope.report_kind)}</td></tr>",
        f"<tr><th>Report ID</th><td><code>{_esc(envelope.report_id)}</code></td></tr>",
        f"<tr><th>Envelope schema version</th><td>{_esc(envelope.schema_version)}</td></tr>",
        f"<tr><th>Template version</th><td>{_esc(envelope.template_version)}</td></tr>",
        f"<tr><th>Source schema version</th><td>{_esc(metadata.source_schema_version)}</td></tr>",
        "<tr><th>Generated at (evidence time)</th><td>"
        f"{_esc(metadata.generated_at.isoformat())}</td></tr>",
        "<tr><th>Payload digest (SHA-256)</th><td><code>"
        f"{_esc(envelope.payload_digest)}</code></td></tr>",
        "</tbody></table>",
        "<h2>Limitations</h2><ul>",
    ]
    for item in metadata.limitations:
        lines.append(f"<li>{_esc(_redact(item, redactor))}</li>")
    lines.extend(["</ul>", "<h2>Artifacts and digests</h2>"])
    if metadata.artifacts:
        lines.append(
            '<div class="scroll"><table><thead><tr><th>Role</th><th>Artifact ID</th><th>Name</th>'
            "<th>SHA-256</th><th>Size (bytes)</th><th>Formats</th></tr></thead><tbody>"
        )
        for artifact in metadata.artifacts:
            lines.append(
                "<tr>"
                f"<td>{_esc(artifact.role)}</td>"
                f"<td><code>{_esc(artifact.artifact_id or 'none')}</code></td>"
                f"<td>{_esc(_redact(artifact.name or 'none', redactor))}</td>"
                f"<td><code>{_esc(artifact.sha256 or 'none')}</code></td>"
                "<td>"
                f"{_esc(artifact.size_bytes if artifact.size_bytes is not None else 'unknown')}"
                "</td>"
                f"<td>{_esc(', '.join(artifact.detected_formats) or 'unknown')}</td>"
                "</tr>"
            )
        lines.append("</tbody></table></div>")
    else:
        lines.append("<p>No artifact digests are recorded for this report.</p>")

    lines.append("<h2>Tool and plugin versions</h2>")
    if metadata.tool_plugin_versions:
        lines.append(
            "<table><thead><tr><th>Kind</th><th>Identifier</th><th>Version</th></tr></thead><tbody>"
        )
        for tool in metadata.tool_plugin_versions:
            lines.append(
                "<tr>"
                f"<td>{_esc(tool.kind)}</td>"
                f"<td><code>{_esc(_redact(tool.identifier, redactor))}</code></td>"
                f"<td>{_esc(_redact(tool.version, redactor))}</td>"
                "</tr>"
            )
        lines.append("</tbody></table>")
    else:
        lines.append("<p>No tool or plugin versions are recorded.</p>")

    lines.append("<h2>Configuration and policy versions</h2>")
    if metadata.configuration_versions:
        lines.append(
            "<table><thead><tr><th>Kind</th><th>Identifier</th><th>Version</th>"
            "<th>Fingerprint</th></tr></thead><tbody>"
        )
        for config in metadata.configuration_versions:
            lines.append(
                "<tr>"
                f"<td>{_esc(config.kind)}</td>"
                f"<td><code>{_esc(_redact(config.identifier, redactor))}</code></td>"
                f"<td>{_esc(_redact(config.version, redactor))}</td>"
                f"<td><code>{_esc(config.fingerprint or 'none')}</code></td>"
                "</tr>"
            )
        lines.append("</tbody></table>")
    else:
        lines.append("<p>No configuration or policy versions are recorded.</p>")

    lines.append("<h2>Timestamps</h2>")
    if metadata.timestamps:
        lines.append('<table class="kv"><tbody>')
        for key, value in metadata.timestamps.items():
            lines.append(
                f"<tr><th>{_esc(_redact(key, redactor))}</th>"
                f"<td>{_esc(_redact(value, redactor))}</td></tr>"
            )
        lines.append("</tbody></table>")
    else:
        lines.append("<p>No timestamps are recorded.</p>")

    lines.append("<h2>Evidence references</h2>")
    if metadata.evidence_refs:
        lines.append("<ul>")
        for ref in metadata.evidence_refs:
            lines.append(f"<li><code>{_esc(_redact(ref, redactor))}</code></li>")
        lines.append("</ul>")
    else:
        lines.append("<p>No evidence references are recorded.</p>")

    lines.append("<h2>Redaction</h2>")
    lines.append('<table class="kv"><tbody>')
    for key, value in metadata.redaction.model_dump(mode="json").items():
        lines.append(
            f"<tr><th>{_esc(_redact(key, redactor))}</th>"
            f"<td>{_render_scalar(value, redactor)}</td></tr>"
        )
    lines.append("</tbody></table>")

    lines.append("<h2>Report content</h2>")
    if envelope.payload:
        for payload_key, payload_value in envelope.payload.items():
            lines.append(f"<h3>{_esc(_redact(str(payload_key), redactor))}</h3>")
            lines.append(_render_value(payload_value, redactor))
    else:
        lines.append("<p>This report has no payload content.</p>")

    lines.extend(
        [
            "<h2>Report notes</h2>",
            "<p>This HTML file is a readable rendering of the versioned JSON report envelope. "
            "The JSON envelope is the source of truth. Integrity, format validity, scientific "
            "plausibility, and security findings are separate categories and are not "
            "interchangeable.</p>",
            "<p>Selected checks and policy outcomes do not prove that content is safe, "
            "scientifically correct, or compliant. A valid signature does not prove content is "
            "benign or correct.</p>",
            "</body>",
            "</html>",
            "",
        ]
    )
    return "\n".join(lines)

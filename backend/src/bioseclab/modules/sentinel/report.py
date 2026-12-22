"""HTML rendering for Sentinel reports. Every untrusted value is escaped."""

from __future__ import annotations

import html
from collections.abc import Iterable

from bioseclab.modules.sentinel.models import CheckSummary, SentinelReport

REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; base-uri 'none'"


def _esc(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _status_class(status: object) -> str:
    return f"status status-{_esc(status).lower()}"


def _badge(status: object) -> str:
    return f'<span class="{_status_class(status)}">{_esc(status)}</span>'


def render_html_report(report: SentinelReport) -> str:
    identification = report.identification
    lines: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{_esc(REPORT_CSP)}">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>BioSecLab Sentinel Report - {_esc(report.analysis_run_id)}</title>",
        "<style>",
        "body{font-family:system-ui,sans-serif;margin:2rem;line-height:1.45;color:#182026;}",
        "h1,h2{line-height:1.2;} table{border-collapse:collapse;width:100%;margin:1rem 0;}",
        "th,td{border:1px solid #c7d0d9;padding:.45rem;text-align:left;vertical-align:top;",
        "font-size:.9rem;word-break:break-word;} th{background:#eef2f6;}",
        ".status{display:inline-block;padding:.1rem .45rem;border:1px solid #556;",
        "border-radius:.25rem;font-weight:600;font-size:.8rem;}",
        ".notice{border-left:5px solid #9a6700;background:#fff8e5;padding:.75rem 1rem;}",
        ".muted{color:#52606d;font-size:.9rem;} code{background:#eef2f6;padding:.1rem .25rem;}",
        "</style>",
        "</head>",
        "<body>",
        "<h1>BioSecLab BioFile Sentinel Report</h1>",
        f'<p class="notice">{_esc(report.safety_notice)}</p>',
        f"<p><strong>Overall result state:</strong> {_badge(report.result_state)}</p>",
        "<h2>Artifact</h2>",
        "<table><tbody>",
        f"<tr><th>Analysis run</th><td><code>{_esc(report.analysis_run_id)}</code></td></tr>",
        f"<tr><th>Artifact ID</th><td><code>{_esc(report.artifact_id)}</code></td></tr>",
        f"<tr><th>SHA-256</th><td><code>{_esc(report.artifact_sha256)}</code></td></tr>",
        f"<tr><th>Size (bytes)</th><td>{_esc(report.artifact_size_bytes)}</td></tr>",
        f"<tr><th>Detected format</th><td>{_esc(report.detected_format)}</td></tr>",
        f"<tr><th>Report generated</th><td>{_esc(report.generated_at.isoformat())}</td></tr>",
        "</tbody></table>",
        "<h2>Identification</h2>",
        "<table><tbody>",
        "<tr><th>Extension candidate</th><td>"
        f"{_esc(identification.extension_format or 'none')}</td></tr>",
        "<tr><th>Extension compression</th><td>"
        f"{_esc(identification.extension_compression or 'none')}</td></tr>",
        f"<tr><th>Magic / content clue</th><td>{_esc(identification.magic_description)}</td></tr>",
        f"<tr><th>Detected format</th><td>{_esc(identification.detected_format)}</td></tr>",
        f"<tr><th>Compression</th><td>{_esc(identification.compression or 'none')}</td></tr>",
        f"<tr><th>Archive</th><td>{_esc(identification.archive_kind or 'no')}</td></tr>",
        f"<tr><th>Extension mismatch</th><td>{_esc(identification.extension_mismatch)}</td></tr>",
        "<tr><th>Compression mismatch</th><td>"
        f"{_esc(identification.compression_mismatch)}</td></tr>",
        f"<tr><th>Confidence</th><td>{_esc(identification.confidence)}</td></tr>",
        "</tbody></table>",
    ]
    if identification.notes:
        lines.append("<h3>Identification notes</h3><ul>")
        lines.extend(f"<li>{_esc(note)}</li>" for note in identification.notes)
        lines.append("</ul>")

    lines.append("<h2>Checks and evidence</h2>")
    lines.append(
        "<table><thead><tr><th>Check</th><th>Category</th><th>State</th><th>Tool / plugin</th>"
        "<th>Exit</th><th>Runtime (s)</th><th>Summary</th></tr></thead><tbody>"
    )
    for check in report.checks:
        lines.append(_check_row(check))
    lines.append("</tbody></table>")

    lines.append("<h2>Findings</h2>")
    if report.findings:
        lines.append(
            "<table><thead><tr><th>Code</th><th>Category</th><th>Severity</th><th>State</th>"
            "<th>Message and explanation</th><th>Evidence</th></tr></thead><tbody>"
        )
        for finding in report.findings:
            explanation = ""
            if finding.explanation:
                explanation = f'<div class="muted">{_esc(finding.explanation)}</div>'
            limitations = ""
            if finding.limitations:
                limitation_items = "".join(f"<li>{_esc(item)}</li>" for item in finding.limitations)
                limitations = f"<ul>{limitation_items}</ul>"
            refs = ", ".join(f"<code>{_esc(ref)}</code>" for ref in finding.evidence_refs)
            lines.append(
                "<tr>"
                f"<td><code>{_esc(finding.code)}</code></td>"
                f"<td>{_esc(finding.category.value)}</td>"
                f"<td>{_esc(finding.severity.value)}</td>"
                f"<td>{_badge(finding.status)}</td>"
                f"<td>{_esc(finding.message)}{explanation}{limitations}</td>"
                f"<td>{refs or 'none'}</td>"
                "</tr>"
            )
        lines.append("</tbody></table>")
    else:
        lines.append("<p>No findings were recorded for the checks that ran.</p>")

    archive = report.archive
    if archive is not None:
        lines.extend(
            [
                "<h2>Archive and compression inspection</h2>",
                "<table><tbody>",
                f"<tr><th>Archive kind</th><td>{_esc(archive.archive_kind)}</td></tr>",
                f"<tr><th>State</th><td>{_badge(archive.status)}</td></tr>",
                f"<tr><th>Entries inspected</th><td>{_esc(archive.entries_inspected)}</td></tr>",
                "<tr><th>Total declared expanded bytes</th><td>"
                f"{_esc(archive.total_uncompressed_bytes)}</td></tr>",
                f"<tr><th>Maximum depth</th><td>{_esc(archive.max_depth)}</td></tr>",
                "<tr><th>Maximum compression ratio</th><td>"
                f"{_esc(archive.max_compression_ratio)}</td></tr>",
                "</tbody></table>",
            ]
        )
        if archive.issues:
            lines.append(
                "<table><thead><tr><th>Code</th><th>State</th><th>Entry</th><th>Message</th>"
                "</tr></thead><tbody>"
            )
            for issue in archive.issues:
                lines.append(
                    "<tr>"
                    f"<td><code>{_esc(issue.code)}</code></td>"
                    f"<td>{_badge(issue.status)}</td>"
                    f"<td>{_esc(issue.entry_path or 'archive')}</td>"
                    f"<td>{_esc(issue.message)}</td>"
                    "</tr>"
                )
            lines.append("</tbody></table>")

    comparison = report.parser_comparison
    if comparison is not None:
        lines.extend(
            [
                "<h2>Differential parser comparison</h2>",
                f"<p><strong>Format:</strong> {_esc(comparison.format)}; "
                f"<strong>State:</strong> {_badge(comparison.status)}</p>",
                '<p class="notice">' + _esc(comparison.notice) + "</p>",
            ]
        )
        if comparison.observations:
            lines.append(
                "<table><thead><tr><th>Parser</th><th>Kind</th><th>Version</th><th>State</th>"
                "<th>Valid</th><th>Records</th><th>Header</th><th>Declared dependencies</th>"
                "</tr></thead><tbody>"
            )
            for observation in comparison.observations:
                lines.append(
                    "<tr>"
                    f"<td>{_esc(observation.parser_id)}</td>"
                    f"<td>{_esc(observation.kind)}</td>"
                    f"<td>{_esc(observation.tool_version)}</td>"
                    f"<td>{_badge(observation.result_state)}</td>"
                    f"<td>{_esc(observation.valid)}</td>"
                    f"<td>{_esc(observation.record_count)}</td>"
                    f"<td>{_esc(observation.header_present)}</td>"
                    "<td>"
                    f"{_esc(', '.join(observation.shared_dependencies) or 'none declared')}"
                    "</td>"
                    "</tr>"
                )
            lines.append("</tbody></table>")
        for title, section_items in (
            ("Compared fields", comparison.compared_fields),
            ("Agreements", comparison.agreements),
            ("Disagreements", comparison.disagreements),
            ("Warnings", comparison.warnings),
            ("Missing coverage", comparison.missing_coverage),
            ("Independence assessment", comparison.independence_assessment),
            ("Shared dependencies", comparison.shared_dependencies),
        ):
            if section_items:
                lines.append(f"<h3>{_esc(title)}</h3><ul>")
                lines.extend(f"<li>{_esc(item)}</li>" for item in section_items)
                lines.append("</ul>")

    lines.append("<h2>Limitations</h2><ul>")
    lines.extend(f"<li>{_esc(item)}</li>" for item in _dedupe(report.limitations))
    lines.append("</ul>")
    lines.append(
        '<p class="muted">Integrity, format validity, scientific plausibility, and security '
        "findings are separate categories and are not interchangeable.</p>"
    )
    lines.extend(["</body>", "</html>", ""])
    return "\n".join(lines)


def _check_row(check: CheckSummary) -> str:
    identity = check.plugin_id or check.tool_name or "unknown"
    if check.tool_name:
        identity = f"{check.tool_name} {check.tool_version or 'unknown'}"
    elif check.plugin_version:
        identity = f"{identity} {check.plugin_version}"
    exit_code = "n/a" if check.exit_code is None else str(check.exit_code)
    runtime = "n/a" if check.duration_seconds is None else f"{check.duration_seconds:.4f}"
    limitations = ""
    if check.limitations:
        items = "".join(f"<li>{_esc(item)}</li>" for item in check.limitations)
        limitations = f"<ul>{items}</ul>"
    return (
        "<tr>"
        f"<td><code>{_esc(check.check_name)}</code>"
        f'<div class="muted">{_esc(check.evidence_id)}</div></td>'
        f"<td>{_esc(check.category)}</td>"
        f"<td>{_badge(check.result_state)}</td>"
        f"<td>{_esc(identity)}</td>"
        f"<td>{_esc(exit_code)}</td>"
        f"<td>{_esc(runtime)}</td>"
        f"<td>{_esc(check.summary or '')}{limitations}</td>"
        "</tr>"
    )


def _dedupe(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result

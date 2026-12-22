"""Read-only adapters for completed Nextflow and Snakemake run directories.

The adapters only read metadata, reports, logs, and bounded run-directory files. They never
execute workflow code, Snakefiles, shell commands, or containers.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import stat
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from bioseclab.config import Settings
from bioseclab.core.redaction import SecretRedactor
from bioseclab.domain import WorkflowPlatform
from bioseclab.modules.workflow_assurance.errors import WorkflowImportError
from bioseclab.modules.workflow_assurance.models import REPRODUCIBILITY_STATEMENT

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_DIGEST_RE = re.compile(r"@sha256:([0-9a-f]{64})")
_CONTAINER_LINE_RE = re.compile(
    r"(?i)(?:container|docker|singularity|apptainer|image)\s*[:=]\s*['\"]?([^'\"\s,}]+)"
)
_REGISTRY_IMAGE_RE = re.compile(
    r"(?:quay\.io|docker\.io|ghcr\.io|biocontainers|registry\.[a-z0-9.-]+)/"
    r"[A-Za-z0-9._/-]+(?::[A-Za-z0-9._-]+)?(?:@sha256:[0-9a-f]{64})?"
)
_VERSION_LINE_RE = re.compile(
    r"(?i)^\s*(?:\[[^\]]+\]\s*)?([A-Za-z][A-Za-z0-9_.+-]{1,40})\s*(?:version)?\s*[:=]?\s*"
    r"v?([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[-+][A-Za-z0-9.-]+)?)\s*$"
)
_REVISION_RE = re.compile(
    r"(?i)(?:revision|commit|git[-_ ]?sha|git revision)\s*[:=]\s*['\"]?([A-Za-z0-9._/-]{4,64})"
)
_ISO_TIME_RE = re.compile(
    r"(?i)(?:started\s+at|completed\s+at|finished\s+at|start\s*:|end\s*:)\s*"
    r"['\"]?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?)"
)
_EXIT_RE = re.compile(r"(?i)\bexit(?: status| code)?\s*[:=]\s*(-?\d+)")
_REFERENCE_LINE_RE = re.compile(
    r"(?i)\b([A-Za-z][A-Za-z0-9_.-]*(?:ref|reference|fasta|genome|transcriptome|index|db)"
    r"[A-Za-z0-9_.-]*)\s*[:=]\s*['\"]([^'\"]+)['\"]"
)
_LAUNCH_RE = re.compile(r"Launching\s+`?([A-Za-z0-9_.-]+)`?")
_NEXTFLOW_VERSION_RE = re.compile(r"(?i)\bNextflow\s+(?:version\s+)?v?([0-9][A-Za-z0-9._+-]*)")
_SNAKEMAKE_VERSION_RE = re.compile(r"(?i)\bsnakemake\s+(?:version\s+)?v?([0-9][A-Za-z0-9._+-]*)")
_TASK_ID_CLEAN_RE = re.compile(r"[^A-Za-z0-9._:-]+")
_SKIPPED_TOOL_NAMES = {
    "error",
    "warning",
    "task",
    "process",
    "rule",
    "launching",
    "started",
    "completed",
    "finished",
    "execution",
    "workflow",
    "job",
    "session",
    "run",
    "profile",
    "submit",
    "complete",
    "revision",
    "command",
}


@dataclass
class ParsedWorkflow:
    platform: WorkflowPlatform
    workflow_name: str | None
    source_revision: str | None
    config_fingerprint: str | None
    parameter_fingerprint: str | None
    exit_status: int | None
    started_at: datetime | None
    completed_at: datetime | None
    input_artifact_digests: list[str]
    output_artifact_digests: list[str]
    missing_fields: list[str]
    inferred_fields: list[str]
    metadata: dict[str, Any]


class _DirectoryReader:
    """Bounded, read-only, non-symlink-following access to one run directory."""

    def __init__(self, base: Path, settings: Settings, redactor: SecretRedactor) -> None:
        self.base = Path(base).resolve()
        self.max_file_bytes = settings.workflow_max_file_bytes
        self.max_files = settings.workflow_max_files
        self.excerpt_chars = settings.workflow_log_excerpt_chars
        self.redactor = redactor
        self.sources: list[str] = []
        self.warnings: list[str] = []
        self.files_read = 0

    def safe_path(self, relative_path: str) -> Path | None:
        if "\x00" in relative_path or "\\" in relative_path:
            return None
        raw = relative_path.strip()
        if raw in ("", "."):
            return self.base
        if raw.startswith("/"):
            return None
        parts = [part for part in raw.split("/") if part != "."]
        if not parts or any(part in ("", "..") for part in parts):
            return None
        current = self.base
        for part in parts:
            current = current / part
            try:
                info = os.lstat(current)
            except FileNotFoundError:
                continue
            except OSError:
                return None
            if stat.S_ISLNK(info.st_mode):
                return None
        candidate = current.resolve(strict=False)
        if not candidate.is_relative_to(self.base):
            return None
        return candidate

    def exists_file(self, relative_path: str) -> bool:
        path = self.safe_path(relative_path)
        if path is None:
            return False
        try:
            info = os.lstat(path)
        except OSError:
            return False
        return stat.S_ISREG(info.st_mode)

    def read_bytes(self, relative_path: str, *, allow_truncate: bool = False) -> bytes | None:
        path = self.safe_path(relative_path)
        if path is None:
            return None
        try:
            info = os.lstat(path)
        except OSError:
            return None
        if not stat.S_ISREG(info.st_mode):
            self.warnings.append(f"Skipped non-regular or symlink file: {relative_path}")
            return None
        if self.files_read >= self.max_files:
            self.warnings.append("Workflow file count limit reached; some files were skipped.")
            return None
        complete = info.st_size <= self.max_file_bytes
        if not complete:
            message = f"File exceeds bounded read limit and was truncated: {relative_path}"
            self.warnings.append(message)
            if not allow_truncate:
                return None
        try:
            with path.open("rb") as handle:
                data = handle.read(self.max_file_bytes if not complete else info.st_size)
        except OSError:
            self.warnings.append(f"Could not read file: {relative_path}")
            return None
        self.files_read += 1
        if relative_path not in self.sources:
            self.sources.append(relative_path)
        return data

    def read_text(self, relative_path: str, *, allow_truncate: bool = False) -> str | None:
        data = self.read_bytes(relative_path, allow_truncate=allow_truncate)
        if data is None:
            return None
        return data.decode("utf-8", errors="replace")

    def walk_files(self, relative_dir: str) -> list[str]:
        directory = self.safe_path(relative_dir)
        if directory is None or not directory.is_dir() or directory.is_symlink():
            return []
        files: list[str] = []
        for current, dirnames, filenames in os.walk(directory, followlinks=False):
            dirnames[:] = sorted(
                name for name in dirnames if not (Path(current) / name).is_symlink()
            )
            for name in sorted(filenames):
                full = Path(current) / name
                if full.is_symlink() or not full.is_file():
                    continue
                relative = full.relative_to(self.base).as_posix()
                files.append(relative)
                if len(files) >= self.max_files:
                    self.warnings.append(
                        "Workflow file count limit reached while listing a folder."
                    )
                    return files
        return files

    def excerpt(self, text: str) -> str:
        redacted = self.redactor.redact_text(text)
        if self.excerpt_chars <= 0:
            return ""
        if len(redacted) <= self.excerpt_chars:
            return redacted
        return "[truncated]\n" + redacted[-self.excerpt_chars :]


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_sha256(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _redact_mapping(redactor: SecretRedactor, value: dict[str, Any]) -> dict[str, Any]:
    return cast("dict[str, Any]", _jsonable(redactor.redact_mapping(value)))


def _redact_text(redactor: SecretRedactor, value: str, limit: int = 512) -> str:
    return redactor.redact_text(value)[:limit]


def _parse_scalar(raw: str) -> Any:
    text = raw.strip().rstrip(",").strip()
    if not text:
        return ""
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        return text[1:-1]
    lowered = text.lower()
    if lowered in ("true", "false"):
        return lowered == "true"
    if lowered in ("null", "none", "~"):
        return None
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        pass
    return text


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    result: dict[str, Any] = {}
    stack: list[tuple[int, dict[str, Any]]] = [(-1, result)]
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("-"):
            continue
        line = raw_line.split(" #", 1)[0].rstrip()
        if ":" not in line:
            continue
        indent = len(line) - len(line.lstrip(" "))
        content = line.strip()
        key, _, rest = content.partition(":")
        key_text = key.strip().strip("'\"")
        if not key_text:
            continue
        rest = rest.strip()
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]
        if rest == "":
            child: dict[str, Any] = {}
            parent[key_text] = child
            stack.append((indent, child))
        else:
            parent[key_text] = _parse_scalar(rest)
    return result


def _parse_mapping_text(text: str, suffix: str) -> tuple[dict[str, Any] | None, str | None]:
    if suffix == ".json":
        try:
            loaded = json.loads(text)
        except (json.JSONDecodeError, ValueError) as exc:
            return None, f"invalid JSON: {exc.__class__.__name__}"
        if not isinstance(loaded, dict):
            return None, "expected a JSON object"
        return loaded, None
    parsed = _parse_simple_yaml(text)
    if not parsed:
        return None, "no key/value parameters were parsed"
    return parsed, None


def _normalize_iso(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _safe_identifier(value: Any, *, fallback: str) -> str:
    text = str(value).strip() if value is not None else ""
    cleaned = _TASK_ID_CLEAN_RE.sub("_", text)[:120].strip("._:")
    return cleaned or fallback


def _safe_display_name(value: Any) -> str:
    text = str(value).replace("\\", "/").strip().strip("'\"")
    if not text:
        return "artifact"
    return text.rsplit("/", 1)[-1][:256] or "artifact"


def _normalize_digest(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    digest = value.strip().lower()
    if digest.startswith("sha256:"):
        digest = digest[7:]
    return digest if _SHA256_RE.fullmatch(digest) else None


def _normalize_container(raw: Any, source: str, redactor: SecretRedactor) -> dict[str, Any] | None:
    digest: str | None = None
    if isinstance(raw, dict):
        reference_value = raw.get("reference") or raw.get("image") or raw.get("name")
        digest = _normalize_digest(raw.get("digest") or raw.get("sha256"))
    else:
        reference_value = raw
    if not isinstance(reference_value, str):
        return None
    reference = redactor.redact_text(reference_value).strip().strip("'\"")
    if not reference or "${" in reference or reference.startswith("$"):
        return None
    if reference.startswith("docker://"):
        reference = reference[len("docker://") :]
    digest_match = _DIGEST_RE.search(reference)
    if digest_match is not None:
        digest = digest_match.group(1)
        reference = reference.split("@", 1)[0]
    if digest is None and isinstance(raw, dict):
        digest = _normalize_digest(raw.get("digest") or raw.get("sha256"))
    reference = reference[:512]
    if not reference:
        return None
    tag: str | None = None
    last_part = reference.rsplit("/", 1)[-1]
    if ":" in last_part:
        tag = last_part.rsplit(":", 1)[1]
    return {
        "reference": reference,
        "tag": tag,
        "digest": digest,
        "pinned": digest is not None,
        "source": source,
    }


def _extract_containers_from_text(
    text: str, source: str, redactor: SecretRedactor
) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for line in text.splitlines():
        candidates: list[str] = []
        for match in _CONTAINER_LINE_RE.finditer(line):
            candidates.append(match.group(1))
        for match in _REGISTRY_IMAGE_RE.finditer(line):
            candidates.append(match.group(0))
        for token in candidates:
            cleaned = token.strip().strip(",;)}'\"")
            item = _normalize_container(cleaned, source, redactor)
            if item is not None:
                found.append(item)
    return found


def _merge_containers(
    existing: list[dict[str, Any]], new_items: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    seen: dict[str, dict[str, Any]] = {}
    for item in [*existing, *new_items]:
        key = item["reference"]
        if key not in seen or (seen[key].get("digest") is None and item.get("digest") is not None):
            seen[key] = item
    return list(seen.values())


def _add_tool(
    tools: list[dict[str, Any]],
    name: str,
    version: Any,
    source: str,
    *,
    inferred: bool = False,
    redactor: SecretRedactor,
) -> None:
    clean_name = redactor.redact_text(name).strip()[:128]
    if not clean_name or clean_name.lower() in _SKIPPED_TOOL_NAMES:
        return
    clean_version = None
    if version is not None:
        clean_version = redactor.redact_text(str(version)).strip()[:64] or None
    key = (clean_name.lower(), clean_version)
    for item in tools:
        if (item["name"].lower(), item.get("version")) == key:
            return
    tools.append(
        {
            "name": clean_name,
            "version": clean_version,
            "source": source,
            "inferred": inferred,
        }
    )


def _extract_tools_from_text(
    text: str,
    source: str,
    tools: list[dict[str, Any]],
    redactor: SecretRedactor,
) -> None:
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//")):
            continue
        match = _VERSION_LINE_RE.match(stripped)
        if match is None:
            continue
        name = match.group(1)
        if name.lower() in _SKIPPED_TOOL_NAMES or len(name) < 2:
            continue
        _add_tool(tools, name, match.group(2), source, inferred=True, redactor=redactor)


def _read_metadata_documents(
    reader: _DirectoryReader, platform: WorkflowPlatform
) -> tuple[dict[str, Any], list[str]]:
    merged: dict[str, Any] = {}
    docs: list[str] = []
    for candidate in ("run-metadata.json", "bioseclab-run.json"):
        text = reader.read_text(candidate)
        if text is None:
            continue
        try:
            loaded = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            reader.warnings.append(f"{candidate} is not valid JSON and was skipped.")
            continue
        if isinstance(loaded, dict):
            docs.append(candidate)
            merged.update(loaded)
    declared = merged.get("platform")
    if isinstance(declared, str) and declared.strip():
        normalized = declared.strip().lower()
        expected = platform.value
        if normalized != expected:
            raise WorkflowImportError(
                f"Declared platform '{normalized}' does not match selected adapter '{expected}'.",
                code="WORKFLOW_PLATFORM_MISMATCH",
            )
    return merged, docs


def _collect_explicit_tools(
    raw: Any, tools: list[dict[str, Any]], source: str, redactor: SecretRedactor
) -> None:
    if isinstance(raw, dict):
        for name, version in raw.items():
            _add_tool(tools, str(name), version, source, redactor=redactor)
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict):
                name = item.get("name") or item.get("tool")
                if isinstance(name, str):
                    _add_tool(
                        tools,
                        name,
                        item.get("version"),
                        source,
                        inferred=bool(item.get("inferred", False)),
                        redactor=redactor,
                    )
            elif isinstance(item, str):
                parts = item.split()
                if parts:
                    _add_tool(
                        tools,
                        parts[0],
                        parts[1] if len(parts) > 1 else None,
                        source,
                        redactor=redactor,
                    )


def _collect_explicit_containers(
    raw: Any,
    containers: list[dict[str, Any]],
    source: str,
    redactor: SecretRedactor,
) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    items = raw if isinstance(raw, list) else [raw] if raw is not None else []
    for item in items:
        normalized = _normalize_container(item, source, redactor)
        if normalized is not None:
            found.append(normalized)
    return _merge_containers(containers, found)


def _file_artifact_detail(
    reader: _DirectoryReader,
    raw_value: Any,
    *,
    direction: str,
    source: str,
    redactor: SecretRedactor,
) -> dict[str, Any] | None:
    name_value: Any = None
    raw_path: Any = None
    explicit_digest: str | None = None
    if isinstance(raw_value, str):
        digest = _normalize_digest(raw_value)
        if digest is not None:
            return {
                "name": None,
                "sha256": digest,
                "size_bytes": None,
                "direction": direction,
                "source": source,
            }
        raw_path = raw_value
        explicit_digest = None
    elif isinstance(raw_value, dict):
        raw_path = raw_value.get("path") or raw_value.get("name") or raw_value.get("file")
        explicit_digest = _normalize_digest(raw_value.get("sha256") or raw_value.get("digest"))
        name_value = raw_value.get("name") or raw_value.get("path")
    else:
        return None
    name = _safe_display_name(name_value if name_value else raw_path)
    name = _redact_text(redactor, name)
    if explicit_digest is not None:
        return {
            "name": name,
            "sha256": explicit_digest,
            "size_bytes": None,
            "direction": direction,
            "source": source,
        }
    digest = None
    size_bytes: int | None = None
    if isinstance(raw_path, str) and raw_path.strip():
        relative = raw_path.strip().replace("\\", "/")
        candidate = reader.safe_path(relative)
        if (
            candidate is not None
            and candidate.is_relative_to(reader.base)
            and not relative.startswith("/")
            and ".." not in relative.split("/")
            and reader.exists_file(relative)
        ):
            data = reader.read_bytes(relative)
            if data is not None:
                digest = _sha256_bytes(data)
                size_bytes = len(data)
    return {
        "name": name,
        "sha256": digest,
        "size_bytes": size_bytes,
        "direction": direction,
        "source": source,
    }


def _collect_artifact_values(
    reader: _DirectoryReader,
    raw: Any,
    *,
    direction: str,
    source: str,
    redactor: SecretRedactor,
) -> list[dict[str, Any]]:
    details: list[dict[str, Any]] = []
    if isinstance(raw, dict):
        items: list[Any] = []
        for key, value in raw.items():
            if isinstance(value, dict):
                item = dict(value)
                item.setdefault("name", key)
                items.append(item)
            else:
                items.append({"name": key, "sha256": value})
    elif isinstance(raw, list):
        items = raw
    else:
        items = [raw] if raw is not None else []
    for item in items:
        detail = _file_artifact_detail(
            reader, item, direction=direction, source=source, redactor=redactor
        )
        if detail is not None:
            details.append(detail)
    return details


def _collect_directory_artifacts(
    reader: _DirectoryReader, relative_dir: str, *, direction: str
) -> list[dict[str, Any]]:
    details: list[dict[str, Any]] = []
    for relative in reader.walk_files(relative_dir):
        data = reader.read_bytes(relative)
        if data is None:
            continue
        details.append(
            {
                "name": relative[len(relative_dir) + 1 :],
                "sha256": _sha256_bytes(data),
                "size_bytes": len(data),
                "direction": direction,
                "source": relative,
            }
        )
    return details


def _merge_artifacts(
    existing: list[dict[str, Any]], new_items: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    merged = list(existing)
    seen_digests = {item.get("sha256") for item in existing if item.get("sha256")}
    seen_names = {(item.get("name"), item.get("sha256")) for item in existing}
    for item in new_items:
        digest = item.get("sha256")
        if digest and digest in seen_digests:
            continue
        key = (item.get("name"), digest)
        if key in seen_names:
            continue
        seen_names.add(key)
        if digest:
            seen_digests.add(digest)
        merged.append(item)
    return merged


def _collect_references(
    reader: _DirectoryReader,
    raw: Any,
    *,
    source: str,
    redactor: SecretRedactor,
    inferred: bool = False,
) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    if isinstance(raw, dict):
        entries: list[Any] = []
        for key, value in raw.items():
            if isinstance(value, dict):
                item = dict(value)
                item.setdefault("name", key)
                entries.append(item)
            else:
                entries.append({"name": key, "identity": value})
    elif isinstance(raw, list):
        entries = raw
    elif isinstance(raw, str):
        entries = [raw]
    else:
        entries = []
    for entry in entries:
        raw_path: Any = None
        digest: str | None = None
        sha256: str | None = None
        identity = ""
        name = "reference"
        if isinstance(entry, str):
            raw_path = entry
            digest = _normalize_digest(entry)
            name = _safe_display_name(entry)
            identity = _redact_text(redactor, name)
            sha256 = digest
        elif isinstance(entry, dict):
            raw_path = entry.get("path") or entry.get("file")
            digest = _normalize_digest(entry.get("sha256") or entry.get("digest"))
            name_value = entry.get("name") or raw_path or "reference"
            name = _redact_text(redactor, _safe_display_name(name_value))
            identity_value = entry.get("identity") or entry.get("version") or raw_path or digest
            identity = _redact_text(redactor, _safe_display_name(identity_value))
            sha256 = digest
        else:
            continue
        size_bytes: int | None = None
        if isinstance(raw_path, str) and raw_path.strip():
            relative = raw_path.strip().replace("\\", "/")
            candidate = reader.safe_path(relative)
            if (
                candidate is not None
                and candidate.is_relative_to(reader.base)
                and not relative.startswith("/")
                and ".." not in relative.split("/")
                and reader.exists_file(relative)
            ):
                data = reader.read_bytes(relative)
                if data is not None:
                    sha256 = _sha256_bytes(data)
                    size_bytes = len(data)
                    identity = relative
        if sha256 is None and not identity:
            identity = "unknown"
        found.append(
            {
                "name": name,
                "identity": identity,
                "sha256": sha256,
                "size_bytes": size_bytes,
                "source": source,
                "inferred": inferred,
            }
        )
    return found


def _collect_reference_directory(
    reader: _DirectoryReader, relative_dir: str
) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for relative in reader.walk_files(relative_dir):
        data = reader.read_bytes(relative)
        if data is None:
            continue
        found.append(
            {
                "name": relative,
                "identity": relative,
                "sha256": _sha256_bytes(data),
                "size_bytes": len(data),
                "source": relative,
                "inferred": False,
            }
        )
    return found


def _extract_nextflow_config_values(text: str) -> tuple[dict[str, Any], dict[str, str]]:
    params: dict[str, Any] = {}
    manifest: dict[str, str] = {}
    for block_match in re.finditer(r"\bparams\s*\{([^}]*)\}", text, re.DOTALL):
        for raw_line in block_match.group(1).splitlines():
            line = raw_line.split("//", 1)[0].strip()
            if not line or ("=" not in line and ":" not in line):
                continue
            pieces = re.split(r"([=:])", line, maxsplit=1)
            key = pieces[0].strip().strip("'\"")
            value = pieces[2].strip() if len(pieces) > 2 else ""
            if key:
                params[key] = _parse_scalar(value)
    for param_match in re.finditer(r"(?m)^\s*params\.([A-Za-z0-9_.-]+)\s*[:=]\s*(.+?)\s*$", text):
        params[param_match.group(1)] = _parse_scalar(param_match.group(2))
    for block_match in re.finditer(r"\bmanifest\s*\{([^}]*)\}", text, re.DOTALL):
        # Only top-level manifest assignments count. Contributor lists and
        # other nested blocks also use `name:`/`key:` lines; they must not
        # overwrite the manifest workflow name.
        square_depth = 0
        brace_depth = 0
        in_triple_quote = False
        for raw_line in block_match.group(1).splitlines():
            line = raw_line.split("//", 1)[0].strip()
            if in_triple_quote:
                if line.count('"""') % 2 == 1:
                    in_triple_quote = False
                continue
            if not line:
                continue
            if square_depth == 0 and brace_depth == 0:
                manifest_match = re.match(r"([A-Za-z0-9_-]+)\s*[:=]\s*(.+)", line)
                if manifest_match:
                    manifest[manifest_match.group(1).lower()] = str(
                        _parse_scalar(manifest_match.group(2))
                    )
            if line.count('"""') % 2 == 1:
                in_triple_quote = True
                continue
            code_part = re.sub(r"'(?:\\.|[^'])*'|\"(?:\\.|[^\"])*\"", "", line)
            square_depth = max(0, square_depth + code_part.count("[") - code_part.count("]"))
            brace_depth = max(0, brace_depth + code_part.count("{") - code_part.count("}"))
    return params, manifest


def _extract_references_from_config(
    text: str, reader: _DirectoryReader, redactor: SecretRedactor
) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for line in text.splitlines():
        if line.strip().startswith(("#", "//")):
            continue
        for match in _REFERENCE_LINE_RE.finditer(line):
            key = match.group(1)
            raw_value = match.group(2)
            detail = _collect_references(
                reader,
                [{"name": key, "path": raw_value}],
                source="config_inference",
                redactor=redactor,
                inferred=True,
            )
            found.extend(detail)
    return found


def _parse_config_and_params(
    reader: _DirectoryReader,
    metadata: dict[str, Any],
    platform: WorkflowPlatform,
    redactor: SecretRedactor,
) -> tuple[str | None, str | None, dict[str, Any], list[str], list[dict[str, Any]], dict[str, str]]:
    config_sources: list[str] = []
    config_payload: Any = None
    config_fingerprint: str | None = None
    parameter_fingerprint: str | None = None
    parameters: dict[str, Any] = {}
    references_from_config: list[dict[str, Any]] = []
    manifest_values: dict[str, str] = {}

    explicit_config = metadata.get("config")
    if isinstance(explicit_config, dict) and explicit_config:
        redacted_config = _redact_mapping(redactor, explicit_config)
        config_fingerprint = _canonical_sha256(redacted_config)
        config_sources.append("run-metadata.json#config")
        config_payload = redacted_config
    else:
        config_candidates = (
            ["nextflow.config"]
            if platform == WorkflowPlatform.NEXTFLOW
            else [
                "config.yaml",
                "config.yml",
                "config.json",
                "workflow/config.yaml",
                "workflow/config.yml",
                "config/config.yaml",
                "config/config.yml",
                "config/config.json",
            ]
        )
        for candidate in config_candidates:
            text = reader.read_text(candidate)
            if text is None:
                continue
            redacted_text = redactor.redact_text(text)
            suffix = Path(candidate).suffix.lower()
            parsed, error = _parse_mapping_text(redacted_text, suffix)
            if parsed is not None:
                redacted_payload = _redact_mapping(redactor, parsed)
                config_fingerprint = _canonical_sha256(redacted_payload)
                config_payload = redacted_payload
            else:
                config_fingerprint = _canonical_sha256(redacted_text)
                config_payload = redacted_text
                reader.warnings.append(f"Config parsed as text only for {candidate}: {error}")
            config_sources.append(candidate)
            if platform == WorkflowPlatform.NEXTFLOW and suffix == ".config":
                nf_params, manifest = _extract_nextflow_config_values(redacted_text)
                if nf_params and not isinstance(metadata.get("params"), dict):
                    parameters.update(nf_params)
                manifest_values.update(manifest)
            references_from_config.extend(
                _extract_references_from_config(redacted_text, reader, redactor)
            )
            break

    explicit_params = metadata.get("params")
    if isinstance(explicit_params, dict):
        parameters = _redact_mapping(redactor, explicit_params)
    else:
        param_candidates = (
            ["params.json", "params.yaml", "params.yml", "params.json", "nextflow.config"]
            if platform == WorkflowPlatform.NEXTFLOW
            else ["params.json", "params.yaml", "params.yml"]
        )
        seen_candidates: set[str] = set()
        for candidate in param_candidates:
            if candidate in seen_candidates:
                continue
            seen_candidates.add(candidate)
            if candidate == "nextflow.config":
                continue
            text = reader.read_text(candidate)
            if text is None:
                continue
            suffix = Path(candidate).suffix.lower()
            parsed, error = _parse_mapping_text(redactor.redact_text(text), suffix)
            if parsed is None:
                reader.warnings.append(
                    f"Parameters file could not be parsed ({candidate}): {error}"
                )
                continue
            parameters.update(_redact_mapping(redactor, parsed))
        for extra in reader.walk_files("pipeline_info"):
            name = Path(extra).name
            if (
                platform == WorkflowPlatform.NEXTFLOW
                and name.startswith("params_")
                and name.endswith(".json")
            ):
                text = reader.read_text(extra)
                if text is None:
                    continue
                parsed, error = _parse_mapping_text(redactor.redact_text(text), ".json")
                if parsed is None:
                    reader.warnings.append(
                        f"Parameters file could not be parsed ({extra}): {error}"
                    )
                else:
                    parameters.update(_redact_mapping(redactor, parsed))
    if parameters:
        redacted_parameters = _redact_mapping(redactor, parameters)
        parameters = redacted_parameters
        parameter_fingerprint = _canonical_sha256(redacted_parameters)

    if config_payload is None:
        config_payload = None
    _ = config_payload
    return (
        config_fingerprint,
        parameter_fingerprint,
        parameters,
        config_sources,
        references_from_config,
        manifest_values,
    )


def _parse_logs(
    reader: _DirectoryReader,
    platform: WorkflowPlatform,
    log_candidates: list[str],
    tools: list[dict[str, Any]],
    redactor: SecretRedactor,
) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    log_sources: list[str] = []
    excerpts: list[str] = []
    containers: list[dict[str, Any]] = []
    for candidate in log_candidates:
        text = reader.read_text(candidate, allow_truncate=True)
        if text is None:
            continue
        log_sources.append(candidate)
        excerpts.append(reader.excerpt(text))
        redacted = redactor.redact_text(text)
        engine_pattern = (
            _NEXTFLOW_VERSION_RE if platform == WorkflowPlatform.NEXTFLOW else _SNAKEMAKE_VERSION_RE
        )
        engine_name = "nextflow" if platform == WorkflowPlatform.NEXTFLOW else "snakemake"
        engine_match = engine_pattern.search(redacted)
        if engine_match is not None:
            _add_tool(
                tools,
                engine_name,
                engine_match.group(1),
                candidate,
                inferred=False,
                redactor=redactor,
            )
        _extract_tools_from_text(redacted, candidate, tools, redactor)
        containers.extend(_extract_containers_from_text(redacted, candidate, redactor))
    return containers, excerpts, log_sources


def _collect_tasks_from_nextflow_trace(
    reader: _DirectoryReader, candidate: str, redactor: SecretRedactor
) -> list[dict[str, Any]]:
    text = reader.read_text(candidate)
    if text is None:
        return []
    tasks: list[dict[str, Any]] = []
    reader = reader
    rows = csv.DictReader(io.StringIO(text), delimiter="\t")
    if not rows.fieldnames:
        return []
    for index, row in enumerate(rows):
        if index >= 10_000:
            reader.warnings.append(
                "Workflow trace row limit reached; remaining tasks were skipped."
            )
            break
        normalized = {
            str(key).strip().lstrip("\ufeff").lower(): value for key, value in row.items() if key
        }
        exit_raw = normalized.get("exit") or normalized.get("exit_status")
        exit_status: int | None = None
        if isinstance(exit_raw, str) and exit_raw.strip():
            try:
                exit_status = int(float(exit_raw.strip()))
            except ValueError:
                exit_status = None
        task_id = _safe_identifier(
            normalized.get("task_id") or normalized.get("id"), fallback=f"task-{index + 1}"
        )
        process = _redact_text(
            redactor,
            normalized.get("process") or normalized.get("name") or "unknown-process",
            256,
        )
        status = normalized.get("status")
        status_text = _redact_text(redactor, status, 64) if status else None
        task: dict[str, Any] = {
            "task_id": task_id,
            "name": process,
            "status": status_text,
            "exit_status": exit_status,
            "source": candidate,
        }
        container_value = normalized.get("container") or normalized.get("environment")
        if isinstance(container_value, str) and container_value.strip():
            task["container"] = _redact_text(redactor, container_value.strip(), 512)
        for source_key, target_key in (
            ("hash", "hash"),
            ("start", "started_at"),
            ("complete", "completed_at"),
            ("duration", "duration"),
            ("realtime", "realtime"),
        ):
            value = normalized.get(source_key)
            if isinstance(value, str) and value.strip():
                if target_key in ("hash",):
                    task[target_key] = _redact_text(redactor, value, 128)
                else:
                    task[target_key] = _redact_text(redactor, value, 128)
        tasks.append(task)
    return tasks


def _collect_tasks_from_snakemake_metadata(
    reader: _DirectoryReader, redactor: SecretRedactor
) -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []
    files = [
        relative
        for relative in reader.walk_files(".snakemake/metadata")
        if relative.endswith(".json")
    ]
    for index, relative in enumerate(files):
        text = reader.read_text(relative)
        if text is None:
            continue
        try:
            item = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            reader.warnings.append(f"Snakemake metadata is not valid JSON: {relative}")
            continue
        if not isinstance(item, dict):
            continue
        rule_value = item.get("rule") or "unknown-rule"
        rule = _redact_text(redactor, str(rule_value), 256)
        status_value = item.get("status")
        status_text = (
            _redact_text(redactor, str(status_value), 64) if status_value is not None else None
        )
        return_raw = item.get("returncode", item.get("exit_status"))
        exit_status: int | None = None
        if isinstance(return_raw, (int, str)):
            try:
                exit_status = int(return_raw)
            except (TypeError, ValueError):
                exit_status = None
        task_id = _safe_identifier(Path(relative).stem, fallback=f"task-{index + 1}")
        task: dict[str, Any] = {
            "task_id": task_id,
            "name": rule,
            "status": status_text,
            "exit_status": exit_status,
            "source": relative,
        }
        input_details: list[dict[str, Any]] = []
        output_details: list[dict[str, Any]] = []
        raw_inputs = item.get("input")
        raw_outputs = item.get("output")
        if isinstance(raw_inputs, list):
            for value in raw_inputs[:256]:
                detail = _file_artifact_detail(
                    reader,
                    value,
                    direction="input",
                    source=relative,
                    redactor=redactor,
                )
                if detail is not None:
                    input_details.append(detail)
        if isinstance(raw_outputs, list):
            for value in raw_outputs[:256]:
                detail = _file_artifact_detail(
                    reader,
                    value,
                    direction="output",
                    source=relative,
                    redactor=redactor,
                )
                if detail is not None:
                    output_details.append(detail)
        if input_details:
            task["inputs"] = input_details
        if output_details:
            task["outputs"] = output_details
        shellcmd = item.get("shellcmd")
        if isinstance(shellcmd, str) and shellcmd.strip():
            redacted_command = redactor.redact_text(shellcmd)
            task["command_sha256"] = _sha256_bytes(redacted_command.encode("utf-8"))
        tasks.append(task)
    return tasks


def _normalize_explicit_task(
    reader: _DirectoryReader,
    raw: Any,
    index: int,
    platform: WorkflowPlatform,
    redactor: SecretRedactor,
) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    task_id = _safe_identifier(
        raw.get("task_id") or raw.get("id") or raw.get("name"), fallback=f"task-{index + 1}"
    )
    name = raw.get("name") or raw.get("process") or raw.get("rule") or "unknown-task"
    exit_raw = raw.get("exit_status", raw.get("exit"))
    exit_status: int | None = None
    if isinstance(exit_raw, int) and not isinstance(exit_raw, bool):
        exit_status = exit_raw
    elif isinstance(exit_raw, str) and exit_raw.strip():
        try:
            exit_status = int(exit_raw.strip())
        except ValueError:
            exit_status = None
    task: dict[str, Any] = {
        "task_id": task_id,
        "name": _redact_text(redactor, str(name), 256),
        "status": (
            _redact_text(redactor, str(raw["status"]), 64)
            if raw.get("status") is not None
            else None
        ),
        "exit_status": exit_status,
        "tool": (
            _redact_text(redactor, str(raw["tool"]), 128) if raw.get("tool") is not None else None
        ),
        "environment": raw.get("environment"),
        "container": raw.get("container"),
        "source": "run-metadata.json",
    }
    for key in ("started_at", "completed_at", "duration_seconds", "rule"):
        if raw.get(key) is not None:
            task[key] = raw[key]
    for artifact_key, direction in (("inputs", "input"), ("outputs", "output")):
        raw_items = raw.get(artifact_key)
        if not isinstance(raw_items, list):
            continue
        details: list[dict[str, Any]] = []
        for value in raw_items[:256]:
            detail = _file_artifact_detail(
                reader,
                value,
                direction=direction,
                source="run-metadata.json",
                redactor=redactor,
            )
            if detail is not None:
                details.append(detail)
        if details:
            task[artifact_key] = details
    if isinstance(task.get("environment"), str):
        task["environment"] = _redact_text(redactor, task["environment"], 256)
    if isinstance(task.get("container"), str):
        task["container"] = _redact_text(redactor, task["container"], 256)
    for key in ("started_at", "completed_at", "duration", "duration_seconds"):
        if key in task and isinstance(task[key], str):
            task[key] = _redact_text(redactor, task[key], 128)
    if platform == WorkflowPlatform.NEXTFLOW:
        task.setdefault("rule", None)
    return task


def _merge_outputs_into_run(
    metadata: dict[str, Any],
    input_details: list[dict[str, Any]],
    output_details: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str], list[str]]:
    inputs = _merge_artifacts([], input_details)
    outputs = _merge_artifacts([], output_details)
    input_digests = sorted({str(item["sha256"]) for item in inputs if item.get("sha256")})
    output_digests = sorted({str(item["sha256"]) for item in outputs if item.get("sha256")})
    metadata["input_artifacts"] = inputs
    metadata["output_artifacts"] = outputs
    return inputs, outputs, input_digests, output_digests


def _compute_missing_fields(
    *,
    workflow_name: str | None,
    source_revision: str | None,
    config_fingerprint: str | None,
    parameter_fingerprint: str | None,
    exit_status: int | None,
    started_at: datetime | None,
    completed_at: datetime | None,
    input_digests: list[str],
    output_digests: list[str],
    tools: list[dict[str, Any]],
    containers: list[dict[str, Any]],
    references: list[dict[str, Any]],
    tasks: list[dict[str, Any]],
    workflow_definition_files: list[dict[str, Any]],
) -> list[str]:
    missing: list[str] = []
    if workflow_name is None:
        missing.append("workflow_name")
    if source_revision is None:
        missing.append("source_revision")
    if config_fingerprint is None:
        missing.append("config_fingerprint")
    if parameter_fingerprint is None:
        missing.append("parameter_fingerprint")
    if exit_status is None:
        missing.append("exit_status")
    if started_at is None:
        missing.append("started_at")
    if completed_at is None:
        missing.append("completed_at")
    if not input_digests:
        missing.append("input_artifacts")
    if not output_digests:
        missing.append("output_artifacts")
    if not tools:
        missing.append("tools")
    elif any(item.get("version") is None for item in tools):
        missing.append("tool_versions")
    if not containers:
        missing.append("containers")
    elif any(item.get("digest") is None for item in containers):
        missing.append("container_digests")
    if not references:
        missing.append("references")
    elif any(not item.get("sha256") and not item.get("identity") for item in references):
        missing.append("reference_identities")
    if not tasks:
        missing.append("tasks")
    if not workflow_definition_files:
        missing.append("workflow_definition")
    return missing


def _collect_definition_files(reader: _DirectoryReader) -> list[dict[str, Any]]:
    files: list[dict[str, Any]] = []
    candidates = (
        "main.nf",
        "nextflow.config",
        "Snakefile",
        "workflow/Snakefile",
        "workflow/Snakefile.in",
    )
    for candidate in candidates:
        if candidate.endswith(".config"):
            continue
        if not reader.exists_file(candidate):
            continue
        data = reader.read_bytes(candidate)
        if data is None:
            continue
        files.append({"path": candidate, "sha256": _sha256_bytes(data), "size_bytes": len(data)})
    return files


def _base_inferred_fields(
    *,
    workflow_name_from_fallback: bool,
    revision_from_fallback: bool,
    exit_from_fallback: bool,
    timestamps_from_fallback: bool,
    tools_from_fallback: bool,
) -> list[str]:
    inferred: list[str] = []
    if workflow_name_from_fallback:
        inferred.append("workflow_name")
    if revision_from_fallback:
        inferred.append("source_revision")
    if exit_from_fallback:
        inferred.append("exit_status")
    if timestamps_from_fallback:
        inferred.extend(["started_at", "completed_at"])
    if tools_from_fallback:
        inferred.append("tools")
    return sorted(set(inferred))


def _parse_platform_common(
    reader: _DirectoryReader,
    platform: WorkflowPlatform,
    metadata: dict[str, Any],
    redactor: SecretRedactor,
) -> ParsedWorkflow:
    tools: list[dict[str, Any]] = []
    containers: list[dict[str, Any]] = []
    references: list[dict[str, Any]] = []
    logs_excerpts: list[str] = []
    parse_errors: list[str] = []
    inferred_fields: list[str] = []
    workflow_name: str | None = None
    workflow_name_fallback = False
    source_revision: str | None = None
    revision_fallback = False
    exit_status: int | None = None
    exit_fallback = False
    started_at: datetime | None = None
    completed_at: datetime | None = None
    timestamps_fallback = False
    tasks: list[dict[str, Any]] = []
    input_details: list[dict[str, Any]] = []
    output_details: list[dict[str, Any]] = []
    execution_metadata: dict[str, Any] = {}

    config_fingerprint, parameter_fingerprint, parameters, config_sources, config_refs, manifest = (
        _parse_config_and_params(reader, metadata, platform, redactor)
    )
    references.extend(config_refs)
    for config_candidate in (
        ("nextflow.config",)
        if platform == WorkflowPlatform.NEXTFLOW
        else (
            "config.yaml",
            "config.yml",
            "config.json",
            "config/config.yaml",
            "config/config.yml",
            "config/config.json",
        )
    ):
        config_text = reader.read_text(config_candidate)
        if config_text is not None:
            containers = _merge_containers(
                containers,
                _extract_containers_from_text(
                    redactor.redact_text(config_text), config_candidate, redactor
                ),
            )
            break
    if platform == WorkflowPlatform.NEXTFLOW:
        log_candidates = [".nextflow.log", "nextflow.log"]
        trace_candidates = [
            "trace.txt",
            "pipeline_info/execution_trace.txt",
            "pipeline_info/trace.txt",
        ]
        version_candidates = [
            "pipeline_info/software_versions.yml",
            "software_versions.yml",
            "pipeline_info/software_versions.json",
            "software_versions.json",
        ]
        default_workflow = "nextflow-workflow"
    else:
        log_candidates = []
        for relative in reader.walk_files(".snakemake/log"):
            if relative.endswith(".log"):
                log_candidates.append(relative)
        trace_candidates = []
        version_candidates = ["software_versions.yml", "software_versions.json"]
        default_workflow = "snakemake-workflow"

    log_containers, log_excerpts, log_source_names = _parse_logs(
        reader, platform, log_candidates, tools, redactor
    )
    logs_excerpts.extend(log_excerpts)
    containers = _merge_containers(containers, log_containers)
    parsed_metadata_tools = metadata.get("tools") or metadata.get("software_versions")
    if parsed_metadata_tools is not None:
        _collect_explicit_tools(parsed_metadata_tools, tools, "run-metadata.json", redactor)
    for candidate in version_candidates:
        text = reader.read_text(candidate)
        if text is None:
            continue
        redacted_text = redactor.redact_text(text)
        suffix = Path(candidate).suffix.lower()
        parsed, error = _parse_mapping_text(redacted_text, suffix)
        if parsed is None:
            reader.warnings.append(
                f"Software versions file could not be parsed ({candidate}): {error}"
            )
            continue
        for name, version in parsed.items():
            if isinstance(version, dict):
                version = version.get("version")
            _add_tool(tools, str(name), version, candidate, redactor=redactor)
        _extract_tools_from_text(redacted_text, candidate, tools, redactor)

    metadata_containers = metadata.get("containers") or metadata.get("container_images")
    if metadata_containers is not None:
        containers = _collect_explicit_containers(
            metadata_containers, containers, "run-metadata.json", redactor
        )
    # Extract container declarations from configuration text if present in metadata.
    if isinstance(metadata.get("config"), dict):
        containers = _merge_containers(
            containers,
            _extract_containers_from_text(
                json.dumps(metadata["config"]), "run-metadata.json", redactor
            ),
        )

    if platform == WorkflowPlatform.NEXTFLOW:
        for candidate in trace_candidates:
            if reader.exists_file(candidate):
                tasks = _collect_tasks_from_nextflow_trace(reader, candidate, redactor)
                break
    explicit_tasks = metadata.get("tasks")
    if isinstance(explicit_tasks, list) and explicit_tasks:
        tasks = [
            task
            for index, raw in enumerate(explicit_tasks)
            if (task := _normalize_explicit_task(reader, raw, index, platform, redactor))
            is not None
        ]
    elif platform == WorkflowPlatform.SNAKEMAKE:
        tasks = _collect_tasks_from_snakemake_metadata(reader, redactor)
    for task in tasks:
        raw_task_container = task.get("container") or task.get("environment")
        if isinstance(raw_task_container, str) and raw_task_container.strip():
            normalized = _normalize_container(
                raw_task_container, str(task.get("source") or "task"), redactor
            )
            if normalized is not None:
                containers = _merge_containers(containers, [normalized])

    metadata_workflow_name = metadata.get("workflow_name") or metadata.get("workflow")
    if isinstance(metadata_workflow_name, str) and metadata_workflow_name.strip():
        workflow_name = _redact_text(redactor, metadata_workflow_name.strip(), 256)
    workflow_block = metadata.get("workflow")
    if workflow_name is None and isinstance(workflow_block, dict):
        nested = workflow_block.get("name")
        if isinstance(nested, str) and nested.strip():
            workflow_name = _redact_text(redactor, nested.strip(), 256)
    explicit_revision = metadata.get("source_revision") or metadata.get("revision")
    if isinstance(explicit_revision, str) and explicit_revision.strip():
        source_revision = _redact_text(redactor, explicit_revision.strip(), 256)
    elif isinstance(workflow_block, dict):
        revision_value = workflow_block.get("revision")
        if isinstance(revision_value, str) and revision_value.strip():
            source_revision = _redact_text(redactor, revision_value.strip(), 256)
    if workflow_name is None:
        manifest_name = manifest.get("name")
        if manifest_name:
            workflow_name = manifest_name[:256]
            workflow_name_fallback = True
        elif platform == WorkflowPlatform.NEXTFLOW:
            launch = _LAUNCH_RE.search("\n".join(logs_excerpts))
            if launch:
                workflow_name = _redact_text(redactor, launch.group(1), 256)
                workflow_name_fallback = True
    if workflow_name is None:
        workflow_name = default_workflow
        workflow_name_fallback = True
    if source_revision is None:
        revision_values = [
            metadata.get("source_revision"),
            metadata.get("revision"),
            manifest.get("revision"),
        ]
        for value in revision_values:
            if isinstance(value, str) and value.strip():
                source_revision = _redact_text(redactor, value.strip(), 256)
                break
        if source_revision is None:
            revision_match = _REVISION_RE.search("\n".join(logs_excerpts))
            if revision_match:
                source_revision = revision_match.group(1)
                revision_fallback = True

    explicit_exit = metadata.get("exit_status")
    if isinstance(explicit_exit, int) and not isinstance(explicit_exit, bool):
        exit_status = explicit_exit
    elif isinstance(explicit_exit, str) and explicit_exit.strip().lstrip("-").isdigit():
        exit_status = int(explicit_exit.strip())
    if exit_status is None:
        joined_logs = "\n".join(logs_excerpts)
        exit_match = _EXIT_RE.search(joined_logs)
        if exit_match:
            exit_status = int(exit_match.group(1))
            exit_fallback = True
        elif joined_logs:
            lowered = joined_logs.lower()
            if any(
                token in lowered
                for token in (
                    "error ~",
                    "execution aborted",
                    "error in rule",
                    "finished with status: error",
                    "failed",
                )
            ):
                exit_status = 1
                exit_fallback = True
            elif any(
                token in lowered
                for token in (
                    "completed at",
                    "finished with status: success",
                    "workflow completed",
                    "execution complete",
                )
            ):
                exit_status = 0
                exit_fallback = True
        if exit_status is None and tasks:
            exits = [
                task.get("exit_status")
                for task in tasks
                if isinstance(task.get("exit_status"), int)
            ]
            if exits:
                exit_status = 0 if all(value == 0 for value in exits) else 1
                exit_fallback = True

    started_at = _normalize_iso(metadata.get("started_at"))
    completed_at = _normalize_iso(metadata.get("completed_at"))
    timestamps_from_meta = bool(metadata.get("started_at") and metadata.get("completed_at"))
    if started_at is None or completed_at is None:
        joined_logs = "\n".join(logs_excerpts)
        times = [_normalize_iso(match) for match in _ISO_TIME_RE.findall(joined_logs)]
        times = [item for item in times if item is not None]
        if started_at is None and len(times) >= 1:
            started_at = times[0]
            timestamps_fallback = True
        if completed_at is None and len(times) >= 2:
            completed_at = times[-1]
            timestamps_fallback = True
    _ = timestamps_from_meta

    # Reference and artifact inputs/outputs from metadata and directories.
    explicit_references = metadata.get("references") or metadata.get("reference_data")
    references.extend(
        _collect_references(
            reader, explicit_references, source="run-metadata.json", redactor=redactor
        )
    )
    refs_text = reader.read_text("references.json")
    if refs_text is not None:
        try:
            loaded_refs = json.loads(refs_text)
        except (json.JSONDecodeError, ValueError):
            reader.warnings.append("references.json is not valid JSON.")
            loaded_refs = None
        if loaded_refs is not None:
            references.extend(
                _collect_references(
                    reader, loaded_refs, source="references.json", redactor=redactor
                )
            )
    references.extend(_collect_reference_directory(reader, "references"))
    # Deduplicate references by name, identity, digest.
    merged_refs: list[dict[str, Any]] = []
    seen_refs: set[tuple[Any, Any, Any]] = set()
    for item in references:
        key = (item.get("name"), item.get("identity"), item.get("sha256"))
        if key not in seen_refs:
            seen_refs.add(key)
            merged_refs.append(item)
    references = merged_refs

    explicit_inputs = metadata.get("inputs") or metadata.get("input_artifacts")
    explicit_outputs = metadata.get("outputs") or metadata.get("output_artifacts")
    input_details.extend(
        _collect_artifact_values(
            reader,
            explicit_inputs,
            direction="input",
            source="run-metadata.json",
            redactor=redactor,
        )
    )
    output_details.extend(
        _collect_artifact_values(
            reader,
            explicit_outputs,
            direction="output",
            source="run-metadata.json",
            redactor=redactor,
        )
    )
    for candidate, direction, target in (
        ("inputs.json", "input", input_details),
        ("input-manifest.json", "input", input_details),
        ("outputs.json", "output", output_details),
        ("output-manifest.json", "output", output_details),
    ):
        text = reader.read_text(candidate)
        if text is None:
            continue
        try:
            loaded_manifest = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            reader.warnings.append(f"{candidate} is not valid JSON and was skipped.")
            continue
        target.extend(
            _collect_artifact_values(
                reader, loaded_manifest, direction=direction, source=candidate, redactor=redactor
            )
        )
    input_details = _merge_artifacts(
        input_details, _collect_directory_artifacts(reader, "inputs", direction="input")
    )
    output_details = _merge_artifacts(
        output_details, _collect_directory_artifacts(reader, "outputs", direction="output")
    )

    definition_files = _collect_definition_files(reader)
    workflow_definition = {
        "name": workflow_name,
        "revision": source_revision,
        "files": definition_files,
        "platform": platform.value,
    }

    explicit_execution = metadata.get("execution")
    if isinstance(explicit_execution, dict):
        execution_metadata.update(_redact_mapping(redactor, explicit_execution))
    execution_metadata.update(
        {
            "sources": sorted(reader.sources),
            "log_sources": log_source_names,
            "log_excerpts": logs_excerpts,
            "warnings": sorted(set(reader.warnings)),
        }
    )
    for observation in ("software_versions", "nextflow_version"):
        if observation in metadata:
            execution_metadata[observation] = _redact_mapping(
                redactor, {"value": metadata[observation]}
            )["value"]

    metadata["workflow_definition"] = _redact_mapping(redactor, workflow_definition)
    metadata["tools"] = _redact_mapping(redactor, {"items": tools})["items"]
    metadata["containers"] = _redact_mapping(redactor, {"items": containers})["items"]
    metadata["references"] = _redact_mapping(redactor, {"items": references})["items"]
    metadata["tasks"] = _redact_mapping(redactor, {"items": tasks})["items"]
    metadata["parameters"] = parameters
    metadata["execution"] = execution_metadata
    metadata["config_sources"] = config_sources
    metadata["parse_errors"] = parse_errors
    metadata["warnings"] = sorted(set(reader.warnings))
    metadata["reproducibility_status"] = "NOT_ASSESSED"
    metadata["reproducibility_statement"] = REPRODUCIBILITY_STATEMENT

    inputs, outputs, input_digests, output_digests = _merge_outputs_into_run(
        metadata, input_details, output_details
    )
    _ = inputs, outputs
    missing_fields = _compute_missing_fields(
        workflow_name=workflow_name,
        source_revision=source_revision,
        config_fingerprint=config_fingerprint,
        parameter_fingerprint=parameter_fingerprint,
        exit_status=exit_status,
        started_at=started_at,
        completed_at=completed_at,
        input_digests=input_digests,
        output_digests=output_digests,
        tools=metadata["tools"],
        containers=metadata["containers"],
        references=metadata["references"],
        tasks=metadata["tasks"],
        workflow_definition_files=definition_files,
    )
    metadata["missing_fields"] = missing_fields
    inferred_fields = _base_inferred_fields(
        workflow_name_from_fallback=workflow_name_fallback,
        revision_from_fallback=revision_fallback,
        exit_from_fallback=exit_fallback,
        timestamps_from_fallback=timestamps_fallback,
        tools_from_fallback=False,
    )
    metadata["inferred_fields"] = inferred_fields
    metadata["params"] = parameters
    return ParsedWorkflow(
        platform=platform,
        workflow_name=workflow_name,
        source_revision=source_revision,
        config_fingerprint=config_fingerprint,
        parameter_fingerprint=parameter_fingerprint,
        exit_status=exit_status,
        started_at=started_at,
        completed_at=completed_at,
        input_artifact_digests=input_digests,
        output_artifact_digests=output_digests,
        missing_fields=missing_fields,
        inferred_fields=inferred_fields,
        metadata=_redact_mapping(redactor, metadata),
    )


def detect_platform(base: Path, settings: Settings, redactor: SecretRedactor) -> WorkflowPlatform:
    reader = _DirectoryReader(base, settings, redactor)
    for candidate in ("run-metadata.json", "bioseclab-run.json"):
        text = reader.read_text(candidate)
        if text is None:
            continue
        try:
            loaded = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(loaded, dict) and isinstance(loaded.get("platform"), str):
            value = loaded["platform"].strip().lower()
            if value == "nextflow":
                return WorkflowPlatform.NEXTFLOW
            if value == "snakemake":
                return WorkflowPlatform.SNAKEMAKE
    if any(
        reader.exists_file(candidate)
        for candidate in (
            "Snakefile",
            "workflow/Snakefile",
            "config.yaml",
            "config.yml",
            "config/config.yaml",
            "config/config.yml",
        )
    ) or reader.walk_files(".snakemake"):
        return WorkflowPlatform.SNAKEMAKE
    if any(
        reader.exists_file(candidate)
        for candidate in (
            "nextflow.config",
            ".nextflow.log",
            "nextflow.log",
            "trace.txt",
            "pipeline_info/execution_trace.txt",
        )
    ):
        return WorkflowPlatform.NEXTFLOW
    raise WorkflowImportError(
        "Could not detect Nextflow or Snakemake metadata. Pass the platform explicitly.",
        code="WORKFLOW_PLATFORM_UNKNOWN",
    )


def parse_workflow_run(
    base: Path,
    *,
    platform: WorkflowPlatform,
    settings: Settings,
    redactor: SecretRedactor,
) -> ParsedWorkflow:
    if platform not in (WorkflowPlatform.NEXTFLOW, WorkflowPlatform.SNAKEMAKE):
        raise WorkflowImportError(
            f"Unsupported workflow platform '{platform.value}'. Supported: nextflow, snakemake.",
            code="WORKFLOW_PLATFORM_UNSUPPORTED",
        )
    reader = _DirectoryReader(base, settings, redactor)
    metadata, _docs = _read_metadata_documents(reader, platform)
    return _parse_platform_common(reader, platform, metadata, redactor)

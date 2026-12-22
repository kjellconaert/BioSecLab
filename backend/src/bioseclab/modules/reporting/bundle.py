"""Portable evidence bundle writer and offline verifier.

Bundle layout (all paths relative to the bundle directory)::

    manifest.json                              versioned manifest (written last)
    reports/<kind>.report.json                 redacted report envelope (source of truth)
    reports/<kind>.report.html                 optional readable HTML rendering
    evidence/evidence-index.json               evidence references and states
    standards/attestation.intoto.json          in-toto Statement v1 (always included)
    standards/<optional standard files>        CycloneDX, SPDX, RO-Crate, SARIF
    artifacts/<sha256>/<name>                  original bytes only when explicitly selected
    signatures/manifest.sig.pem                optional CMS detached signature
    signatures/attestation.intoto.sig.pem      optional CMS detached signature
    signatures/signer-cert.pem                 optional signer certificate (PEM)
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from pydantic import ValidationError

from bioseclab import __version__
from bioseclab.core.fs import make_tree_removable
from bioseclab.core.redaction import SecretRedactor
from bioseclab.domain import ResultState, new_id, utc_now
from bioseclab.modules.gate.crypto import GateCrypto, resolve_trust_root_paths
from bioseclab.modules.gate.errors import GateCryptoError
from bioseclab.modules.reporting.errors import ReportingError
from bioseclab.modules.reporting.html import render_report_html
from bioseclab.modules.reporting.models import (
    BUNDLE_LIMITATIONS,
    BUNDLE_TYPE,
    REPORT_SAFETY_NOTICE,
    STANDARD_FILES,
    BundleArtifactEntry,
    BundleExportResult,
    BundleFileEntry,
    BundleFileVerification,
    BundleReportEntry,
    BundleRequest,
    BundleSignatureInfo,
    BundleStandardEntry,
    BundleVerificationReport,
    EvidenceBundleManifest,
    EvidenceIndex,
    EvidenceIndexEntry,
    ReportEnvelope,
    ReportMetadata,
    ReportRedactionSummary,
    ReportToolRef,
)
from bioseclab.modules.reporting.standards import build_standard

_CHUNK = 1024 * 1024
_MAX_MANIFEST_BYTES = 8 * 1024 * 1024
_MAX_JSON_FILE_BYTES = 64 * 1024 * 1024
_MAX_LISTED_FILES = 10_000
_MAX_WALK_ENTRIES = 20_000
_SUPPORTED_BUNDLE_VERSIONS = {"1.0"}
_SUPPORTED_STANDARDS = {spec[0] for spec in STANDARD_FILES.values()}
_MANIFEST_SIGNATURE_PATH = "signatures/manifest.sig.pem"
_ATTESTATION_SIGNATURE_PATH = "signatures/attestation.intoto.sig.pem"
_SIGNER_CERTIFICATE_PATH = "signatures/signer-cert.pem"
_SIGNATURE_PATH_KEYS = (
    "manifest_signature_path",
    "attestation_signature_path",
    "signer_certificate_path",
)


@dataclass(frozen=True)
class BundleArtifactSource:
    """Stored original artifact bytes that the caller explicitly selected."""

    artifact_id: str | None
    name: str | None
    sha256: str
    size_bytes: int
    path: Path


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_sha256(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _json_bytes(value: Any) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def _redacted_dict(value: Any, redactor: SecretRedactor) -> Any:
    return redactor.redact_value(value)


def redact_envelope(envelope: ReportEnvelope, redactor: SecretRedactor) -> ReportEnvelope:
    """Return a redacted copy of an envelope with a recomputed payload digest."""
    raw = envelope.model_dump(mode="json")
    redacted_raw = _redacted_dict(raw, redactor)
    if not isinstance(redacted_raw, dict):
        raise ReportingError("Redaction produced an invalid report envelope.")
    payload = redacted_raw.get("payload")
    if not isinstance(payload, dict):
        raise ReportingError("Report envelope payload must be a JSON object.")
    metadata_raw = redacted_raw.get("metadata")
    if not isinstance(metadata_raw, dict):
        raise ReportingError("Report envelope metadata must be a JSON object.")
    metadata_raw["redaction"] = redactor.policy_summary() | {"note": ReportRedactionSummary().note}
    redacted_raw["payload_digest"] = _canonical_sha256(payload)
    redacted_raw["metadata"] = metadata_raw
    return ReportEnvelope.model_validate(redacted_raw)


def _safe_bundle_name(name: str | None, sha256: str) -> str:
    raw = (name or "artifact.bin").strip()
    base = raw.replace("\\", "/").split("/")[-1]
    cleaned = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in base)
    cleaned = cleaned.strip("._")
    if not cleaned:
        cleaned = f"artifact-{sha256[:12]}"
    return cleaned[:120]


def _build_evidence_index(envelope: ReportEnvelope) -> EvidenceIndex:
    entries: dict[str, EvidenceIndexEntry] = {}

    def add(entry: EvidenceIndexEntry) -> None:
        existing = entries.get(entry.evidence_id)
        if existing is None or existing.source == "reference_only":
            entries[entry.evidence_id] = entry

    def as_dict(value: Any) -> dict[str, Any]:
        return value if isinstance(value, dict) else {}

    def as_list(value: Any) -> list[Any]:
        return value if isinstance(value, list) else []

    def text(value: Any) -> str | None:
        return value if isinstance(value, str) and value.strip() else None

    payload = cast("dict[str, Any]", envelope.payload)
    if envelope.report_kind == "sentinel":
        for item in as_list(payload.get("checks")):
            check = as_dict(item)
            evidence_id = text(check.get("evidence_id"))
            if evidence_id is None:
                continue
            state = text(check.get("result_state"))
            add(
                EvidenceIndexEntry(
                    evidence_id=evidence_id,
                    check_name=text(check.get("check_name")),
                    result_state=ResultState(state) if state in set(ResultState) else None,
                    plugin_id=text(check.get("plugin_id")),
                    plugin_version=text(check.get("plugin_version")),
                    tool_name=text(check.get("tool_name")),
                    tool_version=text(check.get("tool_version")),
                    source="report_payload",
                )
            )
        comparison = as_dict(payload.get("parser_comparison"))
        for item in as_list(comparison.get("observations")):
            observation = as_dict(item)
            evidence_id = text(observation.get("evidence_id"))
            if evidence_id is None:
                continue
            state = text(observation.get("result_state"))
            add(
                EvidenceIndexEntry(
                    evidence_id=evidence_id,
                    check_name=f"parser.{text(observation.get('parser_id')) or 'unknown'}",
                    result_state=ResultState(state) if state in set(ResultState) else None,
                    plugin_id="bioseclab.sentinel",
                    plugin_version=None,
                    tool_name=text(observation.get("tool_name")),
                    tool_version=text(observation.get("tool_version")),
                    source="report_payload",
                )
            )
    elif envelope.report_kind == "parser_comparison":
        for item in as_list(payload.get("observations")):
            observation = as_dict(item)
            evidence_id = text(observation.get("evidence_id"))
            if evidence_id is None:
                continue
            state = text(observation.get("result_state"))
            add(
                EvidenceIndexEntry(
                    evidence_id=evidence_id,
                    check_name=f"parser.{text(observation.get('parser_id')) or 'unknown'}",
                    result_state=ResultState(state) if state in set(ResultState) else None,
                    tool_name=text(observation.get("tool_name")),
                    tool_version=text(observation.get("tool_version")),
                    source="report_payload",
                )
            )
    elif envelope.report_kind in ("workflow", "gate"):
        for item in as_list(payload.get("evidence")):
            record = as_dict(item)
            evidence_id = text(record.get("evidence_id"))
            if evidence_id is None:
                continue
            state = text(record.get("result_state"))
            add(
                EvidenceIndexEntry(
                    evidence_id=evidence_id,
                    check_name=text(record.get("check_name")),
                    result_state=ResultState(state) if state in set(ResultState) else None,
                    plugin_id=text(record.get("plugin_id")),
                    plugin_version=text(record.get("plugin_version")),
                    tool_name=text(record.get("tool_name")),
                    tool_version=text(record.get("tool_version")),
                    source="report_payload",
                )
            )
    elif envelope.report_kind == "chaos":
        experiment = as_dict(payload.get("experiment"))
        differences = as_dict(experiment.get("differences"))
        evidence_id = text(differences.get("evidence_id"))
        if evidence_id:
            add(
                EvidenceIndexEntry(
                    evidence_id=evidence_id,
                    check_name="chaos.experiment",
                    result_state=envelope.metadata.result_state,
                    plugin_id="bioseclab.chaos",
                    source="report_payload",
                )
            )
    for ref in envelope.metadata.evidence_refs:
        add(EvidenceIndexEntry(evidence_id=ref, source="reference_only"))
    ordered_entries = [entries[key] for key in sorted(entries)]
    return EvidenceIndex(
        report_kind=envelope.report_kind,
        report_id=envelope.report_id,
        evidence_refs=sorted(
            {entry.evidence_id for entry in ordered_entries} | set(envelope.metadata.evidence_refs)
        ),
        entries=ordered_entries,
    )


def _write_file(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, raw_path = tempfile.mkstemp(prefix=".bundle-", dir=path.parent)
    temporary = Path(raw_path)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o400)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def _copy_and_hash(source: Path, destination: Path, *, expected_sha256: str) -> int:
    try:
        info = os.lstat(source)
    except OSError as exc:
        raise ReportingError(
            "Selected original artifact file is missing or unreadable.",
            code="BUNDLE_ARTIFACT_UNAVAILABLE",
        ) from exc
    if not stat.S_ISREG(info.st_mode):
        raise ReportingError(
            "Selected original artifact must be a regular non-symlink file.",
            code="BUNDLE_ARTIFACT_UNAVAILABLE",
        )
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, raw_path = tempfile.mkstemp(prefix=".bundle-artifact-", dir=destination.parent)
    temporary = Path(raw_path)
    digest = hashlib.sha256()
    size = 0
    try:
        with os.fdopen(fd, "wb") as dst, source.open("rb") as src:
            while True:
                chunk = src.read(_CHUNK)
                if not chunk:
                    break
                digest.update(chunk)
                size += len(chunk)
                dst.write(chunk)
            dst.flush()
            os.fsync(dst.fileno())
        if digest.hexdigest() != expected_sha256:
            raise ReportingError(
                "Selected original artifact digest does not match the report digest.",
                code="BUNDLE_ARTIFACT_CHANGED",
            )
        os.chmod(temporary, 0o400)
        temporary.replace(destination)
    finally:
        temporary.unlink(missing_ok=True)
    return size


def write_evidence_bundle(
    envelope: ReportEnvelope,
    *,
    request: BundleRequest,
    output_directory: Path,
    redactor: SecretRedactor,
    artifact_source: BundleArtifactSource | None = None,
    crypto: GateCrypto | None = None,
    bundle_id: str | None = None,
) -> BundleExportResult:
    """Write a portable evidence bundle and verify every included file digest."""
    if request.report_kind != envelope.report_kind or request.report_id != envelope.report_id:
        raise ReportingError(
            "Bundle request does not match the report envelope.",
            code="BUNDLE_REQUEST_MISMATCH",
        )
    if request.include_artifact and artifact_source is None:
        raise ReportingError(
            "Original artifact bytes are not available for this report kind; export "
            "without --include-artifact or select an artifact with stored bytes.",
            code="BUNDLE_ARTIFACT_UNAVAILABLE",
        )
    if request.sign and crypto is None:
        raise ReportingError(
            "Bundle signing requires configured signer certificate and private key paths.",
            code="SIGNING_NOT_CONFIGURED",
        )
    redacted_envelope = redact_envelope(envelope, redactor)
    include_artifact = request.include_artifact and artifact_source is not None
    if (
        include_artifact
        and artifact_source is not None
        and artifact_source.sha256 not in redacted_envelope.metadata.artifact_digests
    ):
        raise ReportingError(
            "Selected artifact digest is not identified by this report.",
            code="BUNDLE_ARTIFACT_UNLISTED",
        )

    standards: list[Any] = [build_standard(redacted_envelope, "in-toto")]
    seen_standard_keys: set[str] = {"in-toto"}
    for standard_key in request.standards:
        if standard_key in seen_standard_keys:
            continue
        seen_standard_keys.add(standard_key)
        standards.append(build_standard(redacted_envelope, standard_key))

    envelope_bytes = _json_bytes(redacted_envelope.model_dump(mode="json"))
    envelope_sha = _sha256_bytes(envelope_bytes)
    html_bytes = (
        render_report_html(redacted_envelope, redactor=redactor).encode("utf-8")
        if request.include_html
        else None
    )
    html_sha = _sha256_bytes(html_bytes) if html_bytes is not None else None
    evidence_index = _build_evidence_index(redacted_envelope)
    evidence_index_bytes = _json_bytes(evidence_index.model_dump(mode="json"))
    evidence_index_sha = _sha256_bytes(evidence_index_bytes)

    json_path = f"reports/{redacted_envelope.report_kind}.report.json"
    html_path = f"reports/{redacted_envelope.report_kind}.report.html" if html_bytes else None
    evidence_path = "evidence/evidence-index.json"

    bundle_id = bundle_id or new_id()
    created_at = utc_now()
    target = Path(output_directory).expanduser()
    if target.is_symlink():
        raise ReportingError(
            "Bundle output path must not be a symlink.", code="BUNDLE_OUTPUT_INVALID"
        )
    if target.exists():
        if not target.is_dir():
            raise ReportingError(
                "Bundle output path exists and is not a directory.",
                code="BUNDLE_OUTPUT_INVALID",
            )
        if any(target.iterdir()):
            raise ReportingError(
                "Bundle output directory must be empty or not exist.",
                code="BUNDLE_OUTPUT_NOT_EMPTY",
            )
    target.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".bioseclab-bundle-", dir=target.parent))
    os.chmod(staging, 0o700)
    try:
        files: list[BundleFileEntry] = []

        def add_bytes(relative: str, role: str, media_type: str, data: bytes) -> None:
            _write_file(staging / relative, data)
            files.append(
                BundleFileEntry(
                    path=relative,
                    role=role,
                    media_type=media_type,
                    sha256=_sha256_bytes(data),
                    size_bytes=len(data),
                )
            )

        add_bytes(json_path, "report_json", "application/json", envelope_bytes)
        if html_bytes is not None and html_path is not None:
            add_bytes(html_path, "report_html", "text/html", html_bytes)
        add_bytes(evidence_path, "evidence_index", "application/json", evidence_index_bytes)

        standard_entries: list[BundleStandardEntry] = []
        for artifact in standards:
            data = artifact.to_json_bytes()
            add_bytes(artifact.path, "standard", "application/json", data)
            standard_entries.append(
                BundleStandardEntry(
                    standard=artifact.standard,
                    path=artifact.path,
                    sha256=_sha256_bytes(data),
                    size_bytes=len(data),
                    semantics_note=artifact.semantics_note,
                )
            )
        standard_entries.sort(key=lambda item: item.path)

        artifact_entries: list[BundleArtifactEntry] = []
        artifact_relative: str | None = None
        if include_artifact and artifact_source is not None:
            safe_name = _safe_bundle_name(
                artifact_source.name or _first_artifact_name(redacted_envelope),
                artifact_source.sha256,
            )
            artifact_relative = f"artifacts/{artifact_source.sha256}/{safe_name}"
            written_size = _copy_and_hash(
                artifact_source.path,
                staging / artifact_relative,
                expected_sha256=artifact_source.sha256,
            )
            if written_size != artifact_source.size_bytes:
                raise ReportingError(
                    "Selected original artifact size does not match its record.",
                    code="BUNDLE_ARTIFACT_CHANGED",
                )
            files.append(
                BundleFileEntry(
                    path=artifact_relative,
                    role="artifact",
                    media_type="application/octet-stream",
                    sha256=artifact_source.sha256,
                    size_bytes=written_size,
                )
            )
        seen_artifacts: set[tuple[str, str, str | None]] = set()
        for ref in redacted_envelope.metadata.artifacts:
            if ref.sha256 is None:
                continue
            key = (ref.sha256, ref.role, ref.name)
            if key in seen_artifacts:
                continue
            seen_artifacts.add(key)
            included = (
                include_artifact
                and artifact_source is not None
                and ref.sha256 == artifact_source.sha256
            )
            ref_size = ref.size_bytes
            if included and artifact_source is not None:
                ref_size = artifact_source.size_bytes
            artifact_entries.append(
                BundleArtifactEntry(
                    artifact_id=ref.artifact_id,
                    name=ref.name,
                    sha256=ref.sha256,
                    size_bytes=ref_size,
                    role=ref.role,
                    included=included,
                    path=artifact_relative if included else None,
                )
            )
        if (
            include_artifact
            and artifact_source is not None
            and not any(entry.included for entry in artifact_entries)
        ):
            artifact_entries.append(
                BundleArtifactEntry(
                    artifact_id=artifact_source.artifact_id,
                    name=redactor.redact_text(artifact_source.name)
                    if artifact_source.name
                    else None,
                    sha256=artifact_source.sha256,
                    size_bytes=artifact_source.size_bytes,
                    role="subject",
                    included=True,
                    path=artifact_relative,
                )
            )
        for entry in artifact_entries:
            if not entry.included and entry.path is not None:
                raise ReportingError(
                    "Non-included artifacts must not name a bundle path.",
                    code="BUNDLE_ARTIFACT_UNLISTED",
                )

        signatures = BundleSignatureInfo()
        signed_manifest_bytes: bytes | None = None
        if request.sign and crypto is not None:
            try:
                info = crypto.signer_info()
            except GateCryptoError as exc:
                raise GateCryptoError(exc.message, code=exc.code) from exc
            signatures = BundleSignatureInfo(
                signed=True,
                manifest_signature_path=_MANIFEST_SIGNATURE_PATH,
                attestation_signature_path=_ATTESTATION_SIGNATURE_PATH,
                signer_certificate_path=_SIGNER_CERTIFICATE_PATH,
                signer_certificate_sha256=info.certificate_sha256,
                signature_algorithm=info.signature_algorithm,
                tool_name=info.tool_name,
                tool_version=info.tool_version,
            )

        manifest = EvidenceBundleManifest(
            bundle_id=bundle_id,
            created_at=created_at,
            generator=ReportToolRef(kind="generator", identifier="bioseclab", version=__version__),
            reports=[
                BundleReportEntry(
                    report_kind=redacted_envelope.report_kind,
                    report_id=redacted_envelope.report_id,
                    schema_version=redacted_envelope.schema_version,
                    template_version=redacted_envelope.template_version,
                    json_path=json_path,
                    json_sha256=envelope_sha,
                    html_path=html_path,
                    html_sha256=html_sha,
                    payload_digest=redacted_envelope.payload_digest,
                )
            ],
            evidence_index_path=evidence_path,
            evidence_index_sha256=evidence_index_sha,
            evidence_index_size_bytes=len(evidence_index_bytes),
            evidence_refs=evidence_index.evidence_refs,
            artifacts=artifact_entries,
            files=sorted(files, key=lambda item: item.path),
            standards=standard_entries,
            signatures=signatures,
            redaction=ReportRedactionSummary.model_validate(redactor.policy_summary()),
            limitations=list(BUNDLE_LIMITATIONS),
            signature_statement=REPORT_SAFETY_NOTICE,
        )
        manifest_bytes = _json_bytes(manifest.model_dump(mode="json"))
        if request.sign and crypto is not None:
            try:
                signed_manifest = crypto.sign(manifest_bytes)
                attestation_path = next(
                    entry.path
                    for entry in standard_entries
                    if entry.standard == "in-toto-statement-v1"
                )
                attestation_bytes = (staging / attestation_path).read_bytes()
                signed_attestation = crypto.sign(attestation_bytes)
            except (GateCryptoError, StopIteration) as exc:
                if isinstance(exc, StopIteration):
                    raise ReportingError(
                        "in-toto attestation file is missing from the bundle.",
                        code="BUNDLE_STANDARD_MISSING",
                    ) from exc
                raise GateCryptoError(exc.message, code=exc.code) from exc
            _write_file(staging / _MANIFEST_SIGNATURE_PATH, signed_manifest.signature)
            _write_file(staging / _ATTESTATION_SIGNATURE_PATH, signed_attestation.signature)
            _write_file(staging / _SIGNER_CERTIFICATE_PATH, signed_manifest.certificate)
            signed_manifest_bytes = manifest_bytes
        _write_file(staging / "manifest.json", manifest_bytes)

        # Self-check every listed file digest before publishing the directory.
        for file_entry in manifest.files:
            written = staging / file_entry.path
            actual_sha = _hash_file_streaming(written)
            if actual_sha != file_entry.sha256 or written.stat().st_size != file_entry.size_bytes:
                raise ReportingError(
                    f"Bundle export verification failed for {file_entry.path}.",
                    code="BUNDLE_EXPORT_VERIFICATION_FAILED",
                )
        if (
            signed_manifest_bytes is not None
            and (staging / "manifest.json").read_bytes() != signed_manifest_bytes
        ):
            raise ReportingError(
                "Bundle manifest changed after signing.",
                code="BUNDLE_EXPORT_VERIFICATION_FAILED",
            )
        if target.exists():
            target.rmdir()
        os.rename(staging, target)
    except Exception:
        _remove_tree(staging)
        raise

    manifest_sha = _sha256_bytes(manifest_bytes)
    return BundleExportResult(
        bundle_id=bundle_id,
        bundle_directory=str(target.resolve()),
        manifest_sha256=manifest_sha,
        reports=manifest.reports,
        standards=manifest.standards,
        artifacts=manifest.artifacts,
        files_count=len(manifest.files) + 1,
        signed=manifest.signatures.signed,
        export_verification_passed=True,
        redaction=manifest.redaction,
        limitations=manifest.limitations,
    )


def _first_artifact_name(envelope: ReportEnvelope) -> str | None:
    for artifact in envelope.metadata.artifacts:
        if artifact.name:
            return artifact.name
    return None


def _remove_tree(directory: Path) -> None:
    import shutil

    make_tree_removable(directory)
    with contextlib.suppress(OSError):
        shutil.rmtree(directory, ignore_errors=True)


def _hash_file_streaming(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _safe_relative(path: str) -> bool:
    if not path or "\x00" in path or path.startswith("/") or "\\" in path:
        return False
    parts = path.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def _safe_read(base: Path, relative: str, *, limit: int) -> tuple[bytes | None, str | None]:
    """Read a regular file inside base, rejecting path escapes and symlinks."""
    if not _safe_relative(relative):
        return None, f"Unsafe bundle path: {relative!r}."
    current = base
    parts = relative.split("/")
    try:
        for part in parts:
            current = current / part
            info = os.lstat(current)
            if stat.S_ISLNK(info.st_mode):
                return None, f"Bundle path contains a symbolic link: {relative}."
        info = os.lstat(current)
    except OSError:
        return None, f"Required bundle file is missing or unreadable: {relative}."
    if not stat.S_ISREG(info.st_mode):
        return None, f"Bundle file is not a regular file: {relative}."
    if info.st_size > limit:
        return None, f"Bundle file exceeds the size limit: {relative}."
    try:
        data = current.read_bytes()
    except OSError:
        return None, f"Bundle file is unreadable: {relative}."
    if len(data) > limit:
        return None, f"Bundle file exceeds the size limit: {relative}."
    return data, None


def _safe_hash(base: Path, relative: str) -> tuple[str | None, int | None, str | None]:
    if not _safe_relative(relative):
        return None, None, f"Unsafe bundle path listed in manifest: {relative!r}."
    current = base
    try:
        for part in relative.split("/"):
            current = current / part
            info = os.lstat(current)
            if stat.S_ISLNK(info.st_mode):
                return None, None, f"Listed bundle file is a symbolic link: {relative}."
        info = os.lstat(current)
    except OSError:
        return None, None, f"Listed bundle file is missing: {relative}."
    if not stat.S_ISREG(info.st_mode):
        return None, None, f"Listed bundle path is not a regular file: {relative}."
    try:
        actual = _hash_file_streaming(current)
    except OSError:
        return None, None, f"Listed bundle file is unreadable: {relative}."
    return actual, info.st_size, None


def _raw_text(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def verify_evidence_bundle(
    bundle_directory: Path | str,
    *,
    trust_paths: list[Path] | tuple[Path, ...] | None = None,
    trust_dir: Path | None = None,
    crypto: GateCrypto | None = None,
    openssl_executable: str = "openssl",
    timeout_seconds: float = 30.0,
) -> BundleVerificationReport:
    """Validate bundle structure and every listed digest without database access."""
    bundle = Path(bundle_directory)
    generated_at = utc_now()
    name = bundle.name or str(bundle) or "bundle"
    integrity_reasons: list[str] = []
    signature_reasons: list[str] = []
    checks: dict[str, bool] = {}
    file_results: list[BundleFileVerification] = []
    report_values: dict[str, Any] = {}
    signature_status: str = "NOT_SIGNED"
    trusted_root_count = 0

    def finish() -> BundleVerificationReport:
        required = (
            "bundle_directory",
            "manifest_regular_file",
            "manifest_parsed",
            "manifest_schema_valid",
            "bundle_type_valid",
            "bundle_schema_version_supported",
            "files_verified",
            "no_unexpected_files",
            "reports_valid",
            "evidence_index_valid",
            "artifacts_consistent",
            "standards_valid",
        )
        integrity_valid = not integrity_reasons and all(checks.get(key, False) for key in required)
        typed_status = cast(
            "Any", signature_status
        )  # narrowed to the literal values assigned below
        valid = integrity_valid and typed_status in ("NOT_SIGNED", "VALID")
        return BundleVerificationReport(
            generated_at=generated_at,
            bundle_directory_name=name[:512],
            bundle_schema_version=report_values.get("bundle_schema_version"),
            valid=valid,
            integrity_valid=integrity_valid,
            signature_status=typed_status,
            reasons=(integrity_reasons + signature_reasons)[:200],
            checks=checks,
            file_results=file_results,
            file_count=len(file_results),
            report_count=report_values.get("report_count", 0),
            artifact_digests=report_values.get("artifact_digests", []),
            included_artifact_count=report_values.get("included_artifact_count", 0),
            manifest_sha256=report_values.get("manifest_sha256"),
            trusted_root_count=trusted_root_count,
            signature_algorithm=report_values.get("signature_algorithm"),
            tool_name=report_values.get("tool_name"),
            tool_version=report_values.get("tool_version"),
        )

    try:
        is_real_directory = bundle.is_dir() and not bundle.is_symlink()
    except OSError:
        is_real_directory = False
    checks["bundle_directory"] = is_real_directory
    if not is_real_directory:
        integrity_reasons.append("Bundle path is not a real directory.")
        return finish()

    manifest_bytes, manifest_error = _safe_read(bundle, "manifest.json", limit=_MAX_MANIFEST_BYTES)
    checks["manifest_regular_file"] = manifest_bytes is not None
    if manifest_bytes is None:
        integrity_reasons.append(manifest_error or "manifest.json is missing or unreadable.")
        return finish()
    report_values["manifest_sha256"] = _sha256_bytes(manifest_bytes)

    manifest_raw: dict[str, Any] = {}
    try:
        loaded = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        integrity_reasons.append("manifest.json is not valid UTF-8 JSON.")
        loaded = None
    checks["manifest_parsed"] = isinstance(loaded, dict)
    if isinstance(loaded, dict):
        manifest_raw = loaded
    elif loaded is not None:
        integrity_reasons.append("manifest.json must contain a JSON object.")

    manifest: EvidenceBundleManifest | None = None
    if manifest_raw:
        try:
            manifest = EvidenceBundleManifest.model_validate(manifest_raw)
            checks["manifest_schema_valid"] = True
        except ValidationError:
            checks["manifest_schema_valid"] = False
            integrity_reasons.append(
                "manifest.json does not match the versioned bundle manifest schema."
            )
        bundle_type = manifest_raw.get("bundle_type")
        checks["bundle_type_valid"] = bundle_type == BUNDLE_TYPE
        if not checks["bundle_type_valid"]:
            integrity_reasons.append("Manifest bundle_type is not bioseclab.evidence_bundle.")
        bundle_version = manifest_raw.get("bundle_schema_version")
        report_values["bundle_schema_version"] = (
            bundle_version if isinstance(bundle_version, str) else None
        )
        checks["bundle_schema_version_supported"] = (
            bundle_version in _SUPPORTED_BUNDLE_VERSIONS
            and manifest_raw.get("schema_version") == "1.0"
        )
        if not checks["bundle_schema_version_supported"]:
            integrity_reasons.append("Bundle schema version is missing or not supported.")
    else:
        checks["manifest_schema_valid"] = False
        checks["bundle_type_valid"] = False
        checks["bundle_schema_version_supported"] = False

    # Verify every listed file digest and size.
    listed: dict[str, dict[str, Any]] = {}
    raw_files = manifest_raw.get("files")
    files_well_formed = isinstance(raw_files, list) and len(raw_files) <= _MAX_LISTED_FILES
    if not files_well_formed:
        integrity_reasons.append("Manifest files list is missing, invalid, or too large.")
    if isinstance(raw_files, list):
        for item in raw_files:
            if not isinstance(item, dict):
                integrity_reasons.append("Manifest contains a malformed file entry.")
                continue
            path = item.get("path")
            sha = item.get("sha256")
            size = item.get("size_bytes")
            role = item.get("role")
            if not isinstance(path, str) or not _safe_relative(path):
                integrity_reasons.append(f"Manifest contains an unsafe file path: {path!r}.")
                continue
            if (
                not isinstance(sha, str)
                or len(sha) != 64
                or not isinstance(size, int)
                or isinstance(size, bool)
                or size < 0
            ):
                integrity_reasons.append(
                    f"Manifest file entry for {path} has an invalid digest or size."
                )
                continue
            if path in listed:
                integrity_reasons.append(f"Manifest lists a duplicate file path: {path}.")
                continue
            listed[path] = {"sha256": sha, "size_bytes": size, "role": str(role or "unknown")}
    if len(listed) > _MAX_LISTED_FILES:
        integrity_reasons.append("Manifest lists too many files.")

    all_listed_ok = True
    for path, metadata in sorted(listed.items()):
        actual_sha, actual_size, error = _safe_hash(bundle, path)
        ok = (
            error is None
            and actual_sha == metadata["sha256"]
            and actual_size == metadata["size_bytes"]
        )
        detail = error
        if error is None and actual_sha != metadata["sha256"]:
            detail = "SHA-256 digest does not match the manifest."
            integrity_reasons.append(f"Digest mismatch for listed file: {path}.")
        elif error is None and actual_size != metadata["size_bytes"]:
            detail = "File size does not match the manifest."
            integrity_reasons.append(f"Size mismatch for listed file: {path}.")
        if error is not None:
            integrity_reasons.append(error)
        all_listed_ok = all_listed_ok and ok
        file_results.append(
            BundleFileVerification(
                path=path,
                role=metadata["role"],
                ok=ok,
                expected_sha256=metadata["sha256"],
                actual_sha256=actual_sha,
                expected_size_bytes=metadata["size_bytes"],
                actual_size_bytes=actual_size,
                detail=detail,
            )
        )
    checks["files_verified"] = files_well_formed and all_listed_ok and bool(listed)

    # Detect symlinks and unlisted files anywhere in the bundle.
    allowed_paths = set(listed) | {"manifest.json"}
    signature_block = manifest_raw.get("signatures")
    if isinstance(signature_block, dict) and signature_block.get("signed") is True:
        for key in _SIGNATURE_PATH_KEYS:
            value = _raw_text(signature_block.get(key))
            if value is not None:
                allowed_paths.add(value)
    unexpected: list[str] = []
    walked = 0
    walk_ok = True
    for dirpath, dirnames, filenames in os.walk(bundle, topdown=True, followlinks=False):
        for dirname in list(dirnames):
            entry_path = Path(dirpath) / dirname
            walked += 1
            if entry_path.is_symlink():
                relative_directory = entry_path.relative_to(bundle).as_posix()
                integrity_reasons.append(
                    f"Bundle contains a symbolic link directory: {relative_directory}."
                )
                walk_ok = False
                dirnames.remove(dirname)
        for filename in filenames:
            walked += 1
            if walked > _MAX_WALK_ENTRIES:
                integrity_reasons.append("Bundle contains too many file system entries.")
                walk_ok = False
                break
            entry_path = Path(dirpath) / filename
            relative = entry_path.relative_to(bundle).as_posix()
            if entry_path.is_symlink():
                integrity_reasons.append(f"Bundle contains a symbolic link: {relative}.")
                walk_ok = False
                continue
            if relative not in allowed_paths:
                unexpected.append(relative)
        if not walk_ok:
            break
    for relative in sorted(unexpected)[:50]:
        integrity_reasons.append(f"Bundle contains an unlisted file: {relative}.")
    checks["no_unexpected_files"] = walk_ok and not unexpected

    # Report envelope checks.
    reports_valid = manifest is not None and len(manifest.reports) > 0
    if manifest is not None:
        report_values["report_count"] = len(manifest.reports)
        for entry in manifest.reports:
            if entry.schema_version != "1.0":
                integrity_reasons.append(
                    f"Report {entry.report_id} declares an unsupported schema_version."
                )
                reports_valid = False
            listed_entry = listed.get(entry.json_path)
            if (
                listed_entry is None
                or listed_entry["role"] != "report_json"
                or listed_entry["sha256"] != entry.json_sha256
            ):
                integrity_reasons.append(
                    f"Report JSON entry {entry.json_path} is not listed with a matching digest."
                )
                reports_valid = False
            report_bytes, error = _safe_read(bundle, entry.json_path, limit=_MAX_JSON_FILE_BYTES)
            if report_bytes is None:
                integrity_reasons.append(error or f"Report {entry.json_path} is unreadable.")
                reports_valid = False
            else:
                if _sha256_bytes(report_bytes) != entry.json_sha256:
                    integrity_reasons.append(f"Report JSON digest mismatch for {entry.json_path}.")
                    reports_valid = False
                try:
                    report_loaded = json.loads(report_bytes.decode("utf-8"))
                    report_envelope = ReportEnvelope.model_validate(report_loaded)
                except (UnicodeDecodeError, json.JSONDecodeError, ValidationError):
                    integrity_reasons.append(
                        f"Report JSON does not match the report envelope schema: {entry.json_path}."
                    )
                    reports_valid = False
                    report_envelope = None
                if report_envelope is not None:
                    if (
                        report_envelope.report_kind != entry.report_kind
                        or report_envelope.report_id != entry.report_id
                        or report_envelope.template_version != entry.template_version
                        or report_envelope.schema_version != entry.schema_version
                    ):
                        integrity_reasons.append(
                            f"Report metadata does not match the manifest entry: {entry.json_path}."
                        )
                        reports_valid = False
                    recomputed_payload_digest = _canonical_sha256(report_envelope.payload)
                    if (
                        recomputed_payload_digest != report_envelope.payload_digest
                        or report_envelope.payload_digest != entry.payload_digest
                    ):
                        integrity_reasons.append(
                            f"Report payload digest does not match the envelope: {entry.json_path}."
                        )
                        reports_valid = False
                    report_metadata = report_envelope.metadata
                    if not _metadata_complete(report_metadata):
                        integrity_reasons.append(
                            "Report metadata is missing required evidence fields: "
                            f"{entry.json_path}."
                        )
                        reports_valid = False
                    report_values["report_evidence_refs"] = report_values.get(
                        "report_evidence_refs", []
                    ) + list(report_metadata.evidence_refs)
            if entry.html_path is not None:
                listed_html = listed.get(entry.html_path)
                if (
                    listed_html is None
                    or listed_html["role"] != "report_html"
                    or listed_html["sha256"] != entry.html_sha256
                ):
                    integrity_reasons.append(
                        f"Report HTML entry {entry.html_path} is not listed with a matching digest."
                    )
                    reports_valid = False
                html_bytes, html_error = _safe_read(
                    bundle, entry.html_path, limit=_MAX_JSON_FILE_BYTES
                )
                if html_bytes is None:
                    integrity_reasons.append(
                        html_error or f"Report HTML {entry.html_path} is unreadable."
                    )
                    reports_valid = False
                else:
                    html_text = html_bytes.decode("utf-8", errors="replace").lower()
                    if (
                        "<!doctype html>" not in html_text
                        or "content-security-policy" not in html_text
                    ):
                        integrity_reasons.append(
                            "Report HTML is missing expected document structure: "
                            f"{entry.html_path}."
                        )
                        reports_valid = False
    checks["reports_valid"] = reports_valid

    # Evidence index check.
    evidence_index_valid = manifest is not None
    if manifest is not None:
        listed_index = listed.get(manifest.evidence_index_path)
        if (
            listed_index is None
            or listed_index["role"] != "evidence_index"
            or listed_index["sha256"] != manifest.evidence_index_sha256
            or listed_index["size_bytes"] != manifest.evidence_index_size_bytes
        ):
            integrity_reasons.append(
                "Evidence index is not listed with a matching digest and size."
            )
            evidence_index_valid = False
        index_bytes, index_error = _safe_read(
            bundle, manifest.evidence_index_path, limit=_MAX_JSON_FILE_BYTES
        )
        if index_bytes is None:
            integrity_reasons.append(index_error or "Evidence index is unreadable.")
            evidence_index_valid = False
        else:
            if _sha256_bytes(index_bytes) != manifest.evidence_index_sha256:
                integrity_reasons.append("Evidence index digest mismatch.")
                evidence_index_valid = False
            try:
                index_loaded = EvidenceIndex.model_validate(json.loads(index_bytes.decode("utf-8")))
            except (UnicodeDecodeError, json.JSONDecodeError, ValidationError):
                integrity_reasons.append("Evidence index does not match the versioned schema.")
                evidence_index_valid = False
                index_loaded = None
            if index_loaded is not None:
                expected_refs = set(manifest.evidence_refs) | set(
                    report_values.get("report_evidence_refs", [])
                )
                indexed_refs = set(index_loaded.evidence_refs) | {
                    entry.evidence_id for entry in index_loaded.entries
                }
                missing_refs = sorted(expected_refs - indexed_refs)
                if missing_refs:
                    integrity_reasons.append(
                        "Evidence index does not reference all report evidence IDs."
                    )
                    evidence_index_valid = False
    checks["evidence_index_valid"] = evidence_index_valid

    # Artifact consistency check.
    artifacts_consistent = manifest is not None
    artifact_digests: list[str] = []
    artifact_paths: set[str] = set()
    if manifest is not None:
        for artifact in manifest.artifacts:
            if artifact.sha256 not in artifact_digests:
                artifact_digests.append(artifact.sha256)
            if artifact.included:
                if artifact.path is None:
                    integrity_reasons.append("Included artifact does not name a bundle path.")
                    artifacts_consistent = False
                    continue
                artifact_paths.add(artifact.path)
                listed_artifact = listed.get(artifact.path)
                if (
                    listed_artifact is None
                    or listed_artifact["role"] != "artifact"
                    or listed_artifact["sha256"] != artifact.sha256
                    or listed_artifact["size_bytes"] != artifact.size_bytes
                ):
                    integrity_reasons.append(
                        f"Included artifact {artifact.path} does not match its declared "
                        "digest and size."
                    )
                    artifacts_consistent = False
            elif artifact.path is not None:
                integrity_reasons.append(
                    "Artifact marked as not included still names a bundle path."
                )
                artifacts_consistent = False
        for path, metadata in listed.items():
            if metadata["role"] == "artifact" and path not in artifact_paths:
                integrity_reasons.append(
                    f"Bundle contains an artifact file not declared as included: {path}."
                )
                artifacts_consistent = False
    report_values["artifact_digests"] = artifact_digests
    report_values["included_artifact_count"] = len(artifact_paths)
    checks["artifacts_consistent"] = artifacts_consistent

    # External standard file checks.
    standards_valid = manifest is not None
    if manifest is not None:
        for standard_entry in manifest.standards:
            listed_standard = listed.get(standard_entry.path)
            if (
                listed_standard is None
                or listed_standard["role"] != "standard"
                or listed_standard["sha256"] != standard_entry.sha256
                or listed_standard["size_bytes"] != standard_entry.size_bytes
            ):
                integrity_reasons.append(
                    f"Standard file is not listed with a matching digest: {standard_entry.path}."
                )
                standards_valid = False
            if standard_entry.standard not in _SUPPORTED_STANDARDS:
                integrity_reasons.append(
                    f"Unknown standard identifier in manifest: {standard_entry.standard}."
                )
                standards_valid = False
            standard_bytes, standard_error = _safe_read(
                bundle, standard_entry.path, limit=_MAX_JSON_FILE_BYTES
            )
            if standard_bytes is None:
                integrity_reasons.append(standard_error or "Standard file is unreadable.")
                standards_valid = False
                continue
            try:
                standard_loaded = json.loads(standard_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                integrity_reasons.append(
                    f"Standard file is not valid UTF-8 JSON: {standard_entry.path}."
                )
                standards_valid = False
                continue
            if not isinstance(standard_loaded, dict):
                integrity_reasons.append(
                    f"Standard file must contain a JSON object: {standard_entry.path}."
                )
                standards_valid = False
                continue
            if standard_entry.standard == "in-toto-statement-v1":
                if standard_loaded.get("_type") != "https://in-toto.io/Statement/v1":
                    integrity_reasons.append("in-toto attestation _type is not Statement/v1.")
                    standards_valid = False
                subjects = standard_loaded.get("subject")
                if not isinstance(subjects, list) or not subjects:
                    integrity_reasons.append("in-toto attestation has no subjects.")
                    standards_valid = False
                else:
                    for subject in subjects:
                        digest_value = subject.get("digest") if isinstance(subject, dict) else None
                        subject_sha = (
                            digest_value.get("sha256") if isinstance(digest_value, dict) else None
                        )
                        if not isinstance(subject_sha, str):
                            integrity_reasons.append(
                                "in-toto attestation subject has no sha256 digest."
                            )
                            standards_valid = False
                        elif subject_sha not in artifact_digests and not any(
                            subject_sha == entry.payload_digest for entry in manifest.reports
                        ):
                            integrity_reasons.append(
                                "in-toto attestation subject digest is not identified by the "
                                "bundle."
                            )
                            standards_valid = False
                predicate_type = standard_loaded.get("predicateType")
                if not isinstance(predicate_type, str) or not predicate_type.startswith(
                    "https://bioseclab.local/attestation/"
                ):
                    integrity_reasons.append(
                        "in-toto attestation predicateType is not a BioSecLab attestation type."
                    )
                    standards_valid = False
    checks["standards_valid"] = standards_valid

    # Optional CMS signature verification against user-supplied trust roots.
    signature_block_typed = manifest.signatures if manifest is not None else None
    if signature_block_typed is None and isinstance(signature_block, dict):
        report_values["signature_algorithm"] = _raw_text(signature_block.get("signature_algorithm"))
        report_values["tool_name"] = _raw_text(signature_block.get("tool_name"))
        report_values["tool_version"] = _raw_text(signature_block.get("tool_version"))
    if signature_block_typed is not None:
        report_values["signature_algorithm"] = signature_block_typed.signature_algorithm
        report_values["tool_name"] = signature_block_typed.tool_name
        report_values["tool_version"] = signature_block_typed.tool_version
        checks["signed"] = signature_block_typed.signed
        if not signature_block_typed.signed:
            signature_status = "NOT_SIGNED"
        else:
            signature_status = "INVALID"
            manifest_sig_path = signature_block_typed.manifest_signature_path
            attestation_sig_path = signature_block_typed.attestation_signature_path
            cert_path = signature_block_typed.signer_certificate_path
            if not manifest_sig_path or not attestation_sig_path or not cert_path:
                signature_reasons.append(
                    "Signed manifest is missing signature or certificate file paths."
                )
            else:
                manifest_sig, manifest_sig_error = _safe_read(
                    bundle, manifest_sig_path, limit=_MAX_MANIFEST_BYTES
                )
                attestation_sig, attestation_error = _safe_read(
                    bundle, attestation_sig_path, limit=_MAX_MANIFEST_BYTES
                )
                cert_bytes, cert_error = _safe_read(bundle, cert_path, limit=_MAX_MANIFEST_BYTES)
                if manifest_sig_error:
                    signature_reasons.append(manifest_sig_error)
                if attestation_error:
                    signature_reasons.append(attestation_error)
                if cert_error:
                    signature_reasons.append(cert_error)
                if (
                    manifest_sig is not None
                    and attestation_sig is not None
                    and cert_bytes is not None
                ):
                    if signature_block_typed.signer_certificate_sha256 != _sha256_bytes(cert_bytes):
                        signature_reasons.append(
                            "signer-cert.pem digest does not match the manifest signer digest."
                        )
                    else:
                        roots = resolve_trust_root_paths(trust_paths, trust_dir)
                        trusted_root_count = len(roots)
                        if not roots:
                            signature_status = "UNVERIFIED_NO_TRUST"
                            signature_reasons.append(
                                "Bundle is signed but no local trust roots were supplied; the "
                                "signature was not verified."
                            )
                        else:
                            verifier = crypto or GateCrypto(
                                executable=openssl_executable,
                                trust_dir=trust_dir,
                                trust_paths=trust_paths,
                                timeout_seconds=timeout_seconds,
                            )
                            try:
                                verifier.verify_signature(
                                    manifest_bytes,
                                    manifest_sig,
                                    trust_paths=trust_paths,
                                    trust_dir=trust_dir,
                                )
                                attestation_entry = next(
                                    (
                                        entry
                                        for entry in (manifest.standards if manifest else [])
                                        if entry.standard == "in-toto-statement-v1"
                                    ),
                                    None,
                                )
                                if attestation_entry is None:
                                    raise GateCryptoError(
                                        "Signed bundle has no in-toto attestation file."
                                    )
                                attestation_bytes, attestation_error = _safe_read(
                                    bundle,
                                    attestation_entry.path,
                                    limit=_MAX_JSON_FILE_BYTES,
                                )
                                if attestation_bytes is None:
                                    raise GateCryptoError(
                                        attestation_error
                                        or "Signed bundle attestation is unreadable."
                                    )
                                verifier.verify_signature(
                                    attestation_bytes,
                                    attestation_sig,
                                    trust_paths=trust_paths,
                                    trust_dir=trust_dir,
                                )
                                signature_status = "VALID"
                            except GateCryptoError as exc:
                                signature_status = "INVALID"
                                signature_reasons.append(exc.message)
        checks["signature_verified"] = signature_status == "VALID"
    elif signature_block is not None:
        signature_status = "INVALID"
        signature_reasons.append("Manifest signatures block is malformed.")
        checks["signed"] = False
        checks["signature_verified"] = False
    return finish()


def _metadata_complete(metadata: ReportMetadata) -> bool:
    return bool(
        metadata.artifact_digests is not None
        and metadata.tool_plugin_versions
        and metadata.configuration_versions
        and metadata.timestamps
        and metadata.result_state is not None
        and metadata.limitations
        and isinstance(metadata.evidence_refs, list)
    )


__all__ = [
    "BundleArtifactSource",
    "redact_envelope",
    "verify_evidence_bundle",
    "write_evidence_bundle",
]

"""Offline signing and verification adapters for Airgap Scientific Gate exports.

Uses an installed OpenSSL executable through argument arrays (no shell). Private keys
are read only by the external signing process from administrator-managed files. Key
paths and key material never enter the database, manifests, signatures, audit details,
or API errors.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from bioseclab.modules.gate.errors import GateCryptoError
from bioseclab.modules.gate.models import EXPORT_LIMITATIONS, ExportVerificationReport

_MAX_TRUST_FILE_BYTES = 1_048_576
_MAX_BUNDLE_MANIFEST_BYTES = 8 * 1024 * 1024
_MAX_BUNDLE_SIGNATURE_BYTES = 1 * 1024 * 1024
_MAX_BUNDLE_STATEMENT_BYTES = 16 * 1024 * 1024
_MAX_BUNDLE_ENTRIES = 2_000
_BUNDLE_CHUNK_BYTES = 1024 * 1024


@dataclass(frozen=True)
class SignerInfo:
    certificate: bytes
    certificate_sha256: str
    certificate_path_name: str
    tool_name: str
    tool_version: str
    signature_algorithm: str


@dataclass(frozen=True)
class SignedPayload:
    signature: bytes
    certificate: bytes
    certificate_sha256: str
    certificate_path_name: str
    tool_name: str
    tool_version: str
    signature_algorithm: str


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _windows_openssl_candidates() -> list[Path]:
    """Return common OpenSSL install locations on Windows."""
    roots: list[Path] = []
    for env_key in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        base = os.environ.get(env_key)
        if not base:
            continue
        roots.extend(
            [
                Path(base) / "OpenSSL-Win64" / "bin",
                Path(base) / "OpenSSL" / "bin",
                Path(base) / "Git" / "usr" / "bin",
                Path(base) / "Git" / "mingw64" / "bin",
                Path(base) / "Git" / "ucrt64" / "bin",
            ]
        )
    for env_key in ("LOCALAPPDATA", "ProgramData"):
        base = os.environ.get(env_key)
        if not base:
            continue
        roots.extend(
            [
                Path(base) / "Programs" / "Git" / "usr" / "bin",
                Path(base) / "Programs" / "Git" / "mingw64" / "bin",
                Path(base) / "Programs" / "Git" / "ucrt64" / "bin",
                Path(base) / "chocolatey" / "bin",
            ]
        )
    user_profile = os.environ.get("USERPROFILE")
    if user_profile:
        roots.append(Path(user_profile) / "scoop" / "shims")
    return [root / "openssl.exe" for root in roots]


def resolve_openssl_executable(setting: str) -> str:
    """Resolve the configured OpenSSL executable to an absolute path.

    A configured name is looked up on the host PATH and in common Windows install
    folders. The host PATH is used only to locate the tool; the tool itself runs with
    a minimal environment.
    """
    value = setting.strip()
    if not value:
        raise GateCryptoError("Signing executable is not configured.")
    looks_like_path = any(separator in value for separator in ("/", "\\")) or (
        os.name == "nt" and ":" in value
    )
    if looks_like_path:
        candidate = Path(value).expanduser()
        if not candidate.is_file():
            raise GateCryptoError(
                "Configured OpenSSL executable was not found or is not executable."
            )
        return str(candidate.resolve())
    found = shutil.which(value)
    if found:
        return str(Path(found).resolve())
    if os.name == "nt" and value.lower() in {"openssl", "openssl.exe"}:
        for candidate in _windows_openssl_candidates():
            if candidate.is_file():
                return str(candidate.resolve())
    raise GateCryptoError("Configured OpenSSL executable was not found in PATH.")


def _safe_environment(executable: str) -> dict[str, str]:
    """Return the minimal environment used for OpenSSL signing and verification."""
    executable_dir = str(Path(executable).resolve().parent) if executable else ""
    if os.name == "nt":
        env: dict[str, str] = {}
        for key in (
            "SYSTEMROOT",
            "WINDIR",
            "COMSPEC",
            "PATHEXT",
            "NUMBER_OF_PROCESSORS",
            "PROCESSOR_ARCHITECTURE",
            "OS",
        ):
            value = os.environ.get(key)
            if value:
                env[key] = value
        system_root = os.environ.get("SYSTEMROOT") or r"C:\Windows"
        path_entries = [
            entry for entry in (executable_dir, str(Path(system_root) / "System32")) if entry
        ]
        env["PATH"] = os.pathsep.join(path_entries)
        env["LC_ALL"] = "C"
        return env
    path = (
        os.pathsep.join([executable_dir, "/usr/local/bin", "/usr/bin", "/bin"])
        if executable_dir
        else "/usr/local/bin:/usr/bin:/bin"
    )
    return {"PATH": path, "LC_ALL": "C"}


def _read_regular_file(path: Path, *, label: str) -> bytes:
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise GateCryptoError(f"{label} is missing or unreadable.") from exc
    if not stat.S_ISREG(info.st_mode):
        raise GateCryptoError(f"{label} must be a regular non-symlink file.")
    try:
        return path.read_bytes()
    except OSError as exc:
        raise GateCryptoError(f"{label} is unreadable.") from exc


def _trust_roots(
    trust_paths: list[Path] | tuple[Path, ...] | None,
    trust_dir: Path | None,
) -> list[Path]:
    roots: list[Path] = []
    if trust_dir is not None:
        directory = Path(trust_dir)
        if directory.exists():
            if not directory.is_dir() or directory.is_symlink():
                raise GateCryptoError("Trust directory must be a real directory.")
            for path in sorted(directory.iterdir()):
                if path.suffix.lower() not in (".pem", ".crt", ".cer"):
                    continue
                if path.is_symlink() or not path.is_file():
                    raise GateCryptoError("Trust root files must be regular non-symlink files.")
                roots.append(path)
    for path in trust_paths or []:
        candidate = Path(path)
        if candidate not in roots:
            roots.append(candidate)
    return roots


def resolve_trust_root_paths(
    trust_paths: list[Path] | tuple[Path, ...] | None = None,
    trust_dir: Path | None = None,
) -> list[Path]:
    """Return the local PEM trust-root paths used for signature verification."""
    return _trust_roots(trust_paths, trust_dir)


class GateCrypto:
    """OpenSSL CMS detached signature adapter with local trust roots."""

    def __init__(
        self,
        *,
        executable: str = "openssl",
        certificate_path: Path | None = None,
        private_key_path: Path | None = None,
        trust_dir: Path | None = None,
        trust_paths: list[Path] | tuple[Path, ...] | None = None,
        timeout_seconds: float = 30.0,
    ) -> None:
        self._executable_setting = executable
        self._certificate_path = certificate_path
        self._private_key_path = private_key_path
        self._trust_dir = trust_dir
        self._trust_paths = list(trust_paths or [])
        self._timeout_seconds = timeout_seconds

    def _resolve_executable(self) -> str:
        return resolve_openssl_executable(self._executable_setting)

    def _run(
        self,
        executable: str,
        arguments: list[str],
        *,
        action: str,
    ) -> subprocess.CompletedProcess[bytes]:
        try:
            return subprocess.run(
                [executable, *arguments],
                capture_output=True,
                check=False,
                timeout=self._timeout_seconds,
                env=_safe_environment(executable),
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise GateCryptoError(
                f"{action} failed: the signing or verification tool did not run."
            ) from exc

    def _tool_version(self, executable: str) -> str:
        result = self._run(executable, ["version"], action="OpenSSL version check")
        if result.returncode != 0:
            raise GateCryptoError("Could not determine the OpenSSL version.")
        text = result.stdout.decode("utf-8", errors="replace").strip().splitlines()
        version = text[0].strip()[:256] if text else ""
        if not version:
            raise GateCryptoError("Could not determine the OpenSSL version.")
        return version

    def _signature_algorithm(self, executable: str, certificate_path: Path) -> str:
        result = self._run(
            executable,
            ["x509", "-in", str(certificate_path), "-noout", "-text"],
            action="Signer certificate inspection",
        )
        if result.returncode != 0:
            raise GateCryptoError("Signer certificate could not be read by OpenSSL.")
        text = result.stdout.decode("utf-8", errors="replace")
        key_algorithm = "unknown"
        signature_algorithm = "unknown"
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("Public Key Algorithm:"):
                key_algorithm = stripped.split(":", 1)[1].strip().split()[0]
            elif stripped.startswith("Signature Algorithm:"):
                signature_algorithm = stripped.split(":", 1)[1].strip().split()[0]
        return f"CMS/{key_algorithm}/{signature_algorithm}"[:128]

    def signer_info(self) -> SignerInfo:
        """Return signer metadata (never key material) for manifest construction."""
        certificate_path = self._certificate_path
        private_key_path = self._private_key_path
        if certificate_path is None or private_key_path is None:
            raise GateCryptoError(
                "Signing certificate and private key paths must be configured by the administrator."
            )
        certificate_bytes = _read_regular_file(Path(certificate_path), label="Signer certificate")
        if b"-----BEGIN CERTIFICATE-----" not in certificate_bytes:
            raise GateCryptoError("Signer certificate is not a PEM certificate.")
        key_path = Path(private_key_path)
        try:
            key_info = os.lstat(key_path)
        except OSError as exc:
            raise GateCryptoError("Signer private key file is missing or unreadable.") from exc
        if not stat.S_ISREG(key_info.st_mode):
            raise GateCryptoError("Signer private key path must be a regular non-symlink file.")
        if not os.access(key_path, os.R_OK):
            raise GateCryptoError("Signer private key file is not readable by the signer process.")
        executable = self._resolve_executable()
        tool_version = self._tool_version(executable)
        algorithm = self._signature_algorithm(executable, Path(certificate_path))
        return SignerInfo(
            certificate=certificate_bytes,
            certificate_sha256=_sha256(certificate_bytes),
            certificate_path_name="signer-cert.pem",
            tool_name="openssl",
            tool_version=tool_version,
            signature_algorithm=algorithm,
        )

    def sign(self, payload: bytes) -> SignedPayload:
        certificate_path = self._certificate_path
        private_key_path = self._private_key_path
        info = self.signer_info()
        if certificate_path is None or private_key_path is None:
            raise GateCryptoError(
                "Signing certificate and private key paths must be configured by the administrator."
            )
        executable = self._resolve_executable()
        key_path = Path(private_key_path)
        with tempfile.TemporaryDirectory(prefix="bioseclab-gate-sign-") as temporary_dir:
            work = Path(temporary_dir)
            payload_path = work / "payload.bin"
            signature_path = work / "signature.pem"
            payload_path.write_bytes(payload)
            result = self._run(
                executable,
                [
                    "cms",
                    "-sign",
                    "-binary",
                    "-in",
                    str(payload_path),
                    "-signer",
                    str(Path(certificate_path)),
                    "-inkey",
                    str(key_path),
                    "-outform",
                    "PEM",
                    "-out",
                    str(signature_path),
                ],
                action="Payload signing",
            )
            if result.returncode != 0:
                raise GateCryptoError(
                    "Payload signing failed. Check the configured signer certificate and "
                    "private key."
                )
            try:
                signature = signature_path.read_bytes()
            except OSError as exc:
                raise GateCryptoError("Payload signing did not produce a signature.") from exc
        if not signature.strip():
            raise GateCryptoError("Payload signing produced an empty signature.")
        return SignedPayload(
            signature=signature,
            certificate=info.certificate,
            certificate_sha256=info.certificate_sha256,
            certificate_path_name=info.certificate_path_name,
            tool_name=info.tool_name,
            tool_version=info.tool_version,
            signature_algorithm=info.signature_algorithm,
        )

    def verify_signature(
        self,
        payload: bytes,
        signature: bytes,
        *,
        trust_paths: list[Path] | tuple[Path, ...] | None = None,
        trust_dir: Path | None = None,
    ) -> None:
        roots = _trust_roots(
            trust_paths if trust_paths is not None else self._trust_paths,
            trust_dir if trust_dir is not None else self._trust_dir,
        )
        if not roots:
            raise GateCryptoError("No local trust roots are configured for signature verification.")
        ca_parts: list[bytes] = []
        for root in roots:
            data = _read_regular_file(root, label="Trust root")
            if len(data) > _MAX_TRUST_FILE_BYTES:
                raise GateCryptoError("Trust root file exceeds the size limit.")
            ca_parts.append(data)
            if not data.endswith(b"\n"):
                ca_parts.append(b"\n")
        executable = self._resolve_executable()
        with tempfile.TemporaryDirectory(prefix="bioseclab-gate-verify-") as temporary_dir:
            work = Path(temporary_dir)
            payload_path = work / "payload.bin"
            signature_path = work / "signature.pem"
            ca_path = work / "trust.pem"
            output_path = work / "verify.out"
            payload_path.write_bytes(payload)
            signature_path.write_bytes(signature)
            ca_path.write_bytes(b"".join(ca_parts))
            result = self._run(
                executable,
                [
                    "cms",
                    "-verify",
                    "-binary",
                    "-in",
                    str(signature_path),
                    "-inform",
                    "PEM",
                    "-content",
                    str(payload_path),
                    "-CAfile",
                    str(ca_path),
                    "-purpose",
                    "any",
                    "-out",
                    str(output_path),
                ],
                action="Signature verification",
            )
            if result.returncode != 0:
                raise GateCryptoError(
                    "Signature verification failed: the signature is invalid, the content "
                    "changed, or the signer is not trusted by the local trust roots."
                )


def verify_export_bundle(
    bundle_directory: Path | str,
    *,
    trust_paths: list[Path] | tuple[Path, ...] | None = None,
    trust_dir: Path | None = None,
    crypto: GateCrypto | None = None,
    openssl_executable: str = "openssl",
    timeout_seconds: float = 30.0,
) -> ExportVerificationReport:
    """Verify an exported bundle offline without database access."""
    from bioseclab.domain import utc_now

    bundle = Path(bundle_directory)
    generated_at = utc_now()
    reasons: list[str] = []
    checks: dict[str, bool] = {}
    report_values: dict[str, Any] = {}
    name = bundle.name if bundle.name else str(bundle)

    def read_bundle_file(relative: str, *, limit: int) -> bytes | None:
        path = bundle / relative
        try:
            base_resolved = bundle.resolve(strict=True)
            resolved = path.resolve(strict=False)
            if not resolved.is_relative_to(base_resolved):
                reasons.append(f"Bundle path escapes the bundle directory: {relative}.")
                return None
            info = os.lstat(path)
            if not stat.S_ISREG(info.st_mode):
                reasons.append(f"Bundle file is not a regular non-symlink file: {relative}.")
                return None
            if info.st_size > limit:
                reasons.append(f"Bundle file exceeds the size limit: {relative}.")
                return None
            data = path.read_bytes()
        except OSError:
            reasons.append(f"Required bundle file is missing or unreadable: {relative}.")
            return None
        if len(data) > limit:
            reasons.append(f"Bundle file exceeds the size limit: {relative}.")
            return None
        return data

    def hash_bundle_file(relative: str) -> tuple[str | None, int | None, str | None]:
        path = bundle / relative
        try:
            base_resolved = bundle.resolve(strict=True)
            resolved = path.resolve(strict=False)
            if not resolved.is_relative_to(base_resolved):
                reasons.append(f"Bundle path escapes the bundle directory: {relative}.")
                return None, None, "unsafe"
            info = os.lstat(path)
            if not stat.S_ISREG(info.st_mode):
                reasons.append(f"Bundle file is not a regular non-symlink file: {relative}.")
                return None, None, "not_regular"
        except OSError:
            reasons.append(f"Required bundle file is missing or unreadable: {relative}.")
            return None, None, "missing"
        digest = hashlib.sha256()
        total = 0
        try:
            with path.open("rb") as handle:
                while True:
                    chunk = handle.read(_BUNDLE_CHUNK_BYTES)
                    if not chunk:
                        break
                    total += len(chunk)
                    digest.update(chunk)
        except OSError:
            reasons.append(f"Bundle file is unreadable: {relative}.")
            return None, None, "unreadable"
        return digest.hexdigest(), total, None

    if not bundle.is_dir() or bundle.is_symlink():
        return ExportVerificationReport(
            generated_at=generated_at,
            bundle_directory_name=name,
            valid=False,
            reasons=["Export bundle path is not a real directory."],
        )
    manifest_bytes = read_bundle_file("manifest.json", limit=_MAX_BUNDLE_MANIFEST_BYTES)
    manifest_sig = read_bundle_file("manifest.sig.pem", limit=_MAX_BUNDLE_SIGNATURE_BYTES)
    cert_bytes = read_bundle_file("signer-cert.pem", limit=_MAX_BUNDLE_SIGNATURE_BYTES)
    statement_bytes = read_bundle_file("in-toto-statement.json", limit=_MAX_BUNDLE_STATEMENT_BYTES)
    statement_sig = read_bundle_file("in-toto-statement.sig.pem", limit=_MAX_BUNDLE_SIGNATURE_BYTES)
    manifest: dict[str, Any] = {}
    if manifest_bytes is not None:
        report_values["manifest_sha256"] = _sha256(manifest_bytes)
        try:
            loaded = json.loads(manifest_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            reasons.append("manifest.json is not valid UTF-8 JSON.")
            loaded = None
        if isinstance(loaded, dict):
            manifest = loaded
        elif loaded is not None:
            reasons.append("manifest.json must contain a JSON object.")
    if manifest_sig is not None:
        report_values["signature_sha256"] = _sha256(manifest_sig)
    if statement_bytes is not None:
        report_values["in_toto_statement_sha256"] = _sha256(statement_bytes)
    if statement_sig is not None:
        report_values["in_toto_signature_sha256"] = _sha256(statement_sig)
    if cert_bytes is not None:
        report_values["signer_certificate_sha256"] = _sha256(cert_bytes)

    raw_signer = manifest.get("signer")
    signer: dict[str, Any] = raw_signer if isinstance(raw_signer, dict) else {}
    raw_artifact = manifest.get("artifact")
    artifact: dict[str, Any] = raw_artifact if isinstance(raw_artifact, dict) else {}
    if signer:
        cert_expected = signer.get("certificate_sha256")
        if isinstance(cert_expected, str) and cert_bytes is not None:
            cert_matches = _sha256(cert_bytes) == cert_expected
            checks["signer_certificate_matches_manifest"] = cert_matches
            if not cert_matches:
                reasons.append("signer-cert.pem digest does not match the manifest signer digest.")
        report_values["tool_name"] = signer.get("tool_name")
        report_values["tool_version"] = signer.get("tool_version")
        report_values["signature_algorithm"] = signer.get("signature_algorithm")
    if artifact:
        report_values["artifact_name"] = artifact.get("name")
        report_values["artifact_sha256"] = artifact.get("sha256")
        size_value = artifact.get("size_bytes")
        if isinstance(size_value, int) and not isinstance(size_value, bool):
            report_values["artifact_size_bytes"] = size_value

    if manifest_bytes is not None and manifest_sig is not None:
        verifier = crypto or GateCrypto(
            executable=openssl_executable,
            trust_dir=trust_dir,
            trust_paths=trust_paths,
            timeout_seconds=timeout_seconds,
        )
        roots = _trust_roots(
            trust_paths if trust_paths is not None else verifier._trust_paths,
            trust_dir if trust_dir is not None else verifier._trust_dir,
        )
        report_values["trust_root_count"] = len(roots)
        if not roots:
            checks["manifest_signature"] = False
            checks["in_toto_signature"] = False
            reasons.append("No local trust roots are configured for signature verification.")
        else:
            try:
                verifier.verify_signature(
                    manifest_bytes,
                    manifest_sig,
                    trust_paths=trust_paths,
                    trust_dir=trust_dir,
                )
                checks["manifest_signature"] = True
            except GateCryptoError as exc:
                checks["manifest_signature"] = False
                reasons.append(exc.message)
            if statement_bytes is not None and statement_sig is not None:
                try:
                    verifier.verify_signature(
                        statement_bytes,
                        statement_sig,
                        trust_paths=trust_paths,
                        trust_dir=trust_dir,
                    )
                    checks["in_toto_signature"] = True
                except GateCryptoError as exc:
                    checks["in_toto_signature"] = False
                    reasons.append(exc.message)
            else:
                checks["in_toto_signature"] = False

    checks["manifest_parsed"] = bool(manifest)
    if not manifest:
        reasons.append("Manifest is missing or invalid.")

    statement_valid = False
    if statement_bytes is not None and manifest:
        try:
            statement = json.loads(statement_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            statement = None
            reasons.append("in-toto-statement.json is not valid UTF-8 JSON.")
        if isinstance(statement, dict):
            statement_type_ok = statement.get("_type") == "https://in-toto.io/Statement/v1"
            statement_valid = statement_type_ok
            if not statement_type_ok:
                reasons.append("in-toto statement _type is not Statement/v1.")
            subject = statement.get("subject")
            subject_digest = None
            subject_name = None
            if isinstance(subject, list) and subject and isinstance(subject[0], dict):
                subject_name = subject[0].get("name")
                digest_value = subject[0].get("digest")
                if isinstance(digest_value, dict):
                    subject_digest = digest_value.get("sha256")
            artifact_sha = artifact.get("sha256")
            artifact_name = artifact.get("name")
            subject_matches = subject_digest == artifact_sha and subject_name == artifact_name
            checks["in_toto_subject_matches_manifest"] = bool(subject_matches)
            if not subject_matches:
                reasons.append("in-toto statement subject does not match the manifest artifact.")
                statement_valid = False
            predicate_matches = statement.get("predicate") == manifest
            checks["in_toto_predicate_matches_manifest"] = predicate_matches
            if not predicate_matches:
                reasons.append("in-toto statement predicate does not match manifest.json.")
                statement_valid = False
        elif statement is not None:
            reasons.append("in-toto statement must contain a JSON object.")
    checks["in_toto_statement_valid"] = statement_valid
    if not statement_valid:
        reasons.append("in-toto statement is missing or does not describe the manifest artifact.")

    payload_relative = artifact.get("path") if isinstance(artifact.get("path"), str) else None
    expected_artifact_sha = (
        artifact.get("sha256") if isinstance(artifact.get("sha256"), str) else None
    )
    expected_artifact_size = (
        artifact.get("size_bytes")
        if isinstance(artifact.get("size_bytes"), int)
        and not isinstance(artifact.get("size_bytes"), bool)
        else None
    )
    if payload_relative and expected_artifact_sha:
        payload_sha, payload_size, payload_error = hash_bundle_file(payload_relative)
        if payload_error is not None or payload_sha is None or payload_size is None:
            checks["artifact_payload"] = False
        else:
            digest_ok = payload_sha == expected_artifact_sha
            size_ok = expected_artifact_size is None or payload_size == expected_artifact_size
            checks["artifact_payload"] = digest_ok and size_ok
            if not digest_ok:
                reasons.append("Artifact payload digest does not match the manifest.")
            if not size_ok:
                reasons.append("Artifact payload size does not match the manifest.")
    else:
        checks["artifact_payload"] = False
        reasons.append("Manifest does not name a payload path and SHA-256 digest.")

    allowed_paths = {
        "manifest.json",
        "manifest.sig.pem",
        "signer-cert.pem",
        "in-toto-statement.json",
        "in-toto-statement.sig.pem",
    }
    if payload_relative is not None:
        allowed_paths.add(payload_relative)
    unexpected: list[str] = []
    walk_ok = True
    walked = 0
    try:
        for dirpath, dirnames, filenames in os.walk(bundle, topdown=True, followlinks=False):
            for dirname in list(dirnames):
                entry_path = Path(dirpath) / dirname
                walked += 1
                if entry_path.is_symlink():
                    relative_directory = entry_path.relative_to(bundle).as_posix()
                    reasons.append(
                        f"Bundle contains a symbolic link directory: {relative_directory}."
                    )
                    walk_ok = False
                    dirnames.remove(dirname)
            for filename in filenames:
                walked += 1
                if walked > _MAX_BUNDLE_ENTRIES:
                    reasons.append("Bundle contains too many file system entries.")
                    walk_ok = False
                    break
                entry_path = Path(dirpath) / filename
                relative_file = entry_path.relative_to(bundle).as_posix()
                if entry_path.is_symlink():
                    reasons.append(f"Bundle contains a symbolic link: {relative_file}.")
                    walk_ok = False
                    continue
                if relative_file not in allowed_paths:
                    unexpected.append(relative_file)
            if not walk_ok:
                break
    except OSError:
        reasons.append("Bundle directory could not be walked safely.")
        walk_ok = False
    for relative_file in sorted(unexpected)[:50]:
        reasons.append(f"Bundle contains an unlisted file: {relative_file}.")
    checks["no_unexpected_files"] = walk_ok and not unexpected

    required_checks = (
        "manifest_parsed",
        "manifest_signature",
        "in_toto_signature",
        "in_toto_statement_valid",
        "in_toto_subject_matches_manifest",
        "in_toto_predicate_matches_manifest",
        "artifact_payload",
        "signer_certificate_matches_manifest",
        "no_unexpected_files",
    )
    valid = not reasons and all(checks.get(key, False) for key in required_checks)
    limitations = list(EXPORT_LIMITATIONS)
    return ExportVerificationReport(
        generated_at=generated_at,
        bundle_directory_name=name,
        valid=valid,
        reasons=reasons,
        checks=checks,
        manifest_sha256=report_values.get("manifest_sha256"),
        signature_sha256=report_values.get("signature_sha256"),
        in_toto_statement_sha256=report_values.get("in_toto_statement_sha256"),
        in_toto_signature_sha256=report_values.get("in_toto_signature_sha256"),
        signer_certificate_sha256=report_values.get("signer_certificate_sha256"),
        artifact_name=report_values.get("artifact_name"),
        artifact_sha256=report_values.get("artifact_sha256"),
        artifact_size_bytes=report_values.get("artifact_size_bytes"),
        tool_name=report_values.get("tool_name"),
        tool_version=report_values.get("tool_version"),
        signature_algorithm=report_values.get("signature_algorithm"),
        trust_root_count=report_values.get("trust_root_count", 0),
        limitations=limitations,
    )

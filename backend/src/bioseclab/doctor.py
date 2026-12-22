"""Local environment diagnostics for ``bioseclab doctor``.

The doctor command inspects configuration, the data directory, database
migration state, the built web frontend, the execution backend, optional
external tools, and signing configuration. It never starts the server, never
runs external tools, and never changes stored records.
"""

from __future__ import annotations

import os
import platform
import shutil
import tempfile
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError

from bioseclab import API_VERSION, __version__
from bioseclab.config import Settings
from bioseclab.desktop import find_available_port
from bioseclab.modules.gate.crypto import resolve_openssl_executable
from bioseclab.modules.gate.errors import GateCryptoError
from bioseclab.persistence.migrations import migration_paths

CheckStatus = Literal["ok", "warning", "fail"]
OPTIONAL_TOOLS = ("file", "gzip", "seqkit", "bcftools", "samtools")


@dataclass(frozen=True)
class DoctorCheck:
    check_id: str
    status: CheckStatus
    detail: str
    hint: str | None = None


@dataclass(frozen=True)
class DoctorReport:
    generated_at: str
    bioseclab_version: str
    api_version: str
    python_version: str
    platform: str
    execution_mode: str
    data_dir: str
    checks: tuple[DoctorCheck, ...]

    @property
    def status(self) -> CheckStatus:
        statuses = {check.status for check in self.checks}
        if "fail" in statuses:
            return "fail"
        if "warning" in statuses:
            return "warning"
        return "ok"

    @property
    def ok(self) -> bool:
        return self.status != "fail"

    def as_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "status": self.status,
            "ok": self.ok,
            "bioseclab_version": self.bioseclab_version,
            "api_version": self.api_version,
            "python_version": self.python_version,
            "platform": self.platform,
            "execution_mode": self.execution_mode,
            "data_dir": self.data_dir,
            "checks": [asdict(check) for check in self.checks],
        }


def _head_revision() -> str | None:
    ini_path, migrations_dir = migration_paths()
    config = Config(str(ini_path))
    config.set_main_option("script_location", str(migrations_dir))
    return ScriptDirectory.from_config(config).get_current_head()


def _check_database(settings: Settings) -> DoctorCheck:
    try:
        url = make_url(settings.database_url)
    except Exception:
        return DoctorCheck(
            "database",
            "fail",
            "Database URL is not valid.",
            "Set BIOSECLAB_DATABASE_URL to a SQLite URL such as "
            "sqlite:///./data/bioseclab.sqlite3.",
        )
    backend = url.get_backend_name()
    if backend != "sqlite":
        return DoctorCheck(
            "database",
            "warning",
            f"Database backend '{backend}' is not a supported deployment in v0.1.",
            "Use the local SQLite database URL.",
        )
    if not url.database or url.database == ":memory:":
        return DoctorCheck("database", "ok", "In-memory SQLite database (not persistent).")
    database_path = Path(url.database).expanduser()
    if not database_path.is_file():
        return DoctorCheck(
            "database",
            "warning",
            "Database file does not exist yet; it will be created and migrated on first start.",
            "Run `bioseclab db upgrade` to create the database now.",
        )
    try:
        engine = create_engine(settings.database_url)
        try:
            with engine.connect() as connection:
                if not inspect(connection).has_table("alembic_version"):
                    return DoctorCheck(
                        "database",
                        "fail",
                        "Database file has no migration history.",
                        "Run `bioseclab db upgrade`, or point BIOSECLAB_DATABASE_URL at a "
                        "valid database.",
                    )
                row = connection.execute(text("SELECT version_num FROM alembic_version")).fetchone()
        finally:
            engine.dispose()
    except SQLAlchemyError:
        return DoctorCheck(
            "database",
            "fail",
            "Database file could not be opened as SQLite.",
            "Check file permissions and that the file is a BioSecLab SQLite database.",
        )
    current = str(row[0]) if row else ""
    head = _head_revision()
    if head is not None and current != head:
        schema_label = current or "none"
        return DoctorCheck(
            "database",
            "fail",
            f"Database schema is at revision '{schema_label}', but this version needs '{head}'.",
            "Run `bioseclab db upgrade` (take a backup first).",
        )
    return DoctorCheck("database", "ok", f"SQLite database is at schema revision '{current}'.")


def _check_data_dir(settings: Settings) -> DoctorCheck:
    data_dir = settings.data_dir
    try:
        data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        with tempfile.NamedTemporaryFile(prefix=".doctor-", dir=data_dir, delete=True):
            pass
    except OSError:
        return DoctorCheck(
            "data_directory",
            "fail",
            "Data directory is not writable.",
            "Set BIOSECLAB_DATA_DIR to a folder your user account can write to.",
        )
    return DoctorCheck("data_directory", "ok", "Data directory exists and is writable.")


def _check_frontend(settings: Settings) -> DoctorCheck:
    index = settings.frontend_dist_dir / "index.html"
    if index.is_file():
        return DoctorCheck("frontend", "ok", "Built web workbench found in the frontend directory.")
    return DoctorCheck(
        "frontend",
        "warning",
        "Built web workbench is missing; the API and CLI work, but the browser UI is not served.",
        "Build it with `cd frontend && bun install --frozen-lockfile && bun run build`, "
        "or set BIOSECLAB_FRONTEND_DIST_DIR.",
    )


def _check_execution(settings: Settings) -> DoctorCheck:
    if settings.execution_mode == "podman":
        if os.name == "nt":
            return DoctorCheck(
                "execution_mode",
                "fail",
                "Podman execution mode is Linux-only in v0.1 and is unavailable on Windows.",
                "Set BIOSECLAB_EXECUTION_MODE=local for the built-in checks.",
            )
        if not settings.allowed_images:
            return DoctorCheck(
                "execution_mode",
                "warning",
                "Podman mode has no allow-listed digest-pinned images; "
                "external tool runs are refused.",
                "Set BIOSECLAB_EXECUTION_ALLOWED_IMAGES to image@sha256:<digest> references.",
            )
        invalid = [image for image in settings.allowed_images if "@sha256:" not in image]
        if invalid:
            return DoctorCheck(
                "execution_mode",
                "fail",
                "Podman allow-list contains images that are not pinned by digest.",
                "Use image@sha256:<64-hex-digest> references in "
                "BIOSECLAB_EXECUTION_ALLOWED_IMAGES.",
            )
        return DoctorCheck(
            "execution_mode",
            "ok",
            f"Podman mode with {len(settings.allowed_images)} allow-listed digest-pinned image(s).",
        )
    missing = [
        token
        for token in settings.allowed_executables
        if not shutil.which(token) and not Path(token).expanduser().is_file()
    ]
    if missing:
        return DoctorCheck(
            "execution_mode",
            "fail",
            "Allow-listed local executables were not found: " + ", ".join(sorted(missing)[:10]),
            "Install the tools, fix BIOSECLAB_EXECUTION_ALLOWED_EXECUTABLES, or clear the "
            "allow-list.",
        )
    count = len(settings.allowed_executables)
    if count == 0:
        return DoctorCheck(
            "execution_mode",
            "ok",
            "Local mode with no external tools allow-listed (built-in checks only).",
        )
    return DoctorCheck(
        "execution_mode", "ok", f"Local mode with {count} allow-listed executable(s)."
    )


def _check_openssl(settings: Settings) -> DoctorCheck:
    try:
        resolved = resolve_openssl_executable(settings.gate_signing_executable)
    except GateCryptoError:
        return DoctorCheck(
            "openssl",
            "warning",
            "OpenSSL was not found; signed Gate exports and bundle signatures are unavailable.",
            "Install OpenSSL or set BIOSECLAB_GATE_SIGNING_EXECUTABLE to its full path.",
        )
    return DoctorCheck("openssl", "ok", f"OpenSSL executable found: {resolved}")


def _check_signing(settings: Settings) -> DoctorCheck:
    certificate = settings.gate_signing_certificate_path
    private_key = settings.gate_signing_private_key_path
    if certificate is None and private_key is None:
        return DoctorCheck(
            "signing",
            "ok",
            "Gate signing is not configured (optional).",
            "Set BIOSECLAB_GATE_SIGNING_CERTIFICATE_PATH and "
            "BIOSECLAB_GATE_SIGNING_PRIVATE_KEY_PATH to sign exports.",
        )
    if certificate is None or private_key is None:
        return DoctorCheck(
            "signing",
            "warning",
            "Only one of the signing certificate and private key paths is configured.",
            "Set both BIOSECLAB_GATE_SIGNING_CERTIFICATE_PATH and "
            "BIOSECLAB_GATE_SIGNING_PRIVATE_KEY_PATH.",
        )
    if not certificate.is_file() or not private_key.is_file():
        return DoctorCheck(
            "signing",
            "warning",
            "Configured signing certificate or private key file is missing.",
            "Check the configured signing file paths and file permissions.",
        )
    return DoctorCheck("signing", "ok", "Signing certificate and private key files are present.")


def _allow_listed_tool_names(settings: Settings) -> set[str]:
    names: set[str] = set()
    for token in settings.allowed_executables:
        candidate = Path(token).expanduser()
        resolved: Path | None = candidate if candidate.is_file() else None
        if resolved is None:
            found = shutil.which(token)
            resolved = Path(found) if found else None
        if resolved is None:
            continue
        name = resolved.name
        if name.lower().endswith(".exe"):
            name = name[:-4]
        names.add(name)
    return names


def _check_tools(settings: Settings) -> DoctorCheck:
    allowed = _allow_listed_tool_names(settings)
    found = [name for name in OPTIONAL_TOOLS if shutil.which(name) or name in allowed]
    missing = [name for name in OPTIONAL_TOOLS if name not in found]
    if missing:
        detail = "Optional external tools not found: " + ", ".join(missing)
        if found:
            detail += " (found: " + ", ".join(found) + ")"
        return DoctorCheck(
            "external_tools",
            "warning",
            detail,
            "Optional. Install the tools you need and allow-list them via "
            "BIOSECLAB_EXECUTION_ALLOWED_EXECUTABLES.",
        )
    return DoctorCheck(
        "external_tools",
        "ok",
        "All optional external tools were found on PATH or in the allow-list.",
    )


def _check_port(settings: Settings) -> DoctorCheck:
    try:
        port = find_available_port(settings.api_host, settings.api_port)
    except OSError:
        return DoctorCheck(
            "api_port",
            "fail",
            f"Could not bind a local port on {settings.api_host}.",
            "Check the loopback network configuration.",
        )
    if port == settings.api_port:
        return DoctorCheck(
            "api_port", "ok", f"Configured loopback port {settings.api_port} is available."
        )
    return DoctorCheck(
        "api_port",
        "warning",
        f"Port {settings.api_port} is in use; `bioseclab launch` will choose port {port}.",
        "Stop the process that uses the port, or pass --port to choose another one.",
    )


def run_doctor(settings: Settings) -> DoctorReport:
    """Run all local diagnostics and return a structured report."""
    checks = (
        _check_data_dir(settings),
        _check_database(settings),
        _check_frontend(settings),
        _check_execution(settings),
        _check_port(settings),
        _check_openssl(settings),
        _check_signing(settings),
        _check_tools(settings),
    )
    return DoctorReport(
        generated_at=datetime.now(UTC).isoformat(),
        bioseclab_version=__version__,
        api_version=API_VERSION,
        python_version=platform.python_version(),
        platform=platform.platform(),
        execution_mode=settings.execution_mode,
        data_dir=str(settings.data_dir),
        checks=checks,
    )

"""Typer CLI entry point using the same service layer and configuration."""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated

import typer
import uvicorn

from bioseclab import __version__
from bioseclab.admin import BackupError, create_backup, restore_backup
from bioseclab.api import create_app
from bioseclab.api.app import build_execution_backend
from bioseclab.config import Settings
from bioseclab.core.audit import AuditService
from bioseclab.core.redaction import build_redactor
from bioseclab.demo import run_demo
from bioseclab.desktop import (
    find_available_port,
    launch_server,
    prepare_desktop_settings,
    server_url,
)
from bioseclab.doctor import run_doctor
from bioseclab.errors import BioSecLabError
from bioseclab.modules.chaos_lab import (
    ChaosLabService,
    ExperimentRequest,
)
from bioseclab.modules.gate import GateService, verify_export_bundle
from bioseclab.modules.labrange import (
    LabRangeService,
    default_labrange_root,
    generate_labrange_fixtures,
)
from bioseclab.modules.reporting import (
    REPORT_KINDS,
    STANDARD_KEYS,
    BundleRequest,
    ReportingService,
    verify_evidence_bundle,
    write_report_schemas,
)
from bioseclab.modules.sentinel import (
    ArtifactIntakeService,
    ArtifactStore,
    SentinelService,
)
from bioseclab.modules.workflow_assurance import WorkflowAssuranceService
from bioseclab.persistence.database import create_db_engine, create_session_factory
from bioseclab.persistence.migrations import run_migrations

app = typer.Typer(
    name="bioseclab", help="BioSecLab local assurance workbench.", no_args_is_help=True
)
db_app = typer.Typer(help="Database migration commands.", no_args_is_help=True)
artifact_app = typer.Typer(help="Artifact intake commands.", no_args_is_help=True)
sentinel_app = typer.Typer(help="BioFile Sentinel analysis commands.", no_args_is_help=True)
workflow_app = typer.Typer(
    help="Read-only Workflow Assurance metadata import commands.", no_args_is_help=True
)
gate_app = typer.Typer(
    help="Airgap Scientific Gate quarantine, policy, export, and verification commands.",
    no_args_is_help=True,
)
chaos_app = typer.Typer(
    help="Pipeline Chaos Lab deterministic synthetic fault experiments.",
    no_args_is_help=True,
)
labrange_app = typer.Typer(
    help="LabRange synthetic fixture catalogue commands.",
    no_args_is_help=True,
)
parser_app = typer.Typer(
    help="Differential parser comparison commands.",
    no_args_is_help=True,
)
report_app = typer.Typer(
    help="Export stored assurance reports as JSON or HTML.",
    no_args_is_help=True,
)
admin_app = typer.Typer(
    help="Local backup and restore commands.",
    no_args_is_help=True,
)
app.add_typer(db_app, name="db")
app.add_typer(admin_app, name="admin")
app.add_typer(artifact_app, name="artifact")
app.add_typer(sentinel_app, name="sentinel")
app.add_typer(workflow_app, name="workflow")
app.add_typer(gate_app, name="gate")
app.add_typer(chaos_app, name="chaos")
app.add_typer(labrange_app, name="labrange")
app.add_typer(parser_app, name="parser")
app.add_typer(report_app, name="report")


def _parse_context_entries(entries: list[str] | None) -> dict[str, str]:
    context_map: dict[str, str] = {}
    for item in entries or []:
        key, separator, value = item.partition("=")
        if not separator or not key.strip():
            typer.echo("Context entries must use KEY=VALUE format.", err=True)
            raise typer.Exit(code=2)
        context_map[key.strip()] = value
    return context_map


@contextmanager
def _sentinel_services(
    settings: Settings,
) -> Iterator[tuple[ArtifactIntakeService, SentinelService]]:
    settings.ensure_data_dir()
    run_migrations(settings.database_url)
    engine = create_db_engine(settings.database_url)
    try:
        session_factory = create_session_factory(engine)
        redactor = build_redactor(settings)
        audit = AuditService(session_factory, redactor=redactor)
        backend = build_execution_backend(settings, redactor)
        store = ArtifactStore(settings.artifact_store_dir)
        intake = ArtifactIntakeService(
            session_factory,
            store=store,
            audit=audit,
            settings=settings,
            redactor=redactor,
        )
        sentinel = SentinelService(
            session_factory,
            store=store,
            audit=audit,
            backend=backend,
            settings=settings,
            redactor=redactor,
        )
        yield intake, sentinel
    finally:
        engine.dispose()


@contextmanager
def _platform_services(
    settings: Settings,
) -> Iterator[tuple[WorkflowAssuranceService, GateService]]:
    settings.ensure_data_dir()
    run_migrations(settings.database_url)
    engine = create_db_engine(settings.database_url)
    try:
        session_factory = create_session_factory(engine)
        redactor = build_redactor(settings)
        audit = AuditService(session_factory, redactor=redactor)
        backend = build_execution_backend(settings, redactor)
        store = ArtifactStore(settings.artifact_store_dir)
        intake = ArtifactIntakeService(
            session_factory,
            store=store,
            audit=audit,
            settings=settings,
            redactor=redactor,
        )
        sentinel = SentinelService(
            session_factory,
            store=store,
            audit=audit,
            backend=backend,
            settings=settings,
            redactor=redactor,
        )
        workflow = WorkflowAssuranceService(
            session_factory,
            audit=audit,
            settings=settings,
            redactor=redactor,
        )
        gate = GateService(
            session_factory,
            store=store,
            audit=audit,
            intake=intake,
            settings=settings,
            sentinel=sentinel,
            workflow=workflow,
            redactor=redactor,
        )
        yield workflow, gate
    finally:
        engine.dispose()


@contextmanager
def _reporting_services(settings: Settings) -> Iterator[ReportingService]:
    settings.ensure_data_dir()
    run_migrations(settings.database_url)
    engine = create_db_engine(settings.database_url)
    try:
        session_factory = create_session_factory(engine)
        redactor = build_redactor(settings)
        audit = AuditService(session_factory, redactor=redactor)
        backend = build_execution_backend(settings, redactor)
        store = ArtifactStore(settings.artifact_store_dir)
        intake = ArtifactIntakeService(
            session_factory,
            store=store,
            audit=audit,
            settings=settings,
            redactor=redactor,
        )
        sentinel = SentinelService(
            session_factory,
            store=store,
            audit=audit,
            backend=backend,
            settings=settings,
            redactor=redactor,
        )
        workflow = WorkflowAssuranceService(
            session_factory,
            audit=audit,
            settings=settings,
            redactor=redactor,
        )
        gate = GateService(
            session_factory,
            store=store,
            audit=audit,
            intake=intake,
            settings=settings,
            sentinel=sentinel,
            workflow=workflow,
            redactor=redactor,
        )
        chaos = ChaosLabService(
            session_factory,
            audit=audit,
            settings=settings,
            labrange=LabRangeService(settings.labrange_fixture_dir),
            redactor=redactor,
        )
        yield ReportingService(
            sentinel=sentinel,
            workflow=workflow,
            chaos=chaos,
            gate=gate,
            store=store,
            settings=settings,
            redactor=redactor,
        )
    finally:
        engine.dispose()


@contextmanager
def _chaos_services(
    settings: Settings,
) -> Iterator[tuple[ChaosLabService, LabRangeService]]:
    settings.ensure_data_dir()
    run_migrations(settings.database_url)
    engine = create_db_engine(settings.database_url)
    try:
        session_factory = create_session_factory(engine)
        redactor = build_redactor(settings)
        audit = AuditService(session_factory, redactor=redactor)
        labrange = LabRangeService(settings.labrange_fixture_dir)
        chaos = ChaosLabService(
            session_factory,
            audit=audit,
            settings=settings,
            labrange=labrange,
            redactor=redactor,
        )
        yield chaos, labrange
    finally:
        engine.dispose()


@app.command()
def version() -> None:
    """Print the BioSecLab version."""
    typer.echo(__version__)


@app.command()
def serve(
    host: Annotated[str | None, typer.Option(help="Loopback host to bind.")] = None,
    port: Annotated[int | None, typer.Option(help="Port to bind.")] = None,
) -> None:
    """Start the local backend API server."""
    settings = Settings()
    bind_host = host or settings.api_host
    bind_port = port or settings.api_port
    try:
        validated = Settings.model_validate(
            {**settings.model_dump(), "api_host": bind_host, "api_port": bind_port}
        )
    except ValueError as exc:
        typer.echo(f"Invalid address: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    uvicorn.run(create_app(validated), host=validated.api_host, port=validated.api_port)


@app.command()
def launch(
    host: Annotated[str | None, typer.Option(help="Loopback host to bind.")] = None,
    port: Annotated[
        int | None, typer.Option(help="Loopback port; uses a free port when the port is busy.")
    ] = None,
    browser: Annotated[
        bool | None,
        typer.Option(
            "--browser/--no-browser",
            help=(
                "Open the workbench in the default browser (--browser) or do not open a "
                "window (--no-browser). By default, BioSecLab opens a desktop window when "
                "possible and falls back to the default browser."
            ),
        ),
    ] = None,
) -> None:
    """Start the local server in desktop mode and open the web workbench."""
    settings = Settings()
    bind_host = host or settings.api_host
    if port is not None and not 1 <= port <= 65535:
        typer.echo("Port must be between 1 and 65535.", err=True)
        raise typer.Exit(code=2)
    try:
        host_settings = Settings.model_validate({**settings.model_dump(), "api_host": bind_host})
    except ValueError as exc:
        typer.echo(f"Invalid address: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    preferred_port = port if port is not None else host_settings.api_port
    try:
        chosen_port = find_available_port(host_settings.api_host, preferred_port)
        validated = prepare_desktop_settings(host_settings, port=chosen_port)
    except (OSError, ValueError) as exc:
        typer.echo(f"Could not start BioSecLab: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    if port is not None and chosen_port != port:
        typer.echo(f"Port {port} is busy; using port {chosen_port} instead.")
    validated.ensure_data_dir()
    typer.echo(f"BioSecLab {__version__} data directory: {validated.data_dir}")
    if browser is False:
        typer.echo(f"Open {server_url(validated)} in your browser. Press Ctrl+C to stop.")
    launch_server(
        validated,
        open_browser=browser is not False,
        prefer_browser=browser is True,
    )


@app.command()
def doctor(
    json_output: Annotated[
        bool, typer.Option("--json", help="Print the diagnostics report as JSON.")
    ] = False,
) -> None:
    """Check the local environment, data directory, database, and optional tools."""
    report = run_doctor(Settings())
    if json_output:
        typer.echo(json.dumps(report.as_dict(), indent=2))
    else:
        typer.echo(f"BioSecLab {report.bioseclab_version} on {report.platform}")
        typer.echo(f"Python {report.python_version} | execution mode: {report.execution_mode}")
        typer.echo(f"Data directory: {report.data_dir}")
        for check in report.checks:
            typer.echo(f"[{check.status.upper():7}] {check.check_id}: {check.detail}")
            if check.hint:
                typer.echo(f"          hint: {check.hint}")
        typer.echo(f"Overall: {report.status.upper()}")
    if not report.ok:
        raise typer.Exit(code=1)


@db_app.command("upgrade")
def db_upgrade() -> None:
    """Apply all database migrations to the configured database."""
    settings = Settings()
    settings.ensure_data_dir()
    run_migrations(settings.database_url)
    typer.echo("Database is at the latest migration.")


@admin_app.command("backup")
def admin_backup(
    output: Annotated[Path, typer.Option("--output", help="New backup archive path (.tar.gz).")],
) -> None:
    """Create a consistent SQLite snapshot and data-directory backup archive."""
    settings = Settings()
    try:
        summary = create_backup(settings, output)
    except BackupError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(summary.as_dict(), indent=2))


@admin_app.command("restore")
def admin_restore(
    archive: Annotated[Path, typer.Argument(help="Backup archive to verify and restore.")],
    target_data_dir: Annotated[
        Path, typer.Option("--target-data-dir", help="New or empty directory for restored data.")
    ],
) -> None:
    """Verify and restore a backup into a new or empty data directory."""
    try:
        summary = restore_backup(archive, target_data_dir)
    except BackupError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(summary.as_dict(), indent=2))


@artifact_app.command("ingest")
def artifact_ingest(
    source_path: Annotated[Path, typer.Argument(help="Local file to copy into quarantine.")],
    source: Annotated[str, typer.Option(help="Safe source context label.")] = "local_file",
    context: Annotated[
        list[str] | None,
        typer.Option("--context", help="Context KEY=VALUE entry; repeatable."),
    ] = None,
    actor: Annotated[str, typer.Option(help="Actor recorded in audit events.")] = "local-operator",
) -> None:
    """Copy a file into quarantine, hash it, and record intake metadata."""
    context_map: dict[str, str] = {}
    for item in context or []:
        key, separator, value = item.partition("=")
        if not separator or not key.strip():
            typer.echo("Context entries must use KEY=VALUE format.", err=True)
            raise typer.Exit(code=2)
        context_map[key.strip()] = value
    settings = Settings()
    try:
        with _sentinel_services(settings) as (intake, _sentinel):
            artifact = intake.intake_file(
                source_path, source=source, context=context_map, actor=actor
            )
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(
        json.dumps(
            {
                "artifact_id": artifact.artifact_id,
                "sha256": artifact.sha256,
                "size_bytes": artifact.size_bytes,
                "original_filename": artifact.original_filename,
                "storage_namespace": artifact.storage_namespace.value,
                "storage_key": artifact.storage_key,
                "created_at": artifact.created_at.isoformat(),
                "metadata": artifact.metadata,
            },
            indent=2,
        )
    )


@artifact_app.command("list")
def artifact_list(
    limit: Annotated[int, typer.Option(help="Maximum artifacts to list.")] = 100,
    offset: Annotated[int, typer.Option(help="Number of artifacts to skip.")] = 0,
) -> None:
    """List quarantined artifacts as JSON."""
    settings = Settings()
    try:
        with _sentinel_services(settings) as (intake, _sentinel):
            artifacts = intake.list_artifacts(limit=limit, offset=offset)
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps([item.model_dump(mode="json") for item in artifacts], indent=2))


@artifact_app.command("show")
def artifact_show(
    artifact_id: Annotated[str, typer.Argument(help="Artifact ID to show.")],
) -> None:
    """Print one stored artifact record as JSON."""
    settings = Settings()
    try:
        with _sentinel_services(settings) as (intake, _sentinel):
            artifact = intake.get_artifact(artifact_id)
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(artifact.model_dump(mode="json"), indent=2))


def _sentinel_analyze_impl(
    artifact_id: str,
    report_json: Path | None,
    report_html: Path | None,
    actor: str,
) -> None:
    settings = Settings()
    try:
        with _sentinel_services(settings) as (_intake, sentinel):
            run = sentinel.run_analysis(artifact_id, actor=actor)
            report_json_text = sentinel.get_report_json(run.analysis_run_id)
            report_html_text = (
                sentinel.get_report_html(run.analysis_run_id) if report_html is not None else ""
            )
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    if report_json is not None:
        report_json.parent.mkdir(parents=True, exist_ok=True)
        report_json.write_text(report_json_text + "\n", encoding="utf-8", newline="\n")
    if report_html is not None:
        report_html.parent.mkdir(parents=True, exist_ok=True)
        report_html.write_text(report_html_text, encoding="utf-8", newline="\n")
    typer.echo(report_json_text)


@sentinel_app.command("analyze")
def sentinel_analyze(
    artifact_id: Annotated[str, typer.Argument(help="Artifact ID to analyse.")],
    report_json: Annotated[
        Path | None, typer.Option(help="Write the structured JSON report to this path.")
    ] = None,
    report_html: Annotated[
        Path | None, typer.Option(help="Write the readable HTML report to this path.")
    ] = None,
    actor: Annotated[str, typer.Option(help="Actor recorded in audit events.")] = "local-operator",
) -> None:
    """Run BioFile Sentinel synchronously and emit JSON and optional HTML reports."""
    _sentinel_analyze_impl(artifact_id, report_json, report_html, actor)


@sentinel_app.command("analyse")
def sentinel_analyse(
    artifact_id: Annotated[str, typer.Argument(help="Artifact ID to analyse.")],
    report_json: Annotated[
        Path | None, typer.Option(help="Write the structured JSON report to this path.")
    ] = None,
    report_html: Annotated[
        Path | None, typer.Option(help="Write the readable HTML report to this path.")
    ] = None,
    actor: Annotated[str, typer.Option(help="Actor recorded in audit events.")] = "local-operator",
) -> None:
    """Alias for `sentinel analyze`: run BioFile Sentinel and emit reports."""
    _sentinel_analyze_impl(artifact_id, report_json, report_html, actor)


@parser_app.command("compare")
def parser_compare(
    artifact_id: Annotated[str, typer.Argument(help="Artifact ID to analyse and compare.")],
    report_json: Annotated[
        Path | None, typer.Option(help="Write the parser comparison JSON to this path.")
    ] = None,
    actor: Annotated[str, typer.Option(help="Actor recorded in audit events.")] = "local-operator",
) -> None:
    """Run Sentinel analysis and emit its differential parser comparison JSON."""
    settings = Settings()
    try:
        with _sentinel_services(settings) as (_intake, sentinel):
            run = sentinel.run_analysis(artifact_id, actor=actor)
            report = sentinel.get_report(run.analysis_run_id)
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    if report.parser_comparison is None:
        typer.echo(
            "PARSER_COMPARISON_UNAVAILABLE: This analysis has no parser comparison evidence.",
            err=True,
        )
        raise typer.Exit(code=1)
    payload = {
        "analysis_run_id": run.analysis_run_id,
        "artifact_id": report.artifact_id,
        "artifact_sha256": report.artifact_sha256,
        "parser_comparison": report.parser_comparison.model_dump(mode="json"),
    }
    payload_text = json.dumps(payload, indent=2)
    if report_json is not None:
        report_json.parent.mkdir(parents=True, exist_ok=True)
        report_json.write_text(payload_text + "\n", encoding="utf-8", newline="\n")
    typer.echo(payload_text)


@workflow_app.command("import")
def workflow_import(
    run_directory: Annotated[
        Path, typer.Argument(help="Completed Nextflow or Snakemake run directory.")
    ],
    platform: Annotated[
        str | None,
        typer.Option("--platform", help="Explicit platform: nextflow or snakemake."),
    ] = None,
    context: Annotated[
        list[str] | None,
        typer.Option("--context", help="Import context KEY=VALUE entry; repeatable."),
    ] = None,
    actor: Annotated[str, typer.Option(help="Actor recorded in audit events.")] = "local-operator",
) -> None:
    """Import read-only workflow run metadata and emit a provenance report JSON."""
    context_map = _parse_context_entries(context)
    settings = Settings()
    try:
        with _platform_services(settings) as (workflow, _gate):
            report = workflow.import_run(
                run_directory, platform=platform, actor=actor, context=context_map
            )
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(report.model_dump(mode="json"), indent=2))


@workflow_app.command("report")
def workflow_report(workflow_run_id: str) -> None:
    """Print the stored Workflow Assurance import report as JSON."""
    settings = Settings()
    try:
        with _platform_services(settings) as (workflow, _gate):
            report = workflow.get_report(workflow_run_id)
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(report.model_dump(mode="json"), indent=2))


@workflow_app.command("provenance")
def workflow_provenance(workflow_run_id: str) -> None:
    """Print the traversable provenance graph for a workflow run as JSON."""
    settings = Settings()
    try:
        with _platform_services(settings) as (workflow, _gate):
            graph = workflow.get_provenance(workflow_run_id)
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(graph.model_dump(mode="json"), indent=2))


@workflow_app.command("trace")
def workflow_trace(
    workflow_run_id: str,
    start: Annotated[str, typer.Option("--start", help="Starting provenance node ID.")],
    target: Annotated[
        str | None, typer.Option("--target", help="Optional target provenance node ID.")
    ] = None,
) -> None:
    """Trace a provenance path or connected component as JSON."""
    settings = Settings()
    try:
        with _platform_services(settings) as (workflow, _gate):
            path = workflow.trace(workflow_run_id, start, target)
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(path.model_dump(mode="json"), indent=2))


@workflow_app.command("compare")
def workflow_compare(
    left_run_id: Annotated[str, typer.Argument(help="Left workflow run ID.")],
    right_run_id: Annotated[str, typer.Argument(help="Right workflow run ID.")],
) -> None:
    """Compare two stored workflow runs field by field as JSON."""
    settings = Settings()
    try:
        with _platform_services(settings) as (workflow, _gate):
            report = workflow.compare_runs(left_run_id, right_run_id)
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(report.model_dump(mode="json"), indent=2))


@workflow_app.command("list")
def workflow_list() -> None:
    """List imported workflow runs as JSON."""
    settings = Settings()
    try:
        with _platform_services(settings) as (workflow, _gate):
            runs = workflow.list_runs()
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps([run.model_dump(mode="json") for run in runs], indent=2))


@gate_app.command("list")
def gate_list(
    limit: Annotated[int, typer.Option(help="Maximum gate intakes to list.")] = 100,
    offset: Annotated[int, typer.Option(help="Number of gate intakes to skip.")] = 0,
) -> None:
    """List gate intakes as JSON."""
    settings = Settings()
    try:
        with _platform_services(settings) as (_workflow, gate):
            gates = gate.list_gates(limit=limit, offset=offset)
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps([item.model_dump(mode="json") for item in gates], indent=2))


@gate_app.command("policies")
def gate_policies() -> None:
    """List available versioned gate policies as JSON."""
    settings = Settings()
    try:
        with _platform_services(settings) as (_workflow, gate):
            policies = gate.list_policies()
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps([item.model_dump(mode="json") for item in policies], indent=2))


@gate_app.command("intake")
def gate_intake(
    source_path: Annotated[Path, typer.Argument(help="Local file to import into quarantine.")],
    policy: Annotated[
        str | None,
        typer.Option("--policy", "--policy-ref", help="Policy reference id@version."),
    ] = None,
    context: Annotated[
        list[str] | None,
        typer.Option("--context", help="Import context KEY=VALUE entry; repeatable."),
    ] = None,
    actor: Annotated[str, typer.Option(help="Actor recorded in audit events.")] = "local-operator",
    run_sentinel: Annotated[
        bool, typer.Option("--run-sentinel/--no-sentinel", help="Run Sentinel checks on intake.")
    ] = True,
    source: Annotated[str, typer.Option(help="Safe import source label.")] = "gate_intake",
) -> None:
    """Import a file into quarantine and create a gate intake record."""
    context_map = _parse_context_entries(context)
    settings = Settings()
    try:
        with _platform_services(settings) as (_workflow, gate):
            intake_record = gate.intake_file(
                source_path,
                policy_ref=policy,
                import_context=context_map,
                actor=actor,
                run_sentinel=run_sentinel,
                source=source,
            )
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(intake_record.model_dump(mode="json"), indent=2))


@gate_app.command("intake-artifact")
def gate_intake_artifact(
    artifact_id: str,
    policy: Annotated[
        str | None,
        typer.Option("--policy", "--policy-ref", help="Policy reference id@version."),
    ] = None,
    context: Annotated[
        list[str] | None,
        typer.Option("--context", help="Import context KEY=VALUE entry; repeatable."),
    ] = None,
    actor: Annotated[str, typer.Option(help="Actor recorded in audit events.")] = "local-operator",
    run_sentinel: Annotated[
        bool, typer.Option("--run-sentinel/--no-sentinel", help="Run Sentinel checks on intake.")
    ] = True,
) -> None:
    """Create a gate intake record for an existing quarantined artifact."""
    context_map = _parse_context_entries(context)
    settings = Settings()
    try:
        with _platform_services(settings) as (_workflow, gate):
            intake_record = gate.intake_artifact(
                artifact_id,
                policy_ref=policy,
                import_context=context_map,
                actor=actor,
                run_sentinel=run_sentinel,
            )
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(intake_record.model_dump(mode="json"), indent=2))


@gate_app.command("evaluate")
def gate_evaluate(
    gate_id: str,
    policy: Annotated[
        str | None,
        typer.Option("--policy", "--policy-ref", help="Policy reference id@version."),
    ] = None,
    actor: Annotated[str, typer.Option(help="Actor recorded in audit events.")] = "local-operator",
) -> None:
    """Evaluate a gate intake against a versioned policy."""
    settings = Settings()
    try:
        with _platform_services(settings) as (_workflow, gate):
            report = gate.evaluate(gate_id, policy_ref=policy, actor=actor)
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(report.model_dump(mode="json"), indent=2))


@gate_app.command("decide")
def gate_decide(
    gate_id: str,
    action: Annotated[str, typer.Option(help="Human decision: APPROVE or REJECT.")],
    approver: Annotated[str, typer.Option(help="Named human approver.")],
    rationale: Annotated[str | None, typer.Option(help="Decision rationale.")] = None,
    actor: Annotated[str | None, typer.Option(help="Audit actor; defaults to approver.")] = None,
) -> None:
    """Record a human APPROVE or REJECT decision bound to digest and evidence."""
    settings = Settings()
    try:
        with _platform_services(settings) as (_workflow, gate):
            report = gate.decide(
                gate_id,
                action=action,
                approver=approver,
                rationale=rationale,
                actor=actor,
            )
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(report.model_dump(mode="json"), indent=2))


@gate_app.command("approve")
def gate_approve(
    gate_id: str,
    approver: Annotated[str, typer.Option(help="Named human approver.")],
    rationale: Annotated[str | None, typer.Option(help="Decision rationale.")] = None,
    actor: Annotated[str | None, typer.Option(help="Audit actor; defaults to approver.")] = None,
) -> None:
    """Approve an evaluated gate intake when policy permits approval."""
    settings = Settings()
    try:
        with _platform_services(settings) as (_workflow, gate):
            report = gate.approve(gate_id, approver=approver, rationale=rationale, actor=actor)
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(report.model_dump(mode="json"), indent=2))


@gate_app.command("reject")
def gate_reject(
    gate_id: str,
    approver: Annotated[str, typer.Option(help="Named human approver.")],
    rationale: Annotated[str | None, typer.Option(help="Decision rationale.")] = None,
    actor: Annotated[str | None, typer.Option(help="Audit actor; defaults to approver.")] = None,
) -> None:
    """Reject an evaluated gate intake."""
    settings = Settings()
    try:
        with _platform_services(settings) as (_workflow, gate):
            report = gate.reject(gate_id, approver=approver, rationale=rationale, actor=actor)
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(report.model_dump(mode="json"), indent=2))


@gate_app.command("approval")
def gate_approval_check(gate_id: str) -> None:
    """Check approval binding; invalidate approval if the artifact or evidence changed."""
    settings = Settings()
    try:
        with _platform_services(settings) as (_workflow, gate):
            validation = gate.check_approval(gate_id, invalidate=True)
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(validation.model_dump(mode="json"), indent=2))
    if not validation.valid:
        raise typer.Exit(code=1)


@gate_app.command("export")
def gate_export(
    gate_id: str,
    destination: Annotated[str, typer.Option(help="Export destination label.")],
    purpose: Annotated[str, typer.Option(help="Export purpose.")],
    exported_by: Annotated[str, typer.Option(help="Exporting operator.")],
    context: Annotated[
        list[str] | None,
        typer.Option("--context", help="Export context KEY=VALUE entry; repeatable."),
    ] = None,
) -> None:
    """Create a portable signed export bundle and record exactly what leaves."""
    context_map = _parse_context_entries(context)
    settings = Settings()
    try:
        with _platform_services(settings) as (_workflow, gate):
            record = gate.export_artifact(
                gate_id,
                destination=destination,
                purpose=purpose,
                exported_by=exported_by,
                export_context=context_map,
            )
            bundle_directory = gate.get_export_directory(record.export_id)
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    payload = record.model_dump(mode="json")
    payload["bundle_directory"] = str(bundle_directory)
    typer.echo(json.dumps(payload, indent=2))


@gate_app.command("exports")
def gate_exports(gate_id: str) -> None:
    """List export records for a gate intake as JSON."""
    settings = Settings()
    try:
        with _platform_services(settings) as (_workflow, gate):
            records = gate.list_exports(gate_id)
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps([record.model_dump(mode="json") for record in records], indent=2))


@gate_app.command("show")
def gate_show(gate_id: str) -> None:
    """Print gate intake state, decisions, and exports as JSON."""
    settings = Settings()
    try:
        with _platform_services(settings) as (_workflow, gate):
            gate_record = gate.get_gate(gate_id)
            approvals = gate.list_approvals(gate_id)
            exports = gate.list_exports(gate_id)
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(
        json.dumps(
            {
                "gate": gate_record.model_dump(mode="json"),
                "approvals": [item.model_dump(mode="json") for item in approvals],
                "exports": [item.model_dump(mode="json") for item in exports],
            },
            indent=2,
        )
    )


@gate_app.command("manifest")
def gate_manifest(export_id: str) -> None:
    """Print the portable manifest from an export bundle as JSON."""
    settings = Settings()
    try:
        with _platform_services(settings) as (_workflow, gate):
            directory = gate.get_export_directory(export_id)
            manifest_text = (directory / "manifest.json").read_text(encoding="utf-8")
            manifest = json.loads(manifest_text)
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    except (OSError, json.JSONDecodeError) as exc:
        typer.echo("EXPORT_MANIFEST_UNREADABLE: Manifest is missing or invalid.", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(manifest, indent=2))


@gate_app.command("verify")
def gate_verify(
    bundle_directory: Annotated[Path, typer.Argument(help="Exported bundle directory.")],
    trust: Annotated[
        list[str] | None,
        typer.Option("--trust", help="Local trust root certificate path; repeatable."),
    ] = None,
) -> None:
    """Offline verification of an export bundle. Does not use the database or network."""
    settings = Settings()
    trust_paths = [Path(item) for item in trust] if trust else None
    report = verify_export_bundle(
        bundle_directory,
        trust_paths=trust_paths,
        trust_dir=settings.effective_gate_trust_dir,
        openssl_executable=settings.gate_signing_executable,
        timeout_seconds=settings.gate_crypto_timeout_seconds,
    )
    typer.echo(json.dumps(report.model_dump(mode="json"), indent=2))
    if not report.valid:
        raise typer.Exit(code=1)


@chaos_app.command("scenarios")
def chaos_scenarios() -> None:
    """List versioned built-in Chaos Lab scenario plugins as JSON."""
    settings = Settings()
    try:
        with _chaos_services(settings) as (chaos, _labrange):
            scenarios = chaos.list_scenarios()
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps([item.model_dump(mode="json") for item in scenarios], indent=2))


@chaos_app.command("run")
def chaos_run(
    scenario_id: Annotated[str, typer.Argument(help="Versioned scenario ID to run.")],
    seed: Annotated[
        int | None, typer.Option(help="Deterministic non-negative seed; defaults to config.")
    ] = None,
    target_id: Annotated[
        str, typer.Option(help="Explicit synthetic target ID (only labrange-python-demo).")
    ] = "labrange-python-demo",
    report_json: Annotated[
        Path | None, typer.Option(help="Write the full experiment report JSON to this path.")
    ] = None,
    actor: Annotated[str, typer.Option(help="Actor recorded in audit events.")] = "local-operator",
) -> None:
    """Run one deterministic synthetic Chaos Lab experiment and emit its report."""
    settings = Settings()
    try:
        request = ExperimentRequest(
            scenario_id=scenario_id,
            seed=settings.chaos_default_seed if seed is None else seed,
            target_id=target_id,
            mode="synthetic",
            actor=actor,
        )
    except ValueError as exc:
        typer.echo(
            "CHAOS_INVALID_REQUEST: Check the scenario ID, seed, and synthetic target.", err=True
        )
        raise typer.Exit(code=2) from exc
    try:
        with _chaos_services(settings) as (chaos, _labrange):
            report = chaos.run_experiment(
                request.scenario_id,
                seed=request.seed,
                target_id=request.target_id,
                mode=request.mode,
                actor=request.actor,
            )
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    report_text = json.dumps(report.model_dump(mode="json"), indent=2)
    if report_json is not None:
        report_json.parent.mkdir(parents=True, exist_ok=True)
        report_json.write_text(report_text + "\n", encoding="utf-8", newline="\n")
    typer.echo(report_text)
    if report.result_state.value != "PASS":
        raise typer.Exit(code=1)


@chaos_app.command("list")
def chaos_list(
    limit: Annotated[int, typer.Option(help="Maximum experiments to list.")] = 100,
) -> None:
    """List stored Chaos Lab experiments as JSON."""
    settings = Settings()
    try:
        with _chaos_services(settings) as (chaos, _labrange):
            experiments = chaos.list_experiments(limit=limit)
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps([item.model_dump(mode="json") for item in experiments], indent=2))


@chaos_app.command("show")
def chaos_show(experiment_id: str) -> None:
    """Print one stored Chaos Lab experiment record as JSON."""
    settings = Settings()
    try:
        with _chaos_services(settings) as (chaos, _labrange):
            experiment = chaos.get_experiment(experiment_id)
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(experiment.model_dump(mode="json"), indent=2))


@chaos_app.command("report")
def chaos_report(experiment_id: str) -> None:
    """Print the full stored Chaos Lab experiment report as JSON."""
    settings = Settings()
    try:
        with _chaos_services(settings) as (chaos, _labrange):
            report = chaos.get_report(experiment_id)
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(report.model_dump(mode="json"), indent=2))


@chaos_app.command("kill-switch")
def chaos_kill_switch(
    reason: Annotated[
        str, typer.Option(help="Reason recorded in the kill switch state and audit trail.")
    ] = "Operator activated the Chaos Lab kill switch.",
    actor: Annotated[str, typer.Option(help="Actor recorded in audit events.")] = "local-operator",
) -> None:
    """Activate the fail-closed Chaos Lab kill switch and cancel active synthetic runs."""
    settings = Settings()
    try:
        with _chaos_services(settings) as (chaos, _labrange):
            state = chaos.activate_kill_switch(reason, actor=actor)
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(state.model_dump(mode="json"), indent=2))


@chaos_app.command("kill-switch-reset")
def chaos_kill_switch_reset(
    actor: Annotated[str, typer.Option(help="Actor recorded in audit events.")] = "local-operator",
) -> None:
    """Reset the Chaos Lab kill switch after operator review."""
    settings = Settings()
    try:
        with _chaos_services(settings) as (chaos, _labrange):
            state = chaos.reset_kill_switch(actor=actor)
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(state.model_dump(mode="json"), indent=2))


@labrange_app.command("catalogue")
def labrange_catalogue() -> None:
    """Print the verified-shape LabRange synthetic fixture catalogue as JSON."""
    settings = Settings()
    try:
        catalogue = LabRangeService(settings.labrange_fixture_dir).get_catalogue()
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(catalogue.model_dump(mode="json"), indent=2))


@labrange_app.command("verify")
def labrange_verify() -> None:
    """Verify LabRange fixture digests, sizes, safety, and manifest coverage."""
    settings = Settings()
    try:
        report = LabRangeService(settings.labrange_fixture_dir).verify()
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(report.model_dump(mode="json"), indent=2))
    if not report.valid:
        raise typer.Exit(code=1)


@labrange_app.command("generate")
def labrange_generate(
    output: Annotated[
        Path | None,
        typer.Option(help="Output directory; defaults to tests/fixtures/labrange."),
    ] = None,
) -> None:
    """Regenerate the deterministic synthetic LabRange catalogue with fixed seed 20261220."""
    target = output if output is not None else default_labrange_root()
    try:
        catalogue = generate_labrange_fixtures(target)
        report = LabRangeService(target).verify()
    except (BioSecLabError, OSError, RuntimeError, ValueError) as exc:
        typer.echo(f"LABRANGE_GENERATION_FAILED: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(
        json.dumps(
            {
                "synthetic": True,
                "catalogue_id": catalogue.catalogue_id,
                "version": catalogue.version,
                "seed": catalogue.seed,
                "fixture_count": len(catalogue.fixtures),
                "verified": report.valid,
                "errors": report.errors,
            },
            indent=2,
        )
    )
    if not report.valid:
        raise typer.Exit(code=1)


def _parse_report_standards(values: list[str] | None) -> list[str]:
    allowed = set(STANDARD_KEYS)
    result: list[str] = []
    for value in values or []:
        for token in value.split(","):
            normalized = token.strip().lower()
            if not normalized:
                continue
            if normalized not in allowed:
                typer.echo(
                    "STANDARD_INVALID: Use cyclonedx, spdx, in-toto, ro-crate, or sarif.",
                    err=True,
                )
                raise typer.Exit(code=2)
            if normalized not in result:
                result.append(normalized)
    return result


@report_app.command("export")
def report_export(
    kind: Annotated[
        str,
        typer.Option(help="Report kind: sentinel, parser_comparison, workflow, chaos, or gate."),
    ],
    report_id: Annotated[str, typer.Option("--id", help="Stored report or run ID.")],
    output: Annotated[Path, typer.Option(help="Output report file path.")],
    report_format: Annotated[
        str, typer.Option("--format", help="Output format: json (envelope) or html.")
    ] = "json",
) -> None:
    """Export a consistent JSON report envelope or readable HTML report."""
    normalized_kind = kind.strip().lower()
    normalized_format = report_format.strip().lower()
    if normalized_kind not in REPORT_KINDS:
        typer.echo(
            "REPORT_KIND_INVALID: Use sentinel, parser_comparison, workflow, chaos, or gate.",
            err=True,
        )
        raise typer.Exit(code=2)
    if normalized_format not in {"json", "html"}:
        typer.echo("REPORT_FORMAT_INVALID: Use json or html.", err=True)
        raise typer.Exit(code=2)
    settings = Settings()
    try:
        with _reporting_services(settings) as reporting:
            report_text = reporting.export_report_text(
                normalized_kind, report_id, normalized_format
            )
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(report_text, encoding="utf-8", newline="\n")
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    except OSError as exc:
        typer.echo(f"REPORT_EXPORT_FAILED: {type(exc).__name__}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(
        json.dumps(
            {
                "kind": normalized_kind,
                "id": report_id,
                "format": normalized_format,
                "output": str(output),
                "written": True,
            },
            indent=2,
        )
    )


@report_app.command("bundle")
def report_bundle(
    kind: Annotated[
        str,
        typer.Option(help="Report kind: sentinel, parser_comparison, workflow, chaos, or gate."),
    ],
    report_id: Annotated[str, typer.Option("--id", help="Stored report or run ID.")],
    output: Annotated[Path, typer.Option(help="New or empty output directory.")],
    include_html: Annotated[
        bool, typer.Option("--html/--no-html", help="Include readable HTML report.")
    ] = True,
    include_artifact: Annotated[
        bool,
        typer.Option(
            "--include-artifact/--no-include-artifact",
            help="Include original artifact bytes only when explicitly selected.",
        ),
    ] = False,
    standards: Annotated[
        list[str] | None,
        typer.Option(
            "--standard",
            help=(
                "Additional standard file: cyclonedx, spdx, in-toto, ro-crate, or sarif; "
                "repeatable."
            ),
        ),
    ] = None,
    sign: Annotated[
        bool,
        typer.Option(
            "--sign/--no-sign", help="Sign manifest and attestation with configured CMS signer."
        ),
    ] = False,
) -> None:
    """Create a portable evidence bundle with digest-checked files."""
    normalized_kind = kind.strip().lower()
    if normalized_kind not in REPORT_KINDS:
        typer.echo(
            "REPORT_KIND_INVALID: Use sentinel, parser_comparison, workflow, chaos, or gate.",
            err=True,
        )
        raise typer.Exit(code=2)
    selected_standards = _parse_report_standards(standards)
    settings = Settings()
    request = BundleRequest.model_validate(
        {
            "report_kind": normalized_kind,
            "report_id": report_id,
            "include_html": include_html,
            "include_artifact": include_artifact,
            "standards": selected_standards,
            "sign": sign,
        }
    )
    try:
        with _reporting_services(settings) as reporting:
            result = reporting.export_bundle(request, output_directory=output)
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(result.model_dump(mode="json"), indent=2))


@report_app.command("adapt")
def report_adapt(
    kind: Annotated[
        str,
        typer.Option(help="Report kind: sentinel, parser_comparison, workflow, chaos, or gate."),
    ],
    report_id: Annotated[str, typer.Option("--id", help="Stored report or run ID.")],
    standard: Annotated[
        str,
        typer.Option(help="Standard: cyclonedx, spdx, in-toto, ro-crate, or sarif."),
    ],
    output: Annotated[Path, typer.Option(help="Output JSON file path.")],
) -> None:
    """Export one report in an external standard format where semantics fit."""
    normalized_kind = kind.strip().lower()
    normalized_standard = standard.strip().lower()
    if normalized_kind not in REPORT_KINDS:
        typer.echo(
            "REPORT_KIND_INVALID: Use sentinel, parser_comparison, workflow, chaos, or gate.",
            err=True,
        )
        raise typer.Exit(code=2)
    if normalized_standard not in STANDARD_KEYS:
        typer.echo("STANDARD_INVALID: Use cyclonedx, spdx, in-toto, ro-crate, or sarif.", err=True)
        raise typer.Exit(code=2)
    settings = Settings()
    try:
        with _reporting_services(settings) as reporting:
            artifact = reporting.adapt(normalized_kind, report_id, normalized_standard)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(artifact.to_json_bytes())
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    except OSError as exc:
        typer.echo(f"REPORT_EXPORT_FAILED: {type(exc).__name__}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(
        json.dumps(
            {
                "kind": normalized_kind,
                "id": report_id,
                "standard": artifact.standard,
                "bundle_path": artifact.path,
                "semantics_note": artifact.semantics_note,
                "output": str(output),
                "written": True,
            },
            indent=2,
        )
    )


@report_app.command("schemas")
def report_schemas(
    output_dir: Annotated[
        Path, typer.Option(help="Directory where the v1 schema folder is written.")
    ] = Path("schemas"),
) -> None:
    """Write versioned JSON Schema files for reports, bundles, and verification."""
    written = write_report_schemas(output_dir)
    typer.echo(
        json.dumps(
            {
                "schema_version": "v1",
                "output_dir": str(output_dir / "v1"),
                "files": [path.name for path in sorted(written)],
            },
            indent=2,
        )
    )


@report_app.command("verify-bundle")
def report_verify_bundle(
    bundle_directory: Annotated[Path, typer.Argument(help="Evidence bundle directory.")],
    trust: Annotated[
        list[str] | None,
        typer.Option("--trust", help="Local PEM trust root certificate path; repeatable."),
    ] = None,
    trust_dir: Annotated[
        Path | None,
        typer.Option("--trust-dir", help="Directory of PEM trust root certificates."),
    ] = None,
) -> None:
    """Verify an evidence bundle offline. Does not use the database or network."""
    settings = Settings()
    trust_paths = [Path(item) for item in trust] if trust else None
    report = verify_evidence_bundle(
        bundle_directory,
        trust_paths=trust_paths,
        trust_dir=trust_dir if trust_dir is not None else settings.effective_gate_trust_dir,
        openssl_executable=settings.gate_signing_executable,
        timeout_seconds=settings.gate_crypto_timeout_seconds,
    )
    typer.echo(json.dumps(report.model_dump(mode="json"), indent=2))
    if not report.valid:
        raise typer.Exit(code=1)


@app.command("demo")
def demo(
    output_dir: Annotated[
        Path, typer.Option(help="Directory for synthetic demo data and demo_report.json.")
    ] = Path("./data/demo-run"),
    actor: Annotated[str, typer.Option(help="Actor recorded in audit events.")] = "local-demo",
) -> None:
    """Run the offline synthetic demo: intake, Sentinel, workflow evidence, Chaos, Gate policy."""
    settings = Settings()
    try:
        report = run_demo(output_dir, base_settings=settings, actor=actor)
    except BioSecLabError as exc:
        typer.echo(f"{exc.code}: {exc.message}", err=True)
        raise typer.Exit(code=1) from exc
    report_path = (output_dir.expanduser().resolve() / report.report_file).as_posix()
    typer.echo(
        json.dumps(
            {
                "synthetic": True,
                "notice": report.notice,
                "report_path": report_path,
                "artifact_id": report.artifact.artifact_id,
                "artifact_sha256": report.artifact.sha256,
                "sentinel_result_state": report.sentinel_report.result_state.value,
                "workflow_run_id": report.workflow_run_id,
                "workflow_result_state": report.workflow_result_state.value,
                "chaos_experiment_id": report.chaos_report.experiment.experiment_id,
                "chaos_result_state": report.chaos_report.result_state.value,
                "gate_intake_id": report.gate_intake_id,
                "gate_outcome": report.gate_outcome.value,
            },
            indent=2,
        )
    )


def main() -> None:
    app()


if __name__ == "__main__":
    main()

# Development

This guide covers local development checks, the frontend dev server, and the repository layout. Installation steps are in [Installation](installation.md); module guides are listed in the [Documentation index](README.md).

## Development setup

```bash
uv sync --frozen
cd frontend
bun install --frozen-lockfile
cd ..
```

Start the backend and workbench with `uv run bioseclab launch`, or run the Vite dev server in a second terminal:

```bash
cd frontend
bun run dev
# http://127.0.0.1:5173
```

The Vite dev server proxies `/api` to `http://127.0.0.1:8000`.

## Checks and tests

Backend:

```bash
uv run ruff check backend tests migrations scripts
uv run ruff format --check backend tests migrations scripts
uv run mypy
uv run pytest
```

Frontend:

```bash
cd frontend
bun run lint
bun run typecheck
bun run format:check
bun run test
bun run build
```

## Project structure

```text
backend/src/bioseclab/
  api/           FastAPI app, schemas, health and system routes
  core/          job manager, audit service, redaction
  domain/        shared contracts and enums
  execution/     execution contracts, local and Podman backends
  persistence/   SQLAlchemy models, repositories, migrations helper
  plugins/       plugin registry and manifest discovery
  modules/sentinel/           artifact intake, parsing, archive inspection, comparison
  modules/workflow_assurance/ read-only workflow import and provenance graph
  modules/gate/               quarantine, policies, signing, export and verify
  modules/chaos_lab/          fault scenarios, kill switch, run comparison
  modules/labrange/           synthetic fixture catalogue and generator
  modules/reporting/          report envelopes, bundles, verifier, standards adapters
  desktop.py     desktop window selection and local launch helpers
  doctor.py      read-only local preflight checks (bioseclab doctor)
  file_dialog.py native file and folder picker dialogs
  cli.py         Typer CLI
packaging/       Windows, macOS, and Linux packaging sources and build scripts
examples/        synthetic pipelines, workflows, reports, and validator
schemas/v1/      versioned JSON Schemas
frontend/        React + TypeScript + Vite workbench
migrations/      Alembic environment and versions
tests/           pytest test suite and synthetic fixtures
docs/            architecture, ADRs, threat model, module notes
```

See the [Architecture overview](architecture/overview.md), [Scope](scope.md), and [ADRs](adr/README.md) for design details. For release builds and packaging checks, see [Packaging and local operations](packaging.md) and the [Release checklist](release-checklist.md).

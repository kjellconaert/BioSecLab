# ADR 0002: Backend and frontend stack

- **Status:** Accepted (design baseline)
- **Date:** 2026-12-19

## Context

BioSecLab needs strong scientific file and process integration, typed contracts, a maintainable local web interface, and a CLI that shares backend logic. the project uses Python, FastAPI, Pydantic, SQLAlchemy 2, Alembic, Typer, and React + TypeScript + Vite.

## Decision

1. **Backend:** Python with FastAPI and Pydantic for API and contracts; SQLAlchemy 2 and Alembic for persistence; Typer for the CLI. All business logic lives in the service and domain layer. The API and CLI are thin clients of that layer.
2. **Contracts:** Pydantic models for transport and boundary validation. Domain contracts are separate from transport and persistence models where that improves stability.
3. **Frontend:** React + TypeScript + Vite with strict TypeScript settings. The frontend is an API client only and never invokes parsers or OS tools directly.
4. **Python version:** pinned in project metadata to a supported range that the chosen dependency versions and CI actually test (Python 3.13 for v0.1).
5. **Dependency tools:** use `uv` for backend dependency resolution and lockfiles, and Bun for the frontend package manager and script runner. Use one package manager per side and document it.
6. **Quality tools:** pytest, Ruff, and mypy or pyright for Python; linting, type checking, formatting, and unit tests for the frontend. CI must install from lockfiles and build both sides.
7. **Reports:** JSON is the source of truth; HTML is a readable derived output. No PDF-only requirements.

## Consequences

- One language for backend logic and scientific adapters reduces integration friction.
- Strict typing and validation add some boilerplate but make boundaries and evidence contracts more stable.
- The frontend build adds a second toolchain to install and maintain. It must stay a pure client of the API.

## Alternatives considered

- **Rust or Go backend:** rejected for v0.1. Python fits the scientific ecosystem; Rust is deferred to a measured hot path (ADR 0009).
- **Server-rendered templates only:** rejected because BioSecLab needs a React + TypeScript UI with rich evidence views.
- **Duplicated CLI logic:** rejected because the CLI must reuse the same services as the API.
- **Multiple JavaScript package managers:** rejected to keep builds reproducible.

## Review triggers

- Dependency support or security issues force a major framework change.
- Frontend or CLI needs logic that cannot live in the shared service layer.
- A measured performance problem justifies a lower-level component (see ADR 0009).

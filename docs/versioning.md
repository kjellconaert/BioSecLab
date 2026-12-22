# Versioning Policy

BioSecLab follows semantic versioning intent for the product while using
PEP 440 versions for the Python package and release tags.

## Product and package version

- Python package version (`pyproject.toml`, `bioseclab.__version__`, `uv.lock`)
  follows PEP 440: `MAJOR.MINOR.PATCH` with pre-release suffixes such as
  `0.1.0rc1`. The frontend `package.json` uses the equivalent npm pre-release
  form: `0.1.0-rc.1`.
- Release tags use `v` plus the Python version: `v0.1.0rc1`, later `v0.1.0`.
- Release candidates are feature-frozen for the target version: only release
  blocking security, packaging, or documentation fixes are accepted until the
  final tag.
- Before 1.0, minor versions may change internal Python APIs with a changelog
  note. Breaking changes to persisted data still require a database migration
  and a documented upgrade path; breaking changes to versioned external
  contracts follow the rules below.
- Patch releases fix defects or security issues without changing public
  contracts. Security fixes are recorded in `CHANGELOG.md`.
- Every release updates `CHANGELOG.md`, `THIRD_PARTY_NOTICES.md`, the SBOM in
  `release/sbom/`, and the release checklist. Run
  `uv run python scripts/generate_sbom.py --check` before tagging.

## Independently versioned contracts

These contracts do not change silently with the product version:

| Contract | Current version | Rule |
|---|---|---|
| HTTP API | `/api/v1` (`bioseclab.API_VERSION`) | New optional fields and routes are additive within v1. Removing/renaming fields, changing validation semantics incompatibly, or changing defaults of required behaviour requires `/api/v2`. The server binds loopback only in v0.1. |
| Database schema | Alembic revisions `0001_initial_schema`, `0002_finding_category`, `0003_gate_tables` | Never edit a released migration; add a new revision. Forward-only in v0.1; rollback is restore from backup. |
| Report envelope and JSON Schemas | `schemas/v1/`, `schema_version` `"1.0"` | v1 schemas forbid unknown properties. Breaking changes require a new schema version; templates carry `template_version` and changes require a new template version. |
| Evidence bundle manifest | `schema_version` `"1.0"`, bundle format `bioseclab-evidence-bundle` | Verifier accepts the declared v1 format; structural or digest-rule changes require a new bundle schema version. |
| Gate export bundle | Six-file layout documented in `docs/gate.md` and manifest schema version | Changing bundle layout or manifest semantics requires explicit versioning and verifier support for both formats. |
| Gate policy schema | `policy_schema_version` `"1.0"` | Policy identity is `policy_id@version`. Changing a policy file without changing its version changes its fingerprint and invalidates approvals for that version. |
| Plugin manifest | `schema_version` `"1.0"` / manifest contract in `docs/plugins/README.md` | Local manifests cannot claim built-in trust or expand permissions silently. Incompatible manifest changes require a new schema version. |
| Evidence/report module schemas | Shared `domain.SCHEMA_VERSION` (`"1.0"`) and module report schema versions | Additive optional fields are allowed when schema files are updated; breaking changes bump the relevant schema version. |
| Standards projections | in-toto Statement v1; CycloneDX 1.5; SPDX 2.3; RO-Crate 1.1 subset; SARIF 2.1.0 | Scoped, lossy projections; semantics notes are recorded in manifests. Upgrading the external standard version is a documented release change. |
| Chaos experiment scenarios | Built-in scenario IDs with scenario schema version; LabRange catalogue `labrange-synthetic-v1@1.0.0` | Scenario mutation/seed semantics are deterministic and versioned; behaviour changes require a new scenario version. |
| Backup archive | Format `bioseclab-backup`, `schema_version` `"1.0"` | Restore rejects unknown formats/versions. Incompatible archive changes require a new schema version and conversion path. |

## Deprecation and compatibility

- Deprecations are announced in `CHANGELOG.md` and in API/module docs. A
  deprecated contract is kept for at least one minor release before removal;
  security issues may require faster action and are documented explicitly.
- API clients should ignore unknown additive fields and must not rely on
  ordering not guaranteed by the docs.
- Stored evidence is not rewritten when report templates change. Re-exported
  reports may differ from older exports when template or redaction policy
  versions change; exported bundles remain verifiable offline against their own
  digests and trust roots.
- Database compatibility is checked by tests comparing migrations with
  SQLAlchemy metadata. CI applies migrations from an empty database on every
  change.
- Live data compatibility with PostgreSQL is a design goal, not a supported
  v0.1 deployment contract.

## Release process summary

1. Update versions in `pyproject.toml`, `backend/src/bioseclab/__init__.py`,
   `uv.lock`, and `frontend/package.json` (plus docs where stated).
2. Update `CHANGELOG.md`, `docs/limitations.md`, and the threat model where
   behaviour or controls changed.
3. Regenerate SBOM and notices; verify `scripts/generate_sbom.py --check`.
4. Run backend and frontend checks, the full test suite including end-to-end
   tests, example validation, `uv build`, and the clean-install/backup/restore
   rehearsal described in `docs/packaging.md`.
5. Tag `v<version>` and archive the wheel, sdist, SBOM, notices, and changelog. Never move or re-point a published tag; publish a new pre-release
   or patch version instead.

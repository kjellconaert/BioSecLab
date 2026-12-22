# ADR 0008: API and schema versioning

- **Status:** Accepted (design baseline)
- **Date:** 2026-12-19

## Context

The frontend, CLI, external clients, stored evidence, plugins, and reports all depend on BioSecLab's contracts. Evidence must remain readable and verifiable after software upgrades. Breaking changes without version rules would invalidate stored approvals, manifests, and reports. Stable, versioned API, database, plugin, and evidence schemas are required.

## Decision

1. **HTTP API:** version paths under `/api/v1`. FastAPI publishes the OpenAPI document. Breaking changes require `/api/v2` or an explicitly documented compatibility window. Additive fields within v1 are allowed when clients can safely ignore them.
2. **Transport vs domain:** keep Pydantic request/response models separate from domain contracts and persistence models where useful. Map explicitly at boundaries. Requests reject unknown fields; stored evidence readers tolerate unknown fields where the version contract allows, so newer writers do not break older readers on additive changes.
3. **Schema versions:** domain records that persist as evidence, plugin manifests and outputs, report JSON, export manifests, and API error payloads carry an explicit schema version identifier. Versions use a consistent format such as `1.0` with documented compatibility rules.
4. **Result states:** `PASS`, `WARNING`, `FAIL`, `ERROR`, `NOT_RUN`, and `NEEDS_REVIEW` are part of the evidence contract. New states require a schema version change and reader updates.
5. **Finding codes:** stable, documented codes with severity, status, message, artifact digest, evidence references, confidence or limitations. Code meanings do not silently change.
6. **Database:** Alembic migrations version the schema. Migrations are forward-only and tested from an empty database and from the previous release schema. Application code does not depend on database-specific behavior.
7. **Plugins:** the plugin contract has its own version. A plugin declares which contract version and output schema version it implements.
8. **Reports and bundles:** JSON is the source of truth. Every report and manifest names artifact digests, tool/plugin versions, configuration or policy versions, timestamps, result states, evidence references, and limitations. Bundle formats carry a bundle and schema version. Standards adapters (SARIF, CycloneDX/SPDX, in-toto, RO-Crate) map from internal schemas; they do not replace internal evidence records.
9. **CLI and UI** use the same service and API contracts as external clients. CI includes schema compatibility tests and checks that generated OpenAPI matches.
10. The v0.1 release freezes contract versions and records them in release notes.

## Consequences

- Clear evolution rules and stable evidence.
- Some duplication between API, domain, and persistence models, with explicit mapping code.
- Additional test maintenance for compatibility and schema snapshots.
- Older clients may need upgrades for breaking changes at `/api/v2`.

## Alternatives considered

- **Unversioned API:** rejected because breaking changes would silently break clients and stored evidence consumers.
- **Header-only versioning:** rejected because it is less visible in logs, docs, and manual CLI calls.
- **GraphQL:** rejected for v0.1. The typed REST/OpenAPI approach fits local tooling.
- **Replacing internal schemas with external standards:** rejected. Standards fit specific purposes only.

## Review triggers

- A breaking change to an existing v1 endpoint or evidence schema.
- External clients require long-term compatibility guarantees.
- A new evidence type or result state is proposed.
- A standards adapter needs fields the internal schema cannot represent clearly.

# ADR 0010: Unified reporting envelopes, portable evidence bundles, and standards adapters

- **Status:** Accepted
- **Date:** 2026-12-21

## Context

Earlier modules produced module-specific reports and two export paths: Sentinel JSON/HTML reports and Gate signed export bundles. BioSecLab needs one consistent reporting and evidence-export layer across Sentinel, parser comparison, Workflow Assurance, Chaos Lab, and Gate. JSON must stay the source of truth, with readable HTML, versioned schemas, deterministic reports, configurable redaction, portable bundles that verify every file digest offline, and external-standard projections only where semantics fit.

Constraints:

- The backend stays a modular monolith with no new runtime dependencies for schema validation or bundle writing.
- Existing Gate signing (`GateCrypto` with OpenSSL CMS) and offline verification must remain compatible.
- Existing module report contracts and tests must keep working; stored data does not need to move.
- Research data stays local; reports, manifests, and standard files must not leak secrets, sample identifiers, sensitive metadata, host paths, or environment values.

## Decision

1. **One reporting package.** Add `bioseclab.modules.reporting` with `ReportingService`, Pydantic contracts (`ReportEnvelope`, `ReportMetadata`, `EvidenceBundleManifest`, verification report), HTML renderer, standards adapters, schema generator, and bundle writer/verifier.
2. **Envelope wraps the module payload.** `ReportEnvelope` stores schema/envelope type, report kind and ID, template version, redacted metadata (artifact digests, artifact refs, tool/plugin versions, configuration/policy versions, timestamps, result state, evidence references, limitations, redaction policy summary, safety notice), canonical `payload_digest`, and the redacted module payload. Stored module reports stay the source contracts.
3. **JSON is canonical; HTML is derived.** JSON is sorted-key, two-space indented, trailing newline. HTML is a pure deterministic rendering of the redacted envelope with escaped values and a strict CSP meta tag; API HTML responses add CSP and nosniff headers. HTML now supports all five report kinds instead of Sentinel only.
4. **Versioned schemas committed in the repository.** `schemas/v1/*.json` are generated from the Pydantic contracts and checked in tests for drift. Breaking changes require a new schema version; templates are separately versioned (`template_version = 1.0`).
5. **Portable evidence bundles with manifest-last staging.** A bundle contains `manifest.json`, report JSON, optional HTML, evidence index, mandatory in-toto attestation, optional standards files, optional explicitly selected original artifacts, and optional CMS signatures. Files are written to a temporary staging directory, verified, and published; `manifest.json` is written last. Duplicate digests share one artifact file. Original bytes are included only on explicit request.
6. **Offline verifier with explicit signature states.** `verify_evidence_bundle` checks structure, safe paths, symlinks, unlisted/missing files, sizes, every listed digest, report digests/payload digest/metadata completeness, evidence index, artifact consistency, standards digests, and attestation subjects. Signatures use the existing OpenSSL CMS detached PEM scheme over manifest and attestation bytes, verified against local PEM trust roots only. Status is `NOT_SIGNED`, `VALID`, `INVALID`, or `UNVERIFIED_NO_TRUST`; `valid` requires integrity and a valid or absent signature. The bundle's own certificate is never trusted implicitly.
7. **Standards as scoped projections.** in-toto Statement v1 for all report kinds; CycloneDX 1.5, SPDX 2.3, and RO-Crate 1.1 subset for workflow reports only; SARIF 2.1.0 for Sentinel and Gate findings only. Unsupported combinations raise `STANDARD_UNSUPPORTED` instead of silently omitting output. Each projection carries a semantics note in the manifest and CLI output.
8. **Configurable redaction at reporting boundaries.** Extend `SecretRedactor` with a `RedactionPolicy` (sample IDs, sensitive metadata keys, host paths, environment values) and custom regex lines. Default `SecretRedactor()` stays secrets-only for earlier call sites; reporting, API, CLI, workflow/Gate service wiring use `build_redactor(settings)`. Redaction applies to payloads, metadata, HTML, manifests, evidence index, and generated standards; original artifact bytes are explicitly excluded and labelled.
9. **Stored-evidence determinism.** Report timestamps come from stored records, not the wall clock. Bundle ID/created_at and randomized signatures are operation metadata and may differ between exports.
10. **Examples and external parser demonstration.** Commit stdlib-validated examples under `examples/reports/` and a validator script that runs with `python -I` without importing BioSecLab.

## Consequences

- API, CLI, and stored-report consumers get the same envelope and HTML for all modules, with traceable metadata and limitations.
- Existing Gate export bundles and signing stay unchanged for Gate's own export flow; the unified bundle adds its own verifier and signature files. `resolve_trust_root_paths` is exposed, and `_trust_roots` now still uses explicit trust paths when the configured trust directory does not exist.
- No database migration is required; reports are built from existing stored records and evidence.
- Tests must cover every report kind, determinism, bundle tampering, signing/trust states, standards scope, redaction across artifacts, schemas/examples, API, and CLI.
- Additional dependencies are avoided; JSON Schema validation for examples uses a small standard-library subset validator. If third-party schema validation is needed later, it can be added without changing the schemas.

## Alternatives considered

- **Store generated report snapshots in the database.** Rejected for now: duplication, staleness against evidence, and migration cost. Reports are rebuilt deterministically from stored evidence; bundles are portable snapshots.
- **Make HTML or PDF the primary report.** Rejected: JSON must remain the source of truth; PDF is not needed and would add heavy dependencies.
- **Use one external standard (for example RO-Crate or in-toto) as the internal report format.** Rejected: none fits every module, and external schemas do not carry BioSecLab metadata/limitations cleanly. Internal versioned schemas with scoped projections are simpler and honest.
- **Trust the signer certificate inside the bundle.** Rejected: that only proves internal consistency. Trust must come from local roots supplied by the verifier.
- **Sign each file separately.** Rejected: signing the manifest covers every listed file digest, and the attestation is signed separately. Signatures are excluded from the file list to avoid recursion.
- **Merge unified bundles into Gate's existing export archive format.** Rejected: Gate's six-file signed export is an established compatibility contract; unified bundles serve reporting across all modules.

## Review triggers

- A module needs a report kind outside the five current kinds or a template change that is not backward readable.
- External consumers require strict certified CycloneDX/SPDX/RO-Crate profiles or SARIF rule taxonomies beyond the current mappings.
- A standards-compliant schema validator or signature type beyond OpenSSL CMS (for example Sigstore, detached GPG, or X.509 timestamping) becomes a requirement.
- Bundle sizes or artifact inclusion policy require deduplicated archives or streaming for multi-gigabyte artifacts.
- Multi-user audit requirements make report snapshots or signed database exports necessary.

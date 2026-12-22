# Reporting and Evidence Export

- **Date:** 2026-12-21
- **Related documents:** [architecture overview](architecture/overview.md), [ADR 0010](adr/0010-reporting-and-evidence-export.md), [limitations](limitations.md), [threat model](security/threat-model.md)

BioSecLab has one reporting layer for BioFile Sentinel, parser comparison, Workflow Assurance, Pipeline Chaos Lab, and Airgap Scientific Gate. JSON report envelopes are the source of truth. HTML is a readable view of the same envelope. Evidence bundles carry the report, selected standards files, and evidence references in one portable directory with a versioned manifest.

A report states what was checked, on which artifact digests, with which tool/plugin versions, configuration and policy versions, timestamps, result state, evidence references, and limitations. Passing checks or a valid signature do not prove that content is benign, scientifically correct, or compliant.

## Report envelope

`GET /api/v1/reports/{kind}/{report_id}` and `bioseclab report export` return a `ReportEnvelope` (`bioseclab.report_envelope`, schema version `1.0`). Its JSON is serialized with sorted keys, two-space indentation, and a trailing newline.

| Field | Meaning |
|---|---|
| `schema_version` | Envelope schema version (`1.0`). |
| `envelope_type` | `bioseclab.report_envelope`. |
| `report_kind` | `sentinel`, `parser_comparison`, `workflow`, `chaos`, or `gate`. |
| `report_id` | Stored analysis run, workflow run, experiment, or gate ID. Sentinel and parser comparison share the Sentinel analysis run ID. |
| `template_version` | HTML/report template version (`1.0`). |
| `metadata` | Redacted report metadata (see below). |
| `payload_digest` | SHA-256 of the canonical JSON payload (`sort_keys=True`, compact separators, UTF-8). Recomputed after redaction. |
| `payload` | Redacted module report JSON. The existing stored module report remains the underlying source contract. |

`metadata` contains:

- `artifact_digests`: sorted unique SHA-256 digests referenced by the report (subject artifacts, inputs, outputs, references, workflow definition files, container digests when recorded).
- `artifacts`: named artifact references with digest, size when known, detected formats, and role (`subject`, `input`, `output`, `reference`, `workflow_definition`, `container`, `evidence_reference`).
- `tool_plugin_versions`: generator (`bioseclab`), module plugin, imported tool versions, scenario versions, and signer details where relevant.
- `configuration_versions`: policy (ID, version, fingerprint), workflow configuration/parameter fingerprints, parser/validator configuration references, plus `report_schema` and template versions.
- `timestamps`: stored evidence timestamps (import, analysis, completion, generation). The envelope `generated_at` is taken from stored evidence, not the wall clock.
- `result_state`: `PASS`, `WARNING`, `FAIL`, `ERROR`, `NOT_RUN`, or `NEEDS_REVIEW`. Gate policy outcomes map `REJECT` to `FAIL` in metadata; the Gate payload preserves the exact policy outcome.
- `evidence_refs`: evidence record identifiers referenced by the payload.
- `limitations`, `safety_notice`, and `redaction` policy summary.

Report IDs that do not exist return an error; a missing module record is never rendered as an empty pass.

## HTML reports

Every report kind renders static HTML from the envelope. Values are escaped for HTML text and attributes. Each HTML report includes a restrictive `Content-Security-Policy` meta tag (`default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; base-uri 'none'`) and inline CSS only. API HTML responses also send that policy as a response header plus `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`.

HTML is generated deterministically from the redacted envelope and template version. It contains no external scripts, remote images, or network references.

## Versioned JSON schemas and examples

Committed schemas live in `schemas/v1/`:

| File | Contract |
|---|---|
| `report-envelope.v1.json` | Unified report envelope and metadata. |
| `report-bundle-request.v1.json` | Bundle export request. |
| `report-bundle-export-result.v1.json` | Bundle export result. |
| `evidence-bundle-manifest.v1.json` | Portable bundle manifest. |
| `evidence-bundle-verification.v1.json` | Offline verification report. |
| `sentinel-report.v1.json`, `parser-comparison.v1.json`, `workflow-assurance-report.v1.json`, `chaos-experiment-report.v1.json`, `gate-evaluation-report.v1.json` | Underlying module payload contracts. |

Regenerate or check them with `uv run bioseclab report schemas --output-dir schemas` or `GET /api/v1/reports/schemas`. A test compares committed files with the Pydantic-generated schemas, so drift fails the suite.

Compatibility rules:

- Files under `schemas/v1/` are versioned contracts. Existing field names, meanings, and required fields are not removed or renamed within v1.
- Breaking contract changes create a new `v2` schema and a new `schema_version`; they do not mutate v1 semantics.
- `metadata.template_version` identifies the HTML layout. `metadata.report_kind` identifies the payload contract.
- Consumers should pin the schema file they validate against. Unknown report kinds or schema versions are rejected explicitly.

`examples/reports/` contains synthetic examples that external tools can parse without importing BioSecLab Python code:

- `example-bundle/`: complete unsigned bundle with report JSON, HTML, evidence index, and in-toto, CycloneDX, SPDX, and RO-Crate files.
- `sarif.example.json`: SARIF 2.1.0 output for a synthetic Sentinel finding.
- `validate_examples.py`: standard-library-only validator. It checks schema files, validates the example envelope and manifest against their JSON Schemas, recomputes listed digests, and checks basic fields of external formats.

```bash
python3 -I examples/reports/validate_examples.py
uv run bioseclab report verify-bundle examples/reports/example-bundle
```

## Portable evidence bundle

`POST /api/v1/reports/bundles`, `bioseclab report bundle`, or `ReportingService.export_bundle` writes a new or empty directory:

```text
manifest.json                              written last; versioned manifest
reports/<kind>.report.json                 redacted report envelope (source of truth)
reports/<kind>.report.html                 optional readable HTML
evidence/evidence-index.json               evidence references, states, tool identity
standards/attestation.intoto.json          in-toto Statement v1 (always included)
standards/sbom.cdx.json                    optional CycloneDX 1.5 (workflow only)
standards/sbom.spdx.json                   optional SPDX 2.3 (workflow only)
standards/provenance.ro-crate.json         optional RO-Crate 1.1 subset (workflow only)
standards/findings.sarif                   optional SARIF 2.1.0 (sentinel/gate only)
artifacts/<sha256>/<name>                  original bytes only when explicitly selected
signatures/manifest.sig.pem                optional detached CMS signature
signatures/attestation.intoto.sig.pem      optional detached CMS signature
signatures/signer-cert.pem                 optional signer certificate (PEM)
```

Bundle properties:

- **Manifest version:** `schema_version` `1.0` and `bundle_schema_version` `1.0`, bundle type `bioseclab.evidence_bundle`, `bundle_id`, `created_at`, generator version, report entries, evidence index digest, artifact entries, complete `files` list with role, media type, SHA-256, and size, standards entries with semantics notes, signature metadata, redaction summary, and limitations.
- **No large-file duplication:** report JSON and HTML are stored once. Artifacts are copied only when `include_artifact=true`. Identical artifact digests share one file under `artifacts/<sha256>/<name>`.
- **Original artifacts are not redacted:** if an artifact is explicitly selected, its original bytes are copied unchanged. Reports, indexes, manifests, and generated standard files are redacted.
- **Atomic staging:** files are written to a temporary staging directory and published to the destination. `manifest.json` is written last. Export runs verification before reporting success.
- **Determinism:** for the same stored evidence and template version, report JSON, HTML, evidence index, attestation, and standards files are byte-identical. `bundle_id`, `created_at`, `bundle_directory`, and signature bytes are operation metadata and can differ between exports.
- **Evidence index:** lists evidence identifiers, states, plugin/tool identity, and notes that evidence records themselves stay in the source system.

## Offline verification

`bioseclab report verify-bundle <bundle> [--trust <cert.pem>]... [--trust-dir <dir>]` and `verify_evidence_bundle()` do not access the database or network. The CLI does not create a database. They produce a `BundleVerificationReport` with `valid`, `integrity_valid`, `signature_status`, `reasons`, `checks`, and per-file results.

Integrity checks:

1. Bundle directory exists and is not a symlink; `manifest.json` is a regular file within size limits and valid JSON.
2. Bundle type, `schema_version`, and `bundle_schema_version` are supported.
3. Every listed file path is safe: relative, no NUL, no `..`, no backslash, no absolute path, no symlink component, regular file, within size limits.
4. Every manifest `files` entry matches actual SHA-256 and size. Missing, unlisted, duplicate, and unexpected files fail verification. Symlinks fail verification.
5. Report entry paths, JSON/HTML digests, payload digest, envelope kind/ID/template, metadata completeness, and evidence index digest/schema match.
6. Artifact entries with `included=true` point to a listed file whose digest matches the artifact digest and manifest entry. Artifacts not included must not name a bundle path.
7. Optional standard file digests, paths, and manifest metadata match. The in-toto attestation must be `Statement/v1` with subjects matching included report artifact digests.
8. Signature files must not be listed as ordinary data files; they are verified cryptographically.

Result fields:

- `integrity_valid`: all non-signature checks passed.
- `signature_status`:
  - `NOT_SIGNED`: manifest declares no signatures. Integrity can be valid, but there is no signer authenticity.
  - `VALID`: CMS signature(s) verified against supplied local trust roots, signer certificate matches the manifest, and both signed payloads (manifest and in-toto attestation) verify.
  - `INVALID`: signature missing/malformed, content changed, signature mismatch, or trust root mismatch.
  - `UNVERIFIED_NO_TRUST`: bundle is signed, integrity checks passed, but no local trust roots were supplied.
- `valid = integrity_valid and signature_status in ("NOT_SIGNED", "VALID")`.

A signed bundle without local trust material is not valid. Verification never fetches trust roots, certificate revocation lists, OCSP, or timestamps from the network.

## Signatures and trust materials

Supported signature type: OpenSSL CMS detached signatures in PEM format (`openssl cms -sign -binary -outform PEM`, detached content), created by the existing Airgap Gate signer configuration. The installed OpenSSL determines supported key algorithms (for example RSA or ECDSA); the manifest records the algorithm reported by OpenSSL. The same signer configuration (`BIOSECLAB_GATE_SIGNING_CERTIFICATE_PATH`, `BIOSECLAB_GATE_SIGNING_PRIVATE_KEY_PATH`, `BIOSECLAB_GATE_SIGNING_EXECUTABLE`) signs both the canonical manifest bytes and the in-toto attestation bytes. Private keys stay in administrator-managed files outside the database and bundle; no key material or key path is written to reports, manifests, logs, or responses.

Trust materials: local PEM-encoded X.509 certificates supplied through:

- `--trust <path>` (repeatable) or `trust_paths=[...]` in code, and/or
- `--trust-dir <dir>` / `BIOSECLAB_GATE_TRUST_DIR` (default `<data_dir>/trust`), which loads `.pem`, `.crt`, and `.cer` regular non-symlink files.

The bundle's `signatures/signer-cert.pem` is not trusted implicitly. It is only compared with the certificate digest recorded in the manifest. Trust comes only from local roots supplied by the verifier.

What verification proves for a `VALID` signed bundle:

- The signed manifest bytes were signed by the holder of a private key corresponding to a certificate chained to a supplied local trust root under OpenSSL CMS verification.
- The in-toto attestation bytes were signed under the same trust conditions.
- The manifest's recorded digest of the signer certificate matches the included certificate.
- Every listed bundle file matches the manifest digest and the content matches the manifest claims at verification time.

What verification cannot infer:

- That content is benign, safe, scientifically correct, complete, or compliant.
- That the signer intended a particular scientific or operational meaning beyond the signed bytes.
- That signatures were made at a trusted time, are still valid under current policy, or have not been revoked (no timestamp authority, CRL, or OCSP).
- That trust roots themselves are authentic or uncompromised; root exchange is an administrator responsibility.
- That the bundle contains all evidence in the database; it contains selected references only.
- That included original artifact bytes are safe; they are copied unchanged and unredacted when requested.
- That the signer certificate's subject name identifies a real person or organisation.

Private key management, certificate generation, backup, rotation, and revocation are administrator duties. Revocation here means removing a certificate from local trust roots. See [gate.md](gate.md) for signing setup.

## External standard adapters

Adapters project report data into external formats only where the semantics fit. They do not replace the internal versioned report envelope. Each adapter includes a semantics note in the registry API, CLI output, and bundle manifest.

| Standard | Output | Supported report kinds | Semantics caveats |
|---|---|---|---|
| in-toto Statement v1 | `standards/attestation.intoto.json` | All | Claim about artifact digests and BioSecLab report metadata (`predicateType` `https://bioseclab.local/attestation/<kind>/v1`). Unsigned unless the bundle is signed. |
| CycloneDX 1.5 JSON | `standards/sbom.cdx.json` | `workflow` | Inventory of imported workflow tools and containers only; not a complete SBOM; absence does not prove absence; no vulnerability claim. |
| SPDX 2.3 JSON | `standards/sbom.spdx.json` | `workflow` | Inventory entries with `NOASSERTION` download location; not a licence or vulnerability statement. |
| RO-Crate 1.1 JSON-LD subset | `standards/provenance.ro-crate.json` | `workflow` | Packaging of imported workflow provenance fields; not a certified Workflow Run RO-Crate profile implementation; does not assess reproducibility. |
| SARIF 2.1.0 | `standards/findings.sarif` | `sentinel`, `gate` | Lossy mapping of compatible findings; original states/categories are in properties; not a vulnerability assessment. |

Unsupported combinations (for example SARIF for workflow reports, SBOMs for Sentinel reports) raise `STANDARD_UNSUPPORTED`; unknown standard names raise `STANDARD_INVALID`. `report export` and `report bundle` never silently drop a requested standard.

## Configurable redaction

Reporting paths build a policy-aware redactor from settings (`build_redactor(settings)`):

| Setting | Default | Effect |
|---|---|---|
| `BIOSECLAB_REDACTION_SAMPLE_IDS` | `true` | Redacts sample-like keys (`sample_id`, `subject_id`, `patient_id`, ...) and text tokens such as `SYN-0001`, `SAMPLE-123`, `sample_id=...` to `[REDACTED_SAMPLE_ID]`. |
| `BIOSECLAB_REDACTION_SENSITIVE_METADATA` | `true` | Redacts sensitive metadata keys (`clinical_metadata`, `diagnosis`, `phenotype`, `mrn`, `email`, ...) to `[REDACTED_SENSITIVE_METADATA]`. |
| `BIOSECLAB_REDACTION_HOST_PATHS` | `true` | Redacts host-path keys and absolute paths such as `/home/...`, `/tmp/...`, Windows/UNC paths, hostnames to `[REDACTED_HOST_PATH]`. |
| `BIOSECLAB_REDACTION_ENVIRONMENT` | `true` | Redacts environment mapping keys and `KEY=value` text assignments to `[REDACTED_ENV]`. |
| `BIOSECLAB_REDACTION_EXTRA_PATTERNS` | empty | Newline-separated Python regular expressions; matched text is replaced with `[REDACTED]`. Invalid regex fails settings validation. |

Secrets (passwords, tokens, API keys, private keys, authorization headers, cloud keys) are always redacted to `[REDACTED]` on reporting paths. The default `SecretRedactor()` used by earlier modules keeps its secrets-only behaviour for backwards compatibility; workflow/log import, Gate manifests, reporting, API, and CLI service wiring use the configured redactor.

Redaction is applied to:

- module payloads, metadata, and report HTML/JSON (recorded in `metadata.redaction`);
- generated standard files, evidence index, and bundle manifest;
- Gate export manifests and export contexts;
- logs and tool output captured through configured service paths.

Limits:

- Redaction is pattern- and key-based best effort. Unusual identifiers, encoded values, or free text that does not match a rule can remain.
- Original artifact bytes explicitly included in a bundle are unchanged and unredacted. The manifest and report state this.
- Redacting a report changes its payload and therefore its `payload_digest`, and both the report and the signature are recomputed over redacted content.
- Store secrets and sensitive sample metadata outside BioSecLab contexts; do not rely on regex redaction as the only control.

## Determinism

For the same stored evidence and template version:

- report envelope metadata timestamps and `generated_at` come from stored records, not the current clock;
- payloads are built from stored records with sorted lists/keys where order is not semantic;
- JSON serialization is canonical (`sort_keys=True`, two-space indent, trailing newline);
- HTML is a pure function of the redacted envelope and template;
- evidence index, in-toto statement, SBOMs, RO-Crate, and SARIF are deterministic (stable identifiers, UUIDv5 serial numbers, SPDX namespace derived from the payload digest).

Bundle manifests include operation metadata (`bundle_id`, `created_at`), and CMS signatures are randomized, so exported bundle directories are not byte-identical between exports. Report JSON, HTML, and standards files are.

## API and CLI

| Operation | API | CLI |
|---|---|---|
| Reporting capabilities | `GET /api/v1/reports/info` | - |
| List schemas | `GET /api/v1/reports/schemas` | `bioseclab report schemas --output-dir schemas` |
| Get schema | `GET /api/v1/reports/schemas/{filename}` | - |
| Report envelope | `GET /api/v1/reports/{kind}/{report_id}` | `bioseclab report export --kind <kind> --id <id> --format json|html --output <file>` |
| Report HTML | `GET /api/v1/reports/{kind}/{report_id}/html` | same as above with `--format html` |
| Export bundle | `POST /api/v1/reports/bundles` | `bioseclab report bundle --kind <kind> --id <id> --output <dir> [--standard ...] [--include-artifact] [--sign] [--no-html]` |
| Bundle manifest | `GET /api/v1/reports/bundles/{bundle_id}/manifest` | read `<dir>/manifest.json` |
| Verify bundle | `GET /api/v1/reports/bundles/{bundle_id}/verify` | `bioseclab report verify-bundle <dir> [--trust <pem>] [--trust-dir <dir>]` |
| Adapt one standard | - | `bioseclab report adapt --kind <kind> --id <id> --standard <standard> --output <file>` |

`POST /api/v1/reports/bundles` stores API-created bundles under `BIOSECLAB_REPORT_BUNDLE_DIR` (default `<data_dir>/report-bundles`) with generated bundle IDs. CLI `report bundle --output` writes to the requested new/empty directory. Errors use stable codes such as `REPORT_KIND_INVALID`, `REPORT_FORMAT_INVALID`, `BUNDLE_OUTPUT_NOT_EMPTY`, `BUNDLE_ARTIFACT_UNAVAILABLE`, `STANDARD_INVALID`, `STANDARD_UNSUPPORTED`, and `BUNDLE_MANIFEST_INVALID`, and API errors carry `{"error": {"code", "message"}}`.

## Security notes

- Reports and bundles are untrusted inputs during verification; paths, symlinks, sizes, JSON structure, and digest types are validated before use.
- Bundles are not encrypted. Anyone with file access can read reports, manifests, artifacts, and signatures. Protect media and transport separately.
- Verification does not replace malware scanning, scientific review, or policy approval.
- A valid signature is an authenticity claim under a local trust model, not a safety or correctness claim.

# Airgap Scientific Gate

The Airgap Scientific Gate controls the path from a quarantined artifact to a portable,
signed export. It reuses Sentinel findings and Workflow Assurance evidence. It does not
duplicate checks, auto-approve artifacts, or execute imported content. Both Gate and
Workflow Assurance are independently usable: Workflow Assurance can import runs without
Gate, and Gate can evaluate with only Sentinel evidence, or with no Sentinel service at
all (which normally yields `NEEDS_REVIEW` because mandatory checks are missing).

## Lifecycle

States are `QUARANTINED`, `EVALUATED`, `APPROVED`, `REJECTED`, `EXPORTED`, and
`INVALIDATED`.

1. **Intake** (`gate_intake`): `GateService.intake_file` copies bytes into the existing
   immutable quarantine CAS namespace, records the artifact, creates a `GateIntake` row in
   `QUARANTINED`, and optionally runs Sentinel analysis synchronously if a Sentinel service
   is wired. Checks completing does not change the state; the artifact stays quarantined.
2. **Policy evaluation** (`evaluate`): collects non-Gate evidence for the artifact digest
   (Sentinel evidence and findings, plus Workflow Assurance evidence for workflow runs that
   list the digest as input or output), evaluates a versioned policy, stores a
   `PolicyDecision` and a `gate.policy.evaluation` `EvidenceRecord`, and moves the gate to
   `EVALUATED`. Stored artifact bytes are verified against the recorded digest first; a
   byte/digest mismatch forces `REJECT`.
3. **Human decision** (`decide`, `approve`, `reject`): requires an evaluated gate. `APPROVE`
   is allowed only for policy outcomes `PASS` or `WARNING`; `REJECT` is always allowed for
   an evaluated gate. Approval binds the exact artifact digest, policy ID/version and
   fingerprint, decision, and an evidence digest over persisted evidence and findings.
   On approval, verified bytes are copied to the `approved` namespace and the artifact
   record's storage namespace is updated. Rejection leaves bytes quarantined.
4. **Export** (`export_artifact`): validates the approval again, builds the portable
   manifest and in-toto statement, signs them with OpenSSL CMS, copies the verified payload
   into a per-export directory, writes exactly six bundle files, records an `ExportRecord`
   with the exact file list, hashes, and sizes, and moves the gate to `EXPORTED`.
5. **Invalidation**: any later check that detects artifact bytes/digest changes, evidence
   or finding changes, policy content changes for the pinned version, missing policy
   version, or approval/decision mismatch changes the approval to `INVALIDATED`, the gate
   to `INVALIDATED`, blocks export, and records an audit event.

## Versioned policies

Policies are JSON documents. Built-in default policy: `bioseclab-default@1.0.0`. Additional
policies are loaded from `BIOSECLAB_GATE_POLICY_DIR` (all `*.json`, regular non-symlink
files, at most 1 MiB each, sorted by filename). A ready-to-use local sample policy is in
`examples/policies/lab-standard-1.0.0.json` (`lab-standard@1.0.0`); enable it with
`BIOSECLAB_GATE_POLICY_DIR=./examples/policies` and select it with
`--policy lab-standard@1.0.0`. Duplicate `policy_id@version` values fail
evaluation. A bare policy ID selects the highest numeric version in the configured roots;
`id@version` selects an exact version.

```json
{
  "policy_schema_version": "1.0",
  "policy_id": "lab-strict",
  "version": "2.1.0",
  "description": "Local example policy",
  "rules": [
    {
      "rule_id": "identification-required",
      "kind": "evidence_required",
      "plugin_ids": ["bioseclab.sentinel"],
      "check_name_patterns": ["sentinel.identification"],
      "allowed_states": ["PASS"],
      "mandatory": true,
      "outcome": "NEEDS_REVIEW",
      "on_missing": "NEEDS_REVIEW",
      "on_error": "NEEDS_REVIEW",
      "on_not_run": "NEEDS_REVIEW",
      "on_failure": "NEEDS_REVIEW"
    },
    {
      "rule_id": "reject-failed-findings",
      "kind": "findings_match",
      "match_categories": ["FORMAT_VALIDITY", "INTEGRITY"],
      "match_states": ["FAIL"],
      "mandatory": true,
      "outcome": "REJECT",
      "on_failure": "REJECT"
    }
  ]
}
```

Rule kinds:

- `evidence_required` / `evidence_match`: match evidence by `plugin_ids`,
  `check_name_patterns`, and exact `check_names` (globs use `fnmatch`). `evidence_required`
  needs at least one match; all matched records must be in `allowed_states` (default
  `PASS`). `evidence_match` uses the same checks and is useful for optional or negative
  checks. States `ERROR` and `NOT_RUN` are evaluated before ordinary disallowed states.
- `findings_match`: match findings by `match_categories` and `finding_codes` globs. Trigger
  statuses are `match_states` (default `FAIL`, `ERROR`, `NOT_RUN`, `NEEDS_REVIEW`); any
  triggering finding fails the rule. If no matching trigger finding exists, the rule
  passes.

Outcome precedence is `REJECT` > `NEEDS_REVIEW` > `WARNING` > `PASS`. A rule uses
`outcome` unless `on_missing`, `on_error`, `on_not_run`, or `on_failure` overrides it. For
a `mandatory` rule, a missing, errored, not-run, or failed condition never satisfies the
rule and cannot produce `PASS`; a configured `PASS` for such a condition is escalated to
`NEEDS_REVIEW`. Missing or errored mandatory checks therefore cannot yield an approvable
policy outcome unless the configuration explicitly maps them to `WARNING`—which is still
not a rule pass. The default policy requires Sentinel built-in identification and format
validation, rejects `FAIL` findings, maps `NEEDS_REVIEW`/`ERROR` findings to
`NEEDS_REVIEW`, maps warnings and not-run optional checks to `WARNING`, and treats Workflow
Assurance evidence as optional context.

The policy fingerprint is a SHA-256 of canonical policy JSON. Changing a policy file
without changing its `policy_id@version` changes the fingerprint and invalidates existing
approvals for that version. Administrators must publish a new version for policy changes.

## Manifest, bundle, and export record

Each export directory is `<data>/artifact-store/exports/<export_id>/` (mode `0700`) and
contains exactly:

| File | Role |
|---|---|
| `payload/<safe artifact name>` | approved artifact bytes, mode `0400` |
| `manifest.json` | portable JSON manifest |
| `manifest.sig.pem` | detached OpenSSL CMS signature over exact `manifest.json` bytes |
| `in-toto-statement.json` | in-toto Statement v1 with artifact subject and manifest as predicate |
| `in-toto-statement.sig.pem` | detached OpenSSL CMS signature over exact statement bytes |
| `signer-cert.pem` | signer X.509 certificate (public) |

`ExportRecord.included_files` lists every file above with path, role, SHA-256, and size.
The manifest contains artifact ID/name/SHA-256/size, detected formats, evidence references
and summaries, findings summary, Workflow Assurance runs summary, tool/plugin versions,
timestamps, policy ID/version/fingerprint/outcome, decision/approver/rationale, redacted
import and export context, signer certificate hash and tool metadata, signature meaning
statement, and bundle layout. It contains no private key material and no key path.

Standards usage is deliberately limited:

- **in-toto Statement v1** is used for the authenticated artifact claim (subject digest and
  predicate). The predicate type is
  `https://bioseclab.local/attestation/airgap-gate-export/v1`.
- **CycloneDX/SPDX** are not generated from scientific metadata. SBOM evidence is reported
  only when present in evidence; this exporter does not invent an SBOM.
- **RO-Crate / Workflow Run RO-Crate** packaging is optional and is not generated here.

A valid signature authenticates a relationship to a key under a trust model. It does not
prove content is benign, valid, or scientifically correct.

## Signing, trust roots, and offline verification

Signing and verification use an installed OpenSSL executable through argument arrays (no
shell) with detached CMS PEM signatures. Settings:

| Variable | Default | Purpose |
|---|---|---|
| `BIOSECLAB_GATE_POLICY_DIR` | empty | Optional directory of JSON policies. |
| `BIOSECLAB_GATE_DEFAULT_POLICY` | `bioseclab-default@1.0.0` | Policy used when no policy reference is given. |
| `BIOSECLAB_GATE_TRUST_DIR` | `<data_dir>/trust` | Local trust root directory (`*.pem`, `*.crt`, `*.cer`). |
| `BIOSECLAB_GATE_SIGNING_CERTIFICATE_PATH` | empty | Administrator-managed signer certificate path. |
| `BIOSECLAB_GATE_SIGNING_PRIVATE_KEY_PATH` | empty | Administrator-managed private key path. Never stored in the DB or returned by API/CLI. |
| `BIOSECLAB_GATE_SIGNING_EXECUTABLE` | `openssl` | Executable name or absolute path; no shell characters. |
| `BIOSECLAB_GATE_CRYPTO_TIMEOUT_SECONDS` | `30` | Timeout for signing/verification subprocess calls. |

Offline verification needs only the bundle directory, an installed OpenSSL executable,
and trust roots. It does not read the database or use the network:

```bash
uv run bioseclab gate verify /path/to/export-bundle --trust /path/to/signer-cert.pem
# or put trust roots in BIOSECLAB_GATE_TRUST_DIR and omit --trust
```

Verification checks both detached signatures against the local trust bundle, parses the
manifest and statement, checks the statement type, subject digest/name and predicate, checks
the signer certificate digest against the manifest, and verifies payload digest and size.
Missing trust roots or an untrusted signer result in `valid: false` and exit code 1.

## Administrator key duties

These duties are outside BioSecLab and must be performed by the administrator. The
application database, exports, manifests, API responses, and logs contain no private key
material.

- **Generation**: generate keys with an established tool on a trusted machine, for example:

  ```bash
  umask 077
  mkdir -p ~/.config/bioseclab/keys
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 \
    -out ~/.config/bioseclab/keys/gate-signing-key.pem
  openssl req -new -x509 -key ~/.config/bioseclab/keys/gate-signing-key.pem \
    -out ~/.config/bioseclab/keys/gate-signing-cert.pem \
    -days 365 -subj "/CN=BioSecLab Gate Signer (<site>)"
  chmod 600 ~/.config/bioseclab/keys/gate-signing-key.pem
  chmod 644 ~/.config/bioseclab/keys/gate-signing-cert.pem
  ```

  For a multi-user site, generate a key and CSR, have the local CA issue a certificate, and
  keep the key only in a restricted directory readable by the BioSecLab service account.
  Store the certificate path and key path in configuration/settings, never in the database.
- **Storage**: keep private keys outside the repository, database, artifact store, export
  directories, and backups of those stores. Restrict the key directory to the service
  account (`0700` directory, `0600` key file). Do not pass key material in environment
  variables, command arguments, API requests, or metadata.
- **Backup**: maintain an encrypted offline backup of the signer key and certificate under
  separate access control. Test restore procedures. A lost key cannot be recovered from
  BioSecLab; previously exported bundles remain verifiable only if the verifier still
  trusts the corresponding certificate. Back up trust root sets separately.
- **Rotation**: generate a new key/certificate pair, distribute the new certificate to
  verifiers as a local trust root, update
  `BIOSECLAB_GATE_SIGNING_CERTIFICATE_PATH`/`BIOSECLAB_GATE_SIGNING_PRIVATE_KEY_PATH`, and
  restart the service. Existing export signatures remain bound to the old certificate;
  re-export approved artifacts if the new key must be used for new signatures. Keep old
  trust roots only as long as old bundles must verify.
- **Revocation**: remove the revoked certificate from `BIOSECLAB_GATE_TRUST_DIR` and every
  verifier trust store, rotate the signing key, and notify recipients that bundles signed
  by the revoked key must no longer be trusted. BioSecLab uses an explicit local trust-root
  list; it does not run an online OCSP/CRL service. Removing trust makes offline
  verification fail with an untrusted-signer result. Re-evaluate/re-approve as needed after
  a key compromise.

## API and CLI quick reference

| Action | API | CLI |
|---|---|---|
| List policies | `GET /api/v1/gate/policies` | `bioseclab gate policies` |
| Intake file | `POST /api/v1/gate/intakes` with `{"path": "..."}` | `bioseclab gate intake <path> [--policy id@version]` |
| Intake existing artifact | `POST /api/v1/gate/artifacts/{artifact_id}/intake` | `bioseclab gate intake-artifact <artifact_id>` |
| List gates | `GET /api/v1/gate/intakes` | - |
| Get gate | `GET /api/v1/gate/intakes/{gate_id}` | `bioseclab gate show <gate_id>` |
| Evaluate | `POST /api/v1/gate/intakes/{gate_id}/evaluate` | `bioseclab gate evaluate <gate_id> [--policy ...]` |
| Decide | `POST /api/v1/gate/intakes/{gate_id}/decisions` | `bioseclab gate decide <gate_id> --action APPROVE\|REJECT --approver ...` or `gate approve`/`gate reject` |
| Check approval | `GET /api/v1/gate/intakes/{gate_id}/approval` | `bioseclab gate approval <gate_id>` |
| Export | `POST /api/v1/gate/intakes/{gate_id}/exports` | `bioseclab gate export <gate_id> --destination ... --purpose ... --exported-by ...` |
| List/get export records | `GET /api/v1/gate/intakes/{gate_id}/exports`, `GET /api/v1/gate/exports/{export_id}` | `bioseclab gate exports <gate_id>` |
| Get manifest | `GET /api/v1/gate/exports/{export_id}/manifest` | `bioseclab gate manifest <export_id>` |
| Verify export | `GET /api/v1/gate/exports/{export_id}/verify` | `bioseclab gate verify <bundle-dir> [--trust cert]` (offline) |

## Current limits

- Policy evaluation consumes stored evidence; it does not run new checks. A policy can
  require arbitrary evidence check names, so custom policies must be written against the
  installed plugin check names.
- Evidence version binding uses a canonical digest of persisted evidence records, findings,
  and policy decision fields. Adding new analyses/evidence or changing findings after
  approval invalidates it until re-evaluation and re-approval.
- Signature verification uses OpenSSL CMS and local trust roots; no PKI, CRL/OCSP, or
  timestamp authority integration is built in. The certificate file is included in the
  bundle for convenience, but verifiers must only trust certificates from their local trust
  roots.
- Export bundles are not encrypted. Anyone who can read the export directory can read the
  artifact and manifest; protect export media with OS permissions and transport encryption.
- Policy files are local JSON; there is no UI policy editor or multi-user RBAC.
- A `PASS`/`WARNING` decision or valid signature does not prove scientific correctness,
  safety, or compliance.

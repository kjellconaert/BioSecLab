# ADR 0004: Local content-addressed artifact storage

- **Status:** Accepted (design baseline)
- **Date:** 2026-12-19

## Context

Scientific files can be large, and their integrity is central to BioSecLab evidence. Original bytes must never change. Imported filenames are untrusted and can contain path separators, traversal sequences, or misleading extensions. v0.1 is local and offline; an external object store adds operational cost. Files also need clear separation between untrusted quarantine, disposable working data, approved data, and exports.

## Decision

1. Store file bytes in a **local content-addressed store (CAS)** keyed by SHA-256 digest. Proposed path form: `cas/<namespace>/sha256/<first-two-hex>/<digest>`.
2. Keep separate namespaces:
   - `quarantine` for ingested originals that are not approved;
   - `working` for disposable job copies and tool output, keyed by job ID and cleaned after use;
   - `approved` for artifacts admitted by Gate;
   - `exports` for portable evidence bundles and exported artifacts.
3. Never use a user-provided filename as a storage path. Keep the original name only as display metadata. Derive storage paths only from generated IDs and validated hex digests.
4. Assign each artifact a stable artifact ID independent of its digest record. Store digest, size, storage identity, timestamps, and context in the database.
5. Stream bytes while hashing. Enforce configured ingest size limits before and during copy.
6. Treat stored originals as immutable. Write to a temporary file, verify digest and size, then atomically move into place on the same filesystem. Restrict write permissions after placement. All extraction, analysis, fault injection, and transformation use copies in disposable workspaces.
7. Copy-on-write across namespaces: approval records the digest and namespace transition without altering bytes. If the same digest already exists, reuse the stored object.
8. Do not automatically garbage-collect referenced objects in v0.1. Future cleanup must check references from artifacts, evidence, approvals, and exports.
9. Backup must cover the database and artifact store together, with a consistent snapshot.
10. Export bundles verify every included file digest and state the bundle and schema versions. Include original bytes only when explicitly selected.

## Consequences

- Identical content is stored once; integrity checks are direct and evidence binds to a digest.
- Immutability reduces accidental modification risk and makes approvals meaningful.
- User filenames never become paths, which removes a major traversal class.
- Content-addressed blobs cannot be edited in place. Corrections create new artifacts and evidence.
- Storage usage grows until explicit cleanup exists. Quarantine and export copies need disk planning.
- Filesystem permissions and disk encryption remain host responsibilities.

## Alternatives considered

- **Path-per-artifact using original filenames:** rejected. Path traversal and collision risk are too high.
- **Object storage (S3/MinIO):** rejected for v0.1 local-first deployment. Keep storage behind a repository interface for later adapters.
- **Database blobs:** rejected for size, backup, and streaming reasons.
- **In-place files with hash records only:** rejected because original data could be modified accidentally.

## Review triggers

- Multi-node or shared storage deployment.
- Object storage or external archive requirement.
- Storage growth requires an online garbage collection design.
- Artifact sizes exceed what a single local filesystem can handle comfortably.

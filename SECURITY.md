# Security Policy

BioSecLab is a local-first, single-user workbench. Security reports and fixes are handled on a best-effort basis for a pre-1.0 release candidate.

## Supported versions

| Version | Supported |
|---|---|
| `0.1.0rc1` | Release candidate; security fixes go into the next pre-release |
| Earlier versions | Not supported |

## Reporting a vulnerability

Do not open a public issue for a vulnerability that could put users at risk. Use the private vulnerability reporting form of the repository (GitHub **Security** tab, **Report a vulnerability**). Include:

- the affected version and operating system;
- the component, endpoint, CLI command, or file format involved;
- reproduction steps with synthetic data only;
- the expected impact and any suggested fix.

Do not include real research data, personal data, private keys, or credentials in a report. A maintainer will acknowledge the report, assess it, and coordinate a fix and disclosure timeline.

## Security model and known limits

The security assumptions, trust boundaries, and residual risks are documented in:

- [docs/security/threat-model.md](docs/security/threat-model.md)
- [docs/limitations.md](docs/limitations.md)

Key limits of v0.1:

- The API binds to loopback only and has no authentication or role-based access control. Any local process under the operator account can use it.
- There is no encryption at rest; rely on operating system permissions and disk encryption.
- The local subprocess execution backend provides weak isolation. The rootless Podman backend is Linux-only and was not integration-tested with a real digest-pinned image.
- Passing checks and valid signatures are limited evidence. They do not prove that a file is safe, scientifically correct, or compliant.
- Release binaries are not code-signed. Windows code signing (Azure Trusted Signing, an OV/EV certificate, or Microsoft Store submission) and Apple Developer ID signing and notarization require paid accounts or certificates; the macOS app therefore uses only a free ad-hoc signature. Verify the published SHA-256 checksums before use.
- The served workbench uses a strict Content-Security-Policy with no inline scripts or remote assets, API responses use `Cache-Control: no-store`, and all responses send `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy` headers. The Swagger UI at `/api/docs` is disabled; the OpenAPI schema is at `/api/v1/openapi.json`.

## Dependency and release checks

- Runtime dependencies are locked (`uv.lock`, `frontend/bun.lock`) and listed in the CycloneDX SBOM and `THIRD_PARTY_NOTICES.md`; run `uv run python scripts/generate_sbom.py --check` to confirm they match.
- Before a release, run dependency vulnerability scans and the test suite, and review the [release checklist](docs/release-checklist.md). At the 2026-12-22 check, `pip-audit` on the runtime and full locked requirement sets and `bun audit` on the frontend reported no known vulnerabilities; scans do not prove the absence of vulnerabilities.
- Run `uv run bioseclab doctor` to check the local installation (data directory, database migrations, frontend build, execution mode, port, OpenSSL, signing, optional tools) without changing data.

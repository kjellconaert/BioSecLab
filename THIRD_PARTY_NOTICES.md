# Third-Party Notices

BioSecLab version 0.1.0rc1 is licensed under the MIT License (see `LICENSE`).
This file lists third-party components included in or distributed with the
BioSecLab release candidate, with the licence identifiers reported by their
package metadata at lock time.

This is a summary, not a replacement for the full licence text of each
component. Full licence files are available from each component's distribution
URL or source package. Review this file and the generated SBOM again before
each release.

## Python runtime dependencies

Resolved from `uv.lock` for Python 3.13. Platform-conditional packages (for
example `colorama` on Windows) are listed even when they are not installed on
the build host.

| Component | Version | Licence | Source |
|---|---|---|---|
| `alembic` | 1.20.1 | MIT | https://pypi.org/project/alembic/1.20.1/ |
| `annotated-doc` | 0.0.7 | MIT | https://pypi.org/project/annotated-doc/0.0.7/ |
| `annotated-types` | 0.8.0 | MIT | https://pypi.org/project/annotated-types/0.8.0/ |
| `anyio` | 4.16.0 | MIT | https://pypi.org/project/anyio/4.16.0/ |
| `bottle` | 0.13.5 | MIT | https://pypi.org/project/bottle/0.13.5/ |
| `cffi` | 2.1.1 | MIT-0 | https://pypi.org/project/cffi/2.1.1/ |
| `click` | 8.5.1 | BSD-3-Clause | https://pypi.org/project/click/8.5.1/ |
| `clr-loader` | 0.3.1 | MIT | https://pypi.org/project/clr-loader/0.3.1/ |
| `colorama` | 0.4.6 | BSD-3-Clause | https://pypi.org/project/colorama/0.4.6/ |
| `fastapi` | 0.168.3 | MIT | https://pypi.org/project/fastapi/0.168.3/ |
| `h11` | 0.16.0 | MIT | https://pypi.org/project/h11/0.16.0/ |
| `idna` | 3.22 | BSD-3-Clause | https://pypi.org/project/idna/3.22/ |
| `mako` | 1.4.3 | MIT | https://pypi.org/project/mako/1.4.3/ |
| `markdown-it-py` | 4.4.0 | MIT | https://pypi.org/project/markdown-it-py/4.4.0/ |
| `markupsafe` | 3.0.4 | BSD-3-Clause | https://pypi.org/project/markupsafe/3.0.4/ |
| `mdurl` | 0.1.2 | MIT | https://pypi.org/project/mdurl/0.1.2/ |
| `opentelemetry-api` | 1.46.2 | Apache-2.0 | https://pypi.org/project/opentelemetry-api/1.46.2/ |
| `proxy-tools` | 0.1.0 | MIT | https://pypi.org/project/proxy-tools/0.1.0/ |
| `pycparser` | 3.12 | BSD-3-Clause | https://pypi.org/project/pycparser/3.12/ |
| `pydantic` | 2.14.4 | MIT | https://pypi.org/project/pydantic/2.14.4/ |
| `pydantic-core` | 2.50.5 | MIT | https://pypi.org/project/pydantic-core/2.50.5/ |
| `pydantic-settings` | 2.16.4 | MIT | https://pypi.org/project/pydantic-settings/2.16.4/ |
| `pygments` | 2.21.0 | BSD-2-Clause | https://pypi.org/project/pygments/2.21.0/ |
| `pyobjc-core` | 13.1 | MIT | https://pypi.org/project/pyobjc-core/13.1/ |
| `pyobjc-framework-cocoa` | 13.1 | MIT | https://pypi.org/project/pyobjc-framework-cocoa/13.1/ |
| `pyobjc-framework-quartz` | 13.1 | MIT | https://pypi.org/project/pyobjc-framework-quartz/13.1/ |
| `pyobjc-framework-security` | 13.1 | MIT | https://pypi.org/project/pyobjc-framework-security/13.1/ |
| `pyobjc-framework-uniformtypeidentifiers` | 13.1 | MIT | https://pypi.org/project/pyobjc-framework-uniformtypeidentifiers/13.1/ |
| `pyobjc-framework-webkit` | 13.1 | MIT | https://pypi.org/project/pyobjc-framework-webkit/13.1/ |
| `python-dotenv` | 1.2.4 | BSD-3-Clause | https://pypi.org/project/python-dotenv/1.2.4/ |
| `pythonnet` | 3.2.1 | MIT | https://pypi.org/project/pythonnet/3.2.1/ |
| `pywebview` | 6.2.1 | BSD-3-Clause | https://pypi.org/project/pywebview/6.2.1/ |
| `rich` | 15.0.0 | MIT | https://pypi.org/project/rich/15.0.0/ |
| `shellingham` | 1.5.4 | ISC | https://pypi.org/project/shellingham/1.5.4/ |
| `sqlalchemy` | 2.1.10 | MIT | https://pypi.org/project/sqlalchemy/2.1.10/ |
| `starlette` | 1.11.2 | BSD-3-Clause | https://pypi.org/project/starlette/1.11.2/ |
| `typer` | 0.29.5 | MIT | https://pypi.org/project/typer/0.29.5/ |
| `typing-extensions` | 4.16.0 | PSF-2.0 | https://pypi.org/project/typing-extensions/4.16.0/ |
| `typing-inspection` | 0.4.5 | MIT | https://pypi.org/project/typing-inspection/0.4.5/ |
| `uvicorn` | 0.58.0 | BSD-3-Clause | https://pypi.org/project/uvicorn/0.58.0/ |

## Frontend runtime dependencies

Resolved from `frontend/bun.lock`; these packages are compiled into the static
frontend assets served by the backend.

| Component | Version | Licence | Source |
|---|---|---|---|
| `react` | 19.3.1 | MIT | https://www.npmjs.com/package/react |
| `react-dom` | 19.3.1 | MIT | https://www.npmjs.com/package/react-dom |
| `scheduler` | 0.28.0 | MIT | https://www.npmjs.com/package/scheduler |

## Development and test tools (not part of the runtime distribution)

Locked Python development tools in `uv.lock`: `ast-serialize`, `certifi`, `httpcore`, `httpx`, `iniconfig`, `librt`, `mypy`, `mypy-extensions`, `packaging`, `pathspec`, `pluggy`, `pytest`, `ruff`. The frontend build and
test toolchain (Vite, TypeScript, ESLint, Prettier, Vitest, Testing Library,
happy-dom, and related packages) is locked in `frontend/bun.lock`. Their
licences apply to development and build use only.

## External tools and runtime environment (not bundled)

- OpenSSL is used as an external executable for CMS signing and verification.
- On Windows, the desktop window uses pywebview with the Microsoft Edge WebView2
  runtime, which is a system component and is not redistributed with BioSecLab.
  On macOS, pywebview uses the system WebKit framework.
- `file`, `gzip`, `seqkit`, `bcftools`, and `samtools` are optional external
  tools invoked only when explicitly allow-listed; they are not distributed
  with BioSecLab.
- Rootless Podman (or a compatible runtime) is an optional external execution
  backend and is not distributed with BioSecLab.
- Container base images are administrator-supplied and are not part of this
  SBOM.

## BioSecLab SBOM

The CycloneDX 1.5 SBOM for BioSecLab 0.1.0rc1 is in
`release/sbom/bioseclab-0.1.0rc1.cdx.json`. Generate and check both files with:

```bash
uv run python scripts/generate_sbom.py --check
```

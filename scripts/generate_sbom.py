#!/usr/bin/env python3
"""Generate the BioSecLab CycloneDX 1.5 SBOM and third-party notices.

Inputs are the committed lockfiles (`uv.lock` and `frontend/bun.lock`) and the
project version in `pyproject.toml`. The script does not need network access.
`--check` verifies that the committed release metadata matches the lockfiles.

Scope: the BioSecLab Python distribution, its runtime Python dependency closure
(including platform-conditional dependencies), and the React frontend runtime
packages bundled into the static frontend build. Development/test tools, the
container base image, and OS packages are outside this SBOM.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
LOCK_PATH = ROOT / "uv.lock"
PYPROJECT_PATH = ROOT / "pyproject.toml"
BUN_LOCK_PATH = ROOT / "frontend" / "bun.lock"
DEFAULT_SBOM = ROOT / "release" / "sbom" / "bioseclab-0.1.0rc1.cdx.json"
DEFAULT_NOTICES = ROOT / "THIRD_PARTY_NOTICES.md"

# SPDX identifiers derived from installed package metadata (License-Expression,
# License field, or trove classifiers) at v0.1.0rc1 lock time.
PYTHON_LICENSES: dict[str, str] = {
    "alembic": "MIT",
    "annotated-doc": "MIT",
    "annotated-types": "MIT",
    "anyio": "MIT",
    "bottle": "MIT",
    "cffi": "MIT-0",
    "click": "BSD-3-Clause",
    "clr-loader": "MIT",
    "colorama": "BSD-3-Clause",
    "fastapi": "MIT",
    "h11": "MIT",
    "idna": "BSD-3-Clause",
    "mako": "MIT",
    "markdown-it-py": "MIT",
    "markupsafe": "BSD-3-Clause",
    "mdurl": "MIT",
    "opentelemetry-api": "Apache-2.0",
    "pydantic": "MIT",
    "pydantic-core": "MIT",
    "pydantic-settings": "MIT",
    "pycparser": "BSD-3-Clause",
    "pygments": "BSD-2-Clause",
    "pyobjc-core": "MIT",
    "pyobjc-framework-cocoa": "MIT",
    "pyobjc-framework-quartz": "MIT",
    "pyobjc-framework-security": "MIT",
    "pyobjc-framework-uniformtypeidentifiers": "MIT",
    "pyobjc-framework-webkit": "MIT",
    "proxy-tools": "MIT",
    "python-dotenv": "BSD-3-Clause",
    "pythonnet": "MIT",
    "pywebview": "BSD-3-Clause",
    "rich": "MIT",
    "shellingham": "ISC",
    "sqlalchemy": "MIT",
    "starlette": "BSD-3-Clause",
    "typer": "MIT",
    "typing-extensions": "PSF-2.0",
    "typing-inspection": "MIT",
    "uvicorn": "BSD-3-Clause",
}


def _project_version() -> str:
    data = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))
    version = data["project"]["version"]
    assert isinstance(version, str)
    return version


def _runtime_python_packages() -> list[dict[str, Any]]:
    lock = tomllib.loads(LOCK_PATH.read_text(encoding="utf-8"))
    packages = lock.get("package", [])
    by_name: dict[str, dict[str, Any]] = {pkg["name"]: pkg for pkg in packages}
    seen: set[str] = set()
    stack = ["bioseclab"]
    while stack:
        name = stack.pop()
        if name in seen or name not in by_name:
            continue
        seen.add(name)
        for dependency in by_name[name].get("dependencies", []):
            stack.append(dependency["name"])
    seen.discard("bioseclab")
    result: list[dict[str, Any]] = []
    for name in sorted(seen):
        pkg = by_name[name]
        version = pkg["version"]
        license_id = PYTHON_LICENSES.get(name)
        if license_id is None:
            raise SystemExit(f"No license mapping for locked runtime package: {name}")
        sdist_hash = ""
        sdist = pkg.get("sdist")
        if isinstance(sdist, dict) and isinstance(sdist.get("hash"), str):
            sdist_hash = sdist["hash"].removeprefix("sha256:")
        component: dict[str, Any] = {
            "type": "library",
            "bom-ref": f"pkg:pypi/{name}@{version}",
            "name": name,
            "version": version,
            "purl": f"pkg:pypi/{name}@{version}",
            "licenses": [{"license": {"id": license_id}}],
            "externalReferences": [
                {"type": "distribution", "url": f"https://pypi.org/project/{name}/{version}/"}
            ],
            "properties": [
                {"name": "bioseclab:ecosystem", "value": "python"},
                {"name": "bioseclab:lockfile", "value": "uv.lock"},
            ],
        }
        if sdist_hash:
            component["hashes"] = [{"alg": "SHA-256", "content": sdist_hash}]
        result.append(component)
    return result


def _frontend_packages() -> list[dict[str, Any]]:
    text = BUN_LOCK_PATH.read_text(encoding="utf-8")
    components: list[dict[str, Any]] = []
    for name, license_id in (
        ("react", "MIT"),
        ("react-dom", "MIT"),
        ("scheduler", "MIT"),
    ):
        match = re.search(
            r'"' + re.escape(name) + r'": \["' + re.escape(name) + r'@([^"]+)"',
            text,
        )
        if match is None:
            raise SystemExit(f"Could not find locked frontend package: {name}")
        version = match.group(1)
        components.append(
            {
                "type": "library",
                "bom-ref": f"pkg:npm/{name}@{version}",
                "name": name,
                "version": version,
                "purl": f"pkg:npm/{name}@{version}",
                "licenses": [{"license": {"id": license_id}}],
                "externalReferences": [
                    {"type": "distribution", "url": f"https://www.npmjs.com/package/{name}"}
                ],
                "properties": [
                    {"name": "bioseclab:ecosystem", "value": "npm"},
                    {"name": "bioseclab:lockfile", "value": "frontend/bun.lock"},
                ],
            }
        )
    return components


def build_sbom() -> dict[str, Any]:
    version = _project_version()
    components = _runtime_python_packages() + _frontend_packages()
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": f"pkg:pypi/bioseclab@{version}",
                "name": "bioseclab",
                "version": version,
                "description": "Local-first scientific pipeline assurance and testing workbench",
                "licenses": [{"license": {"id": "MIT"}}],
                "purl": f"pkg:pypi/bioseclab@{version}",
                "supplier": {"name": "Kjell Conaert"},
                "properties": [
                    {
                        "name": "bioseclab:sbom-scope",
                        "value": "runtime Python closure + bundled frontend runtime",
                    },
                    {
                        "name": "bioseclab:excludes",
                        "value": "dev/test tools, container base image, OS packages",
                    },
                ],
            },
            "tools": [
                {
                    "vendor": "BioSecLab",
                    "name": "scripts/generate_sbom.py",
                    "version": version,
                }
            ],
        },
        "components": components,
        "dependencies": [
            {
                "ref": f"pkg:pypi/bioseclab@{version}",
                "dependsOn": [component["bom-ref"] for component in components],
            },
            *[{"ref": component["bom-ref"], "dependsOn": []} for component in components],
        ],
    }


def build_notices() -> str:
    version = _project_version()
    lock = tomllib.loads(LOCK_PATH.read_text(encoding="utf-8"))
    by_name = {pkg["name"]: pkg for pkg in lock.get("package", [])}
    python_lines = []
    for component in _runtime_python_packages():
        name = component["name"]
        license_id = component["licenses"][0]["license"]["id"]
        python_lines.append(
            f"| `{name}` | {component['version']} | {license_id} | "
            f"https://pypi.org/project/{name}/{by_name[name]['version']}/ |"
        )
    frontend_lines = []
    for component in _frontend_packages():
        license_id = component["licenses"][0]["license"]["id"]
        frontend_lines.append(
            f"| `{component['name']}` | {component['version']} | {license_id} | "
            f"https://www.npmjs.com/package/{component['name']} |"
        )
    dev = sorted(
        name
        for name in by_name
        if name != "bioseclab" and name not in {c["name"] for c in _runtime_python_packages()}
    )
    dev_list = ", ".join(f"`{name}`" for name in dev)
    return f"""# Third-Party Notices

BioSecLab version {version} is licensed under the MIT License (see `LICENSE`).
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
{chr(10).join(python_lines)}

## Frontend runtime dependencies

Resolved from `frontend/bun.lock`; these packages are compiled into the static
frontend assets served by the backend.

| Component | Version | Licence | Source |
|---|---|---|---|
{chr(10).join(frontend_lines)}

## Development and test tools (not part of the runtime distribution)

Locked Python development tools in `uv.lock`: {dev_list}. The frontend build and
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

The CycloneDX 1.5 SBOM for BioSecLab {version} is in
`release/sbom/bioseclab-{version}.cdx.json`. Generate and check both files with:

```bash
uv run python scripts/generate_sbom.py --check
```
"""


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=None, help="SBOM output path.")
    parser.add_argument("--notices", type=Path, default=None, help="Notices output path.")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail if generated SBOM or notices differ from committed files.",
    )
    args = parser.parse_args()
    version = _project_version()
    sbom_path = args.output or ROOT / "release" / "sbom" / f"bioseclab-{version}.cdx.json"
    notices_path = args.notices or DEFAULT_NOTICES
    sbom_text = json.dumps(build_sbom(), indent=2, sort_keys=True) + "\n"
    notices_text = build_notices()
    if args.check:
        stale = []
        if not sbom_path.is_file() or sbom_path.read_text(encoding="utf-8") != sbom_text:
            stale.append(str(sbom_path))
        if not notices_path.is_file() or notices_path.read_text(encoding="utf-8") != notices_text:
            stale.append(str(notices_path))
        if stale:
            print("Release metadata is stale: " + ", ".join(stale), file=sys.stderr)
            return 1
        print(f"Release metadata is current: {sbom_path.name}, {notices_path.name}")
        return 0
    _write(sbom_path, sbom_text)
    _write(notices_path, notices_text)
    print(f"Wrote {sbom_path}")
    print(f"Wrote {notices_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

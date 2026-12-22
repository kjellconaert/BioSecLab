# Packaging and Local Operations (v0.1.0rc1)

This document describes reproducible local single-node packaging and operations
for the BioSecLab **v0.1.0rc1** release candidate. BioSecLab is a local-first
workbench: it needs no network at runtime and stores all state under a local
data directory.

## Supported platform (v0.1)

| Item | Supported / tested | Notes |
|---|---|---|
| Operating system | Linux x86_64 (tested on Fedora with kernel 7.3.9, glibc 2.44), Windows 11 x64 (portable package smoke-tested on Windows 11), and macOS 12+ arm64/x86_64 (app bundle build script; not yet run on macOS hardware in this environment) | The Linux AppImage was smoke-tested via extract-and-run; native FUSE mount on KDE Plasma was not tested. The macOS app is ad-hoc signed and not notarized; its build and smoke test run in GitHub Actions (`ci.yml`, `release.yml`). Podman execution is Linux only. |
| Python | CPython 3.13 (`>=3.13,<3.14`, pinned in `.python-version`) | Bootstrapped by `uv` in the development setup. |
| Package manager | `uv` 0.14.0 | Locked dependencies in `uv.lock`. |
| Frontend build | Bun 1.4.2 | Locked dependencies in `frontend/bun.lock`. |
| Signing / verification | OpenSSL executable (`openssl`, default name `BIOSECLAB_GATE_SIGNING_EXECUTABLE`) | Tested with OpenSSL 3.5.10 runtime and 4.0.4 on the host CLI. |
| Container backend (optional) | Rootless Podman 6.2.1 host CLI | Real container execution was not integration-tested in this offline environment; see [Podman setup](#podman-setup). |
| Deployment shape | Single host, single backend process, single local user | No Kubernetes, microservices, remote workers, or multi-user authentication. |

## Release artifacts and reproducibility

Build from a clean checkout with locked dependencies:

```bash
uv sync --frozen
uv build
# Produces dist/bioseclab-0.1.0rc1-py3-none-any.whl and dist/bioseclab-0.1.0rc1.tar.gz
```

The wheel bundles the Python package, Alembic configuration and migrations
(`bioseclab/_bundled/`), and the LabRange synthetic fixture catalogue, so
database migration and `bioseclab demo` work without a source tree. The wheel
does **not** bundle the web frontend build. Build the UI from the source
checkout with `cd frontend && bun install --frozen-lockfile && bun run build`,
or point `BIOSECLAB_FRONTEND_DIST_DIR` at a built `dist` directory.

The release candidate was tested from the built wheel in a fresh virtual
environment with **exact pinned runtime dependencies** exported from the lock
file (offline install using cached wheels):

```bash
uv build
uv export --frozen --no-dev --no-hashes --no-emit-project -o /tmp/bioseclab-req.txt
uv venv /tmp/bioseclab-clean/venv --python 3.13
uv pip install --python /tmp/bioseclab-clean/venv/bin/python --offline --no-deps -r /tmp/bioseclab-req.txt
uv pip install --python /tmp/bioseclab-clean/venv/bin/python --offline --no-deps \
  dist/bioseclab-0.1.0rc1-py3-none-any.whl
/tmp/bioseclab-clean/venv/bin/bioseclab version   # prints 0.1.0rc1
```

When online, `uv pip install dist/bioseclab-0.1.0rc1-py3-none-any.whl` in a
Python 3.13 virtual environment resolves the same locked dependency versions.
For an offline install on another machine, prepare wheels or a wheelhouse from
the same `uv.lock` and `uv export` output beforehand.

Pinned tool versions: Python 3.13 (3.13.16 on the Windows release host,
3.13.18 on the Linux host), `uv` 0.14.0, Bun 1.4.2, OpenSSL from the host.
Build artifacts are not bit-for-bit reproducible across environments
because of tar metadata and build timestamps; dependency versions, lockfiles,
migrations, schemas, SBOM, and checksums are the reproducibility contract.

## Installation options

### Option A: source checkout (full workbench, recommended)

```bash
uv sync --frozen
cp .env.example .env          # optional; defaults work locally
(cd frontend && bun install --frozen-lockfile && bun run build)
uv run bioseclab db upgrade
uv run bioseclab demo --output-dir ./data/demo-run
uv run bioseclab serve        # http://127.0.0.1:8000
```

`bioseclab serve` binds only loopback addresses (`127.0.0.1`, `localhost`,
`::1`); non-loopback values are rejected at startup. The backend serves the
built frontend from `BIOSECLAB_FRONTEND_DIST_DIR` (default `frontend/dist`).

### Option B: wheel installation (API/CLI, optional frontend directory)

Install the wheel as above, set `BIOSECLAB_DATA_DIR` and
`BIOSECLAB_DATABASE_URL` (for example `sqlite:////var/lib/bioseclab/bioseclab.sqlite3`),
then run `bioseclab db upgrade`, `bioseclab demo --output-dir /tmp/demo-run`,
and `bioseclab serve`. Copy a built `frontend/dist` into a local path and set
`BIOSECLAB_FRONTEND_DIST_DIR` if the web UI is needed.

### Option C: release packages (no Python or Bun setup)

| Artifact | Contents | How to start |
|---|---|---|
| `release/BioSecLab-0.1.0rc1-share.zip` | `START-HERE.txt`, clean source tree, Windows portable package, Linux AppImage, `SHA256SUMS.txt` | Extract, then follow `START-HERE.txt`. |
| `release/BioSecLab-0.1.0rc1-windows-x64-portable.zip` | `BioSecLab.exe` launcher, `uv`-managed CPython 3.13 runtime with the locked Windows wheels (including `pywebview`), `bioseclab` wheel, built frontend, CMD/PowerShell launchers and per-user installer | Extract, then double-click `BioSecLab.exe` or run `Install-BioSecLab.cmd` for shortcuts. |
| `release/BioSecLab-0.1.0rc1-macos-<arch>.zip` / `.dmg` | `BioSecLab.app` with a `uv`-managed CPython 3.13 runtime, locked wheels (including `pywebview` and pyobjc), `bioseclab` wheel, built frontend, `bioseclab.icns`, `launcher.sh`, `README-MACOS.txt` | Move `BioSecLab.app` to Applications and open it. Built by `packaging/macos/build-app.sh`; not built on the Windows release host (see the macOS section). |
| `release/BioSecLab-0.1.0rc1-x86_64.AppImage` | Bundled CPython 3.13, runtime dependencies, `bioseclab` wheel, built frontend, `.desktop` entry and icon | `chmod +x` and run it; use `APPIMAGE_EXTRACT_AND_RUN=1` if FUSE is unavailable. |
| `release/BioSecLab-0.1.0rc1-source-template.zip` | Clean repository source (backend, frontend source, tests, docs, packaging assets, SBOM) without build output or release binaries | Extract, run `uv sync --frozen`, build the frontend with `cd frontend && bun install --frozen-lockfile && bun run build`, then `uv run bioseclab launch`. |

Windows details:

- Requirements: Windows 10 or 11 x64. No administrator rights are needed.
- Data directory: `%LOCALAPPDATA%\BioSecLab\data`.
- `Install-BioSecLab.cmd` runs `Install-BioSecLab.ps1`, copies the folder to
  `%LOCALAPPDATA%\Programs\BioSecLab`, and creates Desktop and Start Menu
  shortcuts.
- `Start-BioSecLab.cmd` keeps the console open when an error occurs and is the
  best way to capture a Windows error log.
- `packaging/windows/BioSecLab.iss` is an Inno Setup script that builds a
  single `BioSecLab-Setup-0.1.0rc1.exe` installer on Windows with
  `ISCC.exe packaging\windows\BioSecLab.iss`. It was not compiled for this
  release candidate; use the portable package or `Install-BioSecLab.cmd`.
- OpenSSL and external bioinformatics tools (`file`, `gzip`, `seqkit`,
  `bcftools`, `samtools`) are not bundled. Synthetic demos, artifact intake,
  Sentinel built-in checks, workflow import, policy evaluation, the web
  workbench, and Chaos Lab synthetic runs work without them. Gate signed
  export needs OpenSSL and `BIOSECLAB_GATE_SIGNING_EXECUTABLE` set to the full
  path of `openssl.exe`.
- The Podman backend is unavailable on Windows and fails closed with a clear
  message.
- The executables are unsigned. Windows code signing requires a paid
  certificate or service (for example Azure Trusted Signing, an OV/EV
  certificate, or Microsoft Store submission), so this release is not signed
  and SmartScreen may show a warning. Check SHA-256 checksums from the release
  page or `SHA256SUMS.txt` before running the files.
- Build and verification status: the Windows folder is rebuilt by
  `packaging/windows/build-portable.ps1` from a `uv`-managed CPython 3.13
  runtime, the locked runtime wheels, the freshly built `bioseclab` wheel, the
  built frontend, and a `BioSecLab.exe` launcher compiled with MSYS2 UCRT64
  `gcc` (or MSVC `cl`). On Windows 11 x64, `BioSecLab.exe`,
  `Start-BioSecLab.cmd`, the health endpoint, the workbench HTML and security
  headers, `/api/docs` returning 404, and `bioseclab doctor` were checked from
  the rebuilt package; the desktop window, path-picker endpoint, and
  backup/restore were checked in the previous build with the same launcher and
  runtime layout. The Inno Setup script was not compiled and the executables
  are not code-signed. Report Windows issues with the output from
  `Start-BioSecLab.cmd`.

### Building release packages

The packaging scripts are committed so release artifacts can be rebuilt from a
clean checkout. Each script builds the frontend, builds the `bioseclab` wheel
with `uv build`, installs the locked runtime dependencies into a bundled
Python runtime, and writes checksums.

| Target | Script | Requirements | Output |
|---|---|---|---|
| Windows x64 portable | `packaging/windows/build-portable.ps1` | Windows 10/11 with PowerShell 5.1+, `uv` 0.14.0, Bun 1.4.2, and a C compiler (`gcc` from MSYS2 UCRT64 or MSVC `cl`; set `BIOSECLAB_WINDOWS_COMPILER` to override) | `release/windows/BioSecLab-<version>-windows-x64-portable.zip` with forward-slash zip entries |
| macOS arm64 / x86_64 | `packaging/macos/build-app.sh` | macOS 12+ with Xcode command line tools (`codesign`, `hdiutil`, `ditto`, `plutil`), `uv`, Bun | `release/macos/BioSecLab.app`, `.zip`, `.dmg`, `README-MACOS.txt`, `SHA256SUMS.txt` |
| Linux x86_64 | `packaging/linux/build-appimage.sh` | Linux with `uv`, Bun, `curl`, `file`, and network access to download `appimagetool` (or a pre-set `APPIMAGETOOL`) | `release/BioSecLab-<version>-x86_64.AppImage` and `.sha256` |

Signing is optional and not free on either desktop platform:

- **Windows:** `BioSecLab.exe` is not signed. Signing requires a paid
  certificate or service; add a signing step in your own release pipeline if
  you have one.
- **macOS:** `build-app.sh` applies a free ad-hoc signature
  (`codesign --sign -`) by default. Set `MACOS_SIGN_IDENTITY` to a Developer
  ID Application identity (paid Apple Developer Program) to sign for
  distribution, and `MACOS_NOTARY_PROFILE` (a `xcrun notarytool` keychain
  profile) to also notarize and staple the disk image. Without these,
  Gatekeeper shows the standard unidentified-developer warning on first
  launch.

GitHub Actions workflows automate the same steps:
`.github/workflows/ci.yml` runs backend, frontend, and macOS app smoke jobs;
`.github/workflows/release.yml` (triggered by a `v*` tag) runs the full
verification, builds Windows, macOS (arm64 and x86_64), and Linux AppImage
packages, and publishes them with checksums and a source archive on the GitHub
Release. These workflows were added on 2026-12-22 and were not executed in the
Windows release environment.

### macOS app bundle

`packaging/macos/build-app.sh` builds `BioSecLab.app` with this layout:

```text
BioSecLab.app/Contents/
  Info.plist            bundle id dev.bioseclab.app, macOS 12.0+, version substituted at build time
  MacOS/BioSecLab       launcher.sh: strips -psn_* args, sets BIOSECLAB_FRONTEND_DIST_DIR, runs the bundled Python
  Resources/bioseclab.icns
  Resources/runtime/    uv-managed CPython 3.13 runtime with locked wheels
  Resources/app/        bioseclab wheel and frontend/dist
```

The app uses the native WKWebView window through `pywebview`, falls back to
the default browser, stores data in
`~/Library/Application Support/BioSecLab/data`, and supports the native file
and folder picker through `osascript`. The build script runs `plutil -lint`
and `codesign --verify` when a Mac is available. On this release host (Windows
11) the script was syntax-checked with `bash -n` only; the macOS app has not
yet been run on macOS hardware. See `packaging/macos/README-MACOS.txt` for
end-user instructions and Gatekeeper notes.

Desktop launch behavior (AppImage, Windows launcher, and `bioseclab launch`):

```bash
uv run bioseclab launch --no-browser --port 9000
```

- The launcher uses `http://127.0.0.1:<port>` by default, replaces a busy port
  with a free loopback port, prints the URL, and opens the workbench when it
  is ready.
- Window order: a native window through `pywebview` when installed and a
  graphical session is available (Edge WebView2 on Windows, WebKit on macOS);
  otherwise a standalone Chromium/Edge app window (`--app=`) with a dedicated
  profile under `<data_dir>/app-window`; otherwise the default browser.
- `--browser` forces the default browser. `--no-browser` starts the server
  only. Closing the native window or app window stops the server.
- For `launch`, data defaults to `~/.local/share/bioseclab` (or
  `$XDG_DATA_HOME/bioseclab`) on Linux, `%LOCALAPPDATA%\BioSecLab\data` on
  Windows, and `~/Library/Application Support/BioSecLab/data` on macOS unless
  `BIOSECLAB_DATA_DIR` / `BIOSECLAB_DATABASE_URL` are set.
- `serve` keeps the source-checkout default `./data` and does not open a
  window or browser.
- `packaging/linux/AppRun` and `packaging/linux/bioseclab.desktop` are the
  sources copied into the AppDir before the AppImage is assembled.
- The rebuilt AppImage was smoke-tested with `APPIMAGE_EXTRACT_AND_RUN=1` on
  WSL Ubuntu 24.04: `/api/v1/health`, `/` (workbench HTML), and the
  cross-origin rejection of `POST /api/v1/system/select-path` behaved as
  expected. A native FUSE mount on Fedora KDE Plasma was not tested in this
  environment.

### Health check and doctor

`GET /api/v1/health` reports API, database, execution mode, plugin count, and
job manager state. For a local preflight check run:

```bash
uv run bioseclab doctor
uv run bioseclab doctor --json
```

`doctor` prints OK/WARNING/ERROR rows for the data directory, database
migration head, built frontend, execution mode and allow-lists, loopback port
availability, OpenSSL, Gate signing configuration, and optional external
tools, then exits non-zero only on errors. It never changes data.

### Sample policy and synthetic demo

A sample local Gate policy is provided at
`examples/policies/lab-standard-1.0.0.json`. Enable it with:

```bash
export BIOSECLAB_GATE_POLICY_DIR=./examples/policies
uv run bioseclab gate policies
uv run bioseclab gate evaluate <gate-id> --policy lab-standard@1.0.0
```

The one-command synthetic demo is:

```bash
uv run bioseclab demo --output-dir ./data/demo-run
```

It verifies the LabRange synthetic catalogue, intakes the synthetic
`reads.fastq`, runs Sentinel, imports a synthetic completed workflow run, runs
the `truncated-input-copy` Chaos Lab experiment, evaluates the default Gate
policy, and writes `demo_report.json`. All data is synthetic. Passing selected
checks does not prove safety or scientific correctness.

## Data directories

All durable state is under `BIOSECLAB_DATA_DIR` (default `./data`) unless an
option overrides it. Directories are created with mode `0700`; quarantined and
approved files are stored read-only (`0400`) under content-addressed names.

| Path | Contents | Backup |
|---|---|---|
| `<data>/bioseclab.sqlite3` | SQLite database: artifacts, jobs, analysis runs, workflow runs, gate records, audit events | Yes, via SQLite online snapshot (`database/bioseclab.sqlite3` in the archive) |
| `<data>/artifact-store/quarantine/` | Immutable ingested artifact bytes (content-addressed), including Gate intakes | Yes |
| `<data>/artifact-store/approved/` | Approved Gate artifact copies | Yes |
| `<data>/artifact-store/exports/` | Signed Gate export bundles and export records' files | Yes |
| `<data>/artifact-store/working/` | Per-analysis temporary working copies | No, transient and excluded |
| `<data>/artifact-store/quarantine/.incoming/` | In-progress intake files | No, transient and excluded |
| `<data>/report-bundles/` | Bundles created through the reporting API (or `BIOSECLAB_REPORT_BUNDLE_DIR`) | Included if under the data directory |
| `<data>/trust/` | Local PEM trust roots (or `BIOSECLAB_GATE_TRUST_DIR`) | Included if under the data directory |
| `<data>/chaos-kill-switch.json` | File-backed Chaos Lab kill switch (or configured path) | Included if under the data directory |
| `<data>/gate-workspaces/`, `<data>/chaos-workspaces/`, `<data>/execution-workspaces/` | Transient execution workspaces | No, excluded |

Files outside the data directory are administrator-managed and are **not**
included in backups: signing certificate and private key paths, Gate policy
directories, plugin manifest directories, `.env`, LabRange fixture directories,
and frontend build directories. Back them up separately with their own access
controls. Never store private keys or secrets in the data directory, reports,
or logs.

No log files are written by BioSecLab itself under the data directory; see
[Log retention](#log-retention).

## Backup and restore

BioSecLab builds a consistent SQLite snapshot with the SQLite backup API and
packs it with durable data-directory files into a gzip-compressed tar archive
with a SHA-256 manifest. The archive is written with mode `0600` through a
temporary file and atomic rename. Backups are **not encrypted**; protect the
archive media and transport.

Back up (the database must already exist; run `bioseclab db upgrade` first):

```bash
export BIOSECLAB_DATA_DIR=/var/lib/bioseclab
export BIOSECLAB_DATABASE_URL=sqlite:////var/lib/bioseclab/bioseclab.sqlite3
bioseclab admin backup --output /var/backups/bioseclab-2026-12-21.tar.gz
```

Restore into a **new or empty** directory (the command refuses a non-empty
target and does not overwrite live data):

```bash
bioseclab admin restore /var/backups/bioseclab-2026-12-21.tar.gz \
  --target-data-dir /var/lib/bioseclab-restored
# Then point configuration at the restored directory:
export BIOSECLAB_DATA_DIR=/var/lib/bioseclab-restored
export BIOSECLAB_DATABASE_URL=sqlite:////var/lib/bioseclab-restored/bioseclab.sqlite3
bioseclab artifact list
bioseclab gate list
```

Restore checks every archive member before publishing it: canonical relative
paths only (no absolute paths, `..`, backslashes, or NUL bytes), regular files
only (no symlinks, hardlinks, or devices), bounded member count and total size,
manifest listed/unlisted file checks, per-file SHA-256 and size checks, and an
SQLite `PRAGMA integrity_check` on the restored database. The archive is staged
in a hidden sibling directory and atomically renamed into place.

Operational rules:

1. Stop the backend or ensure no writes are in flight before a manual backup
   when consistency with other external services matters; the SQLite snapshot
   itself is transactionally consistent.
2. Test restores into a scratch directory periodically. The release rehearsal
   restored the demo data into a new directory and verified artifact and Gate
   lists and stored file digests.
3. For a cutover, stop the backend, restore to a new directory, start the
   backend pointed at the restored directory, then verify health and records.
4. Keep multiple backup generations and set retention according to local
   policy. BioSecLab does not rotate or delete backups.
5. A copy of the data directory without the SQLite backup API can be
   inconsistent if writes are active. Prefer `bioseclab admin backup`.
6. Backup support is SQLite-only. PostgreSQL is not a supported deployment in
   v0.1.

### Tested lifecycle rehearsal (2026-12-21)

These steps were executed successfully with the installed wheel on the release
host:

- **Clean install:** fresh venv, offline install of pinned runtime
  requirements and `bioseclab-0.1.0rc1-py3-none-any.whl`; `bioseclab version`
  printed `0.1.0rc1`.
- **Clean database and demo:** `bioseclab db upgrade` created the schema;
  `bioseclab demo --output-dir .../demo-run` verified the bundled LabRange
  catalogue (`fixture_catalogue_valid=true`), ran Sentinel, workflow import,
  Chaos Lab (`PASS`), and Gate evaluation (`WARNING`, expected without external
  tools), and wrote `demo_report.json`.
- **Backup:** `bioseclab admin backup --output .../demo-backup.tar.gz` produced
  a 3-file archive (database snapshot plus artifact-store quarantine and
  approved/gate state) with SHA-256 `e688d6af3e079859182bf80f913c4e7268648cbc54def081c319fb88a07c48c8`
  for the database snapshot.
- **Restore:** `bioseclab admin restore ... --target-data-dir .../restored`
  passed all manifest, path, digest, and SQLite integrity checks; restored
  `artifact list` and `gate list` returned the demo artifact and Gate intake,
  and stored artifact SHA-256 matched.
- **Upgrade rehearsal:** a database created at Alembic revision
  `0002_finding_category` was upgraded with `bioseclab db upgrade` to
  `0003_gate_tables`; `alembic_version` reported `0003_gate_tables`, artifact
  ingestion and listing worked. Reinstalling the wheel in place
  (`uv pip install --reinstall ...`) kept `bioseclab version` at `0.1.0rc1`.
- Automated equivalents of backup/restore, tamper rejection, traversal and
  symlink rejection, non-SQLite rejection, and sample policy loading are in
  `tests/test_release_ops.py`.

## Upgrades and migrations

Database schema changes use Alembic migrations (`migrations/versions/`):
`0001_initial_schema`, `0002_finding_category`, and `0003_gate_tables`.
Alembic scripts and `alembic.ini` are bundled in the wheel.

Upgrade procedure:

1. Take a backup with `bioseclab admin backup --output ...` and verify the
   archive path and size.
2. Stop the running backend.
3. Install the new release: source checkout `uv sync --frozen` (and rebuild
   the frontend), or install the new wheel in the virtual environment
   (`uv pip install --upgrade dist/bioseclab-<version>-py3-none-any.whl`).
4. Apply migrations explicitly: `bioseclab db upgrade` (or let backend startup
   apply them when `BIOSECLAB_AUTO_MIGRATE=true`; explicit upgrade is easier
   to audit). `uv run alembic upgrade head` also works in a source checkout.
5. Check `bioseclab version`, start the backend, and check
   `GET /api/v1/health` plus the main lists (`artifact list`, `gate list`).
6. Read `CHANGELOG.md` for contract or configuration changes. New settings have
   safe defaults; see `.env.example`.

Rollback in v0.1 is restore of the pre-upgrade backup, not a downgrade
migration. Do not edit `alembic_version` by hand. Forward migrations are tested
from an empty database in CI and were rehearsed locally from revision `0002` to
`0003`. Releases must never edit an already released migration; add a new
revision instead.

## Podman setup

The rootless Podman execution backend is the preferred stronger isolation
layer for allow-listed external tools and Chaos Lab container mode. It is
optional; built-in Sentinel checks and local mode work without it. Containers
are a defence layer, not proof of complete isolation.

1. Install rootless Podman and confirm it works for your user:

   ```bash
   podman --version
   podman info
   ```

   Rootless Podman needs subordinate UID/GID ranges configured for the user
   (`/etc/subuid`, `/etc/subgid`) on most distributions. Follow the Podman
   documentation for your OS/user setup. Do not run Podman as root.

2. Pre-pull required images while online so later operation stays offline:

   ```bash
   podman pull <registry>/<image>@sha256:<64-hex-digest>
   podman image exists <registry>/<image>@sha256:<64-hex-digest>
   ```

3. Configure BioSecLab:

   ```bash
   export BIOSECLAB_EXECUTION_MODE=podman
   export BIOSECLAB_EXECUTION_ALLOWED_IMAGES=<registry>/<image>@sha256:<64-hex-digest>
   # Chaos Lab container mode additionally requires matching image and digest:
   export BIOSECLAB_CHAOS_CONTAINER_IMAGE=<registry>/<image>
   export BIOSECLAB_CHAOS_CONTAINER_DIGEST=<64-hex-digest>
   ```

   Only digest-pinned references in `BIOSECLAB_EXECUTION_ALLOWED_IMAGES` are
   accepted. If no allow-listed image is configured, execution is refused
   rather than falling back to weaker isolation. Configure the container image
   to include the allow-listed tools you need; Sentinel's external adapters
   run inside the container only through the configured executable allow-list.

4. The backend builds explicit Podman argument arrays (no shell): no network
   by default, read-only root and input mounts, non-root user, dropped
   capabilities, CPU/memory/PID limits, and timeouts. Verify your Podman
   version accepts these flags before production use.

**Verification status:** in the release environment, only rootless Podman
6.2.1 CLI was present with no suitable digest-pinned tool image. Unit tests use
a fake Podman executable to check hardened argument construction and allow-list
rejection. **Real Podman container execution remains unverified in this
release candidate.** Test it in your environment before relying on container
isolation.

## Optional Docker compatibility

Docker is **not** a supported execution backend in v0.1. BioSecLab invokes the
`podman` executable directly with rootless, hardened arguments. Docker Engine,
Docker Compose, Docker Desktop, and container-orchestrated deployments are not
tested or supported. Where Podman's Docker-compatible CLI/socket is installed,
other tooling may use it, but BioSecLab itself still requires `podman` and will
not use `docker` as a fallback. Running the BioSecLab backend itself inside a
container is not a supported packaging mode in v0.1; install it on the host as
described above.

## Offline mode

BioSecLab makes no runtime network calls: no telemetry, cloud services, remote
fonts, or external assets (the frontend is static and local). To operate fully
offline:

- **Install offline:** prepare Python wheels from the exact pinned lock
  (`uv export --frozen --no-dev --no-hashes --no-emit-project`) and Bun's
  offline cache or vendored `node_modules` ahead of time, or use the tested
  wheel-plus-pinned-requirements flow with `uv --offline`.
- **External tools:** install `file`, `gzip`, `seqkit`, `bcftools`, `samtools`,
  and `openssl` locally, then allow-list only what you need via
  `BIOSECLAB_EXECUTION_ALLOWED_EXECUTABLES`. Missing tools are reported as
  `NOT_RUN`, never as `PASS`.
- **Podman images:** pre-pull digest-pinned images while online; at runtime
  BioSecLab does not pull images.
- **Signing and trust:** generate certificates/keys locally with OpenSSL and
  distribute public trust roots by removable media or another offline channel.
  Verification needs no network and no database.
- **LabRange fixtures:** bundled in the wheel; for a source or copied install,
  set `BIOSECLAB_LABRANGE_FIXTURE_DIR` to the catalogue directory.
- **No CDN assets:** the served workbench uses a strict Content-Security-Policy
  (`script-src 'self'`, `style-src 'self' 'unsafe-inline'`), all scripts are
  local files (including `/theme-init.js`), and the FastAPI Swagger UI at
  `/api/docs` is disabled because it loads CDN assets. The OpenAPI schema is
  served at `/api/v1/openapi.json`. API responses send
  `Cache-Control: no-store`; all HTTP responses send
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, and a restrictive `Permissions-Policy`.
- **Demo, benchmarks, SBOM, notices:** all run offline on synthetic data:
  `uv run bioseclab demo --output-dir ./data/demo-run`,
  `uv run python scripts/benchmark_sentinel.py --output /tmp/bench.json`,
  `uv run python scripts/generate_sbom.py --check`,
  `python3 -I examples/reports/validate_examples.py`.

Network isolation is not enforced by the local subprocess backend; use host
egress controls or the Podman backend where network isolation is required.

## Log retention

- BioSecLab v0.1 writes **no application log files** by default. Backend
  (uvicorn) and CLI messages go to the terminal/stderr, and Alembic migration
  messages go to stderr. Capture and rotate them with the host service manager
  (for example `systemd`/`journald`) or shell redirection plus `logrotate`.
- Audit events are stored in the SQLite `audit_events` table, append-only at the
  application layer. Their retention follows database backups: keep backup
  generations according to your local retention policy. There is no automatic
  audit pruning in v0.1.
- API-created report bundles (`<data>/report-bundles/`) and Gate export
  bundles (`<data>/artifact-store/exports/`) are not automatically deleted.
  Define an operator retention policy for exports, backups, and old working
  data, and remove them only when no job is using them.
- Transient workspaces (`artifact-store/working`, `.incoming`,
  `gate-workspaces`, `chaos-workspaces`, `execution-workspaces`) are normally
  cleaned per operation. After a hard crash, stale entries can remain; remove
  them only while the backend is stopped.
- Logs and audit details are redacted for known secret patterns, but redaction
  is best-effort. Do not enable debug logging of request bodies, secrets, or
  private keys. Protect captured logs with the same care as the data directory.

## Plugin installation and trust

BioSecLab plugins are strict declarative manifests, not executable code
loaded into the backend. Built-in plugins (`bioseclab.sentinel`,
`bioseclab.workflow-assurance`, `bioseclab.gate`, and eight
`bioseclab.chaos.*` scenario plugins) are trusted built-ins.

To install a local plugin manifest:

1. Review the JSON manifest and any referenced tool against
   `docs/plugins/README.md` and `docs/plugins/example-plugin.json`.
2. Place regular, non-symlink `*.json` files in a directory owned by the
   operator with restricted permissions.
3. Set `BIOSECLAB_PLUGIN_MANIFEST_DIR=/path/to/plugins`. Invalid manifests fail
   startup. Registration never executes referenced executables.
4. Local manifests cannot claim built-in trust, use built-in execution,
   shadow built-in plugin IDs, or silently expand permissions, capabilities,
   or network requirements. Tools referenced by plugins still need explicit
   executable allow-listing.
5. Plugin code is not loaded or executed in v0.1; there is no plugin
   marketplace or remote installation. Remove a manifest file and restart to
   uninstall.

## Supported formats and tools

- **Artifact formats (built-in):** FASTQ, FASTA, VCF 4.x, BAM. Unknown or
  unsupported formats are reported explicitly (`NOT_RUN`/`NEEDS_REVIEW`), not
  as passing.
- **Archive inspection (no extraction):** ZIP, TAR, gzip, bzip2, xz, and nested
  combinations, with bounded entries, depth, expanded bytes, and compression
  ratio checks. Other archive types return `ARCHIVE_UNSUPPORTED`.
- **Workflow evidence:** read-only Nextflow and Snakemake metadata/report/log
  import and an explicit `run-metadata.json` contract. BioSecLab does not run
  workflow managers.
- **External tools (optional, allow-listed):** `file`, `gzip`, `seqkit`,
  `bcftools`, `samtools` for Sentinel adapters; `openssl` for Gate/report CMS
  signing and verification; `podman` for container execution; a trusted Python
  executable (or configured `BIOSECLAB_CHAOS_PYTHON_EXECUTABLE`) for local
  Chaos Lab synthetic pipeline runs.
- **Frontend:** static React + TypeScript build served by the backend; no
  remote assets.
- **Deferred:** RAR/7z, additional bioinformatics formats, workflow execution,
  PDF reports, multi-user RBAC, PostgreSQL migration path beyond
  SQLAlchemy-compatible design, HPC/Apptainer, Kubernetes, cloud services, and
  plugins that load executable code. See [limitations.md](limitations.md) and
  [scope.md](scope.md) and [ROADMAP.md](../ROADMAP.md).

## Known limitations

See [limitations.md](limitations.md) for the full list. Key operational limits for v0.1:

- Single-user loopback API with no authentication; any process under the
  operator account can use the API and read data files.
- No encryption at rest or in backups/exports; rely on OS permissions, disk
  encryption, and protected backup media.
- Containers and the local subprocess backend are defence layers, not proof of
  complete isolation; real Podman execution is not yet integration-tested.
- Adapter behavior is tested with synthetic executable stubs. Real `seqkit`, `bcftools`, and `samtools` binaries were not available during release testing, so their output compatibility is not yet verified.
- A passing check or valid signature does not prove safety, scientific
  correctness, or regulatory compliance.
- Known-advisory dependency scans and static analysis results are recorded
  in the release notes. Container image scanning, Semgrep, Trivy, dynamic web
  scanning, and a penetration test were not run. Known-advisory scans do not
  prove the absence of vulnerabilities. See [SECURITY.md](../SECURITY.md) and
  [threat-model.md](security/threat-model.md).
- Automated browser tests and cross-browser visual review are not part of the
  test suite; the built workbench was smoke-tested in Chromium at 1440 px
  during release checks. The Windows portable package was smoke-tested on
  Windows 11 x64; the Inno Setup script was not compiled and the installer was
  not exercised as an installed application. The AppImage was tested via
  extract-and-run, not a native FUSE mount. The macOS app script was
  syntax-checked but not run on macOS hardware in this environment, and its
  build/smoke jobs exist only in the GitHub Actions workflows.

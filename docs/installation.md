# Installation

BioSecLab runs on one local machine and needs no network at runtime. This guide covers the release packages and a source checkout. For build scripts, artifact contents, and platform details, see [Packaging and local operations](packaging.md).

## Prerequisites

To run a release package:

- 64-bit Windows 10/11, Linux x86_64, or macOS 12 or newer (Apple Silicon or Intel). No Python or Node.js installation is needed.
- On Windows, the native window uses the Microsoft Edge WebView2 Runtime. It is included with Windows 11 and current Windows 10 updates. Without it, BioSecLab falls back to an Edge or Chrome app window or the default browser. On macOS the app uses the system WebKit view.
- Release files are not code-signed (Windows and Apple signing certificates are paid). Windows SmartScreen or macOS Gatekeeper may show a warning. Verify the SHA-256 checksums from the release page before running them.

To run from source:

- Python 3.13 through [uv](https://docs.astral.sh/uv/) 0.14 or newer
- Bun 1.4 or newer for the frontend
- Rootless Podman (optional, Linux only, for the Podman execution backend)

## Quick start: release packages

Download a package from the [Releases](../../../releases) page, or use the share package `BioSecLab-0.1.0rc1-share.zip`. The share package contains the clean source tree, the Windows portable package, the Linux AppImage, `START-HERE.txt`, and `SHA256SUMS.txt`.

### Windows x64 (portable)

1. Extract the zip with Windows Explorer.
2. Open `BioSecLab-0.1.0rc1-windows-x64\` and double-click `BioSecLab.exe`.
3. Keep the console window open. BioSecLab opens in its own window. Close that window or press Ctrl+C in the console to stop the local server.

To add Desktop and Start Menu shortcuts, run `Install-BioSecLab.cmd`. No administrator rights are needed. Data is stored in `%LOCALAPPDATA%\BioSecLab\data`. See `README-WINDOWS.txt` in the package for Windows details.

### macOS (arm64 or x86_64)

1. Download `BioSecLab-0.1.0rc1-macos-arm64.dmg` (Apple Silicon) or `BioSecLab-0.1.0rc1-macos-x86_64.dmg` (Intel), or the matching `.zip`.
2. Open the disk image and drag `BioSecLab.app` into Applications.
3. The app is ad-hoc signed and not notarized. On first launch, open System Settings → Privacy & Security and click **Open Anyway** for BioSecLab (or right-click the app and choose **Open** on macOS 12–14).
4. Data is stored in `~/Library/Application Support/BioSecLab/data`.

The macOS app is built by `packaging/macos/build-app.sh` on a Mac or by the Release workflow. The script was not run on macOS hardware during the Windows release check. See `packaging/macos/README-MACOS.txt` for details.

### Linux x86_64 (AppImage)

```bash
chmod +x BioSecLab-0.1.0rc1-x86_64.AppImage
./BioSecLab-0.1.0rc1-x86_64.AppImage
```

If your desktop does not support the AppImage FUSE mount, run:

```bash
APPIMAGE_EXTRACT_AND_RUN=1 ./BioSecLab-0.1.0rc1-x86_64.AppImage
```

### Clean source template

`BioSecLab-0.1.0rc1-source-template.zip` contains the clean source tree without build output or release binaries. Extract it, then follow the source instructions below.

## From source

```bash
# Backend dependencies (creates .venv from uv.lock)
uv sync --frozen

# Example configuration (optional; defaults work for local use)
cp .env.example .env

# Frontend dependencies
cd frontend
bun install --frozen-lockfile
cd ..
```

Start the backend and open the workbench:

```bash
uv run bioseclab launch
```

`launch` picks a free local port, opens the workbench in a desktop window (or the default browser when no window option is available), and stores data in a per-user data directory. Use `uv run bioseclab launch --browser` to open the default browser, or `--no-browser` to only start the local server. To bind a fixed port instead:

```bash
uv run bioseclab serve
# http://127.0.0.1:8000
```

Check that the server is running:

```bash
curl http://127.0.0.1:8000/api/v1/health
```

For preflight checks, run:

```bash
uv run bioseclab doctor
uv run bioseclab doctor --json
```

The doctor is read-only and reports OK, WARNING, or ERROR for the data directory, database schema revision, built frontend, execution mode, loopback port availability, OpenSSL, Gate signing configuration, and optional external tools.

## First run and demo

To run the full synthetic demonstration after installation:

```bash
uv run bioseclab demo --output-dir ./data/demo-run
```

This verifies the LabRange catalogue, runs Sentinel intake and analysis, imports a read-only workflow run, runs a Chaos Lab experiment, evaluates a Gate policy, and writes `demo_report.json`. All generated files are labelled as synthetic. For module commands and workbench flows, continue with [Usage](usage.md).

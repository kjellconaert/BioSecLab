BioSecLab - macOS package
=========================

BioSecLab is a local-first workbench for scientific pipeline assurance and
testing. It runs on your Mac only and sends nothing to external services.
All data in examples, demos, and tests is synthetic. Passing checks or valid
signatures do not prove that a file is safe, scientifically correct, or
compliant.

Requirements
------------
- macOS 12 (Monterey) or newer.
- Apple Silicon (arm64) or Intel (x86_64), matching the package file name.
- No Python, Node.js, or administrator rights are needed.

Install
-------
1. Open BioSecLab-<version>-macos-<arch>.dmg (or unzip the .zip file).
2. Drag BioSecLab.app into the Applications folder.
3. Open BioSecLab from Applications.

First launch and Gatekeeper
---------------------------
This build is signed with an ad-hoc signature. It is not signed with an Apple
Developer ID and not notarized, because that needs a paid Apple Developer
Program membership. On first launch macOS may say that the app cannot be
verified:
- Open System Settings > Privacy & Security, scroll down, and click "Open
  Anyway" for BioSecLab, then confirm. You only need to do this once.
- On macOS 12-14 you can also right-click BioSecLab.app and choose Open.

Only continue if you trust the source of this file. Verify the download with
SHA256SUMS.txt (shasum -a 256 BioSecLab-<version>-macos-<arch>.dmg).

What happens when BioSecLab starts
----------------------------------
1. BioSecLab starts a local server on 127.0.0.1 (loopback only) and picks a
   free port when the default port 8000 is busy.
2. The workbench opens in a native desktop window (WKWebView through
   pywebview). If the native window cannot start, BioSecLab opens a browser
   tab instead.
3. Closing the BioSecLab window stops the local server.

Your data is stored in:
  ~/Library/Application Support/BioSecLab/data

Path fields in the workbench have "Choose file..." and "Choose folder..."
buttons that open the native macOS file dialog. Manual path entry also works.

What is not included
--------------------
- OpenSSL and external bioinformatics tools (file, gzip, seqkit, bcftools,
  samtools) are not bundled. Built-in checks, synthetic demos, artifact
  intake, workflow import, policy evaluation, and the web workbench work
  without them. Gate signed export needs OpenSSL and
  BIOSECLAB_GATE_SIGNING_EXECUTABLE when it is not on PATH.
- The Podman container backend is Linux-only in v0.1. macOS uses the local
  execution backend (weak isolation, allow-listed tools only).
- There is no telemetry, auto-update, or cloud sync.

Build from source
-----------------
On a Mac with Xcode command line tools and uv (https://docs.astral.sh/uv/):
  git clone <repository>
  cd <repository>
  bash packaging/macos/build-app.sh

Optional Developer ID signing and notarization (paid Apple Developer Program):
  export MACOS_SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)"
  export MACOS_NOTARY_PROFILE="bioseclab-notary"   # xcrun notarytool store-credentials
  bash packaging/macos/build-app.sh

The script writes BioSecLab-<version>-macos-<arch>.zip,
BioSecLab-<version>-macos-<arch>.dmg, README-MACOS.txt, and SHA256SUMS.txt to
release/macos/.

More documentation
------------------
- README.md
- docs/packaging.md
- docs/limitations.md
- docs/security/threat-model.md
- SECURITY.md

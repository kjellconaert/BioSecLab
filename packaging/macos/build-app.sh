#!/bin/sh
# Build the BioSecLab.app bundle for macOS from a source checkout.
#
# Run this script on macOS:
#   ./packaging/macos/build-app.sh [--output-dir DIR] [--no-dmg]
#
# The script needs `uv` (https://docs.astral.sh/uv/). It downloads the pinned
# Python 3.13 runtime and macOS wheels during the build; the finished app runs
# fully offline. Bun is used to build the web frontend when frontend/dist is
# missing.
#
# Signing:
#   Default: ad-hoc signature (free; Gatekeeper still asks for confirmation
#   on first launch because the app is not notarized).
#   Optional: set MACOS_SIGN_IDENTITY to a "Developer ID Application"
#   identity (requires the paid Apple Developer Program) to sign with the
#   hardened runtime. Set MACOS_NOTARY_PROFILE to a notarytool keychain
#   profile to also notarize and staple the app.
#
# Output (default release/macos/):
#   BioSecLab-<version>-macos-<arch>.zip  (app bundle)
#   BioSecLab-<version>-macos-<arch>.dmg  (drag-to-Applications disk image)
#   README-MACOS.txt
#   SHA256SUMS.txt

set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUTPUT_DIR="$REPO_ROOT/release/macos"
MAKE_DMG=1

usage() {
    sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --output-dir)
            [ "$#" -ge 2 ] || { echo "error: --output-dir needs a value" >&2; exit 2; }
            OUTPUT_DIR="$2"
            shift 2
            ;;
        --no-dmg)
            MAKE_DMG=0
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ "$(uname -s)" != "Darwin" ]; then
    echo "error: build-app.sh must run on macOS. Use the Release workflow on GitHub to build the macOS app from another operating system." >&2
    exit 1
fi

command -v uv >/dev/null 2>&1 || {
    echo "error: uv is required. Install it from https://docs.astral.sh/uv/" >&2
    exit 1
}
command -v codesign >/dev/null 2>&1 || { echo "error: codesign is required (Xcode command line tools)." >&2; exit 1; }
command -v ditto >/dev/null 2>&1 || { echo "error: ditto is required." >&2; exit 1; }

ARCH="$(uname -m)"
case "$ARCH" in
    arm64|x86_64) ;;
    *) echo "error: unsupported macOS architecture: $ARCH" >&2; exit 1 ;;
esac

VERSION="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$REPO_ROOT/pyproject.toml" | head -n 1)"
[ -n "$VERSION" ] || { echo "error: could not read the version from pyproject.toml" >&2; exit 1; }
BUILD_VERSION="$(printf '%s' "$VERSION" | sed -n 's/^\([0-9][0-9.]*\).*/\1/p')"
[ -n "$BUILD_VERSION" ] || BUILD_VERSION="0"
APP_NAME="BioSecLab"
BUNDLE_NAME="$APP_NAME.app"
ZIP_NAME="$APP_NAME-$VERSION-macos-$ARCH.zip"
DMG_NAME="$APP_NAME-$VERSION-macos-$ARCH.dmg"

mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/bioseclab-macos-build.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT INT TERM

echo "==> Building BioSecLab $VERSION for macOS $ARCH"

if [ ! -f "$REPO_ROOT/frontend/dist/index.html" ]; then
    echo "==> Building the web frontend"
    command -v bun >/dev/null 2>&1 || {
        echo "error: frontend/dist is missing and Bun is not installed. Install Bun or build the frontend first." >&2
        exit 1
    }
    (cd "$REPO_ROOT/frontend" && bun install --frozen-lockfile && bun run build)
fi

echo "==> Building the Python wheel and requirements"
mkdir -p "$WORK/dist"
(cd "$REPO_ROOT" && uv build --wheel --out-dir "$WORK/dist")
WHEEL_PATH="$(ls "$WORK"/dist/bioseclab-*.whl | head -n 1)"
(cd "$REPO_ROOT" && uv export --frozen --no-dev --no-hashes --no-emit-project -o "$WORK/requirements.txt")

if [ -n "${BIOSECLAB_MACOS_PYTHON_DIR:-}" ]; then
    RUNTIME_SRC="$BIOSECLAB_MACOS_PYTHON_DIR"
else
    echo "==> Preparing the standalone Python runtime"
    uv python install 3.13 >/dev/null
    PYTHON_ROOT="$(uv python dir)"
    RUNTIME_SRC="$(ls -d "$PYTHON_ROOT"/cpython-3.13.* 2>/dev/null | head -n 1)"
fi
[ -x "$RUNTIME_SRC/bin/python3.13" ] || {
    echo "error: Python 3.13 runtime not found at $RUNTIME_SRC" >&2
    exit 1
}

APP_BUNDLE="$WORK/$BUNDLE_NAME"
RESOURCES="$APP_BUNDLE/Contents/Resources"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$RESOURCES/app"
echo "==> Copying the Python runtime"
cp -R "$RUNTIME_SRC" "$RESOURCES/runtime"

echo "==> Installing BioSecLab and macOS dependencies into the bundle"
uv pip install --python "$RESOURCES/runtime/bin/python3.13" --break-system-packages --no-deps -r "$WORK/requirements.txt"
uv pip install --python "$RESOURCES/runtime/bin/python3.13" --break-system-packages --no-deps --reinstall "$WHEEL_PATH"
find "$RESOURCES/runtime" -type d -name "__pycache__" -prune -exec rm -rf {} +
find "$RESOURCES/runtime/bin" -maxdepth 1 \( -name "bioseclab" -o -name "alembic" \) -exec rm -f {} + 2>/dev/null || true

echo "==> Assembling $BUNDLE_NAME"
cp -R "$REPO_ROOT/frontend/dist" "$RESOURCES/app/frontend"
sed -e "s/__VERSION__/$VERSION/g" -e "s/__BUILD_VERSION__/$BUILD_VERSION/g" \
    "$SCRIPT_DIR/Info.plist" > "$APP_BUNDLE/Contents/Info.plist"
printf 'APPL????' > "$APP_BUNDLE/Contents/PkgInfo"
cp "$SCRIPT_DIR/launcher.sh" "$APP_BUNDLE/Contents/MacOS/BioSecLab"
chmod 755 "$APP_BUNDLE/Contents/MacOS/BioSecLab"
if [ -f "$REPO_ROOT/packaging/assets/bioseclab.icns" ]; then
    cp "$REPO_ROOT/packaging/assets/bioseclab.icns" "$RESOURCES/bioseclab.icns"
fi

echo "==> Signing $BUNDLE_NAME"
if [ -n "${MACOS_SIGN_IDENTITY:-}" ]; then
    codesign --force --deep --options runtime --timestamp --sign "$MACOS_SIGN_IDENTITY" "$APP_BUNDLE"
else
    codesign --force --deep --sign - "$APP_BUNDLE"
fi
codesign --verify --deep --strict "$APP_BUNDLE"

echo "==> Packaging"
rm -f "$OUTPUT_DIR/$ZIP_NAME" "$OUTPUT_DIR/$DMG_NAME"
ditto -c -k --keepParent "$APP_BUNDLE" "$OUTPUT_DIR/$ZIP_NAME"
cp "$SCRIPT_DIR/README-MACOS.txt" "$OUTPUT_DIR/README-MACOS.txt"

if [ -n "${MACOS_NOTARY_PROFILE:-}" ]; then
    if [ -z "${MACOS_SIGN_IDENTITY:-}" ]; then
        echo "warning: MACOS_NOTARY_PROFILE is set without MACOS_SIGN_IDENTITY; skipping notarization." >&2
    else
        echo "==> Notarizing (this can take several minutes)"
        xcrun notarytool submit "$OUTPUT_DIR/$ZIP_NAME" --keychain-profile "$MACOS_NOTARY_PROFILE" --wait
        xcrun stapler staple "$APP_BUNDLE"
        rm -f "$OUTPUT_DIR/$ZIP_NAME"
        ditto -c -k --keepParent "$APP_BUNDLE" "$OUTPUT_DIR/$ZIP_NAME"
    fi
fi

if [ "$MAKE_DMG" -eq 1 ]; then
    echo "==> Building the disk image"
    STAGE="$WORK/dmg"
    mkdir -p "$STAGE"
    cp -R "$APP_BUNDLE" "$STAGE/$BUNDLE_NAME"
    cp "$SCRIPT_DIR/README-MACOS.txt" "$STAGE/README-MACOS.txt"
    ln -s /Applications "$STAGE/Applications"
    hdiutil create -volname "$APP_NAME $VERSION" -srcfolder "$STAGE" -ov -format UDZO \
        "$OUTPUT_DIR/$DMG_NAME" >/dev/null
fi

(
    cd "$OUTPUT_DIR"
    if command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$ZIP_NAME" README-MACOS.txt > SHA256SUMS.txt
        if [ -f "$DMG_NAME" ]; then
            shasum -a 256 "$DMG_NAME" >> SHA256SUMS.txt
        fi
    fi
)

echo "==> Done"
echo "    $OUTPUT_DIR/$ZIP_NAME"
[ "$MAKE_DMG" -eq 1 ] && echo "    $OUTPUT_DIR/$DMG_NAME"
echo "    $OUTPUT_DIR/README-MACOS.txt"

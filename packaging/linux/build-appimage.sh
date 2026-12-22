#!/bin/sh
# Build the BioSecLab AppImage for Linux x86_64 from a source checkout.
#
# Run this script on Linux x86_64:
#   ./packaging/linux/build-appimage.sh [--output-dir DIR]
#
# Requires uv (https://docs.astral.sh/uv/) and appimagetool (set
# APPIMAGETOOL to its path, or let the script download the continuous
# appimagetool-to a temporary folder when it is not on PATH). Bun is used to
# build the web frontend when frontend/dist is missing.
#
# Output (default release/):
#   BioSecLab-<version>-x86_64.AppImage

set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUTPUT_DIR="$REPO_ROOT/release"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --output-dir)
            [ "$#" -ge 2 ] || { echo "error: --output-dir needs a value" >&2; exit 2; }
            OUTPUT_DIR="$2"
            shift 2
            ;;
        -h|--help)
            sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            exit 2
            ;;
    esac
done

if [ "$(uname -s)" != "Linux" ] || [ "$(uname -m)" != "x86_64" ]; then
    echo "error: build-appimage.sh must run on Linux x86_64." >&2
    exit 1
fi
command -v uv >/dev/null 2>&1 || {
    echo "error: uv is required. Install it from https://docs.astral.sh/uv/" >&2
    exit 1
}

VERSION="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$REPO_ROOT/pyproject.toml" | head -n 1)"
[ -n "$VERSION" ] || { echo "error: could not read the version from pyproject.toml" >&2; exit 1; }
APPIMAGE_NAME="BioSecLab-$VERSION-x86_64.AppImage"

mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/bioseclab-appimage-build.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT INT TERM

echo "==> Building BioSecLab $VERSION AppImage for x86_64"

if [ ! -f "$REPO_ROOT/frontend/dist/index.html" ]; then
    echo "==> Building the web frontend"
    command -v bun >/dev/null 2>&1 || {
        echo "error: frontend/dist is missing and Bun is not installed." >&2
        exit 1
    }
    (cd "$REPO_ROOT/frontend" && bun install --frozen-lockfile && bun run build)
fi

echo "==> Building the Python wheel and requirements"
mkdir -p "$WORK/dist"
(cd "$REPO_ROOT" && uv build --wheel --out-dir "$WORK/dist")
WHEEL_PATH="$(ls "$WORK"/dist/bioseclab-*.whl | head -n 1)"
(cd "$REPO_ROOT" && uv export --frozen --no-dev --no-hashes --no-emit-project -o "$WORK/requirements.txt")

echo "==> Preparing the standalone Python runtime"
uv python install 3.13 >/dev/null
PYTHON_ROOT="$(uv python dir)"
RUNTIME_SRC="$(ls -d "$PYTHON_ROOT"/cpython-3.13.* 2>/dev/null | head -n 1)"
[ -x "$RUNTIME_SRC/bin/python3.13" ] || {
    echo "error: Python 3.13 runtime not found under $PYTHON_ROOT" >&2
    exit 1
}

APPDIR="$WORK/AppDir"
mkdir -p "$APPDIR/usr/python" "$APPDIR/usr/share/bioseclab"
cp -R "$RUNTIME_SRC/." "$APPDIR/usr/python/"
uv pip install --python "$APPDIR/usr/python/bin/python3.13" --break-system-packages --no-deps -r "$WORK/requirements.txt"
uv pip install --python "$APPDIR/usr/python/bin/python3.13" --break-system-packages --no-deps --reinstall "$WHEEL_PATH"
find "$APPDIR/usr/python" -type d -name "__pycache__" -prune -exec rm -rf {} +
find "$APPDIR/usr/python/bin" -maxdepth 1 \( -name "bioseclab" -o -name "alembic" \) -exec rm -f {} + 2>/dev/null || true

cp -R "$REPO_ROOT/frontend/dist" "$APPDIR/usr/share/bioseclab/frontend"
cp "$SCRIPT_DIR/AppRun" "$APPDIR/AppRun"
chmod 755 "$APPDIR/AppRun"
cp "$SCRIPT_DIR/bioseclab.desktop" "$APPDIR/bioseclab.desktop"
cp "$REPO_ROOT/packaging/assets/bioseclab.png" "$APPDIR/bioseclab.png"
cp "$REPO_ROOT/packaging/assets/bioseclab.png" "$APPDIR/.DirIcon"

if [ -n "${APPIMAGETOOL:-}" ]; then
    TOOL="$APPIMAGETOOL"
elif command -v appimagetool >/dev/null 2>&1; then
    TOOL="$(command -v appimagetool)"
else
    echo "==> Downloading appimagetool"
    TOOL="$WORK/appimagetool-x86_64.AppImage"
    curl -fsSL -o "$TOOL" "https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-x86_64.AppImage"
    chmod 755 "$TOOL"
    export APPIMAGE_EXTRACT_AND_RUN=1
fi

echo "==> Packaging the AppImage"
ARCH=x86_64 "$TOOL" --no-appstream "$APPDIR" "$OUTPUT_DIR/$APPIMAGE_NAME"
chmod 755 "$OUTPUT_DIR/$APPIMAGE_NAME"
(
    cd "$OUTPUT_DIR"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$APPIMAGE_NAME" > "$APPIMAGE_NAME.sha256"
    fi
)
echo "==> Done"
echo "    $OUTPUT_DIR/$APPIMAGE_NAME"

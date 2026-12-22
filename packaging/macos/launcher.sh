#!/bin/sh
# BioSecLab macOS launcher. Started by LaunchServices from BioSecLab.app.
# Starts the bundled Python runtime with `-m bioseclab launch`; extra
# arguments (for example --no-browser --port 9000) go to `bioseclab launch`.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
RESOURCES="$HERE/../Resources"

# LaunchServices can pass a legacy process serial number argument.
if [ "${1:-}" != "${1#-psn_}" ]; then
    shift
fi

export BIOSECLAB_FRONTEND_DIST_DIR="$RESOURCES/app/frontend"
export PYTHONNOUSERSITE=1
export PYTHONDONTWRITEBYTECODE=1
exec "$RESOURCES/runtime/bin/python3.13" -m bioseclab launch "$@"

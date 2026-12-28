#!/bin/sh
# Builds the web panel from source (panel/, Preact + Vite + TypeScript, versions pinned in
# panel/package-lock.json) into files/run/ui, which the module ships and concordd serves.
# files/run/ui is build output and not committed. Usage: sh tools/build-panel.sh [--no-install]
set -eu
REPO=$(cd "$(dirname "$0")/.." && pwd)
cd "$REPO/panel"
[ "${1:-}" = --no-install ] || npm ci --no-audit --no-fund
npm run build
[ -f dist/index.html ] || { echo "panel build produced no index.html"; exit 1; }
rm -rf "$REPO/files/run/ui"
cp -R dist "$REPO/files/run/ui"
echo "panel: $(find "$REPO/files/run/ui" -type f | wc -l) files, $(du -sk "$REPO/files/run/ui" | cut -f1) KB in files/run/ui"

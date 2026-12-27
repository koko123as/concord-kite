#!/bin/sh
# Download the pinned third-party binaries (tools/bins.lock) into files/bin and verify them.
# A file already there with the right sha256 is kept. Exit 1 on any mismatch (nothing half-done
# is left in files/bin). Needs curl, sha256sum, tar with xz for .tar.xz downloads.
set -eu
cd "$(dirname "$0")/.."
OUT=${OUT:-files/bin}
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mkdir -p "$OUT"
sha() { sha256sum "$1" | cut -d' ' -f1; }
grep -v '^#' tools/bins.lock | grep -v '^[[:space:]]*$' | while IFS='|' read -r name url dsha member fsha; do
  if [ -f "$OUT/$name" ] && [ "$(sha "$OUT/$name")" = "$fsha" ]; then echo "ok   $name (already there)"; continue; fi
  echo "get  $name <- $url"
  curl -fsSL --retry 3 -o "$W/dl" "$url"
  got=$(sha "$W/dl"); [ "$got" = "$dsha" ] || { echo "FAIL $name: download sha256 $got, want $dsha" >&2; exit 1; }
  if [ "$member" = raw ]; then cp "$W/dl" "$W/$name.bin"
  else
    mkdir -p "$W/x"; tar -xf "$W/dl" -C "$W/x"
    f=$(find "$W/x" -type f -name "$member" | head -n 1); [ -n "$f" ] || { echo "FAIL $name: no $member in the archive" >&2; exit 1; }
    cp "$f" "$W/$name.bin"; rm -rf "$W/x"
  fi
  got=$(sha "$W/$name.bin"); [ "$got" = "$fsha" ] || { echo "FAIL $name: file sha256 $got, want $fsha" >&2; exit 1; }
  chmod 755 "$W/$name.bin"; mv -f "$W/$name.bin" "$OUT/$name"
  echo "ok   $name $fsha"
done

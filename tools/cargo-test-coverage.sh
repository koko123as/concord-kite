#!/bin/sh
# Fails unless a `cargo test --workspace` log ran every test target of every workspace member,
# and unless every crate directory of the workspace is a member (or listed in its `exclude`).
# The members come from `cargo metadata`, not from the test command, so a crate added to the
# workspace but left out of CI (or a directory left out of the workspace) fails here.
# usage: tools/cargo-test-coverage.sh WORKSPACE_DIR LOG...
#   each LOG is the output of one `cargo test --workspace ...` run; every lib, bin and test target
#   must appear as a "Running ... (<dir>/<target>-<hash>)" line in each LOG (deps/ or, with the
#   newer build-dir layout, build/<pkg>/<hash>/out/).
set -eu
[ $# -ge 2 ] || { echo "usage: $0 WORKSPACE_DIR LOG..." >&2; exit 2; }
ws=$1
shift
meta=$(cd "$ws" && cargo ${KITE_CARGO_TOOLCHAIN:-+stable} metadata --no-deps --format-version 1)
root=$(cd "$ws" && pwd -P)
fail=0

# 1. every crate directory (depth 1, with a Cargo.toml) is a member or excluded
members=$(printf '%s' "$meta" | jq -r '.workspace_members as $m | .packages[] | select(.id as $i | $m | index($i)) | .manifest_path')
excluded=$(sed -n '/^\[workspace\]/,/^\[/{s/^exclude *= *\[\(.*\)\]/\1/p}' "$ws/Cargo.toml" | tr -d '" ' | tr ',' '\n')
for toml in "$root"/*/Cargo.toml; do
  [ -f "$toml" ] || continue
  dir=$(basename "$(dirname "$toml")")
  [ "$dir" = target ] && continue
  if printf '%s\n' "$excluded" | grep -qx "$dir"; then continue; fi
  if ! printf '%s\n' "$members" | grep -qx "$root/$dir/Cargo.toml"; then
    echo "$dir: crate directory is neither a workspace member nor excluded" >&2
    fail=1
  fi
done

# 2. every lib / bin / test target of every member ran in each log
targets=$(printf '%s' "$meta" | jq -r '.workspace_members as $m | .packages[] | select(.id as $i | $m | index($i))
  | .name as $p | .targets[] | select(.kind | map(. == "lib" or . == "bin" or . == "test") | any)
  | "\($p) \(.name | gsub("-"; "_"))"')
[ -n "$targets" ] || { echo "no workspace targets found in cargo metadata" >&2; exit 1; }
for log in "$@"; do
  [ -s "$log" ] || { echo "$log: empty or missing" >&2; fail=1; continue; }
  n=0
  while read -r pkg tgt; do
    n=$((n + 1))
    if grep -Eq "Running .*[/(]${tgt}-[0-9a-f]+\)" "$log"; then
      echo "ran  $pkg ($tgt) in $log"
    else
      echo "MISSING $pkg ($tgt): the test target did not run in $log" >&2
      fail=1
    fi
  done <<EOF
$targets
EOF
  echo "$log: $n test targets checked"
done
exit $fail

#!/bin/sh
# Self-test of tools/release-notes.sh (the Release notes are one CHANGELOG section).
# usage: sh tests/release/release-notes-test.sh   (from the repo root)
set -eu
S=${RELEASE_NOTES:-tools/release-notes.sh}
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fail=0
ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; fail=1; }

cat >"$T/CHANGELOG.md" <<'MD'
# Changelog

## r10（2027-01-02）

> note line

### 新增
- ten

## r1
- one

## r9-fix3（2026-12-29）
- nine
MD

# RN1 the r10 section: heading left out, leading blank dropped, stops before the next `## `
got=$(sh "$S" r10 "$T/CHANGELOG.md")
want=$(printf '%s\n' '> note line' '' '### 新增' '- ten')
[ "$got" = "$want" ] && ok "RN1 r10 section" || { bad "RN1 r10 section"; printf '%s\n' "$got"; }
# RN2 r1 is its own section, not a prefix of r10
[ "$(sh "$S" r1 "$T/CHANGELOG.md")" = "- one" ] && ok "RN2 r1 does not match r10" || bad "RN2"
# RN3 the last section runs to the end of the file
[ "$(sh "$S" r9-fix3 "$T/CHANGELOG.md")" = "- nine" ] && ok "RN3 last section" || bad "RN3"
# RN4 a missing tag fails (r9 is only a prefix of r9-fix3)
if sh "$S" r9 "$T/CHANGELOG.md" >/dev/null 2>&1; then bad "RN4 missing tag passed"; else ok "RN4 missing tag fails"; fi
# RN5 an empty section fails
printf '## r11\n\n## r10\n- x\n' >"$T/empty.md"
if sh "$S" r11 "$T/empty.md" >/dev/null 2>&1; then bad "RN5 empty section passed"; else ok "RN5 empty section fails"; fi

# RN6 --check: metadata naming the tag passes, a mismatch fails
mkdir "$T/repo"
cp "$T/CHANGELOG.md" "$T/repo/CHANGELOG.md"
printf 'id=concord_tproxy\nversion=v0.1.2\nversionCode=1000\n' >"$T/repo/module.prop"
cat >"$T/repo/update.json" <<'J'
{
  "version": "v0.1.2",
  "versionCode": 1000,
  "zipUrl": "https://github.com/o/r/releases/download/r10/concord_tproxy-r10.zip",
  "changelog": "https://raw.githubusercontent.com/o/r/r10/CHANGELOG.md"
}
J
sh "$S" --check r10 "$T/repo" >/dev/null && ok "RN6 --check r10" || bad "RN6 --check r10"
if sh "$S" --check r1 "$T/repo" >/dev/null 2>&1; then bad "RN7 --check r1 passed"; else ok "RN7 --check wrong tag fails"; fi
sed -i 's/versionCode=1000/versionCode=999/' "$T/repo/module.prop"
if sh "$S" --check r10 "$T/repo" >/dev/null 2>&1; then bad "RN8 versionCode mismatch passed"; else ok "RN8 versionCode mismatch fails"; fi

[ "$fail" -eq 0 ] || exit 1
echo "release-notes self-test: all passed"

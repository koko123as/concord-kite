#!/bin/sh
# zip-check: what the build job's Package step produced is the module a module manager installs.
# Checks the zip against its .sha256, the exact file list (nothing missing, nothing extra), the
# unix modes (entry scripts and files/bin executables 755, data 644), the module.prop it carries
# (the repo's own, id concord_tproxy), the two static aarch64 binaries, and that no build-host
# path leaked into a text file. docs/prerelease-check.md has the decisions.
#
# usage: tools/zip-check.sh <concord_tproxy-*.zip> [<module.prop to compare with> [<update.json>]]
# needs: sh, unzip (zipinfo mode -Z), sha256sum, od, grep, sed, sort, mktemp
set -eu

ZIP=${1:?usage: zip-check.sh <zip> [<module.prop>]}
PROP=${2:-}
UPD=${3:-}
fail=0
ok() { echo "ok   $*"; }
bad() {
    echo "FAIL $*"
    fail=1
}
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT INT TERM

# ---- Z1 checksum
if [ -f "$ZIP.sha256" ]; then
    if (cd "$(dirname "$ZIP")" && sha256sum -c "$(basename "$ZIP").sha256" >/dev/null); then ok "Z1 sha256"; else bad "Z1 sha256 mismatch"; fi
else
    bad "Z1 $ZIP.sha256 missing"
fi

# ---- Z2 exact file list; the panel's hashed assets are one js + one css
unzip -Z1 "$ZIP" | grep -v '/$' | sort >"$T/list"
sed -e 's#^files/run/ui/assets/index-[A-Za-z0-9_-]*\.js$#files/run/ui/assets/index-*.js#' \
    -e 's#^files/run/ui/assets/index-[A-Za-z0-9_-]*\.css$#files/run/ui/assets/index-*.css#' "$T/list" | sort >"$T/norm"
cat >"$T/want" <<'EOF'
CHANGELOG.md
META-INF/com/google/android/update-binary
META-INF/com/google/android/updater-script
README.md
action.sh
customize.sh
files/bin/concord
files/bin/concord.tag
files/bin/concordd
files/bin/curl
files/bin/gidrun
files/bin/qjs
files/profile.yaml
files/run/Country.mmdb
files/run/GeoSite.dat
files/run/ui/assets/index-*.css
files/run/ui/assets/index-*.js
files/run/ui/favicon.svg
files/run/ui/index.html
files/run/ui/sw.js
files/scripts/override.mjs
files/scripts/profile.default.yaml
files/scripts/settings.def
files/settings.ini
module.prop
service.sh
uninstall.sh
webroot/index.html
EOF
sort -o "$T/want" "$T/want"
if cmp -s "$T/want" "$T/norm"; then
    ok "Z2 file list ($(wc -l <"$T/list") files)"
else
    bad "Z2 file list differs (- missing, + extra):"
    diff "$T/want" "$T/norm" | grep '^[<>]' | sed -e 's/^</  -/' -e 's/^>/  +/'
fi

# ---- Z3 modes: 755 for the entry scripts and files/bin (concord.tag 644), 644 for the rest
unzip -Z "$ZIP" | awk 'NF >= 9 && $1 ~ /^-/ { print $1, $NF }' >"$T/modes"
m3=0
while read -r mode path; do
    case $path in
        files/bin/concord.tag) want=-rw-r--r-- ;;
        *.sh | files/bin/*) want=-rwxr-xr-x ;;
        *) want=-rw-r--r-- ;;
    esac
    if [ "$mode" != "$want" ]; then
        bad "Z3 $path is $mode, want $want"
        m3=1
    fi
done <"$T/modes"
[ "$m3" -eq 0 ] && ok "Z3 modes"

# ---- Z4 module.prop: id, version, versionCode, updateJson; the repo's own when given
unzip -p "$ZIP" module.prop >"$T/module.prop"
f4=$fail
fail=0
for k in id name version versionCode author description updateJson; do
    grep -q "^$k=." "$T/module.prop" || bad "Z4 module.prop: no $k="
done
grep -qx 'id=concord_tproxy' "$T/module.prop" || bad "Z4 module.prop: id is not concord_tproxy"
grep -q '^versionCode=[0-9][0-9]*$' "$T/module.prop" || bad "Z4 module.prop: versionCode is not a number"
if [ -n "$PROP" ]; then
    cmp -s "$PROP" "$T/module.prop" || bad "Z4 module.prop differs from $PROP"
fi
[ "$fail" -eq 0 ] && ok "Z4 module.prop ($(grep '^version=' "$T/module.prop"))"
[ "$f4" -eq 0 ] || fail=1

# ---- Z7 update.json names the same version / versionCode as the module.prop in the zip
if [ -n "$UPD" ]; then
    v=$(sed -n 's/^version=//p' "$T/module.prop")
    c=$(sed -n 's/^versionCode=//p' "$T/module.prop")
    if grep -q "\"version\": *\"$v\"" "$UPD" && grep -q "\"versionCode\": *$c\b" "$UPD"; then
        ok "Z7 update.json matches ($v / $c)"
    else
        bad "Z7 update.json does not name version $v / versionCode $c"
    fi
fi

# ---- Z5 the core and concordd: ELF, aarch64 (e_machine 0xb7), no program interpreter
for b in concord concordd; do
    unzip -p "$ZIP" "files/bin/$b" >"$T/$b"
    magic=$(od -An -tx1 -N4 "$T/$b" | tr -d ' \n')
    mach=$(od -An -tx1 -j18 -N2 "$T/$b" | tr -d ' \n')
    if [ "$magic" != 7f454c46 ] || [ "$mach" != b700 ]; then
        bad "Z5 files/bin/$b is not an aarch64 ELF (magic $magic, machine $mach)"
    elif grep -q '/lib/ld-' "$T/$b"; then
        bad "Z5 files/bin/$b names a dynamic loader (not static)"
    else
        ok "Z5 files/bin/$b aarch64 ELF, no loader"
    fi
done

# ---- Z6 no build-host path in the text files (runner workspace, home directories)
unzip -q "$ZIP" -x 'files/bin/*' 'files/run/*.dat' 'files/run/*.mmdb' -d "$T/x"
if hits=$(grep -rlE '/home/runner|/Users/|/github/workspace|/root/\.cargo|/home/[a-z][a-z0-9_-]*/' "$T/x" 2>/dev/null); then
    bad "Z6 build-host paths in: $(echo "$hits" | sed "s#$T/x/##" | tr '\n' ' ')"
else
    ok "Z6 no build-host paths in text files"
fi

if [ "$fail" -ne 0 ]; then
    echo "zip check: FAILED"
    exit 1
fi
echo "zip check: all passed"

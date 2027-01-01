#!/bin/sh
# release-notes: the GitHub Release notes are one version's CHANGELOG section, not the whole file.
#
#   tools/release-notes.sh <tag> [<CHANGELOG.md>]          print the section of <tag> to stdout
#   tools/release-notes.sh --check <tag> [<repo dir>]      check the release metadata names <tag>
#
# A section starts at a line `## <tag>` (alone, or followed by a space or `（`, so r1 never
# matches r10) and runs to the next `## ` line; the section's own heading is left out (the
# Release title is the tag). Fails when the section is missing or has no text.
#
# --check: update.json zipUrl is .../download/<tag>/concord_tproxy-<tag>.zip and its changelog
# .../<tag>/CHANGELOG.md; update.json version / versionCode equal module.prop's; CHANGELOG.md has
# a non-empty <tag> section. Self-test: tests/release/release-notes-test.sh.
# needs: sh, awk, grep, sed
set -eu

section() {
    awk -v tag="$1" '
        function is_head(l) {
            if (substr(l, 1, 3) != "## ") return 0
            r = substr(l, 4)
            if (substr(r, 1, length(tag)) != tag) return 0
            n = substr(r, length(tag) + 1)
            return n == "" || substr(n, 1, 1) == " " || index(n, "（") == 1
        }
        on && /^## / { exit }
        on { print; next }
        is_head($0) { on = 1; found = 1 }
        END { if (!found) exit 3 }
    ' "$2"
}

notes() {
    tag=$1 file=$2
    [ -f "$file" ] || { echo "release-notes: no $file" >&2; exit 1; }
    out=$(section "$tag" "$file") || { echo "release-notes: $file has no '## $tag' section" >&2; exit 1; }
    # drop leading blank lines (the command substitution already drops trailing ones)
    out=$(printf '%s\n' "$out" | sed '/./,$!d')
    [ -n "$out" ] || { echo "release-notes: the '## $tag' section of $file is empty" >&2; exit 1; }
    printf '%s\n' "$out"
}

check() {
    tag=$1 dir=$2 fail=0
    bad() { echo "FAIL $*"; fail=1; }
    upd=$dir/update.json prop=$dir/module.prop
    grep -q "\"zipUrl\": *\"https://github.com/[^\"]*/releases/download/$tag/concord_tproxy-$tag.zip\"" "$upd" ||
        bad "update.json zipUrl is not .../releases/download/$tag/concord_tproxy-$tag.zip"
    grep -q "\"changelog\": *\"https://raw.githubusercontent.com/[^\"]*/$tag/CHANGELOG.md\"" "$upd" ||
        bad "update.json changelog is not .../$tag/CHANGELOG.md"
    v=$(sed -n 's/^version=//p' "$prop")
    c=$(sed -n 's/^versionCode=//p' "$prop")
    [ -n "$v" ] && [ -n "$c" ] || bad "module.prop has no version / versionCode"
    grep -q "\"version\": *\"$v\"" "$upd" || bad "update.json version is not module.prop's $v"
    grep -q "\"versionCode\": *$c\b" "$upd" || bad "update.json versionCode is not module.prop's $c"
    notes "$tag" "$dir/CHANGELOG.md" >/dev/null || fail=1
    [ "$fail" -eq 0 ] || exit 1
    echo "ok   release metadata names $tag ($v / $c)"
}

case ${1:-} in
--check) check "${2:?usage: release-notes.sh --check <tag> [<dir>]}" "${3:-.}" ;;
"" | -*) echo "usage: release-notes.sh <tag> [<CHANGELOG.md>] | --check <tag> [<dir>]" >&2; exit 2 ;;
*) notes "$1" "${2:-CHANGELOG.md}" ;;
esac

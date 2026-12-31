#!/bin/bash
# Every BPF object CI builds, in one pass:
#   1. no build-host path or user name (strings: $HOME, $GITHUB_WORKSPACE, $RUNNER_TEMP, "runner",
#      /workspace/, /home/, /root/)
#   2. no r11 / w11 in the disassembly (tools/bpf-no-r11.sh)
#   3. no read of unwritten stack bytes in any function (cargo xtask stackcheck --functions;
#      CORE_OBJ, the old single-section object, also gets the inline classifier check)
#   4. md5 of the objects pairwise distinct (a feature that stopped changing a variant, or one
#      object copied twice, fails)
#   5. golden bytes: an object whose name is in FIXTURES has the same code and relocations
#      (llvm-objdump -d -r, Rust symbol hashes normalised) as the committed fixture, and every
#      object's code hash is the one in
#      GOLDEN (a code change must update tools/bpf-golden.sha256; on a mismatch the step prints
#      the computed table to paste)
# usage: tools/bpf-objects-check.sh [--core OBJ] [--fixtures DIR] [--golden FILE] OBJ...
# Runs from the repository root (cargo xtask). LLVM_OBJDUMP overrides llvm-objdump.
set -uo pipefail
objdump=${LLVM_OBJDUMP:-llvm-objdump}
core= fixtures= golden=
while [ $# -gt 0 ]; do
  case $1 in
    --core) core=$2; shift 2 ;;
    --fixtures) fixtures=$2; shift 2 ;;
    --golden) golden=$2; shift 2 ;;
    --) shift; break ;;
    -*) echo "unknown option $1" >&2; exit 2 ;;
    *) break ;;
  esac
done
objs=("$@")
[ -n "$core" ] && objs+=("$core")
[ ${#objs[@]} -gt 0 ] || { echo "usage: $0 [--core OBJ] [--fixtures DIR] [--golden FILE] OBJ..." >&2; exit 2; }
fixture_objs=()
[ -n "$fixtures" ] && fixture_objs=("$fixtures"/*.o)
fail=0
step() { echo "::group::$1"; }
endstep() { echo "::endgroup::"; }

# 1. build-host paths
step "build-host paths"
pat='/workspace/|/home/|/root/|runner'
for v in "${HOME:-}" "${GITHUB_WORKSPACE:-}" "${RUNNER_TEMP:-}"; do [ -n "$v" ] && pat+="|$v"; done
for o in "${objs[@]}" "${fixture_objs[@]}"; do
  if hits=$(strings -a "$o" | grep -E "$pat"); then
    echo "$o: build-host paths:" >&2; printf '%s\n' "$hits" | head -20 >&2; fail=1
  else
    echo "$o: no build-host path"
  fi
done
endstep

# 2. r11
step "r11"
tools/bpf-no-r11.sh "${objs[@]}" "${fixture_objs[@]}" || fail=1
endstep

# 3. stack
step "unwritten stack reads"
cargo +stable xtask stackcheck --functions "${objs[@]}" "${fixture_objs[@]}" || fail=1
if [ -n "$core" ]; then cargo +stable xtask stackcheck "$core" || fail=1; fi
endstep

# 4. md5 pairwise distinct
step "md5 pairwise distinct"
dups=$(md5sum "${objs[@]}" | sort | awk '{ if ($1 == prev) { print prevf " == " $2 } prev = $1; prevf = $2 }')
md5sum "${objs[@]}"
if [ -n "$dups" ]; then echo "identical objects:" >&2; printf '%s\n' "$dups" >&2; fail=1; fi
endstep

# the disassembly with relocations, without the file line and with the crate disambiguator of
# Rust v0 symbol names (`_RNvCs<hash>_2tc...`, which follows cargo's crate metadata, not the code)
# taken out
disasm() { "$objdump" -d -r "$1" | sed -e '/file format/d' -E -e 's/Cs[0-9A-Za-z]+_([0-9])/Cs_\1/g'; }

# 5a. committed fixtures
if [ -n "$fixtures" ]; then
  step "fixtures (code and relocations)"
  for f in "${fixture_objs[@]}"; do
    b=$(basename "$f")
    o=
    for x in "${objs[@]}"; do [ "$(basename "$x")" = "$b" ] && o=$x; done
    if [ -z "$o" ]; then echo "$b: fixture without a built object" >&2; fail=1; continue; fi
    if diff <(disasm "$f") <(disasm "$o") > /tmp/bpf-fixture-diff.txt; then
      echo "$b: built object matches the fixture"
    else
      echo "$b: built object differs from loader/tests/fixtures/$b (rebuild the fixture):" >&2
      head -40 /tmp/bpf-fixture-diff.txt >&2; fail=1
    fi
  done
  endstep
fi

# 5b. golden code hashes
if [ -n "$golden" ]; then
  step "golden code hashes ($golden)"
  table=$(for o in "${objs[@]}"; do printf '%s  %s\n' "$(disasm "$o" | sha256sum | cut -d' ' -f1)" "$(basename "$o")"; done | sort -k2)
  bad=0
  while read -r h n; do
    want=$(awk -v n="$n" '$2 == n { print $1 }' "$golden" 2>/dev/null)
    if [ -z "$want" ]; then echo "$n: not in $golden" >&2; bad=1
    elif [ "$want" != "$h" ]; then echo "$n: code hash $h, golden $want" >&2; bad=1
    else echo "$n: golden ok"; fi
  done <<< "$table"
  if [ $bad -ne 0 ]; then
    echo "computed table (sha256 of llvm-objdump -d -r without the file line):" >&2
    printf '%s\n' "$table" >&2
    fail=1
  fi
  endstep
fi
exit $fail

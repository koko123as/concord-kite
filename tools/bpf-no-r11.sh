#!/bin/sh
# Fails when a BPF object uses r11 (or w11): LLVM spills arguments past the fifth one through
# r11, which only exists inside LLVM, and the kernel verifier rejects the program ("R11 is
# invalid"). Disassembles each object with llvm-objdump (LLVM_OBJDUMP overrides the binary).
# usage: tools/bpf-no-r11.sh OBJECT...
set -u
objdump=${LLVM_OBJDUMP:-llvm-objdump}
[ $# -gt 0 ] || { echo "usage: $0 OBJECT..." >&2; exit 2; }
fail=0
for obj in "$@"; do
  out=$("$objdump" -d --no-show-raw-insn "$obj") || { echo "$obj: $objdump failed" >&2; fail=1; continue; }
  [ -n "$out" ] || { echo "$obj: empty disassembly" >&2; fail=1; continue; }
  hits=$(printf '%s\n' "$out" | grep -nwE 'r11|w11')
  if [ -n "$hits" ]; then
    echo "$obj: r11 in the disassembly (the verifier rejects it):" >&2
    printf '%s\n' "$hits" >&2
    fail=1
  else
    echo "$obj: no r11"
  fi
done
exit $fail

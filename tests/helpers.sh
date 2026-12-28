# Helpers for the shell tests (sourced; POSIX sh: dash, mksh, busybox sh). Only the module
# manager entries are tested in shell (tests/entries.sh); concordd itself is tested by the cargo
# integration tests in native/concordd/tests/.
# shellcheck shell=sh
PASS=0; FAIL=0; SKIP=0
ok() { PASS=$((PASS + 1)); echo "ok   $*"; }
bad() { FAIL=$((FAIL + 1)); echo "FAIL $*"; }
skip() { SKIP=$((SKIP + 1)); echo "skip $*"; }
has() { grep -q -- "$2" "$1" 2>/dev/null; }
check_has() { if has "$1" "$2"; then ok "$3"; else bad "$3 (no '$2' in $(basename "$1"))"; sed 's/^/     | /' "$1" 2>/dev/null | tail -n 15; fi; }
check_not() { if has "$1" "$2"; then bad "$3 ('$2' found in $(basename "$1"))"; else ok "$3"; fi; }
summary() { echo; echo "passed $PASS, failed $FAIL${SKIP:+, skipped $SKIP}"; [ "$FAIL" -eq 0 ]; }


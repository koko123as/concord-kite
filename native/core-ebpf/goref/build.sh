#!/usr/bin/env bash
# Builds the test-only Go reference drivers for the differential tests (tests/goref_*.rs).
# Go is only the oracle: nothing here is part of the module or any artifact.
#   CK_GOREF_DIR  external checkout root holding sing-box/ (reF1nd/sing-box @ 8fcc403) and
#                 sing-ebpf/ (reF1nd/sing-ebpf @ c897f17c110c); fetched outside the repository
#   CK_GOREF_BIN  output directory for the driver binaries
# The Rust tests read CK_GOREF_BIN; without it they skip (the CI difftest job sets it).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${CK_GOREF_DIR:?}" "${CK_GOREF_BIN:?}"
mkdir -p "$CK_GOREF_BIN"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GOFLAGS=-mod=mod GOTOOLCHAIN=local

# freelru as sing-box 8fcc403 resolves github.com/sagernet/sing (the reF1nd/sing replace)
sing=$(cd "$CK_GOREF_DIR/sing-box" && go mod download github.com/sagernet/sing >/dev/null && go list -m -f '{{.Dir}}' github.com/sagernet/sing)
mkdir -p "$work/lru/freelru" "$work/lru/maphash"
for d in freelru maphash; do
  for f in "$sing/contrab/$d"/*.go; do
    case "$f" in *_test.go) continue ;; esac
    sed 's#github.com/sagernet/sing/contrab/maphash#goref/lru/maphash#' "$f" > "$work/lru/$d/$(basename "$f")"
  done
done
# the only change: freelru's clock (lru.go `func now() int64 { return time.Now().UnixMilli() }`)
grep -q 'return time.Now().UnixMilli()' "$work/lru/freelru/lru.go"
sed -i 's#return time.Now().UnixMilli()#return FakeNowMs#' "$work/lru/freelru/lru.go"
printf 'package freelru\n\n// FakeNowMs replaces the wall clock (test-only)\nvar FakeNowMs int64\n' > "$work/lru/freelru/fakeclock.go"
cp "$here/lru/main.go" "$work/lru/"
printf 'module goref/lru\n\ngo 1.26\n' > "$work/lru/go.mod"
(cd "$work/lru" && go build -o "$CK_GOREF_BIN/goref-lru" .)
echo "built $CK_GOREF_BIN/goref-lru"

# sing-ebpf internal/core test binary with the UpdatePolicy driver (a copy of the checkout, so the
# external tree stays untouched)
mkdir -p "$work/sing-ebpf"
(cd "$CK_GOREF_DIR/sing-ebpf" && tar --exclude=.git -cf - .) | tar -C "$work/sing-ebpf" -xf -
cp "$here/tcpolicy/zz_goref_driver_test.go" "$work/sing-ebpf/internal/core/"
(cd "$work/sing-ebpf" && go test -c -tags with_ebpf -o "$CK_GOREF_BIN/goref-tc-policy" ./internal/core)
echo "built $CK_GOREF_BIN/goref-tc-policy (run: GOREF_DRIVER=1 goref-tc-policy -test.run '^TestGorefTCPolicyDriver$')"

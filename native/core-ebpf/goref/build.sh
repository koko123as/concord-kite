#!/usr/bin/env bash
# Builds the test-only Go reference drivers for the differential tests (tests/goref_*.rs).
# Go is only the oracle: nothing here is part of the module or any artifact.
#   CK_GOREF_DIR  external checkout root holding sing-box/ (reF1nd/sing-box @ 8fcc403) and
#                 sing-ebpf/ (reF1nd/sing-ebpf @ c897f17c110c); fetched outside the repository
#   CK_GOREF_BIN  output directory for the driver binaries
# Drivers: goref-lru, goref-tc-policy, goref-deadline-pool, goref-client-state, goref-batch-scratch.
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

# sing-ebpf runtime/deadline_pool.go with a fake clock (the reply socket pool's backing store)
mkdir -p "$work/deadlinepool/pool"
src="$CK_GOREF_DIR/sing-ebpf/runtime/deadline_pool.go"
[ "$(grep -c 'time.Now().UnixNano()' "$src")" = 2 ]
sed -e 's#^package runtime$#package pool#' -e 's#time.Now().UnixNano()#FakeNowNs#' "$src" > "$work/deadlinepool/pool/deadline_pool.go"
cat > "$work/deadlinepool/pool/fakeclock.go" <<'GO'
//go:build with_ebpf && (linux || android)

package pool

import "time"

// FakeNowNs replaces the wall clock of Acquire / acquireDeadlinePoolEntry (test-only)
var FakeNowNs int64

// SweepIdleAtForTest exposes sweepIdleAt to the driver (test-only)
func (p *DeadlinePool[K, V]) SweepIdleAtForTest(now time.Time) (time.Time, bool) { return p.sweepIdleAt(now) }
GO
cp "$here/deadlinepool/main.go" "$work/deadlinepool/"
printf 'module goref/deadlinepool\n\ngo 1.26\n' > "$work/deadlinepool/go.mod"
(cd "$work/deadlinepool" && go build -tags with_ebpf -o "$CK_GOREF_BIN/goref-deadline-pool" .)
echo "built $CK_GOREF_BIN/goref-deadline-pool"

# sing-box protocol/ebpf udp_client_state.go + inline_map.go + udp_session_registry.go, with the
# sing-ebpf types and TC backend replaced by goref/clientstate/fakeebpf (scripted map answers)
mkdir -p "$work/clientstate"
for f in udp_client_state.go inline_map.go udp_session_registry.go; do
  sed -e 's#^package ebpf$#package main#' \
      -e 's#commonEBPF "github.com/CHIZI-0618/sing-ebpf"#commonEBPF "goref/clientstate/fakeebpf"#' \
      -e 's#E "github.com/sagernet/sing/common/exceptions"#E "goref/clientstate/fakee"#' \
      "$CK_GOREF_DIR/sing-box/protocol/ebpf/$f" > "$work/clientstate/$f"
done
! grep -q 'CHIZI-0618\|sagernet/sing/' "$work/clientstate/"*.go
cp -r "$here/clientstate/main.go" "$here/clientstate/fakeebpf" "$here/clientstate/fakee" "$work/clientstate/"
xnet=$(grep -E '^\s+golang.org/x/net v' "$CK_GOREF_DIR/sing-box/go.mod" | awk '{print $2}')
printf 'module goref/clientstate\n\ngo 1.26\n\nrequire golang.org/x/net %s\n' "$xnet" > "$work/clientstate/go.mod"
(cd "$work/clientstate" && go build -tags with_ebpf -o "$CK_GOREF_BIN/goref-client-state" .)
echo "built $CK_GOREF_BIN/goref-client-state"

# sing-box protocol/ebpf/udp_batch_scratch.go with the sing buf / metadata types stubbed
mkdir -p "$work/batchscratch"
sed -e 's#^package ebpf$#package main#' \
    -e 's#"github.com/sagernet/sing/common/buf"#"goref/batchscratch/buf"#' \
    -e 's#M "github.com/sagernet/sing/common/metadata"#M "goref/batchscratch/metadata"#' \
    "$CK_GOREF_DIR/sing-box/protocol/ebpf/udp_batch_scratch.go" > "$work/batchscratch/udp_batch_scratch.go"
! grep -q 'sagernet/sing/' "$work/batchscratch/udp_batch_scratch.go"
cp -r "$here/batchscratch/main.go" "$here/batchscratch/buf" "$here/batchscratch/metadata" "$work/batchscratch/"
printf 'module goref/batchscratch\n\ngo 1.26\n' > "$work/batchscratch/go.mod"
(cd "$work/batchscratch" && go build -tags with_ebpf -o "$CK_GOREF_BIN/goref-batch-scratch" .)
echo "built $CK_GOREF_BIN/goref-batch-scratch"

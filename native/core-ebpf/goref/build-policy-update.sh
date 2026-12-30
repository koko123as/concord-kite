#!/usr/bin/env bash
# Builds the test-only Go reference driver for the PolicyUpdater differential test
# (config/src/policy_update_goref.rs). Go is only the oracle: nothing here is part of the module or
# any artifact.
#   CK_GOREF_DIR  external checkout root holding sing-box/ (reF1nd/sing-box @
#                 8fcc40340e7596d4e65396c363e121b79eaaa5e4); fetched outside the repository
#   CK_GOREF_BIN  output directory for the driver binary
# The Rust test reads CK_GOREF_BIN; without it it skips. The first build compiles all of
# sing-box's protocol/ebpf dependencies and can take several minutes.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${CK_GOREF_DIR:?}" "${CK_GOREF_BIN:?}"
mkdir -p "$CK_GOREF_BIN"
export GOFLAGS=-mod=mod GOTOOLCHAIN=local
# a copy of the checkout, so the external tree stays untouched
work=${CK_GOREF_WORK:-$(mktemp -d)}
mkdir -p "$work/sing-box"
(cd "$CK_GOREF_DIR/sing-box" && tar --exclude=.git -cf - .) | tar -C "$work/sing-box" -xf -
cp "$here/policyupdate/zz_goref_policy_update_test.go" "$work/sing-box/protocol/ebpf/"
(cd "$work/sing-box" && go test -c -tags with_ebpf -o "$CK_GOREF_BIN/goref-policy-update" ./protocol/ebpf)
echo "built $CK_GOREF_BIN/goref-policy-update (run: GOREF_DRIVER=1 goref-policy-update -test.run '^TestGorefPolicyUpdateDriver$')"

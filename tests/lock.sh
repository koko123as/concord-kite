#!/bin/sh
# State lock (concordd service: take / inherit / stale; concordd ebpf: never taken by the
# supervisor or the network-change reset).
# Run from the repository root:  sh tests/lock.sh   (also under mksh / busybox sh)
# shellcheck disable=SC2015
set -u
REPO=$(cd "$(dirname "$0")/.." && pwd)
. "$REPO/tests/helpers.sh"
T=$(mktemp -d "${TMPDIR:-/tmp}/lock-test.XXXXXX")
trap 'rm -rf "$T"' EXIT
D=$T/data; mkdir -p "$D/run" "$D/bin" "$D/scripts"
cp "$REPO/files/settings.ini" "$D/settings.ini"
echo tok-secret-123 > "$D/token"
export DIR="$D"
unset CONCORD_LOCKED

# ---------------------------------------------------------------- lock (concordd service)
# `concordd service reload` takes the state lock like start / stop / apply / rollback (and is done
# at once while the core is stopped), so it shows how a state-changing command treats the lock
B=${CONCORDD:-$REPO/native/concordd/target/release/concordd}
svc() { CONCORD_DIR=$D "$B" service "$@"; }
sleep 60 & H=$!
hold() { mkdir -p "$D/run/api.lock"; echo "$1" > "$D/run/api.lock/pid"; }
hold $H
( sleep 2; rm -rf "$D/run/api.lock" ) &
_s=$(date +%s); svc reload > "$T/a"; _rc=$?; _e=$(date +%s)
[ $_rc = 0 ] && ok "lock: a waiting command gets it after the holder drops it" || bad "lock: reload rc=$_rc $(cat "$T/a")"
[ $((_e - _s)) -ge 1 ] && [ $((_e - _s)) -le 4 ] && ok "lock: waited about as long as the holder held it" || bad "lock: waited $((_e - _s)) s"
[ -d "$D/run/api.lock" ] && bad "lock: not released" || ok "lock: released when the command ends"
hold $H
_s=$(date +%s); CONCORD_LOCKED=$H svc reload > /dev/null; _rc=$?; _e=$(date +%s)
[ $_rc = 0 ] && [ $((_e - _s)) -le 1 ] && ok "lock: child of the holder (CONCORD_LOCKED) does not take it again" || bad "lock: child rc=$_rc after $((_e - _s)) s"
[ "$(cat "$D/run/api.lock/pid" 2> /dev/null)" = "$H" ] && ok "lock: the child leaves the parent's lock" || bad "lock: the child released the parent's lock"
( CONCORD_LOCKED=99999999 svc reload > /dev/null ) & W=$!
sleep 1
kill -0 $W 2> /dev/null && ok "lock: CONCORD_LOCKED of another pid does not pass (still waiting)" || bad "lock: foreign CONCORD_LOCKED passed"
rm -rf "$D/run/api.lock"; wait $W
hold 99999999
svc reload > "$T/d"; _rc=$?
[ $_rc = 0 ] && [ ! -d "$D/run/api.lock" ] && ok "lock: stale lock (holder gone) is recovered and released" || bad "lock: stale lock rc=$_rc"
kill $H 2> /dev/null
# the holder's pid is recorded and passed on: what `concordd ebpf down` (a child of `service stop`)
# sees (CONCORDD_EBPF_CMD: a stand-in that gets the same arguments)
printf '#!/bin/sh\necho "locked=$CONCORD_LOCKED holder=$(cat "$CONCORD_DIR/run/api.lock/pid")" > "%s/child"\n' "$T" > "$T/ebpf-stub"
chmod 755 "$T/ebpf-stub"
CONCORDD_EBPF_CMD=$T/ebpf-stub svc stop > /dev/null 2>&1
_l=$(sed -n 's/^locked=\([0-9]*\) .*/\1/p' "$T/child" 2> /dev/null)
[ -n "$_l" ] && grep -q "holder=$_l$" "$T/child" && ok "lock: holder pid recorded, CONCORD_LOCKED exported to the data plane child" || bad "lock: child saw $(cat "$T/child" 2>&1)"
[ -d "$D/run/api.lock" ] && bad "lock: stop left the lock" || ok "lock: stop released the lock"

# the state-changing commands hold the lock; the data plane's supervisor never inherits it
grep -q '"start" | "stop" | "restart" | "apply" | "reload" | "rollback"' "$REPO/native/concordd/src/service.rs" \
  && ok "service: start/stop/restart/apply/reload/rollback take the lock" || bad "service: lock missing"
# (Geo updates are concordd geo: tests/geo.sh checks that an automatic run only tries the lock
# and that a run under its holder does not take it again)
grep -q 'concordd service action' "$REPO/action.sh" && grep -A3 'fn action' "$REPO/native/concordd/src/service.rs" | grep -q take_lock \
  && ok "action.sh: concordd service action takes the lock" || bad "action: no lock"
E=$REPO/native/concordd/src/ebpf.rs
grep -q 'take_lock\|STATE_LOCK' "$E" && bad "concordd ebpf must not take the state lock" || ok "concordd ebpf: core_reset and the supervisor run outside the lock"
awk '/fn supervise\(/,/^    }$/' "$E" | grep -q 'remove_var("CONCORD_LOCKED")' && ok "concordd ebpf: supervisor drops CONCORD_LOCKED" || bad "concordd ebpf: supervisor keeps CONCORD_LOCKED"

# (the Clash API client: lib.sh api over curl is gone; concordd's in-process client is
# service::clash, covered by cargo test, and tests/dataplane.sh checks the network-change reset
# `concordd ebpf` sends to a stand-in controller)
summary

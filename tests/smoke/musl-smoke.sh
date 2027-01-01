#!/bin/sh
# musl smoke: the static aarch64 musl binaries the module ships (the core `concord`, the
# supervisor / panel `concordd`) run on a musl userland that is not the one they were built on
# (Alpine, busybox), with nothing but POSIX sh and busybox wget: their --version, the core's config
# check, a minimal core start (controller + mixed port, MATCH,DIRECT) and a minimal concordd start
# (panel API with and without the token). docs/musl-smoke.md has the decisions.
#
# usage: tests/smoke/musl-smoke.sh <concord> <concordd> [<repo root>]
#   <repo root> (default: two levels up from this script) supplies files/settings.ini.
# env: SMOKE_WORK (scratch dir, default mktemp -d), SMOKE_CORE_CTL (19090), SMOKE_CORE_MIXED
#   (17890), SMOKE_WAIT (seconds to wait for a listener, 20).
set -eu

CORE=${1:?usage: musl-smoke.sh <concord> <concordd> [<repo root>]}
DAEMON=${2:?usage: musl-smoke.sh <concord> <concordd> [<repo root>]}
ROOT=${3:-$(cd "$(dirname "$0")/../.." && pwd)}
# absolute paths: M2 runs the core from inside the scratch dir (cd), so a relative <concord>
# such as smoke-bin/concord would no longer resolve there
abspath() {
    case "$1" in
    /*) printf '%s\n' "$1" ;;
    *) printf '%s/%s\n' "$(cd "$(dirname "$1")" && pwd)" "$(basename "$1")" ;;
    esac
}
CORE=$(abspath "$CORE")
DAEMON=$(abspath "$DAEMON")
CTL=${SMOKE_CORE_CTL:-19090}
MIXED=${SMOKE_CORE_MIXED:-17890}
WAIT=${SMOKE_WAIT:-20}
# the panel port concordd reads from settings.ini (WEB_PORT, default 9091): the copied
# files/settings.ini does not set it, so the default
WEB=9091
WORK=${SMOKE_WORK:-$(mktemp -d)}
mkdir -p "$WORK"

fail=0
pids=""
ok() { echo "ok   $*"; }
bad() {
    echo "FAIL $*"
    fail=1
}
cleanup() {
    for p in $pids; do kill "$p" 2>/dev/null || true; done
}
trap cleanup EXIT INT TERM

# wait_http <url> [<header>]: 0 once the url answers 2xx within $WAIT seconds
wait_http() {
    i=0
    while [ "$i" -lt "$WAIT" ]; do
        if [ -n "${2:-}" ]; then
            wget -q -T 2 -O /dev/null --header "$2" "$1" 2>/dev/null && return 0
        else
            wget -q -T 2 -O /dev/null "$1" 2>/dev/null && return 0
        fi
        sleep 1
        i=$((i + 1))
    done
    return 1
}

show_log() {
    echo "---- $1"
    cat "$1" 2>/dev/null || true
    echo "----"
}

echo "userland: $(cat /etc/alpine-release 2>/dev/null || echo unknown) / $(uname -m)"
chmod +x "$CORE" "$DAEMON" 2>/dev/null || true

# ---- M1 --version (the core) / version (concordd)
if v=$("$CORE" --version 2>&1) && [ -n "$v" ]; then ok "M1 concord --version: $v"; else bad "M1 concord --version: $v"; fi
if v=$("$DAEMON" version 2>&1) && echo "$v" | grep -q '^concordd '; then
    ok "M1 concordd version: $v"
else
    bad "M1 concordd version: $v"
fi

# ---- M2 the core's config check (`-t -c`, what `concordd service check` runs)
mkdir -p "$WORK/core"
cat >"$WORK/core/mini.yaml" <<EOF
mixed-port: $MIXED
allow-lan: false
mode: rule
log-level: info
ipv6: false
external-controller: 127.0.0.1:$CTL
secret: ""
proxies: []
rules:
  - MATCH,DIRECT
EOF
if out=$(cd "$WORK/core" && "$CORE" -t -c mini.yaml 2>&1); then ok "M2 concord -t -c"; else bad "M2 concord -t -c: $out"; fi

# ---- M3 minimal core start: `run -c -d` (service.rs), controller GET /version, one request
# through the mixed port (DIRECT back to the controller)
"$CORE" run -c "$WORK/core/mini.yaml" -d "$WORK/core" >"$WORK/core/run.log" 2>&1 &
cpid=$!
pids="$pids $cpid"
if wait_http "http://127.0.0.1:$CTL/version"; then
    body=$(wget -q -T 5 -O - "http://127.0.0.1:$CTL/version" 2>&1 || true)
    if echo "$body" | grep -q '"version"'; then ok "M3 core controller /version: $body"; else bad "M3 core controller /version: $body"; fi
    if body=$(http_proxy="http://127.0.0.1:$MIXED" wget -q -T 5 -O - "http://127.0.0.1:$CTL/version" 2>&1) &&
        echo "$body" | grep -q '"version"'; then
        ok "M3 request through the mixed port"
    else
        bad "M3 request through the mixed port: $body"
    fi
else
    bad "M3 core controller did not answer in ${WAIT}s"
    show_log "$WORK/core/run.log"
fi
kill "$cpid" 2>/dev/null || true
wait "$cpid" 2>/dev/null || true

# ---- M4 minimal concordd start: `serve` without supervision (CONCORD_NO_SUPERVISE: no core,
# updater or Wi-Fi policy), the panel API answers a=status with the token and 401 without
D="$WORK/concord"
mkdir -p "$D/run" "$D/bin"
cp "$ROOT/files/settings.ini" "$D/settings.ini"
tok=smoke0123456789abcdef0123456789ab
printf '%s\n' "$tok" >"$D/token"
CONCORD_DIR="$D" CONCORD_NO_SUPERVISE=1 CONCORD_MODULE_PROP="$D/module.prop" \
    CONCORD_PKG_LIST="$D/packages.list" CONCORD_USER_DIR="$D/user" CONCORD_USER_DE_DIR="$D/user_de" \
    CONCORD_DIAG_FILE="$D/diag.txt" "$DAEMON" serve >"$WORK/concordd.log" 2>&1 &
dpid=$!
pids="$pids $dpid"
api="http://127.0.0.1:$WEB/cgi-bin/api?a=status"
if wait_http "$api" "X-Token: $tok"; then
    body=$(wget -q -T 5 -O - --header "X-Token: $tok" "$api" 2>&1 || true)
    case $body in
        "{"*) ok "M4 concordd a=status with the token: $(echo "$body" | cut -c1-160)" ;;
        *) bad "M4 concordd a=status: $body" ;;
    esac
    # busybox wget: a non-2xx answer exits non-zero and prints the status line
    if out=$(wget -q -T 5 -O /dev/null "$api" 2>&1); then
        bad "M4 concordd answered without the token"
    elif echo "$out" | grep -q 401; then
        ok "M4 concordd without the token: 401"
    else
        bad "M4 concordd without the token: $out"
    fi
else
    bad "M4 concordd panel did not answer in ${WAIT}s"
    show_log "$WORK/concordd.log"
    show_log "$D/run/service.log"
fi
kill "$dpid" 2>/dev/null || true
wait "$dpid" 2>/dev/null || true

if [ "$fail" -ne 0 ]; then
    show_log "$WORK/core/run.log"
    echo "musl smoke: FAILED"
    exit 1
fi
echo "musl smoke: all passed"

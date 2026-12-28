#!/bin/sh
# State lock (concordd service: take / inherit / stale) and the Clash API client (lib.sh api over
# curl, still used by ebpf-sup.sh).
# Run from the repository root:  sh tests/lock.sh   (also under mksh / busybox sh)
# shellcheck disable=SC2015
set -u
REPO=$(cd "$(dirname "$0")/.." && pwd)
. "$REPO/tests/helpers.sh"
T=$(mktemp -d "${TMPDIR:-/tmp}/lock-test.XXXXXX")
SRV=
trap '[ -n "$SRV" ] && kill "$SRV" 2>/dev/null; rm -rf "$T"' EXIT
D=$T/data; mkdir -p "$D/run" "$D/bin" "$D/scripts"
cp "$REPO/files/scripts/lib.sh" "$D/scripts/"
cp "$REPO/files/settings.ini" "$D/settings.ini"
echo tok-secret-123 > "$D/token"
export DIR="$D"
unset CONCORD_LOCKED
L="DIR=$D; . $D/scripts/lib.sh"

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
# the holder's pid is recorded and passed on: what ebpf.sh (a child of `service stop`) sees
printf '#!/bin/sh\necho "locked=$CONCORD_LOCKED holder=$(cat "$DIR/run/api.lock/pid")" > "%s/child"\n' "$T" > "$D/scripts/ebpf.sh"
svc stop > /dev/null 2>&1
_l=$(sed -n 's/^locked=\([0-9]*\) .*/\1/p' "$T/child" 2> /dev/null)
[ -n "$_l" ] && grep -q "holder=$_l$" "$T/child" && ok "lock: holder pid recorded, CONCORD_LOCKED exported to child scripts" || bad "lock: child saw $(cat "$T/child" 2>&1)"
[ -d "$D/run/api.lock" ] && bad "lock: stop left the lock" || ok "lock: stop released the lock"

# the state-changing commands hold the lock; ebpf.sh's supervisor never inherits it
grep -q '"start" | "stop" | "restart" | "apply" | "reload" | "rollback"' "$REPO/native/concordd/src/service.rs" \
  && ok "service: start/stop/restart/apply/reload/rollback take the lock" || bad "service: lock missing"
# (Geo updates are concordd geo: tests/geo.sh checks that an automatic run only tries the lock
# and that a run under its holder does not take it again)
grep -q 'concordd service action' "$REPO/action.sh" && grep -A3 'fn action' "$REPO/native/concordd/src/service.rs" | grep -q take_lock \
  && ok "action.sh: concordd service action takes the lock" || bad "action: no lock"
cat "$REPO"/files/scripts/ebpf*.sh | awk '/^core_reset\(\)/,/^}/'  | grep -q take_lock && bad "ebpf.sh core_reset must not take the lock" || ok "ebpf.sh: core_reset runs outside the lock"
cat "$REPO"/files/scripts/ebpf*.sh | awk '/^run\(\)/,/^}/'  | grep -q 'unset CONCORD_LOCKED' && ok "ebpf.sh: supervisor drops CONCORD_LOCKED" || bad "ebpf.sh: supervisor keeps CONCORD_LOCKED"

# ---------------------------------------------------------------- api() over curl
if command -v curl > /dev/null 2>&1 && command -v python3 > /dev/null 2>&1; then
  P=$((30000 + $$ % 20000))
  sed -i "s/^CONTROLLER_PORT=.*/CONTROLLER_PORT=$P/" "$D/settings.ini"
  # curl stand-in for the bundled one: records its argv
  printf '#!/bin/sh\necho "$*" >> "%s/curl.args"\nexec "%s" "$@"\n' "$T" "$(command -v curl)" > "$D/bin/curl"; chmod 755 "$D/bin/curl"
  cat > "$T/srv.py" <<'PY'
import http.server, json, sys
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def handle_one(self):
        n = int(self.headers.get("Content-Length") or 0); body = self.rfile.read(n).decode() if n else ""
        with open(sys.argv[2], "a") as f: f.write("%s %s auth=%s body=%s\n" % (self.command, self.path, self.headers.get("Authorization"), body))
        if self.path.startswith("/configs"):
            if "bad" in body:
                out = json.dumps({"message": "proxy group G: unknown proxy X"}, separators=(",", ":")).encode(); self.send_response(400)
            else:
                self.send_response(204); self.end_headers(); return
        elif self.path == "/slow":
            import time; time.sleep(5); out = b"{}"; self.send_response(200)
        else:
            out = b'{"a":1}\n{"b":2}'; self.send_response(200)
        self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
    do_GET = do_PUT = do_POST = do_DELETE = handle_one
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
  python3 "$T/srv.py" "$P" "$T/srv.log" & SRV=$!
  _i=0; while [ $_i -lt 50 ] && ! curl -s -o /dev/null "http://127.0.0.1:$P/x"; do sleep 0.1; _i=$((_i + 1)); done
  : > "$T/srv.log"
  sh -c "$L; api PUT '/configs?force=true' '{\"path\":\"/x/good.yaml\"}'" > "$T/r1"; echo "rc=$?" >> "$T/r1"
  [ "$(cat "$T/r1")" = "$(printf '204\nrc=0')" ] && ok "api: 204 prints only the code" || bad "api: 204 -> $(cat "$T/r1")"
  check_has "$T/srv.log" 'PUT /configs?force=true auth=Bearer tok-secret-123 body={"path":"/x/good.yaml"}' "api: method, path, token header and body"
  sh -c "$L; api PUT '/configs?force=true' '{\"path\":\"/x/bad.yaml\"}'" > "$T/r2"
  [ "$(head -n 1 "$T/r2")" = 400 ] && ok "api: 400 code line" || bad "api: 400 -> $(cat "$T/r2")"
  msg=$(sed 1d "$T/r2" | sed -n 's/.*"message":"\(.*\)".*/\1/p')
  [ "$msg" = "proxy group G: unknown proxy X" ] && ok "api: 400 message parsed (like service apply does)" || bad "api: message '$msg'"
  sh -c "$L; api GET /version" > "$T/r3"
  [ "$(cat "$T/r3")" = "$(printf '200\n{"a":1}\n{"b":2}')" ] && ok "api: multi-line body kept, newline added at the end" || bad "api: body $(cat "$T/r3")"
  sh -c "$L; api DELETE /connections" | head -n 1 > "$T/r4"; sh -c "$L; api POST /cache/dns/flush" | head -n 1 >> "$T/r4"
  [ "$(cat "$T/r4")" = "$(printf '200\n200')" ] && ok "api: DELETE / POST without body (core_reset)" || bad "api: $(cat "$T/r4")"
  check_has "$T/srv.log" 'POST /cache/dns/flush auth=Bearer tok-secret-123 body=$' "api: empty POST body"
  grep -q 'tok-secret-123' "$T/curl.args" && bad "api: token appeared on curl's command line" || ok "api: token never on curl's command line"
  grep -q -- '--max-time' "$T/curl.args" && ok "api: --max-time set" || bad "api: no --max-time"
  _s=$(date +%s); API_MAX_TIME=1 sh -c "$L; api GET /slow" > "$T/r5"; _rc=$?; _e=$(date +%s)
  [ $_rc -ne 0 ] && [ $((_e - _s)) -le 3 ] && ok "api: gives up after API_MAX_TIME" || bad "api: slow answer rc=$_rc after $((_e - _s)) s"
  kill $SRV; SRV=; sleep 0.2
  sh -c "$L; api GET /version" > "$T/r6" && bad "api: no server should fail" || ok "api: no answer -> non-zero, nothing printed"
  [ -s "$T/r6" ] && bad "api: printed '$(cat "$T/r6")' without a server" || ok "api: no output without a server"
  ls "$D/run" | grep -q '^\.api' && bad "api: temp files left" || ok "api: temp files removed"
else
  skip "curl / python3 missing: api() tests"
fi
summary

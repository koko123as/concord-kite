#!/bin/sh
# `concordd web` / `concordd service` (and the daemon's guard) against golden output recorded
# from the old scripts/web.sh / concord.sh / action.sh: stdout, stderr, exit code, the service.log
# lines, the data plane / core calls and the controller requests of every case, with pids, times,
# ports and the temp dir normalized. The core is a fake (python: TProxy listener + controller).
#   ORIG=REV UPDATE_GOLDEN=1 sh tests/service.sh   record the golden from git revision REV (the
#                                                  scripts that were replaced; needs the old binary
#                                                  as ORIG_CONCORDD)
# Run from the repository root (dash, mksh, busybox sh). Needs CONCORDD and python3.
# shellcheck disable=SC2015
set -u
REPO=$(cd "$(dirname "$0")/.." && pwd)
. "$REPO/tests/helpers.sh"
CONCORDD=${CONCORDD:-$REPO/native/concordd/target/release/concordd}
[ -x "$CONCORDD" ] || { echo "concordd binary not found ($CONCORDD); set CONCORDD"; exit 1; }
command -v python3 > /dev/null 2>&1 || { echo "python3 is needed"; exit 1; }
ORIG=${ORIG:-}
GOLD=$REPO/tests/service/golden.txt
T=$(mktemp -d "${TMPDIR:-/tmp}/service-test.XXXXXX")
D=$T/data
LST=
cleanup() {
  [ -n "$LST" ] && kill "$LST" 2> /dev/null
  CONCORD_DIR=$D "$D/bin/concordd" web stop > /dev/null 2>&1
  pkill -f "$T/" 2> /dev/null; rm -rf "$T"
}
trap cleanup EXIT
mkdir -p "$D/run" "$D/bin" "$D/scripts" "$D/profiles" "$D/override" "$T/out"
WP=$((22000 + $$ % 9000)); TP=$((WP + 1)); DP=$((WP + 2)); CP=$((WP + 3))
cp "$REPO/files/settings.ini" "$D/settings.ini"
# no automatic Geo update (no network here); the panel / supervisor only where a case asks for it
sed -i -e "s/^WEB_PORT=.*/WEB_PORT=$WP/" -e "s/^TPROXY_PORT=.*/TPROXY_PORT=$TP/" -e "s/^DNS_PORT=.*/DNS_PORT=$DP/" \
  -e "s/^CONTROLLER_PORT=.*/CONTROLLER_PORT=$CP/" -e "s/^GEO_AUTO_UPDATE=.*/GEO_AUTO_UPDATE=0/" \
  -e "s/^WEB_AUTO_START=.*/WEB_AUTO_START=0/" -e "s/^WATCHDOG=.*/WATCHDOG=0/" "$D/settings.ini"
set_ini() { sed -i "s/^$1=.*/$1=$2/" "$D/settings.ini"; }
cp "$REPO/files/scripts/settings.def" "$D/scripts/"
cp "$REPO/files/profile.yaml" "$D/profile.yaml"
cp "$REPO/files/scripts/profile.default.yaml" "$D/scripts/"
printf 'LOG_LEVEL=\nIPV6=0\nSNIFFER=1\n' > "$D/override/options"
echo tok0123456789abcdef0123456789abc > "$D/token"; chmod 600 "$D/token"
mkdir -p "$D/lib" "$T/fbin" "$T/modules/concord_tproxy"
printf 'id=concord_tproxy\nversion=r8-fixTEST\nversionCode=99\n' > "$T/modules/concord_tproxy/module.prop"
# the old scripts talked to the controller through the bundled curl
ln -s "$(command -v curl)" "$D/bin/curl"
# the data plane: a stub that records its calls (ebpf.fail: "up" fails); `concordd service` runs it
# through CONCORDD_EBPF_CMD, the old concord.sh (ORIG) as scripts/ebpf.sh; its "ebpf.sh" label
# keeps the golden recorded from the old scripts
cat > "$D/scripts/ebpf.sh" <<EOF
#!/bin/sh
echo "ebpf.sh \$1 caller=\${CONCORD_CALLER:-} locked=\${CONCORD_LOCKED:+yes}" >> "$T/calls"
case "\$1" in
  up) [ -f "$T/ebpf.fail" ] && { echo "eBPF refused"; exit 1; } ;;
  status) echo "eBPF data plane: active (stub)" ;;
  diag) echo "noise"; echo "== ip -4 rule"; echo "rule line" ;;
esac
exit 0
EOF
# bin/gidrun: passes the self test, runs the core as is
printf '#!/bin/sh\n[ "$1" = /system/bin/true ] && exit 0\nexec "$@"\n' > "$D/bin/gidrun"
# the core (run through the loader): a TProxy listener and a controller whose PUT /configs answers
# come from ctl.queue (204 | 400 | 400dns | 500 | drop; 204 when empty); core.exit: dies at once,
# core.reject: rejects the profile once
cat > "$T/core.py" <<'PY'
import http.server, os, socket, sys
tp, cp, t = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.bind(("127.0.0.1", tp)); l.listen()
def pop():
    q = os.path.join(t, "ctl.queue")
    try: w = open(q).read().split()
    except OSError: w = []
    open(q, "w").write(" ".join(w[1:]))
    return w[0] if w else "204"
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_PUT(self):
        n = int(self.headers.get("Content-Length") or 0); body = self.rfile.read(n).decode()
        with open(os.path.join(t, "ctl.log"), "a") as f: f.write("PUT %s auth=%s %s\n" % (self.path, self.headers.get("Authorization"), body))
        m = pop()
        if m == "drop": self.close_connection = True; self.connection.close(); return
        if m.startswith("400"):
            out = b'{"message":"DNS nameserver bad: x"}' if m == "400dns" else b'{"message":"proxy group G: unknown proxy X"}'
            self.send_response(400); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out); return
        self.send_response(int(m)); self.send_header("Content-Length", "0"); self.end_headers()
http.server.ThreadingHTTPServer(("127.0.0.1", cp), H).serve_forever()
PY
cat > "$D/lib/ld-musl-aarch64.so.1" <<EOF
#!/bin/sh
echo "core \$*" >> "$T/calls"
[ -f "$T/core.exit" ] && { echo "fatal: boom"; exit 1; }
[ -f "$T/core.reject" ] && { rm -f "$T/core.reject"; echo 'level=error msg="config apply failed: proxy X: bad"'; sleep 0.5; exit 1; }
exec python3 "$T/core.py" $TP $CP "$T" concord-fake-core
EOF
printf '#!/bin/sh\necho "am $*" | sed "s/token=.*/token=<t>/" >> "%s/calls"\n[ -f "%s/am.ok" ]\n' "$T" "$T" > "$T/fbin/am"
chmod 755 "$D/scripts/ebpf.sh" "$D/bin/gidrun" "$D/lib/ld-musl-aarch64.so.1" "$T/fbin/am"
if [ -n "$ORIG" ]; then
  cp "${ORIG_CONCORDD:?ORIG_CONCORDD: the concordd built from $ORIG}" "$D/bin/concordd"
  for f in web.sh lib.sh concord.sh; do git -C "$REPO" show "$ORIG:files/scripts/$f" > "$D/scripts/$f"; done
  sed -i "s|^DIR=/data/adb/concord$|DIR=$D|" "$D/scripts/concord.sh"
  git -C "$REPO" show "$ORIG:action.sh" | sed "s|^DATA=/data/adb/concord$|DATA=$D|" > "$T/action.sh"
else
  cp "$CONCORDD" "$D/bin/concordd"
fi
chmod 755 "$D/bin/concordd"
# the daemon serves the panel only here: no supervisor, no timers
# (DIR: the old scripts called web.sh with it unset, which only worked on the phone)
export CONCORD_NO_SUPERVISE=1 CONCORDD_EBPF_CMD=$D/scripts/ebpf.sh TZ=UTC0 CONCORD_DIR=$D DIR=$D CONCORD_DIAG_FILE=$T/diag.txt PATH="$T/fbin:$PATH" \
  CONCORD_MODULE_PROP=$T/modules/concord_tproxy/module.prop
unset CONCORD_LOCKED CONCORD_CALLER
web() { if [ -n "$ORIG" ]; then DIR=$D sh "$D/scripts/web.sh" "$@"; else CONCORD_DIR=$D "$D/bin/concordd" web "$@"; fi; }
svc() { if [ -n "$ORIG" ]; then sh "$D/scripts/concord.sh" "$@"; else CONCORD_DIR=$D "$D/bin/concordd" service "$@"; fi; }
# (the new action.sh: CONCORD_CALLER=action.sh exec bin/concordd service action)
action() { if [ -n "$ORIG" ]; then sh "$T/action.sh"; else CONCORD_CALLER=action.sh CONCORD_DIR=$D "$D/bin/concordd" service action; fi; }

: > "$T/result"
# normalize: temp dir, ports, pids, times, the program's name in usage lines
norm() {
  sed -e 's/pid [0-9][0-9]*/pid <N>/g' -e "s|$T|<T>|g" -e "s|:$WP\\b|:<WEB>|g" -e "s|port $WP |port <WEB> |g" \
    -e "s|\\b$TP\\b|<TP>|g" -e "s|\\b$DP\\b|<DNS>|g" -e "s|\\b$CP\\b|<CTL>|g" \
    -e 's/\] concord\.sh /] <svc> /' -e 's/\] concordd service /] <svc> /' -e 's/; parents: .*/; parents: <p>/' \
    -e 's/^usage: [^ ]*concord\.sh /usage: <svc> /' -e 's/^usage: concordd service /usage: <svc> /' \
    -e 's/(password: .*)$/(password: <token command>)/' -e 's/(sign in: .*)$/(sign in: <panel command>)/' \
    -e 's|^Panel: http://127.0.0.1:[^ ]*/ |Panel: <url> |' \
    -e "s|$(tr -d '\n' < "$D/token" 2> /dev/null || echo NOTOKEN)|<tok>|g" \
    -e 's/revision [0-9]\{6,\}/revision <ts>/' -e 's/ rollback [0-9]\{6,\}: by / rollback <ts>: by /' \
    -e 's/"ts":[0-9]*/"ts":<ts>/g' -e 's/已回滚到 [0-9-]* [0-9:]*（/已回滚到 <when>（/' -e 's/^== .* version=.*/== <date> <version>/' \
    -e 's/^\[[0-9-]* [0-9:]*\]/[<time>]/' \
    -e 's/^usage: web\.sh /usage: <web> /' -e 's/^usage: concordd web /usage: <web> /'
}
# case NAME CMD...: run it, record stdout / stderr / exit code / new service.log lines
case_() {
  _n=$1; shift
  _l=0; [ -f "$D/run/service.log" ] && _l=$(wc -l < "$D/run/service.log")
  "$@" > "$T/out/o" 2> "$T/out/e"; _rc=$?
  {
    echo "== $_n (exit $_rc)"
    awk 1 "$T/out/o" | norm | sed 's/^/out: /'
    awk 1 "$T/out/e" | norm | sed 's/^/err: /'
    [ -f "$D/run/service.log" ] && tail -n +"$((_l + 1))" "$D/run/service.log" | grep -v '\] concordd: ' | norm | sed 's/^/log: /'
    [ -f "$T/calls" ] && norm < "$T/calls" | sed 's/^/call: /'
    [ -f "$T/ctl.log" ] && norm < "$T/ctl.log" | sed 's/^/ctl: /'
  } >> "$T/result"
  rm -f "$T/calls" "$T/ctl.log"
}

# ---------------------------------------------------------------- web
case_ "web status (stopped)" web status
rm -f "$D/token"
case_ "web start (no token yet)" web start
[ -s "$D/token" ] && [ "$(stat -c %a "$D/token")" = 600 ] && ok "web start: token created, 0600" || bad "web start: token $(ls -l "$D/token" 2>&1)"
[ "$(wc -c < "$D/token" | tr -d ' ')" = 32 ] && ok "web start: 32-character token" || bad "token: $(cat "$D/token")"
[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$WP/")" != 000 ] && ok "web start: panel answers" || bad "panel does not answer"
case_ "web start (running)" web start
case_ "web status (running)" web status
case_ "web restart" web restart
case_ "web stop" web stop
[ -f "$D/run/concordd.pid" ] && bad "web stop: pid file left" || ok "web stop: pid file removed"
curl -s -o /dev/null "http://127.0.0.1:$WP/" && bad "web stop: panel still answers" || ok "web stop: panel gone"
case_ "web stop (stopped)" web stop
python3 -c 'import socket,sys,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(); time.sleep(600)' "$WP" &
LST=$!; sleep 0.5
case_ "web start (port in use)" web start
kill "$LST"; LST=; sleep 0.3
case_ "web bad command" web nope

# ---------------------------------------------------------------- service (concord.sh)
core_up() { [ -f "$D/run/concord.pid" ] && [ -d "/proc/$(cat "$D/run/concord.pid")" ]; }
diag_heads() {
  if [ -n "$ORIG" ]; then sh "$D/scripts/concord.sh" diag; else "$D/bin/concordd" service diag; fi \
    | grep '^-- \|^== \|^running\|^stopped\|^panel\|^current\|^legacy\|^last error\|^fake v6\|^core tcp6\|^rule line\|^eBPF'
}
case_ "service status (stopped)" svc status
case_ "service token" svc token
case_ "service bad command" svc nope
case_ "service revisions (none)" svc revisions
case_ "service apply (core stopped)" svc apply
[ -s "$D/run/profile.gen.yaml" ] && ok "apply: profile generated" || bad "apply: no profile.gen.yaml"
export CONCORD_CALLER=test
case_ "service reload (core stopped)" svc reload
unset CONCORD_CALLER
case_ "service rollback (bad revision)" svc rollback x1
case_ "service rollback (missing)" svc rollback 123
case_ "service start" svc start
core_up && ok "start: core running" || bad "start: no core"
case_ "service status (running)" svc status
case_ "service start (already running)" svc start
case_ "service apply (hot reload)" svc apply
echo 400 > "$T/ctl.queue"
case_ "service apply (rejected)" svc apply
case_ "last_error after the rejection" cat "$D/run/last_error"
set_ini SUB_DNS 1; echo 400dns > "$T/ctl.queue"
case_ "service apply (DNS rejected, built-in DNS)" svc apply
set_ini SUB_DNS 0
case_ "service reload (running)" svc reload
echo 500 > "$T/ctl.queue"
case_ "service reload (controller error)" svc reload
REV=$(ls "$D/revisions" | grep '\.yaml$' | sort -n | head -n 1); REV=${REV%.yaml}
case_ "service rollback" svc rollback "$REV"
echo 400 > "$T/ctl.queue"
case_ "service rollback (rejected)" svc rollback "$REV"
case_ "service revisions" svc revisions
echo drop > "$T/ctl.queue"
case_ "service apply (controller does not answer: restart)" svc apply
core_up && ok "apply without an answer: core restarted" || bad "apply without an answer: no core"
case_ "service panel (no browser)" svc panel
touch "$T/am.ok"
case_ "service panel" svc panel
web stop > /dev/null 2>&1
case_ "service web status" svc web status
case_ "service diag (report headings)" diag_heads
[ -s "$T/diag.txt" ] && ok "diag: report file written" || bad "diag: no report file"
case_ "service restart" svc restart
case_ "service stop" svc stop
core_up && bad "stop: core still running" || ok "stop: core gone"
case_ "service stop (stopped)" svc stop
mv "$D/profile.yaml" "$D/profile.yaml.keep"; printf 'proxies: [\n' > "$D/profile.yaml"
case_ "service start (profile error)" svc start
mv "$D/profile.yaml.keep" "$D/profile.yaml"
touch "$T/core.exit"
case_ "service start (core exits)" svc start
rm -f "$T/core.exit"; touch "$T/core.reject"
case_ "service start (core rejects: last good profile)" svc start
svc stop > /dev/null 2>&1; rm -f "$T/calls"
python3 -c 'import socket,sys,time; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", int(sys.argv[1]))); time.sleep(600)' "$DP" &
LST=$!; sleep 0.5
case_ "service start (DNS port in use)" svc start
kill "$LST"; LST=; sleep 0.3
touch "$T/ebpf.fail"
case_ "service start (data plane refused)" svc start
rm -f "$T/ebpf.fail"
case_ "action (start)" action
case_ "action (stop)" action
# supervised by the daemon (WATCHDOG=1): the core is started and stopped through it
unset CONCORD_NO_SUPERVISE
set_ini WATCHDOG 1; set_ini WEB_AUTO_START 1
case_ "service start (supervised)" svc start
case_ "service stop (supervised)" svc stop
web stop > /dev/null 2>&1
export CONCORD_NO_SUPERVISE=1; set_ini WATCHDOG 0; set_ini WEB_AUTO_START 0

# ---------------------------------------------------------------- golden
if [ "${UPDATE_GOLDEN:-0}" = 1 ]; then
  mkdir -p "$(dirname "$GOLD")"; cp "$T/result" "$GOLD"; ok "golden written ($GOLD)"
elif diff -u "$GOLD" "$T/result" > "$T/diff"; then
  ok "output matches the golden recorded from the old scripts"
else
  bad "output differs from the golden:"; sed 's/^/     | /' "$T/diff"
fi

# ---------------------------------------------------------------- guard (new: nothing to record)
if [ -z "$ORIG" ]; then
  web start > /dev/null 2>&1
  S1=$(cat "$D/run/concordd.pid" 2> /dev/null); G=$(cat "$D/run/concordd.guard.pid" 2> /dev/null)
  [ -n "$G" ] && [ -d "/proc/$G" ] && ok "guard running (pid $G)" || bad "no guard process"
  kill -9 "$S1" 2> /dev/null
  _i=0; S2=
  while [ $_i -lt 50 ]; do
    S2=$(cat "$D/run/concordd.pid" 2> /dev/null)
    [ -n "$S2" ] && [ "$S2" != "$S1" ] && [ -d "/proc/$S2" ] && curl -s -o /dev/null "http://127.0.0.1:$WP/" && break
    sleep 0.1; _i=$((_i + 1))
  done
  [ -n "$S2" ] && [ "$S2" != "$S1" ] && ok "serve killed (SIGKILL): the guard started it again ($S1 -> $S2)" || bad "serve not restarted after SIGKILL"
  check_has "$D/run/service.log" "serve (pid $S1) died (signal 9); restarting in 1 s" "guard: the crash is logged"
  web stop > /dev/null
  sleep 1.5
  [ -d "/proc/$G" ] && bad "guard still running after web stop" || ok "web stop ends the guard"
  [ -f "$D/run/concordd.pid" ] && [ -d "/proc/$(cat "$D/run/concordd.pid")" ] && bad "serve restarted after web stop" || ok "web stop: serve not restarted"
  # the guard waits before a restart; a start meanwhile wakes it instead of starting a second guard
  web start > /dev/null 2>&1; G=$(cat "$D/run/concordd.guard.pid"); S1=$(cat "$D/run/concordd.pid")
  kill -9 "$S1"; sleep 0.2; S2=$(cat "$D/run/concordd.pid" 2> /dev/null)
  kill -9 "$S2" 2> /dev/null; sleep 0.2
  web start > /dev/null 2>&1 && ok "start while the guard waits (2 s back-off)" || bad "start while the guard waits"
  [ "$(cat "$D/run/concordd.guard.pid")" = "$G" ] && [ "$(pgrep -fc "$D/bin/concordd guard")" = 1 ] && ok "one guard only" || bad "guards: $(pgrep -fa "$D/bin/concordd guard")"
  web stop > /dev/null
fi
summary

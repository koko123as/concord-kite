#!/bin/sh
# `concordd web` (and the daemon's guard) against golden output recorded from the old
# scripts/web.sh: stdout, stderr, exit code and the service.log lines of every case, with pids,
# times, ports and the temp dir normalized.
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
WP=$((22000 + $$ % 9000))
cp "$REPO/files/settings.ini" "$D/settings.ini"
sed -i "s/^WEB_PORT=.*/WEB_PORT=$WP/" "$D/settings.ini"
cp "$REPO/files/scripts/settings.def" "$D/scripts/"
if [ -n "$ORIG" ]; then
  cp "${ORIG_CONCORDD:?ORIG_CONCORDD: the concordd built from $ORIG}" "$D/bin/concordd"
  for f in web.sh lib.sh; do git -C "$REPO" show "$ORIG:files/scripts/$f" > "$D/scripts/$f"; done
else
  cp "$CONCORDD" "$D/bin/concordd"
fi
chmod 755 "$D/bin/concordd"
# the daemon serves the panel only here: no supervisor, no timers
export CONCORD_NO_SUPERVISE=1 TZ=UTC0 CONCORD_DIR=$D
unset CONCORD_LOCKED CONCORD_CALLER
web() { if [ -n "$ORIG" ]; then DIR=$D sh "$D/scripts/web.sh" "$@"; else CONCORD_DIR=$D "$D/bin/concordd" web "$@"; fi; }

: > "$T/result"
# normalize: temp dir, ports, pids, times, the program's name in usage lines
norm() {
  sed -e "s|$T|<T>|g" -e "s|:$WP\\b|:<WEB>|g" -e "s|port $WP |port <WEB> |g" \
    -e 's/pid [0-9][0-9]*/pid <N>/g' -e 's/^\[[0-9-]* [0-9:]*\]/[<time>]/' \
    -e 's/^usage: web\.sh /usage: <web> /' -e 's/^usage: concordd web /usage: <web> /'
}
# case NAME CMD...: run it, record stdout / stderr / exit code / new service.log lines
case_() {
  _n=$1; shift
  _l=0; [ -f "$D/run/service.log" ] && _l=$(wc -l < "$D/run/service.log")
  "$@" > "$T/out/o" 2> "$T/out/e"; _rc=$?
  {
    echo "== $_n (exit $_rc)"
    norm < "$T/out/o" | sed 's/^/out: /'
    norm < "$T/out/e" | sed 's/^/err: /'
    [ -f "$D/run/service.log" ] && tail -n +"$((_l + 1))" "$D/run/service.log" | norm | sed 's/^/log: /'
  } >> "$T/result"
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

#!/bin/sh
# concordd's supervisor and updater with a fake core and stub scripts (no device, no root).
# Run from the repository root:  sh tests/daemon.sh   (CONCORDD=path to the binary)
# shellcheck disable=SC2015
set -u
REPO=$(cd "$(dirname "$0")/.." && pwd)
. "$REPO/tests/helpers.sh"
B=${CONCORDD:-$REPO/native/concordd/target/release/concordd}
[ -x "$B" ] || { echo "concordd binary not found ($B)"; exit 1; }
command -v python3 > /dev/null 2>&1 || { echo "python3 is needed (fake core)"; exit 1; }
T=$(mktemp -d "${TMPDIR:-/tmp}/daemon-test.XXXXXX")
D=$T/data
cleanup() { [ -f "$D/run/concordd.pid" ] && kill "$(cat "$D/run/concordd.pid")" 2>/dev/null; pkill -f "$T/" 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT
mkdir -p "$D/scripts" "$D/bin" "$D/lib" "$D/run" "$D/profiles/pa" "$T/calls.d"
cp "$REPO/files/settings.ini" "$D/settings.ini"
TP=$((30000 + $$ % 20000)); WP=$((TP + 1))
sed -i "s/^TPROXY_PORT=.*/TPROXY_PORT=$TP/; s/^WEB_PORT=.*/WEB_PORT=$WP/; s/^WATCHDOG_MAX=.*/WATCHDOG_MAX=2/" "$D/settings.ini"
echo tok > "$D/token"
# fake core: listens on the TProxy port until killed (the loader stub runs it)
cat > "$D/lib/ld-musl-aarch64.so.1" <<PY
#!/bin/sh
echo "core \$*" >> "$T/calls"
exec python3 -c 'import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", $TP)); s.listen(); time.sleep(3600)' concord-fake-core
PY
chmod 755 "$D/lib/ld-musl-aarch64.so.1"; : > "$D/bin/concord"
for s in ebpf profiles concord geo; do
  printf '#!/bin/sh\necho "%s.sh $* locked=${CONCORD_LOCKED:-}" >> "%s/calls"\n[ "$1 $2" = "update pb" ] && { echo "boom https://sub.example.com/x" >&2; exit 1; }\necho OK\n' "$s" "$T" > "$D/scripts/$s.sh"
done
: > "$T/calls"
export CONCORD_DIR="$D" CONCORDD_UPDATE_GRACE=0
wait_for() { _i=0; while [ $_i -lt "$2" ]; do grep -q -- "$3" "$1" 2>/dev/null && return 0; sleep 0.1; _i=$((_i + 1)); done; return 1; }

"$B" start > "$T/start.out" 2>&1 && ok "start" || { bad "start: $(cat "$T/start.out")"; cat "$D/run/web.log"; exit 1; }
"$B" start | grep -q 'panel running pid' && ok "start again: already running" || bad "second start"
"$B" status | grep -q "running pid .* on 127.0.0.1:$WP" && ok "status" || bad "status"
"$B" ctl ping | grep -q '^OK' && ok "ctl ping" || bad "ctl ping"

# ---- supervision
r=$("$B" ctl core-start ""); case "$r" in "OK "*) ok "core-start: $r" ;; *) bad "core-start: $r" ;; esac
P1=$(cat "$D/run/concord.pid")
grep -q concord-fake-core "/proc/$P1/cmdline" && ok "core runs (pid file written)" || bad "core not running"
case "$("$B" ctl core-start "")" in "OK running $P1") ok "core-start while running: no second core" ;; *) bad "second core-start" ;; esac
curl -s -H "X-Token: tok" "http://127.0.0.1:$WP/cgi-bin/api?a=status" | grep -q "\"watchdog\":\"running pid $(cat "$D/run/concordd.pid")\"" && ok "api status: watchdog running" || bad "api status watchdog"
: > "$T/calls"; kill -9 "$P1"
wait_for "$T/calls" 30 "ebpf.sh down locked=" && ok "crash (FAIL_MODE=open): data plane down" || bad "crash: no ebpf.sh down"
check_has "$D/run/service.log" "core exited unexpectedly (status -1, crash 1" "crash logged"
wait_for "$T/calls" 60 "ebpf.sh up" && ok "core restarted after the backoff, data plane up" || bad "no restart"
P2=$(cat "$D/run/concord.pid"); [ "$P2" != "$P1" ] && ok "new core pid" || bad "same pid"
grep -q "locked=$(cat "$D/run/concordd.pid")" "$T/calls" && ok "scripts run with the daemon's lock (CONCORD_LOCKED)" || bad "lock not passed"
[ -d "$D/run/api.lock" ] && bad "lock left behind" || ok "lock released after the restart"
# lock busy: the restart waits
mkdir "$D/run/api.lock"; echo $$ > "$D/run/api.lock/pid"
: > "$T/calls"; kill -9 "$P2"; sleep 1.5
grep -q "ebpf.sh down" "$T/calls" && bad "ran while the lock was held" || ok "lock busy: crash handling waits"
rm -rf "$D/run/api.lock"
wait_for "$T/calls" 80 "ebpf.sh down" && ok "lock free again: crash handled (retry)" || bad "no retry after the lock was freed"
wait_for "$T/calls" 120 "ebpf.sh up" && ok "restarted after the retry" || bad "no restart after the retry"
# more than WATCHDOG_MAX crashes: give up
P3=$(cat "$D/run/concord.pid"); : > "$T/calls"; kill -9 "$P3"
wait_for "$D/run/last_error" 120 "已停止自动重启" && ok "gives up after WATCHDOG_MAX crashes" || bad "did not give up"
# stop: no restart
r=$("$B" ctl core-start ""); P4=$(cat "$D/run/concord.pid")
: > "$T/calls"; "$B" ctl core-stop | grep -q '^OK' && ok "core-stop" || bad "core-stop"
sleep 2.5
[ -d "/proc/$P4" ] && bad "core still running" || ok "core stopped"
grep -q "ebpf.sh" "$T/calls" && bad "stop treated as a crash" || ok "stop is not a crash"
[ -f "$D/run/concord.pid" ] && bad "pid file left" || ok "pid file removed"
# daemon restart adopts a running core
r=$("$B" ctl core-start ""); P5=$(cat "$D/run/concord.pid")
"$B" stop > /dev/null; sleep 0.3
[ -d "/proc/$P5" ] && ok "core survives a daemon stop" || bad "core died with the daemon"
"$B" start > /dev/null; sleep 0.5
check_has "$D/run/service.log" "watching the running core (pid $P5)" "restarted daemon adopts the core (pidfd)"
: > "$T/calls"; kill -9 "$P5"
wait_for "$T/calls" 40 "ebpf.sh down" && ok "adopted core's crash noticed" || bad "adopted core crash missed"
wait_for "$T/calls" 60 "ebpf.sh up" && ok "adopted core restarted" || bad "adopted core not restarted"
"$B" ctl core-stop > /dev/null

# ---- updater: due profile updated at once (grace 0), failure retried later, no busy loop
echo https://sub.example.com/a > "$D/profiles/pa/url"
printf 'name=A\ninterval=1\nupdated=1000\n' > "$D/profiles/pa/meta"; echo pa > "$D/profiles/current"
: > "$T/calls"; "$B" ctl replan > /dev/null
wait_for "$T/calls" 50 "profiles.sh update pa" && ok "updater: due profile updated after a replan" || bad "updater did not run"
wait_for "$T/calls" 30 "concord.sh apply" && ok "updater: current profile applied" || bad "no apply"
grep -q '^retry_at=0$' "$D/profiles/pa/meta" && ok "updater: retry_at reset" || bad "retry_at"
printf 'name=A\ninterval=1\nupdated=1000\n' > "$D/profiles/pa/meta"
: > "$T/calls"; "$B" ctl replan > /dev/null; sleep 1
grep -q "profiles.sh update pa" "$T/calls" && bad "updater: same profile run again at once" || ok "updater: a profile that just ran waits (no busy loop)"
mkdir -p "$D/profiles/pb"; echo https://sub.example.com/b > "$D/profiles/pb/url"; printf 'name=B\ninterval=1\nupdated=1000\n' > "$D/profiles/pb/meta"
: > "$T/calls"; "$B" ctl replan > /dev/null
wait_for "$D/run/service.log" 50 "update failed for B: boom <url>" && ok "updater: failure logged (redacted)" || bad "failure not logged"
sleep 1
n=$(grep -c "profiles.sh update pb" "$T/calls"); [ "$n" = 1 ] && ok "updater: failed profile waits 30 min (no retry loop)" || bad "updater retried $n times"
r=$(awk -F= '$1=="retry_at"{print $2}' "$D/profiles/pb/meta"); [ "${r:-0}" -gt "$(date +%s)" ] && ok "updater: retry_at in the future" || bad "retry_at $r"
n=$(grep -c "geo.sh update" "$T/calls"); [ "$n" -le 1 ] && ok "updater: geo job not repeated ($n)" || bad "geo ran $n times"
"$B" stop > /dev/null
summary

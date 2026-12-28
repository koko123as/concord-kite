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
# the data plane script and `concordd service` (CONCORDD_SERVICE_CMD): stubs that record their calls
for s in ebpf.sh service; do
  printf '#!/bin/sh\necho "%s $* locked=${CONCORD_LOCKED:-}" >> "%s/calls"\n[ "$1 $2" = "update pb" ] && { echo "boom https://sub.example.com/x" >&2; exit 1; }\necho OK\n' "$s" "$T" > "$T/$s"
done
mv "$T/ebpf.sh" "$D/scripts/ebpf.sh"; chmod 755 "$D/scripts/ebpf.sh" "$T/service"
: > "$T/calls"
# bin/curl for the updater's downloads (subscriptions in concordd profile's worker, Geo databases in
# concordd geo): /a is a profile, anything else fails like curl -f with the address in its message.
# run/Country.mmdb is there, so the automatic Geo update really downloads (and fails)
mkdir -p "$T/js"
{
  echo '#!/bin/sh'
  echo 'for a; do U=$a; done'
  echo "echo \"profile-dl \$U\" >> \"$T/calls\""
  echo 'case "$U" in */a) echo "proxies: []" ;; *) echo "curl: (22) boom https://sub.example.com/x" >&2; exit 22 ;; esac'
} > "$D/bin/curl"
chmod 755 "$D/bin/curl"
printf 'country v1' > "$D/run/Country.mmdb"
export CONCORD_DIR="$D" CONCORDD_SERVICE_CMD="$T/service" CONCORDD_UPDATE_GRACE=0 CONCORD_JS_TMP="$T/js" PROFILE_NO_DROP=1 CURL_NO_DOH=1
wait_for() { _i=0; while [ $_i -lt "$2" ]; do grep -q -- "$3" "$1" 2>/dev/null && return 0; sleep 0.1; _i=$((_i + 1)); done; return 1; }

"$B" web start > "$T/start.out" 2>&1 && ok "start" || { bad "start: $(cat "$T/start.out")"; cat "$D/run/web.log"; exit 1; }
"$B" web start | grep -q 'panel running pid' && ok "start again: already running" || bad "second start"
"$B" web status | grep -q "running pid .* on 127.0.0.1:$WP" && ok "status" || bad "status"
"$B" ctl ping | grep -q '^OK' && ok "ctl ping" || bad "ctl ping"
# the terminal calls concordd update directly (scripts/upgrade.sh is gone): a bad channel is refused
"$B" update core 'al pha' > "$T/up.out" 2>&1; rc=$?
[ "$rc" = 2 ] && grep -q 'bad channel al pha' "$T/up.out" && ok "update: bad channel -> exit 2 with usage" || bad "update bad channel: rc=$rc $(cat "$T/up.out")"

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
"$B" web stop > /dev/null; sleep 0.3
[ -d "/proc/$P5" ] && ok "core survives a daemon stop" || bad "core died with the daemon"
"$B" web start > /dev/null; sleep 0.5
check_has "$D/run/service.log" "watching the running core (pid $P5)" "restarted daemon adopts the core (pidfd)"
: > "$T/calls"; kill -9 "$P5"
wait_for "$T/calls" 40 "ebpf.sh down" && ok "adopted core's crash noticed" || bad "adopted core crash missed"
wait_for "$T/calls" 60 "ebpf.sh up" && ok "adopted core restarted" || bad "adopted core not restarted"
"$B" ctl core-stop > /dev/null

# ---- updater: due profile updated at once (grace 0), failure retried later, no busy loop
echo https://sub.example.com/a > "$D/profiles/pa/url"
printf 'name=A\ninterval=1\nupdated=1000\n' > "$D/profiles/pa/meta"; echo pa > "$D/profiles/current"
: > "$T/calls"; "$B" ctl replan > /dev/null
wait_for "$T/calls" 50 "profile-dl https://sub.example.com/a" && ok "updater: due profile updated after a replan (in-process, no script)" || bad "updater did not run"
wait_for "$T/calls" 30 "service apply" && ok "updater: current profile applied" || bad "no apply"
grep -q '^retry_at=0$' "$D/profiles/pa/meta" && ok "updater: retry_at reset" || bad "retry_at"
[ "$(cat "$D/profiles/pa/config.yaml" 2>/dev/null)" = "proxies: []" ] && ok "updater: downloaded profile in place" || bad "config.yaml: $(cat "$D/profiles/pa/config.yaml" 2>&1)"
printf 'name=A\ninterval=1\nupdated=1000\n' > "$D/profiles/pa/meta"
: > "$T/calls"; "$B" ctl replan > /dev/null; sleep 1
grep -q "profile-dl https://sub.example.com/a" "$T/calls" && bad "updater: same profile run again at once" || ok "updater: a profile that just ran waits (no busy loop)"
mkdir -p "$D/profiles/pb"; echo https://sub.example.com/b > "$D/profiles/pb/url"; printf 'name=B\ninterval=1\nupdated=1000\n' > "$D/profiles/pb/meta"
: > "$T/calls"; "$B" ctl replan > /dev/null
wait_for "$D/run/service.log" 50 "update failed for B: 下载失败：sub.example.com：服务器返回错误（curl 22：boom <url>）" && ok "updater: failure logged (host and reason, address redacted)" || bad "failure not logged: $(grep 'failed for B' "$D/run/service.log")"
sleep 1
n=$(grep -c "profile-dl https://sub.example.com/b" "$T/calls"); [ "$n" = 1 ] && ok "updater: failed profile waits 30 min (no retry loop)" || bad "updater retried $n times"
r=$(awk -F= '$1=="retry_at"{print $2}' "$D/profiles/pb/meta"); [ "${r:-0}" -gt "$(date +%s)" ] && ok "updater: retry_at in the future" || bad "retry_at $r"
n=$(grep -c "profile-dl .*/country-lite.mmdb" "$T/calls"); [ "$n" -le 1 ] && ok "updater: failed geo job not repeated ($n downloads)" || bad "geo downloaded $n times"
check_has "$D/run/service.log" "geo: failed Country.mmdb: github.com：服务器返回错误（curl 22：boom <url>）" "updater: geo failure logged in-process (host and curl's reason)"
"$B" web stop > /dev/null
# not due when the daemon starts again below (its download would meet the next bin/curl)
printf 'name=A\ninterval=1\nupdated=%s\n' "$(date +%s)" > "$D/profiles/pa/meta"

# ---- time limits: nothing a script does can hold a panel request or the state lock forever
# (r8-fix32: a hung `toybox nc -u` in diag kept the lock and every panel button busy), app icons
# straight from the APK (no BB, no icon cache: tests/apk/mkapk.py), proxy-group icons
unset BB 2> /dev/null || true
python3 "$REPO/tests/apk/mkapk.py" "$T/apk" || bad "mkapk.py"
mkdir -p "$T/fbin" "$T/www"
printf 'com.example.chat 10100 0 /data/user/0/com.example.chat default 3003\ncom.example.video 10101 0 x default 3003\ncom.example.plain 10102 0 x default 3003\n' > "$T/pk.list"
{
  echo '#!/bin/sh'
  echo "echo \"pm \$*\" >> \"$T/pm.calls\""
  echo "[ \"\$*\" = 'list packages -f' ] && for a in chat video plain; do echo \"package:$T/apk/\$a.apk=com.example.\$a\"; done"
  echo 'exit 0'
} > "$T/fbin/pm"
chmod 755 "$T/fbin/pm"
rm -rf "$D/run/icons" "$D/run/icons.stamp" "$D/run/pkgapks"
cp "$REPO/files/scripts/lib.sh" "$D/scripts/"
# bin/curl: a fake GitHub for concordd's update module (update.json / releases, behaviour from
# $T/gh.mode: hang | t28 | dns | ok; argv and the -K config recorded); anything else is the host's curl
{
  echo '#!/bin/sh'
  echo 'U=; prev=; out=; cfg='
  echo 'for a; do case "$a" in *update.json|*update.json.sha256|*/releases*) U=$a ;; esac; [ "$prev" = -o ] && out=$a; [ "$prev" = -K ] && cfg=$a; prev=$a; done'
  echo '# a Geo download that never ends, with a background child that keeps the output pipe open'
  echo 'case "$*" in *country-lite.mmdb*) ( sleep 1001 ) & sleep 1001 ;; esac'
  echo "[ -n \"\$U\" ] || exec \"$(command -v curl)\" \"\$@\""
  echo "echo \"curl \$*\" >> \"$T/curl.calls\"; [ -n \"\$cfg\" ] && cat \"\$cfg\" >> \"$T/curl.calls\""
  echo "case \"\$(cat \"$T/gh.mode\" 2>/dev/null)\" in"
  echo '  hang) ( sleep 1002 ) & sleep 1002 ;;'
  echo '  t28) echo "curl: (28) Connection timed out after 8001 milliseconds" >&2; exit 28 ;;'
  echo '  dns) echo "curl: (6) Could not resolve host: api.github.com" >&2; exit 6 ;;'
  echo esac
  echo 'case "$U" in'
  echo '  *update.json) echo '"'"'{"version":"v2","versionCode":100,"zipUrl":"https://x.invalid/m.zip"}'"'"' > "$out" ;;'
  echo '  *) echo '"'"'[{"tag_name":"v9.9.9","prerelease":false,"assets":[{"browser_download_url":"https://x.invalid/c-aarch64-unknown-linux-musl"}]}]'"'"' > "$out" ;;'
  echo esac
} > "$D/bin/curl"
chmod 755 "$D/bin/curl"; echo hang > "$T/gh.mode"; echo v0.1.1 > "$D/bin/concord.tag"
# a fake core that ignores SIGTERM (only SIGKILL ends it)
{
  echo '#!/bin/sh'
  echo "echo \"core \$*\" >> \"$T/calls\""
  echo "exec python3 -c 'import signal,socket,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((\"127.0.0.1\", $TP)); s.listen(); time.sleep(3600)' concord-fake-core"
} > "$D/lib/ld-musl-aarch64.so.1"
# scripts that never end, each with a background child that keeps the output pipe open
{
  echo '#!/bin/sh'
  echo "echo \"service \$* locked=\${CONCORD_LOCKED:-}\" >> \"$T/calls\""
  echo 'case "$1" in'
  echo '  diag) ( sleep 1003 ) & sleep 1003 ;;'
  echo "  stop) [ -f \"$T/stop.hang\" ] && { ( sleep 1004 ) & sleep 1004; }"
  echo "        \"$B\" ctl core-stop; rm -f \"$D/run/concord.pid\"; echo 'core stopped' ;;"
  echo "  start) \"$B\" ctl core-start '' ;;"
  echo '  status) echo stopped ;;'
  echo "  apply) echo 'OK 已热重载' ;;"
  echo 'esac'
  echo 'exit 0'
} > "$T/service"
chmod 755 "$D/scripts/"*.sh "$T/service" "$D/lib/ld-musl-aarch64.so.1"
# the automatic Geo update is not due after the restart: only the panel's request meets the hung
# download (otherwise it would wait for the updater's own hung run first)
date +%s > "$D/run/geo.stamp"
export CONCORD_PKG_LIST="$T/pk.list" CONCORDD_LIMIT_DOWNLOAD=3 CONCORDD_LIMIT_DIAG=6 CONCORDD_LIMIT_CHECK=3 CONCORDD_LIMIT_STOP=4 CURL_NO_DOH=1
PATH="$T/fbin:$PATH" "$B" web start > /dev/null 2>&1 || bad "daemon restart for the time limit tests"
api() { _m=$1; shift; curl -s -m 30 -o "$T/body" -w '%{http_code}' -X "$_m" -H "X-Token: tok" "http://127.0.0.1:$WP/cgi-bin/api?$1"; }
msecs() { python3 -c 'import time; print(int(time.time() * 1000))'; }
no_lock() { [ ! -d "$D/run/api.lock" ]; }
gone() { sleep 0.3; ! pgrep -f "$1" > /dev/null; }

# a download that never ends: 504 at its limit, the lock is free right after
t0=$(msecs); c=$(api POST "a=geo_update"); t1=$(msecs)
[ "$c" = 504 ] && ok "hung geo_update: 504" || bad "hung geo_update: $c $(cat "$T/body")"
[ $((t1 - t0)) -lt 7000 ] && ok "hung geo_update answered at its limit ($((t1 - t0)) ms)" || bad "geo_update took $((t1 - t0)) ms"
grep -q '"error":"更新 Geo 数据超时（3 秒），已终止"' "$T/body" && ok "timeout answer names what timed out" || bad "timeout body: $(cat "$T/body")"
no_lock && ok "lock released after the timeout" || bad "lock left after the timeout"
# (the curl of the hung download and its background child are killed with their process group)
gone_within() { _i=0; while [ $_i -lt "$2" ]; do pgrep -f "$1" > /dev/null || return 0; sleep 0.1; _i=$((_i + 1)); done; return 1; }
gone_within "sleep 1001" 45 && ok "whole process group killed (background child too)" || bad "hung download's process group still alive"
t0=$(msecs); c=$(api POST "a=apply"); t1=$(msecs)
[ "$c" = 200 ] && [ $((t1 - t0)) -lt 3000 ] && ok "next locked action runs at once ($((t1 - t0)) ms)" || bad "apply after timeout: $c in $((t1 - t0)) ms"
check_has "$D/run/service.log" "geo update force timed out after 3 s, killed" "timeout logged"

# update check whose downloads never answer: each part says it did not finish in time, no lock
t0=$(msecs); c=$(api GET "a=update&op=check"); t1=$(msecs)
[ "$c" = 200 ] && python3 -c 'import json,sys; j=json.load(open(sys.argv[1])); assert all("3 秒内没有完成" in j[k]["detail"] for k in ("module","core")), j' "$T/body" && ok "hung update check: each part {error, detail}" || bad "update check: $c $(cat "$T/body")"
[ $((t1 - t0)) -lt 7000 ] && ok "hung update check answered at its limit ($((t1 - t0)) ms)" || bad "update check took $((t1 - t0)) ms"
gone "sleep 1002" && ok "update check downloads killed" || bad "update check processes left"

# a diagnosis that hangs takes no state lock: start / stop still work meanwhile
( api POST "a=diag" > "$T/diag.code" ) &
DP=$!; sleep 0.5
t0=$(msecs); c=$(api POST "a=core&op=start"); t1=$(msecs)
[ "$c" = 200 ] && [ $((t1 - t0)) -lt 3000 ] && ok "core start during a hung diagnosis ($((t1 - t0)) ms)" || bad "core start during diag: $c in $((t1 - t0)) ms $(cat "$T/body")"
# the pause button during a hung diagnosis: not held behind it (the diagnosis takes no state
# lock), `service stop` really runs and the answer comes in time
: > "$T/calls"; sleep 0.5
t0=$(msecs); c=$(api POST "a=core&op=stop"); t1=$(msecs)
[ "$c" = 200 ] && [ $((t1 - t0)) -lt 4000 ] && ok "pause during a hung diagnosis answered ($((t1 - t0)) ms)" || bad "stop during diag: $c in $((t1 - t0)) ms $(cat "$T/body")"
grep -q "^service stop locked=" "$T/calls" && ok "pause during a hung diagnosis ran service stop" || bad "service stop not called during diag: $(cat "$T/calls")"
kill -0 $DP 2> /dev/null && ok "the diagnosis was still running meanwhile" || bad "diag ended before the stop test"
wait $DP
[ "$(cat "$T/diag.code")" = 504 ] && ok "hung diagnosis: 504 at its limit" || bad "diag: $(cat "$T/diag.code")"
api POST "a=core&op=start" > /dev/null
gone "sleep 1003" && ok "diag processes killed (a hung nc cannot stay)" || bad "diag processes left"
c=$(api POST "a=diag"); [ "$c" = 504 ] && ok "a diagnosis can run again" || bad "second diag: $c"

# stop while the core ignores SIGTERM: the supervisor SIGKILLs it, answer in time, lock free
sleep 0.5; P=$(cat "$D/run/concord.pid" 2>/dev/null)
[ -n "$P" ] && [ -d "/proc/$P" ] && ok "core running (ignores SIGTERM)" || bad "no core to stop"
t0=$(msecs); c=$(api POST "a=core&op=stop"); t1=$(msecs)
[ "$c" = 200 ] && [ $((t1 - t0)) -lt 5000 ] && ok "stop with a core that ignores SIGTERM: $((t1 - t0)) ms" || bad "stop: $c in $((t1 - t0)) ms $(cat "$T/body")"
sleep 0.3
if [ -n "$P" ] && [ -d "/proc/$P" ] && ! grep -q ') Z ' "/proc/$P/stat" 2>/dev/null; then bad "core survived the stop"; else ok "core killed (SIGKILL after 1 s)"; fi
no_lock && ok "lock released after the stop" || bad "lock left after the stop"
# stop whose script hangs (kited / data plane down stuck): 504 at the limit, lock free
api POST "a=core&op=start" > /dev/null; touch "$T/stop.hang"
t0=$(msecs); c=$(api POST "a=core&op=stop"); t1=$(msecs)
[ "$c" = 504 ] && [ $((t1 - t0)) -lt 8000 ] && ok "hung stop: 504 after $((t1 - t0)) ms" || bad "hung stop: $c in $((t1 - t0)) ms"
grep -q '停止核心超时' "$T/body" && ok "hung stop: message" || bad "hung stop body: $(cat "$T/body")"
no_lock && ok "lock released after the hung stop" || bad "lock left after the hung stop"
gone "sleep 1004" && ok "hung stop processes killed" || bad "hung stop processes left"
rm -f "$T/stop.hang"; "$B" ctl core-stop > /dev/null

# app icons: no BB in the environment, no cached icons, a fake pm and real (test) APKs
c=$(api GET "a=appicon&p=com.example.chat")
[ "$c" = 200 ] && cmp -s "$T/body" "$T/apk/expect/chat.icon" && ok "appicon: obfuscated names, xxxhdpi bitmap chosen" || bad "appicon chat: $c"
curl -s -D "$T/h" -o /dev/null -H "X-Token: tok" "http://127.0.0.1:$WP/cgi-bin/api?a=appicon&p=com.example.chat"
grep -qi '^x-app-label: %E8%81%8A%E5%A4%A9' "$T/h" && ok "appicon: zh-CN label (X-App-Label)" || bad "label header: $(grep -i label "$T/h")"
c=$(api GET "a=appicon&p=com.example.video")
[ "$c" = 200 ] && cmp -s "$T/body" "$T/apk/expect/video.icon" && ok "appicon: adaptive icon -> foreground WebP (sparse table)" || bad "appicon video: $c"
c=$(api GET "a=appicon&p=com.example.plain"); [ "$c" = 404 ] && ok "appicon: framework icon -> 404 (panel placeholder)" || bad "appicon plain: $c"
n=$(grep -c "list packages -f" "$T/pm.calls"); [ "$n" = 1 ] && ok "pm list packages -f once for all icons" || bad "pm list -f ran $n times"
grep -q "pm path" "$T/pm.calls" && bad "pm path per package" || ok "no pm path per package"
c=$(api GET "a=apps"); grep -q '"n":"聊天"' "$T/body" && grep -q '"n":"Video Player"' "$T/body" && ok "apps: labels from the APKs" || bad "apps labels: $(cat "$T/body")"
grep -q "$(stat -c %Y "$T/apk/plain.apk")" "$D/run/icons/com.example.plain.png.none" && ok "no-icon cache records the APK's mtime" || bad ".none content: $(cat "$D/run/icons/com.example.plain.png.none")"
# an app update (new APK mtime) is read again
cp "$T/apk/chat.apk" "$T/apk/plain.apk"; touch -d '2030-01-01' "$T/apk/plain.apk"
c=$(api GET "a=appicon&p=com.example.plain"); [ "$c" = 200 ] && ok "updated APK read again despite the no-icon cache" || bad "after update: $c"

# proxy-group icons: fetched once, cached, same origin; failures remembered, bad URLs refused
cp "$T/apk/expect/chat.icon" "$T/www/icon.png"
printf '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 2 2"><rect width="2" height="2"/></svg>' > "$T/www/i.svg"
HP=$((WP + 7))
( cd "$T/www" && exec python3 -m http.server "$HP" --bind 127.0.0.1 > /dev/null 2>&1 ) &
HS=$!; sleep 1
# bin/gidrun records that a download ran as the core's gid (concordd fetch::icon, no script)
printf '#!/bin/sh\n[ "$1" = /system/bin/true ] && exit 0\necho "gidrun $*" >> "%s/gidrun.calls"\nexec "$@"\n' "$T" > "$D/bin/gidrun"
chmod 755 "$D/bin/gidrun"; : > "$T/gidrun.calls"
c=$(api GET "a=groupicon&u=http://127.0.0.1:$HP/icon.png")
[ "$c" = 200 ] && cmp -s "$T/body" "$T/www/icon.png" && ok "groupicon: downloaded and served" || bad "groupicon: $c $(head -c 200 "$T/body")"
grep -q "icon.png" "$T/gidrun.calls" && ok "groupicon: core stopped -> direct as the core's gid" || bad "groupicon: gidrun not used: $(cat "$T/gidrun.calls")"
[ -e "$D/scripts/fetchicon.sh" ] && bad "fetchicon.sh present" || ok "groupicon: no fetchicon.sh needed"
# while the core runs the first try is as root (through the TProxy rules, i.e. the core)
cp "$T/www/icon.png" "$T/www/icon2.png"
python3 -c 'import time; time.sleep(600)' concord-fake-icon-core & FC=$!
echo "$FC" > "$D/run/concord.pid"; : > "$T/gidrun.calls"; sleep 0.3
c=$(api GET "a=groupicon&u=http://127.0.0.1:$HP/icon2.png")
[ "$c" = 200 ] && [ ! -s "$T/gidrun.calls" ] && ok "groupicon: core running -> root first, no gidrun" || bad "groupicon via core: $c $(cat "$T/gidrun.calls")"
kill "$FC"; wait "$FC" 2>/dev/null; rm -f "$D/run/concord.pid" "$D/bin/gidrun"
# more than 1 MB is refused (curl --max-filesize), nothing partial kept
{ printf '\211PNG\r\n\032\n'; head -c 1100000 /dev/zero; } > "$T/www/big.png"
c=$(api GET "a=groupicon&u=http://127.0.0.1:$HP/big.png"); [ "$c" = 404 ] && ok "groupicon: over 1 MB refused" || bad "groupicon big: $c"
ls "$D/run/groupicons/"*.tmp > /dev/null 2>&1 && bad "groupicon: partial file left" || ok "groupicon: no partial file left"
curl -s -D "$T/h" -o /dev/null -H "X-Token: tok" "http://127.0.0.1:$WP/cgi-bin/api?a=groupicon&u=http://127.0.0.1:$HP/i.svg"
grep -qi '^content-type: image/svg+xml' "$T/h" && grep -qi '^content-security-policy: .*sandbox' "$T/h" && ok "groupicon: SVG served sandboxed" || bad "groupicon svg: $(cat "$T/h")"
kill $HS; wait $HS 2>/dev/null
c=$(api GET "a=groupicon&u=http://127.0.0.1:$HP/icon.png"); [ "$c" = 200 ] && ok "groupicon: served from the cache (source gone)" || bad "groupicon cache: $c"
t0=$(msecs); c=$(api GET "a=groupicon&u=http://127.0.0.1:$HP/missing.png"); t1=$(msecs)
[ "$c" = 404 ] && ok "groupicon: unreachable -> 404 ($((t1 - t0)) ms)" || bad "groupicon unreachable: $c"
ls "$D/run/groupicons/"*.none > /dev/null 2>&1 && ok "groupicon: failure remembered" || bad "groupicon: no .none"
c=$(api GET "a=groupicon&u=file:///etc/passwd"); [ "$c" = 400 ] && ok "groupicon: non-http URL refused" || bad "groupicon file url: $c"

# ---- errors carry their reason (detail) to the panel
# each part says its host and curl's reason in words; failures in service.log
echo t28 > "$T/gh.mode"
c=$(api GET "a=update&op=check")
if [ "$c" = 200 ] && python3 -c 'import json,sys; j=json.load(open(sys.argv[1])); m,c=j["module"],j["core"]; assert m["error"]=="无法读取 update.json" and "raw.githubusercontent.com" in m["detail"] and "curl 28" in m["detail"], m; assert c["error"]=="无法读取核心 Release" and "api.github.com" in c["detail"] and "超时（连接 8 秒 / 总共 20 秒）" in c["detail"], c' "$T/body"; then
  ok "update check: each part says its host and curl's reason"
else bad "update check parts: $c $(cat "$T/body")"; fi
check_has "$D/run/service.log" "upgrade: check failed: module" "update check failure in service.log"
grep -q -- '--doh-url' "$T/curl.calls" && bad "CURL_NO_DOH ignored" || ok "update check: CURL_NO_DOH honoured"
c=$(api POST "a=update&op=module")
[ "$c" = 500 ] && grep -q '"error":"读取 update.json 失败：raw.githubusercontent.com：超时' "$T/body" && ok "module upgrade: the reason with host and curl's message" || bad "module upgrade: $c $(cat "$T/body")"
echo dns > "$T/gh.mode"
c=$(api POST "a=update&op=core")
[ "$c" = 500 ] && grep -q '"error":"读取核心 Release 失败：api.github.com：域名解析失败' "$T/body" && grep -q 'Could not resolve host' "$T/body" && ok "core upgrade: DNS failure in words" || bad "core upgrade: $c $(cat "$T/body")"
no_lock && ok "lock released after a failed upgrade" || bad "lock left after an upgrade"
echo ok > "$T/gh.mode"
c=$(api GET "a=update&op=check&channel=alpha")
[ "$c" = 200 ] && python3 -c 'import json,sys; j=json.load(open(sys.argv[1])); assert j["module"]=={"installed":"","latest":"v2","available":True}, j; assert j["core"]["latest"]=="v9.9.9" and j["core"]["available"] is True, j' "$T/body" && ok "update check: versions from update.json and the releases" || bad "update check ok: $c $(cat "$T/body")"
c=$(api GET "a=update&op=check&channel=beta"); [ "$c" = 400 ] && ok "update check: bad channel refused" || bad "bad channel: $c"

# ---- exit address through the core's probe listener (fake listener checks the proxy request)
PP=$((WP + 9)); sed -i "s/^PROBE_PORT=.*/PROBE_PORT=$PP/" "$D/settings.ini"
"$B" ctl core-stop > /dev/null 2>&1; rm -f "$D/run/concord.pid"
c=$(api GET "a=exitip"); [ "$c" = 200 ] && grep -q '"running":false' "$T/body" && ok "exitip: core stopped -> running:false (not an error answer)" || bad "exitip stopped: $c $(cat "$T/body")"
api POST "a=core&op=start" > /dev/null
cat > "$T/probe.py" <<'PY'
import socket, sys, base64
port, mode = int(sys.argv[1]), sys.argv[2]
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", port)); s.listen()
want = "Basic " + base64.b64encode(b"probe:tok").decode()
while True:
    c, _ = s.accept(); req = c.recv(4096).decode("latin1")
    open(sys.argv[3], "a").write(req.split("\r\n")[0] + "\n")
    if want not in req:
        c.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
    elif mode == "down":
        c.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\n\r\ndial failed")
    elif req.startswith("GET http://ip-api.com/json/"):
        b = b'{"status":"success","country":"Singapore","countryCode":"SG","city":"Singapore","org":"Example Net","as":"AS1 X","query":"203.0.113.7"}'
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(b) + b)
    else:
        c.sendall(b"HTTP/1.1 404 Not Found\r\n\r\n")
    c.close()
PY
python3 "$T/probe.py" "$PP" ok "$T/probe.log" & PRB=$!; sleep 0.5
c=$(api GET "a=exitip")
[ "$c" = 200 ] && grep -q '"ip":"203.0.113.7"' "$T/body" && grep -q '"countryCode":"SG"' "$T/body" && grep -q '"org":"Example Net"' "$T/body" && ok "exitip: through the core's probe listener" || bad "exitip: $c $(cat "$T/body")"
grep -q '^GET http://ip-api.com/json/' "$T/probe.log" && ok "exitip: absolute-form proxy request with the panel token" || bad "probe log: $(cat "$T/probe.log")"
kill $PRB; wait $PRB 2>/dev/null
python3 "$T/probe.py" "$PP" down "$T/probe.log" & PRB=$!; sleep 0.5
c=$(api GET "a=exitip")
[ "$c" = 502 ] && grep -q '"error":"出口查询失败"' "$T/body" && grep -q 'HTTP 502' "$T/body" && grep -q 'dial failed' "$T/body" && ok "exitip: node down -> 502 with the core's answer" || bad "exitip down: $c $(cat "$T/body")"
kill $PRB; wait $PRB 2>/dev/null
c=$(api GET "a=exitip")
[ "$c" = 502 ] && grep -q "127.0.0.1:$PP 没有打开" "$T/body" && ok "exitip: no listener -> says the port and what to do" || bad "exitip refused: $c $(cat "$T/body")"
check_has "$D/run/service.log" "exitip: " "exitip failure logged"
# UPDATE_VIA_CORE=1 with the core running: the update requests go to the probe listener, the token
# only in curl's -K config file, never on its command line
sed -i 's/^UPDATE_VIA_CORE=.*/UPDATE_VIA_CORE=1/' "$D/settings.ini"; : > "$T/curl.calls"
c=$(api GET "a=update&op=check")
[ "$c" = 200 ] && grep -q -- "-x http://127.0.0.1:$PP -K " "$T/curl.calls" && ok "update via core: through the probe listener (-x, -K)" || bad "update via core: $c $(cat "$T/curl.calls")"
grep -q 'proxy-user = "probe:tok"' "$T/curl.calls" && ok "update via core: credentials in the -K file" || bad "no proxy-user in -K file: $(cat "$T/curl.calls")"
grep '^curl ' "$T/curl.calls" | grep -q 'probe:tok' && bad "token on curl's command line" || ok "update via core: token not on the command line"
"$B" ctl core-stop > /dev/null 2>&1; rm -f "$D/run/concord.pid"; : > "$T/curl.calls"
c=$(api GET "a=update&op=check")
[ "$c" = 200 ] && ! grep -q -- ' -x ' "$T/curl.calls" && ok "update via core: direct while the core is stopped" || bad "via core while stopped: $(cat "$T/curl.calls")"
sed -i 's/^UPDATE_VIA_CORE=.*/UPDATE_VIA_CORE=0/' "$D/settings.ini"

"$B" web stop > /dev/null
summary

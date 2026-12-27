#!/system/bin/sh
# Concord TProxy control script: start | stop | restart | status | diag | apply | token | panel | web
DIR=/data/adb/concord
RUN=$DIR/run
LIB=$DIR/lib
BIN=$DIR/bin/concord
LD=$LIB/ld-musl-aarch64.so.1
PIDF=$RUN/concord.pid
LOG=$RUN/concord.log
SVC=$RUN/service.log

. $DIR/settings.ini
. $DIR/scripts/lib.sh
# started from the panel CGI: keep the request (token header, query) out of the core's environment
unset HTTP_X_TOKEN HTTP_COOKIE QUERY_STRING CONTENT_LENGTH CONTENT_TYPE REQUEST_METHOD HTTP_ORIGIN HTTP_REFERER
GOOD=$RUN/profile.good.yaml
ERRF=$RUN/last_error

log() { echo "[$(date '+%F %T')] $*" | tee -a "$SVC"; }

is_running() {
  [ -f "$PIDF" ] || return 1
  pid=$(cat "$PIDF")
  [ -n "$pid" ] && [ -d "/proc/$pid" ] && grep -q concord "/proc/$pid/cmdline" 2>/dev/null
}

# TCP socket in LISTEN (0A) on local port $1 (only the local-address column counts)
port_listening() {
  hex=$(printf '%04X' "$1")
  cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk -v h=":$hex" 'toupper($2) ~ h"$" && $4=="0A" {f=1} END {exit !f}'
}
# UDP socket bound (07) on local port $1
udp_bound() {
  hex=$(printf '%04X' "$1")
  cat /proc/net/udp /proc/net/udp6 2>/dev/null | awk -v h=":$hex" 'toupper($2) ~ h"$" && $4=="07" {f=1} END {exit !f}'
}

# Build run/profile.gen.yaml from the current profile (scripts/gen.sh; r7 behaviour when no
# profile exists). USE_GOOD=1 starts from the last profile the core accepted instead.
make_profile() {
  if [ "$USE_GOOD" = 1 ] && [ -s "$GOOD" ]; then
    cp -f "$GOOD" "$RUN/profile.gen.yaml"; chmod 600 "$RUN/profile.gen.yaml"; return 0
  fi
  if ! NO_SUB_DNS=$NO_SUB_DNS sh "$DIR/scripts/gen.sh" "$RUN/profile.gen.yaml" 2> "$RUN/gen.err"; then
    log "ERROR: $(redact < "$RUN/gen.err" | grep ERROR | head -n1)"
    redact < "$RUN/gen.err" | grep ERROR | head -n1 > "$ERRF"
    return 1
  fi
  redact < "$RUN/gen.err" | while IFS= read -r l; do [ -n "$l" ] && log "profile: $l"; done
  chmod 600 "$RUN/profile.gen.yaml"
}

start_core() {
  if is_running; then log "core already running (pid $(cat $PIDF))"; return 0; fi
  make_profile || return 1
  # kill stale cores (e.g. started twice) that would hold the ports
  for p in $(pgrep -f "$BIN run" 2>/dev/null); do kill "$p" 2>/dev/null; done
  sleep 0.5
  for prt in $DNS_PORT $TPROXY_PORT $CONTROLLER_PORT; do
    if port_listening "$prt" || udp_bound "$prt"; then
      log "ERROR: port $prt already in use by another app (FlClash/other VPN?). Close it or change the port in settings.ini and profile.yaml"
      return 1
    fi
  done
  ulimit -n 65535 2>/dev/null
  : > "$LOG"
  # Run with gid 3005 (bin/gidrun: setgroups+setresgid, keeps uid 0) so iptables can exempt
  # every socket of the core, including DNS and downloads.
  GIDRUN=
  if "$DIR/bin/gidrun" /system/bin/true 2>/dev/null; then
    GIDRUN=$DIR/bin/gidrun; GID_OK=1
  else
    log "WARNING: gidrun failed; exempting core by routing-mark and DNS_UPSTREAMS only"
    GID_OK=0
  fi
  echo "$GID_OK" > "$RUN/gid_ok"
  rm -f "$PIDF"
  if [ "${WATCHDOG:-1}" = 1 ]; then
    # fix15: the supervisor is the core's parent and waits on it (no polling)
    GIDRUN=$GIDRUN nohup sh "$DIR/scripts/watchdog.sh" run < /dev/null > /dev/null 2>&1 &
    i=0; while [ ! -s "$PIDF" ] && [ $i -lt 30 ]; do sleep 0.1; i=$((i + 1)); done
    [ -s "$PIDF" ] || { log "ERROR: supervisor did not start the core"; return 1; }
  else
    nohup $GIDRUN "$LD" --library-path "$LIB" "$BIN" run \
      -c "$RUN/profile.gen.yaml" -d "$RUN" >> "$LOG" 2>&1 < /dev/null &
    echo $! > "$PIDF"
    protect_pid "$(cat "$PIDF")"
  fi
  i=0
  while [ $i -lt 40 ]; do
    # fix15: a profile the core refuses makes it exit at once ("invalid_params"); treat it like
    # "config apply failed" so the built-in DNS / last good profile fallbacks still run
    if ! is_running && ! grep -qE 'config apply failed|invalid_params' "$LOG" 2>/dev/null; then
      log "ERROR: core exited, see $LOG"; tail -n 20 "$LOG"; return 1
    fi
    port_listening "$TPROXY_PORT" && port_listening "$CONTROLLER_PORT" && break
    if grep -qE 'config apply failed|invalid_params' "$LOG" 2>/dev/null; then
      log "ERROR: core rejected the profile:"; grep -m1 -E 'config apply failed|invalid_params' "$LOG" | redact | tee -a "$SVC"
      grep -m1 -E 'config apply failed|invalid_params' "$LOG" | redact > "$ERRF"
      sh "$DIR/scripts/watchdog.sh" stop; kill "$(cat $PIDF)" 2>/dev/null; sleep 1; rm -f "$PIDF"
      if [ "$SUB_DNS" = 1 ] && [ "$NO_SUB_DNS" != 1 ] && [ "$USE_GOOD" != 1 ]; then
        log "retrying with the built-in DNS"; NO_SUB_DNS=1; start_core; return $?
      fi
      if [ "$USE_GOOD" != 1 ] && [ -s "$GOOD" ]; then
        log "starting with the last profile the core accepted"; USE_GOOD=1; start_core; return $?
      fi
      return 1
    fi
    if [ $i -lt 10 ]; then sleep 0.1; else sleep 0.5; fi; i=$((i+1))
  done
  if ! port_listening "$TPROXY_PORT"; then log "ERROR: tproxy port $TPROXY_PORT not listening"; return 1; fi
  log "core started (pid $(cat $PIDF))"
  # remember what the core accepted; a later bad profile falls back to it
  [ "$USE_GOOD" = 1 ] || { cp -f "$RUN/profile.gen.yaml" "$GOOD"; chmod 600 "$GOOD"; rm -f "$ERRF"; }
}

# Apply the current profile/overrides: hot reload (PUT /configs?force=true), restart when the
# controller does not answer, keep the running profile when the core rejects the new one.
# Prints one line: OK ... | SAVED ... | REJECTED <reason> | ERROR <reason>
apply_profile() {
  NEXT=$RUN/profile.next.yaml
  if ! NO_SUB_DNS=$NO_SUB_DNS sh "$DIR/scripts/gen.sh" "$NEXT" 2> "$RUN/gen.err"; then
    m=$(redact < "$RUN/gen.err" | grep ERROR | head -n1); echo "$m" > "$ERRF"; echo "ERROR ${m#ERROR: }"; return 1
  fi
  warn=$(redact < "$RUN/gen.err" | grep WARN | sed 's/^WARN: //' | tr '\n' ';')
  if ! is_running; then
    mv -f "$NEXT" "$RUN/profile.gen.yaml"; echo "SAVED 核心未运行，启动时生效${warn:+；$warn}"; return 0
  fi
  res=$(api PUT "/configs?force=true" "{\"path\":\"$NEXT\"}")
  code=$(printf '%s\n' "$res" | head -n1)
  body=$(printf '%s\n' "$res" | sed 1d)
  case "$code" in
    200|204)
      mv -f "$NEXT" "$RUN/profile.gen.yaml"; cp -f "$RUN/profile.gen.yaml" "$GOOD"; chmod 600 "$GOOD"; rm -f "$ERRF"
      log "profile applied (hot reload)"
      echo "OK 已热重载${warn:+；$warn}" ;;
    400)
      msg=$(printf '%s' "$body" | sed -n 's/.*"message":"\(.*\)".*/\1/p' | redact); [ -n "$msg" ] || msg=$(printf '%s' "$body" | redact)
      rm -f "$NEXT"
      dnsish=; case "$msg" in *dns*|*DNS*|*nameserver*|*rule-set*|*fake-ip*) dnsish=1 ;; esac
      if [ "$SUB_DNS" = 1 ] && [ "$NO_SUB_DNS" != 1 ] && [ -n "$dnsish" ]; then
        log "core rejected the profile ($msg), retrying with the built-in DNS"
        NO_SUB_DNS=1 apply_profile | sed "s/^OK /OK 订阅 DNS 被拒，已用内置 DNS；/"; return
      fi
      echo "$msg" > "$ERRF"; log "core rejected the profile, kept the running one: $msg"
      echo "REJECTED $msg"; return 2 ;;
    *)
      log "controller did not take the profile (${code:-no answer}), restarting the core"
      mv -f "$NEXT" "$RUN/profile.gen.yaml"
      if sh "$0" restart >/dev/null 2>&1; then
        if [ -s "$ERRF" ]; then echo "REJECTED $(cat "$ERRF")（已回退到上一份可用配置）"; return 2; fi
        echo "OK 已重启核心${warn:+；$warn}"
      else
        echo "ERROR 重启失败：$(cat "$ERRF" 2>/dev/null)"; return 1
      fi ;;
  esac
}

stop_core() {
  sh "$DIR/scripts/watchdog.sh" stop
  if is_running; then kill "$(cat $PIDF)"; sleep 1; is_running && kill -9 "$(cat $PIDF)"; fi
  rm -f "$PIDF"
  log "core stopped"
}

case "$1" in
  start)
    [ "${WEB_AUTO_START:-1}" = 1 ] && sh $DIR/scripts/web.sh start >/dev/null 2>&1
    trim_log "$SVC"
    start_core || { stop_core; exit 1; }
    sh $DIR/scripts/tproxy.sh up || { sh $DIR/scripts/tproxy.sh down; stop_core; exit 1; }
    sh $DIR/scripts/updater.sh start
    log "running. Panel: http://127.0.0.1:$WEB_PORT/"
    ;;
  stop)
    sh $DIR/scripts/watchdog.sh stop
    sh $DIR/scripts/tproxy.sh down
    stop_core
    ;;
  restart)
    sh "$0" stop; sleep 1; sh "$0" start
    ;;
  apply)
    apply_profile
    ;;
  token)
    # Panel password (also the Clash API secret). Shown only when you ask for it.
    cat "$TOKEN_FILE"
    ;;
  panel)
    # open the panel in the default browser, already signed in (logcat only shows host:port)
    sh "$DIR/scripts/web.sh" start >/dev/null 2>&1
    am start -a android.intent.action.VIEW -d "http://127.0.0.1:$WEB_PORT/#/?token=$(cat "$TOKEN_FILE")" >/dev/null 2>&1 \
      && echo "opened http://127.0.0.1:$WEB_PORT/" || echo "open http://127.0.0.1:$WEB_PORT/ in a browser (password: concord.sh token)"
    ;;
  web)
    shift; sh "$DIR/scripts/web.sh" "$@"
    ;;
  diag)
    O=/sdcard/concord-diag.txt; G=$DIR/bin/gidrun
    {
      echo "== $(date) $(grep ^version= $DIR/../modules/concord_tproxy/module.prop 2>/dev/null)"
      sh "$0" status
      echo "-- 1 bypass core (gid $CORE_GID) -> 223.5.5.5:443"; echo | $G /system/bin/toybox nc -w 5 223.5.5.5 443 && echo OK || echo FAIL
      echo "-- 2 via core -> 223.6.6.6:443"; echo | toybox nc -w 5 223.6.6.6 443 && echo OK || echo FAIL
      echo "-- 3 via core -> www.baidu.com:443"; echo | toybox nc -w 5 www.baidu.com 443 && echo OK || echo FAIL
      echo "-- 4 via core -> www.google.com:443"; echo | toybox nc -w 8 www.google.com 443 && echo OK || echo FAIL
      echo "-- 5 system DNS (fresh names)"; for h in www.qq.com www.bilibili.com www.youtube.com; do ping -c 1 -W 3 $h 2>&1 | head -n 1; done
      Q='\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x05baidu\x03com\x00\x00\x01\x00\x01'
      echo "-- 6 raw query to core 127.0.0.1:$DNS_PORT (answer ends in c6 12 .. .. = 198.18.x.x)"
      printf "$Q" | toybox nc -u -w 3 127.0.0.1 $DNS_PORT | od -An -tx1 | tail -n 2
      echo "-- 7 raw query to 192.168.1.1:53 as root (goes through the DNS redirect)"
      printf "$Q" | toybox nc -u -w 3 192.168.1.1 53 | od -An -tx1 | tail -n 2
      echo "-- 8 dns rule counters"; iptables -t nat -L CONCORD_DNS_OUT -nv 2>&1 | tail -n 3
      echo "-- ip rule"; ip rule | head -n 30
      echo "-- ipv6 (IPV6_TPROXY=${IPV6_TPROXY:-0}, active=$(cat $RUN/v6tproxy 2>/dev/null || echo 0))"
      ip -6 rule | head -n 12
      ip6tables -t mangle -L CONCORD6_OUT -nv 2>&1 | tail -n 4
      ip6tables -L CONCORD_V6 -nv 2>&1 | tail -n 4
      echo "fake v6 (IPV6_FAKE=${IPV6_FAKE:-0}): $(sh $DIR/scripts/v6fake.sh status 2>&1)"
      echo "core tcp6 listen on $TPROXY_PORT: $(awk -v p=":$(printf '%04X' "$TPROXY_PORT")" 'index($2, p) == length($2) - 4 && $4 == "0A"' /proc/net/tcp6 | wc -l)"
      echo "-- panel"; sh $DIR/scripts/web.sh status
      echo "-- profile"; [ -f $DIR/profiles/current ] && echo "current $(cat $DIR/profiles/current) mode $(awk -F= '$1=="mode"{print $2}' $DIR/profiles/$(cat $DIR/profiles/current)/meta 2>/dev/null)" || echo "legacy (settings.ini SUB_URL)"
      [ -s $ERRF ] && echo "last error: $(cat $ERRF)"
      echo "-- log"; tail -n 30 $LOG
    } 2>&1 | redact > $O
    cat $O
    ;;
  status)
    if is_running; then echo "running pid $(cat $PIDF)"; else echo "stopped"; fi
    ;;
  *)
    echo "usage: $0 start|stop|restart|status|diag|apply|token|panel|web start|stop|status"; exit 1 ;;
esac

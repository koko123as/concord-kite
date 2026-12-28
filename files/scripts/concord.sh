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

# Build run/profile.gen.yaml from the current profile (concordd gen; r7 behaviour when no
# profile exists). USE_GOOD=1 starts from the last profile the core accepted instead.
make_profile() {
  if [ "$USE_GOOD" = 1 ] && [ -s "$GOOD" ]; then
    cp -f "$GOOD" "$RUN/profile.gen.yaml"; chmod 600 "$RUN/profile.gen.yaml"; return 0
  fi
  if ! CONCORD_DIR=$DIR NO_SUB_DNS=$NO_SUB_DNS "$CONCORDD" gen "$RUN/profile.gen.yaml" 2> "$RUN/gen.err"; then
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
  if [ "${WATCHDOG:-1}" = 1 ] && daemon_ensure; then
    # r8-fix30: concordd supervises the core (its child; a thread blocks in wait(), no polling)
    r=$("$CONCORDD" ctl core-start "$GIDRUN" 2>&1)
    case "$r" in OK*) ;; *) log "ERROR: supervisor did not start the core: $r"; return 1 ;; esac
    [ -s "$PIDF" ] || { log "ERROR: supervisor did not start the core"; return 1; }
  else
    [ "${WATCHDOG:-1}" = 1 ] && log "WARNING: the core runs without supervision (concordd not available)"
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
      core_kill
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
  save_rev "$RUN/profile.gen.yaml" start
}

# Apply the current profile/overrides: hot reload (PUT /configs?force=true), restart when the
# controller does not answer, keep the running profile when the core rejects the new one.
# Prints one line: OK ... | SAVED ... | REJECTED <reason> | ERROR <reason>
# fix17 (borrowed from honk's config revisions): keep the last REV_KEEP profiles the core
# accepted, so the panel can roll back to one of them
REVD=$DIR/revisions
save_rev() {   # $1 file the core just accepted, $2 how (apply|start|rollback)
  mkdir -p "$REVD"; chmod 700 "$REVD"
  _new=$(ls "$REVD" 2>/dev/null | grep '\.yaml$' | sort -n | tail -n 1)
  [ -n "$_new" ] && cmp -s "$1" "$REVD/$_new" && { echo "${_new%.yaml}" > "$RUN/rev.cur"; return 0; }
  _ts=$(date +%s); [ -e "$REVD/$_ts.yaml" ] && _ts=$((_ts+1))
  cp -f "$1" "$REVD/$_ts.yaml"; chmod 600 "$REVD/$_ts.yaml"; echo "$_ts" > "$RUN/rev.cur"
  _c=$(cat "$DIR/profiles/current" 2>/dev/null); _n=
  [ -n "$_c" ] && _n=$(awk -F= '$1=="name"{sub(/^[^=]*=/,""); print; exit}' "$DIR/profiles/$_c/meta" 2>/dev/null)
  printf 'how=%s\nprofile=%s\n' "$2" "$_n" > "$REVD/$_ts.meta"; chmod 600 "$REVD/$_ts.meta"
  ls "$REVD" | grep '\.yaml$' | sort -n | awk -v k="${REV_KEEP:-10}" '{a[NR]=$0} END{for(i=1;i<=NR-k;i++) print a[i]}' \
    | while read -r _o; do rm -f "$REVD/$_o" "$REVD/${_o%.yaml}.meta"; done
}

rollback() {   # $1 revision timestamp
  case "$1" in ''|*[!0-9]*) echo "ERROR bad revision"; return 1 ;; esac
  [ -s "$REVD/$1.yaml" ] || { echo "ERROR 修订不存在"; return 1; }
  is_running || { echo "ERROR 核心没有运行"; return 1; }
  cp -f "$REVD/$1.yaml" "$RUN/profile.next.yaml"; chmod 600 "$RUN/profile.next.yaml"
  res=$(api PUT "/configs?force=true" "{\"path\":\"$RUN/profile.next.yaml\"}")
  case "$(printf '%s\n' "$res" | head -n1)" in
    200|204)
      mv -f "$RUN/profile.next.yaml" "$RUN/profile.gen.yaml"; cp -f "$RUN/profile.gen.yaml" "$GOOD"; chmod 600 "$GOOD"; rm -f "$ERRF"
      echo "$1" > "$RUN/rev.cur"
      log "rolled back to revision $1"; echo "OK 已回滚到 $(date -d "@$1" '+%m-%d %H:%M' 2>/dev/null || echo "$1")（下次应用或重启核心时会重新生成）" ;;
    *) rm -f "$RUN/profile.next.yaml"; echo "REJECTED 核心没有接受这份修订"; return 2 ;;
  esac
}

apply_profile() {
  NEXT=$RUN/profile.next.yaml
  if ! CONCORD_DIR=$DIR NO_SUB_DNS=$NO_SUB_DNS "$CONCORDD" gen "$NEXT" 2> "$RUN/gen.err"; then
    m=$(redact < "$RUN/gen.err" | grep ERROR | head -n1); echo "$m" > "$ERRF"; echo "ERROR ${m#ERROR: }"; return 1
  fi
  warn=$(redact < "$RUN/gen.err" | grep WARN | sed 's/^WARN: //' | awk 'NR>1{printf "；"}{printf "%s",$0}')
  if ! is_running; then
    mv -f "$NEXT" "$RUN/profile.gen.yaml"; echo "SAVED 核心未运行，启动时生效${warn:+；$warn}"; return 0
  fi
  res=$(api PUT "/configs?force=true" "{\"path\":\"$NEXT\"}")
  code=$(printf '%s\n' "$res" | head -n1)
  body=$(printf '%s\n' "$res" | sed 1d)
  case "$code" in
    200|204)
      mv -f "$NEXT" "$RUN/profile.gen.yaml"; cp -f "$RUN/profile.gen.yaml" "$GOOD"; chmod 600 "$GOOD"; rm -f "$ERRF"
      save_rev "$RUN/profile.gen.yaml" apply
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

# the core down: through its supervisor when concordd runs it, by pid otherwise
core_kill() {
  daemon_running && "$CONCORDD" ctl core-stop > /dev/null 2>&1
  if is_running; then kill "$(cat $PIDF)"; sleep 1; is_running && kill -9 "$(cat $PIDF)"; fi
  rm -f "$PIDF"
}

stop_core() {
  core_kill
  log "core stopped"
}

# state-changing commands hold the state lock (lib.sh); a child of a lock holder (the API running
# "restart", restart running stop + start) inherits it through CONCORD_LOCKED
case "$1" in
  start|stop|restart|apply|reload|rollback)
    if ! take_lock; then
      log "$1: busy (state lock held by pid $(cat "$RUN/api.lock/pid" 2>/dev/null))"
      echo "ERROR 正在执行其他操作，请稍后再试"; exit 1
    fi
    trap drop_lock EXIT
    log_caller "concord.sh $1${2:+ $2}" ;;
esac

case "$1" in
  start)
    # the panel and the supervisor are one daemon (concordd); start_core needs it for WATCHDOG=1
    { [ "${WEB_AUTO_START:-1}" = 1 ] || [ "${WATCHDOG:-1}" = 1 ]; } && daemon_ensure
    trim_log "$SVC"
    start_core || { stop_core; exit 1; }
    # the eBPF data plane (the only one since r8-fix29): when it is refused the module does not
    # start; the reason is in run/last_error (there is nothing to fall back to)
    sh $DIR/scripts/ebpf.sh up || { sh $DIR/scripts/ebpf.sh down; stop_core; exit 1; }
    # auto update timers: re-planned by concordd
    daemon_running && "$CONCORDD" ctl replan > /dev/null 2>&1
    log "running. Panel: http://127.0.0.1:$WEB_PORT/"
    ;;
  stop)
    daemon_running && "$CONCORDD" ctl core-stop > /dev/null 2>&1
    sh $DIR/scripts/ebpf.sh down
    stop_core
    ;;
  restart)
    sh "$0" stop; sleep 1; sh "$0" start
    ;;
  apply)
    apply_profile
    ;;
  reload)   # re-read the running profile (and the geo databases) without regenerating it
    is_running || exit 0
    res=$(api PUT "/configs?force=true" "{\"path\":\"$RUN/profile.gen.yaml\"}")
    case "$(printf '%s\n' "$res" | head -n1)" in 200|204) echo "OK" ;; *) echo "ERROR reload"; exit 1 ;; esac
    ;;
  rollback)
    rollback "$2"
    ;;
  revisions)   # JSON list, newest first
    printf '['; first=1; rc=$(cat "$RUN/rev.cur" 2>/dev/null); [ -s "$REVD/$rc.yaml" ] && cmp -s "$REVD/$rc.yaml" "$RUN/profile.gen.yaml" || rc=
    for f in $(ls "$REVD" 2>/dev/null | grep '\.yaml$' | sort -rn); do
      ts=${f%.yaml}; how=$(sed -n 's/^how=//p' "$REVD/$ts.meta" 2>/dev/null); pn=$(sed -n 's/^profile=//p' "$REVD/$ts.meta" 2>/dev/null)
      cur=false
      if [ -n "$rc" ]; then [ "$ts" = "$rc" ] && cur=true
      elif cmp -s "$REVD/$f" "$RUN/profile.gen.yaml"; then cur=true; rc=$ts; fi
      [ $first = 1 ] || printf ','; first=0
      printf '{"ts":%s,"how":%s,"profile":%s,"size":%s,"current":%s}' "$ts" "$(json_str "$how")" "$(json_str "$pn")" "$(wc -c < "$REVD/$f" | tr -d ' ')" "$cur"
    done
    printf ']'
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
    # every probe has its own cap (wd: kill -9 when it is over; nc -q: quit after EOF on stdin,
    # without it toybox nc waits forever for a UDP answer), so the report always finishes
    O=${CONCORD_DIAG_FILE:-/sdcard/concord-diag.txt}; G=$DIR/bin/gidrun
    NQ=; toybox nc --help 2>&1 | grep -q -- '-q' && NQ="-q 2"
    {
      echo "== $(date) $(grep ^version= $DIR/../modules/concord_tproxy/module.prop 2>/dev/null)"
      sh "$0" status
      # shellcheck disable=SC2086 # $NQ is an option list
      echo "-- 1 bypass core (gid $CORE_GID) -> 223.5.5.5:443"; echo | wd 7 $G /system/bin/toybox nc $NQ -w 5 223.5.5.5 443 > /dev/null && echo OK || echo FAIL
      # shellcheck disable=SC2086
      echo "-- 2 via core -> 223.6.6.6:443"; echo | wd 7 toybox nc $NQ -w 5 223.6.6.6 443 > /dev/null && echo OK || echo FAIL
      # shellcheck disable=SC2086
      echo "-- 3 via core -> www.baidu.com:443"; echo | wd 7 toybox nc $NQ -w 5 www.baidu.com 443 > /dev/null && echo OK || echo FAIL
      # shellcheck disable=SC2086
      echo "-- 4 via core -> www.google.com:443"; echo | wd 10 toybox nc $NQ -w 8 www.google.com 443 > /dev/null && echo OK || echo FAIL
      echo "-- 5 system DNS (fresh names)"; for h in www.qq.com www.bilibili.com www.youtube.com; do wd 5 ping -c 1 -W 3 $h 2>&1 | head -n 1; done
      Q='\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x05baidu\x03com\x00\x00\x01\x00\x01'
      echo "-- 6 raw query to core 127.0.0.1:$DNS_PORT (answer ends in c6 12 .. .. = 198.18.x.x)"
      # shellcheck disable=SC2086
      printf "$Q" | wd 5 toybox nc -u $NQ -w 3 127.0.0.1 $DNS_PORT | od -An -tx1 | tail -n 2
      echo "-- 7 raw query to 192.168.1.1:53 as root (goes through the DNS redirect)"
      # shellcheck disable=SC2086
      printf "$Q" | wd 5 toybox nc -u $NQ -w 3 192.168.1.1 53 | od -An -tx1 | tail -n 2
      echo "-- 8 dns rule counters"; iptables -t nat -L CONCORD_EB_DNS -nv 2>&1 | tail -n 3
      echo "-- ip rule"; ip rule | head -n 30
      echo "-- ipv6 (IPV6_TPROXY=${IPV6_TPROXY:-0}, active=$(cat $RUN/v6tproxy 2>/dev/null || echo 0))"
      ip -6 rule | head -n 12
      ip6tables -L CONCORD_EB_V6 -nv 2>&1 | tail -n 4
      echo "fake v6 (IPV6_FAKE=${IPV6_FAKE:-0}): $(grep '^fake6=' $RUN/ebpf.features 2>/dev/null || echo 'no kited event')"
      ip6tables -L CONCORD_EB_V6FAKE -nv 2>&1 | tail -n 4
      echo "core tcp6 listen on $TPROXY_PORT: $(awk -v p=":$(printf '%04X' "$TPROXY_PORT")" 'index($2, p) == length($2) - 4 && $4 == "0A"' /proc/net/tcp6 | wc -l)"
      echo "-- data plane"; wd 15 sh $DIR/scripts/ebpf.sh status
      echo "-- eBPF network view"; wd 15 sh $DIR/scripts/ebpf.sh diag | sed -n '/^== ip -4 rule/,$p'
      echo "-- panel"; wd 10 sh $DIR/scripts/web.sh status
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

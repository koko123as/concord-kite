#!/system/bin/sh
# Core supervisor for Concord TProxy: run | stop | status
# concord.sh starts the core through "watchdog.sh run" (WATCHDOG=1). The supervisor is the
# core's parent and blocks in `wait`, so it costs no wake-ups while the core runs.
# When the core dies unexpectedly:
#   FAIL_MODE=open (default): take the data plane down first (iptables rules or the eBPF
#                             data plane, see dataplane.sh) so apps fall back to direct,
#                             then restart the core with backoff (2s, 5s, 15s, 60s).
#   FAIL_MODE=closed:         keep the data plane (apps stay offline) and restart with backoff.
# More than WATCHDOG_MAX crashes within 10 minutes: give up and write run/last_error.
# Env from concord.sh: GIDRUN (path to gidrun, or empty)
DIR=/data/adb/concord
RUN=$DIR/run
. $DIR/settings.ini
LIB=$DIR/lib
BIN=$DIR/bin/concord
LD=$LIB/ld-musl-aarch64.so.1
LOG=$RUN/concord.log
PIDF=$RUN/concord.pid
WPID=$RUN/watchdog.pid
STOPF=$RUN/stopping
ERRF=$RUN/last_error
SVC=$RUN/service.log
MAX=${WATCHDOG_MAX:-5}
MODE=${FAIL_MODE:-open}
TPROXY_PORT=${TPROXY_PORT:-7893}

log() { echo "[$(date '+%F %T')] watchdog: $*" >> "$SVC"; }

wd_running() {
  [ -f "$WPID" ] || return 1
  w=$(cat "$WPID" 2>/dev/null)
  [ -n "$w" ] && [ -d "/proc/$w" ] && grep -q watchdog "/proc/$w/cmdline" 2>/dev/null
}

backoff() {
  case "$1" in 1) echo 2 ;; 2) echo 5 ;; 3) echo 15 ;; *) echo 60 ;; esac
}

tproxy_listening() {
  hex=$(printf '%04X' "$TPROXY_PORT")
  cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk -v h=":$hex" 'toupper($2) ~ h"$" && $4=="0A" {f=1} END {exit !f}'
}

run() {
  echo $$ > "$WPID"
  echo -1000 > "/proc/$$/oom_score_adj" 2>/dev/null
  rm -f "$STOPF"
  n=0
  t0=$(date +%s)
  first=1
  while :; do
    if [ -n "$GIDRUN" ]; then
      "$GIDRUN" "$LD" --library-path "$LIB" "$BIN" run -c "$RUN/profile.gen.yaml" -d "$RUN" >> "$LOG" 2>&1 < /dev/null &
    else
      "$LD" --library-path "$LIB" "$BIN" run -c "$RUN/profile.gen.yaml" -d "$RUN" >> "$LOG" 2>&1 < /dev/null &
    fi
    p=$!
    echo "$p" > "$PIDF"
    echo -1000 > "/proc/$p/oom_score_adj" 2>/dev/null
    if [ "$first" = 1 ]; then
      first=0
    else
      i=0
      while [ $i -lt 30 ] && [ -d "/proc/$p" ] && ! tproxy_listening; do sleep 0.5; i=$((i + 1)); done
      if [ -f "$STOPF" ]; then kill "$p" 2>/dev/null; break; fi
      if [ -d "/proc/$p" ] && tproxy_listening; then
        sh "$DIR/scripts/dataplane.sh" up < /dev/null > /dev/null 2>&1 && log "core restarted (pid $p), data plane up"
      fi
    fi
    wait "$p"
    rc=$?
    [ -f "$STOPF" ] && break
    now=$(date +%s)
    [ $((now - t0)) -gt 600 ] && { n=0; t0=$now; }
    n=$((n + 1))
    log "core exited unexpectedly (status $rc, crash $n in this window)"
    [ "$MODE" = open ] && sh "$DIR/scripts/dataplane.sh" down < /dev/null > /dev/null 2>&1
    if [ "$n" -gt "$MAX" ]; then
      echo "核心 10 分钟内退出超过 $MAX 次，已停止自动重启" > "$ERRF"
      log "giving up after $n crashes"
      rm -f "$PIDF"
      break
    fi
    sleep "$(backoff "$n")"
    [ -f "$STOPF" ] && break
  done
  rm -f "$WPID"
  log "exited"
}

case "$1" in
  run)
    run
    ;;
  stop)
    touch "$STOPF"
    if wd_running; then kill "$(cat "$WPID")" 2>/dev/null; fi
    rm -f "$WPID"
    ;;
  status)
    if wd_running; then echo "running pid $(cat "$WPID")"; else echo "stopped"; fi
    ;;
  *)
    echo "usage: $0 status|stop"; exit 1 ;;
esac

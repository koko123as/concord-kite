#!/system/bin/sh
# Subscription auto-update: start | stop | status | run | once
# Every CHECK minutes, each URL profile whose meta interval (hours, 0 = off) has passed since
# its last download is downloaded again. The running profile is hot-reloaded afterwards.
# A failed download keeps the old file and is retried after 30 minutes.
DIR=/data/adb/concord
. "$DIR/scripts/lib.sh"
UPID=$RUN/updater.pid
CHECK=${SUB_CHECK_MINUTES:-10}

ulog() { echo "[$(date '+%F %T')] updater: $*" >> "$SVC"; }

up_running() {
  [ -f "$UPID" ] || return 1
  _u=$(cat "$UPID" 2>/dev/null)
  [ -n "$_u" ] && [ -d "/proc/$_u" ] && grep -q updater "/proc/$_u/cmdline" 2>/dev/null
}

once() {
  [ "${SUB_AUTO_UPDATE:-1}" = 1 ] || return 0
  now=$(date +%s)
  cur=$(current_id)
  for d in "$PROF"/*/; do
    id=$(basename "$d")
    valid_id "$id" && [ -s "$PROF/$id/url" ] || continue
    iv=$(meta_get "$id" interval | tr -cd 0-9); iv=${iv:-0}
    [ "$iv" -gt 0 ] || continue
    last=$(meta_get "$id" updated | tr -cd 0-9); last=${last:-0}
    retry=$(meta_get "$id" retry_at | tr -cd 0-9); retry=${retry:-0}
    [ $((now - last)) -ge $((iv * 3600)) ] || continue
    [ "$now" -ge "$retry" ] || continue
    take_lock || { ulog "busy, will try later"; return 0; }
    if sh "$DIR/scripts/profiles.sh" update "$id" < /dev/null > /dev/null 2> "$RUN/updater.err"; then
      meta_set "$id" retry_at 0
      ulog "updated $(meta_get "$id" name)"
      if [ "$id" = "$cur" ]; then
        r=$(sh "$DIR/scripts/concord.sh" apply 2>/dev/null | tail -n 1)
        ulog "apply: ${r%% *}"
      fi
    else
      meta_set "$id" retry_at $((now + 1800))
      ulog "update failed for $(meta_get "$id" name): $(redact < "$RUN/updater.err" | tail -n 1)"
    fi
    rm -f "$RUN/updater.err"
    drop_lock
  done
}

run() {
  echo $$ > "$UPID"
  echo -1000 > "/proc/$$/oom_score_adj" 2>/dev/null
  ulog "started (checks every ${CHECK} min)"
  sleep 60
  while :; do
    for f in "$SVC" "$RUN/concord.log" "$RUN/web.log"; do trim_log "$f"; done
    once
    sh "$DIR/scripts/geo.sh" update > /dev/null 2>&1   # self-throttled to GEO_UPDATE_HOURS
    sleep $((CHECK * 60))
  done
}

case "$1" in
  start)
    [ "${SUB_AUTO_UPDATE:-1}" = 1 ] || [ "${GEO_AUTO_UPDATE:-1}" = 1 ] || exit 0
    up_running && exit 0
    nohup sh "$0" run < /dev/null > /dev/null 2>&1 &
    ;;
  stop)
    up_running && kill "$(cat "$UPID")" 2>/dev/null
    rm -f "$UPID"
    ;;
  status)
    if up_running; then echo "running pid $(cat "$UPID")"; else echo "stopped"; fi
    ;;
  run) run ;;
  once) once ;;
  *) echo "usage: $0 start|stop|status|once"; exit 1 ;;
esac

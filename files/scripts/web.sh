#!/system/bin/sh
# Panel backend: bin/concordd (r8-fix30; replaces busybox httpd + the shell CGI). It serves the
# panel (run/ui) and its API natively on 127.0.0.1:$WEB_PORT, and also supervises the core and
# runs the auto updates. Usage: web.sh start | stop | restart | status
DIR=${DIR:-/data/adb/concord}
. "$DIR/scripts/lib.sh"

start() {
  [ -f "$TOKEN_FILE" ] || { new_token > "$TOKEN_FILE"; }
  chmod 600 "$TOKEN_FILE"
  if daemon_running; then echo "panel running pid $(cat "$RUN/concordd.pid")"; return 0; fi
  hex=$(printf '%04X' "$WEB_PORT")
  if cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk -v h=":$hex" 'toupper($2) ~ h"$" && $4=="0A" {f=1} END {exit !f}'; then
    log "web: port $WEB_PORT already in use"; return 1
  fi
  daemon_ensure || return 1
  log "web: panel on http://127.0.0.1:$WEB_PORT/"; echo "panel running pid $(cat "$RUN/concordd.pid")"
}

stop() {
  if [ -x "$CONCORDD" ]; then "$CONCORDD" stop > /dev/null 2>&1; fi
  rm -f "$RUN/concordd.pid"; echo "panel stopped"
}

case "$1" in
  start) start ;;
  stop) stop ;;
  restart) stop >/dev/null; sleep 0.5; start ;;
  status) if daemon_running; then echo "panel running pid $(cat "$RUN/concordd.pid") on 127.0.0.1:$WEB_PORT"; else echo "panel stopped"; fi ;;
  *) echo "usage: web.sh start|stop|restart|status"; exit 1 ;;
esac

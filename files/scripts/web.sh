#!/system/bin/sh
# Panel backend: busybox httpd on 127.0.0.1:$WEB_PORT (root), static panel + /cgi-bin/api.
# Usage: web.sh start | stop | restart | status
DIR=${DIR:-/data/adb/concord}
. "$DIR/scripts/lib.sh"
WWW=$DIR/www
PIDW=$RUN/httpd.pid
WLOG=$RUN/web.log

web_running() {
  [ -f "$PIDW" ] || return 1
  _p=$(cat "$PIDW"); [ -n "$_p" ] && [ -d "/proc/$_p" ] && grep -q httpd "/proc/$_p/cmdline" 2>/dev/null
}

# panel files live in run/ui (also served by the core at :CONTROLLER_PORT/ui); www links to them
link_ui() {
  mkdir -p "$WWW/cgi-bin"
  for f in "$WWW"/*; do [ -L "$f" ] && rm -f "$f"; done
  for f in "$RUN/ui"/*; do [ -e "$f" ] && ln -sf "$f" "$WWW/$(basename "$f")"; done
  cat > "$WWW/httpd.conf" <<EOF
A:127.0.0.1
D:*
.js:application/javascript
.mjs:application/javascript
.css:text/css
.json:application/json
.webmanifest:application/manifest+json
.svg:image/svg+xml
.webp:image/webp
.woff2:font/woff2
.ttf:font/ttf
.ico:image/x-icon
.md:text/plain; charset=utf-8
EOF
}

start() {
  web_running && { echo "panel running pid $(cat "$PIDW")"; return 0; }
  [ -n "$BB" ] || { log "web: busybox not found"; return 1; }
  "$BB" httpd --help 2>&1 | grep -q 'Usage: httpd' || { log "web: this busybox has no httpd"; return 1; }
  [ -f "$TOKEN_FILE" ] || { new_token > "$TOKEN_FILE"; }
  chmod 600 "$TOKEN_FILE"
  link_ui
  chmod 755 "$WWW/cgi-bin/api" 2>/dev/null
  hex=$(printf '%04X' "$WEB_PORT")
  if cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk -v h=":$hex" 'toupper($2) ~ h"$" && $4=="0A" {f=1} END {exit !f}'; then
    log "web: port $WEB_PORT already in use"; return 1
  fi
  cd "$WWW" || return 1
  nohup "$BB" httpd -f -p "127.0.0.1:$WEB_PORT" -h "$WWW" -c "$WWW/httpd.conf" < /dev/null >> "$WLOG" 2>&1 &
  echo $! > "$PIDW"
  protect_pid "$(cat "$PIDW")"
  sh "$DIR/scripts/updater.sh" start
  sleep 0.5
  if web_running; then log "web: panel on http://127.0.0.1:$WEB_PORT/"; echo "panel running pid $(cat "$PIDW")"
  else log "web: httpd failed to start, see $WLOG"; return 1; fi
}

stop() {
  web_running && kill "$(cat "$PIDW")" 2>/dev/null
  rm -f "$PIDW"; echo "panel stopped"
}

case "$1" in
  start) start ;;
  stop) stop ;;
  restart) stop >/dev/null; sleep 0.5; start ;;
  status) if web_running; then echo "panel running pid $(cat "$PIDW") on 127.0.0.1:$WEB_PORT"; else echo "panel stopped"; fi ;;
  *) echo "usage: web.sh start|stop|restart|status"; exit 1 ;;
esac

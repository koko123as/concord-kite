#!/system/bin/sh
# Shared helpers for Concord TProxy (POSIX sh: mksh / busybox ash / toybox sh).
# Sourced by concord.sh, gen.sh, profiles.sh, web.sh and the panel CGI.
DIR=${DIR:-/data/adb/concord}
RUN=$DIR/run
PROF=$DIR/profiles
OVR=$DIR/override
TOKEN_FILE=$DIR/token
SVC=$RUN/service.log

[ -f "$DIR/settings.ini" ] && . "$DIR/settings.ini"
TPROXY_PORT=${TPROXY_PORT:-7893}
DNS_PORT=${DNS_PORT:-1153}
CONTROLLER_PORT=${CONTROLLER_PORT:-9090}
WEB_PORT=${WEB_PORT:-9091}
ROUTING_MARK=${ROUTING_MARK:-0x2000000}
SUB_UA=${SUB_UA:-clash.meta}

log() { echo "[$(date '+%F %T')] $*" >> "$SVC"; echo "$*" >&2; }

# busybox: KernelSU, Magisk, APatch, then PATH
find_bb() {
  for b in /data/adb/ksu/bin/busybox /data/adb/magisk/busybox /data/adb/ap/bin/busybox; do
    [ -x "$b" ] && { echo "$b"; return 0; }
  done
  command -v busybox 2>/dev/null
}
BB=${BB:-$(find_bb)}

token() { cat "$TOKEN_FILE" 2>/dev/null; }

# Random hex token (32 chars) from /dev/urandom
new_token() {
  od -An -N16 -tx1 /dev/urandom | tr -d ' \n'
}

# routing-mark the core uses: settings mark + Android "protected from VPN" bit 0x20000
core_routing_mark() { echo $(( ROUTING_MARK | 0x20000 )); }

# ---------- JSON ----------
# json_str "text" -> "escaped"
json_str() {
  printf '%s' "$1" | awk 'BEGIN{ORS=""; printf "\""}
    { if (NR>1) printf "\\n"
      s=$0; gsub(/\\/,"\\\\",s); gsub(/"/,"\\\"",s); gsub(/\t/,"\\t",s); gsub(/\r/,"",s)
      gsub(/[[:cntrl:]]/,"",s)
      printf "%s", s }
    END{printf "\""}'
}

# Strip the subscription address and our token from text before it is logged or shown
redact() {
  # token passed through the environment, never on a command line
  CONCORD_T=$(token) awk '{ t = ENVIRON["CONCORD_T"]; if (t != "") gsub(t, "<token>")
    out = ""; s = $0
    while (match(s, /https?:\/\/[^ "'"'"'<>]*/)) {
      u = substr(s, RSTART, RLENGTH)
      if (u !~ /^https?:\/\/(127\.0\.0\.1|localhost)[:\/]/) u = "<url>"
      out = out substr(s, 1, RSTART - 1) u; s = substr(s, RSTART + RLENGTH) }
    print out s }'
}

# ---------- Clash API (no curl: raw HTTP over nc; token never on a command line) ----------
# api METHOD PATH [BODY] -> prints "CODE<newline>BODY" ; returns 0 when a response came back
api() {
  _m=$1; _p=$2; _b=$3; _w=$RUN/.api.$$
  rm -rf "$_w"; mkdir -p "$_w" || return 1
  _len=$(printf '%s' "$_b" | wc -c | tr -d ' ')
  # The core keeps the socket open after answering and drops a request whose client
  # half-closes early, so: write through a fifo kept open, poll until the answer is complete
  # (headers + Content-Length bytes), then close. Timeout 60 s.
  mkfifo "$_w/in" || { rm -rf "$_w"; return 1; }
  nc_cmd 127.0.0.1 "$CONTROLLER_PORT" < "$_w/in" > "$_w/out" 2>/dev/null &
  _ncp=$!
  exec 3> "$_w/in"
  { printf '%s %s HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n' "$_m" "$_p"
    # token straight from the file: printf is not a builtin in mksh, so it must not be an argument
    [ -s "$TOKEN_FILE" ] && { printf 'Authorization: Bearer '; tr -d '\r\n' < "$TOKEN_FILE"; printf '\r\n'; }
    printf 'Content-Type: application/json\r\nContent-Length: %s\r\n\r\n%s' "$_len" "$_b"
  } >&3 2>/dev/null
  _i=0
  while [ $_i -lt 600 ]; do
    [ -d "/proc/$_ncp" ] || break
    if [ -s "$_w/out" ]; then
      _h=$(awk '{n += length($0) + 1} /^\r?$/ {print n; exit}' "$_w/out")
      if [ -n "$_h" ]; then
        _cl=$(awk -F': *' 'tolower($1)=="content-length"{print $2+0; exit} /^\r?$/{exit}' "$_w/out")
        _tot=$(wc -c < "$_w/out" | tr -d ' ')
        [ $((_tot - _h)) -ge "${_cl:-0}" ] && break
      fi
    fi
    sleep 0.1; _i=$((_i + 1))
  done
  exec 3>&-
  kill "$_ncp" 2>/dev/null
  _resp=$(cat "$_w/out" 2>/dev/null); rm -rf "$_w"
  [ -n "$_resp" ] || return 1
  printf '%s\n' "$_resp" | awk 'NR==1{print $2; next} body{print; next} /^\r?$/{body=1}'
}
nc_cmd() {
  if [ -n "$BB" ]; then "$BB" nc -w 15 "$@"; else toybox nc -w 15 "$@"; fi
}

# ---------- profiles ----------
# meta files are key=value, never sourced
meta_get() { [ -f "$PROF/$1/meta" ] && awk -F= -v k="$2" '$1==k{sub(/^[^=]*=/,""); print; exit}' "$PROF/$1/meta"; }
meta_set() {
  _f=$PROF/$1/meta; touch "$_f"
  awk -F= -v k="$2" -v v="$3" 'BEGIN{d=0} $1==k{print k "=" v; d=1; next} {print} END{if(!d) print k "=" v}' "$_f" > "$_f.tmp" && mv -f "$_f.tmp" "$_f"
}
# keep a log file small without breaking writers that hold it open (O_APPEND)
trim_log() {   # $1 file, $2 max bytes (default 524288), keeps the last 1000 lines
  [ -f "$1" ] || return 0
  _sz=$(wc -c < "$1" 2>/dev/null); [ "${_sz:-0}" -gt "${2:-524288}" ] || return 0
  tail -n 1000 "$1" > "$1.trim" 2>/dev/null && cat "$1.trim" > "$1"; rm -f "$1.trim"
}

# ask lmkd not to kill a daemon under memory pressure
protect_pid() { [ -n "$1" ] && echo -1000 > "/proc/$1/oom_score_adj" 2>/dev/null; }

# lock shared by the panel CGI and the subscription updater; stale only when its holder is gone
take_lock() {
  _i=0
  while ! mkdir "$RUN/api.lock" 2>/dev/null; do
    _h=$(cat "$RUN/api.lock/pid" 2>/dev/null)
    if [ -n "$_h" ] && [ ! -d "/proc/$_h" ]; then rm -rf "$RUN/api.lock"; continue; fi
    _i=$((_i + 1)); [ $_i -gt 480 ] && return 1
    sleep 0.25
  done
  echo $$ > "$RUN/api.lock/pid"
}
drop_lock() { rm -rf "$RUN/api.lock"; }

current_id() { _c=$(cat "$PROF/current" 2>/dev/null); [ -n "$_c" ] && [ -d "$PROF/$_c" ] && echo "$_c"; }
valid_id() { case "$1" in ''|*[!a-z0-9]*) return 1 ;; esac; [ ${#1} -le 16 ]; }

# override option (LOG_LEVEL / IPV6 / SNIFFER)
opt_get() { awk -F= -v k="$1" '$1==k{sub(/^[^=]*=/,""); print; exit}' "$OVR/options" 2>/dev/null; }

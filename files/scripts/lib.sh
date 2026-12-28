#!/system/bin/sh
# Shared helpers for Concord TProxy (POSIX sh: mksh / busybox ash / toybox sh).
# Sourced by concord.sh, web.sh, ebpf.sh (and its helpers) and action.sh.
DIR=${DIR:-/data/adb/concord}
RUN=$DIR/run
TOKEN_FILE=$DIR/token
SVC=$RUN/service.log

[ -f "$DIR/settings.ini" ] && . "$DIR/settings.ini"
TPROXY_PORT=${TPROXY_PORT:-7893}
DNS_PORT=${DNS_PORT:-1153}
CONTROLLER_PORT=${CONTROLLER_PORT:-9090}
WEB_PORT=${WEB_PORT:-9091}
ROUTING_MARK=${ROUTING_MARK:-0x2000000}

log() { echo "[$(date '+%F %T')] $*" >> "$SVC"; echo "$*" >&2; }

# Who triggered a state change (concord.sh start/stop/restart/apply/reload/rollback, ebpf.sh
# up/down), one line in service.log only: CONCORD_CALLER (concordd "api:<action>" / "watchdog" /
# "updater:<job>", action.sh, service.sh boot, customize.sh) and the two parent processes (pid,
# name, command line), which name anything that did not say who it is (a terminal, another app or
# module).
proc_desc() {   # $1 pid
  [ -r "/proc/$1/stat" ] || { echo "$1 (gone)"; return 0; }
  _pc=$(cat "/proc/$1/comm" 2>/dev/null)
  _pl=$(tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | cut -c1-80 | sed 's/ *$//')
  echo "$1 $_pc${_pl:+ [$_pl]}"
}
ppid_of() { sed 's/^.*) //' "/proc/$1/stat" 2>/dev/null | awk '{ print $2 }'; }
log_caller() {   # $1 what ("concord.sh restart")
  _p1=$PPID; _p2=$(ppid_of "$_p1")
  echo "[$(date '+%F %T')] $1: by ${CONCORD_CALLER:-(not set)}; parents: $(proc_desc "$_p1")${_p2:+ <- $(proc_desc "$_p2")}" >> "$SVC"
}

token() { _tk=; [ -r "$TOKEN_FILE" ] || return 0; IFS= read -r _tk < "$TOKEN_FILE" || [ -n "$_tk" ]; printf '%s' "$_tk"; }

# Random hex token (32 chars) from /dev/urandom
new_token() {
  od -An -N16 -tx1 /dev/urandom | tr -d ' \n'
}

# routing-mark the core uses: settings mark + Android "protected from VPN" bit 0x20000
core_routing_mark() { echo $(( ROUTING_MARK | 0x20000 )); }

# ---------- JSON ----------
_JS_NL='
'
_JS_CR=$(printf '\r')
_JS_TAB=$(printf '\t')
# json_str "text" -> "escaped"
json_str() {
  # fix21: plain strings (no quote, backslash or control chars) need no awk. Newline, CR and tab
  # are named on their own: a shell without [[:class:]] in case patterns (older mksh) would let
  # them through raw and break the JSON line.
  case "$1" in
    *[\"\\]*|*"$_JS_NL"*|*"$_JS_CR"*|*"$_JS_TAB"*|*[[:cntrl:]]*) ;;
    *) printf '"%s"' "$1"; return 0 ;;
  esac
  # (busybox awk turns "\\\"" in a gsub replacement into a bare quote, so escape char by char)
  printf '%s' "$1" | awk 'function esc(s,   o, c, i, n) { o = ""; n = length(s); for (i = 1; i <= n; i++) { c = substr(s, i, 1); if (c == "\\") o = o "\\\\"; else if (c == "\"") o = o "\\\""; else if (c == "\t") o = o "\\t"; else if (c !~ /[[:cntrl:]]/) o = o c } return o }
    BEGIN { ORS = ""; printf "\"" }
    { if (NR > 1) printf "\\n"; sub(/\r$/, ""); printf "%s", esc($0) }
    END { printf "\"" }'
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

# ---------- Clash API over the bundled curl (token from a 0600 header file, never on argv) ----------
# api METHOD PATH [BODY] -> prints "CODE<newline>BODY" ; returns 0 when a response came back
# (a 204 prints only the code line). API_MAX_TIME (default 60 s) bounds the whole request.
api() {
  _m=$1; _p=$2; _b=$3; _w=$RUN/.api.$$
  rm -rf "$_w"; mkdir -p "$_w" && chmod 700 "$_w" || return 1
  [ -x "$DIR/bin/curl" ] || { rm -rf "$_w"; return 1; }
  { printf 'Content-Type: application/json\n'
    [ -s "$TOKEN_FILE" ] && { printf 'Authorization: Bearer '; tr -d '\r\n' < "$TOKEN_FILE"; printf '\n'; }
  } > "$_w/h"
  set -- -q -s -o "$_w/o" -w '%{http_code}' --noproxy '*' --connect-timeout 5 --max-time "${API_MAX_TIME:-60}" \
    -X "$_m" -H "@$_w/h"
  case "$_m" in
    GET|DELETE|HEAD) [ -n "$_b" ] && set -- "$@" --data-binary @- ;;
    *) set -- "$@" --data-binary @- ;;
  esac
  _code=$(printf '%s' "$_b" | "$DIR/bin/curl" "$@" "http://127.0.0.1:$CONTROLLER_PORT$_p" 2>/dev/null)
  case "$_code" in ''|000) rm -rf "$_w"; return 1 ;; esac
  printf '%s\n' "$_code"
  [ -s "$_w/o" ] && awk 1 "$_w/o"
  rm -rf "$_w"; return 0
}

# keep a log file small without breaking writers that hold it open (O_APPEND)
trim_log() {   # $1 file, $2 max bytes (default 524288), keeps the last 1000 lines
  [ -f "$1" ] || return 0
  _sz=$(wc -c < "$1" 2>/dev/null); [ "${_sz:-0}" -gt "${2:-524288}" ] || return 0
  tail -n 1000 "$1" > "$1.trim" 2>/dev/null && cat "$1.trim" > "$1"; rm -f "$1.trim"
}

# ---- r8-fix30: the resident daemon (bin/concordd: panel API, core supervision, auto update) ----
CONCORDD=$DIR/bin/concordd
# POSIX TZ for the phone's UTC offset right now (Android's zone comes from persist.sys.timezone;
# the static musl daemons have no zoneinfo, so without this their logs would be in UTC)
tz_posix() {
  _z=$(date +%z 2>/dev/null)
  case "$_z" in [+-][0-9][0-9][0-9][0-9]) ;; *) echo UTC0; return 0 ;; esac
  case "$_z" in -*) _s=+ ;; *) _s=- ;; esac   # POSIX TZ counts west of UTC as positive
  echo "LCL$_s$(echo "$_z" | cut -c2-3):$(echo "$_z" | cut -c4-5)"
}
daemon_running() { alive "$RUN/concordd.pid" concordd > /dev/null; }
# start concordd when it is not running; 1 (with the reason logged) when it cannot run
daemon_ensure() {
  daemon_running && return 0
  if [ ! -x "$CONCORDD" ]; then
    log "ERROR: bin/concordd missing (module incomplete): no panel, no core supervision, no auto update; reinstall the module"
    return 1
  fi
  TZ=$(tz_posix) "$CONCORDD" start > /dev/null 2>> "$RUN/web.log" || { log "ERROR: concordd did not start (see run/web.log)"; return 1; }
}

# ask lmkd not to kill a daemon under memory pressure
protect_pid() { [ -n "$1" ] && echo -1000 > "/proc/$1/oom_score_adj" 2>/dev/null; }

# ---------- state lock ----------
# One lock for everything that changes the module's state (concord.sh start/stop/restart/apply/
# reload/rollback, action.sh, the daemon's API / supervisor / updater, concordd geo). The holder
# exports CONCORD_LOCKED=<its pid>; a child script that sees its parent's live lock does not take
# it again (no self-deadlock when the API holds the lock and runs "concord.sh restart").
# take_lock [try]: wait up to 120 s (try: give up at once when busy). Stale only when its holder
# is gone. drop_lock releases only a lock this shell took.
take_lock() {
  if [ -n "${CONCORD_LOCKED:-}" ]; then
    _h=$(cat "$RUN/api.lock/pid" 2>/dev/null)
    if [ "$_h" = "$CONCORD_LOCKED" ] && [ -d "/proc/$_h" ]; then LOCK_MINE=; return 0; fi
  fi
  _i=0
  while ! mkdir "$RUN/api.lock" 2>/dev/null; do
    _h=$(cat "$RUN/api.lock/pid" 2>/dev/null)
    if [ -n "$_h" ] && [ ! -d "/proc/$_h" ]; then rm -rf "$RUN/api.lock"; continue; fi
    [ "${1:-}" = try ] && return 1
    _i=$((_i + 1)); [ $_i -gt 480 ] && return 1
    sleep 0.25
  done
  echo $$ > "$RUN/api.lock/pid"
  CONCORD_LOCKED=$$; export CONCORD_LOCKED; LOCK_MINE=1
}
drop_lock() { [ -n "${LOCK_MINE:-}" ] && rm -rf "$RUN/api.lock"; LOCK_MINE=; unset CONCORD_LOCKED; }

# fix21: pid of a live process from a pid file whose cmdline contains $2 (no extra sh)
alive() { [ -f "$1" ] || return 1; _ap=; IFS= read -r _ap < "$1"; [ -n "$_ap" ] && [ -d "/proc/$_ap" ] && grep -q "$2" "/proc/$_ap/cmdline" 2>/dev/null && echo "$_ap"; }

# wd SECONDS CMD ARGS... : run CMD, kill -9 it after SECONDS (busybox / toybox timeout is not
# always there); stdin stays CMD's own. 124 when it was killed.
wd() {
  _ws=$1; shift
  "$@" <&0 &
  _wj=$!
  _wf=$RUN/wd.$$.$_wj
  ( _n=0; while [ $_n -lt "$_ws" ]; do sleep 1; kill -0 $_wj 2>/dev/null || exit 0; _n=$((_n+1)); done
    kill -9 $_wj 2>/dev/null && : > "$_wf" ) > /dev/null 2>&1 < /dev/null &
  _ww=$!
  wait $_wj; _wr=$?
  kill $_ww 2>/dev/null; wait $_ww 2>/dev/null
  [ -f "$_wf" ] && { rm -f "$_wf"; _wr=124; }
  return $_wr
}

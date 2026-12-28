#!/system/bin/sh
# Shared helpers for Concord TProxy (POSIX sh: mksh / busybox ash / toybox sh).
# No longer sourced by the module (the data plane moved into bin/concordd); removed next.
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

# Who triggered a state change (unused: `concordd service` and `concordd ebpf` log their own), one line in
# service.log only: CONCORD_CALLER (concordd "api:<action>" / "watchdog" / "updater:<job>",
# action.sh, service.sh boot, customize.sh) and the two parent processes (pid, name, command line),
# which name anything that did not say who it is (a terminal, another app or module).
proc_desc() {   # $1 pid
  [ -r "/proc/$1/stat" ] || { echo "$1 (gone)"; return 0; }
  _pc=$(cat "/proc/$1/comm" 2>/dev/null)
  _pl=$(tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | cut -c1-80 | sed 's/ *$//')
  echo "$1 $_pc${_pl:+ [$_pl]}"
}
ppid_of() { sed 's/^.*) //' "/proc/$1/stat" 2>/dev/null | awk '{ print $2 }'; }
log_caller() {   # $1 what (e.g. "concordd service start")
  _p1=$PPID; _p2=$(ppid_of "$_p1")
  echo "[$(date '+%F %T')] $1: by ${CONCORD_CALLER:-(not set)}; parents: $(proc_desc "$_p1")${_p2:+ <- $(proc_desc "$_p2")}" >> "$SVC"
}

# routing-mark the core uses: settings mark + Android "protected from VPN" bit 0x20000
core_routing_mark() { echo $(( ROUTING_MARK | 0x20000 )); }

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
# ask lmkd not to kill a daemon under memory pressure
protect_pid() { [ -n "$1" ] && echo -1000 > "/proc/$1/oom_score_adj" 2>/dev/null; }

# fix21: pid of a live process from a pid file whose cmdline contains $2 (no extra sh)
alive() { [ -f "$1" ] || return 1; _ap=; IFS= read -r _ap < "$1"; [ -n "$_ap" ] && [ -d "/proc/$_ap" ] && grep -q "$2" "/proc/$_ap/cmdline" 2>/dev/null && echo "$_ap"; }


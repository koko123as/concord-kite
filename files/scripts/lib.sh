#!/system/bin/sh
# Shared helpers for Concord TProxy (POSIX sh: mksh / busybox ash / toybox sh).
# Sourced by concord.sh, gen.sh, profiles.sh, web.sh, geo.sh, ebpf.sh and action.sh.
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

# busybox: KernelSU, Magisk, APatch, then PATH
find_bb() {
  for b in /data/adb/ksu/bin/busybox /data/adb/magisk/busybox /data/adb/ap/bin/busybox; do
    [ -x "$b" ] && { echo "$b"; return 0; }
  done
  command -v busybox 2>/dev/null
}
BB=${BB:-$(find_bb)}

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
# reload/rollback, geo updates, action.sh, the daemon's API / supervisor / updater). The holder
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

current_id() { _c=$(cat "$PROF/current" 2>/dev/null); [ -n "$_c" ] && [ -d "$PROF/$_c" ] && echo "$_c"; }
# fix21: pid of a live process from a pid file whose cmdline contains $2 (no extra sh)
alive() { [ -f "$1" ] || return 1; _ap=; IFS= read -r _ap < "$1"; [ -n "$_ap" ] && [ -d "/proc/$_ap" ] && grep -q "$2" "/proc/$_ap/cmdline" 2>/dev/null && echo "$_ap"; }
valid_id() { case "$1" in ''|*[!a-z0-9]*) return 1 ;; esac; [ ${#1} -le 16 ]; }

# override option (LOG_LEVEL / IPV6 / SNIFFER)
opt_get() { awk -F= -v k="$1" '$1==k{sub(/^[^=]*=/,""); print; exit}' "$OVR/options" 2>/dev/null; }

# ---- r8-fix30: structured YAML work (scripts/gen.mjs on the bundled QuickJS + js-yaml) ----
gen_js() { "$DIR/bin/qjs" --stack-size 4096 -m "$DIR/scripts/gen.mjs" "$@"; }

# ---- fix16: drop the nodes the core cannot parse instead of failing the whole profile ----
# $1 file (edited in place), $2 file to write the dropped names to. Uses the throw-away core.
sanitize() {
  : > "$2"
  _sd=$RUN/san.$$; rm -rf "$_sd"; mkdir -p "$_sd"; chmod 700 "$_sd"
  # only the top-level proxies, as a file provider (gen.mjs exits 3 when there are none)
  gen_js proxies "$1" "$_sd/all.yaml" > "$_sd/count" 2> "$_sd/js.err" || { rm -rf "$_sd"; return 0; }
  cat > "$_sd/c.yaml" <<EOF
mixed-port: 0
log-level: info
ipv6: false
proxy-providers:
  v: {type: file, path: ./p.yaml, health-check: {enable: false}}
proxy-groups:
  - {name: G, type: select, use: [v], proxies: [DIRECT]}
rules:
  - "MATCH,DIRECT"
EOF
  # same proxies as last time: reuse the answer instead of starting the core again
  _sum=$(md5sum < "$_sd/all.yaml" | cut -c1-32); _cf=$RUN/sanitize.cache
  _drop=; _try=99
  if [ -s "$_cf" ] && [ "$(head -n 1 "$_cf")" = "$_sum" ]; then _drop=$(sed -n 2p "$_cf")
  else _try=0; fi
  _left=$(awk -v n="$(cat "$_sd/count")" 'BEGIN { for (i = 0; i < n; i++) printf "%d ", i }')
  cp "$_sd/all.yaml" "$_sd/p.yaml"
  while [ $_try -lt 40 ]; do
    _try=$((_try + 1))
    "$DIR/lib/ld-musl-aarch64.so.1" --library-path "$DIR/lib" "$DIR/bin/concord" run \
      -c "$_sd/c.yaml" -d "$_sd" > "$_sd/log" 2>&1 < /dev/null &
    _p=$!; _i=0
    while [ $_i -lt 60 ] && [ -d "/proc/$_p" ] && ! grep -q 'started\|ERROR' "$_sd/log"; do sleep 0.1; _i=$((_i + 1)); done
    kill "$_p" 2>/dev/null; sleep 0.1; kill -9 "$_p" 2>/dev/null; wait "$_p" 2>/dev/null
    _n=$(sed -n 's/.*initial proxy provider v error: proxy \([0-9][0-9]*\) error.*/\1/p' "$_sd/log" | head -n 1)
    [ -n "$_n" ] || break
    # map the index in the reduced list back to the original one
    _o=$(echo $_left | awk -v n="$_n" '{print $(n+1)}'); [ -n "$_o" ] || break
    _drop="$_drop $_o"; _left=$(echo $_left | awk -v o="$_o" '{for(i=1;i<=NF;i++) if ($i!=o) printf "%s ", $i}')
    gen_js drop "$_sd/all.yaml" "$_sd/p.yaml" "$_drop" 2>> "$_sd/js.err" || break
  done
  [ $_try = 99 ] || printf '%s\n%s\n' "$_sum" "$_drop" > "$_cf"
  if [ -n "$_drop" ]; then
    gen_js drop "$1" "$_sd/out.yaml" "$_drop" groups > "$2" 2>> "$_sd/js.err" && mv -f "$_sd/out.yaml" "$1"
  fi
  rm -rf "$_sd"
}

# ---- fix16: TLS-verifying downloads with the bundled static curl ----------------------
# Android keeps its CA store as hashed PEM files; curl/OpenSSL reads them with --capath.
ca_dirs() {
  _cd=
  for _c in /apex/com.android.conscrypt/cacerts /system/etc/security/cacerts; do
    [ -d "$_c" ] && _cd="${_cd:+$_cd:}$_c"
  done
  printf '%s' "$_cd"
}
# fix18: Android names its CA files by OpenSSL's *old* (MD5) subject hash, so OpenSSL 3
# cannot look them up with --capath ("unable to get local issuer certificate"). Join them
# into one PEM bundle instead (rebuilt when the system store changes) and use --cacert.
ca_bundle() {
  _src=; for _c in /apex/com.android.conscrypt/cacerts /system/etc/security/cacerts; do [ -d "$_c" ] && { _src=$_c; break; }; done
  [ -n "$_src" ] || return 1
  _cb=$RUN/cacerts.pem
  if [ ! -s "$_cb" ] || [ -n "$(find "$_src" -newer "$_cb" 2>/dev/null | head -n 1)" ]; then
    mkdir -p "$RUN"; cat "$_src"/* > "$_cb.tmp" 2>/dev/null
    if grep -q 'BEGIN CERTIFICATE' "$_cb.tmp" 2>/dev/null; then mv -f "$_cb.tmp" "$_cb"; chmod 644 "$_cb"; else rm -f "$_cb.tmp"; return 1; fi
  fi
  printf '%s' "$_cb"
}
# vcurl ARGS... : curl that verifies TLS, resolves names over DoH (Android has no
# /etc/resolv.conf) and runs as the core's gid so the TProxy rules leave it alone.
# Limits (defaults for downloads): VCURL_CT connect seconds, VCURL_MT seconds per attempt,
# VCURL_RETRY retries; VCURL_NO_GID=1 runs as root (through the TProxy rules, i.e. the core).
vcurl() {
  [ -x "$DIR/bin/curl" ] || return 127
  _g=; [ "${VCURL_NO_GID:-0}" != 1 ] && [ -x "$DIR/bin/gidrun" ] && "$DIR/bin/gidrun" /system/bin/true 2>/dev/null && _g="$DIR/bin/gidrun"
  _lim="--connect-timeout ${VCURL_CT:-15} --max-time ${VCURL_MT:-120} --retry ${VCURL_RETRY:-1}"
  if [ -n "$CURL_CA_FILE" ]; then set -- --cacert "$CURL_CA_FILE" "$@"
  elif _cb=$(ca_bundle); then set -- --cacert "$_cb" "$@"
  else _ca=$(ca_dirs); [ -n "$_ca" ] && set -- --capath "$_ca" "$@"; fi
  # fix18: this curl resolves names with musl getaddrinfo, which reads /etc/resolv.conf;
  # Android has none (falls back to 127.0.0.1:53, nobody there), and --dns-servers only
  # feeds c-ares HTTPS-RR lookups. So names go through DoH to fixed IPs (redirects too).
  # shellcheck disable=SC2086 # $_lim is a list of options
  [ -n "$CURL_NO_DOH" ] && { $_g "$DIR/bin/curl" -q -fsSL --proto '=https,http' $_lim -A "${SUB_UA:-clash.meta}" "$@"; return $?; }
  _rc=6
  for _doh in ${DOH_SERVERS:-https://223.5.5.5/dns-query https://1.1.1.1/dns-query}; do
    # shellcheck disable=SC2086
    $_g "$DIR/bin/curl" -q -fsSL --proto '=https,http' $_lim \
      -A "${SUB_UA:-clash.meta}" --doh-url "$_doh" "$@"
    _rc=$?; [ $_rc -eq 6 ] || return $_rc
  done
  return $_rc
}

# curl_why RC ERRFILE HOST : one line saying why a vcurl failed, in words, with curl's own message
# (the "curl: (N) ..." line, redacted) and the host, for the panel and service.log
curl_why() {
  case "$1" in
    6) _cw="域名解析失败（DoH ${DOH_SERVERS:-223.5.5.5 / 1.1.1.1} 都不可用）" ;;
    7) _cw="无法连接服务器（被拒绝或网络不通）" ;;
    28) _cw="超时（连接 ${VCURL_CT:-15} 秒 / 总共 ${VCURL_MT:-120} 秒）" ;;
    35) _cw="TLS 握手失败（连接被干扰或重置）" ;;
    52|56) _cw="连接被重置或没有回应" ;;
    60|77) _cw="证书校验失败（系统时间不对或连接被劫持）" ;;
    22) _cw="服务器返回错误" ;;
    127) _cw="找不到 bin/curl" ;;
    124) _cw="超时，已终止" ;;
    *) _cw="下载失败" ;;
  esac
  _cl=$(grep 'curl: ([0-9]*)' "$2" 2>/dev/null | tail -n 1 | redact | sed 's/^curl: ([0-9]*) //')
  [ -n "$_cl" ] || _cl=$(redact < "$2" 2>/dev/null | grep -v '^[[:space:]]*$' | tail -n 1)
  printf '%s：%s（curl %s%s）' "$3" "$_cw" "$1" "${_cl:+：$_cl}"
}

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

# ---- fix17: FlClash-style override scripts (QuickJS) ------------------------------------
# run_override IN.yaml SCRIPT.js OUT.yaml ; prints the reason on stderr when it fails.
# The script runs as uid/gid 9999 (nobody) from a private tmpfs copy, so it cannot touch
# the module, the subscriptions or anything else that needs root; 15 s and 128 MB at most.
run_override() {
  [ -x "$DIR/bin/qjs" ] || { echo "qjs missing" >&2; return 1; }
  _t=${CONCORD_JS_TMP:-/dev}/concord-js.$$; rm -rf "$_t"; mkdir -p "$_t/o" || return 1
  cp "$DIR/bin/qjs" "$DIR/scripts/override.mjs" "$DIR/scripts/js-yaml.mjs" "$_t/" && cp "$1" "$_t/in.yaml" && cp "$2" "$_t/s.js" || { rm -rf "$_t"; return 1; }
  chmod 755 "$_t" "$_t/qjs"; chmod 644 "$_t/override.mjs" "$_t/js-yaml.mjs" "$_t/in.yaml" "$_t/s.js"; chmod 777 "$_t/o"
  _drop=
  if [ -n "$BB" ] && "$BB" chpst -u 9999:9999 /system/bin/true 2>/dev/null; then _drop="$BB chpst -u 9999:9999"
  elif [ "$OVERRIDE_NO_DROP" = 1 ]; then _drop=
  else echo "cannot drop privileges (busybox chpst missing), script not run" >&2; rm -rf "$_t"; return 1; fi
  # watchdog in plain sh (busybox/toybox timeout is not always there): kill -9 after 15 s
  $_drop "$_t/qjs" --memory-limit 131072 --stack-size 1024 -m "$_t/override.mjs" "$_t/in.yaml" "$_t/s.js" "$_t/o/out.yaml" 2> "$_t/err" < /dev/null &
  _jp=$!
  ( _n=0; while [ $_n -lt 15 ]; do sleep 1; kill -0 $_jp 2>/dev/null || exit 0; _n=$((_n+1)); done
    kill -9 $_jp 2>/dev/null && : > "$_t/killed" ) > /dev/null 2>&1 &
  _wp=$!
  wait $_jp; _rc=$?
  kill $_wp 2>/dev/null; wait $_wp 2>/dev/null
  [ -f "$_t/killed" ] && _rc=124
  if [ $_rc -eq 0 ] && [ -s "$_t/o/out.yaml" ]; then cp "$_t/o/out.yaml" "$3"; rm -rf "$_t"; return 0; fi
  [ $_rc -eq 124 ] || [ $_rc -eq 143 ] && echo "timed out after 15 s" > "$_t/err"
  head -n 1 "$_t/err" | redact >&2; [ -s "$_t/err" ] || echo "exit $_rc" >&2
  rm -rf "$_t"; return 1
}

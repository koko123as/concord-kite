#!/system/bin/sh
# ebpf-sup.sh: the supervisor ("ebpf.sh run"): restarts kited, reads its JSON events
# Part of ebpf.sh (split in r8-fix30, functions moved unchanged); sourced by ebpf.sh, which defines
# the paths, settings and helpers it uses. Not run on its own.

# ---------- supervisor ----------
backoff() { case "$1" in 1) echo 2 ;; 2) echo 5 ;; 3) echo 15 ;; *) echo 60 ;; esac; }

# a text field of a one-line JSON event (no escaped quotes in kited's values)
ev_field() { printf '%s' "$1" | sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p"; }

# Default network changed (kited "netchange"): the core's connections and DNS cache belong to the
# old network. Close them through the Clash API so apps reconnect over the new one at once.
core_reset() {
  _l=$RUN/ebpf.reset; _now=$(date +%s)
  [ -f "$_l" ] && [ $((_now - $(cat "$_l" 2>/dev/null || echo 0))) -lt 30 ] && return 0
  echo "$_now" > "$_l"
  sleep 1
  _c=$(api DELETE /connections 2>/dev/null | head -n 1)
  _d=$(api POST /cache/dns/flush 2>/dev/null | head -n 1)
  elog "network changed: core connections closed (HTTP ${_c:-no answer}), DNS cache flushed (HTTP ${_d:-no answer})"
  rm -f "$_l"
}

# Reads kited's JSON events while it runs (blocks on the pipe: no wake-ups of its own).
on_events() {
  while IFS= read -r _l; do
    printf '%s\n' "$_l" >> "$KEV"
    case "$_l" in
      *'"event":"ready"'*)
        _p=$(printf '%s' "$_l" | sed -n 's/.*"pid":\([0-9][0-9]*\).*/\1/p')
        [ -n "$_p" ] && { echo "$_p" > "$RUN/kited.pid"; protect_pid "$_p"; } ;;
      *'"event":"netchange"'*)
        core_reset < /dev/null > /dev/null 2>&1 & ;;
      *'"event":"stale"'*)
        _m=$(ev_field "$_l" message)
        elog "WARN: kited: not steered right now: $_m"
        echo "eBPF 数据面运行中：有网卡没有接管（kited 正在重试）：$_m" > "$ERRF"
        case "$_l" in
          *'"lo":false'*) fc_set all ;;
          *) fc_set "$(ev_field "$_l" missing_ifaces)" ;;
        esac ;;
      *'"event":"healthy"'*)
        elog "kited: every uplink steered again"
        grep -q '^eBPF 数据面运行中' "$ERRF" 2>/dev/null && rm -f "$ERRF"
        fc_set "" ;;
      *'"event":"feature"'*)
        on_feature "$(ev_field "$_l" name)" "$(ev_field "$_l" state)" "$(ev_field "$_l" message)" ;;
      *'"event":"shared_error"'*)
        elog "WARN: kited: hotspot interface $(ev_field "$_l" ifname) not taken: $(ev_field "$_l" message)" ;;
    esac
    # ready with nothing missing: lift the guard left from a restart (lo is attached once ready;
    # missing uplinks were already announced by a "stale" event just before)
    case "$_l" in *'"event":"ready"'*'"missing":[]'*|*'"missing":[]'*'"event":"ready"'*) fc_set "" ;; esac
    trim_log "$KLOG"
  done
}

# kited will not come back (or must not): record it, honour FAIL_MODE, take kited down
give_up() {
  if [ "${FAIL_MODE:-open}" = closed ]; then
    fc_set all
    echo "$1；FAIL_MODE=closed：IPv4 出站已拦截（不会直连），请在面板重启内核" > "$ERRF"
  else
    echo "$1（现在应用直连，不经过代理；请在面板重启内核）" > "$ERRF"
  fi
  elog "ERROR: $1 (FAIL_MODE=${FAIL_MODE:-open})"
  "$KITED" down --run-dir "$KRUN" --pin-dir "$KPIN" >> "$KLOG" 2>&1
}

run() {
  # the long-lived supervisor never holds (or inherits) the state lock: its event handlers
  # (core_reset on netchange, feature fallbacks) run outside it
  unset CONCORD_LOCKED
  echo $$ > "$SUPF"
  echo -1000 > "/proc/$$/oom_score_adj" 2>/dev/null
  n=0; ns=0; t0=$(date +%s); first=1
  _tz=$(tz_posix)
  while :; do
    : > "$KEV"
    trim_log "$KLOG"
    rm -f "$KRC" "$KRC.$$"
    # after the first start: the core may be restarting too (no listener yet), and an uplink that
    # fails to attach is retried by kited itself; after 3 stale exits in the window kited stays up
    # and keeps retrying instead (what it does steer stays steered)
    # (the first start uses the list "up" has just written; later starts refresh it)
    [ "$first" = 1 ] || write_uids
    _x=; [ "$first" = 1 ] || _x="--allow-no-listener"
    [ "$ns" -lt 3 ] && _x="$_x --stale-exit ${EBPF_STALE_EXIT:-30}"
    # shellcheck disable=SC2046,SC2086
    # (exit status through a file named after this supervisor: a pipeline left behind by a killed
    # supervisor must not overwrite the status of the next one)
    { TZ=$_tz "$KITED" up --json $(kited_args) $_x 2>> "$KLOG" < /dev/null; echo $? > "$KRC.$$"; } | on_events
    rc=$(cat "$KRC.$$" 2>/dev/null); rc=${rc:-1}
    mv -f "$KRC.$$" "$KRC" 2>/dev/null
    [ -f "$KSTOP" ] && break
    # kited is gone: its IPv6 with it (fail fast again until the next kited reports it active)
    [ "${IPV6_TPROXY:-0}" = 1 ] && v6_off "kited exited"
    if [ "$first" = 1 ] && ! grep -q '"event":"ready"' "$KEV" 2>/dev/null; then
      # the first start failed: "up" reports it and takes everything down
      break
    fi
    first=0
    now=$(date +%s); [ $((now - t0)) -gt 600 ] && { n=0; ns=0; t0=$now; }
    case "$rc" in
      2|4|6)
        # deterministic: a restart would fail the same way
        give_up "eBPF 数据面已停止：$(exit_reason "$rc")"; break ;;
      9)
        ns=$((ns + 1))
        elog "kited exited: $(exit_reason 9) ($ns in this window); restarting"
        sleep 1; [ -f "$KSTOP" ] && break; continue ;;
    esac
    n=$((n + 1))
    elog "kited exited unexpectedly (status $rc: $(exit_reason "$rc"), $n in this window)"
    if [ "$n" -gt "${WATCHDOG_MAX:-5}" ]; then
      give_up "eBPF 数据面 10 分钟内退出超过 ${WATCHDOG_MAX:-5} 次，已停止（最后一次：$(exit_reason "$rc")）"
      break
    fi
    fc_set all
    sleep "$(backoff "$n")"
    [ -f "$KSTOP" ] && break
  done
  rm -f "$SUPF" "$RUN/kited.pid"
}

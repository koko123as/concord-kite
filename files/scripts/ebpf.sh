#!/system/bin/sh
# eBPF data plane (DATAPLANE=ebpf, experimental): check | up | down | status | run
#   check  kited probe + other transparent proxies; prints the reasons, exit 1 when refused
#   up     check, then the helper netfilter rules (core gid mark, DNS, IPv6 fail-fast) and kited
#          under a small supervisor; waits until kited reports ready
#   down   stop kited (it removes only its own tc filters, rule, route, sysctls) + helper rules
#   status kited status --json plus the supervisor and the settings eBPF mode ignores
#   diag   status plus the network view (ip rules, default routes, tc filters, sysctls, kited.log)
#          for reports from the device
#   run    (internal) the supervisor started by "up": restarts kited, reads its JSON events
#          (problems -> run/last_error, network change -> core connections/DNS cache reset,
#          FAIL_MODE=closed guard), all event driven (no polling)
# Never falls back to iptables by itself: when a check fails nothing is taken over and the
# reason goes to run/last_error and run/service.log.
DIR=${DIR:-/data/adb/concord}
. "$DIR/scripts/lib.sh"

KITED=${KITED:-$DIR/bin/kited}
# shellcheck disable=SC2153 # RUN comes from lib.sh
KRUN=$RUN/kited
KPIN=${KITED_PIN_DIR:-/sys/fs/bpf/concord_kited}
SUPF=$RUN/ebpf.pid
KSTOP=$RUN/ebpf.stopping
KEV=$RUN/kited.events
KLOG=$RUN/kited.log
ERRF=$RUN/last_error
KRC=$RUN/kited.rc
FCF=$RUN/ebpf.failclosed
IGN=$RUN/ebpf.ignored
MODULES_DIR=${MODULES_DIR:-/data/adb/modules}
IPT="iptables -w 64"
IP6T="ip6tables -w 64"

TPROXY_PORT=${TPROXY_PORT:-7893}
TPROXY_MARK=${TPROXY_MARK:-0x1000000}
ROUTE_TABLE=${ROUTE_TABLE:-2024}
RULE_PREF=${RULE_PREF:-8000}
CORE_GID=${CORE_GID:-3005}
EBPF_STEER_MARK=${EBPF_STEER_MARK:-0x10000000}
EBPF_ROUTE_TABLE=${EBPF_ROUTE_TABLE:-2026}
EBPF_RULE_PREF=${EBPF_RULE_PREF:-7990}
EBPF_TC_PRIO=${EBPF_TC_PRIO:-1}
DNS_UPSTREAMS=${DNS_UPSTREAMS:-"223.5.5.5 119.29.29.29 1.12.12.12"}
# same list as tproxy.sh RESERVED4 (the phone's own addresses are kept by kited itself)
RESERVED4="0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4"
# marks the iptables data plane uses (tproxy.sh: TPROXY_MARK, D6V, SELV) and netd's low bits
IPT_MARKS=$(( TPROXY_MARK | 0x4000000 | 0x8000000 | 0x1fffff ))
RM="$ROUTING_MARK/$ROUTING_MARK"
CRM=$(printf '0x%x' "$(core_routing_mark)")

elog() { echo "[$(date '+%F %T')] ebpf: $*" >> "$SVC"; echo "$*" >&2; }

kited_args() {   # up/probe options, all from settings.ini
  _b=$(echo $RESERVED4 $DNS_UPSTREAMS | tr ' ' ',')
  echo "--run-dir $KRUN --pin-dir $KPIN --port $TPROXY_PORT --proxy-ip 127.0.0.1 --mark $ROUTING_MARK --steer-mark $EBPF_STEER_MARK --table $EBPF_ROUTE_TABLE --rule-pref $EBPF_RULE_PREF --tc-prio $EBPF_TC_PRIO --no-default-bypass --bypass-cidr $_b"
}

exit_reason() {   # kited exit code -> text
  case "$1" in
    4) echo "内核或设备不支持（需要 Linux 5.7+ 的 bpf_sk_assign，一般是 GKI 5.10+）" ;;
    6) echo "权限不足（需要 root，且 SELinux 允许加载 BPF）" ;;
    7) echo "核心没有在 TProxy 端口 $TPROXY_PORT 监听" ;;
    8) echo "资源冲突（tc 优先级或 fwmark 位已被占用）" ;;
    9) echo "有网卡或 lo 的 eBPF 过滤器重试和重建后仍然挂不上" ;;
    5) echo "kited 已经在运行" ;;
    2) echo "kited 参数错误" ;;
    *) echo "kited 出错（退出码 $1）" ;;
  esac
}

sup_running() { alive "$SUPF" ebpf.sh > /dev/null; }

# ---------- conflicts: other transparent proxies ----------
proc_running() { pidof "$1" > /dev/null 2>&1; }

# one line per conflict on stdout
conflicts() {
  # 1. known transparent-proxy modules that are enabled and running
  for _m in netproxy:netproxyd box_for_root: box_for_magisk: box4magisk:; do
    _id=${_m%%:*}; _own=${_m#*:}; _md=$MODULES_DIR/$_id
    [ -d "$_md" ] || continue
    [ -f "$_md/disable" ] || [ -f "$_md/remove" ] && continue
    for _p in $_own sing-box mihomo clash xray v2ray hysteria; do
      if proc_running "$_p"; then echo "透明代理模块 $_id 正在运行（进程 $_p），请先停用它"; break; fi
    done
  done
  # 2. TPROXY rules that are not ours
  for _c in "$IPT" "$IP6T"; do
    $_c -t mangle -S 2>/dev/null | awk '$1 == "-A" && $2 !~ /^CONCORD/ && / -j TPROXY/ { print "其他程序的 TPROXY 规则：" $0; exit }'
  done
  # 3. fwmark rules into a table that sends everything to lo (someone else's TProxy routing)
  for _f in -4 -6; do
    ip $_f rule show 2>/dev/null | awk -v t1="$ROUTE_TABLE" -v p1="$RULE_PREF" -v t2="$EBPF_ROUTE_TABLE" -v p2="$EBPF_RULE_PREF" '
      /fwmark/ && / lookup / {
        pref = $1; sub(/:$/, "", pref); tb = ""
        for (i = 1; i < NF; i++) if ($i == "lookup") tb = $(i + 1)
        if (tb == t1 && (pref == p1 || pref == p1 + 1)) next
        if (tb == t2 && pref == p2) next
        if (tb != "") print tb " " $0 }' | while read -r _t _line; do
      ip $_f route show table "$_t" 2>/dev/null | grep -qE '^local (default|0\.0\.0\.0/0|::/0) dev lo' \
        && echo "其他透明代理的策略路由：$_line"
    done
  done
}

# settings the eBPF data plane does not implement; written to run/ebpf.ignored and the log
ignored() {
  [ "${PROXY_HOTSPOT:-0}" = 1 ] && echo "代理热点 / USB 共享：eBPF 模式下不接管共享设备（它们直连）"
  if [ "${APP_MODE:-bypass}" = proxy ]; then
    echo "应用分流（只代理选中的）：eBPF 模式下不生效，所有应用都走代理"
  elif [ -n "$(printf '%s' "$BYPASS_PACKAGES" | tr -d ' ')" ]; then
    echo "应用分流（选中的不走代理）：eBPF 模式下不生效，选中的应用也会走代理"
  fi
  [ "${IPV6_TPROXY:-0}" = 1 ] && echo "IPv6 透明代理：eBPF 模式下不生效（只接管 IPv4；应用的 IPv6 一律快速拒绝，改走 IPv4 代理，不会直连）"
  [ "${IPV6_FAKE:-0}" = 1 ] && echo "无 IPv6 网络也走 IPv6：eBPF 模式下不生效"
  return 0
}

check() {
  _bad=
  [ -x "$KITED" ] || { echo "模块里没有 kited（这个安装包不含 eBPF 数据面）"; return 1; }
  if [ $(( EBPF_STEER_MARK & (IPT_MARKS | ROUTING_MARK | 0x20000) )) -ne 0 ] || [ $(( EBPF_STEER_MARK )) -eq 0 ]; then
    echo "EBPF_STEER_MARK=$EBPF_STEER_MARK 与模块已有的 fwmark 位重叠"; return 1
  fi
  # shellcheck disable=SC2046
  _pj=$("$KITED" probe --json $(kited_args) 2>/dev/null); _rc=$?
  if [ $_rc -ne 0 ]; then
    _why=$(printf '%s\n' "$_pj" | tr '{' '\n' | awk '{ sub(/}.*/, "") } /"critical":true/ && /"ok":false/ {
      d = $0; sub(/.*"detail":"/, "", d); sub(/","name".*/, "", d)
      n = $0; sub(/.*"name":"/, "", n); sub(/".*/, "", n); print n ": " d }' | head -n 3 | tr '\n' ';')
    echo "eBPF 能力检测未通过：$(exit_reason $_rc)${_why:+（${_why%;}）}"; _bad=1
  fi
  printf '%s\n' "$_pj" > "$RUN/ebpf.probe.json" 2>/dev/null
  _c=$(conflicts)
  [ -n "$_c" ] && { printf '%s\n' "$_c"; _bad=1; }
  [ -z "$_bad" ]
}

# ---------- helper netfilter rules (everything else is kited) ----------
aux_up() {
  GID_OK=$(cat "$RUN/gid_ok" 2>/dev/null || echo 0)
  # second guard besides the core's SO_MARK: tc cannot see a socket's gid, so the core's gid
  # gets the core routing-mark here and kited skips it like any marked packet
  $IPT -t mangle -N CONCORD_EB_OUT 2>/dev/null
  if [ "$GID_OK" = 1 ]; then
    $IPT -t mangle -A CONCORD_EB_OUT -m owner --gid-owner "$CORE_GID" -j MARK --set-xmark "$CRM/$CRM" \
      || elog "WARN: owner match failed; the core is exempt by its routing-mark only"
  else
    elog "WARN: gidrun not working; the core is exempt by its routing-mark only"
  fi
  $IPT -t mangle -I OUTPUT -j CONCORD_EB_OUT || return 1

  if [ "${DNS_HIJACK:-0}" = 1 ]; then
    $IPT -t nat -N CONCORD_EB_DNS
    [ "$GID_OK" = 1 ] && $IPT -t nat -A CONCORD_EB_DNS -m owner --gid-owner "$CORE_GID" -j RETURN
    $IPT -t nat -A CONCORD_EB_DNS -m mark --mark "$RM" -j RETURN
    for d in $DNS_UPSTREAMS; do $IPT -t nat -A CONCORD_EB_DNS -d "$d" -j RETURN; done
    $IPT -t nat -A CONCORD_EB_DNS -p udp --dport 53 -j REDIRECT --to-ports "$DNS_PORT"
    $IPT -t nat -A CONCORD_EB_DNS -p tcp --dport 53 -j REDIRECT --to-ports "$DNS_PORT"
    $IPT -t nat -I OUTPUT -j CONCORD_EB_DNS || return 1
    elog "DNS_HIJACK=1: port 53 -> $DNS_PORT (iptables nat, same as the iptables data plane)"
  fi

  # kited only takes IPv4. With IPV6_TPROXY=1 the user wants apps' IPv6 to go through the core,
  # which this data plane cannot do: leaving it alone (BLOCK_IPV6=0) would send it direct, past
  # the selected node. So that case fails IPv6 fast too, like BLOCK_IPV6=1.
  _v6=${BLOCK_IPV6:-1}
  if [ "$_v6" != 1 ] && [ "${IPV6_TPROXY:-0}" = 1 ]; then
    _v6=1; elog "IPV6_TPROXY=1 with BLOCK_IPV6=0: IPv6 cannot be proxied in eBPF mode, failing it fast instead of letting it go direct"
  fi
  if [ "$_v6" = 1 ]; then
    # fail IPv6 fast so apps fall back to IPv4 through the core
    $IP6T -N CONCORD_EB_V6
    $IP6T -A CONCORD_EB_V6 -o lo -j RETURN
    $IP6T -A CONCORD_EB_V6 -d fe80::/10 -j RETURN
    $IP6T -A CONCORD_EB_V6 -d ff00::/8 -j RETURN
    $IP6T -A CONCORD_EB_V6 -m owner --uid-owner 1000-1001 -j RETURN
    $IP6T -A CONCORD_EB_V6 -m owner --uid-owner 1029 -j RETURN
    # DNS: on IPv6-only networks (or a carrier that only hands out IPv6 resolvers) the system
    # resolver must still reach its server; the answers lead to IPv4 through the core anyway
    $IP6T -A CONCORD_EB_V6 -p udp --dport 53 -j RETURN
    $IP6T -A CONCORD_EB_V6 -p tcp --dport 53 -j RETURN
    # NAT64 (64:ff9b::/96, DNS64 answers on 464XLAT networks) is NOT let through: it would go
    # direct past the core. Rejected, apps fall back to IPv4, which kited steers on v4-*.
    [ "$GID_OK" = 1 ] && $IP6T -A CONCORD_EB_V6 -m owner --gid-owner "$CORE_GID" -j RETURN
    $IP6T -A CONCORD_EB_V6 -m mark --mark "$RM" -j RETURN
    $IP6T -A CONCORD_EB_V6 -p tcp -j REJECT --reject-with tcp-reset
    $IP6T -A CONCORD_EB_V6 -p udp -j REJECT
    $IP6T -I OUTPUT -j CONCORD_EB_V6 || return 1
  fi
  return 0
}

del_chain() {  # $1 cmd $2 table $3 parent $4 chain
  while $1 -t "$2" -D "$3" -j "$4" 2>/dev/null; do :; done
  $1 -t "$2" -F "$4" 2>/dev/null; $1 -t "$2" -X "$4" 2>/dev/null
}

aux_down() {
  del_chain "$IPT" mangle OUTPUT CONCORD_EB_OUT
  del_chain "$IPT" nat OUTPUT CONCORD_EB_DNS
  del_chain "$IP6T" filter OUTPUT CONCORD_EB_V6
}

# ---------- FAIL_MODE=closed guard ----------
# While kited cannot steer (restarting, given up, or an uplink without its filter), IPv4 that kited
# would have taken is rejected instead of leaking direct. $1 = "all" or the uplinks to block,
# "" = remove the guard. Only with FAIL_MODE=closed; FAIL_MODE=open keeps the direct fallback.
fc_set() {
  [ "${FAIL_MODE:-open}" = closed ] || return 0
  [ "$(cat "$FCF" 2>/dev/null)" = "$1" ] && return 0
  del_chain "$IPT" filter OUTPUT CONCORD_EB_FC
  rm -f "$FCF"
  if [ -z "$1" ]; then elog "FAIL_MODE=closed: guard removed (kited is steering)"; return 0; fi
  _g=$(cat "$RUN/gid_ok" 2>/dev/null || echo 0)
  $IPT -N CONCORD_EB_FC 2>/dev/null
  $IPT -A CONCORD_EB_FC -o lo -j RETURN
  [ "$_g" = 1 ] && $IPT -A CONCORD_EB_FC -m owner --gid-owner "$CORE_GID" -j RETURN
  $IPT -A CONCORD_EB_FC -m mark --mark "$RM" -j RETURN
  for _c in $RESERVED4 $DNS_UPSTREAMS; do $IPT -A CONCORD_EB_FC -d "$_c" -j RETURN; done
  $IPT -A CONCORD_EB_FC -p udp --dport 53 -j RETURN
  $IPT -A CONCORD_EB_FC -p tcp --dport 53 -j RETURN
  if [ "$1" = all ]; then
    $IPT -A CONCORD_EB_FC -p tcp -j REJECT --reject-with tcp-reset
    $IPT -A CONCORD_EB_FC -p udp -j REJECT
  else
    for _i in $1; do
      $IPT -A CONCORD_EB_FC -o "$_i" -p tcp -j REJECT --reject-with tcp-reset
      $IPT -A CONCORD_EB_FC -o "$_i" -p udp -j REJECT
    done
  fi
  $IPT -I OUTPUT -j CONCORD_EB_FC && echo "$1" > "$FCF"
  elog "FAIL_MODE=closed: IPv4 to $1 blocked until kited steers it (nothing goes direct)"
}

# ---------- supervisor ----------
backoff() { case "$1" in 1) echo 2 ;; 2) echo 5 ;; 3) echo 15 ;; *) echo 60 ;; esac; }

# POSIX TZ for the phone's UTC offset right now (Android's zone comes from persist.sys.timezone;
# the static musl kited has no zoneinfo, so without this its log would be in UTC)
tz_posix() {
  _z=$(date +%z 2>/dev/null)
  case "$_z" in [+-][0-9][0-9][0-9][0-9]) ;; *) echo UTC0; return 0 ;; esac
  case "$_z" in -*) _s=+ ;; *) _s=- ;; esac   # POSIX TZ counts west of UTC as positive
  echo "LCL$_s$(echo "$_z" | cut -c2-3):$(echo "$_z" | cut -c4-5)"
}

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
    _x=; [ "$first" = 1 ] || _x="--allow-no-listener"
    [ "$ns" -lt 3 ] && _x="$_x --stale-exit ${EBPF_STALE_EXIT:-30}"
    # shellcheck disable=SC2046,SC2086
    # (exit status through a file named after this supervisor: a pipeline left behind by a killed
    # supervisor must not overwrite the status of the next one)
    { TZ=$_tz "$KITED" up --json $(kited_args) $_x 2>> "$KLOG" < /dev/null; echo $? > "$KRC.$$"; } | on_events
    rc=$(cat "$KRC.$$" 2>/dev/null); rc=${rc:-1}
    mv -f "$KRC.$$" "$KRC" 2>/dev/null
    [ -f "$KSTOP" ] && break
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

up() {
  mkdir -p "$KRUN"
  down > /dev/null 2>&1
  if ! _why=$(check); then
    _one=$(printf '%s' "$_why" | tr '\n' ' ')
    elog "ERROR: eBPF data plane refused: $_one"
    printf 'eBPF 数据面未启用：%s（没有自动改用 iptables）\n' "$_one" > "$ERRF"
    echo "$_why" >&2
    return 1
  fi
  ignored > "$IGN"
  while IFS= read -r _l; do [ -n "$_l" ] && elog "WARN: $_l"; done < "$IGN"
  aux_up || { elog "ERROR: helper netfilter rules failed"; echo "eBPF 数据面：iptables 辅助规则失败" > "$ERRF"; aux_down; return 1; }
  rm -f "$KSTOP" "$RUN/kited.rc"
  : > "$KEV"
  nohup sh "$DIR/scripts/ebpf.sh" run < /dev/null > /dev/null 2>&1 &
  i=0
  while [ $i -lt 150 ]; do
    grep -q '"event":"ready"' "$KEV" 2>/dev/null && break
    if [ $i -gt 5 ] && ! sup_running; then break; fi
    sleep 0.1; i=$((i + 1))
  done
  if grep -q '"event":"ready"' "$KEV" 2>/dev/null; then
    elog "eBPF data plane up: $(grep '"event":"ready"' "$KEV" | tail -n 1)"
    return 0
  fi
  _rc=$(cat "$RUN/kited.rc" 2>/dev/null)
  _m=$(sed -n 's/.*"event":"error".*"message":"\(.*\)".*/\1/p; s/.*"message":"\(.*\)".*"event":"error".*/\1/p' "$KEV" | tail -n 1)
  [ -n "$_m" ] || _m=$(tail -n 1 "$KLOG" 2>/dev/null)
  elog "ERROR: kited did not start: ${_rc:+$(exit_reason "$_rc"): }$_m"
  printf 'eBPF 数据面启动失败：%s%s（没有自动改用 iptables）\n' "${_rc:+$(exit_reason "$_rc")：}" "$_m" > "$ERRF"
  down > /dev/null 2>&1
  return 1
}

down() {
  touch "$KSTOP"
  _was=; [ -f "$KRUN/state.json" ] && _was=1
  _s=$(alive "$SUPF" ebpf.sh) && { kill "$_s" 2>/dev/null; _was=1; }
  # kited removes only what it added (its filters by name, rule, route, sysctls, pins)
  if [ -x "$KITED" ]; then
    "$KITED" down --run-dir "$KRUN" --pin-dir "$KPIN" --table "$EBPF_ROUTE_TABLE" --rule-pref "$EBPF_RULE_PREF" \
      --steer-mark "$EBPF_STEER_MARK" --mark "$ROUTING_MARK" >> "$KLOG" 2>&1
  fi
  aux_down
  del_chain "$IPT" filter OUTPUT CONCORD_EB_FC
  rm -f "$SUPF" "$RUN/kited.pid" "$IGN" "$FCF" "$RUN/ebpf.reset" "$KRC".*
  [ -n "$_was" ] && elog "eBPF data plane down"
  return 0
}

status() {
  _s=stopped; _p=$(alive "$SUPF" ebpf.sh) && _s="running pid $_p"
  echo "supervisor: $_s"
  [ -x "$KITED" ] && "$KITED" status --run-dir "$KRUN" --pin-dir "$KPIN" 2>&1
  [ -s "$IGN" ] && { echo "ignored in eBPF mode:"; cat "$IGN"; }
  return 0
}

# everything needed to tell why steering stopped after a network switch, in one paste
diag() {
  status
  echo "== ip -4 rule"; ip -4 rule 2>&1 | head -n 60
  echo "== IPv4 default routes (all tables)"; ip -4 route show table all 2>/dev/null | grep -E '^default' | head -n 20
  echo "== route to 1.1.1.1 now (gateway / interface of the default network)"; ip -4 route get 1.1.1.1 2>&1 | head -n 2
  echo "== links"; ip -o link 2>/dev/null | awk '{ sub(/@.*/, "", $2); print $1, $2, $3 }' | grep -E ' (lo|wlan|rmnet|ccmni|eth|v4-)' | head -n 30
  echo "== IPv4 addresses"; ip -4 -o addr 2>/dev/null | awk '{ print $2, $4 }'
  if command -v tc > /dev/null 2>&1; then
    echo "== tc filters"; echo "-- lo ingress"; tc filter show dev lo ingress 2>&1 | head -n 10
    for _i in $(ip -o link 2>/dev/null | awk '{ sub(/:$/, "", $2); sub(/@.*/, "", $2); print $2 }' | grep -E '^(wlan|rmnet_data|ccmni|eth|v4-)'); do
      _f=$(tc filter show dev "$_i" egress 2>/dev/null | head -n 6)
      [ -n "$_f" ] && { echo "-- $_i egress"; echo "$_f"; }
    done
  else
    echo "== tc: not installed (kited status above reads the filters itself)"
  fi
  echo "== settings"; grep -E '^(DATAPLANE|BLOCK_IPV6|IPV6_TPROXY|IPV6_FAKE|DNS_HIJACK|FAIL_MODE|EBPF_)' "$DIR/settings.ini" 2>/dev/null
  echo "== ip6tables CONCORD_EB_V6"; $IP6T -S CONCORD_EB_V6 2>&1 | head -n 20
  [ -f "$FCF" ] && { echo "== FAIL_MODE=closed guard ($(cat "$FCF"))"; $IPT -S CONCORD_EB_FC 2>&1 | head -n 30; }
  echo "== kited events (last 10)"; tail -n 10 "$KEV" 2>/dev/null
  echo "== kited.log (last 40)"; tail -n 40 "$KLOG" 2>/dev/null
  return 0
}

case "$1" in
  check) check ;;
  up) up ;;
  down) down ;;
  status) status ;;
  diag) diag ;;
  run) run ;;
  ignored) ignored ;;
  *) echo "usage: $0 check|up|down|status|diag"; exit 1 ;;
esac

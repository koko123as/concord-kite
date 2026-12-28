#!/system/bin/sh
# eBPF data plane, the module's only data plane since r8-fix29 (the iptables TPROXY data plane
# was removed): check | up | down | status | diag | run
#   check  kited probe + other transparent proxies; prints the reasons, exit 1 when refused
#   up     check, then the helper netfilter rules (core gid mark, DNS, IPv6 fail-fast) and kited
#          under a small supervisor; waits until kited reports ready
#   down   stop kited (it removes only its own tc filters, rules, routes, sysctls and the fake
#          IPv6 dummy link) + helper rules; the first time after an upgrade from a version with the
#          iptables data plane, also that data plane's leftovers (legacy_down)
#   status kited status plus the supervisor and the settings eBPF mode ignores
#   diag   status plus the network view (ip rules, default routes, tc filters, sysctls, kited.log)
#          for reports from the device
#   run    (internal) the supervisor started by "up": restarts kited, reads its JSON events
#          (problems -> run/last_error, network change -> core connections/DNS cache reset,
#          FAIL_MODE=closed guard, optional features -> IPv6 fail-fast / fake IPv6 fail-fast /
#          per-feature fallbacks), all event driven (no polling)
# When a check fails nothing is taken over: the module refuses to start and the reason goes to
# run/last_error and run/service.log (there is no other data plane to fall back to). Optional
# features (per-app selection, hotspot/USB tethering, IPv6, fake IPv6) are separate eBPF programs
# or kited parts: one that fails is switched off alone (kited "feature" event) and only that
# feature gets its fallback.
DIR=${DIR:-/data/adb/concord}
. "$DIR/scripts/lib.sh"
. "$DIR/scripts/apps.sh"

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
FEATF=$RUN/ebpf.features
UIDF=$KRUN/uids
V6STF=$RUN/ebpf.v6
V6FWD=$RUN/ebpf.v6fwd
# the fake IPv6 source the CONCORD_EB_V6FAKE hook in OUTPUT was added with
V6FAKE_ADDR=$RUN/v6fake.addr
# written by customize.sh when upgrading from a version with the iptables data plane (<= r8-fix28):
# the next "down" (also run by "up") removes that data plane's leftovers once
LEGACY=$RUN/legacy_iptables.pending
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
HOTSPOT_IFACES=${HOTSPOT_IFACES:-"ap+ swlan+ rndis+ ncm+ bt-pan"}
# IPV6_FAKE's address: FAKE6_PREFER=ipv4 -> a ULA (RFC 6724: a ULA source loses to IPv4 for a
# global destination, so dual-stack sites use IPv4), ipv6 -> the documentation prefix (looks
# global, apps prefer IPv6). A valid FAKE6 (advanced) replaces it; an invalid one is ignored.
FAKE6_ULA=fd00:c0c0::1
FAKE6_DOC=2001:db8:c0c0::1
# a usable fake IPv6 source: a plain IPv6 address that is not ::/96 (::, ::1, IPv4-compatible),
# ::ffff:0:0/96, link-local, multicast, or real global (2000::/3 outside 2001:db8::/32)
fake6_valid() {
  printf '%s\n' "$1" | awk '
    function hex(h,   i, n, c) { n = 0; h = tolower(h)
      for (i = 1; i <= length(h); i++) { c = index("0123456789abcdef", substr(h, i, 1)); if (!c) return -1; n = n * 16 + c - 1 }
      return n }
    { a = $0
      if (a !~ /^[0-9A-Fa-f:]+$/ || a ~ /:::/ || length(a) < 2) exit 1
      d = gsub(/::/, "::", a); if (d > 1) exit 1
      if (d == 1) { split(a, lr, "::"); nl = (lr[1] == "") ? 0 : split(lr[1], l, ":"); nr = (lr[2] == "") ? 0 : split(lr[2], r, ":")
        if (nl + nr > 7) exit 1
        n = 0; for (i = 1; i <= nl; i++) g[++n] = l[i]; for (i = nl + nr; i < 8; i++) g[++n] = "0"; for (i = 1; i <= nr; i++) g[++n] = r[i]
      } else { if (split(a, g, ":") != 8) exit 1 }
      for (i = 1; i <= 8; i++) { if (length(g[i]) < 1 || length(g[i]) > 4) exit 1; v[i] = hex(g[i]); if (v[i] < 0) exit 1 }
      z = 1; for (i = 1; i <= 6; i++) if (v[i]) z = 0
      if (z) exit 1                                            # ::/96
      if (!v[1] && !v[2] && !v[3] && !v[4] && !v[5] && v[6] == 65535) exit 1   # ::ffff:0:0/96
      if (int(v[1] / 64) == 1018) exit 1                       # fe80::/10
      if (int(v[1] / 256) == 255) exit 1                       # ff00::/8
      if (int(v[1] / 8192) == 1 && !(v[1] == 8193 && v[2] == 3512)) exit 1     # 2000::/3 but 2001:db8::/32
      exit 0 }'
}
FAKE6_RAW=${FAKE6:-}
case "${FAKE6_PREFER:-ipv4}" in ipv6) FAKE6=$FAKE6_DOC ;; *) FAKE6=$FAKE6_ULA ;; esac
FAKE6_BAD=
if [ -n "$FAKE6_RAW" ]; then
  if fake6_valid "$FAKE6_RAW"; then FAKE6=$FAKE6_RAW; else FAKE6_BAD=$FAKE6_RAW; fi
fi
# reserved destinations, from the single settings definition (scripts/settings.def, built into
# bin/concordd):
# IPv6 (kited checks these ranges itself, minus 64:ff9b::/96) and IPv4 (the phone's own addresses
# are kept by kited itself)
RESERVED6=$("$CONCORDD" settings list RESERVED6)
RESERVED4=$("$CONCORDD" settings list RESERVED4)
[ -n "$RESERVED4" ] && [ -n "$RESERVED6" ] || { echo "ebpf.sh: reserved ranges missing (bin/concordd settings list)" >&2; exit 1; }
# fwmark bits kited's steer mark must stay clear of: TPROXY_MARK (hotspot TPROXY fallback),
# 0x4000000 (used by other modules, e.g. D6V), SELV (per-app chains, apps.sh) and netd's low bits
IPT_MARKS=$(( TPROXY_MARK | 0x4000000 | 0x8000000 | 0x1fffff ))
RM="$ROUTING_MARK/$ROUTING_MARK"
CRM=$(printf '0x%x' "$(core_routing_mark)")

elog() { echo "[$(date '+%F %T')] ebpf: $*" >> "$SVC"; echo "$*" >&2; }

kited_args() {   # up/probe options, all from settings.ini
  _b=$(echo $RESERVED4 $DNS_UPSTREAMS | tr ' ' ',')
  printf '%s' "--run-dir $KRUN --pin-dir $KPIN --port $TPROXY_PORT --proxy-ip 127.0.0.1 --mark $ROUTING_MARK --steer-mark $EBPF_STEER_MARK --table $EBPF_ROUTE_TABLE --rule-pref $EBPF_RULE_PREF --tc-prio $EBPF_TC_PRIO --no-default-bypass --bypass-cidr $_b"
  # optional features (each its own eBPF program or kited part)
  app_selecting && printf '%s' " --uid-mode ${APP_MODE:-bypass} --uid-file $UIDF"
  [ "${PROXY_HOTSPOT:-0}" = 1 ] && printf '%s' " --shared-ifaces $(echo $HOTSPOT_IFACES | tr ' ' ',')"
  if [ "${IPV6_TPROXY:-0}" = 1 ]; then
    printf '%s' " --v6"
    [ "${IPV6_FAKE:-0}" = 1 ] && printf '%s' " --fake6 $FAKE6"
  fi
  echo
}

# uids of the selected apps (every Android user) for kited --uid-file, refreshed at every start
write_uids() {   # $1 = report (log packages that are not installed; "up" only)
  app_selecting || return 0
  mkdir -p "$KRUN"
  pkg_uids "$(app_packages)" "${1:-}" 2>/dev/null | sort -n -u > "$UIDF.tmp" && mv -f "$UIDF.tmp" "$UIDF"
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

# settings that cannot take effect as set; written to run/ebpf.ignored and the log. Features the
# kernel rejects at run time are added by the supervisor (feature events).
ignored() {
  [ "${IPV6_FAKE:-0}" = 1 ] && [ "${IPV6_TPROXY:-0}" != 1 ] && echo "无 IPv6 网络也走 IPv6：需要同时打开 IPv6 透明代理（IPV6_TPROXY=1），未生效"
  if [ "${IPV6_FAKE:-0}" = 1 ]; then
    case "${FAKE6_PREFER:-ipv4}" in ipv4|ipv6) ;; *) echo "FAKE6_PREFER=${FAKE6_PREFER} 无效（只能是 ipv4 或 ipv6），按 ipv4 处理" ;; esac
    [ -n "$FAKE6_BAD" ] && echo "FAKE6=$FAKE6_BAD 不能用作假 IPv6 地址（不能是 ::、::1、链路本地、组播或真实公网地址），改用 $FAKE6"
  fi
  return 0
}

# one line in run/ebpf.ignored (and the log), once
ign_add() {
  grep -qxF "$1" "$IGN" 2>/dev/null && return 0
  echo "$1" >> "$IGN"; elog "WARN: $1"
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

up() {
  mkdir -p "$KRUN"
  down > /dev/null 2>&1
  if ! _why=$(check); then
    _one=$(printf '%s' "$_why" | tr '\n' ' ')
    elog "ERROR: eBPF data plane refused: $_one"
    printf 'eBPF 数据面未启用，模块拒绝启动：%s（iptables 数据面已移除，没有可退回的数据面）\n' "$_one" > "$ERRF"
    echo "$_why" >&2
    return 1
  fi
  ignored > "$IGN"
  while IFS= read -r _l; do [ -n "$_l" ] && elog "WARN: $_l"; done < "$IGN"
  rm -f "$FEATF" "$V6STF"
  write_uids report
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
    echo ebpf > "$RUN/dataplane"
    return 0
  fi
  _rc=$(cat "$RUN/kited.rc" 2>/dev/null)
  _m=$(sed -n 's/.*"event":"error".*"message":"\(.*\)".*/\1/p; s/.*"message":"\(.*\)".*"event":"error".*/\1/p' "$KEV" | tail -n 1)
  [ -n "$_m" ] || _m=$(tail -n 1 "$KLOG" 2>/dev/null)
  elog "ERROR: kited did not start: ${_rc:+$(exit_reason "$_rc"): }$_m"
  printf 'eBPF 数据面启动失败，模块拒绝启动：%s%s（没有可退回的数据面）\n' "${_rc:+$(exit_reason "$_rc")：}" "$_m" > "$ERRF"
  down > /dev/null 2>&1
  return 1
}

down() {
  touch "$KSTOP"
  [ -f "$LEGACY" ] && legacy_down
  _was=; [ -f "$KRUN/state.json" ] && _was=1
  _s=$(alive "$SUPF" ebpf.sh) && { kill "$_s" 2>/dev/null; _was=1; }
  # kited removes only what it added (its filters by name, rule, route, sysctls, pins)
  # (with the phone's TZ like "up": kited is static musl without zoneinfo, its kited.log lines
  # would be in UTC otherwise)
  if [ -x "$KITED" ]; then
    TZ=$(tz_posix) "$KITED" down --run-dir "$KRUN" --pin-dir "$KPIN" --table "$EBPF_ROUTE_TABLE" --rule-pref "$EBPF_RULE_PREF" \
      --steer-mark "$EBPF_STEER_MARK" --mark "$ROUTING_MARK" >> "$KLOG" 2>&1
  fi
  aux_down
  del_chain "$IPT" filter OUTPUT CONCORD_EB_FC
  rm -f "$SUPF" "$RUN/kited.pid" "$IGN" "$FCF" "$RUN/ebpf.reset" "$KRC".* "$RUN/dataplane"
  [ -n "$_was" ] && elog "eBPF data plane down"
  return 0
}

# r8-fix30: the helper rules, the supervisor and status / diag live in their own files (same
# functions, moved unchanged)
. "$DIR/scripts/ebpf-rules.sh"
. "$DIR/scripts/ebpf-sup.sh"
. "$DIR/scripts/ebpf-diag.sh"

case "$1" in
  check) check ;;
  up) log_caller "ebpf.sh up"; up ;;
  down) log_caller "ebpf.sh down"; down ;;
  status) status ;;
  diag) diag ;;
  run) run ;;
  ignored) ignored ;;
  legacy-down) legacy_down ;;
  *) echo "usage: $0 check|up|down|status|diag|legacy-down"; exit 1 ;;
esac

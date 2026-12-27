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
FAKE6=${FAKE6:-2001:db8:c0c0::1}
# reserved destinations, from the single settings definition (scripts/settings.def):
# IPv6 (kited checks these ranges itself, minus 64:ff9b::/96) and IPv4 (the phone's own addresses
# are kept by kited itself)
RESERVED6=$(sh "$DIR/scripts/settings.sh" list RESERVED6)
RESERVED4=$(sh "$DIR/scripts/settings.sh" list RESERVED4)
[ -n "$RESERVED4" ] && [ -n "$RESERVED6" ] || { echo "ebpf.sh: reserved ranges missing (scripts/settings.def)" >&2; exit 1; }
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
write_uids() {
  app_selecting || return 0
  mkdir -p "$KRUN"
  pkg_uids "$(app_packages)" 2>/dev/null | sort -n -u > "$UIDF.tmp" && mv -f "$UIDF.tmp" "$UIDF"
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
    # apps kept out of the proxy keep the system DNS
    app_filter "$IPT" nat CONCORD_EB_DNS
    $IPT -t nat -A CONCORD_EB_DNS -p udp --dport 53 -j REDIRECT --to-ports "$DNS_PORT"
    $IPT -t nat -A CONCORD_EB_DNS -p tcp --dport 53 -j REDIRECT --to-ports "$DNS_PORT"
    $IPT -t nat -I OUTPUT -j CONCORD_EB_DNS || return 1
    elog "DNS_HIJACK=1: port 53 -> $DNS_PORT (iptables nat)"
    if [ "${PROXY_HOTSPOT:-0}" = 1 ]; then
      # hotspot / USB clients' DNS (kited leaves port 53 to this rule)
      $IPT -t nat -N CONCORD_EB_DNS_PRE
      for i in $HOTSPOT_IFACES; do
        $IPT -t nat -A CONCORD_EB_DNS_PRE -i "$i" -p udp --dport 53 -j REDIRECT --to-ports "$DNS_PORT"
        $IPT -t nat -A CONCORD_EB_DNS_PRE -i "$i" -p tcp --dport 53 -j REDIRECT --to-ports "$DNS_PORT"
      done
      $IPT -t nat -I PREROUTING -j CONCORD_EB_DNS_PRE
    fi
  fi

  # hotspot clients' IPv6 that is not handed to the core (BLOCK_IPV6)
  if [ "${BLOCK_IPV6:-1}" = 1 ] && [ "${PROXY_HOTSPOT:-0}" = 1 ]; then
    : > "$V6FWD"
    for i in $HOTSPOT_IFACES; do
      $IP6T -I FORWARD -i "$i" -j REJECT 2>/dev/null && echo "$i" >> "$V6FWD"
    done
  fi
  v6ff_set on || return 1
  return 0
}

# Fail apps' IPv6 fast (BLOCK_IPV6; also IPV6_TPROXY while kited's IPv6 is not active, so it never
# goes direct): "on" adds the chain, "off" removes it (kited's IPv6 is active: it takes apps'
# IPv6 at tc egress, which runs after this OUTPUT chain).
v6ff_set() {
  if [ "$1" = off ]; then del_chain "$IP6T" filter OUTPUT CONCORD_EB_V6; return 0; fi

  # With IPV6_TPROXY=1 the user wants apps' IPv6 to go through the core: until kited reports its
  # IPv6 active (or when it cannot be), leaving it alone (BLOCK_IPV6=0) would send it direct, past
  # the selected node. So that case fails IPv6 fast too, like BLOCK_IPV6=1.
  _v6=${BLOCK_IPV6:-1}
  if [ "$_v6" != 1 ] && [ "${IPV6_TPROXY:-0}" = 1 ]; then
    _v6=1; elog "IPV6_TPROXY=1 with BLOCK_IPV6=0: apps' IPv6 fails fast while kited's IPv6 is not active, never direct"
  fi
  if [ "$_v6" = 1 ]; then
    $IP6T -S CONCORD_EB_V6 > /dev/null 2>&1 && return 0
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
    _g=$(cat "$RUN/gid_ok" 2>/dev/null || echo 0)
    [ "$_g" = 1 ] && $IP6T -A CONCORD_EB_V6 -m owner --gid-owner "$CORE_GID" -j RETURN
    $IP6T -A CONCORD_EB_V6 -m mark --mark "$RM" -j RETURN
    # apps kept out of the proxy go direct, IPv6 included
    app_filter "$IP6T" filter CONCORD_EB_V6
    $IP6T -A CONCORD_EB_V6 -p tcp -j REJECT --reject-with tcp-reset
    $IP6T -A CONCORD_EB_V6 -p udp -j REJECT
    $IP6T -I OUTPUT -j CONCORD_EB_V6 || return 1
  fi
  return 0
}

# ---------- optional features: what the supervisor does on kited's "feature" events ----------
# IPv6 active in kited: no fail-fast chain. Not active (anymore): fail-fast back. Fake IPv6 (kited's
# concord6 dummy link, feature "fake6") has its own events; without kited's IPv6 it is never active.
v6_on() {
  [ "$(cat "$V6STF" 2>/dev/null)" = active ] && return 0
  echo active > "$V6STF"; echo 1 > "$RUN/v6tproxy"
  v6ff_set off
  elog "IPv6: kited takes apps' IPv6 (fail-fast chain removed)"
}

v6_off() {   # $1 = why (for the log)
  [ -f "$V6STF" ] || [ "$1" = force ] || { echo inactive > "$V6STF"; return 0; }
  [ "$(cat "$V6STF" 2>/dev/null)" = inactive ] && return 0
  echo inactive > "$V6STF"; rm -f "$RUN/v6tproxy"
  v6fake_chain off
  v6ff_set on
  elog "IPv6: not taken by kited ($1); apps' IPv6 handled by the fail-fast chain / BLOCK_IPV6"
}

# IPV6_FAKE (fast fail only): kited routes apps' IPv6 on networks without IPv6 into its concord6
# dummy link with the fake source and steers it to the core at concord6 egress; whatever it would
# not steer dies in the dummy. So that apps fall back to IPv4 at once instead of timing out, what
# kited leaves alone is rejected here first (OUTPUT runs before tc): the core, VoLTE/clatd, apps
# kept out of the proxy, reserved destinations, DNS. kited counts what still reaches the dummy
# unsteered (fake6_drop, normally 0). "on" (re)builds the chain, "off" removes it.
v6fake_chain() {
  while $IP6T -D OUTPUT -s "$FAKE6" -j CONCORD_EB_V6FAKE 2>/dev/null; do :; done
  del_chain "$IP6T" filter OUTPUT CONCORD_EB_V6FAKE
  [ "$1" = on ] || return 0
  _g=$(cat "$RUN/gid_ok" 2>/dev/null || echo 0)
  $IP6T -N CONCORD_EB_V6FAKE
  $IP6T -A CONCORD_EB_V6FAKE -o lo -j RETURN
  [ "$_g" = 1 ] && $IP6T -A CONCORD_EB_V6FAKE -m owner --gid-owner "$CORE_GID" -j REJECT
  $IP6T -A CONCORD_EB_V6FAKE -m mark --mark "$RM" -j REJECT
  $IP6T -A CONCORD_EB_V6FAKE -m owner --uid-owner 1000-1001 -j REJECT
  $IP6T -A CONCORD_EB_V6FAKE -m owner --uid-owner 1029 -j REJECT
  app_apply_unproxied "$IP6T" filter CONCORD_EB_V6FAKE "" REJECT
  for c in $RESERVED6; do [ "$c" = 64:ff9b::/96 ] || $IP6T -A CONCORD_EB_V6FAKE -d "$c" -j REJECT; done
  $IP6T -A CONCORD_EB_V6FAKE -p udp --dport 53 -j REJECT
  $IP6T -A CONCORD_EB_V6FAKE -p tcp --dport 53 -j REJECT --reject-with tcp-reset
  $IP6T -I OUTPUT -s "$FAKE6" -j CONCORD_EB_V6FAKE
}

# Per-app selection rejected by the kernel: the apps kept out of the proxy get the core's mark in
# mangle OUTPUT, which kited skips. (Weaker than kited's own uid match: a vendor rule rewriting
# skb->mark before tc egress, seen on rmnet, would undo it.)
app_fallback() {   # on | off
  del_chain "$IPT" mangle OUTPUT CONCORD_EB_APP
  [ "$1" = on ] || return 0
  $IPT -t mangle -N CONCORD_EB_APP
  app_apply_unproxied "$IPT" mangle CONCORD_EB_APP "" MARK --set-xmark "$RM"
  $IPT -t mangle -I OUTPUT -j CONCORD_EB_APP && elog "per-app selection: iptables fallback on (mangle CONCORD_EB_APP)"
}

# Hotspot / USB tethering rejected by the kernel: TPROXY on the downstream interfaces only (the
# phone's own traffic stays with kited).
share_fallback() {   # on | off
  _m="$TPROXY_MARK/$TPROXY_MARK"
  if [ -f "$RUN/ebpf.share" ]; then
    for i in $HOTSPOT_IFACES; do while $IPT -t mangle -D PREROUTING -i "$i" -j CONCORD_EB_SHARE 2>/dev/null; do :; done; done
    $IPT -t mangle -F CONCORD_EB_SHARE 2>/dev/null; $IPT -t mangle -X CONCORD_EB_SHARE 2>/dev/null
    # (ROUTE_TABLE / RULE_PREF: only ever ours; the removed iptables data plane used them too)
    while ip rule del fwmark "$_m" table "$ROUTE_TABLE" pref "$RULE_PREF" 2>/dev/null; do :; done
    ip route flush table "$ROUTE_TABLE" 2>/dev/null
    rm -f "$RUN/ebpf.share"
  fi
  [ "$1" = on ] || return 0
  $IPT -t mangle -N CONCORD_EB_SHARE
  for c in $RESERVED4; do $IPT -t mangle -A CONCORD_EB_SHARE -d "$c" -j RETURN; done
  $IPT -t mangle -A CONCORD_EB_SHARE -p udp --dport 53 -j RETURN
  $IPT -t mangle -A CONCORD_EB_SHARE -p tcp --dport 53 -j RETURN
  if ! $IPT -t mangle -A CONCORD_EB_SHARE -p tcp -j TPROXY --on-port "$TPROXY_PORT" --tproxy-mark "$_m"; then
    elog "WARN: hotspot fallback: TPROXY not supported by this kernel; hotspot clients go direct"
    $IPT -t mangle -F CONCORD_EB_SHARE; $IPT -t mangle -X CONCORD_EB_SHARE; return 1
  fi
  $IPT -t mangle -A CONCORD_EB_SHARE -p udp -j TPROXY --on-port "$TPROXY_PORT" --tproxy-mark "$_m"
  echo 1 > "$RUN/ebpf.share"
  ip rule add fwmark "$_m" table "$ROUTE_TABLE" pref "$RULE_PREF"
  ip route add local default dev lo table "$ROUTE_TABLE"
  for i in $HOTSPOT_IFACES; do $IPT -t mangle -I PREROUTING -i "$i" -j CONCORD_EB_SHARE; done
  elog "hotspot/USB tethering: iptables TPROXY fallback on (mangle CONCORD_EB_SHARE)"
}

# kited "feature" event: $1 name, $2 state (active|inactive|failed|off), $3 message
on_feature() {
  _n=$1; _st=$2; _msg=$3
  { grep -v "^$_n=" "$FEATF" 2>/dev/null; echo "$_n=$_st${_msg:+: $_msg}"; } > "$FEATF.tmp" && mv -f "$FEATF.tmp" "$FEATF"
  case "$_n" in
    uid)
      if [ "$_st" = failed ]; then
        ign_add "应用分流：内核拒绝了 eBPF 程序（${_msg}），已改用 iptables 标记兜底（rmnet 上可能不可靠）"
        app_fallback on
      else app_fallback off; fi ;;
    shared)
      if [ "$_st" = failed ]; then
        if share_fallback on; then
          ign_add "代理热点 / USB 共享：内核拒绝了 eBPF 程序（${_msg}），已改用 iptables TPROXY 兜底"
        else
          ign_add "代理热点 / USB 共享：内核拒绝了 eBPF 程序（${_msg}），iptables TPROXY 也不可用：共享设备直连"
        fi
      else share_fallback off; fi ;;
    shared6)
      [ "$_st" = failed ] && ign_add "热点设备的 IPv6：内核拒绝了 eBPF 程序（${_msg}），按 BLOCK_IPV6 处理（拒绝或直连）" ;;
    v6)
      [ "${IPV6_TPROXY:-0}" = 1 ] || return 0
      case "$_st" in
        active) v6_on ;;
        failed)
          ign_add "IPv6 透明代理：内核拒绝了 eBPF 程序（${_msg}），应用的 IPv6 一律快速拒绝（改走 IPv4 代理，不会直连）"
          [ "${IPV6_FAKE:-0}" = 1 ] && ign_add "无 IPv6 网络也走 IPv6：IPv6 透明代理没有生效，未启用"
          v6_off "$_msg" ;;
        *) v6_off "${_msg:-$_st}" ;;
      esac ;;
    fake6)
      [ "${IPV6_FAKE:-0}" = 1 ] || return 0
      case "$_st" in
        active)
          v6fake_chain on
          elog "fake IPv6 for networks without IPv6: on (kited's concord6 dummy link${_msg:+; $_msg})" ;;
        failed)
          v6fake_chain off
          ign_add "无 IPv6 网络也走 IPv6：${_msg}，未启用（IPv6 不伪造，没有改动真实网卡）" ;;
        *)
          v6fake_chain off
          elog "fake IPv6: not active (${_msg:-$_st})" ;;
      esac ;;
  esac
}

del_chain() {  # $1 cmd $2 table $3 parent $4 chain
  while $1 -t "$2" -D "$3" -j "$4" 2>/dev/null; do :; done
  $1 -t "$2" -F "$4" 2>/dev/null; $1 -t "$2" -X "$4" 2>/dev/null
}

aux_down() {
  del_chain "$IPT" mangle OUTPUT CONCORD_EB_OUT
  del_chain "$IPT" nat OUTPUT CONCORD_EB_DNS
  del_chain "$IPT" nat PREROUTING CONCORD_EB_DNS_PRE
  del_chain "$IP6T" filter OUTPUT CONCORD_EB_V6
  v6fake_chain off
  for i in $(cat "$V6FWD" 2>/dev/null); do $IP6T -D FORWARD -i "$i" -j REJECT 2>/dev/null; done
  app_fallback off
  share_fallback off
  rm -f "$V6FWD" "$V6STF" "$FEATF" "$RUN/v6tproxy"
}

# ---------- leftovers of versions <= r8-fix28 (iptables data plane, v6fake.sh) ----------
# Runs once after an upgrade (customize.sh writes $LEGACY; also "ebpf.sh legacy-down"): the old
# tproxy.sh chains, its fwmark rule / local route (table ROUTE_TABLE, pref RULE_PREF and +1), and
# what the old v6fake.sh did: its watcher is killed with SIGKILL (its TERM trap would run its
# clean-up up to 5 s later, after kited may have set up fake IPv6 again), its fake address and
# routes on real interfaces are removed, and disable_ipv6 / accept_ra values it changed are put
# back while the interface still has them (accept_ra 0 + disable_ipv6 0, as v6fake.sh left it).
legacy_down() {
  _m="$TPROXY_MARK/$TPROXY_MARK"
  del_chain "$IPT" mangle PREROUTING CONCORD_PRE
  del_chain "$IPT" mangle OUTPUT CONCORD_OUT
  $IPT -t mangle -F CONCORD_TP 2>/dev/null; $IPT -t mangle -X CONCORD_TP 2>/dev/null
  for _p in tcp udp; do
    while $IPT -t mangle -D PREROUTING -p $_p -m socket --transparent -j CONCORD_DIVERT 2>/dev/null; do :; done
    while $IP6T -t mangle -D PREROUTING -p $_p -m socket --transparent -j CONCORD6_DIVERT 2>/dev/null; do :; done
  done
  $IPT -t mangle -F CONCORD_DIVERT 2>/dev/null; $IPT -t mangle -X CONCORD_DIVERT 2>/dev/null
  del_chain "$IPT" nat OUTPUT CONCORD_DNS_OUT
  del_chain "$IPT" nat PREROUTING CONCORD_DNS_PRE
  del_chain "$IP6T" filter OUTPUT CONCORD_V6
  del_chain "$IP6T" filter OUTPUT CONCORD_V6FAKE
  del_chain "$IP6T" mangle PREROUTING CONCORD6_PRE
  del_chain "$IP6T" mangle OUTPUT CONCORD6_OUT
  $IP6T -t mangle -F CONCORD6_TP 2>/dev/null; $IP6T -t mangle -X CONCORD6_TP 2>/dev/null
  $IP6T -t mangle -F CONCORD6_DIVERT 2>/dev/null; $IP6T -t mangle -X CONCORD6_DIVERT 2>/dev/null
  for i in $(cat "$RUN/v6fwd" 2>/dev/null); do $IP6T -D FORWARD -i "$i" -j REJECT 2>/dev/null; done
  # the old rule / local route (only when the hotspot TPROXY fallback is not using them)
  if [ ! -f "$RUN/ebpf.share" ]; then
    while ip rule del fwmark "$_m" table "$ROUTE_TABLE" pref "$RULE_PREF" 2>/dev/null; do :; done
    while ip -6 rule del fwmark "$_m" table "$ROUTE_TABLE" pref "$RULE_PREF" 2>/dev/null; do :; done
    while ip -6 rule del fwmark 0x4000000/0x4000000 table "$ROUTE_TABLE" pref "$((RULE_PREF + 1))" 2>/dev/null; do :; done
    ip route flush table "$ROUTE_TABLE" 2>/dev/null
    ip -6 route flush table "$ROUTE_TABLE" 2>/dev/null
  fi
  # old v6fake.sh: watcher, fake address/routes on real interfaces, sysctls it changed
  _w=$(alive "$RUN/v6fake.pid" v6fake) && kill -9 "$_w" 2>/dev/null
  for _i in $(cat "$RUN/v6fake.ifaces" 2>/dev/null) $(ip -o -6 addr 2>/dev/null | awk -v a="$FAKE6/128" '$4 == a {print $2}' | sort -u); do
    [ "$_i" = concord6 ] && continue
    ip -6 route del default dev "$_i" table "$_i" src "$FAKE6" 2>/dev/null
    while ip -6 route del default dev "$_i" table "$_i" metric 4096 2>/dev/null; do :; done
    ip -6 addr del "$FAKE6/128" dev "$_i" 2>/dev/null
  done
  for _f in "$RUN"/v6fake.en.*; do
    [ -f "$_f" ] || continue
    _i=${_f##*/v6fake.en.}; _ra=$(cat "$_f" 2>/dev/null); _c=/proc/sys/net/ipv6/conf/$_i
    if [ -d "$_c" ] && [ "$(cat "$_c/accept_ra" 2>/dev/null)" = 0 ] && [ "$(cat "$_c/disable_ipv6" 2>/dev/null)" = 0 ]; then
      echo 1 > "$_c/disable_ipv6" 2>/dev/null
      case "$_ra" in [0-9]*) echo "$_ra" > "$_c/accept_ra" 2>/dev/null ;; esac
      elog "upgrade: restored $_i disable_ipv6=1 accept_ra=${_ra:-?} (changed by the old v6fake.sh)"
    fi
    rm -f "$_f"
  done
  rm -f "$RUN/v6fake.pid" "$RUN/v6fake.ifaces" "$RUN/v6fake.lastwarn" "$RUN/v6fwd" "$LEGACY"
  elog "upgrade: leftovers of the removed iptables data plane / v6fake.sh cleaned up"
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
  # apps kept out of the proxy were never kited's: they stay direct
  app_filter "$IPT" filter CONCORD_EB_FC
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
    write_uids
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
  write_uids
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
  if [ -x "$KITED" ]; then
    "$KITED" down --run-dir "$KRUN" --pin-dir "$KPIN" --table "$EBPF_ROUTE_TABLE" --rule-pref "$EBPF_RULE_PREF" \
      --steer-mark "$EBPF_STEER_MARK" --mark "$ROUTING_MARK" >> "$KLOG" 2>&1
  fi
  aux_down
  del_chain "$IPT" filter OUTPUT CONCORD_EB_FC
  rm -f "$SUPF" "$RUN/kited.pid" "$IGN" "$FCF" "$RUN/ebpf.reset" "$KRC".* "$RUN/dataplane"
  [ -n "$_was" ] && elog "eBPF data plane down"
  return 0
}

status() {
  _s=stopped; _p=$(alive "$SUPF" ebpf.sh) && _s="running pid $_p"
  echo "dataplane: ebpf (active: $(cat "$RUN/dataplane" 2>/dev/null || echo none))"
  echo "supervisor: $_s"
  [ -x "$KITED" ] && "$KITED" status --run-dir "$KRUN" --pin-dir "$KPIN" 2>&1
  [ -s "$FEATF" ] && { echo "features (supervisor view):"; sed 's/^/  /' "$FEATF"; }
  [ -s "$IGN" ] && { echo "not applied as set in eBPF mode:"; cat "$IGN"; }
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
    for _i in $(ip -o link 2>/dev/null | awk '{ sub(/:$/, "", $2); sub(/@.*/, "", $2); print $2 }' | grep -E '^(wlan|rmnet_data|ccmni|eth|v4-|ap|swlan|rndis|ncm|bt-pan)'); do
      _f=$(tc filter show dev "$_i" egress 2>/dev/null | head -n 6)
      [ -n "$_f" ] && { echo "-- $_i egress"; echo "$_f"; }
      _f=$(tc filter show dev "$_i" ingress 2>/dev/null | head -n 6)
      [ -n "$_f" ] && { echo "-- $_i ingress"; echo "$_f"; }
    done
  else
    echo "== tc: not installed (kited status above reads the filters itself)"
  fi
  echo "== settings"; grep -E '^(BLOCK_IPV6|IPV6_TPROXY|IPV6_FAKE|DNS_HIJACK|FAIL_MODE|EBPF_|PROXY_HOTSPOT|HOTSPOT_IFACES|APP_MODE)' "$DIR/settings.ini" 2>/dev/null
  echo "== per-app uids ($(wc -l < "$UIDF" 2>/dev/null || echo 0))"
  echo "== ip -6 rule"; ip -6 rule 2>&1 | grep -E "fwmark|lookup $EBPF_ROUTE_TABLE" | head -n 10
  echo "== ip -6 route table $EBPF_ROUTE_TABLE"; ip -6 route show table "$EBPF_ROUTE_TABLE" 2>&1 | head -n 5
  echo "== ip6tables CONCORD_EB_V6"; $IP6T -S CONCORD_EB_V6 2>&1 | head -n 20
  echo "== ip6tables CONCORD_EB_V6FAKE"; $IP6T -S CONCORD_EB_V6FAKE 2>&1 | head -n 20
  echo "== fake IPv6 (kited's concord6 dummy link)"; ip -6 addr show dev concord6 2>&1 | head -n 6
  ip -6 route show table all 2>/dev/null | grep ' dev concord6 ' | grep -v '^fe80\|^local\|^multicast\|^ff00' | head -n 10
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
  legacy-down) legacy_down ;;
  *) echo "usage: $0 check|up|down|status|diag|legacy-down"; exit 1 ;;
esac

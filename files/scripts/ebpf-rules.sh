#!/system/bin/sh
# ebpf-rules.sh: the eBPF data plane's helper netfilter rules (core gid mark, DNS hijack, IPv6
# fail-fast, fake-IPv6 fail-fast, per-app / hotspot fallbacks, FAIL_MODE=closed guard) and the clean-up
# of the removed iptables data plane's leftovers
# Part of ebpf.sh (split in r8-fix30, functions moved unchanged); sourced by ebpf.sh, which defines
# the paths, settings and helpers it uses. Not run on its own.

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
# The OUTPUT hook matches the fake source address: it is removed for the address it was added with
# (run/v6fake.addr, written before the hook), the current one and both built-in ones, so changing
# FAKE6_PREFER / FAKE6 while running never leaves a stale hook behind.
v6fake_chain() {
  for _a in $(cat "$V6FAKE_ADDR" 2>/dev/null) "$FAKE6" "$FAKE6_ULA" "$FAKE6_DOC"; do
    while $IP6T -D OUTPUT -s "$_a" -j CONCORD_EB_V6FAKE 2>/dev/null; do :; done
  done
  del_chain "$IP6T" filter OUTPUT CONCORD_EB_V6FAKE
  rm -f "$V6FAKE_ADDR"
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
  echo "$FAKE6" > "$V6FAKE_ADDR"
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
  # (its address was 2001:db8:c0c0::1 unless FAKE6 was set by hand)
  _old6=$FAKE6_DOC; [ -n "$FAKE6_RAW" ] && [ "$FAKE6_RAW" != "$FAKE6_DOC" ] && _old6="$_old6 $FAKE6_RAW"
  for _i in $(cat "$RUN/v6fake.ifaces" 2>/dev/null) $(ip -o -6 addr 2>/dev/null | awk -v a="$_old6" 'BEGIN { n = split(a, x, " "); for (i = 1; i <= n; i++) w[x[i] "/128"] = 1 } $4 in w {print $2}' | sort -u); do
    [ "$_i" = concord6 ] && continue
    for _a in $_old6; do ip -6 route del default dev "$_i" table "$_i" src "$_a" 2>/dev/null; done
    while ip -6 route del default dev "$_i" table "$_i" metric 4096 2>/dev/null; do :; done
    for _a in $_old6; do ip -6 addr del "$_a/128" dev "$_i" 2>/dev/null; done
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

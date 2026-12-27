#!/system/bin/sh
# iptables TProxy rules for Concord: up | down
DIR=/data/adb/concord
. $DIR/settings.ini
GID_OK=$(cat $DIR/run/gid_ok 2>/dev/null || echo 0)
IPT="iptables -w 64"
IP6T="ip6tables -w 64"
M="$TPROXY_MARK/$TPROXY_MARK"
RM="$ROUTING_MARK/$ROUTING_MARK"
# r8-fix9 (IPv6): mark of packets already handed to the core. TPROXY swaps M for D6, so replies
# (Android reflects the incoming fwmark onto them) no longer carry M and are not diverted again.
D6V=0x4000000
D6="$D6V/$D6V"

HOTSPOT_IFACES=${HOTSPOT_IFACES:-"ap+ swlan+ rndis+ ncm+ bt-pan"}
DNS_UPSTREAMS=${DNS_UPSTREAMS:-"223.5.5.5 119.29.29.29 1.12.12.12"}
RESERVED4="0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4"

log() { echo "[$(date '+%F %T')] tproxy: $*" | tee -a $DIR/run/service.log; }

# Also skip this phone's own addresses (e.g. a public IPv4 from the carrier), like box_for_magisk
LOCAL4=$(ip -4 addr 2>/dev/null | awk '/inet /{print $2}' | grep -v '^127\.')
RESERVED4="$RESERVED4 $LOCAL4"

# r8: IPv6 TProxy (IPV6_TPROXY=1). 64:ff9b::/96 + uid 1029 (clatd) keep 464XLAT working.
RESERVED6="::/128 ::1/128 ::ffff:0:0/96 64:ff9b::/96 100::/64 2001:db8::/32 fc00::/7 fe80::/10 ff00::/8"
LOCAL6=$(ip -6 addr 2>/dev/null | awk '/inet6 /{sub(/\/.*/, "", $2); print $2 "/128"}' | grep -v '^::1/')
RESERVED6="$RESERVED6 $LOCAL6"

exempt_core() {   # $1 = iptables cmd, $2 = table, $3 = chain
  [ "$GID_OK" = 1 ] && $1 -t $2 -A $3 -m owner --gid-owner $CORE_GID -j RETURN
  $1 -t $2 -A $3 -m mark --mark $RM -j RETURN
  for d in $DNS_UPSTREAMS; do $1 -t $2 -A $3 -d $d -j RETURN; done
}

# uids of the listed packages, for every user on the device (main user 0, Flyme app clones 999,
# work profiles...): uid = user * 100000 + appId
pkg_uids() {   # $1 = package list
  users=$(ls /data/user 2>/dev/null | grep -E '^[0-9]+$'); [ -n "$users" ] || users=0
  for p in $1; do
    app=$(awk -v p="$p" '$1==p{print $2}' /data/system/packages.list 2>/dev/null)
    if [ -z "$app" ]; then log "package not found: $p" >&2; continue; fi
    for u in $users; do
      if [ "$u" = 0 ]; then echo "$app"
      elif [ -d "/data/user/$u/$p" ]; then echo $((u * 100000 + app % 100000))
      fi
    done
  done
}

# Per-app selection. APP_MODE=bypass (default): BYPASS_PACKAGES skip the proxy.
# APP_MODE=proxy: only PROXY_PACKAGES go through the proxy (bit SEL tags them for one rule).
SELV=0x8000000
app_filter() {   # $1 = iptables cmd, $2 = table, $3 = chain
  if [ "${APP_MODE:-bypass}" = proxy ]; then
    for uid in $(pkg_uids "$PROXY_PACKAGES"); do
      $1 -t $2 -A $3 -m owner --uid-owner "$uid" -j MARK --set-xmark $SELV/$SELV
    done
    $1 -t $2 -A $3 -m mark ! --mark $SELV/$SELV -j RETURN
    $1 -t $2 -A $3 -j MARK --set-xmark 0/$SELV
  else
    for uid in $(pkg_uids "$BYPASS_PACKAGES"); do
      $1 -t $2 -A $3 -m owner --uid-owner "$uid" -j RETURN
    done
  fi
}

up() {
  down >/dev/null 2>&1
  ip rule add fwmark $M table $ROUTE_TABLE pref $RULE_PREF || return 1
  ip route add local default dev lo table $ROUTE_TABLE || return 1

  # ---- mangle PREROUTING: hand packets to the TProxy listener ----
  $IPT -t mangle -N CONCORD_PRE
  for c in $RESERVED4; do $IPT -t mangle -A CONCORD_PRE -d $c -j RETURN; done
  $IPT -t mangle -A CONCORD_PRE -p udp --dport 53 -j RETURN
  $IPT -t mangle -A CONCORD_PRE -p tcp --dport 53 -j RETURN
  # Only loopback packets that OUTPUT marked for us, plus tethering interfaces, go to TProxy.
  # (No addrtype match: many Android kernels lack xt_addrtype.)
  $IPT -t mangle -N CONCORD_TP
  $IPT -t mangle -A CONCORD_TP -p tcp -j TPROXY --on-port $TPROXY_PORT --tproxy-mark $M || { log "TPROXY target not supported by this kernel"; return 1; }
  $IPT -t mangle -A CONCORD_TP -p udp -j TPROXY --on-port $TPROXY_PORT --tproxy-mark $M
  $IPT -t mangle -A CONCORD_PRE -i lo -m mark --mark $M -j CONCORD_TP
  if [ "$PROXY_HOTSPOT" = 1 ]; then
    for i in $HOTSPOT_IFACES; do $IPT -t mangle -A CONCORD_PRE -i "$i" -j CONCORD_TP; done
  fi
  $IPT -t mangle -I PREROUTING -j CONCORD_PRE
  # Established TProxy flows: packets that already belong to the core's transparent socket
  # skip the TPROXY lookup (borrowed from box_for_magisk). Needs xt_socket; optional.
  $IPT -t mangle -N CONCORD_DIVERT
  $IPT -t mangle -A CONCORD_DIVERT -j MARK --set-xmark $M
  $IPT -t mangle -A CONCORD_DIVERT -j ACCEPT
  if $IPT -t mangle -I PREROUTING -p tcp -m socket --transparent -j CONCORD_DIVERT 2>/dev/null; then
    $IPT -t mangle -I PREROUTING -p udp -m socket --transparent -j CONCORD_DIVERT 2>/dev/null
  else
    log "xt_socket not available, skipping DIVERT (still works, slightly slower)"
  fi

  # ---- mangle OUTPUT: mark local traffic so it re-routes to lo ----
  $IPT -t mangle -N CONCORD_OUT
  # Core's own packets: set Android's "protected from VPN" bit (0x20000) so netd's per-uid
  # VPN / dual-Wi-Fi rules don't steer uid 0 into another network, then leave them alone.
  if [ "$GID_OK" = 1 ]; then
    $IPT -t mangle -A CONCORD_OUT -m owner --gid-owner $CORE_GID -j MARK --set-xmark 0x20000/0x20000
  fi
  exempt_core "$IPT" mangle CONCORD_OUT
  app_filter "$IPT" mangle CONCORD_OUT
  $IPT -t mangle -A CONCORD_OUT -o lo -j RETURN
  for c in $RESERVED4; do $IPT -t mangle -A CONCORD_OUT -d $c -j RETURN; done
  $IPT -t mangle -A CONCORD_OUT -p udp --dport 53 -j RETURN
  $IPT -t mangle -A CONCORD_OUT -p tcp --dport 53 -j RETURN
  $IPT -t mangle -A CONCORD_OUT -p tcp -j MARK --set-xmark $M
  $IPT -t mangle -A CONCORD_OUT -p udp -j MARK --set-xmark $M
  $IPT -t mangle -I OUTPUT -j CONCORD_OUT

  # ---- nat: DNS to Concord's fake-ip resolver ----
  if [ "${DNS_HIJACK:-1}" = 1 ]; then
  $IPT -t nat -N CONCORD_DNS_OUT
  exempt_core "$IPT" nat CONCORD_DNS_OUT
  app_filter "$IPT" nat CONCORD_DNS_OUT
  $IPT -t nat -A CONCORD_DNS_OUT -p udp --dport 53 -j REDIRECT --to-ports $DNS_PORT
  $IPT -t nat -A CONCORD_DNS_OUT -p tcp --dport 53 -j REDIRECT --to-ports $DNS_PORT
  $IPT -t nat -I OUTPUT -j CONCORD_DNS_OUT
  if [ "$PROXY_HOTSPOT" = 1 ]; then
    $IPT -t nat -N CONCORD_DNS_PRE
    for i in $HOTSPOT_IFACES; do
      $IPT -t nat -A CONCORD_DNS_PRE -i "$i" -p udp --dport 53 -j REDIRECT --to-ports $DNS_PORT
      $IPT -t nat -A CONCORD_DNS_PRE -i "$i" -p tcp --dport 53 -j REDIRECT --to-ports $DNS_PORT
    done
    $IPT -t nat -I PREROUTING -j CONCORD_DNS_PRE
  fi
  else
    log "DNS_HIJACK=0: system DNS left alone, sniffer decides by domain"
  fi

  # allow forwarding of tethered traffic
  sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1

  [ "${IPV6_TPROXY:-0}" = 1 ] && up6

  if [ "$BLOCK_IPV6" = 1 ]; then
    # The core runs with ipv6: false, so IPv6 would bypass it or stall apps on a dead path.
    # Fail IPv6 fast (TCP RST / ICMP) so apps fall back to IPv4 at once (box_for_magisk does the
    # same by disabling IPv6). System uids 1000/1001 are left alone so VoLTE/IMS keeps working.
    $IP6T -N CONCORD_V6
    $IP6T -A CONCORD_V6 -o lo -j RETURN
    # r8-fix8: packets marked for TProxy are being rerouted to the core; on the device their
    # out-interface in filter OUTPUT is not lo for IPv6, so match the mark instead
    $IP6T -A CONCORD_V6 -m mark --mark $M -j RETURN
    $IP6T -A CONCORD_V6 -m mark --mark $D6 -j RETURN
    $IP6T -A CONCORD_V6 -d fe80::/10 -j RETURN
    $IP6T -A CONCORD_V6 -d ff00::/8 -j RETURN
    $IP6T -A CONCORD_V6 -m owner --uid-owner 1000-1001 -j RETURN
    # clatd (464XLAT on IPv6-only mobile data) must keep its IPv6
    $IP6T -A CONCORD_V6 -m owner --uid-owner 1029 -j RETURN
    $IP6T -A CONCORD_V6 -d 64:ff9b::/96 -j RETURN
    # r8: the core itself may use IPv6 (nodes with an IPv6 server, when the panel's IPv6
    # override is on); apps stay blocked and keep falling back to IPv4 through the core.
    [ "$GID_OK" = 1 ] && $IP6T -A CONCORD_V6 -m owner --gid-owner $CORE_GID -j RETURN
    $IP6T -A CONCORD_V6 -m mark --mark $RM -j RETURN
    # apps kept out of the proxy go direct, IPv6 included
    app_filter "$IP6T" filter CONCORD_V6
    $IP6T -A CONCORD_V6 -p tcp -j REJECT --reject-with tcp-reset
    $IP6T -A CONCORD_V6 -p udp -j REJECT
    $IP6T -I OUTPUT -j CONCORD_V6
    if [ "$PROXY_HOTSPOT" = 1 ]; then
      for i in $HOTSPOT_IFACES; do
        $IP6T -I FORWARD -i "$i" -j REJECT 2>/dev/null && echo "$i" >> $DIR/run/v6fwd
      done
    fi
  fi
  log "rules up"
}

# ---- IPv6 TProxy: same layout as IPv4 (mangle PREROUTING/OUTPUT + fwmark -> local route) ----
up6() {
  _hex=$(printf '%04X' "$TPROXY_PORT")
  if ! awk -v p=":$_hex" 'index($2, p) == length($2) - 4 && $4 == "0A"' ${PROC_TCP6:-/proc/net/tcp6} 2>/dev/null | grep -q .; then
    log "WARN: core has no IPv6 listener on $TPROXY_PORT; IPv6 TProxy skipped (IPv6 left to BLOCK_IPV6)"
    return 0
  fi
  ip -6 rule add fwmark $M table $ROUTE_TABLE pref $RULE_PREF || { log "WARN: ip -6 rule failed; IPv6 TProxy skipped"; return 0; }
  ip -6 rule add fwmark $D6 table $ROUTE_TABLE pref $((RULE_PREF + 1)) || { log "WARN: ip -6 rule failed; IPv6 TProxy skipped"; down6; return 0; }
  ip -6 route add local ::/0 dev lo table $ROUTE_TABLE || { log "WARN: ip -6 route failed; IPv6 TProxy skipped"; down6; return 0; }

  $IP6T -t mangle -N CONCORD6_TP
  if ! $IP6T -t mangle -A CONCORD6_TP -p tcp -j TPROXY --on-port $TPROXY_PORT --tproxy-mark $D6V/$(printf '0x%x' $((TPROXY_MARK | D6V))); then
    log "WARN: ip6tables TPROXY not supported; IPv6 TProxy skipped"; down6; return 0
  fi
  $IP6T -t mangle -A CONCORD6_TP -p udp -j TPROXY --on-port $TPROXY_PORT --tproxy-mark $D6V/$(printf '0x%x' $((TPROXY_MARK | D6V)))

  $IP6T -t mangle -N CONCORD6_PRE
  for c in $RESERVED6; do $IP6T -t mangle -A CONCORD6_PRE -d $c -j RETURN; done
  # r8-fix9: replies from the core to apps come back on lo carrying the TProxy mark (Android
  # reflects fwmarks). Their destination is one of the phone's own IPv6 addresses, which change
  # (SLAAC privacy addresses, Wi-Fi/mobile switches), so the address list above misses them and
  # TPROXY drops the SYN-ACK. Skip every packet addressed to a local address.
  $IP6T -t mangle -A CONCORD6_PRE -m addrtype --dst-type LOCAL -j RETURN 2>/dev/null || \
    log "WARN: ip6tables addrtype match missing; replies to new local IPv6 addresses may be dropped"
  $IP6T -t mangle -A CONCORD6_PRE -p udp --dport 53 -j RETURN
  $IP6T -t mangle -A CONCORD6_PRE -p tcp --dport 53 -j RETURN
  $IP6T -t mangle -A CONCORD6_PRE -i lo -m mark --mark $M -j CONCORD6_TP
  if [ "$PROXY_HOTSPOT" = 1 ]; then
    for i in $HOTSPOT_IFACES; do $IP6T -t mangle -A CONCORD6_PRE -i "$i" -j CONCORD6_TP; done
  fi
  $IP6T -t mangle -I PREROUTING -j CONCORD6_PRE
  $IP6T -t mangle -N CONCORD6_DIVERT
  $IP6T -t mangle -A CONCORD6_DIVERT -j MARK --set-xmark $D6
  $IP6T -t mangle -A CONCORD6_DIVERT -j ACCEPT
  if $IP6T -t mangle -I PREROUTING -p tcp -m socket --transparent -j CONCORD6_DIVERT 2>/dev/null; then
    $IP6T -t mangle -I PREROUTING -p udp -m socket --transparent -j CONCORD6_DIVERT 2>/dev/null
  fi

  $IP6T -t mangle -N CONCORD6_OUT
  if [ "$GID_OK" = 1 ]; then
    $IP6T -t mangle -A CONCORD6_OUT -m owner --gid-owner $CORE_GID -j MARK --set-xmark 0x20000/0x20000
    $IP6T -t mangle -A CONCORD6_OUT -m owner --gid-owner $CORE_GID -j RETURN
  fi
  $IP6T -t mangle -A CONCORD6_OUT -m mark --mark $RM -j RETURN
  $IP6T -t mangle -A CONCORD6_OUT -m mark --mark $D6 -j RETURN
  # VoLTE/IMS (system/radio) and clatd stay outside the proxy
  $IP6T -t mangle -A CONCORD6_OUT -m owner --uid-owner 1000-1001 -j RETURN
  $IP6T -t mangle -A CONCORD6_OUT -m owner --uid-owner 1029 -j RETURN
  app_filter "$IP6T" mangle CONCORD6_OUT
  $IP6T -t mangle -A CONCORD6_OUT -o lo -j RETURN
  for c in $RESERVED6; do $IP6T -t mangle -A CONCORD6_OUT -d $c -j RETURN; done
  $IP6T -t mangle -A CONCORD6_OUT -p udp --dport 53 -j RETURN
  $IP6T -t mangle -A CONCORD6_OUT -p tcp --dport 53 -j RETURN
  $IP6T -t mangle -A CONCORD6_OUT -p tcp -j MARK --set-xmark $M
  $IP6T -t mangle -A CONCORD6_OUT -p udp -j MARK --set-xmark $M
  $IP6T -t mangle -I OUTPUT -j CONCORD6_OUT
  echo 1 > $DIR/run/v6tproxy
  log "IPv6 TProxy up"

  # Fake IPv6 on uplinks without IPv6 (Wi-Fi), so apps use IPv6 and it reaches the core.
  # Anything leaving with the fake source is rejected at once (fast fallback to IPv4).
  if [ "${IPV6_FAKE:-0}" = 1 ]; then
    FAKE6=${FAKE6:-2001:db8:c0c0::1}
    $IP6T -N CONCORD_V6FAKE
    $IP6T -A CONCORD_V6FAKE -o lo -j RETURN
    $IP6T -A CONCORD_V6FAKE -m mark --mark $M -j RETURN
    $IP6T -A CONCORD_V6FAKE -m mark --mark $D6 -j RETURN
    $IP6T -A CONCORD_V6FAKE -s $FAKE6 -p tcp -j REJECT --reject-with tcp-reset
    $IP6T -A CONCORD_V6FAKE -s $FAKE6 -j REJECT
    $IP6T -I OUTPUT -j CONCORD_V6FAKE
    sh $DIR/scripts/v6fake.sh start < /dev/null > /dev/null 2>&1
    log "fake IPv6 for networks without IPv6: on"
  fi
}

down6() {
  sh $DIR/scripts/v6fake.sh stop < /dev/null > /dev/null 2>&1
  del_chain "$IP6T" filter OUTPUT CONCORD_V6FAKE
  del_chain "$IP6T" mangle PREROUTING CONCORD6_PRE
  del_chain "$IP6T" mangle OUTPUT CONCORD6_OUT
  $IP6T -t mangle -F CONCORD6_TP 2>/dev/null; $IP6T -t mangle -X CONCORD6_TP 2>/dev/null
  while $IP6T -t mangle -D PREROUTING -p tcp -m socket --transparent -j CONCORD6_DIVERT 2>/dev/null; do :; done
  while $IP6T -t mangle -D PREROUTING -p udp -m socket --transparent -j CONCORD6_DIVERT 2>/dev/null; do :; done
  $IP6T -t mangle -F CONCORD6_DIVERT 2>/dev/null; $IP6T -t mangle -X CONCORD6_DIVERT 2>/dev/null
  while ip -6 rule del fwmark $M table $ROUTE_TABLE pref $RULE_PREF 2>/dev/null; do :; done
  while ip -6 rule del fwmark $D6 table $ROUTE_TABLE pref $((RULE_PREF + 1)) 2>/dev/null; do :; done
  ip -6 route flush table $ROUTE_TABLE 2>/dev/null
  rm -f $DIR/run/v6tproxy
}

del_chain() {  # $1 cmd $2 table $3 parent $4 chain
  while $1 -t $2 -D $3 -j $4 2>/dev/null; do :; done
  $1 -t $2 -F $4 2>/dev/null; $1 -t $2 -X $4 2>/dev/null
}

down() {
  del_chain "$IPT" mangle PREROUTING CONCORD_PRE
  $IPT -t mangle -F CONCORD_TP 2>/dev/null; $IPT -t mangle -X CONCORD_TP 2>/dev/null
  del_chain "$IPT" mangle OUTPUT CONCORD_OUT
  del_chain "$IPT" nat OUTPUT CONCORD_DNS_OUT
  del_chain "$IPT" nat PREROUTING CONCORD_DNS_PRE
  del_chain "$IP6T" filter OUTPUT CONCORD_V6
  for i in $(cat $DIR/run/v6fwd 2>/dev/null); do $IP6T -D FORWARD -i "$i" -j REJECT 2>/dev/null; done
  rm -f $DIR/run/v6fwd
  while $IPT -t mangle -D PREROUTING -p tcp -m socket --transparent -j CONCORD_DIVERT 2>/dev/null; do :; done
  while $IPT -t mangle -D PREROUTING -p udp -m socket --transparent -j CONCORD_DIVERT 2>/dev/null; do :; done
  $IPT -t mangle -F CONCORD_DIVERT 2>/dev/null; $IPT -t mangle -X CONCORD_DIVERT 2>/dev/null
  while ip rule del fwmark $M table $ROUTE_TABLE pref $RULE_PREF 2>/dev/null; do :; done
  ip route flush table $ROUTE_TABLE 2>/dev/null
  down6
  log "rules down"
}

case "$1" in
  up) up ;;
  down) down ;;
  *) echo "usage: $0 up|down"; exit 1 ;;
esac

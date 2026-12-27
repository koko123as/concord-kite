#!/system/bin/sh
# Fake IPv6 on networks without IPv6 (IPV6_FAKE=1), the root equivalent of what FlClash's
# VPN interface does: give the active interface an IPv6 address and an IPv6 default route in
# netd's per-interface table, so Android lets apps use IPv6. Every app packet to IPv6 is then
# marked by tproxy.sh (CONCORD6_OUT) and handed to the core; nothing leaves with the fake source
# (tproxy.sh rejects that at once, so direct IPv6 fails fast and falls back to IPv4).
#   sh v6fake.sh start | stop | sync | status
DIR=/data/adb/concord
. $DIR/settings.ini
RUN=$DIR/run
PIDF=$RUN/v6fake.pid
STATE=$RUN/v6fake.ifaces
# Documentation prefix (RFC 3849): never routed on the internet, but inside 2000::/3, so Android
# and Chromium treat the network as having global IPv6 (a ULA source would make browsers skip AAAA).
FAKE6=${FAKE6:-2001:db8:c0c0::1}
INTERVAL=${V6FAKE_INTERVAL:-5}

log() { echo "[$(date '+%F %T')] v6fake: $*" >> $RUN/service.log; }

# interfaces that carry an IPv4 default route in their own netd table (the usable uplinks)
uplinks() {
  ip -o -4 addr 2>/dev/null | awk '{print $2}' | sort -u | while read -r i; do
    case "$i" in lo|dummy*|tun*|ap*|swlan*|rndis*|ncm*|bt-pan|v4-*|clat*) continue ;; esac
    ip -4 route show table "$i" 2>/dev/null | grep -q '^default' && echo "$i"
  done
}

has_real_v6() {   # global IPv6 on $1 that is not ours
  ip -6 addr show dev "$1" scope global 2>/dev/null | awk '/inet6 /{sub(/\/.*/, "", $2); print $2}' \
    | grep -v -x "$FAKE6" | grep -q .
}

# The system switches IPv6 off on an uplink (disable_ipv6=1) when it finds the network's IPv6
# unusable. We switch it back on for the fake address only: accept_ra=0 first, so the router's
# (possibly broken) SLAAC addresses, default route and RDNSS DNS servers are NOT picked up.
# Both values are restored on stop.
enable_v6() {
  d=/proc/sys/net/ipv6/conf/$1/disable_ipv6
  r=/proc/sys/net/ipv6/conf/$1/accept_ra
  f="$RUN/v6fake.en.$1"
  if [ -f "$f" ] && [ "$(cat $r 2>/dev/null)" != 0 ]; then
    # turned on by an older version (fix6/7) with accept_ra on: recycle without the router's IPv6
    echo 1 > $d 2>/dev/null
  fi
  [ "$(cat $d 2>/dev/null)" = 1 ] || return 0
  [ -s "$f" ] || echo "$(cat $r 2>/dev/null)" > "$f"
  echo 0 > $r 2>/dev/null
  echo 0 > $d 2>/dev/null || return 0
  log "IPv6 switched on for $1 for the fake address only (router IPv6 ignored)"
}

add_if() {
  d=/proc/sys/net/ipv6/conf/$1/disable_ipv6
  if ! ip -6 addr show dev "$1" 2>/dev/null | grep -q " $FAKE6/"; then
    err=$(ip -6 addr add "$FAKE6/128" dev "$1" nodad 2>&1) || \
      err=$(ip -6 addr add "$FAKE6/128" dev "$1" 2>&1) || {
        [ "$(cat "$RUN/v6fake.lastwarn" 2>/dev/null)" = "$1 $err" ] || log "WARN: cannot add address on $1: $err (disable_ipv6=$(cat $d 2>/dev/null))"
        echo "$1 $err" > "$RUN/v6fake.lastwarn"; return 1; }
  fi
  rm -f "$RUN/v6fake.lastwarn"
  ip -6 route show table "$1" 2>/dev/null | grep -q "^default.* src $FAKE6" || \
    ip -6 route replace default dev "$1" table "$1" src "$FAKE6" metric 4096 2>/dev/null || {
      log "WARN: cannot add IPv6 default route in table $1"; ip -6 addr del "$FAKE6/128" dev "$1" 2>/dev/null; return 1; }
  return 0
}

del_if() {
  ip -6 route del default dev "$1" table "$1" src "$FAKE6" 2>/dev/null
  while ip -6 route del default dev "$1" table "$1" metric 4096 2>/dev/null; do :; done
  ip -6 addr del "$FAKE6/128" dev "$1" 2>/dev/null
}

restore_v6() {
  f="$RUN/v6fake.en.$1"
  echo 1 > /proc/sys/net/ipv6/conf/$1/disable_ipv6 2>/dev/null
  ra=$(cat "$f" 2>/dev/null)
  case "$ra" in [0-9]*) echo "$ra" > /proc/sys/net/ipv6/conf/$1/accept_ra 2>/dev/null ;; esac
  rm -f "$f"
}

sync_once() {
  want=
  for i in $(uplinks); do
    enable_v6 "$i"
    has_real_v6 "$i" && continue
    add_if "$i" && want="$want $i"
  done
  # clean interfaces we touched before that are gone, lost their uplink, or now have real IPv6
  for i in $(cat "$STATE" 2>/dev/null); do
    case " $want " in *" $i "*) ;; *) del_if "$i" ;; esac
  done
  new=$(echo $want)
  old=$(echo $(cat "$STATE" 2>/dev/null))
  [ "$new" != "$old" ] && log "fake IPv6 on: ${new:-none}"
  echo "$new" > "$STATE"
}

clean_all() {
  for i in $(cat "$STATE" 2>/dev/null); do del_if "$i"; done
  # also any interface still holding the address (state file lost)
  ip -o -6 addr 2>/dev/null | awk -v a="$FAKE6/128" '$4 == a {print $2}' | sort -u | while read -r i; do del_if "$i"; done
  for f in "$RUN"/v6fake.en.*; do [ -f "$f" ] && restore_v6 "${f##*/v6fake.en.}"; done
  rm -f "$STATE" "$RUN/v6fake.lastwarn"
}

running() { [ -f "$PIDF" ] && kill -0 "$(cat "$PIDF")" 2>/dev/null; }

case "$1" in
  start)
    running && exit 0
    sync_once
    (
      trap 'clean_all; rm -f "$PIDF"; exit 0' TERM INT
      while :; do sleep "$INTERVAL"; sync_once; done
    ) < /dev/null > /dev/null 2>&1 &
    echo $! > "$PIDF"
    log "watcher started (pid $(cat "$PIDF"), every ${INTERVAL}s)"
    ;;
  stop)
    if running; then kill "$(cat "$PIDF")" 2>/dev/null; sleep 0.3; fi
    rm -f "$PIDF"
    clean_all
    ;;
  sync) sync_once ;;
  status)
    if running; then echo "running pid $(cat "$PIDF"), fake IPv6 on: $(cat "$STATE" 2>/dev/null)"; else echo stopped; fi
    ;;
  *) echo "usage: $0 start|stop|sync|status"; exit 1 ;;
esac

#!/system/bin/sh
# ebpf-diag.sh: status and diag output
# Part of ebpf.sh (split in r8-fix30, functions moved unchanged); sourced by ebpf.sh, which defines
# the paths, settings and helpers it uses. Not run on its own.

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

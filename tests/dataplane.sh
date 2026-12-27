#!/bin/sh
# Script-level tests for the data plane switch (dataplane.sh + ebpf.sh). No device and no root:
# iptables, ip, pidof, tproxy.sh and bin/kited are stubs that record what they were asked to do.
# shellcheck disable=SC2015 # "cond && ok || bad": ok always succeeds
# Run from the repository root:  sh tests/dataplane.sh   (also under mksh / busybox sh)
set -u
REPO=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d "${TMPDIR:-/tmp}/dp-test.XXXXXX")
trap 'pkill -f "$T/" 2>/dev/null; rm -rf "$T"' EXIT
PASS=0; FAIL=0
ok() { PASS=$((PASS + 1)); echo "ok   $*"; }
bad() { FAIL=$((FAIL + 1)); echo "FAIL $*"; }
has() { grep -q -- "$2" "$1" 2>/dev/null; }
check_has() { if has "$1" "$2"; then ok "$3"; else bad "$3 (no '$2' in $(basename "$1"))"; sed 's/^/     | /' "$1" 2>/dev/null | tail -n 15; fi; }
check_not() { if has "$1" "$2"; then bad "$3 ('$2' found in $(basename "$1"))"; else ok "$3"; fi; }

# ---------------------------------------------------------------- fixture
setup() {
  D=${T:?}/data; rm -rf "$D" "${T:?}/bin" "$T/calls"; mkdir -p "$D/scripts" "$D/bin" "$D/run" "$T/bin" "$T/modules"
  : > "$T/calls"
  cp "$REPO/files/scripts/lib.sh" "$REPO/files/scripts/dataplane.sh" "$REPO/files/scripts/ebpf.sh" "$D/scripts/"
  cp "$REPO/files/settings.ini" "$D/settings.ini"
  echo 1 > "$D/run/gid_ok"
  cat > "$D/scripts/tproxy.sh" <<EOF
#!/bin/sh
echo "tproxy \$1" >> "$T/calls"
EOF
  # kited stub: probe -> \$KITED_PROBE_RC, up -> ready (or \$KITED_UP_RC), down -> stop "up"
  cat > "$D/bin/kited" <<EOF
#!/bin/sh
echo "kited \$*" >> "$T/calls"
case "\$1" in
  probe)
    rc=\${KITED_PROBE_RC:-0}
    if [ "\$rc" = 0 ]; then echo '{"checks":[{"critical":true,"detail":"3 tc programs loaded","name":"bpf_load","ok":true}],"ok":true,"version":"0.1.0"}'
    else echo '{"checks":[{"critical":true,"detail":"verifier rejected kited_lo_ingress: unknown func bpf_sk_assign","name":"bpf_load","ok":false},{"critical":true,"detail":"no other ip rule matches","name":"steer_mark_unused","ok":true}],"ok":false,"version":"0.1.0"}'; fi
    exit \$rc ;;
  up)
    if [ "\${KITED_UP_RC:-0}" != 0 ]; then
      echo "{\"code\":\$KITED_UP_RC,\"event\":\"error\",\"message\":\"tc priority 1 on ifindex 1 ingress is already used by another filter (bpf sb_tc)\"}"
      exit \$KITED_UP_RC
    fi
    echo \$\$ > "$T/kited.up.pid"
    trap 'exit 0' TERM
    echo '{"event":"ready","ifaces":["wlan0"],"pid":'\$\$'}'
    while :; do sleep 1; done ;;
  down)
    p=\$(cat "$T/kited.up.pid" 2>/dev/null); [ -n "\$p" ] && kill "\$p" 2>/dev/null; rm -f "$T/kited.up.pid"
    echo '{"down":true}' ;;
  status) echo "kited status stub" ;;
esac
EOF
  chmod 755 "$D/bin/kited" "$D/scripts/tproxy.sh"
  for c in iptables ip6tables; do
    cat > "$T/bin/$c" <<EOF
#!/bin/sh
echo "$c \$*" >> "$T/calls"
case " \$* " in
  *" -S "*) cat "$T/$c.S" 2>/dev/null ;;
  *" -D "*) exit 1 ;;   # nothing to delete (callers loop "while -D")
esac
exit 0
EOF
  done
  cat > "$T/bin/ip" <<EOF
#!/bin/sh
case "\$*" in
  "-4 rule show") cat "$T/ip4.rules" 2>/dev/null ;;
  "-6 rule show") cat "$T/ip6.rules" 2>/dev/null ;;
  *"route show table"*) t=\$(echo "\$*" | awk '{print \$NF}'); cat "$T/route.\$t" 2>/dev/null ;;
esac
exit 0
EOF
  cat > "$T/bin/pidof" <<EOF
#!/bin/sh
for n in \$PIDOF_RUNNING; do [ "\$n" = "\$1" ] && { echo 4242; exit 0; }; done
exit 1
EOF
  chmod 755 "$T/bin/"*
  export PATH="$T/bin:$PATH" DIR="$D" MODULES_DIR="$T/modules" PIDOF_RUNNING="" KITED_PIN_DIR="$T/pin"
  unset KITED_PROBE_RC KITED_UP_RC
}
set_ini() { sed -i "s|^$1=.*|$1=$2|" "$D/settings.ini"; grep -q "^$1=" "$D/settings.ini" || echo "$1=$2" >> "$D/settings.ini"; }
dp() { sh "$D/scripts/dataplane.sh" "$@" > "$T/out" 2>&1; }

# ---------------------------------------------------------------- static checks
sh -n "$REPO/files/scripts/ebpf.sh" && sh -n "$REPO/files/scripts/dataplane.sh" && ok "syntax" || bad "syntax"
r1=$(sed -n 's/^RESERVED4="\(.*\)"$/\1/p' "$REPO/files/scripts/tproxy.sh" | head -n 1)
r2=$(sed -n 's/^RESERVED4="\(.*\)"$/\1/p' "$REPO/files/scripts/ebpf.sh" | head -n 1)
[ -n "$r1" ] && [ "$r1" = "$r2" ] && ok "RESERVED4 is the same in tproxy.sh and ebpf.sh" || bad "RESERVED4 differs"
(
  . "$REPO/files/settings.ini"
  used=$(( TPROXY_MARK | ROUTING_MARK | 0x20000 | 0x4000000 | 0x8000000 | 0x1fffff ))
  [ $(( EBPF_STEER_MARK & used )) -eq 0 ] && [ "$DATAPLANE" = iptables ] && [ "$TPROXY_PORT" = 7893 ]
) && ok "settings.ini: default iptables, steer mark free of every other mark bit" || bad "settings.ini marks"
grep -q 'tproxy\.sh"* \(up\|down\)' "$REPO/files/scripts/concord.sh" "$REPO/files/scripts/watchdog.sh" "$REPO/files/www/cgi-bin/api" \
  && bad "concord.sh / watchdog.sh / api still call tproxy.sh directly" || ok "start/stop/watchdog/panel go through dataplane.sh"
grep -q 'files/bin/kited' "$REPO/.github/workflows/release.yml" && ok "release workflow packs bin/kited" || bad "release workflow does not pack kited"
grep -q 'steer_mark: 0x1000_0000' "$REPO/native/kited/src/main.rs" && ok "kited default steer mark is 0x10000000" || bad "kited default steer mark"
grep -q 'del_clsact' "$REPO/native/kited/src/"*.rs && bad "kited still deletes a clsact qdisc" || ok "kited never deletes a clsact qdisc"

# ---------------------------------------------------------------- iptables (default)
setup
dp up
check_has "$T/calls" "tproxy down" "iptables: old data planes taken down first"
check_has "$T/calls" "kited down" "iptables: eBPF data plane taken down first (mutual exclusion)"
check_has "$T/calls" "tproxy up" "iptables: tproxy.sh up"
check_not "$T/calls" "kited up" "iptables: kited not started"
[ "$(cat "$D/run/dataplane")" = iptables ] && ok "iptables: run/dataplane = iptables" || bad "run/dataplane"

# ---------------------------------------------------------------- ebpf happy path
setup; set_ini DATAPLANE ebpf; set_ini DNS_HIJACK 1; set_ini BLOCK_IPV6 1; set_ini PROXY_HOTSPOT 1; set_ini APP_MODE proxy
if dp up; then ok "ebpf: up succeeds"; else bad "ebpf: up failed: $(cat "$T/out")"; fi
check_has "$T/calls" "tproxy down" "ebpf: iptables data plane taken down first"
check_not "$T/calls" "tproxy up" "ebpf: iptables data plane not started"
check_has "$T/calls" "kited probe --json" "ebpf: kited probe before up"
check_has "$T/calls" "kited up --json" "ebpf: kited up"
check_has "$T/calls" "--steer-mark 0x10000000" "ebpf: steer mark from settings"
check_has "$T/calls" "--mark 0x2000000 " "ebpf: core exempt mark = ROUTING_MARK"
check_has "$T/calls" "--port 7893 " "ebpf: tproxy port from settings"
check_has "$T/calls" "--table 2026 --rule-pref 7990 --tc-prio 1" "ebpf: table / pref / tc prio from settings"
check_has "$T/calls" "--no-default-bypass --bypass-cidr 0.0.0.0/8,.*,223.5.5.5,119.29.29.29,1.12.12.12" "ebpf: bypass = RESERVED4 + DNS_UPSTREAMS"
check_has "$T/calls" "iptables -w 64 -t mangle -A CONCORD_EB_OUT -m owner --gid-owner 3005 -j MARK --set-xmark 0x2020000/0x2020000" "ebpf: core gid gets the core mark (second guard)"
check_has "$T/calls" "CONCORD_EB_DNS -p udp --dport 53 -j REDIRECT --to-ports 1153" "ebpf: DNS_HIJACK=1 -> nat 53 to DNS_PORT"
check_has "$T/calls" "ip6tables -w 64 -A CONCORD_EB_V6 -p tcp -j REJECT --reject-with tcp-reset" "ebpf: BLOCK_IPV6 fail-fast"
check_not "$T/calls" "TPROXY" "ebpf: no TPROXY rules"
[ "$(cat "$D/run/dataplane")" = ebpf ] && ok "ebpf: run/dataplane = ebpf" || bad "ebpf: run/dataplane"
check_has "$D/run/ebpf.ignored" "热点" "ebpf: hotspot reported as not applied"
check_has "$D/run/ebpf.ignored" "所有应用都走代理" "ebpf: per-app (proxy list) reported as not applied"
check_has "$D/run/service.log" "WARN: 代理热点" "ebpf: ignored settings logged"
sup=$(cat "$D/run/ebpf.pid" 2>/dev/null)
[ -n "$sup" ] && [ -d "/proc/$sup" ] && ok "ebpf: supervisor running" || bad "ebpf: supervisor not running"
: > "$T/calls"
dp down
check_has "$T/calls" "kited down --run-dir" "ebpf down: kited down"
check_has "$T/calls" "iptables -w 64 -t mangle -X CONCORD_EB_OUT" "ebpf down: helper chain removed"
check_has "$T/calls" "ip6tables -w 64 -t filter -X CONCORD_EB_V6" "ebpf down: IPv6 chain removed"
sleep 0.3
[ -n "$sup" ] && [ ! -d "/proc/$sup" ] && ok "ebpf down: supervisor gone" || bad "ebpf down: supervisor still running"
[ ! -f "$T/kited.up.pid" ] && ok "ebpf down: kited up process stopped" || bad "ebpf down: kited still up"
[ ! -f "$D/run/dataplane" ] && ok "ebpf down: run/dataplane cleared" || bad "ebpf down: run/dataplane left"

# switching back: ebpf -> iptables takes kited down before tproxy up
setup; set_ini DATAPLANE ebpf; dp up; : > "$T/calls"; set_ini DATAPLANE iptables; dp up
awk '/kited down/{k=NR} /tproxy up/{t=NR} END{exit !(k && t && k < t)}' "$T/calls" \
  && ok "switch ebpf -> iptables: kited down before tproxy up" || bad "switch order: $(tr '\n' '|' < "$T/calls")"
dp down

# ---------------------------------------------------------------- IPv6 in eBPF mode
# IPV6_TPROXY=1 cannot be honoured by kited (IPv4 only): IPv6 must fail fast, never go direct
setup; set_ini DATAPLANE ebpf; set_ini BLOCK_IPV6 0; set_ini IPV6_TPROXY 1
dp up
check_has "$T/calls" "ip6tables -w 64 -A CONCORD_EB_V6 -p tcp -j REJECT --reject-with tcp-reset" "ebpf: IPV6_TPROXY=1 + BLOCK_IPV6=0 still fails IPv6 fast"
check_has "$D/run/service.log" "IPV6_TPROXY=1 with BLOCK_IPV6=0" "ebpf: forced IPv6 fail-fast logged"
check_has "$D/run/ebpf.ignored" "不会直连" "ebpf: IPv6 TProxy reported as not applied (no direct IPv6)"
dp down
setup; set_ini DATAPLANE ebpf; set_ini BLOCK_IPV6 0; set_ini IPV6_TPROXY 0
dp up
check_not "$T/calls" "CONCORD_EB_V6 -p tcp -j REJECT" "ebpf: BLOCK_IPV6=0 + IPV6_TPROXY=0 leaves IPv6 alone (as in iptables mode)"
dp down

# diag: one paste with the network view
setup; set_ini DATAPLANE ebpf
sh "$D/scripts/ebpf.sh" diag > "$T/out" 2>&1
check_has "$T/out" "== ip -4 rule" "ebpf diag: ip rules"
check_has "$T/out" "== IPv4 default routes" "ebpf diag: default routes"
check_has "$T/out" "== settings" "ebpf diag: settings"
check_has "$T/out" "kited status stub" "ebpf diag: kited status"

# ---------------------------------------------------------------- refusals (never fall back)
setup; set_ini DATAPLANE ebpf; export KITED_PROBE_RC=4
if dp up; then bad "probe fail: up should fail"; else ok "probe fail: up refused"; fi
check_not "$T/calls" "tproxy up" "probe fail: no fallback to iptables"
check_not "$T/calls" "kited up" "probe fail: kited not started"
check_has "$D/run/last_error" "内核或设备不支持" "probe fail: reason in last_error"
check_has "$D/run/last_error" "bpf_sk_assign" "probe fail: kited's failed check in last_error"
check_not "$D/run/last_error" "steer_mark_unused" "probe fail: passed checks not listed as reasons"
check_has "$D/run/service.log" "eBPF data plane refused" "probe fail: logged"
[ -n "${SHOW:-}" ] && cat "$D/run/last_error"

setup; set_ini DATAPLANE ebpf; export KITED_UP_RC=8
if dp up; then bad "kited conflict: up should fail"; else ok "kited conflict (exit 8): up refused"; fi
check_has "$D/run/last_error" "资源冲突" "kited conflict: reason in last_error"
[ -n "${SHOW:-}" ] && cat "$D/run/last_error"
check_has "$D/run/last_error" "already used by another filter" "kited conflict: kited's message in last_error"
check_not "$T/calls" "tproxy up" "kited conflict: no fallback to iptables"
check_has "$T/calls" "iptables -w 64 -t mangle -X CONCORD_EB_OUT" "kited conflict: helper rules removed again"
unset KITED_UP_RC

setup; set_ini DATAPLANE ebpf; mkdir -p "$T/modules/netproxy"; export PIDOF_RUNNING="netproxyd"
if dp up; then bad "NetProxy running: up should fail"; else ok "NetProxy running: up refused"; fi
check_has "$D/run/last_error" "netproxy" "NetProxy running: named in last_error"
[ -n "${SHOW:-}" ] && cat "$D/run/last_error"
touch "$T/modules/netproxy/disable"
if dp check ebpf > "$T/out" 2>&1; then ok "NetProxy disabled: no conflict"; else bad "NetProxy disabled: $(cat "$T/out")"; fi
rm -rf "$T/modules/netproxy"; mkdir -p "$T/modules/box_for_root"; export PIDOF_RUNNING="mihomo"
if dp check ebpf > "$T/out" 2>&1; then bad "box_for_root + mihomo should conflict"; else ok "box_for_root running: refused"; fi
export PIDOF_RUNNING=""
if dp check ebpf > "$T/out" 2>&1; then ok "box_for_root installed but not running: no conflict"; else bad "box idle: $(cat "$T/out")"; fi

setup; set_ini DATAPLANE ebpf
echo "-A BOX_EXTERNAL -p tcp -j TPROXY --on-port 9898 --on-ip 0.0.0.0 --tproxy-mark 0x10000000/0xffffffff" > "$T/iptables.S"
if dp check ebpf > "$T/out" 2>&1; then bad "foreign TPROXY rule should conflict"; else ok "foreign TPROXY rule: refused"; fi
echo "-A CONCORD_TP -p tcp -j TPROXY --on-port 7893 --tproxy-mark 0x1000000/0x1000000" > "$T/iptables.S"
if dp check ebpf > "$T/out" 2>&1; then ok "own TPROXY rule (switch from iptables): no conflict"; else bad "own TPROXY rule: $(cat "$T/out")"; fi

setup; set_ini DATAPLANE ebpf
printf '8000:\tfrom all fwmark 0x1000000/0x1000000 lookup 2024\n9000:\tfrom all fwmark 0x10063/0x1ffff iif lo lookup wlan0\n' > "$T/ip4.rules"
echo "local default dev lo scope host" > "$T/route.2024"
echo "default via 192.168.1.1 dev wlan0" > "$T/route.wlan0"
if dp check ebpf > "$T/out" 2>&1; then ok "own ip rule + Android rules: no conflict"; else bad "own ip rule: $(cat "$T/out")"; fi
printf '9999:\tfrom all fwmark 0x10000000/0x10000000 lookup 100\n' >> "$T/ip4.rules"
echo "local default dev lo scope host" > "$T/route.100"
if dp check ebpf > "$T/out" 2>&1; then bad "foreign TProxy routing should conflict"; else ok "foreign TProxy routing (fwmark -> local default dev lo): refused"; fi
check_has "$T/out" "lookup 100" "foreign TProxy routing: rule shown"

setup; set_ini DATAPLANE ebpf; set_ini EBPF_STEER_MARK 0x4000000
if dp check ebpf > "$T/out" 2>&1; then bad "overlapping steer mark should be refused"; else ok "steer mark overlapping 0x4000000: refused"; fi

setup; set_ini DATAPLANE ebpf; rm -f "$D/bin/kited"
if dp up; then bad "missing kited: up should fail"; else ok "missing kited: up refused"; fi
check_has "$D/run/last_error" "没有 kited" "missing kited: reason in last_error"
check_not "$T/calls" "tproxy up" "missing kited: no fallback to iptables"

echo
echo "passed $PASS, failed $FAIL"
[ "$FAIL" -eq 0 ]

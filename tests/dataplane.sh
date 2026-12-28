#!/bin/sh
# Script-level tests for the data plane (ebpf.sh, the only one since r8-fix29) and the panel API's
# settings. No device and no root: iptables, ip, pidof and bin/kited are stubs that record what
# they were asked to do.
# shellcheck disable=SC2015 # "cond && ok || bad": ok always succeeds
# Run from the repository root:  sh tests/dataplane.sh   (also under mksh / busybox sh)
set -u
REPO=$(cd "$(dirname "$0")/.." && pwd)
CONCORDD_BIN=${CONCORDD:-$REPO/native/concordd/target/release/concordd}
[ -x "$CONCORDD_BIN" ] || { echo "concordd binary not found ($CONCORDD_BIN)"; exit 1; }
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
  D=${T:?}/data; rm -rf "$D" "${T:?}/bin" "$T/calls" "$T/kited.starts" "$T/kited.up.pid"; mkdir -p "$D/scripts" "$D/bin" "$D/run" "$T/bin" "$T/modules"
  : > "$T/calls"
  cp "$REPO/files/scripts/lib.sh" "$REPO/files/scripts/apps.sh" "$REPO/files/scripts/ebpf.sh" "$REPO/files/scripts/ebpf-rules.sh" "$REPO/files/scripts/ebpf-sup.sh" "$REPO/files/scripts/ebpf-diag.sh" "$REPO/files/scripts/settings.def" "$D/scripts/"
  # ebpf.sh reads the reserved ranges through bin/concordd settings list
  ln -s "$CONCORDD_BIN" "$D/bin/concordd"
  # two apps; com.b is also installed for user 10 (work profile / app clone)
  printf 'com.a 10123 0 /data/user/0/com.a default 3003\ncom.b 10200 0 /data/user/0/com.b default 3003\n' > "$T/packages.list"
  mkdir -p "$T/user/0" "$T/user/10/com.b"
  cp "$REPO/files/settings.ini" "$D/settings.ini"
  echo 1 > "$D/run/gid_ok"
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
    echo "kited-env TZ=\${TZ:-unset}" >> "$T/calls"
    if [ "\${KITED_UP_RC:-0}" != 0 ]; then
      echo "{\"code\":\$KITED_UP_RC,\"event\":\"error\",\"message\":\"tc priority 1 on ifindex 1 ingress is already used by another filter (bpf sb_tc)\"}"
      exit \$KITED_UP_RC
    fi
    echo \$\$ > "$T/kited.up.pid"
    trap 'exit 0' TERM
    n=\$(cat "$T/kited.starts" 2>/dev/null || echo 0); n=\$((n + 1)); echo \$n > "$T/kited.starts"
    echo '{"event":"ready","ifaces":["wlan0"],"missing":[],"pid":'\$\$'}'
    # first start only: extra events, then optionally exit with KITED_EXIT_AFTER
    if [ "\$n" = 1 ]; then
      [ -f "$T/kited.events.in" ] && cat "$T/kited.events.in"
      if [ -n "\${KITED_EXIT_AFTER:-}" ]; then sleep 0.3; exit "\$KITED_EXIT_AFTER"; fi
    fi
    while :; do sleep 1; done ;;
  down)
    echo "kited-down-env TZ=\${TZ:-unset}" >> "$T/calls"
    p=\$(cat "$T/kited.up.pid" 2>/dev/null); [ -n "\$p" ] && kill "\$p" 2>/dev/null; rm -f "$T/kited.up.pid"
    echo '{"down":true}' ;;
  status) echo "kited status stub" ;;
esac
EOF
  chmod 755 "$D/bin/kited"
  mkdir -p "$T/chains"
  for c in iptables ip6tables; do
    cat > "$T/bin/$c" <<EOF
#!/bin/sh
echo "$c \$*" >> "$T/calls"
# chains created/deleted, so "-S CHAIN" answers whether one exists
prev=; for a in "\$@"; do
  case "\$prev" in
    -N) touch "$T/chains/$c.\$a" ;;
    -X) rm -f "$T/chains/$c.\$a" ;;
    -S) [ -f "$T/chains/$c.\$a" ] && exit 0 || exit 1 ;;
  esac
  prev=\$a
done
case " \$* " in
  *" -S ") cat "$T/$c.S" 2>/dev/null ;;
  *" -D "*) exit 1 ;;   # nothing to delete (callers loop "while -D")
esac
exit 0
EOF
  done
  cat > "$T/bin/ip" <<EOF
#!/bin/sh
echo "ip \$*" >> "$T/calls"
case "\$*" in
  "-4 rule show") cat "$T/ip4.rules" 2>/dev/null ;;
  "-6 rule show") cat "$T/ip6.rules" 2>/dev/null ;;
  *"rule del"*) exit 1 ;;   # nothing to delete (callers loop "while ip rule del")
  *"route del"*) exit 1 ;;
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
  rm -f "$T/chains/"*
  export PATH="$T/bin:$PATH" DIR="$D" MODULES_DIR="$T/modules" PIDOF_RUNNING="" KITED_PIN_DIR="$T/pin" \
    PKG_LIST="$T/packages.list" USER_DIR="$T/user"
  unset KITED_PROBE_RC KITED_UP_RC KITED_EXIT_AFTER
}
# wait up to $2 tenths of a second for $1 to contain $3
wait_for() { _i=0; while [ $_i -lt "$2" ]; do grep -q -- "$3" "$1" 2>/dev/null && return 0; sleep 0.1; _i=$((_i + 1)); done; return 1; }
set_ini() { sed -i "s|^$1=.*|$1=$2|" "$D/settings.ini"; grep -q "^$1=" "$D/settings.ini" || echo "$1=$2" >> "$D/settings.ini"; }
dp() { sh "$D/scripts/ebpf.sh" "$@" > "$T/out" 2>&1; }

# ---------------------------------------------------------------- static checks
for f in ebpf.sh ebpf-rules.sh ebpf-sup.sh ebpf-diag.sh; do sh -n "$REPO/files/scripts/$f" && ok "syntax $f" || bad "syntax $f"; done
for f in tproxy.sh dataplane.sh v6fake.sh; do
  [ -e "$REPO/files/scripts/$f" ] && bad "scripts/$f still shipped" || ok "scripts/$f removed (eBPF only)"
done
grep -l 'dataplane\.sh\|tproxy\.sh\|v6fake\.sh' "$REPO/files/scripts/"*.sh "$REPO/native/concordd/src/"*.rs "$REPO"/*.sh 2>/dev/null \
  | grep -v '/ebpf.sh$\|/ebpf-rules.sh$\|/customize.sh$' > "$T/refs"
[ -s "$T/refs" ] && bad "scripts still call the removed scripts: $(tr '\n' ' ' < "$T/refs")" || ok "nothing calls tproxy.sh / dataplane.sh / v6fake.sh (only the upgrade clean-up names them)"
grep -q 'sh $DIR/scripts/ebpf.sh up' "$REPO/files/scripts/concord.sh" && grep -q '"ebpf.sh", &\["up"\]' "$REPO/native/concordd/src/supervisor.rs" \
  && grep -q '"ebpf.sh", &\["up"\]' "$REPO/native/concordd/src/api.rs" && ok "start / supervisor / panel bring up ebpf.sh" || bad "ebpf.sh not called"
grep -q '^DATAPLANE' "$REPO/files/settings.ini" && bad "settings.ini still has DATAPLANE" || ok "settings.ini: no DATAPLANE key"
grep -q 'DATAPLANE=iptables' "$REPO/customize.sh" && bad "customize.sh still adds DATAPLANE=iptables" || ok "customize.sh no longer adds DATAPLANE"
(
  . "$REPO/files/settings.ini"
  used=$(( TPROXY_MARK | ROUTING_MARK | 0x20000 | 0x4000000 | 0x8000000 | 0x1fffff ))
  [ $(( EBPF_STEER_MARK & used )) -eq 0 ] && [ "$TPROXY_PORT" = 7893 ] && [ "$EBPF_ROUTE_TABLE" = 2026 ] && [ "$EBPF_RULE_PREF" = 7990 ]
) && ok "settings.ini: steer mark free of every other mark bit, port/table/pref" || bad "settings.ini marks"
grep -q 'files/bin/kited' "$REPO/.github/workflows/release.yml" && ok "release workflow packs bin/kited" || bad "release workflow does not pack kited"
grep -q 'steer_mark: 0x1000_0000' "$REPO/native/kited/src/"*.rs && ok "kited default steer mark is 0x10000000" || bad "kited default steer mark"
grep -q 'del_clsact' "$REPO/native/kited/src/"*.rs && bad "kited still deletes a clsact qdisc" || ok "kited never deletes a clsact qdisc"
grep -q 'FAKE6_IFNAME: &str = "concord6"' "$REPO/native/kited/src/"*.rs && ok "kited manages the concord6 dummy link" || bad "kited concord6"
# kited writes no IPv6 sysctl of a real interface (only conf/<FAKE6_IFNAME>)
grep -n 'net/ipv6/conf' "$REPO/native/kited/src/"*.rs | grep -v 'FAKE6_IFNAME' > "$T/conf"
[ -s "$T/conf" ] && bad "kited names other IPv6 sysctls: $(cat "$T/conf")" || ok "kited touches IPv6 sysctls of its own concord6 only"
grep -q 'setting(&ini, "IPV6_TPROXY", "0") == "1"' "$REPO/native/concordd/src/gen.rs" \
  && ok "gen: IPV6_TPROXY makes the core speak IPv6" || bad "gen IPv6"
grep -q 'scripts/apps.sh"' "$REPO/files/scripts/ebpf.sh" && ok "ebpf.sh uses apps.sh (pkg_uids / app_filter)" || bad "apps.sh not used"

# ---------------------------------------------------------------- upgrade: DATAPLANE=iptables kept
setup; set_ini DATAPLANE iptables
if dp up; then ok "DATAPLANE=iptables (kept from an old settings.ini): eBPF comes up anyway"; else bad "DATAPLANE=iptables: up failed: $(cat "$T/out")"; fi
check_has "$T/calls" "kited up --json" "DATAPLANE=iptables: kited started"
check_not "$T/calls" "TPROXY" "DATAPLANE=iptables: no TPROXY rules"
[ "$(cat "$D/run/dataplane" 2>/dev/null)" = ebpf ] && ok "run/dataplane = ebpf" || bad "run/dataplane: $(cat "$D/run/dataplane" 2>/dev/null)"
check_not "$T/calls" "CONCORD_DIVERT" "no legacy clean-up without the upgrade marker"
dp down

# upgrade marker: the old data plane's leftovers and the old v6fake watcher, once
setup
mkdir -p "$T/old"
printf '#!/bin/sh\ntrap "echo trap-ran > %s/v6fake.trap; exit 0" TERM\nwhile :; do sleep 1; done\n' "$T" > "$T/old/v6fake.sh"
sh "$T/old/v6fake.sh" start < /dev/null > /dev/null 2>&1 &
wpid=$!; echo "$wpid" > "$D/run/v6fake.pid"; echo wlan0 > "$D/run/v6fake.ifaces"; echo 0 > "$D/run/v6fake.en.wlan9"
date +%s > "$D/run/legacy_iptables.pending"
sleep 0.2
dp up
check_has "$T/calls" "iptables -w 64 -t mangle -X CONCORD_PRE" "upgrade: old mangle PREROUTING chain removed"
check_has "$T/calls" "iptables -w 64 -t mangle -X CONCORD_DIVERT" "upgrade: old DIVERT chain removed"
check_has "$T/calls" "iptables -w 64 -t nat -X CONCORD_DNS_OUT" "upgrade: old DNS chain removed"
check_has "$T/calls" "ip6tables -w 64 -t filter -X CONCORD_V6FAKE" "upgrade: old fake IPv6 chain removed"
check_has "$T/calls" "ip6tables -w 64 -t mangle -X CONCORD6_OUT" "upgrade: old IPv6 TProxy chain removed"
check_has "$T/calls" "ip rule del fwmark 0x1000000/0x1000000 table 2024 pref 8000" "upgrade: old ip rule (table 2024 pref 8000) removed"
check_has "$T/calls" "ip route flush table 2024" "upgrade: old local route table flushed"
check_has "$T/calls" "ip -6 addr del 2001:db8:c0c0::1/128 dev wlan0" "upgrade: old fake address on a real interface removed"
sleep 0.3
if [ -d "/proc/$wpid" ] && grep -q 'v6fake' "/proc/$wpid/cmdline" 2>/dev/null; then bad "upgrade: old v6fake watcher still running"; else ok "upgrade: old v6fake watcher killed"; fi
[ ! -f "$T/v6fake.trap" ] && ok "upgrade: old watcher killed with SIGKILL (its TERM clean-up cannot race the new fake IPv6)" || bad "upgrade: old watcher's TERM trap ran"
[ ! -f "$D/run/legacy_iptables.pending" ] && [ ! -f "$D/run/v6fake.pid" ] && [ ! -f "$D/run/v6fake.en.wlan9" ] && ok "upgrade: clean-up runs once (marker and old state removed)" || bad "upgrade: marker/old state left"
check_has "$D/run/service.log" "leftovers of the removed iptables data plane" "upgrade: clean-up logged"
: > "$T/calls"; dp down
check_not "$T/calls" "CONCORD_DIVERT" "upgrade: second down does not repeat the clean-up"
kill -9 "$wpid" 2>/dev/null

# ---------------------------------------------------------------- ebpf happy path
setup; set_ini DNS_HIJACK 1; set_ini BLOCK_IPV6 1; set_ini PROXY_HOTSPOT 1; set_ini APP_MODE proxy
if dp up; then ok "ebpf: up succeeds"; else bad "ebpf: up failed: $(cat "$T/out")"; fi
check_has "$T/calls" "kited down --run-dir" "ebpf: anything left from before taken down first"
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
check_has "$T/calls" "ip6tables -w 64 -A CONCORD_EB_V6 -p udp --dport 53 -j RETURN" "ebpf: IPv6 DNS (udp 53) let through (IPv6-only networks still resolve)"
check_has "$T/calls" "ip6tables -w 64 -A CONCORD_EB_V6 -p tcp --dport 53 -j RETURN" "ebpf: IPv6 DNS (tcp 53) let through"
check_not "$T/calls" "CONCORD_EB_V6 -d 64:ff9b::/96 -j RETURN" "ebpf: NAT64 64:ff9b::/96 not let through direct (rejected, apps fall back to IPv4)"
check_has "$T/calls" "kited-env TZ=LCL" "ebpf: kited gets the phone's UTC offset as TZ (local-time log)"
check_has "$T/calls" "kited-down-env TZ=LCL" "ebpf: kited down gets the TZ too (its \"stopping pid\" line in local time)"
check_not "$T/calls" "kited up --json .*--allow-no-listener" "ebpf: first start requires the core's listener"
check_has "$T/calls" "kited up --json .*--stale-exit 30" "ebpf: kited asked to exit 9 when an uplink stays unsteered"
check_not "$T/calls" "TPROXY" "ebpf: no TPROXY rules"
[ "$(cat "$D/run/dataplane")" = ebpf ] && ok "ebpf: run/dataplane = ebpf" || bad "ebpf: run/dataplane"
check_has "$T/calls" "kited up --json .*--uid-mode proxy --uid-file $D/run/kited/uids" "ebpf: APP_MODE=proxy -> kited per-app selection"
check_has "$T/calls" "kited up --json .*--shared-ifaces ap+,swlan+,rndis+,ncm+,bt-pan" "ebpf: PROXY_HOTSPOT=1 -> kited takes HOTSPOT_IFACES at ingress"
check_not "$T/calls" "kited up --json .*--v6" "ebpf: IPV6_TPROXY=0 -> no kited IPv6"
check_not "$D/run/ebpf.ignored" "热点" "ebpf: hotspot no longer reported as ignored"
check_not "$D/run/ebpf.ignored" "应用分流" "ebpf: per-app no longer reported as ignored"
check_has "$T/calls" "CONCORD_EB_DNS -m mark ! --mark 0x8000000/0x8000000 -j RETURN" "ebpf: DNS nat chain has the per-app filter (non-selected keep system DNS)"
check_has "$T/calls" "CONCORD_EB_V6 -m mark ! --mark 0x8000000/0x8000000 -j RETURN" "ebpf: IPv6 fail-fast chain has the per-app filter"
check_has "$T/calls" "iptables -w 64 -t nat -A CONCORD_EB_DNS_PRE -i ap+ -p udp --dport 53 -j REDIRECT --to-ports 1153" "ebpf: hotspot DNS -> DNS_PORT (nat PREROUTING)"
check_has "$T/calls" "ip6tables -w 64 -I FORWARD -i ap+ -j REJECT" "ebpf: BLOCK_IPV6 + hotspot: clients' IPv6 not taken is rejected"
uids=$(tr '\n' ' ' < "$D/run/kited/uids" 2>/dev/null)
[ -f "$D/run/kited/uids" ] && [ "$uids" = "" ] && ok "ebpf: proxy mode, empty PROXY_PACKAGES -> empty uid file (nothing proxied, as iptables mode)" || bad "uid file: '$uids'"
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

# ---------------------------------------------------------------- IPv6 in eBPF mode
# IPV6_TPROXY=1: until kited reports its IPv6 active, IPv6 fails fast (never direct); once active
# the fail-fast chain goes. IPV6_FAKE is kited's (concord6 dummy link, feature "fake6"): the
# supervisor only adds the fail-fast chain for the fake source while kited reports it active.
setup; set_ini BLOCK_IPV6 0; set_ini IPV6_TPROXY 1; set_ini IPV6_FAKE 1
printf '%s\n' '{"event":"feature","name":"fake6","state":"active","message":"tables 1020"}' '{"event":"feature","name":"v6","state":"active","message":""}' > "$T/kited.events.in"
dp up
check_has "$T/calls" "kited up --json .*--v6 --fake6 fd00:c0c0::1" "ebpf: IPV6_TPROXY/IPV6_FAKE -> kited --v6 --fake6 (FAKE6_PREFER=ipv4 default: the ULA)"
check_has "$T/calls" "ip6tables -w 64 -A CONCORD_EB_V6 -p tcp -j REJECT --reject-with tcp-reset" "ebpf: IPV6_TPROXY=1 + BLOCK_IPV6=0 fails IPv6 fast until kited's IPv6 is active"
check_has "$D/run/service.log" "IPV6_TPROXY=1 with BLOCK_IPV6=0" "ebpf: forced IPv6 fail-fast logged"
wait_for "$D/run/service.log" 30 "kited takes apps' IPv6" && ok "v6 active event: handled" || bad "v6 active event not handled"
check_has "$T/calls" "ip6tables -w 64 -t filter -X CONCORD_EB_V6" "v6 active: fail-fast chain removed"
wait_for "$T/calls" 20 "ip6tables -w 64 -I OUTPUT -s fd00:c0c0::1 -j CONCORD_EB_V6FAKE" && ok "fake6 active: fast-fail chain for the fake source hooked into OUTPUT" || bad "fake6 chain not hooked"
check_has "$T/calls" "ip6tables -w 64 -A CONCORD_EB_V6FAKE -m owner --uid-owner 1029 -j REJECT" "IPV6_FAKE chain: clatd's fake-source IPv6 rejected (kited leaves it alone)"
check_has "$T/calls" "ip6tables -w 64 -A CONCORD_EB_V6FAKE -m owner --gid-owner 3005 -j REJECT" "IPV6_FAKE chain: the core's fake-source IPv6 rejected"
check_has "$T/calls" "ip6tables -w 64 -A CONCORD_EB_V6FAKE -d fc00::/7 -j REJECT" "IPV6_FAKE chain: reserved destinations rejected"
check_not "$T/calls" "CONCORD_EB_V6FAKE -d 64:ff9b::/96" "IPV6_FAKE chain: NAT64 is steered by kited, not rejected"
check_has "$T/calls" "ip6tables -w 64 -A CONCORD_EB_V6FAKE -p tcp --dport 53 -j REJECT" "IPV6_FAKE chain: DNS (not steered) rejected"
check_not "$T/calls" "v6fake" "no v6fake.sh, no shell watcher (kited is event driven)"
check_not "$T/calls" "disable_ipv6\|accept_ra" "real interfaces' IPv6 sysctls untouched"
check_has "$D/run/ebpf.features" "fake6=active" "fake6 state recorded"
[ "$(cat "$D/run/ebpf.v6" 2>/dev/null)" = active ] && ok "v6 state recorded" || bad "v6 state: $(cat "$D/run/ebpf.v6" 2>/dev/null)"
: > "$T/calls"; dp down
check_has "$T/calls" "ip6tables -w 64 -t filter -X CONCORD_EB_V6FAKE" "down: IPV6_FAKE chain removed"
check_has "$T/calls" "kited down --run-dir" "down: kited down (removes concord6, its address and routes)"

# FAKE6_PREFER / FAKE6 (r8-fix31): which fake address kited gets; the OUTPUT hook is removed for
# the address it was added with (run/v6fake.addr), so a change while running leaves nothing behind
fake6_up() {   # $1 = FAKE6_PREFER, $2 = FAKE6
  setup; set_ini IPV6_TPROXY 1; set_ini IPV6_FAKE 1; set_ini FAKE6_PREFER "$1"; set_ini FAKE6 "$2"
  printf '%s\n' '{"event":"feature","name":"fake6","state":"active","message":""}' '{"event":"feature","name":"v6","state":"active","message":""}' > "$T/kited.events.in"
  dp up
}
fake6_up ipv6 '""'
check_has "$T/calls" "kited up --json .*--v6 --fake6 2001:db8:c0c0::1" "FAKE6_PREFER=ipv6: the documentation address (old behaviour)"
wait_for "$T/calls" 20 "-I OUTPUT -s 2001:db8:c0c0::1 -j CONCORD_EB_V6FAKE" && ok "FAKE6_PREFER=ipv6: hook for 2001:db8:c0c0::1" || bad "FAKE6_PREFER=ipv6: hook"
[ "$(cat "$D/run/v6fake.addr" 2>/dev/null)" = 2001:db8:c0c0::1 ] && ok "applied fake address recorded in run/v6fake.addr" || bad "run/v6fake.addr: $(cat "$D/run/v6fake.addr" 2>/dev/null)"
# the panel switches to ipv4 while running: ebpf.sh up (= down with the recorded address, up anew)
set_ini FAKE6_PREFER ipv4; : > "$T/calls"; rm -f "$T/kited.starts"   # (the stub sends its events on a first start only)
dp up
check_has "$T/calls" "ip6tables -w 64 -D OUTPUT -s 2001:db8:c0c0::1 -j CONCORD_EB_V6FAKE" "switch ipv6 -> ipv4: the old address's hook removed"
check_has "$T/calls" "kited down --run-dir" "switch: kited down first (its state removes the old concord6 address and routes)"
check_has "$T/calls" "kited up --json .*--fake6 fd00:c0c0::1" "switch: kited up with the new address"
wait_for "$T/calls" 20 "-I OUTPUT -s fd00:c0c0::1 -j CONCORD_EB_V6FAKE" && ok "switch: hook for the new address" || bad "switch: new hook"
wait_for "$D/run/v6fake.addr" 20 "fd00:c0c0::1" && ok "switch: run/v6fake.addr updated" || bad "switch: v6fake.addr $(cat "$D/run/v6fake.addr" 2>/dev/null)"
# FAKE6 changed by hand to an address the module never knew, then down: the recorded one goes
echo "fd99::7" > "$D/run/v6fake.addr"; : > "$T/calls"
dp down
check_has "$T/calls" "ip6tables -w 64 -D OUTPUT -s fd99::7 -j CONCORD_EB_V6FAKE" "down: hook removed for the recorded address"
check_has "$T/calls" "ip6tables -w 64 -D OUTPUT -s 2001:db8:c0c0::1 -j CONCORD_EB_V6FAKE" "down: both built-in addresses cleaned too"
[ ! -f "$D/run/v6fake.addr" ] && ok "down: run/v6fake.addr removed" || bad "down: run/v6fake.addr left"
check_has "$D/run/service.log" "ebpf.sh down: by" "down: who stopped the data plane is logged"
# a valid own FAKE6 wins; an invalid one is ignored with a warning
fake6_up ipv4 fd12:3456::1
check_has "$T/calls" "kited up --json .*--fake6 fd12:3456::1" "FAKE6 (valid ULA) replaces FAKE6_PREFER"
dp down
fake6_up ipv6 2408:8207::5
check_has "$T/calls" "kited up --json .*--fake6 2001:db8:c0c0::1" "FAKE6 = real global address: ignored, FAKE6_PREFER used"
check_has "$D/run/ebpf.ignored" "FAKE6=2408:8207::5 不能用作假 IPv6 地址" "invalid FAKE6 reported"
dp down
fake6_up ipv4 fe80::1
check_has "$T/calls" "kited up --json .*--fake6 fd00:c0c0::1" "FAKE6 = link-local: ignored"
dp down

# fake6 failed (no dummy support): reported, no chain, real interfaces untouched
setup; set_ini IPV6_TPROXY 1; set_ini IPV6_FAKE 1
printf '%s\n' '{"event":"feature","name":"v6","state":"active","message":""}' '{"event":"feature","name":"fake6","state":"failed","message":"cannot create the dummy link concord6: Operation not supported (no CONFIG_DUMMY?)"}' > "$T/kited.events.in"
dp up
wait_for "$D/run/ebpf.ignored" 30 "无 IPv6 网络也走 IPv6" && ok "fake6 failed: reported in ebpf.ignored" || bad "fake6 failed not reported"
check_has "$D/run/ebpf.ignored" "CONFIG_DUMMY" "fake6 failed: kited's reason shown"
check_has "$D/run/ebpf.ignored" "没有改动真实网卡" "fake6 failed: says real interfaces are not touched"
check_not "$T/calls" "-I OUTPUT -s .* -j CONCORD_EB_V6FAKE" "fake6 failed: no fake-source chain"
dp down

# kited exits: IPv6 fails fast again, the fake-source chain goes with kited's IPv6
setup; set_ini IPV6_TPROXY 1; set_ini IPV6_FAKE 1; export KITED_EXIT_AFTER=1
printf '%s\n' '{"event":"feature","name":"fake6","state":"active","message":""}' '{"event":"feature","name":"v6","state":"active","message":""}' > "$T/kited.events.in"
dp up
wait_for "$D/run/service.log" 40 "not taken by kited (kited exited)" && ok "kited exit: IPv6 fail-fast back" || bad "kited exit: v6_off not run"
[ ! -f "$T/chains/ip6tables.CONCORD_EB_V6FAKE" ] && ok "kited exit: fake-source chain removed (fail-fast chain covers the gap)" || bad "kited exit: fake chain left"
[ -f "$T/chains/ip6tables.CONCORD_EB_V6" ] && ok "kited exit: fail-fast chain on" || bad "kited exit: fail-fast chain missing"
dp down; unset KITED_EXIT_AFTER

# kited's IPv6 rejected by the verifier: reported, fail fast stays, no fake IPv6
setup; set_ini IPV6_TPROXY 1; set_ini IPV6_FAKE 1
printf '%s\n' '{"event":"feature","name":"v6","state":"failed","message":"verifier rejected kited_lo_ingress6: x"}' > "$T/kited.events.in"
dp up
wait_for "$D/run/ebpf.ignored" 30 "IPv6 透明代理" && ok "v6 failed: reported in ebpf.ignored" || bad "v6 failed not reported"
check_has "$D/run/ebpf.ignored" "不会直连" "v6 failed: IPv6 fails fast, never direct"
check_has "$D/run/ebpf.ignored" "无 IPv6 网络也走 IPv6" "v6 failed: fake IPv6 reported off"
check_not "$T/calls" "-I OUTPUT -s .* -j CONCORD_EB_V6FAKE" "v6 failed: no fake-source chain"
[ -f "$T/chains/ip6tables.CONCORD_EB_V6" ] && ok "v6 failed: fail-fast chain kept" || bad "v6 failed: fail-fast chain gone"
dp down

# per-app and hotspot rejected by the verifier: only those fall back (iptables)
setup; set_ini APP_MODE bypass; set_ini BYPASS_PACKAGES '"com.a com.b"'; set_ini PROXY_HOTSPOT 1
printf '%s\n' '{"event":"feature","name":"uid","state":"failed","message":"verifier rejected kited_egress_eth_u"}' '{"event":"feature","name":"shared","state":"failed","message":"verifier rejected kited_dn_eth"}' > "$T/kited.events.in"
dp up
check_has "$T/calls" "kited up --json .*--uid-mode bypass --uid-file" "bypass list -> kited per-app selection"
u=$(tr '\n' ' ' < "$D/run/kited/uids" 2>/dev/null)
[ "$u" = "10123 10200 1010200 " ] && ok "uid file: every package, every user (user 10: 1010200)" || bad "uid file: '$u'"
wait_for "$T/calls" 30 "CONCORD_EB_APP -m owner --uid-owner 10123 -j MARK --set-xmark 0x2000000/0x2000000" && ok "uid failed: iptables mark fallback for kept-out apps" || bad "uid fallback missing"
wait_for "$T/calls" 30 "CONCORD_EB_SHARE -p tcp -j TPROXY --on-port 7893" && ok "shared failed: TPROXY fallback on downstream interfaces" || bad "shared fallback missing"
check_has "$T/calls" "iptables -w 64 -t mangle -I PREROUTING -i ap+ -j CONCORD_EB_SHARE" "shared fallback: only downstream interfaces"
check_has "$D/run/ebpf.ignored" "应用分流" "uid failed: reported"
check_has "$D/run/ebpf.ignored" "代理热点" "shared failed: reported"
: > "$T/calls"; dp down
check_has "$T/calls" "iptables -w 64 -t mangle -X CONCORD_EB_APP" "down: per-app fallback removed"
check_has "$T/calls" "iptables -w 64 -t mangle -X CONCORD_EB_SHARE" "down: hotspot fallback removed"
rm -f "$T/kited.events.in"
setup; set_ini BLOCK_IPV6 0; set_ini IPV6_TPROXY 0
dp up
check_not "$T/calls" "CONCORD_EB_V6 -p tcp -j REJECT" "ebpf: BLOCK_IPV6=0 + IPV6_TPROXY=0 leaves IPv6 alone (as in iptables mode)"
dp down

# a package that is not installed is reported once per start (r8-fix31: it was three times: "up",
# the supervisor's first kited start, the fail-fast chain); every start logs who asked for it
setup; set_ini APP_MODE bypass; set_ini BYPASS_PACKAGES '"com.a com.gone"'; set_ini BLOCK_IPV6 1; set_ini DNS_HIJACK 1
CONCORD_CALLER="test-runner" dp up
wait_for "$D/run/kited.events" 30 '"event":"ready"' || true
sleep 0.5
n=$(grep -c "package not found: com.gone" "$D/run/service.log")
[ "$n" = 1 ] && ok "missing package reported once per start" || bad "missing package reported $n times"
check_has "$D/run/service.log" "ebpf.sh up: by test-runner; parents: " "start logged with its trigger (CONCORD_CALLER) and parent processes"
u=$(tr '\n' ' ' < "$D/run/kited/uids" 2>/dev/null)
[ "$u" = "10123 " ] && ok "uid file still written by up" || bad "uid file: '$u'"
dp down
check_has "$D/run/service.log" "ebpf.sh down: by (not set); parents: [0-9]" "no CONCORD_CALLER: parents still name the caller"

# ---------------------------------------------------------------- supervisor (fix27)
# a crash after ready is restarted, with --allow-no-listener
setup; export KITED_EXIT_AFTER=1
dp up
if wait_for "$T/kited.starts" 40 2 && wait_for "$T/calls" 40 "allow-no-listener"; then ok "supervisor: crash after ready -> restarted"; else bad "supervisor: not restarted ($(cat "$T/kited.starts" 2>/dev/null))"; fi
check_has "$T/calls" "kited up --json .*--allow-no-listener" "supervisor: restart does not require the core's listener"
check_has "$D/run/service.log" "kited exited unexpectedly (status 1" "supervisor: unexpected exit logged"
dp down; unset KITED_EXIT_AFTER

# exit 9 (stale after the rebuild): restarted at once, not counted as a crash
setup; export KITED_EXIT_AFTER=9
dp up
wait_for "$T/kited.starts" 30 2 && ok "supervisor: exit 9 -> restarted" || bad "supervisor: exit 9 not restarted"
check_has "$D/run/service.log" "kited exited: .*restarting" "supervisor: exit 9 logged"
check_not "$D/run/service.log" "exited unexpectedly" "supervisor: exit 9 is not a crash"
dp down; unset KITED_EXIT_AFTER

# unsupported after ready (exit 4): give up, last_error, kited down; FAIL_MODE=closed blocks IPv4
setup; set_ini FAIL_MODE closed; export KITED_EXIT_AFTER=4
dp up; : > "$T/calls"
if wait_for "$D/run/last_error" 30 "FAIL_MODE=closed"; then ok "give up (exit 4): last_error written"; else bad "give up: last_error $(cat "$D/run/last_error" 2>/dev/null)"; fi
wait_for "$T/calls" 20 "kited down" && ok "give up: kited down" || bad "give up: kited down not run"
check_has "$T/calls" "iptables -w 64 -A CONCORD_EB_FC -p tcp -j REJECT --reject-with tcp-reset" "give up + FAIL_MODE=closed: IPv4 egress rejected"
check_has "$T/calls" "iptables -w 64 -A CONCORD_EB_FC -m owner --gid-owner 3005 -j RETURN" "fail-closed guard: the core is exempt"
check_has "$T/calls" "iptables -w 64 -I OUTPUT -j CONCORD_EB_FC" "fail-closed guard hooked into OUTPUT"
: > "$T/calls"; dp down
check_has "$T/calls" "iptables -w 64 -t filter -X CONCORD_EB_FC" "down: fail-closed guard removed"
unset KITED_EXIT_AFTER

# FAIL_MODE=open (default) give up: no guard
setup; export KITED_EXIT_AFTER=6
dp up
wait_for "$D/run/last_error" 30 "直连" && ok "give up + FAIL_MODE=open: last_error says direct" || bad "give up open: $(cat "$D/run/last_error" 2>/dev/null)"
check_not "$T/calls" "-A CONCORD_EB_FC" "FAIL_MODE=open: no guard"
dp down; unset KITED_EXIT_AFTER

# events: stale -> last_error + per-uplink guard (closed); healthy -> cleared; netchange -> core reset
setup; set_ini FAIL_MODE closed
cat > "$T/kited.events.in" <<'EOF2'
{"event":"stale","lo":true,"message":"rmnet_data0: attach failed","missing":[{"ifname":"rmnet_data0"}],"missing_ifaces":"rmnet_data0"}
EOF2
dp up
wait_for "$D/run/last_error" 30 "rmnet_data0: attach failed" && ok "stale event: reason in last_error" || bad "stale event: last_error $(cat "$D/run/last_error" 2>/dev/null)"
wait_for "$T/calls" 20 "CONCORD_EB_FC -o rmnet_data0 -p tcp -j REJECT" && ok "stale + FAIL_MODE=closed: only the unsteered uplink is blocked" || bad "stale: no per-uplink guard"
check_not "$T/calls" "CONCORD_EB_FC -p tcp -j REJECT" "stale: other uplinks not blocked"
dp down
setup; set_ini FAIL_MODE closed
printf '%s\n' '{"event":"stale","lo":true,"message":"wlan0: x","missing":[{"ifname":"wlan0"}],"missing_ifaces":"wlan0"}' '{"event":"healthy"}' '{"event":"netchange","from":"table 1026: wlan0#26[10.0.0.2]","to":"table 1030: rmnet_data0#30[10.1.1.1]"}' > "$T/kited.events.in"
dp up
wait_for "$D/run/service.log" 30 "every uplink steered again" && ok "healthy event logged" || bad "healthy event not handled"
sleep 0.3
[ ! -f "$D/run/last_error" ] && ok "healthy event: our last_error cleared" || bad "healthy: last_error left: $(cat "$D/run/last_error")"
check_has "$T/calls" "iptables -w 64 -t filter -X CONCORD_EB_FC" "healthy event: guard removed"
wait_for "$D/run/service.log" 60 "network changed: core connections closed" && ok "netchange: core connections/DNS reset requested" || bad "netchange not handled"
dp down
rm -f "$T/kited.events.in"

# diag: one paste with the network view
setup
sh "$D/scripts/ebpf.sh" diag > "$T/out" 2>&1
check_has "$T/out" "== ip -4 rule" "ebpf diag: ip rules"
check_has "$T/out" "== IPv4 default routes" "ebpf diag: default routes"
check_has "$T/out" "== settings" "ebpf diag: settings"
check_has "$T/out" "kited status stub" "ebpf diag: kited status"
check_has "$T/out" "== route to 1.1.1.1" "ebpf diag: current gateway"
grep -q "eth|v4-)" "$REPO/files/scripts/ebpf-diag.sh" && ok "ebpf diag: tc filters of v4-* (464XLAT) listed" || bad "diag v4-*"

# ---------------------------------------------------------------- refusals (never fall back)
setup; export KITED_PROBE_RC=4
if dp up; then bad "probe fail: up should fail"; else ok "probe fail: up refused"; fi
check_not "$T/calls" "kited up" "probe fail: kited not started"
check_has "$D/run/last_error" "内核或设备不支持" "probe fail: reason in last_error"
check_has "$D/run/last_error" "模块拒绝启动" "probe fail: last_error says the module refuses to start"
check_has "$D/run/last_error" "bpf_sk_assign" "probe fail: kited's failed check in last_error"
check_not "$D/run/last_error" "steer_mark_unused" "probe fail: passed checks not listed as reasons"
check_has "$D/run/service.log" "eBPF data plane refused" "probe fail: logged"
[ -n "${SHOW:-}" ] && cat "$D/run/last_error"

setup; export KITED_UP_RC=8
if dp up; then bad "kited conflict: up should fail"; else ok "kited conflict (exit 8): up refused"; fi
check_has "$D/run/last_error" "资源冲突" "kited conflict: reason in last_error"
[ -n "${SHOW:-}" ] && cat "$D/run/last_error"
check_has "$D/run/last_error" "already used by another filter" "kited conflict: kited's message in last_error"
check_has "$T/calls" "iptables -w 64 -t mangle -X CONCORD_EB_OUT" "kited conflict: helper rules removed again"
unset KITED_UP_RC

setup; mkdir -p "$T/modules/netproxy"; export PIDOF_RUNNING="netproxyd"
if dp up; then bad "NetProxy running: up should fail"; else ok "NetProxy running: up refused"; fi
check_has "$D/run/last_error" "netproxy" "NetProxy running: named in last_error"
[ -n "${SHOW:-}" ] && cat "$D/run/last_error"
touch "$T/modules/netproxy/disable"
if dp check > "$T/out" 2>&1; then ok "NetProxy disabled: no conflict"; else bad "NetProxy disabled: $(cat "$T/out")"; fi
rm -rf "$T/modules/netproxy"; mkdir -p "$T/modules/box_for_root"; export PIDOF_RUNNING="mihomo"
if dp check > "$T/out" 2>&1; then bad "box_for_root + mihomo should conflict"; else ok "box_for_root running: refused"; fi
export PIDOF_RUNNING=""
if dp check > "$T/out" 2>&1; then ok "box_for_root installed but not running: no conflict"; else bad "box idle: $(cat "$T/out")"; fi

setup
echo "-A BOX_EXTERNAL -p tcp -j TPROXY --on-port 9898 --on-ip 0.0.0.0 --tproxy-mark 0x10000000/0xffffffff" > "$T/iptables.S"
if dp check > "$T/out" 2>&1; then bad "foreign TPROXY rule should conflict"; else ok "foreign TPROXY rule: refused"; fi
echo "-A CONCORD_TP -p tcp -j TPROXY --on-port 7893 --tproxy-mark 0x1000000/0x1000000" > "$T/iptables.S"
if dp check > "$T/out" 2>&1; then ok "own TPROXY rule (leftover of the old iptables data plane): no conflict"; else bad "own TPROXY rule: $(cat "$T/out")"; fi

setup
printf '8000:\tfrom all fwmark 0x1000000/0x1000000 lookup 2024\n9000:\tfrom all fwmark 0x10063/0x1ffff iif lo lookup wlan0\n' > "$T/ip4.rules"
echo "local default dev lo scope host" > "$T/route.2024"
echo "default via 192.168.1.1 dev wlan0" > "$T/route.wlan0"
if dp check > "$T/out" 2>&1; then ok "own ip rule + Android rules: no conflict"; else bad "own ip rule: $(cat "$T/out")"; fi
printf '9999:\tfrom all fwmark 0x10000000/0x10000000 lookup 100\n' >> "$T/ip4.rules"
echo "local default dev lo scope host" > "$T/route.100"
if dp check > "$T/out" 2>&1; then bad "foreign TProxy routing should conflict"; else ok "foreign TProxy routing (fwmark -> local default dev lo): refused"; fi
check_has "$T/out" "lookup 100" "foreign TProxy routing: rule shown"

setup; set_ini EBPF_STEER_MARK 0x4000000
if dp check > "$T/out" 2>&1; then bad "overlapping steer mark should be refused"; else ok "steer mark overlapping 0x4000000: refused"; fi

setup; rm -f "$D/bin/kited"
if dp up; then bad "missing kited: up should fail"; else ok "missing kited: up refused"; fi
check_has "$D/run/last_error" "没有 kited" "missing kited: reason in last_error"

# (panel API: the DATAPLANE no-op is covered by tests/api.sh against concordd)

echo
echo "passed $PASS, failed $FAIL"
[ "$FAIL" -eq 0 ]

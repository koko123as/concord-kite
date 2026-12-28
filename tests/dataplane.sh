#!/bin/sh
# Tests for the data plane (`concordd ebpf` / `concordd apps`, eBPF only since r8-fix29; the old
# ebpf.sh / ebpf-sup.sh / ebpf-diag.sh / apps.sh are gone) and the panel API's settings. No device and no root: iptables, ip, pidof and bin/kited are stubs that record what
# they were asked to do.
# shellcheck disable=SC2015 # "cond && ok || bad": ok always succeeds
# Run from the repository root:  sh tests/dataplane.sh   (also under mksh / busybox sh)
set -u
REPO=$(cd "$(dirname "$0")/.." && pwd)
CONCORDD_BIN=${CONCORDD:-$REPO/native/concordd/target/release/concordd}
[ -x "$CONCORDD_BIN" ] || { echo "concordd binary not found ($CONCORDD_BIN)"; exit 1; }
ORIG=${ORIG:-}
GOLD=$REPO/tests/dataplane/golden.txt
T=$(mktemp -d "${TMPDIR:-/tmp}/dp-test.XXXXXX")
CTLP=$((40000 + $$ % 20000))
# logs in a fixed zone (kited gets the phone's offset as TZ, LCL-00:00 here)
export TZ=UTC0
unset CONCORD_CALLER CONCORD_LOCKED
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
  cp "$REPO/files/scripts/ebpf-rules.sh" "$REPO/files/scripts/settings.def" "$D/scripts/"
  # ORIG=REV: the scripts concordd ebpf replaced, from that revision (golden recording)
  if [ -n "$ORIG" ]; then
    for f in lib.sh apps.sh ebpf.sh ebpf-rules.sh ebpf-sup.sh ebpf-diag.sh; do git -C "$REPO" show "$ORIG:files/scripts/$f" > "$D/scripts/$f"; done
  fi
  # the reserved ranges come from bin/concordd settings list (the old ebpf.sh called it too)
  ln -s "$CONCORDD_BIN" "$D/bin/concordd"
  # two apps; com.b is also installed for user 10 (work profile / app clone)
  printf 'com.a 10123 0 /data/user/0/com.a default 3003\ncom.b 10200 0 /data/user/0/com.b default 3003\n' > "$T/packages.list"
  mkdir -p "$T/user/0" "$T/user/10/com.b"
  cp "$REPO/files/settings.ini" "$D/settings.ini"
  # nothing answers on the controller port (the network-change reset reports "no answer")
  sed -i "s/^CONTROLLER_PORT=.*/CONTROLLER_PORT=$CTLP/" "$D/settings.ini"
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
# STUB_NOISE=1: a line on stdout and on stderr for every call (shows which output each caller
# drops); STUB_FAIL=ERE: calls matching it fail
[ "\${STUB_NOISE:-0}" = 1 ] && { echo "$c out: \$*"; echo "$c err: \$*" >&2; }
if [ -n "\${STUB_FAIL:-}" ] && printf '%s\\n' "$c \$*" | grep -qE -- "\$STUB_FAIL"; then echo "$c: forced failure" >&2; exit 1; fi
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
[ "\${STUB_NOISE:-0}" = 1 ] && { echo "ip out: \$*"; echo "ip err: \$*" >&2; }
if [ -n "\${STUB_FAIL:-}" ] && printf '%s\\n' "ip \$*" | grep -qE -- "\$STUB_FAIL"; then echo "ip: forced failure" >&2; exit 1; fi
# canned output for a command line: ip.out.<arguments, spaces and slashes as _>
f="$T/ip.out.\$(echo "\$*" | tr ' /' '__')"; [ -f "\$f" ] && { cat "\$f"; exit 0; }
case "\$*" in
  "-4 rule show") cat "$T/ip4.rules" 2>/dev/null ;;
  "-6 rule show") cat "$T/ip6.rules" 2>/dev/null ;;
  *"rule del"*) exit 1 ;;   # nothing to delete (callers loop "while ip rule del")
  *"route del"*) exit 1 ;;
  *"route show table"*) t=\$(echo "\$*" | awk '{print \$NF}'); cat "$T/route.\$t" 2>/dev/null ;;
esac
exit 0
EOF
  cat > "$T/bin/tc" <<EOF
#!/bin/sh
echo "tc \$*" >> "$T/calls"
f="$T/tc.out.\$(echo "\$*" | tr ' /' '__')"; [ -f "\$f" ] && cat "\$f"
exit 0
EOF
  cat > "$T/bin/pidof" <<EOF
#!/bin/sh
echo "pidof \$*" >> "$T/calls"
for n in \$PIDOF_RUNNING; do [ "\$n" = "\$1" ] && { echo 4242; exit 0; }; done
exit 1
EOF
  chmod 755 "$T/bin/"*
  rm -rf "$T/modules/"*; rm -f "$T/chains/"* "$T/"ip.out.* "$T/"tc.out.* "$T/kited.events.in" "$T/iptables.S" "$T/ip6tables.S" "$T/ip4.rules" "$T/ip6.rules" "$T/"route.*
  export PATH="$T/bin:$PATH" DIR="$D" MODULES_DIR="$T/modules" PIDOF_RUNNING="" KITED_PIN_DIR="$T/pin" \
    PKG_LIST="$T/packages.list" USER_DIR="$T/user" CONCORD_DIR="$D" CONCORD_MODULES_DIR="$T/modules" \
    CONCORD_KITED_PIN_DIR="$T/pin" CONCORD_PKG_LIST="$T/packages.list" CONCORD_USER_DIR="$T/user"
  unset KITED_PROBE_RC KITED_UP_RC KITED_EXIT_AFTER STUB_NOISE STUB_FAIL
}
# wait up to $2 tenths of a second for $1 to contain $3
wait_for() { _i=0; while [ $_i -lt "$2" ]; do grep -q -- "$3" "$1" 2>/dev/null && return 0; sleep 0.1; _i=$((_i + 1)); done; return 1; }
set_ini() { sed -i "s|^$1=.*|$1=$2|" "$D/settings.ini"; grep -q "^$1=" "$D/settings.ini" || echo "$1=$2" >> "$D/settings.ini"; }
ebpf() { if [ -n "$ORIG" ]; then sh "$D/scripts/ebpf.sh" "$@"; else "$D/bin/concordd" ebpf "$@"; fi; }
dp() { ebpf "$@" > "$T/out" 2>&1; }

# ---------------------------------------------------------------- golden: the old scripts' calls
# Every case records stdout, stderr, the exit code, the new service.log lines, the ip / iptables /
# ip6tables / tc / pidof / kited calls in order and the state files, normalized (temp dir, pids,
# times, the command's name). Recorded from the scripts concordd ebpf replaced:
#   ORIG=REV UPDATE_GOLDEN=1 sh tests/dataplane.sh
# (cases with kited events sort their log lines: the supervisor and "up" write them concurrently)
: > "$T/result"
gnorm() {
  sed -e "s|$T|<T>|g" -e 's/pid [0-9][0-9]*/pid <N>/g' -e 's/"pid":[0-9][0-9]*/"pid":<N>/g' \
    -e 's/^\[[0-9-]* [0-9:]*\]/[<time>]/' -e 's/; parents: .*/; parents: <p>/' \
    -e 's/\] ebpf\.sh \([a-z-]*\): by /] <ebpf> \1: by /' -e 's/\] concordd ebpf \([a-z-]*\): by /] <ebpf> \1: by /' \
    -e 's/^usage: [^ ]*ebpf\.sh /usage: <ebpf> /' -e 's/^usage: concordd ebpf /usage: <ebpf> /' -e "s/:$CTLP\b/:<CTL>/g"
}
fsize() { cat "$T/calls" "$D/run/service.log" "$D/run/kited.events" 2>/dev/null | wc -c; }
# wait until nothing writes the call log, service.log or the event file for 0.6 s (at most 15 s)
settle() { _s=$(fsize); _q=0; _i=0; while [ $_q -lt "${GQ:-6}" ] && [ $_i -lt 150 ]; do sleep 0.1; _z=$(fsize); if [ "$_z" = "$_s" ]; then _q=$((_q + 1)); else _q=0; _s=$_z; fi; _i=$((_i + 1)); done; }
gcase() {
  _n=$1; shift
  _l=0; [ -f "$D/run/service.log" ] && _l=$(wc -l < "$D/run/service.log")
  : > "$T/calls"
  "$@" > "$T/go" 2> "$T/ge"; _rc=$?
  settle
  {
    echo "== $_n (exit $_rc)"
    gnorm < "$T/go" | sed 's/^/out: /'
    gnorm < "$T/ge" | sed 's/^/err: /'
    if [ -f "$D/run/service.log" ]; then
      if [ -f "$T/kited.events.in" ]; then tail -n +"$((_l + 1))" "$D/run/service.log" | gnorm | sort
      else tail -n +"$((_l + 1))" "$D/run/service.log" | gnorm; fi | sed 's/^/log: /'
    fi
    gnorm < "$T/calls" | sed 's/^/call: /'
    for _f in dataplane last_error ebpf.ignored ebpf.features ebpf.v6 ebpf.v6fwd ebpf.failclosed ebpf.share v6tproxy v6fake.addr kited.rc kited.events ebpf.probe.json kited/uids legacy_iptables.pending; do
      [ -f "$D/run/$_f" ] && gnorm < "$D/run/$_f" | sed "s|^|file $_f: |"
    done
  } >> "$T/result"
}
# sends the kited stub's extra events on its first start (one per line)
events() { printf '%s\n' "$@" > "$T/kited.events.in"; }
gup() { gcase "$1: up" ebpf up; gcase "$1: status" ebpf status; gcase "$1: down" ebpf down; }

setup
gcase "check (defaults)" ebpf check
gcase "ignored (defaults)" ebpf ignored
gcase "status (stopped)" ebpf status
gcase "down (nothing running)" ebpf down
gcase "bad command" ebpf nope
gcase "no command" ebpf
setup; export KITED_PROBE_RC=4
gcase "check (probe fails)" ebpf check
gcase "up (probe fails)" ebpf up
unset KITED_PROBE_RC
setup; mkdir -p "$T/modules/netproxy" "$T/modules/box_for_root" "$T/modules/box4magisk"; touch "$T/modules/box4magisk/disable"; export PIDOF_RUNNING="netproxyd mihomo"
gcase "check (NetProxy and box running)" ebpf check
gcase "up (NetProxy running)" ebpf up
export PIDOF_RUNNING=""
setup
echo "-A BOX_EXTERNAL -p tcp -j TPROXY --on-port 9898 --on-ip 0.0.0.0 --tproxy-mark 0x10000000/0xffffffff" > "$T/iptables.S"
printf '%s\n' "-A CONCORD_TP -p tcp -j TPROXY --on-port 7893 --tproxy-mark 0x1000000/0x1000000" "-A X6 -p udp -j TPROXY --on-port 1 --tproxy-mark 0x1/0x1" "-A X7 -j TPROXY" > "$T/ip6tables.S"
printf '8000:\tfrom all fwmark 0x1000000/0x1000000 lookup 2024\n8001:\tfrom all fwmark 0x1000000/0x1000000 lookup 2024\n7990:\tfrom all fwmark 0x10000000/0x10000000 lookup 2026\n9000:\tfrom all fwmark 0x10063/0x1ffff iif lo lookup wlan0\n9999:\tfrom all fwmark 0x10000000/0x10000000 lookup 100\n10000:\tfrom all fwmark 0x40/0x40 lookup main\n' > "$T/ip4.rules"
printf '9998:\tfrom all fwmark 0x8/0x8 lookup 101\n9997:\tfrom all lookup 102\n' > "$T/ip6.rules"
echo "local default dev lo scope host" > "$T/route.2024"; echo "default via 192.168.1.1 dev wlan0" > "$T/route.wlan0"
echo "local default dev lo scope host" > "$T/route.100"; echo "local ::/0 dev lo metric 1024" > "$T/route.101"
gcase "check (foreign TPROXY rules and TProxy routing)" ebpf check
setup; set_ini EBPF_STEER_MARK 0x4000000
gcase "check (steer mark overlaps)" ebpf check
setup; set_ini EBPF_STEER_MARK 0
gcase "check (steer mark 0)" ebpf check
setup; rm -f "$D/bin/kited"
gcase "check (no kited)" ebpf check
gcase "up (no kited)" ebpf up
gcase "status (no kited)" ebpf status
gcase "down (no kited)" ebpf down
setup; set_ini IPV6_FAKE 1; set_ini IPV6_TPROXY 0; set_ini FAKE6_PREFER bogus; set_ini FAKE6 2408:8207::5
gcase "ignored (fake IPv6 without IPv6, bad FAKE6_PREFER / FAKE6)" ebpf ignored

# happy path: DNS hijack, hotspot, BLOCK_IPV6, proxy-mode per-app list (two users)
setup; set_ini DNS_HIJACK 1; set_ini BLOCK_IPV6 1; set_ini PROXY_HOTSPOT 1; set_ini APP_MODE proxy; set_ini PROXY_PACKAGES '"com.a com.b com.gone"'
export CONCORD_CALLER=test-runner; gup "proxy apps + DNS + hotspot"; unset CONCORD_CALLER
gcase "up again while running" ebpf up
gcase "down again" ebpf down
gcase "down when stopped" ebpf down
# bypass list, FAIL_MODE=closed: stale -> per-uplink guard, healthy -> removed, netchange -> reset
setup; set_ini DNS_HIJACK 1; set_ini APP_MODE bypass; set_ini BYPASS_PACKAGES '"com.a com.b com.gone"'; set_ini FAIL_MODE closed
events '{"event":"stale","lo":true,"message":"wlan0: x","missing":[{"ifname":"wlan0"}],"missing_ifaces":"wlan0 rmnet_data0"}' '{"event":"healthy"}' '{"event":"netchange","from":"a","to":"b"}'
GQ=16; gcase "bypass apps, fail closed, stale / healthy / netchange: up" ebpf up; GQ=6
gcase "bypass apps, fail closed: status" ebpf status
gcase "bypass apps, fail closed: down" ebpf down
setup; set_ini FAIL_MODE closed; set_ini APP_MODE proxy; set_ini PROXY_PACKAGES '"com.b"'
events '{"event":"stale","lo":false,"message":"lo: gone","missing":[],"missing_ifaces":""}' '{"event":"shared_error","ifname":"ap0","message":"no clsact"}' '{"event":"ready","ifaces":["wlan0"],"missing":[],"pid":1}'
gup "stale lo, proxy apps, fail closed"
# IPv6: kited's IPv6 and fake IPv6 active, BLOCK_IPV6=0, bypass and proxy lists
setup; set_ini BLOCK_IPV6 0; set_ini IPV6_TPROXY 1; set_ini IPV6_FAKE 1; set_ini APP_MODE bypass; set_ini BYPASS_PACKAGES '"com.a com.b"'
events '{"event":"feature","name":"fake6","state":"active","message":"tables 1020"}' '{"event":"feature","name":"v6","state":"active","message":""}'
gup "IPv6 + fake IPv6 active, bypass apps"
setup; set_ini IPV6_TPROXY 1; set_ini IPV6_FAKE 1; set_ini FAKE6_PREFER ipv6; set_ini APP_MODE proxy; set_ini PROXY_PACKAGES '"com.a com.b"'
events '{"event":"feature","name":"v6","state":"active","message":""}' '{"event":"feature","name":"fake6","state":"active","message":""}' '{"event":"feature","name":"fake6","state":"inactive","message":"no route"}' '{"event":"feature","name":"v6","state":"inactive","message":""}' '{"event":"feature","name":"v6","state":"off","message":"x"}'
gup "IPv6 on / off, fake IPv6 documentation prefix, proxy apps"
setup; set_ini IPV6_TPROXY 1; set_ini IPV6_FAKE 1; set_ini FAKE6 fd12:3456::1
events '{"event":"feature","name":"v6","state":"failed","message":"verifier rejected kited_lo_ingress6: x"}' '{"event":"feature","name":"fake6","state":"failed","message":"cannot create the dummy link concord6"}' '{"event":"feature","name":"shared6","state":"failed","message":"verifier rejected kited_dn_eth6"}'
gup "IPv6 / fake IPv6 / hotspot IPv6 rejected"
setup; set_ini IPV6_TPROXY 0; set_ini IPV6_FAKE 0
events '{"event":"feature","name":"v6","state":"active","message":""}' '{"event":"feature","name":"fake6","state":"active","message":""}'
gup "IPv6 events while IPv6 is off"
# FAKE6_PREFER changed while running: the old address's hook goes
setup; set_ini IPV6_TPROXY 1; set_ini IPV6_FAKE 1; set_ini FAKE6_PREFER ipv6
events '{"event":"feature","name":"fake6","state":"active","message":""}' '{"event":"feature","name":"v6","state":"active","message":""}'
gcase "fake IPv6 switch: up (ipv6)" ebpf up
set_ini FAKE6_PREFER ipv4; rm -f "$T/kited.starts"
gcase "fake IPv6 switch: up (ipv4)" ebpf up
echo "fd99::7" > "$D/run/v6fake.addr"
gcase "fake IPv6 switch: down" ebpf down
# per-app and hotspot rejected: iptables fallbacks (bypass and proxy lists)
setup; set_ini APP_MODE bypass; set_ini BYPASS_PACKAGES '"com.a com.b"'; set_ini PROXY_HOTSPOT 1
events '{"event":"feature","name":"uid","state":"failed","message":"verifier rejected kited_egress_eth_u"}' '{"event":"feature","name":"shared","state":"failed","message":"verifier rejected kited_dn_eth"}'
gup "per-app / hotspot rejected, bypass apps"
setup; set_ini APP_MODE proxy; set_ini PROXY_PACKAGES '"com.b"'; set_ini PROXY_HOTSPOT 1
events '{"event":"feature","name":"uid","state":"failed","message":"verifier rejected"}' '{"event":"feature","name":"uid","state":"active","message":""}' '{"event":"feature","name":"shared","state":"active","message":""}'
gup "per-app rejected then active, proxy apps"
# supervisor: crash after ready (restart), exit 9, give up (exit 4 closed / exit 6 open)
setup; export KITED_EXIT_AFTER=1
gcase "crash after ready: up" ebpf up
wait_for "$T/kited.starts" 60 2; sleep 0.5; settle
gcase "crash after ready: status" ebpf status
gcase "crash after ready: down" ebpf down
setup; export KITED_EXIT_AFTER=9; set_ini IPV6_TPROXY 1
gcase "exit 9: up" ebpf up
wait_for "$T/kited.starts" 40 2; sleep 0.5; settle
gcase "exit 9: down" ebpf down
setup; export KITED_EXIT_AFTER=4; set_ini FAIL_MODE closed; set_ini APP_MODE bypass; set_ini BYPASS_PACKAGES '"com.a"'
gcase "give up (exit 4, fail closed): up" ebpf up
wait_for "$D/run/last_error" 40 "FAIL_MODE=closed"; settle
gcase "give up (exit 4, fail closed): status" ebpf status
gcase "give up (exit 4, fail closed): down" ebpf down
setup; export KITED_EXIT_AFTER=6
gcase "give up (exit 6, open): up" ebpf up
wait_for "$D/run/last_error" 40 "直连"; settle
gcase "give up (exit 6, open): down" ebpf down
unset KITED_EXIT_AFTER
# kited refuses at the first start
setup; export KITED_UP_RC=8
gcase "kited conflict (exit 8): up" ebpf up
setup; export KITED_UP_RC=6; set_ini DNS_HIJACK 1
gcase "kited no permission (exit 6): up" ebpf up
unset KITED_UP_RC
# upgrade from the iptables data plane: the leftovers, once
setup
echo 999999999 > "$D/run/v6fake.pid"; printf 'wlan0\nconcord6\n' > "$D/run/v6fake.ifaces"; echo 0 > "$D/run/v6fake.en.wlan9"; echo "ap0" > "$D/run/v6fwd"
printf '5: wlan1    inet6 2001:db8:c0c0::1/128 scope global \\       valid_lft forever\n6: concord6    inet6 2001:db8:c0c0::1/128 scope global\n7: wlan2    inet6 fd00::5/64 scope global\n' > "$T/ip.out.-o_-6_addr"
date +%s > "$D/run/legacy_iptables.pending"
gcase "legacy clean-up: up" ebpf up
gcase "legacy clean-up: down" ebpf down
setup; set_ini FAKE6 fd77::1; echo 1 > "$D/run/ebpf.share"
gcase "legacy-down (own FAKE6, hotspot fallback on)" ebpf legacy-down
# diag: the network view (canned ip / tc answers)
setup; set_ini APP_MODE proxy
printf '0:\tfrom all lookup local\n7990:\tfrom all fwmark 0x10000000/0x10000000 lookup 2026\n' > "$T/ip.out.-4_rule"
printf 'default via 10.0.0.1 dev wlan0 table wlan0 proto static\n10.0.0.0/24 dev wlan0 table wlan0\ndefault dev dummy0 table 1003 proto static\n' > "$T/ip.out.-4_route_show_table_all"
printf '1.1.1.1 via 10.0.0.1 dev wlan0 table wlan0 src 10.0.0.2 uid 0\n    cache\n' > "$T/ip.out.-4_route_get_1.1.1.1"
printf '1: lo: <LOOPBACK,UP> mtu 65536 qdisc noqueue state UNKNOWN\n3: dummy0: <BROADCAST> mtu 1500\n26: wlan0: <BROADCAST,UP> mtu 1500 qdisc mq state UP\n30: rmnet_data0@if2: <UP> mtu 1500\n31: v4-rmnet_data0: <UP> mtu 1472\n40: ap0: <UP> mtu 1500\n41: tun0: <UP> mtu 1500\n' > "$T/ip.out.-o_link"
printf '1: lo    inet 127.0.0.1/8 scope host lo\n26: wlan0    inet 10.0.0.2/24 brd 10.0.0.255 scope global wlan0\n' > "$T/ip.out.-4_-o_addr"
printf '0:\tfrom all lookup local\n7990:\tfrom all fwmark 0x10000000/0x10000000 lookup 2026\n9000:\tfrom all fwmark 0x10063/0x1ffff lookup wlan0\n' > "$T/ip.out.-6_rule"
printf 'local default dev lo table 2026\n' > "$T/ip.out.-6_route_show_table_2026"
printf '50: concord6: <UP> mtu 1280\n    inet6 fd00:c0c0::1/128 scope global\n' > "$T/ip.out.-6_addr_show_dev_concord6"
printf 'default dev concord6 table 1020 metric 1024\nfe80::/64 dev concord6 proto kernel\nlocal fd00:c0c0::1 dev concord6 table local\nfd00::/8 dev wlan0 table wlan0\n' > "$T/ip.out.-6_route_show_table_all"
printf 'filter protocol all pref 1 bpf chain 0\nfilter protocol all pref 1 bpf chain 0 handle 0x1 kited_lo_ingress direct-action\n' > "$T/tc.out.filter_show_dev_lo_ingress"
printf 'filter protocol all pref 1 bpf chain 0 handle 0x4b49 kited_egress_eth direct-action\n' > "$T/tc.out.filter_show_dev_wlan0_egress"
printf 'filter protocol all pref 1 bpf chain 0 handle 0x1 kited_dn_eth direct-action\n' > "$T/tc.out.filter_show_dev_ap0_ingress"
mkdir -p "$D/run/kited"; printf '10123\n10200\n' > "$D/run/kited/uids"
printf '{"event":"ready","pid":7}\n{"event":"healthy"}\n' > "$D/run/kited.events"; printf 'kited line 1\nkited line 2\n' > "$D/run/kited.log"
echo "wlan0" > "$D/run/ebpf.failclosed"; printf 'v6=active\n' > "$D/run/ebpf.features"; echo "一条" > "$D/run/ebpf.ignored"; echo ebpf > "$D/run/dataplane"
gcase "diag" ebpf diag
gcase "status (state files, no supervisor)" ebpf status

# ---- the helper netfilter rules (scripts/ebpf-rules.sh), every branch; recorded from it:
# STUB_NOISE shows which output of each command is dropped, STUB_FAIL makes commands fail
setup; set_ini DNS_HIJACK 1; set_ini BLOCK_IPV6 1; set_ini PROXY_HOTSPOT 1; set_ini APP_MODE proxy; set_ini PROXY_PACKAGES '"com.a com.b"'
export STUB_NOISE=1
gup "rules, noise: proxy apps + DNS + hotspot + IPv6 fail-fast"
gcase "rules, noise: legacy-down" ebpf legacy-down
unset STUB_NOISE
setup; set_ini APP_MODE bypass; set_ini BYPASS_PACKAGES '"com.a com.b"'; set_ini PROXY_HOTSPOT 1; set_ini IPV6_TPROXY 1; set_ini IPV6_FAKE 1
export STUB_FAIL='TPROXY --on-port'
events '{"event":"feature","name":"uid","state":"failed","message":"verifier rejected"}' '{"event":"feature","name":"shared","state":"failed","message":"no sk_assign"}' '{"event":"feature","name":"fake6","state":"active","message":""}' '{"event":"feature","name":"v6","state":"active","message":""}' '{"event":"feature","name":"v6","state":"active","message":""}' '{"event":"feature","name":"other","state":"active","message":"m"}' '{"event":"feature","name":"uid","state":"failed","message":"again"}'
gup "rules: hotspot TPROXY fallback unavailable, repeated features"
setup; echo 0 > "$D/run/gid_ok"; set_ini DNS_HIJACK 1; set_ini FAIL_MODE closed; set_ini IPV6_TPROXY 1; set_ini IPV6_FAKE 1; set_ini BLOCK_IPV6 0; set_ini APP_MODE bypass; set_ini BYPASS_PACKAGES '"com.b"'
events '{"event":"stale","lo":true,"message":"x","missing":[],"missing_ifaces":"wlan0 rmnet_data0"}' '{"event":"stale","lo":true,"message":"x","missing":[],"missing_ifaces":"wlan0 rmnet_data0"}' '{"event":"feature","name":"fake6","state":"active","message":"t"}' '{"event":"healthy"}' '{"event":"healthy"}' '{"event":"feature","name":"v6","state":"inactive","message":""}' '{"event":"feature","name":"v6","state":"inactive","message":""}'
GQ=16; gup "rules: gidrun not working, fail closed, IPv6 forced fail-fast"; GQ=6
setup; set_ini PROXY_HOTSPOT 1; export STUB_FAIL='CONCORD_EB_OUT -m owner|FORWARD -i swlan\+'
gup "rules: owner match fails, one hotspot FORWARD reject fails"
setup; export STUB_FAIL='mangle -I OUTPUT -j CONCORD_EB_OUT'
gcase "rules: OUTPUT hook fails: up" ebpf up
setup; set_ini DNS_HIJACK 1; export STUB_FAIL='nat -I OUTPUT -j CONCORD_EB_DNS'
gcase "rules: DNS hook fails: up" ebpf up
setup; export STUB_FAIL='-I OUTPUT -j CONCORD_EB_V6$'
gcase "rules: IPv6 fail-fast hook fails: up" ebpf up
setup; set_ini APP_MODE proxy; set_ini PROXY_PACKAGES '"com.a"'; export STUB_FAIL='-I OUTPUT -j CONCORD_EB_APP'
events '{"event":"feature","name":"uid","state":"failed","message":"x"}'
gup "rules: per-app fallback hook fails"
setup; set_ini BLOCK_IPV6 0; set_ini IPV6_TPROXY 0; set_ini PROXY_HOTSPOT 1
events '{"event":"feature","name":"shared","state":"failed","message":"x"}' '{"event":"feature","name":"shared","state":"active","message":""}'
gup "rules: no IPv6 chain, hotspot fallback on then off"
setup; set_ini FAKE6 2001:db8:c0c0::1; echo 999999999 > "$D/run/v6fake.pid"; printf '7\n' > "$D/run/v6fake.en.wlan8"; printf 'x\n' > "$D/run/v6fake.en.wlan7"; : > "$D/run/v6fake.en.rmnet0"
printf '5: wlan1    inet6 2001:db8:c0c0::1/128 scope global\n5: wlan1    inet6 2001:db8:c0c0::1/128 scope global\n3: rmnet0    inet6 2001:db8:c0c0::1/128 scope global\n' > "$T/ip.out.-o_-6_addr"
export STUB_NOISE=1
gcase "rules, noise: legacy-down (FAKE6 = the old address, several interfaces)" ebpf legacy-down

if [ "${UPDATE_GOLDEN:-0}" = 1 ]; then
  mkdir -p "$(dirname "$GOLD")"; cp "$T/result" "$GOLD"; ok "golden written ($GOLD)"
elif diff -u "$GOLD" "$T/result" > "$T/diff"; then
  ok "calls, output and state match the golden recorded from the old scripts"
else
  bad "differs from the golden:"; sed 's/^/     | /' "$T/diff"
fi
# (GOLDEN_ONLY=1: stop here)
if [ -n "$ORIG" ] || [ "${GOLDEN_ONLY:-0}" = 1 ]; then echo; echo "passed $PASS, failed $FAIL"; [ "$FAIL" -eq 0 ]; exit; fi

# ---------------------------------------------------------------- static checks
sh -n "$REPO/files/scripts/ebpf-rules.sh" && ok "syntax ebpf-rules.sh" || bad "syntax ebpf-rules.sh"
for f in tproxy.sh dataplane.sh v6fake.sh ebpf.sh ebpf-sup.sh ebpf-diag.sh apps.sh lib.sh; do
  [ -e "$REPO/files/scripts/$f" ] && bad "scripts/$f still shipped" || ok "scripts/$f removed"
done
grep -n 'dataplane\.sh\|tproxy\.sh\|v6fake\.sh' "$REPO/files/scripts/"*.sh "$REPO/native/concordd/src/"*.rs "$REPO"/*.sh 2>/dev/null \
  | grep -v '/ebpf-rules.sh:\|/customize.sh:\|tests/dataplane\.sh' > "$T/refs"
[ -s "$T/refs" ] && bad "scripts still call the removed scripts: $(tr '\n' ' ' < "$T/refs")" || ok "nothing calls tproxy.sh / dataplane.sh / v6fake.sh (only the upgrade clean-up names them)"
grep -q 'self.ebpf("up")' "$REPO/native/concordd/src/service.rs" && grep -q 'run_ebpf(&self.p, &\["up"\]' "$REPO/native/concordd/src/supervisor.rs" \
  && grep -q 'run_ebpf(c.p, &\["up"\]' "$REPO/native/concordd/src/api.rs" && grep -q 'c.arg("ebpf")' "$REPO/native/concordd/src/util.rs" \
  && ok "start / supervisor / panel bring up concordd ebpf" || bad "concordd ebpf not called"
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
grep -q '^use crate::apps' "$REPO/native/concordd/src/ebpf.rs" && grep -q 'pub fn pkg_uids' "$REPO/native/concordd/src/apps.rs" \
  && ok "concordd ebpf uses apps.rs (pkg_uids / app_filter)" || bad "apps.rs not used"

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
# the panel switches to ipv4 while running: concordd ebpf up (= down with the recorded address, up anew)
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
check_has "$D/run/service.log" "concordd ebpf down: by" "down: who stopped the data plane is logged"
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
check_has "$D/run/service.log" "concordd ebpf up: by test-runner; parents: " "start logged with its trigger (CONCORD_CALLER) and parent processes"
u=$(tr '\n' ' ' < "$D/run/kited/uids" 2>/dev/null)
[ "$u" = "10123 " ] && ok "uid file still written by up" || bad "uid file: '$u'"
dp down
check_has "$D/run/service.log" "concordd ebpf down: by (not set); parents: [0-9]" "no CONCORD_CALLER: parents still name the caller"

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
# the reset reaches the core's controller (a stand-in here): DELETE /connections, POST
# /cache/dns/flush, Bearer token from the token file, the answers' codes logged
if command -v python3 > /dev/null 2>&1; then
  setup; echo tok-dp-7 > "$D/token"
  cat > "$T/ctl.py" <<'PY'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def one(self):
        n = int(self.headers.get("Content-Length") or 0); b = self.rfile.read(n).decode() if n else ""
        with open(sys.argv[2], "a") as f: f.write("%s %s auth=%s body=%s\n" % (self.command, self.path, self.headers.get("Authorization"), b))
        self.send_response(204 if self.command == "DELETE" else 200); self.send_header("Content-Length", "0"); self.end_headers()
    do_DELETE = do_POST = do_GET = one
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
  : > "$T/ctl.log"; python3 "$T/ctl.py" "$CTLP" "$T/ctl.log" & CTLS=$!
  printf '%s\n' '{"event":"netchange","from":"table 1026: wlan0#26[10.0.0.2]","to":"table 1030: rmnet_data0#30[10.1.1.1]"}' > "$T/kited.events.in"
  sleep 0.5; dp up
  wait_for "$D/run/service.log" 60 "network changed: core connections closed (HTTP 204), DNS cache flushed (HTTP 200)" \
    && ok "netchange: the controller's answers logged" || bad "netchange: $(grep 'network changed' "$D/run/service.log")"
  check_has "$T/ctl.log" "DELETE /connections auth=Bearer tok-dp-7 body=$" "netchange: DELETE /connections with the token"
  check_has "$T/ctl.log" "POST /cache/dns/flush auth=Bearer tok-dp-7 body=$" "netchange: POST /cache/dns/flush with the token, empty body"
  dp down; kill "$CTLS" 2> /dev/null; wait "$CTLS" 2> /dev/null
else
  echo "skip netchange against a stand-in controller (no python3)"
fi
rm -f "$T/kited.events.in"

# diag: one paste with the network view
setup
ebpf diag > "$T/out" 2>&1
check_has "$T/out" "== ip -4 rule" "ebpf diag: ip rules"
check_has "$T/out" "== IPv4 default routes" "ebpf diag: default routes"
check_has "$T/out" "== settings" "ebpf diag: settings"
check_has "$T/out" "kited status stub" "ebpf diag: kited status"
check_has "$T/out" "== route to 1.1.1.1" "ebpf diag: current gateway"
grep -q '" eth", " v4-"' "$REPO/native/concordd/src/ebpf.rs" && grep -q '"eth", "v4-",' "$REPO/native/concordd/src/ebpf.rs" && ok "ebpf diag: tc filters of v4-* (464XLAT) listed" || bad "diag v4-*"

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

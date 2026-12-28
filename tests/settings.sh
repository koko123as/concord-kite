#!/bin/sh
# scripts/settings.def is the single definition of the settings (built into concordd): settings.ini
# defaults, migration of an installed settings.ini, reserved ranges for concordd ebpf / kited.
# `concordd settings ...` replaced scripts/settings.sh; tests/settings/*.ini are installed files of
# past versions, *.out / *.log what the old settings.sh made of them (migrated file / its output).
# Run from the repository root:  sh tests/settings.sh   (CONCORDD=path to the binary; also under
# mksh / busybox sh)
# shellcheck disable=SC2015
set -u
REPO=$(cd "$(dirname "$0")/.." && pwd)
. "$REPO/tests/helpers.sh"
B=${CONCORDD:-$REPO/native/concordd/target/release/concordd}
[ -x "$B" ] || { echo "concordd binary not found ($B)"; exit 1; }
T=$(mktemp -d "${TMPDIR:-/tmp}/set-test.XXXXXX")
trap 'rm -rf "$T"' EXIT
S="$B settings"

$S ini > "$T/ini"
cmp -s "$T/ini" "$REPO/files/settings.ini" && ok "files/settings.ini is generated from settings.def" \
  || { bad "files/settings.ini differs from 'concordd settings ini' (regenerate it)"; diff "$REPO/files/settings.ini" "$T/ini" | head -n 10; }
( . "$T/ini" ) && ok "generated settings.ini is valid sh" || bad "generated settings.ini does not source"
grep -q '^DATAPLANE' "$T/ini" && bad "settings.ini has DATAPLANE" || ok "settings.ini: no DATAPLANE"
[ "$($S schema)" -ge 2 ] && ok "schema version $($S schema)" || bad "schema"
[ "$($S default DNS_UPSTREAMS)" = "223.5.5.5 119.29.29.29 1.12.12.12" ] && ok "default DNS_UPSTREAMS" || bad "default DNS_UPSTREAMS: $($S default DNS_UPSTREAMS)"
case " $($S list RESERVED4) " in *" 192.168.0.0/16 "*) ok "RESERVED4 list" ;; *) bad "RESERVED4: $($S list RESERVED4)" ;; esac
case " $($S list RESERVED6) " in *" fe80::/10 ff00::/8 "*) ok "RESERVED6 list" ;; *) bad "RESERVED6" ;; esac
# every key line has a known type and flags; editable ones get a type the API validates
awk -F' [|] ' '/^#/ || /^@/ || /^[ \t]*$/ { next }
  NF < 4 { print "bad line: " $0; next }
  $2 !~ /^(bool|int:[0-9]+:[0-9]+(:.*)?|enum:[A-Za-z0-9_\/-]+|port|hex|str|ifaces|packages|ipv4list|ua|fake6)$/ { print "bad type: " $1 " " $2 }
  $3 !~ /^(-|(edit|ro|dp|regen|upd|restart)(,(edit|ro|dp|regen|upd|restart))*)$/ { print "bad flags: " $1 " " $3 }' \
  "$REPO/files/scripts/settings.def" > "$T/lint"
[ -s "$T/lint" ] && { bad "settings.def lint"; cat "$T/lint"; } || ok "settings.def lint"

# migration of an r8-fix28 style settings.ini: DATAPLANE + its comments dropped, DNS_PORT 1053,
# missing keys added with their comments, user values kept, second run changes nothing
cat > "$T/old.ini" <<'INI'
# old settings
SUB_URL=""
AUTO_START=0
# Data plane:
#   iptables = old
DATAPLANE=iptables
DNS_PORT=1053
SUB_UA="my-ua"
HOTSPOT_IFACES="ap+ wlan9"
INI
$S migrate "$T/old.ini" > "$T/log"
check_has "$T/log" "DATAPLANE removed" "migrate: DATAPLANE dropped"
check_not "$T/old.ini" "DATAPLANE\|iptables = old" "migrate: DATAPLANE and its comment lines gone"
check_has "$T/old.ini" '^DNS_PORT=1153$' "migrate: DNS_PORT 1053 -> 1153"
check_has "$T/old.ini" '^DNS_HIJACK=1$' "migrate: missing DNS_HIJACK on an old install = 1 (r5 rule)"
check_has "$T/old.ini" '^AUTO_START=0$' "migrate: user value kept"
check_has "$T/old.ini" '^SUB_UA="my-ua"$' "migrate: user UA kept"
check_has "$T/old.ini" '^HOTSPOT_IFACES="ap+ wlan9"$' "migrate: user ifaces kept"
check_has "$T/old.ini" '^GEO_UPDATE_HOURS=24$' "migrate: missing key added with its default"
check_has "$T/old.ini" '^EBPF_STEER_MARK=0x10000000$' "migrate: eBPF keys added"
check_has "$T/old.ini" 'experimental (needs IPV6_TPROXY=1)' "migrate: added key comes with its comment"
check_has "$T/old.ini" "^SETTINGS_SCHEMA=$($S schema)\$" "migrate: schema recorded"
n=$(grep -c '^[A-Z_]*=' "$T/old.ini"); m=$(grep -c '^[A-Z_]*=' "$T/ini")
[ "$n" = "$m" ] && ok "migrate: same keys as a fresh settings.ini ($n)" || bad "migrate: $n keys, fresh has $m"
cp "$T/old.ini" "$T/again.ini"; $S migrate "$T/again.ini" > "$T/log2"
[ -s "$T/log2" ] && bad "migrate: second run changed: $(cat "$T/log2")" || ok "migrate: idempotent"
cmp -s "$T/old.ini" "$T/again.ini" && ok "migrate: second run leaves the file alone" || bad "migrate: second run rewrote the file"
cp "$T/ini" "$T/fresh.ini"; $S migrate "$T/fresh.ini" > "$T/log3"
[ -s "$T/log3" ] && bad "migrate: fresh file changed: $(cat "$T/log3")" || ok "migrate: fresh settings.ini needs nothing"
( . "$T/old.ini" ) && ok "migrated file is valid sh" || bad "migrated file does not source"

# r8-fix31 (schema 3): FAKE6_PREFER added with its default (ipv4 = ULA fake address); a FAKE6 line
# written by hand is kept; the change of the fake address is reported for IPV6_FAKE=1
check_has "$T/old.ini" '^FAKE6_PREFER="ipv4"$' "migrate: FAKE6_PREFER added (ipv4)"
check_has "$T/old.ini" '^FAKE6=""$' "migrate: FAKE6 added empty (FAKE6_PREFER decides)"
check_has "$T/old.ini" 'RFC 6724' "migrate: FAKE6_PREFER comes with its comment"
cat > "$T/v2.ini" <<'INI'
IPV6_TPROXY=1
IPV6_FAKE=1
FAKE6=fd12:3456::1
SETTINGS_SCHEMA=2
INI
$S migrate "$T/v2.ini" > "$T/log4"
check_has "$T/v2.ini" '^FAKE6=fd12:3456::1$' "migrate 2->3: user's FAKE6 kept"
[ "$(grep -c '^FAKE6=' "$T/v2.ini")" = 1 ] && ok "migrate 2->3: no second FAKE6 line" || bad "migrate 2->3: FAKE6 twice"
check_has "$T/log4" "your own FAKE6 address is kept" "migrate 2->3: says the own address stays"
printf 'IPV6_FAKE=1\nSETTINGS_SCHEMA=2\n' > "$T/v2b.ini"; $S migrate "$T/v2b.ini" > "$T/log5"
check_has "$T/log5" "fd00:c0c0::1 (FAKE6_PREFER=ipv4" "migrate 2->3: IPV6_FAKE=1 install told about the new default address"
check_has "$T/v2b.ini" '^FAKE6_PREFER="ipv4"$' "migrate 2->3: existing install gets the default ipv4"
printf 'IPV6_FAKE=0\nSETTINGS_SCHEMA=2\n' > "$T/v2c.ini"; $S migrate "$T/v2c.ini" > "$T/log6"
check_not "$T/log6" "IPV6_FAKE:" "migrate 2->3: nothing said when IPV6_FAKE is off"
[ "$($S default FAKE6_PREFER)" = ipv4 ] && ok "default FAKE6_PREFER=ipv4" || bad "default FAKE6_PREFER"

# migration samples: installed settings.ini files of past versions, migrated exactly as the old
# settings.sh did (file byte for byte, output lines, exit status), and a second run changes nothing
for f in "$REPO"/tests/settings/*.ini; do
  n=$(basename "$f" .ini)
  cp "$f" "$T/s.ini"; $S migrate "$T/s.ini" > "$T/s.log" 2>&1; echo "rc=$?" >> "$T/s.log"
  if cmp -s "$T/s.ini" "$REPO/tests/settings/$n.out" && cmp -s "$T/s.log" "$REPO/tests/settings/$n.log"; then
    ok "migrate sample $n: same file and output as settings.sh"
  else
    bad "migrate sample $n"; diff "$REPO/tests/settings/$n.out" "$T/s.ini" | head -n 10; diff "$REPO/tests/settings/$n.log" "$T/s.log" | head -n 5
  fi
  $S migrate "$T/s.ini" > "$T/s2.log" 2>&1
  if [ -s "$T/s2.log" ]; then bad "migrate sample $n: second run: $(head -n 2 "$T/s2.log")"
  elif cmp -s "$T/s.ini" "$REPO/tests/settings/$n.out"; then ok "migrate sample $n: idempotent"
  else bad "migrate sample $n: second run rewrote the file"; fi
done
$S migrate "$T/nonexistent.ini" > "$T/o" 2> "$T/e"; rc=$?
[ "$rc" = 1 ] && [ ! -s "$T/o" ] && grep -q 'missing' "$T/e" && ok "migrate: missing file -> exit 1, nothing on stdout" || bad "migrate missing: rc=$rc $(cat "$T/o" "$T/e")"
$S bogus > "$T/o" 2> "$T/e"; rc=$?
[ "$rc" = 2 ] && grep -q '^usage: concordd settings ' "$T/e" && ok "unknown command -> usage, exit 2" || bad "bogus: rc=$rc"
[ -z "$($S default NO_SUCH_KEY)" ] && [ -z "$($S list NO_SUCH_LIST)" ] && ok "unknown key / list: empty" || bad "unknown key / list printed something"

# consumers read the definition instead of their own copies; settings.sh is gone
[ -e "$REPO/files/scripts/settings.sh" ] && bad "files/scripts/settings.sh still shipped" || ok "settings.sh removed (concordd settings)"
E=$REPO/native/concordd/src/ebpf.rs
grep -q 'settings::def_list(settings::DEF, "RESERVED4")' "$E" && grep -q 'settings::def_list(settings::DEF, "RESERVED6")' "$E" \
  && ok "concordd ebpf reads RESERVED4/6 from the settings definition" || bad "concordd ebpf keeps its own reserved lists"
grep -q '"10\.0\.0\.0/8\|"192\.168\.0\.0/16' "$E" && bad "concordd ebpf hard-codes a reserved range" || ok "concordd ebpf: no hard-coded reserved list"
grep -q 'settings.def' "$REPO/native/kited/build.rs" && ok "kited: DEFAULT_BYPASS generated from settings.def" || bad "kited: own DEFAULT_BYPASS"
grep -q 'crate::settings::migrate_file(' "$REPO/native/concordd/src/module.rs" && ok "concordd install migrates through concordd settings" || bad "concordd install: hand-written migration"
summary

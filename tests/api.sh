#!/bin/sh
# Contract tests for the panel HTTP API (GET/POST /cgi-bin/api?a=...): input -> expected status,
# content type and body. The compiled panel bundle depends on exactly these answers.
#   SERVER=daemon (default): concordd (native/concordd), CONCORDD=path to the binary
#   SERVER=cgi:              busybox httpd + the shell CGI of r8-fix29 (tests/api/cgi-r8-fix29),
#                            how the golden answers were recorded
# JSON bodies are compared by meaning (python3 json, key order free); keys listed for a case are
# only checked for presence (random ids). Heavy commands (`concordd service start/apply`) are a stub that
# records its calls (CONCORDD_SERVICE_CMD; the old CGI runs it as scripts/concord.sh); the module /
# core update and the Geo update talk to a fake bin/curl (it
# serves the databases already in run/, so the Geo answer stays "已是最新").
# UPDATE_GOLDEN=1 rewrites tests/api/golden/ (only with SERVER=cgi).  BENCH=1 prints latencies.
# shellcheck disable=SC2015
set -u
REPO=$(cd "$(dirname "$0")/.." && pwd)
. "$REPO/tests/helpers.sh"
SERVER=${SERVER:-daemon}
T=$(mktemp -d "${TMPDIR:-/tmp}/api-test.XXXXXX")
SRV_PID=
cleanup() { [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null; pkill -f "$T/" 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT
GOLD=$REPO/tests/api/golden
mkdir -p "$GOLD"
command -v curl > /dev/null 2>&1 || { echo "curl is needed"; exit 1; }
make_tools "$T/tools"
PORT=$((20000 + $$ % 20000))
TOK=0123456789abcdef0123456789abcdef

# ---------------------------------------------------------------- fixture
D=$T/data
mkdir -p "$D/scripts" "$D/run/ui/assets" "$D/profiles" "$D/override" "$D/www/cgi-bin" "$D/revisions" "$T/bin" "$T/sys"
cp "$REPO"/files/scripts/*.sh "$REPO"/files/scripts/*.mjs "$REPO"/files/scripts/*.awk "$D/scripts/" 2>/dev/null
[ -f "$REPO/files/scripts/settings.def" ] && cp "$REPO/files/scripts/settings.def" "$D/scripts/"
# heavy commands are stubs; revisions (read only) is the real one
CONCORDD_BIN=${CONCORDD:-$REPO/native/concordd/target/release/concordd}
cat > "$T/service-stub" <<EOF
#!/bin/sh
echo "service \$*" >> "$T/calls"
case "\$1" in
  revisions) CONCORD_DIR="$D" exec "$CONCORDD_BIN" service revisions ;;
  status) if [ -f "$T/core.running" ]; then echo "running pid 4242"; else echo stopped; fi ;;
  apply) echo "SAVED 核心未运行，启动时生效" ;;
  start) touch "$T/core.running"; echo "core started" ;;
  stop) rm -f "$T/core.running"; echo "core stopped" ;;
  restart) touch "$T/core.running"; echo "core started" ;;
  rollback) echo "OK 已回滚到 \$2" ;;
  diag) echo "diag report" > "$T/diag.txt" ;;
esac
exit 0
EOF
chmod 755 "$T/service-stub"; cp "$T/service-stub" "$D/scripts/concord.sh"
# bin/curl: a fake GitHub for concordd's update module (update.json / releases) and concordd geo
mkdir -p "$D/bin"; echo v0.1.1+3 > "$D/bin/concord.tag"
cat > "$D/bin/curl" <<EOF
#!/bin/sh
U=; prev=; out=
for a; do case "\$a" in http*) U=\$a ;; esac; [ "\$prev" = -o ] && out=\$a; prev=\$a; done
echo "curl \$U" >> "$T/calls"
case "\$U" in
  # Geo release: the same bytes as run/Country.mmdb / run/GeoSite.dat below, and their checksums (before
  # */releases*: the Geo release is under github.com/.../releases/download/latest)
  */country-lite.mmdb) head -c 1000 /dev/zero > "\$out" ;;
  */geosite.dat) head -c 2500 /dev/zero > "\$out" ;;
  */country-lite.mmdb.sha256sum) head -c 1000 /dev/zero | sha256sum > "\$out" ;;
  */geosite.dat.sha256sum) head -c 2500 /dev/zero | sha256sum > "\$out" ;;
  *update.json) echo '{"version":"v0.1.1+3-r8-fixTEST","versionCode":99,"zipUrl":"https://x.invalid/m.zip"}' > "\$out" ;;
  */releases*) echo '[{"tag_name":"v0.1.1+3","prerelease":false,"assets":[{"browser_download_url":"https://x.invalid/c-aarch64-unknown-linux-musl"}]}]' > "\$out" ;;
  *) echo "curl: (6) Could not resolve host" >&2; exit 6 ;;
esac
EOF
chmod 755 "$D/bin/curl"
# `concordd ebpf` (CONCORDD_EBPF_CMD): a stub that records its calls (the old CGI runs it as
# scripts/ebpf.sh)
printf '#!/bin/sh\necho "ebpf $* caller=$CONCORD_CALLER" >> "%s/calls"\nexit 0\n' "$T" > "$T/ebpf-stub"
chmod 755 "$T/ebpf-stub"; cp "$T/ebpf-stub" "$D/scripts/ebpf.sh"
printf '#!/bin/sh\necho "updater.sh $*" >> "%s/calls"\nexit 0\n' "$T" > "$D/scripts/updater.sh"
cp "$REPO/files/settings.ini" "$D/settings.ini"
sed -i "s/^WEB_PORT=.*/WEB_PORT=$PORT/" "$D/settings.ini"
echo "$TOK" > "$D/token"
printf 'LOG_LEVEL=info\nIPV6=0\nSNIFFER=1\n' > "$D/override/options"
printf 'id=concord_tproxy\nversion=v0.1.1+3-r8-fixTEST\nversionCode=99\n' > "$T/sys/module.prop"
printf 'com.a 10123 0 /data/user/0/com.a default 3003\ncom.android.x 1000 0 /data/system default 3003\nbad|pkg 1 0 x\ncom.b 10200 0 /data/user/0/com.b default 3003\n' > "$T/sys/packages.list"
touch -d '2026-01-01 00:00:00' "$T/sys/packages.list"
printf 'com.android.x\n' > "$D/run/syspkgs"; touch -d '2026-01-02 00:00:00' "$D/run/syspkgs"
printf '#!/bin/sh\necho "pm $*" >> "%s/calls"\ncase "$1 $2" in "list packages") echo package:com.android.x ;; "path com.c") echo package:/nonexistent.apk ;; esac\n' "$T" > "$T/bin/pm"
chmod 755 "$T/bin/pm" "$D/scripts/"*.sh
# profiles: one URL profile (current, with rules and a remote script), one pasted file
mkdir -p "$D/profiles/pa" "$D/profiles/pb"
printf 'name=机场 A\ntype=url\nmode=full\nupdated=1700000000\ninterval=24\nuserinfo=upload=1; download=2; total=1000; expire=1800000000\n' > "$D/profiles/pa/meta"
echo 'https://sub.example.com/a?token=s3cret' > "$D/profiles/pa/url"
cp "$REPO/tests/gen/fixtures/full.yaml" "$D/profiles/pa/config.yaml"
printf 'DOMAIN,a.example,PROXY\nMATCH,DIRECT\n' > "$D/profiles/pa/rules"
echo 'https://example.com/s.js' > "$D/profiles/pa/script_url"; echo 'const main = c => c' > "$D/profiles/pa/script.js"
printf 'name=本地 "quoted"\ntype=file\nmode=nodes\nupdated=1700000500\n' > "$D/profiles/pb/meta"
cp "$REPO/tests/gen/fixtures/nodes.yaml" "$D/profiles/pb/config.yaml"
printf 'pa\npb\n' > "$D/profiles/order"; echo pa > "$D/profiles/current"
# logs, resources, revisions, icons
printf 'core line 1\ncore line 2\ncore line 3\n' > "$D/run/concord.log"
head -c 1000 /dev/zero > "$D/run/Country.mmdb"; head -c 2500 /dev/zero > "$D/run/GeoSite.dat"
touch -d '2026-12-01 00:00:00 UTC' "$D/run/Country.mmdb" "$D/run/GeoSite.dat"
printf 'mixed-port: 0\n# rev a\n' > "$D/revisions/1766000000.yaml"; printf 'how=apply\nprofile=机场 A\n' > "$D/revisions/1766000000.meta"
printf 'mixed-port: 0\n# rev b\n' > "$D/revisions/1766100000.yaml"; printf 'how=start\nprofile=\n' > "$D/revisions/1766100000.meta"
cp "$D/revisions/1766100000.yaml" "$D/run/profile.gen.yaml"; echo 1766100000 > "$D/run/rev.cur"
mkdir -p "$D/run/icons"; printf '\211PNG\r\n\032\nfakepng' > "$D/run/icons/com.a.png"; : > "$D/run/icons/com.b.png.none"
printf 'RIFFxxxxWEBP' > "$D/run/icons/com.w.png"; touch "$D/run/icons.stamp"
printf '<!doctype html><title>panel</title>\n' > "$D/run/ui/index.html"; printf 'console.log(1)\n' > "$D/run/ui/assets/app.js"
cp "$D/settings.ini" "$T/settings.orig"

# ---------------------------------------------------------------- server
start_server() {
  case "$SERVER" in
    cgi)
      command -v busybox > /dev/null 2>&1 || { echo "busybox is needed for SERVER=cgi"; exit 1; }
      sed -e "s|^DIR=/data/adb/concord$|DIR=$D|" -e "s|/data/system/packages.list|$T/sys/packages.list|g" \
        -e "s|/data/adb/modules/concord_tproxy/module.prop|$T/sys/module.prop|g" -e "s|/sdcard/concord-diag.txt|$T/diag.txt|g" -e '1s|^#!/system/bin/sh|#!/bin/sh|' \
        "$REPO/tests/api/cgi-r8-fix29" > "$D/www/cgi-bin/api"
      chmod 755 "$D/www/cgi-bin/api"
      # ... and lib.sh helpers it used that only the migrated scripts needed (test-only copies of
      # the r8-fix32 lib.sh ones, sourced right after lib.sh)
      cat > "$T/cgi-compat.sh" <<'SH'
PROF=$DIR/profiles
OVR=$DIR/override
SUB_UA=${SUB_UA:-clash.meta}
meta_get() { [ -f "$PROF/$1/meta" ] && awk -F= -v k="$2" '$1==k{sub(/^[^=]*=/,""); print; exit}' "$PROF/$1/meta"; }
current_id() { _c=$(cat "$PROF/current" 2>/dev/null); [ -n "$_c" ] && [ -d "$PROF/$_c" ] && echo "$_c"; }
valid_id() { case "$1" in ''|*[!a-z0-9]*) return 1 ;; esac; [ ${#1} -le 16 ]; }
opt_get() { awk -F= -v k="$1" '$1==k{sub(/^[^=]*=/,""); print; exit}' "$OVR/options" 2>/dev/null; }
SH
      sed -i "s|^\. \"\$DIR/scripts/lib.sh\"\$|&; . \"$T/cgi-compat.sh\"|" "$D/www/cgi-bin/api"
      grep -q 'cgi-compat.sh' "$D/www/cgi-bin/api" || { echo "cgi: lib.sh line not found"; exit 1; }
      # the old CGI still calls the scripts that moved into concordd: test-only stand-ins
      _b=${CONCORDD:-$REPO/native/concordd/target/release/concordd}
      printf '#!/bin/sh\nCONCORD_DIR="%s" exec "%s" profile "$@"\n' "$D" "$_b" > "$D/scripts/profiles.sh"
      printf '#!/bin/sh\nCONCORD_DIR="%s" exec "%s" update "$@"\n' "$D" "$_b" > "$D/scripts/upgrade.sh"
      printf '#!/bin/sh\nCONCORD_DIR="%s" exec "%s" geo "$@"\n' "$D" "$_b" > "$D/scripts/geo.sh"
      for f in "$D/run/ui"/*; do ln -sf "$f" "$D/www/$(basename "$f")"; done
      printf 'A:127.0.0.1\nD:*\n.js:application/javascript\n' > "$D/www/httpd.conf"
      ( cd "$D/www" && PATH="$T/bin:$PATH" BB="$T/tools/bbwrap" exec busybox httpd -f -p "127.0.0.1:$PORT" -h "$D/www" -c "$D/www/httpd.conf" ) &
      SRV_PID=$! ;;
    daemon)
      _b=${CONCORDD:-$REPO/native/concordd/target/release/concordd}
      [ -x "$_b" ] || { echo "concordd binary not found ($_b); build native/concordd or set CONCORDD"; exit 1; }
      PATH="$T/bin:$PATH" BB="$T/tools/bbwrap" CONCORD_DIR="$D" CONCORD_PKG_LIST="$T/sys/packages.list" \
        CONCORD_MODULE_PROP="$T/sys/module.prop" CONCORD_DIAG_FILE="$T/diag.txt" CONCORD_NO_SUPERVISE=1 CONCORDD_SERVICE_CMD="$T/service-stub" CONCORDD_EBPF_CMD="$T/ebpf-stub" \
        "$_b" serve > "$T/daemon.log" 2>&1 &
      SRV_PID=$! ;;
    *) echo "SERVER=cgi|daemon"; exit 2 ;;
  esac
  _i=0; while [ $_i -lt 50 ]; do curl -s -o /dev/null "http://127.0.0.1:$PORT/" && return 0; sleep 0.1; _i=$((_i + 1)); done
  echo "server did not start"; cat "$T/daemon.log" 2>/dev/null; exit 1
}
start_server
# service.log after the start (the daemon logs its own start there)
: > "$D/run/service.log"
i=1; while [ $i -le 5 ]; do echo "[2026-12-28 10:00:0$i] line $i token $TOK url https://sub.example.com/x?k=1 local http://127.0.0.1:9090/ok" >> "$D/run/service.log"; i=$((i + 1)); done

# ---------------------------------------------------------------- requests
# req NAME METHOD QUERY [BODY] [IGNORE_KEYS] -- with headers from $H_HOST $H_ORIGIN $H_TOKEN
H_HOST=; H_ORIGIN=; H_TOKEN=$TOK
req() {
  _n=$1; _m=$2; _q=$3; _b=${4:-}; _ign=${5:-}
  set -- -s -o "$T/body" -D "$T/hdr" -X "$_m"
  [ -n "$H_HOST" ] && set -- "$@" -H "Host: $H_HOST"
  [ -n "$H_ORIGIN" ] && set -- "$@" -H "Origin: $H_ORIGIN"
  [ -n "$H_TOKEN" ] && set -- "$@" -H "X-Token: $H_TOKEN"
  [ "$_m" = POST ] && set -- "$@" --data-binary "$_b" -H 'Content-Type: text/plain'
  curl "$@" "http://127.0.0.1:$PORT$_q"
  _st=$(head -n 1 "$T/hdr" | tr -d '\r' | cut -d' ' -f2)
  _ct=$(grep -i '^content-type:' "$T/hdr" | head -n 1 | tr -d '\r' | sed 's/^[^:]*: *//')
  if [ "${UPDATE_GOLDEN:-0}" = 1 ]; then
    printf '%s\n%s\n' "$_st" "$_ct" > "$GOLD/$_n.meta"; cp "$T/body" "$GOLD/$_n.body"; ok "$_n (golden written)"; return
  fi
  [ -f "$GOLD/$_n.meta" ] || { bad "$_n: no golden"; return; }
  _f=
  [ "$_st" = "$(sed -n 1p "$GOLD/$_n.meta")" ] || _f="$_f status $_st, want $(sed -n 1p "$GOLD/$_n.meta")"
  [ "$_ct" = "$(sed -n 2p "$GOLD/$_n.meta")" ] || _f="$_f content-type '$_ct', want '$(sed -n 2p "$GOLD/$_n.meta")'"
  case "$_ct" in
    application/json*)
      python3 - "$GOLD/$_n.body" "$T/body" "$_ign" "$NEW_KEYS" > "$T/cmp" 2>&1 <<'PY' || _f="$_f body: $(head -c 400 "$T/cmp")"
import json, sys
want, got, ign = sys.argv[1], sys.argv[2], [k for k in sys.argv[3].split(",") if k]
new = [k for k in sys.argv[4].split(",") if k]
def load(p):
    with open(p, encoding="utf-8") as f: return json.load(f)
w, g = load(want), load(got)
def strip(o):
    if isinstance(o, dict):
        return {k: ("<present>" if k in ign else strip(v)) for k, v in o.items() if k not in new}
    if isinstance(o, list): return [strip(x) for x in o]
    return o
if strip(w) != strip(g):
    print("want", json.dumps(strip(w), ensure_ascii=False, sort_keys=True)); print("got ", json.dumps(strip(g), ensure_ascii=False, sort_keys=True)); sys.exit(1)
PY
      ;;
    *) cmp -s "$T/body" "$GOLD/$_n.body" || _f="$_f body differs: $(head -c 200 "$T/body")" ;;
  esac
  case "$_ct" in application/json*|text/plain*)
    grep -qi '^cache-control: no-store' "$T/hdr" && grep -qi '^x-content-type-options: nosniff' "$T/hdr" || _f="$_f missing no-store/nosniff headers" ;;
  esac
  if [ -z "$_f" ]; then ok "$_n"; else bad "$_n:$_f"; fi
}
A=/cgi-bin/api
# keys concordd added after the shell CGI the goldens were recorded with (additions only): not
# compared when SERVER=cgi (that CGI is frozen at r8-fix29)
# configAt (the generated profile's mtime) depends on when the test ran: present, never compared
NEW_KEYS=configAt
[ "$SERVER" = cgi ] && NEW_KEYS="fake6,FAKE6_PREFER,configAt,PROBE_PORT"

# access checks
H_TOKEN=; req auth-no-token GET "$A?a=status"
H_TOKEN=wrong; req auth-bad-token GET "$A?a=status"
H_TOKEN=$TOK; H_HOST="evil.example:$PORT"; req auth-bad-host GET "$A?a=status"
H_HOST="localhost:$PORT"; req auth-localhost GET "$A?a=status"
H_HOST=; H_ORIGIN="http://evil.example"; req auth-bad-origin GET "$A?a=status"
H_ORIGIN="http://localhost:$PORT"; req auth-origin-ok GET "$A?a=status"
H_ORIGIN=
req unknown-action GET "$A?a=nope"
req bad-id GET "$A?a=profile_get&id=../x"
req core-get GET "$A?a=core&op=start"
req core-bad-op POST "$A?a=core&op=boom"

# read-only actions
req status GET "$A?a=status"
req settings GET "$A?a=settings" "" "WEB_PORT"
req options GET "$A?a=options"
req profiles GET "$A?a=profiles"
req profile-get GET "$A?a=profile_get&id=pa"
req profile-get-missing GET "$A?a=profile_get&id=zz"
req profile-get-noid GET "$A?a=profile_get"
req profile-yaml GET "$A?a=profile_yaml&id=pb"
req rules GET "$A?a=rules&id=pa"
req script GET "$A?a=script&id=pa"
req groups GET "$A?a=groups&id=pa"
req groups-nodes GET "$A?a=groups&id=pb"
req logs-default GET "$A?a=logs"
req logs-core-2 GET "$A?a=logs&f=core&n=2"
req logs-n-junk GET "$A?a=logs&f=web&n=x9"
req resources GET "$A?a=resources"
req revisions GET "$A?a=revisions"
req apps GET "$A?a=apps"
req appicon-png GET "$A?a=appicon&p=com.a"
req appicon-webp GET "$A?a=appicon&p=com.w"
req appicon-none GET "$A?a=appicon&p=com.b"
req appicon-bad GET "$A?a=appicon&p=../x"
req appicon-noapk GET "$A?a=appicon&p=com.c"
req update-check GET "$A?a=update&op=check"
req update-bad-channel GET "$A?a=update&channel=beta"

# settings writes: everything is validated before anything is written
req settings-bad-bool POST "$A?a=settings" "AUTO_START=2"
req settings-ro-key POST "$A?a=settings" "WEB_PORT=1"
req settings-bad-second POST "$A?a=settings" "SUB_UA=ok-ua
GEO_UPDATE_HOURS=5"
cmp -s "$D/settings.ini" "$T/settings.orig" && ok "settings: nothing written when a later line is invalid" || bad "settings: partial write"
req settings-hours-big POST "$A?a=settings" "GEO_UPDATE_HOURS=169"
req settings-interval POST "$A?a=settings" "HEALTH_MIN_INTERVAL=59"
req settings-app-mode POST "$A?a=settings" "APP_MODE=all"
req settings-dns POST "$A?a=settings" "DNS_UPSTREAMS=dns.google"
req settings-ua-dollar POST "$A?a=settings" 'SUB_UA=a$b'
req settings-ua-empty POST "$A?a=settings" "SUB_UA="
req settings-ifaces POST "$A?a=settings" "HOTSPOT_IFACES=ap+ wl;an"
req settings-pkgs POST "$A?a=settings" "BYPASS_PACKAGES=com.a com/b"
if [ "$SERVER" = daemon ]; then   # r8-fix31 keys (the r8-fix29 CGI does not know them)
  req settings-fake6-prefer-bad POST "$A?a=settings" "FAKE6_PREFER=auto"
  req settings-fake6-raw POST "$A?a=settings" "FAKE6=fd00::1"
fi
req settings-dataplane POST "$A?a=settings" "DATAPLANE=iptables"
grep -q '^DATAPLANE' "$D/settings.ini" && bad "settings: DATAPLANE written" || ok "settings: DATAPLANE never written"
req settings-write POST "$A?a=settings" "SUB_UA=test-ua
DATAPLANE=ebpf
AUTO_START=1
GEO_UPDATE_HOURS=48"
grep -q '^SUB_UA="test-ua"$' "$D/settings.ini" && grep -q '^GEO_UPDATE_HOURS="48"$' "$D/settings.ini" && ok "settings: values written quoted" || bad "settings: not written"
req settings-after GET "$A?a=settings" "" "WEB_PORT"
req settings-subdns POST "$A?a=settings" "SUB_DNS=1"
check_has "$T/calls" "service apply" "settings: SUB_DNS change applies the profile"
: > "$T/calls"; touch "$T/core.running"
# a real sleep binary (busybox sh may answer `command -v sleep` with its builtin applet name)
SLEEP_BIN=$(IFS=:; for d in $PATH; do case $d in "$T"*) continue ;; esac; [ -x "$d/sleep" ] && { echo "$d/sleep"; break; }; done)
cp "$SLEEP_BIN" "$T/bin/concord-fake"; "$T/bin/concord-fake" 300 & FAKE=$!; echo $FAKE > "$D/run/concord.pid"
req status-running GET "$A?a=status" "" "pid"
req settings-dp-key POST "$A?a=settings" "BLOCK_IPV6=0"
check_has "$T/calls" "ebpf up" "settings: data plane key re-applies eBPF while the core runs"
if [ "$SERVER" = daemon ]; then
  : > "$T/calls"
  req settings-fake6-prefer POST "$A?a=settings" "FAKE6_PREFER=ipv6"
  grep -q '^FAKE6_PREFER="ipv6"$' "$D/settings.ini" && ok "settings: FAKE6_PREFER written" || bad "settings: FAKE6_PREFER not written"
  check_has "$T/calls" "ebpf up" "settings: FAKE6_PREFER re-applies eBPF (down with the old address, up with the new)"
  check_has "$T/calls" "caller=concordd api:settings" "settings: scripts get CONCORD_CALLER=api:settings"
fi
kill $FAKE; rm -f "$T/core.running" "$D/run/concord.pid"
req settings-crlf POST "$A?a=settings" "$(printf 'KEEPALIVE_TUNE=0\r\n')"
grep -q '^KEEPALIVE_TUNE="0"$' "$D/settings.ini" && ok "settings: CRLF body" || bad "settings: CRLF body"

# options
req options-bad-level POST "$A?a=options" "LOG_LEVEL=loud"
req options-bad-v6 POST "$A?a=options" "LOG_LEVEL=info
IPV6=2"
req options-write POST "$A?a=options" "LOG_LEVEL=debug
IPV6=1
SNIFFER=0
SUB_DNS=0"
[ "$(cat "$D/override/options")" = "$(printf 'LOG_LEVEL=debug\nIPV6=1\nSNIFFER=0')" ] && ok "options: file written" || bad "options: $(cat "$D/override/options")"
req options-after GET "$A?a=options"

# profiles (concordd's profile module does the work)
req profile-select-missing POST "$A?a=profile_select&id=zz"
req profile-select POST "$A?a=profile_select&id=pb"
[ "$(cat "$D/profiles/current")" = pb ] && ok "profile_select: current switched" || bad "profile_select"
req profile-set POST "$A?a=profile_set&id=pb&name=%E6%96%B0%E5%90%8D&interval=12" ""
req profile-set-badinterval POST "$A?a=profile_set&id=pb&interval=99999" ""
req rules-post POST "$A?a=rules&id=pb" "DOMAIN,x.example,DIRECT
# comment
junk"
[ "$(cat "$D/profiles/pb/rules")" = "DOMAIN,x.example,DIRECT" ] && ok "rules: stored" || bad "rules: $(cat "$D/profiles/pb/rules")"
req profile-yaml-bad POST "$A?a=profile_yaml&id=pb" "hello: world"
req profile-add-yaml POST "$A?a=profile_add&kind=yaml&name=Pasted&mode=full" "proxies:
  - {name: x, type: socks5, server: 127.0.0.1, port: 1}" "id"
req profile-add-badmode POST "$A?a=profile_add&kind=yaml&name=P&mode=weird" "proxies: []"
req profile-delete POST "$A?a=profile_delete&id=pa"
[ -d "$D/profiles/pa" ] && bad "profile_delete: still there" || ok "profile_delete: removed"
req profiles-after GET "$A?a=profiles" "" "id,updated"
req apply POST "$A?a=apply"
req apply-get GET "$A?a=apply"
req revisions-rollback POST "$A?a=revisions&ts=1766000000"
req revisions-rollback-nots POST "$A?a=revisions"
req geo-update POST "$A?a=geo_update"
req update-module POST "$A?a=update&op=module"
req core-restart POST "$A?a=core&op=restart"
req diag POST "$A?a=diag"

# static panel files (same server)
H_TOKEN=
curl -s -o "$T/idx" -w '%{http_code}' "http://127.0.0.1:$PORT/" > "$T/code"
[ "$(cat "$T/code")" = 200 ] && grep -q '<title>panel' "$T/idx" && ok "static: / serves index.html" || bad "static: / ($(cat "$T/code"))"
curl -s -D "$T/h" -o "$T/js" "http://127.0.0.1:$PORT/assets/app.js"
grep -qi '^content-type: application/javascript' "$T/h" && ok "static: .js content type" || bad "static: .js type $(grep -i content-type "$T/h")"
[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/nope.js")" = 404 ] && ok "static: 404" || bad "static: missing file not 404"
if [ "$SERVER" = daemon ]; then
  printf 'self.addEventListener("install",()=>{})\n' > "$D/run/ui/sw.js"
  for f in / /index.html /sw.js; do
    curl -s -D "$T/h" -o /dev/null "http://127.0.0.1:$PORT$f"
    grep -qi '^cache-control: no-cache' "$T/h" && ok "static: $f sent with Cache-Control: no-cache" || bad "static: $f may be cached"
  done
  curl -s -D "$T/h" -o /dev/null "http://127.0.0.1:$PORT/assets/app.js"
  grep -qi '^cache-control: public, max-age=31536000, immutable' "$T/h" && ok "static: hashed assets cacheable" || bad "static: assets cache header"
  [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/../settings.ini")" = 404 ] && ok "static: no way out of run/ui" || bad "static: path traversal"
  [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/assets/%2e%2e/%2e%2e/settings.ini")" = 404 ] && ok "static: no way out of run/ui (encoded)" || bad "static: encoded traversal"
fi

# ---------------------------------------------------------------- latency (BENCH=1)
if [ "${BENCH:-0}" = 1 ]; then
  # in-process client, so the number is the server's own cost (no curl start per request)
  python3 - "$PORT" "$TOK" "$SERVER" <<'PY'
import http.client, sys, time
port, tok, srv = int(sys.argv[1]), sys.argv[2], sys.argv[3]
for a in ("status", "settings", "apps", "profiles", "logs"):
    n = 50; ts = []
    for _ in range(n):
        t = time.perf_counter(); c = http.client.HTTPConnection("127.0.0.1", port)
        c.request("GET", "/cgi-bin/api?a=" + a, headers={"X-Token": tok}); r = c.getresponse(); r.read(); c.close()
        ts.append((time.perf_counter() - t) * 1000)
    ts.sort()
    print("bench %-6s %-9s median %.2f ms  p90 %.2f ms" % (srv, a, ts[n // 2], ts[int(n * 0.9)]))
PY
fi
summary

#!/bin/sh
# End-to-end test of the web panel (panel/, built into files/run/ui): a real concordd with fake
# module dirs (like tests/api.sh: heavy `concordd service` commands are stubs, profiles are concordd's own), a mock core
# controller (tests/panel/mock-controller.mjs), and headless Chromium (Python Playwright) driving
# the panel through every call path. Fails on any browser console error or unexpected failed
# request. Needs: CONCORDD (binary), node, python3 with playwright + chromium, curl.
#   SHOTS=DIR  also save screenshots (390x844, light and dark) to DIR
# shellcheck disable=SC2015
set -u
REPO=$(cd "$(dirname "$0")/.." && pwd)
. "$REPO/tests/helpers.sh"
UI=$REPO/files/run/ui
[ -f "$UI/index.html" ] || { echo "files/run/ui/index.html missing: build the panel first (cd panel && npm ci && npm run build, then copy dist)"; exit 1; }
CONCORDD=${CONCORDD:-$REPO/native/concordd/target/release/concordd}
[ -x "$CONCORDD" ] || { echo "concordd binary not found ($CONCORDD); set CONCORDD"; exit 1; }
for c in node python3 curl; do command -v $c > /dev/null 2>&1 || { echo "$c is needed"; exit 1; }; done
python3 -c 'import playwright' 2> /dev/null || { echo "python3 playwright is needed (pip install playwright && python3 -m playwright install chromium)"; exit 1; }

T=$(mktemp -d "${TMPDIR:-/tmp}/panel-e2e.XXXXXX")
PIDS=
cleanup() { for p in $PIDS; do kill "$p" 2>/dev/null; done; [ -f "$T/data/run/concord.pid" ] && kill "$(cat "$T/data/run/concord.pid")" 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT
make_tools "$T/tools"
WEB_PORT=$((21000 + $$ % 9000))
CTL_PORT=$((WEB_PORT + 10000))
TOK=e2e0123456789abcdef0123456789ab

# ---------------------------------------------------------------- fixture (see tests/api.sh)
D=$T/data
mkdir -p "$D/scripts" "$D/run" "$D/profiles" "$D/override" "$D/revisions" "$D/bin" "$T/bin" "$T/sys"
cp "$REPO"/files/scripts/*.sh "$REPO"/files/scripts/*.mjs "$REPO/files/scripts/settings.def" "$D/scripts/"
cp "$REPO/files/scripts/profile.default.yaml" "$D/scripts/" 2>/dev/null
cp -R "$UI" "$D/run/ui"
# the fake core: a copy of sleep named concord (status reads /proc/PID/cmdline)
cp "$(command -v sleep)" "$T/bin/concord"
# `concordd service` (CONCORDD_SERVICE_CMD): heavy commands are stubs, revisions and diag are real
cat > "$T/service-stub" <<EOF
#!/bin/sh
echo "service \$*" >> "$T/calls"
start() { "$T/bin/concord" 100000 > /dev/null 2>&1 & echo \$! > "$D/run/concord.pid"; echo "core started"; }
stop() { [ -f "$D/run/concord.pid" ] && kill "\$(cat "$D/run/concord.pid")" 2>/dev/null; rm -f "$D/run/concord.pid"; echo "core stopped"; }
case "\$1" in
  revisions) exec "$CONCORDD" service revisions ;;
  status) if [ -f "$D/run/concord.pid" ]; then echo "running pid \$(cat "$D/run/concord.pid")"; else echo stopped; fi ;;
  apply) echo "OK 已热重载" ;;
  start) start ;;
  stop) [ -f "$T/stop.hang" ] && { ( sleep 1004 ) & sleep 1004; }; stop ;;
  restart) stop > /dev/null; start ;;
  rollback) echo "OK 已回滚到 \$2" ;;
  # the real report (fake toybox / ip / ping in $T/bin: UDP nc never answers, no -q), or one that
  # never ends while $T/diag.hang exists
  diag) [ -f "$T/diag.hang" ] && { ( sleep 1003 ) & sleep 1003; }
        exec "$CONCORDD" service diag ;;
esac
exit 0
EOF
chmod 755 "$T/service-stub"
# bin/curl: a fake GitHub for concordd's updates (update.json / releases / the module zip and its
# .sha256) and for the Geo release (newer Country.mmdb / GeoSite.dat than run/ has, with their
# .sha256sum; concordd geo): answers at once, hangs ($T/check.hang), fails for both parts ($T/check.fail) or for the
# core only ($T/check.partial); anything else (subscriptions) is the host's curl
REAL_CURL=$(command -v curl)
# the newer module the fake update.json points at: a zip with a module.prop, and its sha256
mkdir -p "$T/gh"
python3 - "$T/gh/m.zip" <<'MKZIP' || { echo "making m.zip failed"; exit 1; }
import hashlib, sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("module.prop", "id=concord_tproxy\nversion=r8-fix31\nversionCode=100\n")
with open(sys.argv[1], "rb") as f, open(sys.argv[1] + ".sha256", "w") as o:
    o.write(hashlib.sha256(f.read()).hexdigest() + "  m.zip\n")
MKZIP
cat > "$D/bin/curl" <<EOF
#!/bin/sh
U=; prev=; out=
for a; do case "\$a" in *update.json|*/releases*|*/m.zip|*/m.zip.sha256|*/country-lite.mmdb*|*/geosite.dat*) U=\$a ;; esac; [ "\$prev" = -o ] && out=\$a; prev=\$a; done
[ -n "\$U" ] || exec "$REAL_CURL" "\$@"
echo "curl \$U" >> "$T/calls"
case "\$U" in
  */country-lite.mmdb) printf 'country v2' > "\$out"; exit 0 ;;
  */geosite.dat) printf 'geosite v2' > "\$out"; exit 0 ;;
  */country-lite.mmdb.sha256sum) printf 'country v2' | sha256sum > "\$out"; exit 0 ;;
  */geosite.dat.sha256sum) printf 'geosite v2' | sha256sum > "\$out"; exit 0 ;;
esac
[ -f "$T/check.hang" ] && { ( sleep 1002 ) & sleep 1002; }
t28() { echo "curl: (28) Connection timed out after 8001 milliseconds" >&2; exit 28; }
[ -f "$T/check.fail" ] && t28
case "\$U" in
  *update.json) echo '{"version":"r8-fix31","versionCode":100,"zipUrl":"https://x.invalid/m.zip"}' > "\$out" ;;
  */m.zip) cp "$T/gh/m.zip" "\$out" ;;
  */m.zip.sha256) cp "$T/gh/m.zip.sha256" "\$out" ;;
  *) [ -f "$T/check.partial" ] && t28
     echo '[{"tag_name":"v0.1.1+3","prerelease":false,"assets":[{"browser_download_url":"https://x.invalid/c-aarch64-unknown-linux-musl"}]}]' > "\$out" ;;
esac
EOF
chmod 755 "$D/bin/curl"; echo v0.1.1+3 > "$D/bin/concord.tag"
# `concordd ebpf` (CONCORDD_EBPF_CMD): a stub that records its calls
printf '#!/bin/sh\necho "ebpf $*" >> "%s/calls"\nexit 0\n' "$T" > "$T/ebpf-stub"; chmod 755 "$T/ebpf-stub"
# the root manager's installer for the module upgrade (concordd update module): records the call,
# checks it got the verified zip
cat > "$T/bin/ksud" <<EOF
#!/bin/sh
echo "ksud \$1 \$2" >> "$T/calls"
[ "\$1 \$2" = "module install" ] && cmp -s "\$3" "$T/gh/m.zip" || { echo "ksud: bad call \$*"; exit 1; }
echo "module installed"
EOF
chmod 755 "$T/bin/ksud"
chmod 755 "$D/scripts/"*.sh
# subscriptions are downloaded by concordd (profile worker, run as the caller here: PROFILE_NO_DROP)
# with the host's curl (no DoH; bin/curl above)
cp "$REPO/files/settings.ini" "$D/settings.ini"
PROBE_PORT=$((WEB_PORT + 20000))
sed -i -e "s/^WEB_PORT=.*/WEB_PORT=$WEB_PORT/" -e "s/^CONTROLLER_PORT=.*/CONTROLLER_PORT=$CTL_PORT/" -e "s/^PROBE_PORT=.*/PROBE_PORT=$PROBE_PORT/" "$D/settings.ini"
echo "$TOK" > "$D/token"
printf 'LOG_LEVEL=info\nIPV6=0\nSNIFFER=1\n' > "$D/override/options"
printf 'id=concord_tproxy\nversion=v0.1.1+3-r8-fixE2E\nversionCode=99\n' > "$T/sys/module.prop"
printf 'com.example.chat 10123 0 /data/user/0/com.example.chat default 3003\ncom.android.settings 1000 0 /data/system default 3003\ncom.example.video 10200 0 /data/user/0/com.example.video default 3003\n' > "$T/sys/packages.list"
printf 'com.android.settings\n' > "$D/run/syspkgs"; touch "$D/run/syspkgs"
# icons and labels come from test APKs (tests/apk/mkapk.py) through a fake pm: no BB, no icon
# cache (chat: PNG + label 聊天, video: adaptive icon -> WebP, settings: framework icon -> none)
python3 "$REPO/tests/apk/mkapk.py" "$T/apk" || { echo "mkapk.py failed"; exit 1; }
cat > "$T/bin/pm" <<EOF
#!/bin/sh
echo "pm \$*" >> "$T/calls"
case "\$*" in
  "list packages -s") echo package:com.android.settings ;;
  "list packages -f") echo "package:$T/apk/chat.apk=com.example.chat"; echo "package:$T/apk/video.apk=com.example.video"; echo "package:$T/apk/plain.apk=com.android.settings" ;;
esac
EOF
chmod 755 "$T/bin/pm"
# what `concordd service diag` runs: a toybox nc without -q whose UDP query never gets an answer (the
# r8-fix31 hang), TCP probes refused; ip / iptables / ping answer at once
cat > "$T/bin/toybox" <<'EOF'
#!/bin/sh
[ "$1" = nc ] || exit 1
shift
case " $* " in *" --help "*) echo "usage: nc [-46ELlntUu] [-pWw #] [-s addr] {IPADDR PORTNUM|-f FILENAME}"; exit 0 ;; esac
case " $* " in *" -u "*) exec sleep 1000 ;; esac
echo "nc: connect: Connection refused" >&2; exit 1
EOF
for c in ip iptables ip6tables; do printf '#!/bin/sh\necho "fake %s $*"\n' "$c" > "$T/bin/$c"; done
printf '#!/bin/sh\necho "PING $4: unknown host"; exit 2\n' > "$T/bin/ping"
chmod 755 "$T/bin/toybox" "$T/bin/ip" "$T/bin/iptables" "$T/bin/ip6tables" "$T/bin/ping"
mkdir -p "$D/profiles/pa"
printf 'name=机场 A\ntype=url\nmode=full\nupdated=1766800000\ninterval=24\nuserinfo=upload=1073741824; download=21474836480; total=107374182400; expire=1900000000\n' > "$D/profiles/pa/meta"
echo "http://127.0.0.1:$CTL_PORT/sub.yaml" > "$D/profiles/pa/url"
cp "$REPO/tests/gen/fixtures/full.yaml" "$D/profiles/pa/config.yaml"
printf 'DOMAIN-SUFFIX,a.example,PROXY\n' > "$D/profiles/pa/rules"
printf 'pa\n' > "$D/profiles/order"; echo pa > "$D/profiles/current"
printf 'mixed-port: 0\n# rev a\n' > "$D/revisions/1766000000.yaml"; printf 'how=apply\nprofile=机场 A\n' > "$D/revisions/1766000000.meta"
printf 'mixed-port: 0\n# rev b\n' > "$D/revisions/1766100000.yaml"; printf 'how=start\nprofile=机场 A\n' > "$D/revisions/1766100000.meta"
cp "$D/revisions/1766100000.yaml" "$D/run/profile.gen.yaml"; echo 1766100000 > "$D/run/rev.cur"
head -c 2000 /dev/zero > "$D/run/Country.mmdb"; head -c 5000 /dev/zero > "$D/run/GeoSite.dat"
# the automatic Geo update is not due (only the panel's 全部更新 downloads the newer databases)
date +%s > "$D/run/geo.stamp"
printf 'core line 1\ncore line 2\n' > "$D/run/concord.log"
printf '[2026-12-28 10:00:00] module started\n' > "$D/run/service.log"
: > "$T/calls"; : > "$T/ctl-calls"

# ---------------------------------------------------------------- servers
node "$REPO/tests/panel/mock-controller.mjs" "$CTL_PORT" "$TOK" "$T/ctl-calls" "$REPO/tests/gen/fixtures/full.yaml" > "$T/mock.log" 2>&1 &
PIDS="$PIDS $!"
# the core's probe listener: the exit address follows the node selected in PROXY
python3 "$REPO/tests/panel/mock-probe.py" "$PROBE_PORT" "$TOK" "$CTL_PORT" "$T" "$T/probe.log" > "$T/probe.out" 2>&1 &
PIDS="$PIDS $!"
# no BB in concordd's environment (on the phone it never had one: the r8-fix31 icon bug); concordd
# and the scripts need no busybox
mkdir -p "$T/js"
PATH="$T/bin:$PATH" CURL_NO_DOH=1 PROFILE_NO_DROP=1 CONCORD_JS_TMP="$T/js" CONCORD_DIR="$D" CONCORDD_LIMIT_DIAG=25 CONCORDD_LIMIT_CHECK=4 CONCORDD_LIMIT_STOP=4 CONCORD_PKG_LIST="$T/sys/packages.list" \
  CONCORD_MODULE_PROP="$T/sys/module.prop" CONCORD_DIAG_FILE="$T/diag.txt" CONCORD_NO_SUPERVISE=1 CONCORDD_SERVICE_CMD="$T/service-stub" CONCORDD_EBPF_CMD="$T/ebpf-stub" \
  "$CONCORDD" serve > "$T/daemon.log" 2>&1 &
PIDS="$PIDS $!"
i=0; while [ $i -lt 50 ]; do curl -s -o /dev/null "http://127.0.0.1:$WEB_PORT/" && curl -s -o /dev/null "http://127.0.0.1:$CTL_PORT/version" && break; sleep 0.1; i=$((i + 1)); done
[ $i -lt 50 ] || { echo "servers did not start"; cat "$T/daemon.log" "$T/mock.log"; exit 1; }

# SERVE=SECONDS: only keep the servers up (for looking at the panel by hand)
if [ -n "${SERVE:-}" ]; then echo "panel http://127.0.0.1:$WEB_PORT/#/?token=$TOK (data $D)"; sleep "$SERVE"; exit 0; fi

# ---------------------------------------------------------------- browser
WEB_PORT=$WEB_PORT TOKEN=$TOK DATA=$D CALLS=$T/calls FLAGS=$T CTL_CALLS=$T/ctl-calls SHOTS=${SHOTS:-} \
  python3 "$REPO/tests/panel/e2e.py" > "$T/e2e.out" 2>&1
rc=$?
while IFS= read -r l; do
  case "$l" in ok\ *) ok "${l#ok   }" ;; FAIL\ *) bad "${l#FAIL }" ;; *) echo "$l" ;; esac
done < "$T/e2e.out"
[ $rc -eq 0 ] || { [ "$FAIL" -gt 0 ] || bad "e2e.py exited with $rc"; echo "--- daemon.log"; tail -n 20 "$T/daemon.log"; echo "--- calls"; cat "$T/calls"; }
summary

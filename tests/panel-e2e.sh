#!/bin/sh
# End-to-end test of the web panel (panel/, built into files/run/ui): a real concordd with fake
# module dirs (like tests/api.sh: heavy scripts are stubs, profiles.sh is real), a mock core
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
sed "s|^DIR=/data/adb/concord$|DIR=$D|" "$REPO/files/scripts/concord.sh" > "$D/scripts/concord.real.sh"
cat > "$D/scripts/concord.sh" <<EOF
#!/bin/sh
echo "concord.sh \$*" >> "$T/calls"
start() { "$T/bin/concord" 100000 > /dev/null 2>&1 & echo \$! > "$D/run/concord.pid"; echo "core started"; }
stop() { [ -f "$D/run/concord.pid" ] && kill "\$(cat "$D/run/concord.pid")" 2>/dev/null; rm -f "$D/run/concord.pid"; echo "core stopped"; }
case "\$1" in
  revisions) exec sh "$D/scripts/concord.real.sh" revisions ;;
  status) if [ -f "$D/run/concord.pid" ]; then echo "running pid \$(cat "$D/run/concord.pid")"; else echo stopped; fi ;;
  apply) echo "OK 已热重载" ;;
  start) start ;;
  stop) stop ;;
  restart) stop > /dev/null; start ;;
  rollback) echo "OK 已回滚到 \$2" ;;
  diag) printf 'diag report\\n-- 1 bypass core OK\\n' > "$T/diag.txt" ;;
esac
exit 0
EOF
printf '#!/bin/sh\necho "geo.sh $*" >> "%s/calls"\necho "OK Geo 数据已更新"\n' "$T" > "$D/scripts/geo.sh"
printf '#!/bin/sh\necho "upgrade.sh $*" >> "%s/calls"\ncase "$1" in check) echo '"'"'{"module":{"installed":"r8-fix30","latest":"r8-fix31","available":true},"core":{"installed":"v0.1.1+3","latest":"v0.1.1+3","available":false}}'"'"' ;; module) echo "OK 模块已下载，重启后生效" ;; *) echo "OK 核心已是最新" ;; esac\n' "$T" > "$D/scripts/upgrade.sh"
printf '#!/bin/sh\necho "ebpf.sh $*" >> "%s/calls"\nexit 0\n' "$T" > "$D/scripts/ebpf.sh"
chmod 755 "$D/scripts/"*.sh
# subscriptions are downloaded by the real profiles.sh with the host's curl (no DoH)
ln -s "$(command -v curl)" "$D/bin/curl"
cp "$REPO/files/settings.ini" "$D/settings.ini"
sed -i -e "s/^WEB_PORT=.*/WEB_PORT=$WEB_PORT/" -e "s/^CONTROLLER_PORT=.*/CONTROLLER_PORT=$CTL_PORT/" "$D/settings.ini"
echo "$TOK" > "$D/token"
printf 'LOG_LEVEL=info\nIPV6=0\nSNIFFER=1\n' > "$D/override/options"
printf 'id=concord_tproxy\nversion=v0.1.1+3-r8-fixE2E\nversionCode=99\n' > "$T/sys/module.prop"
printf 'com.example.chat 10123 0 /data/user/0/com.example.chat default 3003\ncom.android.settings 1000 0 /data/system default 3003\ncom.example.video 10200 0 /data/user/0/com.example.video default 3003\n' > "$T/sys/packages.list"
printf 'com.android.settings\n' > "$D/run/syspkgs"; touch "$D/run/syspkgs"
printf '#!/bin/sh\necho "pm $*" >> "%s/calls"\ncase "$1 $2" in "list packages") echo package:com.android.settings ;; esac\n' "$T" > "$T/bin/pm"; chmod 755 "$T/bin/pm"
mkdir -p "$D/run/icons"; cp "$REPO/panel/public/favicon.svg" "$T/x.svg"
# a real 1x1 PNG icon for one app, none for the others
printf '\211PNG\r\n\032\n\000\000\000\rIHDR\000\000\000\001\000\000\000\001\010\006\000\000\000\037\025\304\211\000\000\000\rIDATx\234c\370\317\300\360\037\000\005\000\001\377\211\231=\035\000\000\000\000IEND\256B`\202' > "$D/run/icons/com.example.chat.png"
: > "$D/run/icons/com.example.video.png.none"; : > "$D/run/icons/com.android.settings.png.none"; touch "$D/run/icons.stamp"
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
printf 'core line 1\ncore line 2\n' > "$D/run/concord.log"
printf '[2026-12-28 10:00:00] module started\n' > "$D/run/service.log"
: > "$T/calls"; : > "$T/ctl-calls"

# ---------------------------------------------------------------- servers
node "$REPO/tests/panel/mock-controller.mjs" "$CTL_PORT" "$TOK" "$T/ctl-calls" "$REPO/tests/gen/fixtures/full.yaml" > "$T/mock.log" 2>&1 &
PIDS="$PIDS $!"
PATH="$T/bin:$PATH" BB="$T/tools/bbwrap" CURL_NO_DOH=1 CONCORD_DIR="$D" CONCORD_PKG_LIST="$T/sys/packages.list" \
  CONCORD_MODULE_PROP="$T/sys/module.prop" CONCORD_DIAG_FILE="$T/diag.txt" CONCORD_NO_SUPERVISE=1 \
  "$CONCORDD" serve > "$T/daemon.log" 2>&1 &
PIDS="$PIDS $!"
i=0; while [ $i -lt 50 ]; do curl -s -o /dev/null "http://127.0.0.1:$WEB_PORT/" && curl -s -o /dev/null "http://127.0.0.1:$CTL_PORT/version" && break; sleep 0.1; i=$((i + 1)); done
[ $i -lt 50 ] || { echo "servers did not start"; cat "$T/daemon.log" "$T/mock.log"; exit 1; }

# SERVE=SECONDS: only keep the servers up (for looking at the panel by hand)
if [ -n "${SERVE:-}" ]; then echo "panel http://127.0.0.1:$WEB_PORT/#/?token=$TOK (data $D)"; sleep "$SERVE"; exit 0; fi

# ---------------------------------------------------------------- browser
WEB_PORT=$WEB_PORT TOKEN=$TOK DATA=$D CALLS=$T/calls CTL_CALLS=$T/ctl-calls SHOTS=${SHOTS:-} \
  python3 "$REPO/tests/panel/e2e.py" > "$T/e2e.out" 2>&1
rc=$?
while IFS= read -r l; do
  case "$l" in ok\ *) ok "${l#ok   }" ;; FAIL\ *) bad "${l#FAIL }" ;; *) echo "$l" ;; esac
done < "$T/e2e.out"
[ $rc -eq 0 ] || { [ "$FAIL" -gt 0 ] || bad "e2e.py exited with $rc"; echo "--- daemon.log"; tail -n 20 "$T/daemon.log"; echo "--- calls"; cat "$T/calls"; }
summary

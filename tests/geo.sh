#!/bin/sh
# GeoIP / GeoSite updates (concordd geo update [force]): output line, exit status, which databases
# changed, the stamp, the reload and service.log, compared with tests/geo/golden.txt (recorded
# from the old scripts/geo.sh; the same except the usage line). Run from the repository root:
#   sh tests/geo.sh            (CONCORDD=path to the binary; also under mksh / busybox sh)
#   UPDATE_GOLDEN=1 sh tests/geo.sh   rewrites the golden file from the current binary
# shellcheck disable=SC2015
set -u
REPO=$(cd "$(dirname "$0")/.." && pwd)
. "$REPO/tests/helpers.sh"
B=${CONCORDD:-$REPO/native/concordd/target/release/concordd}
[ -x "$B" ] || { echo "concordd binary not found ($B)"; exit 1; }
command -v python3 > /dev/null 2>&1 || { echo "python3 is needed (fake server)"; exit 1; }
command -v curl > /dev/null 2>&1 || { echo "curl is needed (stands in for bin/curl)"; exit 1; }
T=$(mktemp -d "${TMPDIR:-/tmp}/geo-test.XXXXXX")
cleanup() { [ -n "${HS:-}" ] && kill "$HS" 2>/dev/null; [ -n "${HOLD:-}" ] && kill "$HOLD" 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT
# the release: assets and their .sha256sum (sha256 ... asset), served from $T/www
W=$T/www; mkdir -p "$W"
mkasset() { printf '%s' "$2" > "$W/$1"; python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest() + "  " + sys.argv[2])' "$W/$1" "$1" > "$W/$1.sha256sum"; }
mkasset country-lite.mmdb "country v2"
mkasset geosite.dat "geosite v2"
mkasset geoip.dat "geoip v2"
HP=$((22000 + $$ % 20000))
( cd "$W" && exec python3 -m http.server "$HP" --bind 127.0.0.1 ) > /dev/null 2>&1 &
HS=$!
_i=0; until curl -s -o /dev/null "http://127.0.0.1:$HP/geoip.dat"; do _i=$((_i + 1)); [ $_i -gt 50 ] && { echo "server did not start"; exit 1; }; sleep 0.1; done

D=$T/data
mkdir -p "$D/bin" "$D/run" "$D/scripts"
cp "$REPO/files/settings.ini" "$D/settings.ini"
echo "GEO_BASE_URL=\"http://127.0.0.1:$HP\"" >> "$D/settings.ini"
ln -s "$(command -v curl)" "$D/bin/curl"
# `concordd service` (the core reload after an update): a stub that records its calls
printf '#!/bin/sh\necho "service $*" >> "%s/calls"\n' "$T" > "$T/service-stub"; chmod 755 "$T/service-stub"
echo tok > "$D/token"
export CONCORD_DIR="$D" CURL_NO_DOH=1 CONCORDD_SERVICE_CMD="$T/service-stub"
OUT=$T/transcript

G() {
  : > "$T/calls"; : > "$D/run/service.log"
  "$B" geo "$@" > "$T/o" 2> "$T/e"; _rc=$?
  { printf '## geo'; for a; do printf ' [%s]' "$a"; done; printf '\n'
    echo "rc=$_rc"; sed 's/^/out: /' "$T/o"; sed -e 's/^\[[^]]*\] //' -e 's/^/err: /' "$T/e"
    sed 's/^/call: /' "$T/calls"; sed 's/^\[[^]]*\] /log: /' "$D/run/service.log"
    echo "stamp: $([ -s "$D/run/geo.stamp" ] && echo yes || echo no)"
    for f in Country.mmdb GeoSite.dat GeoIP.dat geoip.metadb; do
      [ -f "$D/run/$f" ] && echo "db: $f $(stat -c %a "$D/run/$f") $(cat "$D/run/$f")"
    done
    ls "$D/run" | grep -v -e '^service.log$' -e '^geo.stamp$' -e '\.mmdb$' -e '\.dat$' -e '\.metadb$' | sed 's/^/left: /'
  } >> "$OUT"
}

G update force                       # nothing to update: no databases yet
printf 'country v1' > "$D/run/Country.mmdb"; printf 'geosite v2' > "$D/run/GeoSite.dat"; chmod 600 "$D/run/Country.mmdb"
rm -f "$D/run/geo.stamp"
G update force                       # Country.mmdb new, GeoSite.dat the same
G update force                       # all the same now
G update                             # not due (stamp just written)
echo 1 > "$D/run/geo.stamp"
sed -i 's/^GEO_AUTO_UPDATE=.*/GEO_AUTO_UPDATE=0/' "$D/settings.ini"
G update                             # auto update off
sed -i 's/^GEO_AUTO_UPDATE=.*/GEO_AUTO_UPDATE=1/' "$D/settings.ini"
printf 'geoip v1' > "$D/run/GeoIP.dat"
echo "0000000000000000000000000000000000000000000000000000000000000000  geosite.dat" > "$W/geosite.dat.sha256sum"
G update                             # due: GeoIP.dat new, GeoSite.dat checksum wrong
printf 'meta v1' > "$D/run/geoip.metadb"
G update force                       # geoip.metadb missing in the release (404)
G bogus
G update force extra-ignored

if python3 - "$OUT" "$HP" > "$T/norm" <<'PY'
import sys
t = open(sys.argv[1], encoding="utf-8", errors="replace").read()
sys.stdout.write(t.replace("127.0.0.1:" + sys.argv[2], "HOST"))
PY
then :; fi
[ "${UPDATE_GOLDEN:-0}" = 1 ] && { cp "$T/norm" "$REPO/tests/geo/golden.txt"; echo "golden rewritten"; }
if cmp -s "$T/norm" "$REPO/tests/geo/golden.txt"; then
  ok "transcript matches the golden ($(grep -c '^## ' "$REPO/tests/geo/golden.txt") runs)"
else
  bad "transcript differs from tests/geo/golden.txt"; diff "$REPO/tests/geo/golden.txt" "$T/norm" | head -n 40
fi

# ---- the state lock: an automatic run gives up when it is busy, a run under its holder does not
echo 1 > "$D/run/geo.stamp"
sleep 300 & HOLD=$!
mkdir "$D/run/api.lock"; echo "$HOLD" > "$D/run/api.lock/pid"
"$B" geo update > "$T/o" 2>&1; rc=$?
[ "$rc" = 75 ] && [ "$(cat "$T/o")" = "ERROR busy" ] && ok "automatic run: lock busy -> ERROR busy (75)" || bad "busy: rc=$rc $(cat "$T/o")"
echo 1 > "$D/run/geo.stamp"
CONCORD_LOCKED=$HOLD "$B" geo update > "$T/o" 2>&1; rc=$?
[ "$rc" = 1 ] && grep -q '^ERROR 更新失败' "$T/o" && ok "run under the lock holder (CONCORD_LOCKED) does not wait" || bad "locked: rc=$rc $(cat "$T/o")"
[ -d "$D/run/api.lock" ] && [ "$(cat "$D/run/api.lock/pid")" = "$HOLD" ] && ok "holder's lock left alone" || bad "lock touched"
kill "$HOLD"; HOLD=; rm -rf "$D/run/api.lock"
summary

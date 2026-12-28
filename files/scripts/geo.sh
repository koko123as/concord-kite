#!/system/bin/sh
# Concord TProxy: GeoIP / GeoSite updates with sha256 checks (fix17, idea from honk's geodata)
#   geo.sh update [force]   -> "OK message" / "ERROR message"; without force only when due
DIR=/data/adb/concord
. $DIR/settings.ini
. $DIR/scripts/lib.sh

BASE=${GEO_BASE_URL:-https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest}
H=${GEO_UPDATE_HOURS:-24}; case "$H" in ''|*[!0-9]*) H=24 ;; esac
[ "$H" -lt 6 ] && H=6; [ "$H" -gt 168 ] && H=168
STAMP=$RUN/geo.stamp
W=$RUN/geo.$$; mkdir -p "$W"; chmod 700 "$W"; trap 'rm -rf "$W"' EXIT

if [ "$2" != force ]; then
  [ "${GEO_AUTO_UPDATE:-1}" = 1 ] || exit 0
  last=$(cat "$STAMP" 2>/dev/null | tr -cd 0-9); now=$(date +%s)
  [ -n "$last" ] && [ $((now - last)) -lt $((H * 3600)) ] && exit 0
fi
[ "$1" = update ] || { echo "usage: geo.sh update [force]" >&2; exit 2; }
# state lock (lib.sh): a forced update (panel) waits for it, an automatic one tries later
if [ "$2" = force ]; then take_lock || { echo "ERROR 正在执行其他操作，请稍后再试"; exit 1; }
else take_lock try || { echo "ERROR busy"; exit 75; }; fi
trap 'rm -rf "$W"; drop_lock' EXIT

# local file : remote asset (only files the module already uses are refreshed)
changed=; failed=; same=; why=
for pair in Country.mmdb:country-lite.mmdb GeoSite.dat:geosite.dat GeoIP.dat:geoip.dat geoip.metadb:geoip.metadb; do
  l=${pair%%:*}; r=${pair#*:}
  [ -f "$RUN/$l" ] || continue
  vcurl -o "$W/$r" -- "$BASE/$r" 2> "$W/err" && vcurl -o "$W/$r.sha" -- "$BASE/$r.sha256sum" 2> "$W/err"
  _rc=$?
  if [ $_rc -ne 0 ]; then
    failed="$failed $l"; why=$(curl_why $_rc "$W/err" "$(printf '%s' "$BASE" | sed 's#^[a-z]*://##; s#[/:?].*##')"); continue
  fi
  want=$(cut -d' ' -f1 "$W/$r.sha" | tr -cd '0-9a-f'); got=$(sha256sum "$W/$r" | cut -d' ' -f1)
  if [ ${#want} -ne 64 ] || [ "$want" != "$got" ]; then failed="$failed $l(sha256)"; continue; fi
  if [ "$(sha256sum "$RUN/$l" | cut -d' ' -f1)" = "$got" ]; then same="$same $l"; continue; fi
  chmod 644 "$W/$r"; mv -f "$W/$r" "$RUN/$l.new" && mv -f "$RUN/$l.new" "$RUN/$l" && changed="$changed $l"
done
[ -n "$failed" ] || date +%s > "$STAMP"

if [ -n "$changed" ]; then
  log "geo: updated${changed}"
  # the core reads the databases when it loads a profile: reload the running one
  sh "$DIR/scripts/concord.sh" reload > /dev/null 2>&1
fi
if [ -n "$failed" ]; then
  log "geo: failed${failed}: ${why:-sha256 不匹配}"
  echo "ERROR 更新失败:${failed}${changed:+（已更新:$changed）}；${why:-sha256 不匹配}"; exit 1
fi
[ -n "$changed" ] && { echo "OK 已更新:${changed}，核心已重载"; exit 0; }
echo "OK 已是最新"

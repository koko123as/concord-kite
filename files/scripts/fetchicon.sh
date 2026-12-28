#!/system/bin/sh
# Concord TProxy: download one proxy-group icon for the panel (concordd groupicon).
#   fetchicon.sh URL OUT   -> OUT holds the image; exit 0, or 1 when every way failed
# Short limits (5 s to connect, 10 s per try, no retry, at most 1 MB). The icons usually sit on
# GitHub raw / jsDelivr: through the core first while it runs (root traffic goes through the
# TProxy rules), then direct as the core's gid like every other module download.
DIR=${DIR:-/data/adb/concord}
. "$DIR/scripts/lib.sh"
URL=$1; OUT=$2
case "$URL" in https://*|http://*) ;; *) echo "bad url" >&2; exit 2 ;; esac
[ -n "$OUT" ] || exit 2
VCURL_CT=${ICON_CT:-5}; VCURL_MT=${ICON_MT:-10}; VCURL_RETRY=0; export VCURL_CT VCURL_MT VCURL_RETRY
get() { vcurl --max-filesize 1048576 -o "$OUT" -- "$URL" && [ -s "$OUT" ]; }
if alive "$RUN/concord.pid" concord > /dev/null 2>&1; then
  VCURL_NO_GID=1 get && exit 0
fi
get && exit 0
rm -f "$OUT"; exit 1

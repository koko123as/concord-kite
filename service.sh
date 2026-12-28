#!/system/bin/sh
DATA=/data/adb/concord
. $DATA/settings.ini
[ -f /data/adb/modules/concord_tproxy/disable ] && exit 0
(
  until [ "$(getprop sys.boot_completed)" = 1 ]; do sleep 2; done
  sleep 10
  export CONCORD_CALLER="service.sh boot"
  # panel backend first, independent of the core
  [ "${WEB_AUTO_START:-1}" = 1 ] && sh $DATA/scripts/web.sh start
  [ "$AUTO_START" = 1 ] && sh $DATA/scripts/concord.sh start
) &

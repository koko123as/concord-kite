#!/system/bin/sh
DATA=/data/adb/concord
if [ "$(sh $DATA/scripts/concord.sh status)" = stopped ]; then
  echo "Starting Concord..."
  sh $DATA/scripts/concord.sh start
else
  echo "Stopping Concord..."
  sh $DATA/scripts/concord.sh stop
fi
sh $DATA/scripts/concord.sh status
sh $DATA/scripts/dataplane.sh status
sh $DATA/scripts/web.sh status
echo "Panel: http://127.0.0.1:9091/  (sign in: sh $DATA/scripts/concord.sh panel)"

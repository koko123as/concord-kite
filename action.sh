#!/system/bin/sh
DATA=/data/adb/concord
# the KernelSU / Magisk / APatch action button (logged with every start/stop it causes)
export CONCORD_CALLER=action.sh
. $DATA/scripts/lib.sh
# hold the state lock across "check status, then start or stop" (concord.sh inherits it)
take_lock || { echo "Busy: another operation is running, try again in a moment"; exit 1; }
trap drop_lock EXIT
if [ "$(sh $DATA/scripts/concord.sh status)" = stopped ]; then
  echo "Starting Concord..."
  sh $DATA/scripts/concord.sh start
else
  echo "Stopping Concord..."
  sh $DATA/scripts/concord.sh stop
fi
sh $DATA/scripts/concord.sh status
sh $DATA/scripts/ebpf.sh status
sh $DATA/scripts/web.sh status
echo "Panel: http://127.0.0.1:9091/  (sign in: sh $DATA/scripts/concord.sh panel)"

#!/system/bin/sh
sh /data/adb/concord/scripts/concord.sh stop
sh /data/adb/concord/scripts/web.sh stop
sh /data/adb/concord/scripts/updater.sh stop
rm -rf /data/adb/concord

#!/system/bin/sh
sh /data/adb/concord/scripts/concord.sh stop
/data/adb/concord/bin/concordd web stop
rm -rf /data/adb/concord

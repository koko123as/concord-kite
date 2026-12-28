#!/system/bin/sh
# module removed: `concordd uninstall` stops the core and the panel backend, removes /data/adb/concord
exec /data/adb/concord/bin/concordd uninstall

#!/system/bin/sh
# Concord TProxy: terminal entry for `concordd update` (native/concordd/src/update.rs); no logic here
#   upgrade.sh check|module|core [auto|release|alpha]
exec "${CONCORDD:-/data/adb/concord/bin/concordd}" update "$@"

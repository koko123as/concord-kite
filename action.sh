#!/system/bin/sh
# KernelSU / Magisk / APatch action button: start when stopped, stop when running (concordd logs
# action.sh as the trigger of what it does)
CONCORD_CALLER=action.sh exec /data/adb/concord/bin/concordd service action

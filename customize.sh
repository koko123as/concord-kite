#!/system/bin/sh
# KernelSU / Magisk / APatch installer step, sourced by the module manager. The install itself is
# `concordd install`; only the installer's conventions stay here: abort before an arm64 binary
# would run, make it executable (extracted files are 0644), its messages through ui_print, and
# abort when it did not get through (it removes MODPATH/files once everything is copied).
[ "$ARCH" = arm64 ] || abort "! arm64 only"
set_perm "$MODPATH/files/bin/concordd" 0 0 0755
# Q-A (docs/open-questions.md), as NetProxy customize.sh:97-111 stop_proxy_if_running: on a running
# system the installed version is stopped by its own program before the new one is copied over it,
# so what it set up is taken down by its own stop path (r9: `service stop` runs rules.rs aux_down,
# its CONCORD_EB_* iptables rules); the installer runs no iptables. Its result is ignored, and a core
# that was running is started again by the new version afterwards (:113-121 restore_live_service).
was_running=false
if [ "$BOOTMODE" = true ] && [ -x /data/adb/concord/bin/concordd ]; then
  ! pidof -s /data/adb/concord/bin/concord >/dev/null 2>&1 || was_running=true
  /data/adb/concord/bin/concordd service stop >/dev/null 2>&1
fi
"$MODPATH/files/bin/concordd" install "$MODPATH" "$BOOTMODE" | while IFS= read -r l; do ui_print "$l"; done
[ ! -d "$MODPATH/files" ] || abort "! concordd install failed"
[ "$was_running" != true ] || /data/adb/concord/bin/concordd service start >/dev/null 2>&1

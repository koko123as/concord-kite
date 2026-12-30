#!/system/bin/sh
# KernelSU / Magisk / APatch installer step, sourced by the module manager. The install itself is
# `concordd install`; only the installer's conventions stay here: abort before an arm64 binary
# would run, make it executable (extracted files are 0644), its messages through ui_print, and
# abort when it did not get through (it removes MODPATH/files once everything is copied).
[ "$ARCH" = arm64 ] || abort "! arm64 only"
set_perm "$MODPATH/files/bin/concordd" 0 0 0755
# Q-A (docs/open-questions.md), as NetProxy customize.sh (dfa0788): on a running system the
# installed version is stopped by its own program before the new one is copied over it (:99-111
# stop_proxy_if_running; r9: `service stop` runs rules.rs aux_down, its CONCORD_EB_* iptables
# rules), the installer runs no iptables. A failed stop updates nothing (:274, :319-322): the old
# service is restored and the install aborts. Once stopped, the service is restored after the
# install, also a failed one (:115-120 restore_live_service; :277-278): the core is started again
# when it ran before (NETPROXY_START=resume), the panel backend is `concordd install`'s own restart.
was_running=false
stopped=false
restore() { [ "$stopped" != true ] || [ "$was_running" != true ] || /data/adb/concord/bin/concordd service start >/dev/null 2>&1; }
if [ "$BOOTMODE" = true ] && [ -x /data/adb/concord/bin/concordd ]; then
  ! pidof -s /data/adb/concord/bin/concord >/dev/null 2>&1 || was_running=true
  stopped=true
  /data/adb/concord/bin/concordd service stop >/dev/null 2>&1 || { restore; abort "! the installed version did not stop: nothing updated, its service restored"; }
fi
"$MODPATH/files/bin/concordd" install "$MODPATH" "$BOOTMODE" | while IFS= read -r l; do ui_print "$l"; done
[ ! -d "$MODPATH/files" ] || { restore; abort "! concordd install failed"; }
restore

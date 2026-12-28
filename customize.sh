#!/system/bin/sh
# KernelSU / Magisk / APatch installer step, sourced by the module manager. The install itself is
# `concordd install`; only the installer's conventions stay here: abort before an arm64 binary
# would run, make it executable (extracted files are 0644), its messages through ui_print, and
# abort when it did not get through (it removes MODPATH/files once everything is copied).
[ "$ARCH" = arm64 ] || abort "! arm64 only"
set_perm "$MODPATH/files/bin/concordd" 0 0 0755
"$MODPATH/files/bin/concordd" install "$MODPATH" "$BOOTMODE" | while IFS= read -r l; do ui_print "$l"; done
[ ! -d "$MODPATH/files" ] || abort "! concordd install failed"

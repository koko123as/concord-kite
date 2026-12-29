#!/system/bin/sh
# KernelSU / Magisk / APatch installer step, sourced by the module manager. The install itself is
# `concordd install`; only the installer's conventions stay here: abort before an arm64 binary
# would run, make it executable (extracted files are 0644), its messages through ui_print, and
# abort when it did not get through (it removes MODPATH/files once everything is copied).
[ "$ARCH" = arm64 ] || abort "! arm64 only"
set_perm "$MODPATH/files/bin/concordd" 0 0 0755
# Upgrade from r9 while the system runs: its helper iptables rules (rules.rs aux_down: the
# CONCORD_EB_* chains in mangle / nat / filter, iptables and ip6tables, and the jumps to them;
# CONCORD_EB_FC*; the FORWARD REJECT lines run/ebpf.v6fwd recorded) are removed once here, the only
# place able to do it before the next reboot (concordd no longer runs iptables). Nothing is added;
# a failing command is ignored. Not needed after a reboot (iptables does not survive it).
if [ "$BOOTMODE" = true ]; then
  for ipt in iptables ip6tables; do
    command -v $ipt >/dev/null 2>&1 || continue
    for t in mangle nat filter; do
      $ipt -w -t $t -S 2>/dev/null | grep -E '^-A [A-Z_]+ .*-j CONCORD_EB_[A-Z0-9_]+( |$)' | grep -v '^-A CONCORD_EB_' |
        while IFS= read -r r; do eval "$ipt -w -t $t -D ${r#-A }" >/dev/null 2>&1; done
      for c in $($ipt -w -t $t -S 2>/dev/null | sed -n 's/^-N \(CONCORD_EB_[A-Z0-9_]*\)$/\1/p'); do
        $ipt -w -t $t -F "$c" >/dev/null 2>&1
      done
      for c in $($ipt -w -t $t -S 2>/dev/null | sed -n 's/^-N \(CONCORD_EB_[A-Z0-9_]*\)$/\1/p'); do
        $ipt -w -t $t -X "$c" >/dev/null 2>&1
      done
    done
  done
  for i in $(cat /data/adb/concord/run/ebpf.v6fwd 2>/dev/null); do
    ip6tables -w -D FORWARD -i "$i" -j REJECT >/dev/null 2>&1
  done
  rm -f /data/adb/concord/run/ebpf.v6fwd
fi
"$MODPATH/files/bin/concordd" install "$MODPATH" "$BOOTMODE" | while IFS= read -r l; do ui_print "$l"; done
[ ! -d "$MODPATH/files" ] || abort "! concordd install failed"

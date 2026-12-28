#!/system/bin/sh
SKIPUNZIP=0
DATA=/data/adb/concord

[ "$ARCH" = "arm64" ] || abort "! arm64 only"

ui_print "- Installing Concord TProxy to $DATA"
mkdir -p $DATA/run $DATA/bin $DATA/lib $DATA/scripts $DATA/profiles $DATA/override

# Always refresh binaries, scripts, panel
# a core upgraded from the panel (bin/concord.user) is kept unless this module bundles a newer one
if [ -f $DATA/bin/concord.user ] && [ -f $DATA/bin/concord ]; then
  _old=$(cat $DATA/bin/concord.tag 2>/dev/null); _new=$(cat $MODPATH/files/bin/concord.tag 2>/dev/null)
  _newer=$(awk -v a="$_old" -v b="$_new" 'BEGIN{ gsub(/[^0-9]+/," ",a); gsub(/[^0-9]+/," ",b); na=split(a,x," "); nb=split(b,y," "); n=na>nb?na:nb
    for(i=1;i<=n;i++){ if(x[i]+0<y[i]+0){print 1; exit} if(x[i]+0>y[i]+0){print 0; exit} } print 0 }')
  if [ "$_newer" = 1 ]; then rm -f $DATA/bin/concord.user
  else ui_print "- Keeping the core upgraded from the panel ($_old)"; mv $MODPATH/files/bin/concord $MODPATH/files/bin/concord.keep; mv $MODPATH/files/bin/concord.tag $MODPATH/files/bin/concord.tag.keep; fi
fi
cp -f $MODPATH/files/bin/* $DATA/bin/ 2>/dev/null
rm -f $DATA/bin/concord.keep $DATA/bin/concord.tag.keep
cp -f $MODPATH/files/lib/* $DATA/lib/
# r8-fix29: the iptables data plane (tproxy.sh, dataplane.sh) and v6fake.sh are gone. Upgrading from
# a version that had them: their leftovers (rules of a running old version, the old fake IPv6 on
# real interfaces) are removed once by the next "concordd ebpf down" (run on every start/stop).
if [ -f $DATA/scripts/tproxy.sh ] || [ -f $DATA/scripts/v6fake.sh ]; then
  date +%s > $DATA/run/legacy_iptables.pending
  ui_print "- iptables data plane removed (eBPF only); old rules are cleaned up on the next start"
fi
rm -f $DATA/scripts/tproxy.sh $DATA/scripts/dataplane.sh $DATA/scripts/v6fake.sh
# r8-fix30: concordd replaces busybox httpd + the shell CGI, watchdog.sh and updater.sh. On a running
# system the old processes are stopped here (the old watchdog with SIGKILL: no trap of its runs and
# its core keeps running; concordd adopts that core when it starts)
for _o in httpd:httpd updater:updater watchdog:watchdog; do
  _pf=$DATA/run/${_o%%:*}.pid; _p=$(cat $_pf 2>/dev/null)
  [ -n "$_p" ] && grep -q "${_o#*:}" /proc/$_p/cmdline 2>/dev/null && kill -9 $_p 2>/dev/null
  rm -f $_pf
done
rm -f $DATA/scripts/watchdog.sh $DATA/scripts/updater.sh $DATA/scripts/tune_health.awk $DATA/run/stopping
rm -rf $DATA/www
# scripts whose work moved into concordd (deleted, not forwarders)
rm -f $DATA/scripts/upgrade.sh $DATA/scripts/fetchicon.sh $DATA/scripts/profiles.sh $DATA/scripts/settings.sh $DATA/scripts/geo.sh $DATA/scripts/web.sh $DATA/scripts/concord.sh
rm -f $DATA/scripts/ebpf.sh $DATA/scripts/ebpf-sup.sh $DATA/scripts/ebpf-diag.sh $DATA/scripts/apps.sh $DATA/scripts/lib.sh $DATA/scripts/ebpf-rules.sh
cp -f $MODPATH/files/scripts/* $DATA/scripts/
rm -rf $DATA/run/ui && cp -R $MODPATH/files/run/ui $DATA/run/ui

# Keep user files across updates
# An untouched template profile (still has __SUB_URL__) is always replaced with the new default
if [ -f $DATA/profile.yaml ] && grep -q '__SUB_URL__' $DATA/profile.yaml; then
  rm -f $DATA/profile.yaml
fi
for f in settings.ini profile.yaml; do
  if [ -f $DATA/$f ]; then
    cp -f $MODPATH/files/$f $DATA/$f.new
    ui_print "- Kept your $f (new default saved as $f.new)"
  else
    cp -f $MODPATH/files/$f $DATA/$f
  fi
done
for f in GeoSite.dat Country.mmdb; do
  [ -f $DATA/run/$f ] || cp -f $MODPATH/files/run/$f $DATA/run/$f
done

# r8: panel password (also the Clash API secret). Random, 0600, never printed here.
if [ ! -s $DATA/token ]; then
  od -An -N16 -tx1 /dev/urandom | tr -d ' \n' > $DATA/token
  ui_print "- Generated the panel password ($DATA/token)"
fi
[ -f $DATA/override/options ] || printf 'LOG_LEVEL=\nIPV6=0\nSNIFFER=1\n' > $DATA/override/options

rm -rf $MODPATH/files

set_perm_recursive $DATA 0 0 0755 0644
set_perm $DATA/bin/concord 0 0 0755
set_perm $DATA/bin/gidrun 0 0 0755
set_perm $DATA/bin/curl 0 0 0755
set_perm $DATA/bin/qjs 0 0 0755
[ -f $DATA/bin/kited ] && set_perm $DATA/bin/kited 0 0 0755
[ -f $DATA/bin/concordd ] && set_perm $DATA/bin/concordd 0 0 0755
set_perm $DATA/lib/ld-musl-aarch64.so.1 0 0 0755
set_perm_recursive $DATA/scripts 0 0 0755 0755
set_perm $DATA/settings.ini 0 0 0600
set_perm $DATA/profile.yaml 0 0 0600
set_perm $DATA/token 0 0 0600
set_perm_recursive $DATA/profiles 0 0 0700 0600
chmod 600 $DATA/run/*.yaml $DATA/run/providers/* 2>/dev/null

# settings.ini: migrate to the current schema of scripts/settings.def (built into concordd: old
# renames, DATAPLANE removal, keys added in later versions with their defaults); values the user
# set are kept (after set_perm: bin/concordd is executable from here on)
if [ -f $DATA/settings.ini ]; then
  $DATA/bin/concordd settings migrate $DATA/settings.ini | while IFS= read -r l; do ui_print "- settings.ini: $l"; done
fi
# r8: settings.ini SUB_URL -> "默认订阅" profile (nodes mode) when there are no profiles yet
mig=$(CONCORD_DIR=$DATA $DATA/bin/concordd profile migrate 2>/dev/null)
[ -n "$mig" ] && ui_print "- Moved SUB_URL to the profile \"默认订阅\" (nodes mode)"

# start / restart the panel backend now when installing on a running system
if [ "$BOOTMODE" = true ]; then
  . $DATA/settings.ini
  if [ "${WEB_AUTO_START:-1}" = 1 ]; then
    $DATA/bin/concordd web restart >/dev/null 2>&1 && ui_print "- Panel backend started"
  fi
fi

ui_print "- Panel: http://127.0.0.1:9091/"
ui_print "  open it signed in: su -c '$DATA/bin/concordd service panel'"
ui_print "  password only:     su -c '$DATA/bin/concordd service token'"
ui_print "- Turn OFF Private DNS in system settings"

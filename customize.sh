#!/system/bin/sh
SKIPUNZIP=0
DATA=/data/adb/concord

[ "$ARCH" = "arm64" ] || abort "! arm64 only"

ui_print "- Installing Concord TProxy to $DATA"
mkdir -p $DATA/run $DATA/bin $DATA/lib $DATA/scripts $DATA/www/cgi-bin $DATA/profiles $DATA/override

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
# real interfaces) are removed once by the next "ebpf.sh down" (run on every start/stop).
if [ -f $DATA/scripts/tproxy.sh ] || [ -f $DATA/scripts/v6fake.sh ]; then
  date +%s > $DATA/run/legacy_iptables.pending
  ui_print "- iptables data plane removed (eBPF only); old rules are cleaned up on the next start"
fi
rm -f $DATA/scripts/tproxy.sh $DATA/scripts/dataplane.sh $DATA/scripts/v6fake.sh
cp -f $MODPATH/files/scripts/* $DATA/scripts/
cp -f $MODPATH/files/www/cgi-bin/api $DATA/www/cgi-bin/api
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
# r3 moved Concord's DNS listener from 1053 to 1153 (1053 is commonly taken by FlClash)
[ -f $DATA/settings.ini ] && sed -i 's/^DNS_PORT=1053$/DNS_PORT=1153/' $DATA/settings.ini
# r5: IPv6 fail-fast on by default (old default 0 was never a user choice), subscription DNS switch
if [ -f $DATA/settings.ini ]; then
  grep -q '^DNS_HIJACK=' $DATA/settings.ini || printf '\n# 1 = phone DNS to core fake-ip DNS; 0 = leave DNS to system, sniffer picks route by domain\nDNS_HIJACK=1\n' >> $DATA/settings.ini
  grep -q '^SUB_DNS=' $DATA/settings.ini || printf '\n# 1 = use the subscription dns block when it has one\nSUB_DNS=1\n' >> $DATA/settings.ini
  # r8: panel settings (added only when missing; existing values are never touched)
  grep -q '^SUB_UA=' $DATA/settings.ini || printf '\n# User-Agent used when the panel downloads a subscription\nSUB_UA="clash.meta"\n' >> $DATA/settings.ini
  grep -q '^WEB_PORT=' $DATA/settings.ini || printf '\n# Panel backend (busybox httpd, root, 127.0.0.1 only)\nWEB_PORT=9091\n' >> $DATA/settings.ini
  grep -q '^IPV6_TPROXY=' $DATA/settings.ini || printf '\n# 1 = apps IPv6 also goes through the core (kited IPv6)\nIPV6_TPROXY=0\n' >> $DATA/settings.ini
  grep -q '^IPV6_FAKE=' $DATA/settings.ini || printf '# 1 = fake IPv6 on networks without IPv6 (experimental, needs IPV6_TPROXY=1)\nIPV6_FAKE=0\n' >> $DATA/settings.ini
  grep -q '^WEB_AUTO_START=' $DATA/settings.ini || printf '# 1 = start the panel backend at boot / with the core\nWEB_AUTO_START=1\n' >> $DATA/settings.ini
  # r8-fix29: eBPF is the only data plane; drop DATAPLANE and the comment lines right above it
  if grep -q '^DATAPLANE=' $DATA/settings.ini; then
    awk '/^#/ { buf = buf $0 "\n"; next }
      /^DATAPLANE=/ { buf = ""; next }
      { printf "%s", buf; buf = ""; print }
      END { printf "%s", buf }' $DATA/settings.ini > $DATA/settings.ini.tmp && mv -f $DATA/settings.ini.tmp $DATA/settings.ini
    ui_print "- settings.ini: DATAPLANE removed (eBPF is the only data plane)"
  fi
  grep -q '^EBPF_STEER_MARK=' $DATA/settings.ini || printf '# eBPF data plane: steer fwmark bit, table, rule priority, tc priority\nEBPF_STEER_MARK=0x10000000\nEBPF_ROUTE_TABLE=2026\nEBPF_RULE_PREF=7990\nEBPF_TC_PRIO=1\n' >> $DATA/settings.ini
fi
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
set_perm $DATA/lib/ld-musl-aarch64.so.1 0 0 0755
set_perm_recursive $DATA/scripts 0 0 0755 0755
set_perm $DATA/www/cgi-bin/api 0 0 0755
set_perm $DATA/settings.ini 0 0 0600
set_perm $DATA/profile.yaml 0 0 0600
set_perm $DATA/token 0 0 0600
set_perm_recursive $DATA/profiles 0 0 0700 0600
chmod 600 $DATA/run/*.yaml $DATA/run/providers/* 2>/dev/null

# r8: settings.ini SUB_URL -> "默认订阅" profile (nodes mode) when there are no profiles yet
mig=$(DIR=$DATA sh $DATA/scripts/profiles.sh migrate 2>/dev/null)
[ -n "$mig" ] && ui_print "- Moved SUB_URL to the profile \"默认订阅\" (nodes mode)"

# start / restart the panel backend now when installing on a running system
if [ "$BOOTMODE" = true ]; then
  . $DATA/settings.ini
  if [ "${WEB_AUTO_START:-1}" = 1 ]; then
    sh $DATA/scripts/web.sh restart >/dev/null 2>&1 && ui_print "- Panel backend started"
  fi
fi

ui_print "- Panel: http://127.0.0.1:9091/"
ui_print "  open it signed in: su -c 'sh $DATA/scripts/concord.sh panel'"
ui_print "  password only:     su -c 'sh $DATA/scripts/concord.sh token'"
ui_print "- Turn OFF Private DNS in system settings"

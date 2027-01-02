#!/bin/sh
# The module manager's entry points (customize.sh, service.sh, action.sh, uninstall.sh) against a
# golden recorded from the old, longer entry scripts: what the installer prints (ui_print / abort),
# the files and modes left in the data directory, the module directory clean-up, the boot wait,
# and every `concordd web|service ...` the entries start (with CONCORD_CALLER), normalized.
#   ORIG=REV UPDATE_GOLDEN=1 sh tests/entries.sh   record the golden from the entry scripts of
#                                                  git revision REV
# The installer is emulated: ui_print / abort record what they get, set_perm / set_perm_recursive
# only chmod (owner and SELinux context need root); getprop and sleep are stubs. `concordd web` /
# `concordd service` children are recorded, not run (tests/service.sh covers them).
# Run from the repository root (dash, mksh, busybox sh). Needs CONCORDD.
# shellcheck disable=SC2015,SC2016
set -u
REPO=$(cd "$(dirname "$0")/.." && pwd)
. "$REPO/tests/helpers.sh"
CONCORDD=${CONCORDD:-$REPO/native/concordd/target/release/concordd}
[ -x "$CONCORDD" ] || { echo "concordd binary not found ($CONCORDD); set CONCORDD"; exit 1; }
ORIG=${ORIG:-}
GOLD=$REPO/tests/entries/golden.txt
T=$(mktemp -d "${TMPDIR:-/tmp}/entries-test.XXXXXX")
trap 'pkill -f "$T/" 2>/dev/null; rm -rf "$T"' EXIT
D=$T/data; M=$T/mod; MD=$T/modules/concord_tproxy
export CONCORD_DIR="$D" CONCORD_MODULE_PROP="$MD/module.prop" CONCORDD_BOOT_POLL_MS=50 CONCORDD_BOOT_DELAY_MS=50
unset CONCORD_CALLER CONCORD_LOCKED

# an entry script with the device paths pointed at the temp dir (old: REV's copy)
entry() {
  if [ -n "$ORIG" ]; then git -C "$REPO" show "$ORIG:$1"; else cat "$REPO/$1"; fi \
    | sed -e "s|/data/adb/modules/concord_tproxy|$MD|g" -e "s|/data/adb/concord|$D|g" > "$T/$1"
}
for e in customize.sh service.sh action.sh uninstall.sh; do entry "$e"; done

# stubs: getprop (sys.boot_completed is 1 from the call after $T/boot.after on), sleep (no wait),
# and the concordd the entries see: web / service commands are recorded, the rest is concordd
mkdir -p "$T/bin"
cat > "$T/bin/getprop" <<EOF
#!/bin/sh
echo "getprop \$*" >> "$T/calls"
n=\$(cat "$T/boot.n" 2>/dev/null || echo 0); n=\$((n + 1)); echo \$n > "$T/boot.n"
if [ \$n -gt "\$(cat "$T/boot.after" 2>/dev/null || echo 0)" ]; then echo 1; else echo 0; fi
EOF
printf '#!/bin/sh\nexit 0\n' > "$T/bin/sleep"
# pidof: the installed core runs while $T/pidof.running exists (its arguments to $T/pidof.args)
cat > "$T/bin/pidof" <<EOF
#!/bin/sh
echo "pidof \$*" >> "$T/pidof.args"
[ -e "$T/pidof.running" ] && echo 4242
EOF
cat > "$T/wrap" <<EOF
#!/bin/sh
case "\$1" in
  web|service) echo "concordd \$* caller=\${CONCORD_CALLER-<unset>}" >> "$T/calls"; exit "\$(cat "$T/wrap.rc" 2>/dev/null || echo 0)" ;;
  boot) echo \$\$ > "$T/boot.pid" ;;   # service.sh's background boot: its pid (exec keeps it)
esac
exec "$CONCORDD" "\$@"
EOF
chmod 755 "$T/bin/getprop" "$T/bin/sleep" "$T/bin/pidof" "$T/wrap"
export PATH="$T/bin:$PATH"

# the module zip as the installer extracted it to MODPATH
modpath() {
  rm -rf "$M"; mkdir -p "$M/files/bin" "$M/files/scripts" "$M/files/run/ui/assets"
  cp "$T/wrap" "$M/files/bin/concordd"
  for b in concord curl qjs gidrun; do echo "$b new" > "$M/files/bin/$b"; done
  echo "${1:-v1.19.20}" > "$M/files/bin/concord.tag"
  cp "$REPO/files/scripts/settings.def" "$REPO/files/scripts/override.mjs" "$REPO/files/scripts/profile.default.yaml" "$M/files/scripts/"
  echo '<html></html>' > "$M/files/run/ui/index.html"; echo 'x()' > "$M/files/run/ui/assets/index-1.js"
  echo geosite > "$M/files/run/GeoSite.dat"; echo mmdb > "$M/files/run/Country.mmdb"
  cp "$REPO/files/settings.ini" "$REPO/files/profile.yaml" "$M/files/"
  cp "$T/customize.sh" "$M/customize.sh"
}
# a core as concordd's corebin reads it: an aarch64 ELF64 header and one program header, PT_INTERP
# with $1=dynamic (upstream's release assets), else static with the eBPF data plane's name
zeros() { _z=0; while [ $_z -lt "$1" ]; do printf '\000'; _z=$((_z + 1)); done; }
fake_core() {
  printf '\177ELF\002\001\001'; zeros 9; printf '\003\000\267\000\001'; zeros 11; printf '\100'; zeros 19
  printf '\100\000\070\000\001'; zeros 7
  if [ "${1:-}" = dynamic ]; then printf '\003'; else printf '\001'; fi; zeros 55
  [ "${1:-}" = dynamic ] || printf 'kited_lo_ingress'
}
fresh() { rm -rf "$D" "$MD" "$T/calls" "$T/ui" "$T/boot.n" "$T/boot.after" "$T/wrap.rc"; mkdir -p "$MD"; : > "$T/calls"; printf 'id=concord_tproxy\n' > "$MD/module.prop"; }
dbin() { mkdir -p "$D/bin"; cp "$T/wrap" "$D/bin/concordd"; }   # an installed module
set_ini() { sed -i "s|^$1=.*|$1=$2|" "$D/settings.ini"; grep -q "^$1=" "$D/settings.ini" || echo "$1=$2" >> "$D/settings.ini"; }

# the installer: util_functions' conventions, then customize.sh sourced (ARCH, BOOTMODE, MODPATH)
install() {   # $1 = BOOTMODE, $2 = ARCH
  cat > "$T/installer.sh" <<EOF
ui_print() { echo "ui: \$1" >> "$T/ui"; }
abort() { echo "abort: \$1" >> "$T/ui"; exit 1; }
set_perm() { chmod "\$4" "\$1" 2>/dev/null; }
set_perm_recursive() {
  find "\$1" -type d 2>/dev/null | while read -r d; do set_perm "\$d" "\$2" "\$3" "\$4"; done
  find "\$1" -type f -o -type l 2>/dev/null | while read -r f; do set_perm "\$f" "\$2" "\$3" "\$5"; done
}
MODPATH=$M; BOOTMODE=$1; ARCH=$2
# the manager extracts the zip with default permissions (dirs 0755, files 0644), then sources
set_perm_recursive "\$MODPATH" 0 0 0755 0644
. "$M/customize.sh"
EOF
  $SH "$T/installer.sh" > "$T/out" 2> "$T/err"
}
# the entries run under the shell running this test (dash, mksh or busybox sh)
if [ -z "${SH:-}" ]; then
  SH=$(readlink "/proc/$$/exe" 2>/dev/null || echo sh)
  case "$SH" in */busybox*) SH="$SH sh" ;; esac
fi

# ---------------------------------------------------------------- recording
: > "$T/result"
norm() { sed -e "s|$T|<T>|g" -e 's/pid [0-9][0-9]*/pid <N>/g' -e 's/^\[[0-9-]* [0-9:]*\]/[<time>]/' -e 's/; parents: .*/; parents: <p>/'; }
# wait until nothing writes the call log for 0.5 s (at most 10 s)
settle() { _s=$(wc -c < "$T/calls"); _q=0; _i=0; while [ $_q -lt 5 ] && [ $_i -lt 100 ]; do sleep_ 0.1; _z=$(wc -c < "$T/calls"); if [ "$_z" = "$_s" ]; then _q=$((_q + 1)); else _q=0; _s=$_z; fi; _i=$((_i + 1)); done; }
sleep_() { /bin/sleep "$@" 2>/dev/null || command sleep "$@"; }
# the data directory: path, type, mode and content (hashed; the token only by its shape, a
# profile id by its place)
tree() {
  [ -d "$D" ] || { echo "tree: no data directory"; return; }
  (cd "$D" && find . | LC_ALL=C sort) | while IFS= read -r f; do
    p=$D/${f#./}; m=$(stat -c %a "$p")
    if [ -d "$p" ]; then echo "tree: $f/ $m"
    else
      case "$f" in
        ./token) c=$(tr -d '\n' < "$p" | sed 's/^[0-9a-f]\{32\}$/<32 hex>/') ;;
        ./run/legacy_iptables.pending) c=$(sed 's/^[0-9]\{9,\}$/<time>/' "$p") ;;
        ./run/service.log) c="($(wc -l < "$p") lines)" ;;
        ./profiles/current|./profiles/order) c=$(sed 's/^p[0-9a-f]\{8\}$/<id>/' "$p") ;;
        ./bin/concordd) c="(wrapper)" ;;
        # settings.ini takes its comments from settings.def; tests/settings/*.out and the
        # settings.ini generation check compare both word for word, so here only the setting
        # lines count and rewording a comment does not move this golden
        ./settings.ini|./settings.ini.new|./scripts/settings.def)
          c="kv:$(sed -e '/^[[:space:]]*#/d' -e '/^[[:space:]]*$/d' "$p" | sha256sum | cut -c1-12)" ;;
        *) c=$(sha256sum < "$p" | cut -c1-12) ;;
      esac
      echo "tree: $f $m $c"
    fi
  done | sed 's|^tree: ./profiles/p[0-9a-f]\{8\}|tree: ./profiles/<id>|'
}
case_() {   # $1 = name; the rest runs
  _n=$1; shift
  : > "$T/calls"; : > "$T/ui"
  "$@"; _rc=$?
  settle
  {
    echo "== $_n (exit $_rc)"
    norm < "$T/ui"
    norm < "$T/out" | sed 's/^/out: /'
    norm < "$T/calls" | sed 's/^/call: /'
    [ -f "$D/run/service.log" ] && norm < "$D/run/service.log" | sed 's/^/log: /'
    [ -e "$M/files" ] && echo "modpath: files left" || echo "modpath: files removed"
    tree
  } >> "$T/result"
  return 0
}

# customize.sh: fresh install while the system runs (panel backend started)
fresh; modpath
case_ "install: fresh, BOOTMODE=true" install true arm64
# from recovery (no panel start); then the same again: user files kept, new defaults saved aside
fresh; modpath
case_ "install: fresh, BOOTMODE=false" install false arm64
modpath
case_ "install: again, BOOTMODE=false" install false arm64
# upgrade from an old version: r7 settings (SUB_URL, migrated), untouched template profile, the
# removed iptables data plane, the scripts moved into concordd, old daemons (killed), a core
# upgraded from the panel that is older than the bundled one, the musl loader and libraries of
# the old dynamic core (lib/, removed), r9's kited (bin/kited, removed), the panel start failing
fresh; modpath; mkdir -p "$D/scripts" "$D/bin" "$D/run" "$D/www" "$D/override" "$D/lib"
for l in ld-musl-aarch64.so.1 libgcc_s.so.1 libstdc++.so.6; do echo old > "$D/lib/$l"; done
echo old > "$D/bin/kited"
cp "$REPO/tests/settings/r7-no-newline.ini" "$D/settings.ini"; printf '\nSUB_URL="https://example.invalid/sub"\n' >> "$D/settings.ini"
echo 'proxies: __SUB_URL__' > "$D/profile.yaml"
for s in tproxy.sh dataplane.sh v6fake.sh watchdog.sh updater.sh tune_health.awk upgrade.sh fetchicon.sh profiles.sh settings.sh geo.sh web.sh concord.sh ebpf.sh ebpf-sup.sh ebpf-diag.sh apps.sh lib.sh ebpf-rules.sh; do echo old > "$D/scripts/$s"; done
echo old > "$D/www/index.html"; : > "$D/run/stopping"
cp /bin/sleep "$T/httpd"; "$T/httpd" 30 & hp=$!; echo $hp > "$D/run/httpd.pid"
echo 999999999 > "$D/run/watchdog.pid"
echo "core old" > "$D/bin/concord"; echo v1.19.2 > "$D/bin/concord.tag"; : > "$D/bin/concord.user"
printf 'tok' > "$D/token"; echo kept > "$D/run/GeoSite.dat"; printf 'LOG_LEVEL=debug\n' > "$D/override/options"
echo 1 > "$T/wrap.rc"
case_ "install: upgrade from r7 / r8-fix28, BOOTMODE=true, panel start fails" install true arm64
sleep_ 0.2; if [ -d "/proc/$hp" ] && grep -q httpd "/proc/$hp/cmdline" 2>/dev/null; then echo "upgrade: old httpd still running" >> "$T/result"; kill "$hp"; else echo "upgrade: old httpd killed" >> "$T/result"; fi
# a core upgraded from the panel by an older install is replaced by the bundled one even when
# newer: the core comes with the module (the panel's core upgrade is gone, NetProxy has none)
fresh; modpath v1.19.3; mkdir -p "$D/bin"; fake_core > "$D/bin/concord"; echo v1.19.10 > "$D/bin/concord.tag"; : > "$D/bin/concord.user"
case_ "install: panel-upgraded core newer than the bundled one" install false arm64
# WEB_AUTO_START=0: no panel start
fresh; modpath; mkdir -p "$D"; cp "$REPO/files/settings.ini" "$D/settings.ini"; set_ini WEB_AUTO_START 0
case_ "install: WEB_AUTO_START=0, BOOTMODE=true" install true arm64
fresh; modpath
case_ "install: not arm64" install true x86_64

# service.sh: waits for the boot, then the panel backend and (AUTO_START=1) the core
# service.sh runs `concordd boot &`: wait until that process has exited (at most 10 s), so a slow
# runner cannot end settle's quiet window before the boot's web / service calls are recorded
# (no pid after 2 s: an entry that does not run `concordd boot`, e.g. ORIG's old service.sh)
boot_wait() { _i=0; while [ $_i -lt 100 ]; do _bp=$(cat "$T/boot.pid" 2>/dev/null); if [ -n "$_bp" ]; then [ -d "/proc/$_bp" ] || return 0; elif [ $_i -ge 20 ]; then return 0; fi; sleep_ 0.1; _i=$((_i + 1)); done; }
boot() { rm -f "$T/boot.pid"; $SH "$T/service.sh" > "$T/out" 2>&1; boot_wait; }
fresh; dbin; cp "$REPO/files/settings.ini" "$D/settings.ini"; echo 2 > "$T/boot.after"
case_ "boot: defaults (AUTO_START=1, WEB_AUTO_START=1)" boot
fresh; dbin; cp "$REPO/files/settings.ini" "$D/settings.ini"; set_ini AUTO_START 0
case_ "boot: AUTO_START=0" boot
fresh; dbin; cp "$REPO/files/settings.ini" "$D/settings.ini"; set_ini WEB_AUTO_START 0; set_ini AUTO_START '"1"'
case_ "boot: WEB_AUTO_START=0, AUTO_START quoted" boot
fresh; dbin; cp "$REPO/files/settings.ini" "$D/settings.ini"; : > "$MD/disable"
case_ "boot: module disabled" boot

# action.sh: one line, the button's work is concordd service action (tests/service.sh)
fresh; dbin
case_ "action" sh -c "$SH '$T/action.sh' > '$T/out' 2>&1"

# uninstall.sh: core and panel backend stopped, the data directory removed
fresh; dbin; mkdir -p "$D/run" "$D/profiles/a"; echo x > "$D/profiles/a/meta"
case_ "uninstall" sh -c "$SH '$T/uninstall.sh' > '$T/out' 2>&1"

if [ "${UPDATE_GOLDEN:-0}" = 1 ]; then
  mkdir -p "$(dirname "$GOLD")"; cp "$T/result" "$GOLD"; ok "golden written ($GOLD)"
elif diff -u "$GOLD" "$T/result" > "$T/diff"; then
  ok "entries: installer output, files, boot and stop calls match the golden recorded from the old entry scripts"
else
  bad "entries differ from the golden:"; sed 's/^/     | /' "$T/diff"
fi
[ -n "$ORIG" ] && { summary; exit; }

# ---------------------------------------------------------------- beyond the old scripts
# settings.ini is read by concordd (first assignment of a key wins, as everywhere in concordd);
# the old service.sh / customize.sh sourced it (the last one won)
fresh; dbin; cp "$REPO/files/settings.ini" "$D/settings.ini"; set_ini AUTO_START 0; echo AUTO_START=1 >> "$D/settings.ini"; echo WEB_AUTO_START=0 >> "$D/settings.ini"
boot; settle
grep -q 'web start' "$T/calls" && ! grep -q 'service start' "$T/calls" && ok "boot: repeated keys, the first one counts (AUTO_START=0, WEB_AUTO_START=1)" || bad "boot: repeated keys: $(cat "$T/calls")"
fresh; modpath; mkdir -p "$D"; cp "$REPO/files/settings.ini" "$D/settings.ini"; set_ini WEB_AUTO_START 0; echo WEB_AUTO_START=1 >> "$D/settings.ini"
install true arm64
! grep -q 'web restart' "$T/calls" && ok "install: repeated WEB_AUTO_START, the first one (0) counts" || bad "install: repeated keys: $(cat "$T/calls")"
# no settings.ini: nothing starts (the old service.sh stopped at sourcing it), the reason on stderr
fresh; dbin
boot; settle
[ ! -s "$T/calls" ] && grep -q 'settings.ini missing' "$T/out" && ok "boot: no settings.ini: nothing started, reason printed" || bad "boot without settings.ini: $(cat "$T/calls" "$T/out")"
# concordd install that cannot run (or stops before the copy is done): the installer aborts
fresh; modpath; printf '#!/bin/sh\necho "- Installing" ; exit 1\n' > "$M/files/bin/concordd"
install true arm64; _rc=$?
[ "$_rc" = 1 ] && grep -q '^abort: ! concordd install failed' "$T/ui" && grep -q '^ui: - Installing' "$T/ui" && ok "install: concordd install failed: the installer aborts" || bad "install failure not aborted (exit $_rc): $(cat "$T/ui")"
# Q-A, NetProxy customize.sh (dfa0788) :99-111 stop_proxy_if_running, :115-120 restore_live_service,
# :274 / :319-322 no update after a failed stop: an installed version on a running system (an old
# concordd in the data directory) is stopped by itself first; a core that ran is started again
# afterwards, also when the install fails; a failed stop restores the service and updates nothing
qa_install() {   # $1 = the installed core runs (1/0), $2 = the old version's exit code, $3 = BOOTMODE
  fresh; modpath; dbin; echo "core old" > "$D/bin/concord"; rm -f "$T/pidof.args" "$T/pidof.running"
  [ "$1" != 1 ] || : > "$T/pidof.running"
  echo "$2" > "$T/wrap.rc"
  install "${3:-true}" arm64
}
qa_calls() { grep -o 'concordd service [a-z]*' "$T/calls" | tr '\n' ','; }
qa_install 1 0; _rc=$?
[ "$_rc" = 0 ] && [ "$(qa_calls)" = "concordd service stop,concordd service start," ] && [ "$(cat "$D/bin/concord")" = "concord new" ] \
  && grep -q "^pidof -s $D/bin/concord\$" "$T/pidof.args" && ok "install over a running core: the old version stops, the new one starts the core again" \
  || bad "install over a running core (exit $_rc): $(qa_calls) $(cat "$T/ui")"
qa_install 0 0; _rc=$?
[ "$_rc" = 0 ] && [ "$(qa_calls)" = "concordd service stop," ] && [ "$(cat "$D/bin/concord")" = "concord new" ] \
  && ok "install over a stopped core: the old version stops, no core start" || bad "install over a stopped core (exit $_rc): $(qa_calls) $(cat "$T/ui")"
for _r in 1 0; do
  qa_install $_r 1; _rc=$?
  _want="concordd service stop,"; [ $_r = 0 ] || _want="concordd service stop,concordd service start,"
  [ "$_rc" = 1 ] && [ "$(qa_calls)" = "$_want" ] && [ "$(cat "$D/bin/concord")" = "core old" ] && [ -d "$M/files" ] \
    && grep -q '^abort: ! the installed version did not stop: nothing updated, its service restored' "$T/ui" \
    && ok "install: the old version's stop fails (core running=$_r): nothing updated, service restored, abort" \
    || bad "install with a failing stop (core running=$_r, exit $_rc): $(qa_calls) $(cat "$T/ui")"
done
qa_install 1 0 false; _rc=$?
[ "$_rc" = 0 ] && [ -z "$(qa_calls)" ] && [ ! -e "$T/pidof.args" ] && ok "install from recovery over an installed version: nothing stopped or started" || bad "recovery install: $(qa_calls)"
fresh; modpath; dbin; echo "core old" > "$D/bin/concord"; : > "$T/pidof.running"
printf '#!/bin/sh\necho "- Installing" ; exit 1\n' > "$M/files/bin/concordd"
install true arm64; _rc=$?
[ "$_rc" = 1 ] && [ "$(qa_calls)" = "concordd service stop,concordd service start," ] && grep -q '^abort: ! concordd install failed' "$T/ui" \
  && ok "install fails after the old version stopped: the core is started again, abort" || bad "failed install after stop (exit $_rc): $(qa_calls) $(cat "$T/ui")"
rm -f "$T/pidof.running" "$T/pidof.args"
# uninstall refuses a broken CONCORD_DIR ("/", relative) before it stops or removes anything
for _d in / data; do
  : > "$T/calls"; ( cd "$T" && CONCORD_DIR=$_d "$T/wrap" uninstall > "$T/out" 2>&1 ); _rc=$?
  [ "$_rc" = 1 ] && [ ! -s "$T/calls" ] && grep -q 'refusing' "$T/out" && ok "uninstall: CONCORD_DIR=$_d refused, nothing stopped" || bad "uninstall with CONCORD_DIR=$_d (exit $_rc): $(cat "$T/calls" "$T/out")"
done
# a core upgraded from the panel (static or upstream's dynamic release) is replaced by the bundled
# one even when its version is newer: the core comes with the module
for _k in static dynamic; do
  fresh; modpath v1.19.3; mkdir -p "$D/bin"; if [ $_k = dynamic ]; then fake_core dynamic; else fake_core; fi > "$D/bin/concord"; echo v1.19.10 > "$D/bin/concord.tag"; : > "$D/bin/concord.user"
  install false arm64
  [ "$(cat "$D/bin/concord")" = "concord new" ] && [ ! -e "$D/bin/concord.user" ] && grep -q '^ui: - Replacing the core upgraded from the panel (v1.19.10): the core comes with the module' "$T/ui" && ok "install: a $_k core upgraded from the panel is replaced by the bundled one, even when newer" || bad "install: $_k panel core: $(cat "$T/ui")"
done
"$CONCORDD" install > /dev/null 2>&1; [ $? = 2 ] && ok "install without MODPATH: usage, exit 2" || bad "install usage"

# the entries are thin: only the installer's conventions and one concordd call each
code() { grep -v '^[[:space:]]*#' "$REPO/$1" | grep -v '^[[:space:]]*$'; }
# customize.sh keeps one block besides that (Q-A, 2026-12-30, as NetProxy customize.sh:97-121): on
# an upgrade while the system runs, the installed version stops itself with its own program
# (`service stop`; r9's removes its CONCORD_EB_* iptables rules), and a core that was running is
# started again afterwards. The installer itself runs no iptables (no data plane in the entries).
qa() { code customize.sh | awk '/^was_running=false$/ { b = 1 } b { print } b && /^fi$/ { b = 0 } !b && /restore/ { print }'; }
thin() { code customize.sh | awk '/^was_running=false$/ { b = 1 } !b && !/^restore$/ { print } b && /^fi$/ { b = 0 }'; }
[ "$(thin | wc -l)" -le 4 ] && thin | grep -q 'concordd" install' && ok "customize.sh: arch check, set_perm, concordd install, abort when it failed" || bad "customize.sh is not thin: $(thin)"
qa | grep -q '/data/adb/concord/bin/concordd service stop' && qa | grep -q '/data/adb/concord/bin/concordd service start' && ! qa | grep -Eq 'iptables|ip6tables' \
  && ok "customize.sh: the old version stops itself (service stop), a running core is started again; no iptables" || bad "customize.sh stop/restore block: $(qa)"
for e in service.sh action.sh uninstall.sh; do
  [ "$(code $e | wc -l)" -eq 1 ] && code $e | grep -q '/data/adb/concord/bin/concordd ' && ok "$e: one line, calls concordd" || bad "$e is not one concordd line: $(code $e)"
done
grep -n 'settings\.ini' "$REPO/customize.sh" "$REPO/service.sh" "$REPO/action.sh" "$REPO/uninstall.sh" | grep -v ':[0-9]*:#' > "$T/src"
[ -s "$T/src" ] && bad "an entry reads settings.ini itself: $(cat "$T/src")" || ok "no entry sources settings.ini (concordd reads it)"
summary

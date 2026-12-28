#!/bin/sh
# Static checks of what ships in the module (no device needed).
# Run from the repository root:  sh tests/static.sh   (also under mksh / busybox sh)
# shellcheck disable=SC2015
set -u
REPO=$(cd "$(dirname "$0")/.." && pwd)
. "$REPO/tests/helpers.sh"
UI=$REPO/files/run/ui

# ---- web panel: source in panel/, built by tools/build-panel.sh into files/run/ui (not committed)
PANEL=$REPO/panel
if git -C "$REPO" ls-files --error-unmatch files/run/ui > /dev/null 2>&1 || [ -n "$(git -C "$REPO" ls-files files/run/ui)" ]; then bad "files/run/ui is committed (build output)"; else ok "files/run/ui not committed"; fi
[ -f "$PANEL/package-lock.json" ] && ok "panel: package-lock.json committed" || bad "panel: no package-lock.json"
if grep -E '"[~^><=*]|"latest"' "$PANEL/package.json" | grep -qvE '"(node|name|version|type|description|private)"'; then bad "panel: a dependency version is not pinned exactly"; else ok "panel: dependency versions pinned"; fi
# the data plane is eBPF only: no selector, no iptables data plane option anywhere in the panel
for pat in 'DATAPLANE' 'iptables（默认）' 'eBPF（实验）' '只接管本机 IPv4' 'eBPF 模式下这些设置不生效'; do
  if grep -rqF -- "$pat" "$PANEL/src" "$PANEL/index.html"; then bad "panel source contains '$pat'"; else ok "panel source: no '$pat'"; fi
done
grep -rqi 'iptables' "$PANEL/src" && bad "panel source mentions iptables" || ok "panel source: no iptables option"
if [ -f "$UI/index.html" ]; then
  for pat in 'DATAPLANE=' 'iptables（默认）' 'eBPF（实验）'; do
    if grep -rqF -- "$pat" "$UI"; then bad "built panel contains '$pat'"; else ok "built panel: no '$pat'"; fi
  done
  # every JS file parses (a hand patch of the old compiled bundle broke the whole panel in
  # r8-fix30). node is required in CI (REQUIRE_NODE=1); elsewhere the check is skipped without it
  if command -v node > /dev/null 2>&1; then
    _js_bad=0
    for f in "$UI"/assets/*.js "$UI"/sw.js; do
      [ -f "$f" ] || continue
      node --check --input-type=module < "$f" > /dev/null 2>&1 || node --check --input-type=commonjs < "$f" > /dev/null 2>&1 || { echo "  syntax error: ${f#"$REPO"/}"; _js_bad=1; }
    done
    [ "$_js_bad" = 0 ] && ok "built panel: every JS file parses" || bad "built panel: JS syntax error"
  elif [ "${REQUIRE_NODE:-0}" = 1 ]; then bad "node missing: panel JS syntax check is required"
  else skip "node missing: panel JS syntax check"; fi
  # index.html points at files that exist; no leftover of the old panel (zashboard)
  _miss=
  for ref in $(sed -n 's/.*\(src\|href\)="\.\/\([^"]*\)".*/\2/p' "$UI/index.html" | tr ' ' '\n'); do [ -f "$UI/$ref" ] || _miss="$_miss $ref"; done
  [ -z "$_miss" ] && ok "built panel: index.html references exist" || bad "built panel: index.html references missing:$_miss"
  grep -q 'assets/index-[A-Za-z0-9_-]*\.js' "$UI/index.html" && ok "built panel: hashed entry script" || bad "built panel: no hashed entry script in index.html"
  for old in registerSW.js manifest.webmanifest THIRD_PARTY_NOTICES.md; do [ -e "$UI/$old" ] && bad "built panel: old panel file $old" || ok "built panel: no $old"; done
  ls "$UI"/workbox-*.js > /dev/null 2>&1 && bad "built panel: old workbox file" || ok "built panel: no workbox"
  # old installs: the zashboard service worker is replaced by one that clears caches and unregisters
  grep -q 'unregister()' "$UI/sw.js" 2>/dev/null && grep -q 'caches.delete' "$UI/sw.js" && ok "built panel: sw.js removes the old service worker" || bad "built panel: sw.js missing or not the cleanup worker"
  _kb=$(du -sk "$UI" | cut -f1); [ "$_kb" -lt 600 ] && ok "built panel: ${_kb} KB" || bad "built panel: ${_kb} KB (over 600 KB)"
elif [ "${REQUIRE_PANEL:-0}" = 1 ]; then bad "files/run/ui/index.html missing: the panel was not built (tools/build-panel.sh)"
else skip "files/run/ui not built (sh tools/build-panel.sh)"; fi
# third-party binaries: pinned in tools/bins.lock, not committed; the core version matches concord.tag
tag=$(cat "$REPO/files/bin/concord.tag")
v=$(echo "$tag" | sed 's/^v//; s/+/./g')
grep -q "^concord|.*/concord-v$v-aarch64-unknown-linux-musl|" "$REPO/tools/bins.lock" && ok "bins.lock concord matches concord.tag ($tag)" || bad "bins.lock concord does not match concord.tag $tag"
for b in concord curl qjs; do
  if git -C "$REPO" ls-files --error-unmatch "files/bin/$b" > /dev/null 2>&1; then bad "files/bin/$b is committed (should come from tools/fetch-bins.sh)"; else ok "files/bin/$b not committed"; fi
  want=$(grep "^$b|" "$REPO/tools/bins.lock" | cut -d'|' -f5)
  [ ${#want} -eq 64 ] && ok "bins.lock: $b pinned" || bad "bins.lock: $b has no sha256"
  if [ -f "$REPO/files/bin/$b" ]; then
    [ "$(sha256sum "$REPO/files/bin/$b" | cut -d' ' -f1)" = "$want" ] && ok "files/bin/$b matches its pinned sha256" || bad "files/bin/$b differs from bins.lock"
  fi
done

# ---- lib.sh JSON strings and download reasons, upgrade.sh check answer (under each test shell)
LT=$(mktemp -d "${TMPDIR:-/tmp}/static-lib.XXXXXX")
mkdir -p "$LT/run" "$LT/scripts" "$LT/bin" "$LT/m"
cp "$REPO/files/scripts/lib.sh" "$REPO/files/scripts/upgrade.sh" "$LT/scripts/"; : > "$LT/settings.ini"
printf 'version=r8-test\nversionCode=1\nupdateJson=https://raw.githubusercontent.com/x/y/main/update.json\n' > "$LT/m/module.prop"
echo v0.1.1 > "$LT/bin/concord.tag"
printf '#!/bin/sh\necho "curl: (28) Connection timed out after 8001 milliseconds" >&2\nexit 28\n' > "$LT/bin/curl"; chmod 755 "$LT/bin/curl"
( DIR=$LT; . "$LT/scripts/lib.sh"
  printf '%s\n' "$(json_str 'a
b')" > "$LT/r.nl"
  printf '%s\n' "$(json_str "$(printf 'a\tb')")" > "$LT/r.tab"
  printf '%s\n' "$(json_str 'plain text')" > "$LT/r.plain"
  echo 'curl: (28) Connection timed out after 8001 milliseconds' > "$LT/err"
  VCURL_CT=8 VCURL_MT=20; curl_why 28 "$LT/err" api.github.com > "$LT/r.why" )
[ "$(cat "$LT/r.nl")" = '"a\nb"' ] && ok "json_str: newline escaped (one JSON line)" || bad "json_str newline: $(cat "$LT/r.nl")"
[ "$(cat "$LT/r.tab")" = '"a\tb"' ] && ok "json_str: tab escaped" || bad "json_str tab: $(cat "$LT/r.tab")"
[ "$(cat "$LT/r.plain")" = '"plain text"' ] && ok "json_str: plain string" || bad "json_str plain: $(cat "$LT/r.plain")"
[ "$(cat "$LT/r.why")" = 'api.github.com：超时（连接 8 秒 / 总共 20 秒）（curl 28：Connection timed out after 8001 milliseconds）' ] && ok "curl_why: host, reason in words, curl's message" || bad "curl_why: $(cat "$LT/r.why")"
DIR=$LT MODDIR=$LT/m CURL_NO_DOH=1 sh "$LT/scripts/upgrade.sh" check > "$LT/check.out" 2> /dev/null
if python3 -c 'import json,sys; j=json.load(open(sys.argv[1])); m,c=j["module"],j["core"]; assert m["error"] and "raw.githubusercontent.com" in m["detail"] and "curl 28" in m["detail"], m; assert "api.github.com" in c["detail"] and "超时" in c["detail"], c' "$LT/check.out" 2> "$LT/py.err"; then
  ok "upgrade.sh check: each part says its host and curl's reason"
else bad "upgrade.sh check: $(cat "$LT/check.out") $(cat "$LT/py.err")"; fi
grep -q 'upgrade: check failed: module' "$LT/run/service.log" 2> /dev/null && ok "upgrade.sh check: failure in service.log" || bad "upgrade.sh check: not logged"
rm -rf "$LT"
summary

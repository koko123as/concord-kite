#!/system/bin/sh
# Concord TProxy: module and core updates from the panel (fix16)
#   upgrade.sh check            -> JSON {module:{...},core:{...}}
#   upgrade.sh module           -> download the newer module zip, verify sha256, install (reboot to apply)
#   upgrade.sh core [CHANNEL]   -> CHANNEL auto|release|alpha; swap in the newer core, roll back if it does not start
# All downloads go through vcurl (TLS verified). Prints one line "OK message" or "ERROR message".
DIR=${DIR:-/data/adb/concord}
. $DIR/settings.ini
. $DIR/scripts/lib.sh

MODDIR=${MODDIR:-/data/adb/modules/concord_tproxy}
# the module's own updateJson (module.prop), so a branch move only needs a new module.prop
[ -n "$UPDATE_JSON" ] || UPDATE_JSON=$(sed -n 's/^updateJson=//p' "$MODDIR/module.prop" 2>/dev/null | head -n 1 | tr -d '\r')
UPDATE_JSON=${UPDATE_JSON:-https://raw.githubusercontent.com/koko123as/concord-kite/main/update.json}
CORE_REPO=${CORE_REPO:-concord-net/concord}
CORE_ASSET_RE=${CORE_ASSET_RE:-'aarch64-unknown-linux-musl$'}
W=$RUN/upgrade.$$
mkdir -p "$W"; chmod 700 "$W"
trap 'rm -rf "$W"' EXIT

out() { echo "$1 $2"; [ "$1" = OK ] || exit 1; exit 0; }

# first value of a JSON string/number field (one-object documents, e.g. update.json)
jval() { tr -d '\n' < "$1" | sed -n "s/.*\"$2\"[ ]*:[ ]*\"\{0,1\}\([^\",}]*\)\"\{0,1\}.*/\1/p" | head -n 1; }

prop() { sed -n "s/^$1=//p" "$MODDIR/module.prop" 2>/dev/null | head -n 1; }

# 1 when version a < b, comparing the numeric parts in order (v0.1.1+3 -> 0 1 1 3)
vlt() {
  awk -v a="$1" -v b="$2" 'BEGIN{ gsub(/[^0-9]+/," ",a); gsub(/[^0-9]+/," ",b)
    na=split(a,x," "); nb=split(b,y," "); n=na>nb?na:nb
    for(i=1;i<=n;i++){ p=x[i]+0; q=y[i]+0; if(p<q){print 1; exit} if(p>q){print 0; exit} } print 0 }'
}

module_info() {
  vcurl -o "$W/update.json" -- "$UPDATE_JSON" 2> "$W/err" || { WHY=$(curl_why $? "$W/err" "$(url_host "$UPDATE_JSON")"); return 1; }
  M_VER=$(jval "$W/update.json" version); M_CODE=$(jval "$W/update.json" versionCode | tr -cd 0-9)
  M_ZIP=$(jval "$W/update.json" zipUrl)
  I_VER=$(prop version); I_CODE=$(prop versionCode | tr -cd 0-9)
  M_NEW=false; [ -n "$M_CODE" ] && [ "${M_CODE:-0}" -gt "${I_CODE:-0}" ] && M_NEW=true
  return 0
}

# GitHub releases API, newest first. release = newest non-prerelease, alpha = newest of all.
core_info() {
  ch=${1:-release}; [ "$ch" = auto ] && ch=release
  vcurl -H 'Accept: application/vnd.github+json' -o "$W/rel.json" -- \
    "https://api.github.com/repos/$CORE_REPO/releases?per_page=10" 2> "$W/err" || { WHY=$(curl_why $? "$W/err" api.github.com); return 1; }
  # flatten to "tag|prerelease|asset-url" lines (the API output is one field per line)
  # compact or pretty JSON: one field per line either way
  tr ',' '\n' < "$W/rel.json" | awk -v re="$CORE_ASSET_RE" '
    /"tag_name":/ { t=$0; sub(/.*"tag_name": *"/,"",t); sub(/".*/,"",t); tag=t }
    /"prerelease":/ { pre=($0 ~ /true/) }
    /"browser_download_url":/ { u=$0; sub(/.*"browser_download_url": *"/,"",u); sub(/".*/,"",u)
      if (u ~ re) print tag "|" pre "|" u
      if (u ~ /SHA256SUMS$/) print tag "|" pre "|sums|" u }' > "$W/rel.txt"
  if [ "$ch" = alpha ]; then line=$(grep -v '|sums|' "$W/rel.txt" | head -n 1)
  else line=$(grep -v '|sums|' "$W/rel.txt" | grep '|0|' | head -n 1); fi
  C_TAG=${line%%\|*}; C_URL=${line##*\|}
  C_SUMS=$(grep "^$C_TAG|.|sums|" "$W/rel.txt" | head -n 1 | sed 's/.*|sums|//')
  # first line only: `concord --version` may print more, which would break the JSON answer
  C_CUR=$(head -n 1 "$DIR/bin/concord.tag" 2>/dev/null | tr -d '\r'); [ -n "$C_CUR" ] || C_CUR="v$("$DIR/lib/ld-musl-aarch64.so.1" --library-path "$DIR/lib" "$DIR/bin/concord" --version 2>/dev/null | head -n 1 | sed 's/^[^0-9]*//')"
  C_NEW=false; [ -n "$C_TAG" ] && [ "$(vlt "$C_CUR" "$C_TAG")" = 1 ] && C_NEW=true
  return 0
}

# why the last vcurl failed (curl_why, set by module_info / core_info), else the last stderr line
err_line() { [ -n "$WHY" ] && { printf '%s' "$WHY"; return 0; }; redact < "$W/err" 2>/dev/null | grep -v '^[[:space:]]*$' | tail -n 1; }
# vcurl into $W/err; on failure WHY says why (curl_why) for err_line
vget() { WHY=; vcurl "$@" 2> "$W/err"; _vr=$?; [ $_vr -eq 0 ] && return 0; eval "_vu=\${$#}"; WHY=$(curl_why $_vr "$W/err" "$(url_host "$_vu")"); return $_vr; }
url_host() { printf '%s' "$1" | sed 's#^[a-z]*://##; s#[/:?].*##'; }

case "$1" in
  check)
    # the panel waits for this: short limits (8 s to connect, 20 s per part, no retry), module
    # and core read in parallel, each part {installed, latest, available} or {error, detail}
    VCURL_CT=${CHECK_CT:-8}; VCURL_MT=${CHECK_MT:-20}; VCURL_RETRY=0; export VCURL_CT VCURL_MT VCURL_RETRY
    LIM=$((VCURL_MT + 2))
    part_module() {
      if module_info; then
        echo "\"installed\":$(json_str "$I_VER"),\"latest\":$(json_str "$M_VER"),\"available\":$M_NEW"
      else echo "\"error\":\"无法读取 update.json\",\"detail\":$(json_str "$(err_line)")"; fi
    }
    part_core() {
      if core_info "$1"; then
        echo "\"installed\":$(json_str "$C_CUR"),\"latest\":$(json_str "$C_TAG"),\"available\":$C_NEW"
      else echo "\"error\":\"无法读取核心 Release\",\"detail\":$(json_str "$(err_line)")"; fi
    }
    # each part in its own work dir (W is shared otherwise)
    ( W=$W/m; mkdir -p "$W"; wd "$LIM" part_module > "$W.out" 2>/dev/null ) < /dev/null &
    pm_=$!
    ( W=$W/c; mkdir -p "$W"; wd "$LIM" part_core "${2:-release}" > "$W.out" 2>/dev/null ) < /dev/null &
    pc_=$!
    wait $pm_ $pc_
    m=$(cat "$W/m.out" 2>/dev/null); c=$(cat "$W/c.out" 2>/dev/null)
    case "$m" in \"*) ;; *) m="\"error\":\"无法读取 update.json\",\"detail\":$(json_str "$(url_host "$UPDATE_JSON")：${LIM} 秒内没有完成（直连 GitHub，网络慢或被拦截）")" ;; esac
    case "$c" in \"*) ;; *) c="\"error\":\"无法读取核心 Release\",\"detail\":$(json_str "api.github.com：${LIM} 秒内没有完成（直连 GitHub，网络慢或被拦截）")" ;; esac
    # one line in service.log per failed part, so a device report shows the reason without the panel
    case "$m$c" in *'"error"'*) log "upgrade: check failed: module {$m} core {$c}" 2>/dev/null ;; esac
    echo "{\"module\":{$m},\"core\":{$c}}"
    ;;

  module)
    module_info || out ERROR "读取 update.json 失败：$(err_line)"
    [ "$M_NEW" = true ] || out OK "模块已是最新（$I_VER）"
    case "$M_ZIP" in https://*) ;; *) out ERROR "update.json 里的下载地址无效" ;; esac
    vget -o "$W/m.zip" -- "$M_ZIP" || out ERROR "下载模块失败：$(err_line)"
    vget -o "$W/m.sha256" -- "$M_ZIP.sha256" || out ERROR "下载校验文件失败：$(err_line)"
    want=$(cut -d' ' -f1 "$W/m.sha256" | tr -cd '0-9a-f'); got=$(sha256sum "$W/m.zip" | cut -d' ' -f1)
    [ ${#want} -eq 64 ] && [ "$want" = "$got" ] || out ERROR "sha256 不匹配，已放弃安装"
    unzip -l "$W/m.zip" 2>/dev/null | grep -q ' module.prop$' || "$BB" unzip -l "$W/m.zip" 2>/dev/null | grep -q ' module.prop$' \
      || out ERROR "下载到的不是模块 zip"
    if command -v ksud >/dev/null 2>&1 || [ -x /data/adb/ksud ]; then
      K=$(command -v ksud 2>/dev/null || echo /data/adb/ksud); "$K" module install "$W/m.zip" > "$W/inst" 2>&1
    elif command -v apd >/dev/null 2>&1 || [ -x /data/adb/apd ]; then
      K=$(command -v apd 2>/dev/null || echo /data/adb/apd); "$K" module install "$W/m.zip" > "$W/inst" 2>&1
    elif command -v magisk >/dev/null 2>&1; then
      magisk --install-module "$W/m.zip" > "$W/inst" 2>&1
    else out ERROR "找不到 ksud / apd / magisk"; fi
    rc=$?
    [ $rc -eq 0 ] || out ERROR "安装失败：$(redact < "$W/inst" | tail -n 1)"
    log "upgrade: module $I_VER -> $M_VER installed, reboot to apply"
    out OK "已安装 $M_VER，重启手机后生效"
    ;;

  core)
    core_info "${2:-release}" || out ERROR "读取核心 Release 失败：$(err_line)"
    [ -n "$C_URL" ] || out ERROR "Release 里没有 aarch64 musl 核心"
    [ "$C_NEW" = true ] || out OK "核心已是最新（$C_CUR）"
    vget -o "$W/core.dl" -- "$C_URL" || out ERROR "下载核心失败：$(err_line)"
    if [ -n "$C_SUMS" ]; then
      vget -o "$W/sums" -- "$C_SUMS" || out ERROR "下载 SHA256SUMS 失败：$(err_line)"
      want=$(grep " \*\{0,1\}${C_URL##*/}\$" "$W/sums" | cut -d' ' -f1); got=$(sha256sum "$W/core.dl" | cut -d' ' -f1)
      [ -n "$want" ] && [ "$want" = "$got" ] || out ERROR "核心 sha256 不匹配，已放弃"
    fi
    chmod 755 "$W/core.dl"
    v=$("$DIR/lib/ld-musl-aarch64.so.1" --library-path "$DIR/lib" "$W/core.dl" --version 2>/dev/null | head -n 1)
    case "$v" in [0-9]*.*) ;; *) out ERROR "新核心无法运行（缺少库或架构不对），已放弃" ;; esac
    was=0; sh "$DIR/scripts/concord.sh" status 2>/dev/null | grep -q '^running' && was=1
    cp -f "$DIR/bin/concord" "$DIR/bin/concord.bak"; cp -f "$DIR/bin/concord.tag" "$DIR/bin/concord.tag.bak" 2>/dev/null
    mv -f "$W/core.dl" "$DIR/bin/concord.new" && mv -f "$DIR/bin/concord.new" "$DIR/bin/concord"
    echo "$C_TAG" > "$DIR/bin/concord.tag"; touch "$DIR/bin/concord.user"
    if [ $was = 1 ]; then
      if ! sh "$DIR/scripts/concord.sh" restart > "$W/rs" 2>&1 || ! sh "$DIR/scripts/concord.sh" status | grep -q '^running'; then
        mv -f "$DIR/bin/concord.bak" "$DIR/bin/concord"; mv -f "$DIR/bin/concord.tag.bak" "$DIR/bin/concord.tag" 2>/dev/null
        rm -f "$DIR/bin/concord.user"
        sh "$DIR/scripts/concord.sh" restart > /dev/null 2>&1
        log "upgrade: core $C_TAG did not start, rolled back to $C_CUR"
        out ERROR "新核心 $C_TAG 启动失败，已回退到 $C_CUR"
      fi
    fi
    log "upgrade: core $C_CUR -> $C_TAG"
    out OK "核心已升级到 $C_TAG$([ $was = 1 ] && echo '，已重启')"
    ;;

  *) echo "usage: upgrade.sh check|module|core [auto|release|alpha]" >&2; exit 2 ;;
esac

#!/system/bin/sh
# Profile store for the panel (FlClash-style list of profiles).
#   profiles/<id>/meta         name=, type=url|file, mode=full|nodes, updated=, userinfo=, interval=
#   profiles/<id>/url          subscription address (0600, never logged)
#   profiles/<id>/config.yaml  downloaded or pasted profile (0600)
#   profiles/<id>/rules        custom rules for this profile, one per line, inserted first
#   profiles/current           id of the profile the core runs
# Usage: profiles.sh list | add-url NAME MODE (url on stdin) | add-yaml NAME MODE (yaml on stdin)
#        update ID | update-all | delete ID | select ID | set ID KEY VALUE | set-url ID (stdin)
#        get-yaml ID | put-yaml ID (stdin) | get-url ID | rules ID | put-rules ID (stdin)
#        groups ID | migrate
# Errors go to stderr (never with the address); exit 0 on success.
DIR=${DIR:-/data/adb/concord}
. "$DIR/scripts/lib.sh"
mkdir -p "$PROF"
chmod 700 "$PROF" 2>/dev/null

err() { echo "$*" >&2; exit 1; }

new_id() { echo "p$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"; }

clean_name() { printf '%s' "$1" | tr -d '\r\n\\' | cut -c1-64; }

need_id() { valid_id "$1" && [ -d "$PROF/$1" ] || err "配置不存在"; }

is_profile() { grep -Eq '^(proxies|proxy-providers):' "$1"; }

# download URL (file) into $2, headers into $3.
# 1) busybox wget direct (core gid, bypasses the proxy)
# 2) a throw-away Concord instance (rustls): busybox's own TLS cannot talk to every server
#    (e.g. "not RSA or ECDSA cert"), and wget only uses openssl when one happens to be in PATH
# 3) busybox wget through the proxy when the core is running
fetch() {
  _url=$(cat "$1"); rm -f "$2" "$3"
  [ -n "$BB" ] || err "找不到 busybox（需要 wget）"
  _gid=; [ -x "$DIR/bin/gidrun" ] && "$DIR/bin/gidrun" /system/bin/true 2>/dev/null && _gid="$DIR/bin/gidrun"
  # fix14: busybox wget does not verify TLS certificates. For https, use the throw-away core
  # (rustls) only, unless SUB_TLS_VERIFY=0 allows the old unverified wget path.
  # fix16: the bundled curl verifies TLS and keeps the raw bytes (so nodes the core cannot
  # parse can be skipped later instead of failing the whole download)
  if vcurl -D "$3" -o "$2" -- "$_url" 2> "$3.curl" && [ -s "$2" ]; then rm -f "$3.curl"; return 0; fi
  rm -f "$2"
  case "$_url" in https://*|HTTPS://*)
    if [ "${SUB_TLS_VERIFY:-1}" = 1 ]; then
      fetch_core "$1" "$2" "$3" "$_gid" && { rm -f "$3.curl"; return 0; }
      head -n 1 "$3.curl" >> "$3.core" 2>/dev/null; rm -f "$3.curl"
      { echo "（https 订阅只用校验证书的方式下载；确实需要时可在模块设置关闭「订阅下载校验证书」）"; cat "$3.core" 2>/dev/null; } > "$3"
      rm -f "$3.core"; return 1
    fi ;;
  esac
  rm -f "$3.curl"
  $_gid "$BB" wget -Y off -q -S -T 25 -U "$SUB_UA" -O "$2" "$_url" 2> "$3" && [ -s "$2" ] && return 0
  mv -f "$3" "$3.wget" 2>/dev/null
  fetch_core "$1" "$2" "$3" "$_gid" && { rm -f "$3.wget"; return 0; }
  if [ -f "$RUN/concord.pid" ] && [ -d "/proc/$(cat "$RUN/concord.pid")" ]; then
    "$BB" wget -q -S -T 25 -U "$SUB_UA" -O "$2" "$_url" 2> "$3" && [ -s "$2" ] && { rm -f "$3.wget"; return 0; }
  fi
  # report wget's reason (first attempt) plus the core's
  { cat "$3.wget" 2>/dev/null; cat "$3.core" 2>/dev/null; } > "$3"; rm -f "$3.wget" "$3.core"
  return 1
}

fetch_core() {   # $1 url file, $2 out, $3 hdr, $4 gidrun or empty
  _cd=$RUN/dl.$$; rm -rf "$_cd"; mkdir -p "$_cd"; chmod 700 "$_cd"
  _q=$(sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' "$1" | head -n 1)
  _ua=$(printf '%s' "$SUB_UA" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')
  cat > "$_cd/c.yaml" <<EOF
mixed-port: 0
allow-lan: false
mode: rule
log-level: warning
ipv6: false
routing-mark: $(core_routing_mark)
dns:
  enable: true
  ipv6: false
  default-nameserver: [223.5.5.5, 119.29.29.29]
  nameserver: [223.5.5.5, 119.29.29.29]
proxy-providers:
  dl:
    type: http
    url: "$_q"
    path: ./dl.yaml
    interval: 0
    header:
      User-Agent: ["$_ua"]
proxy-groups:
  - {name: G, type: select, use: [dl], proxies: [DIRECT]}
rules:
  - MATCH,DIRECT
EOF
  chmod 600 "$_cd/c.yaml"
  $4 "$DIR/lib/ld-musl-aarch64.so.1" --library-path "$DIR/lib" "$DIR/bin/concord" run \
    -c "$_cd/c.yaml" -d "$_cd" > "$_cd/log" 2>&1 < /dev/null &
  _pid=$!
  _i=0
  while [ $_i -lt 120 ]; do
    [ -s "$_cd/dl.yaml" ] && { sleep 0.5; break; }
    [ -d "/proc/$_pid" ] || break
    sleep 0.25; _i=$((_i + 1))
  done
  kill "$_pid" 2>/dev/null; sleep 0.2; kill -9 "$_pid" 2>/dev/null
  if [ -s "$_cd/dl.yaml" ]; then
    mv -f "$_cd/dl.yaml" "$2"
    [ -s "$_cd/dl.yaml.subscription-info" ] && printf 'subscription-userinfo: %s\n' "$(head -n 1 "$_cd/dl.yaml.subscription-info")" > "$3"
    rm -rf "$_cd"; return 0
  fi
  grep -E 'ERROR|WARN|error' "$_cd/log" | grep -iv 'tproxy\|geo' | tail -n 1 | redact | sed 's/^/core: /' > "$3.core"
  rm -rf "$_cd"; return 1
}

# header value (case-insensitive) from a wget -S dump
hdr() { awk -v h="$2" 'BEGIN{h=tolower(h)} { l=$0; sub(/^ +/,"",l); sub(/\r$/,"",l)
  i=index(l,":"); if (i && tolower(substr(l,1,i-1))==h) { v=substr(l,i+1); sub(/^ +/,"",v); last=v } }
  END{ if (last!="") print last }' "$1"; }

fetch_error() {   # short reason without the address
  # busybox wget prints "note: TLS certificate validation not implemented" on every https
  # download; that is not the failure. Take the last real error line instead.
  _e=$(grep -v -e 'note: TLS certificate' -e '^ *HTTP/' -e '^  ' -e '^Connecting to' "$1" 2>/dev/null \
       | grep -v '^[[:space:]]*$' | tail -n 1 | redact | sed 's/^wget: //')
  [ -n "$_e" ] || _e="下载失败（没有返回错误信息）"
  echo "下载失败：$_e"
}

# download profile $1 into place, keep the previous copy if the new one is not usable
download() {
  _d=$PROF/$1
  [ -s "$_d/url" ] || err "这个配置不是 URL 订阅"
  fetch "$_d/url" "$_d/dl.tmp" "$_d/dl.hdr" || { _m=$(fetch_error "$_d/dl.hdr"); rm -f "$_d/dl.tmp" "$_d/dl.hdr"; err "$_m"; }
  sed -i -e "1s/^$(printf '\357\273\277')//" -e 's/\r$//' "$_d/dl.tmp"
  if ! is_profile "$_d/dl.tmp"; then
    rm -f "$_d/dl.tmp" "$_d/dl.hdr"
    err "下载到的不是 Clash/mihomo 配置（可能是 base64 节点列表，试试在模块设置里换 UA，或用订阅转换）"
  fi
  mv -f "$_d/dl.tmp" "$_d/config.yaml"; chmod 600 "$_d/config.yaml"
  meta_set "$1" updated "$(date +%s)"
  touch "$_d/dl.hdr"   # the verified (core) download path writes no headers
  _ui=$(hdr "$_d/dl.hdr" subscription-userinfo | tr -d '\\'); meta_set "$1" userinfo "$_ui"
  _iv=$(hdr "$_d/dl.hdr" profile-update-interval | tr -cd '0-9'); [ -n "$_iv" ] && [ "$(meta_get "$1" interval_user)" != 1 ] && meta_set "$1" interval "$_iv"
  if [ -z "$(meta_get "$1" name)" ]; then
    _fn=$(hdr "$_d/dl.hdr" content-disposition | sed -n "s/.*filename\*=[Uu][Tt][Ff]-8''\([^;]*\).*/\1/p")
    [ -n "$_fn" ] && [ -n "$BB" ] && _fn=$("$BB" httpd -d "$_fn" 2>/dev/null)
    [ -n "$_fn" ] || _fn=$(hdr "$_d/dl.hdr" content-disposition | sed -n 's/.*filename="\{0,1\}\([^";]*\).*/\1/p')
    [ -n "$_fn" ] && meta_set "$1" name "$(clean_name "${_fn%.yaml}")"
  fi
  rm -f "$_d/dl.hdr"
  [ -s "$_d/script_url" ] && { fetch_script "$1" || echo "WARN: 覆写脚本下载失败，继续用旧脚本" >&2; }
  return 0
}

# fix17: remote override script -> script.js (kept when the new one cannot be downloaded)
fetch_script() {
  _d=$PROF/$1; _u=$(head -n 1 "$_d/script_url" 2>/dev/null)
  [ -n "$_u" ] || return 0
  vcurl -o "$_d/script.tmp" -- "$_u" 2> "$_d/script.err" && [ -s "$_d/script.tmp" ] || { rm -f "$_d/script.tmp"; return 1; }
  rm -f "$_d/script.err"; tr -d '\r' < "$_d/script.tmp" > "$_d/script.js"; rm -f "$_d/script.tmp"; chmod 600 "$_d/script.js"
  meta_set "$1" script_updated "$(date +%s)"
}

check_url() {
  case "$1" in http://*|https://*) ;; *) err "地址要以 http:// 或 https:// 开头" ;; esac
  case "$1" in *'"'*|*'`'*|*'$'*|*'\'*|*' '*) err "地址里有不允许的字符" ;; esac
}
check_mode() { case "$1" in full|nodes) ;; *) err "模式只能是 full 或 nodes" ;; esac; }

numv() { _n=$(printf '%s' "$1" | tr -cd 0-9); echo "${_n:-0}"; }

json_profile() {   # $1 id ; fix21: one awk per profile instead of ~15 processes
  _d=$PROF/$1; _m=$_d/meta; [ -f "$_m" ] || _m=/dev/null
  _has=false; [ -s "$_d/config.yaml" ] && _has=true
  [ -n "${_curid+x}" ] || _curid=$(current_id)
  _cur=false; [ "$_curid" = "$1" ] && _cur=true
  _nr=0; [ -s "$_d/rules" ] && _nr=$(grep -cv '^[[:space:]]*$' "$_d/rules")
  _sc=none; [ -s "$_d/script.js" ] && _sc=local; [ -s "$_d/script_url" ] && _sc=remote
  awk -v id="$1" -v cur="$_cur" -v has="$_has" -v nr="$_nr" -v sc="$_sc" '
    function esc(s,   o, c, i, n) { o = ""; n = length(s); for (i = 1; i <= n; i++) { c = substr(s, i, 1); if (c == "\\") o = o "\\\\"; else if (c == "\"") o = o "\\\""; else if (c == "\t") o = o "\\t"; else if (c !~ /[[:cntrl:]]/) o = o c } return o }
    function digits(s) { gsub(/[^0-9]/,"",s); return s == "" ? "0" : s }
    { p=index($0,"="); if (!p) next; k=substr($0,1,p-1); if (!(k in m)) m[k]=substr($0,p+1) }
    END {
      printf "{\"id\":\"%s\",\"name\":\"%s\",\"type\":\"%s\",\"mode\":\"%s\",\"updated\":%s,\"interval\":%s,\"current\":%s,\"hasConfig\":%s,\"rules\":%s,\"script\":\"%s\",",
        id, esc(m["name"]), esc(m["type"]), esc(m["mode"]), digits(m["updated"]), digits(m["interval"]), cur, has, nr, sc
      if (m["userinfo"] == "") { printf "\"userinfo\":null}"; exit }
      n=split(m["userinfo"],a,";")
      for (i=1;i<=n;i++) { q=a[i]; gsub(/ /,"",q); e=index(q,"="); if (!e) continue; kk=substr(q,1,e-1); if (!(kk in u)) u[kk]=substr(q,e+1) }
      printf "\"userinfo\":{\"upload\":%s,\"download\":%s,\"total\":%s,\"expire\":%s}}", digits(u["upload"]), digits(u["download"]), digits(u["total"]), digits(u["expire"])
    }' "$_m"
}

order() { [ -f "$PROF/order" ] && cat "$PROF/order"; for d in "$PROF"/*/; do [ -d "$d" ] && basename "$d"; done; }

case "$1" in
  list)
    printf '['; first=1
    for id in $(order | awk '!s[$0]++'); do
      valid_id "$id" && [ -d "$PROF/$id" ] || continue
      [ $first = 1 ] || printf ','; first=0
      json_profile "$id"
    done
    printf ']\n'
    ;;
  add-url)
    check_mode "$3"; IFS= read -r url; url=$(printf '%s' "$url" | tr -d '\r\n')
    check_url "$url"
    id=$(new_id); mkdir -p "$PROF/$id"; chmod 700 "$PROF/$id"
    printf '%s\n' "$url" > "$PROF/$id/url"; chmod 600 "$PROF/$id/url"
    meta_set "$id" name "$(clean_name "$2")"; meta_set "$id" type url; meta_set "$id" mode "$3"
    ( download "$id" ) || { rm -rf "$PROF/${id:?}"; exit 1; }
    [ -n "$(meta_get "$id" name)" ] || meta_set "$id" name "订阅"
    echo "$id" >> "$PROF/order"
    [ -n "$(current_id)" ] || echo "$id" > "$PROF/current"
    echo "$id"
    ;;
  add-yaml)
    check_mode "$3"
    id=$(new_id); mkdir -p "$PROF/$id"; chmod 700 "$PROF/$id"
    sed -e "1s/^$(printf '\357\273\277')//" -e 's/\r$//' > "$PROF/$id/config.yaml"; chmod 600 "$PROF/$id/config.yaml"
    is_profile "$PROF/$id/config.yaml" || { rm -rf "$PROF/${id:?}"; err "不是 Clash/mihomo 配置（需要 proxies 或 proxy-providers）"; }
    n=$(clean_name "$2"); [ -n "$n" ] || n="本地配置"
    meta_set "$id" name "$n"; meta_set "$id" type file; meta_set "$id" mode "$3"; meta_set "$id" updated "$(date +%s)"
    echo "$id" >> "$PROF/order"
    [ -n "$(current_id)" ] || echo "$id" > "$PROF/current"
    echo "$id"
    ;;
  update)
    need_id "$2"; download "$2"
    ;;
  update-all)
    rc=0
    for id in $(order | awk '!s[$0]++'); do
      valid_id "$id" && [ -s "$PROF/$id/url" ] || continue
      ( download "$id" ) 2> "$RUN/upd.err" || { rc=1; echo "$(meta_get "$id" name): $(cat "$RUN/upd.err")" >&2; }
    done
    rm -f "$RUN/upd.err"; exit $rc
    ;;
  delete)
    need_id "$2"; rm -rf "$PROF/${2:?}"
    grep -vx "$2" "$PROF/order" > "$PROF/order.tmp" 2>/dev/null; mv -f "$PROF/order.tmp" "$PROF/order"
    if [ "$(cat "$PROF/current" 2>/dev/null)" = "$2" ]; then
      nx=$(order | awk '!s[$0]++' | while read -r i; do [ -d "$PROF/$i" ] && { echo "$i"; break; }; done)
      if [ -n "$nx" ]; then echo "$nx" > "$PROF/current"; else rm -f "$PROF/current"; fi
    fi
    ;;
  select)
    need_id "$2"; echo "$2" > "$PROF/current"
    ;;
  set)
    need_id "$2"
    case "$3" in
      name) n=$(clean_name "$4"); [ -n "$n" ] || err "名称不能为空"; meta_set "$2" name "$n" ;;
      mode) check_mode "$4"; meta_set "$2" mode "$4" ;;
      interval)
        v=$(printf '%s' "$4" | tr -cd 0-9); v=${v:-0}
        [ ${#v} -le 4 ] && [ "$v" -le 8760 ] || err "间隔最多 8760 小时"
        meta_set "$2" interval "$v"; meta_set "$2" interval_user 1 ;;
      *) err "unknown key" ;;
    esac
    ;;
  set-url)
    need_id "$2"; IFS= read -r url; url=$(printf '%s' "$url" | tr -d '\r\n'); check_url "$url"
    printf '%s\n' "$url" > "$PROF/$2/url"; chmod 600 "$PROF/$2/url"; meta_set "$2" type url
    ;;
  get-url) need_id "$2"; cat "$PROF/$2/url" 2>/dev/null ;;
  get-yaml) need_id "$2"; cat "$PROF/$2/config.yaml" 2>/dev/null ;;
  put-yaml)
    need_id "$2"
    sed -e "1s/^$(printf '\357\273\277')//" -e 's/\r$//' > "$PROF/$2/edit.tmp"
    is_profile "$PROF/$2/edit.tmp" || { rm -f "$PROF/$2/edit.tmp"; err "不是 Clash/mihomo 配置（需要 proxies 或 proxy-providers）"; }
    [ -f "$PROF/$2/config.yaml" ] && cp -f "$PROF/$2/config.yaml" "$PROF/$2/config.bak"
    mv -f "$PROF/$2/edit.tmp" "$PROF/$2/config.yaml"; chmod 600 "$PROF/$2/config.yaml"
    meta_set "$2" updated "$(date +%s)"
    ;;
  get-script) need_id "$2"; cat "$PROF/$2/script.js" 2>/dev/null || : ;;
  get-script-url) need_id "$2"; cat "$PROF/$2/script_url" 2>/dev/null || : ;;
  put-script)   # code on stdin (empty = remove); $3 = remote url ("" = local only)
    need_id "$2"; u=$(printf '%s' "$3" | tr -d '\r\n')
    if [ -n "$u" ]; then
      case "$u" in https://*|http://*) ;; *) err "脚本地址只支持 http 或 https" ;; esac
      _old=$(cat "$PROF/$2/script_url" 2>/dev/null)
      printf '%s\n' "$u" > "$PROF/$2/script_url"; chmod 600 "$PROF/$2/script_url"
      cat > /dev/null
      if ! fetch_script "$2"; then
        _e=$(redact < "$PROF/$2/script.err" 2>/dev/null | tail -n 1); rm -f "$PROF/$2/script.err"
        if [ -n "$_old" ]; then printf '%s\n' "$_old" > "$PROF/$2/script_url"; else rm -f "$PROF/$2/script_url"; fi
        err "脚本下载失败，没有改动：${_e:-无响应}"
      fi
    else
      rm -f "$PROF/$2/script_url"
      tr -d '\r' > "$PROF/$2/script.tmp"
      if [ -s "$PROF/$2/script.tmp" ]; then mv -f "$PROF/$2/script.tmp" "$PROF/$2/script.js"; chmod 600 "$PROF/$2/script.js"
      else rm -f "$PROF/$2/script.tmp" "$PROF/$2/script.js"; fi
    fi
    ;;
  rules) need_id "$2"; cat "$PROF/$2/rules" 2>/dev/null ;;
  put-rules)
    need_id "$2"
    # one rule per line: TYPE,VALUE,TARGET[,no-resolve]  (MATCH,TARGET also allowed)
    tr -d '\r' | awk -F, 'NF>=2 && $0 !~ /^[ \t]*#/ { gsub(/^[ \t]+|[ \t]+$/, ""); print }' > "$PROF/$2/rules.tmp"
    mv -f "$PROF/$2/rules.tmp" "$PROF/$2/rules"; chmod 600 "$PROF/$2/rules"
    ;;
  groups)
    need_id "$2"
    if [ "$(meta_get "$2" mode)" = full ]; then src=$PROF/$2/config.yaml; else src=$DIR/profile.yaml; grep -q __SUB_URL__ "$src" || src=$DIR/scripts/profile.default.yaml; fi
    printf '['; first=1
    { sed 's/\r$//' "$src" 2>/dev/null | awk '
        /^[^ \t#-]/ { on = ($0 ~ /^proxy-groups:/) ; next }
        on { l = $0
          if (match(l, /name:[ \t]*/) && (l ~ /^ *- *\{?name:/ || l ~ /^ *- *\{/ || l ~ /^ +name:/)) {
            v = substr(l, RSTART + RLENGTH)
            if (v ~ /^"/) { v = substr(v, 2); sub(/".*/, "", v) }
            else if (v ~ /^'"'"'/) { v = substr(v, 2); sub(/'"'"'.*/, "", v) }
            else { sub(/[,}].*$/, "", v); sub(/[ \t]+#.*$/, "", v); sub(/[ \t]+$/, "", v) }
            if (v != "" && !s[v]++) print v } }'
      printf '%s\n' DIRECT REJECT; } | while IFS= read -r g; do
        [ $first = 1 ] || printf ','; first=0; json_str "$g"
      done
    printf ']\n'
    ;;
  migrate)
    # r7 -> r8: SUB_URL in settings.ini becomes the "默认订阅" profile (nodes mode)
    [ -n "$SUB_URL" ] || exit 0
    for d in "$PROF"/*/; do [ -d "$d" ] && exit 0; done
    id=$(new_id); mkdir -p "$PROF/$id"; chmod 700 "$PROF/$id"
    printf '%s\n' "$SUB_URL" > "$PROF/$id/url"; chmod 600 "$PROF/$id/url"
    meta_set "$id" name "默认订阅"; meta_set "$id" type url; meta_set "$id" mode nodes
    # r7 already downloaded the subscription as the provider file; reuse it
    if [ -s "$RUN/providers/sub.yaml" ] && is_profile "$RUN/providers/sub.yaml"; then
      cp -f "$RUN/providers/sub.yaml" "$PROF/$id/config.yaml"; chmod 600 "$PROF/$id/config.yaml"
      meta_set "$id" updated "$(date -r "$RUN/providers/sub.yaml" +%s 2>/dev/null || date +%s)"
    fi
    echo "$id" > "$PROF/order"; echo "$id" > "$PROF/current"
    echo "$id"
    ;;
  *) err "usage: profiles.sh list|add-url|add-yaml|update|update-all|delete|select|set|set-url|get-url|get-yaml|put-yaml|rules|put-rules|groups|migrate" ;;
esac

#!/system/bin/sh
# Build the profile the core runs: sh gen.sh OUT_FILE
#   current profile (profiles/current) in "full" mode  -> the subscription's own config, with
#       our ports/controller/secret forced and inbounds removed;
#   current profile in "nodes" mode                  -> profile.yaml template, subscription used
#       as a proxy-provider only (r7 behaviour);
#   no profiles at all                               -> r7 behaviour exactly (SUB_URL / profile.yaml).
# Env: NO_SUB_DNS=1 forces the built-in DNS. Prints one warning line per fallback to stderr.
DIR=${DIR:-/data/adb/concord}
. "$DIR/scripts/lib.sh"

OUT=$1
[ -n "$OUT" ] || { echo "usage: gen.sh OUT" >&2; exit 2; }
W=$RUN/gen.$$
mkdir -p "$RUN/providers"
trap 'rm -rf "$W"' EXIT
mkdir -p "$W"

fail() { echo "ERROR: $*" >&2; exit 1; }

# CRLF / BOM clean copy
BOM=$(printf '\357\273\277')
clean() { sed -e "1s/^$BOM//" -e 's/\r$//' "$1"; }

TPL=$DIR/profile.yaml
grep -q '__SUB_URL__' "$TPL" 2>/dev/null || TPL=$DIR/scripts/profile.default.yaml

# --- awk library: top-level YAML blocks ---------------------------------------------------
# A top-level key is a line starting at column 0 that is not a comment, list item or doc marker.
AWK_TOP='function topkey(l,  k) {
  if (l ~ /^[ \t]/ || l ~ /^#/ || l ~ /^-/ || l ~ /^\.\.\./ || l == "") return ""
  if (l !~ /:([ \t]|$)/) return ""
  k = l; sub(/:([ \t].*)?$/, "", k); sub(/:.*/, "", k)
  gsub(/^["'"'"']|["'"'"']$/, "", k); return k }'

# print the block of top-level KEY from FILE (empty when absent)
block() {
  awk -v want="$2" "$AWK_TOP"'
    { k = topkey($0) }
    k != "" { on = (k == want) }
    on { print }' "$1"
}

# value of a scalar top-level key
scalar() {
  awk -v want="$2" "$AWK_TOP"'
    topkey($0) == want { v = $0; sub(/^[^:]*:[ \t]*/, "", v); sub(/[ \t]+#.*$/, "", v)
      gsub(/^["'"'"']|["'"'"']$/, "", v); print v; exit }' "$1"
}

# FILE minus the listed top-level keys
drop_keys() {
  awk -v keys=" $2 " "$AWK_TOP"'
    { k = topkey($0) }
    k != "" { skip = (index(keys, " " k " ") > 0) }
    !skip { print }' "$1"
}

# names of rule-providers defined in FILE
ruleset_names() {
  block "$1" rule-providers | awk 'NR==1{next}
    /^[ \t]*#/ || /^[ \t]*$/ {next}
    { match($0, /^ */); if (ind == "") ind = RLENGTH
      if (RLENGTH == ind && $0 ~ /:/) { k = $0; sub(/^ */, "", k); sub(/:.*/, "", k)
        gsub(/^["'"'"']|["'"'"']$/, "", k); print k } }'
}

# proxy and group names defined in FILE (targets a custom rule may use)
target_names() {
  { block "$1" proxies; block "$1" proxy-groups; } | awk '
    { l = $0
      if (match(l, /name:[ \t]*/)) {
        v = substr(l, RSTART + RLENGTH)
        if (v ~ /^"/) { v = substr(v, 2); sub(/".*/, "", v) }
        else if (v ~ /^'"'"'/) { v = substr(v, 2); sub(/'"'"'.*/, "", v) }
        else { sub(/[,}].*$/, "", v); sub(/[ \t]+#.*$/, "", v); sub(/[ \t]+$/, "", v) }
        if (v != "") print v } }'
  printf '%s\n' DIRECT REJECT REJECT-DROP PASS COMPATIBLE GLOBAL
}

# DNS block from the subscription: drop rule-set references that are not defined (KEEP list),
# force listen / ipv6, make sure default-nameserver exists.
fix_sub_dns() {   # $1 dns block file, $2 space separated rule-sets to keep, $3 ipv6 true/false
  awk -v keep=" $2 " -v port="$DNS_PORT" -v v6="$3" '
    function bad(l,  s, n) {   # 1 when the line references a rule-set not in keep
      s = l
      while (match(s, /rule-set:[^,"'"'"' \t\]]+/)) {
        n = substr(s, RSTART + 9, RLENGTH - 9)
        if (index(keep, " " n " ") == 0) return 1
        s = substr(s, RSTART + RLENGTH)
      }
      return 0 }
    NR == 1 { head = $0; next }
    { match($0, /^ */); ind = RLENGTH
      if ($0 ~ /^[ \t]*$/ || $0 ~ /^[ \t]*#/) { lines[++n] = $0; next }
      if (skip && ind > sind) next
      skip = 0
      if (bad($0)) { skip = 1; sind = ind; dropped++; next }
      if (cind == "") cind = ind
      if (ind == cind && $0 ~ /^ *(listen|ipv6):/) next
      if (ind == cind && $0 ~ /^ *default-nameserver:/) dn = 1
      lines[++n] = $0 }
    END {
      if (cind == "" || cind == 0) cind = 2
      sp = sprintf("%" cind "s", "")
      print head
      print sp "listen: 0.0.0.0:" port
      print sp "ipv6: " v6
      for (i = 1; i <= n; i++) print lines[i]
      if (!dn) { print sp "default-nameserver:"; print sp "  - 223.5.5.5"; print sp "  - 119.29.29.29" }
      if (dropped) print "rule-set entries dropped: " dropped > "/dev/stderr"
    }' "$1"
}

# built-in DNS from the template with our listen port / ipv6
builtin_dns() {
  block "$TPL" dns | awk -v port="$DNS_PORT" -v v6="$1" '
    NR == 1 { print; next }
    /^ *listen:/ { sub(/listen:.*/, "listen: 0.0.0.0:" port) }
    /^ *ipv6:/ { match($0, /^ */); if (ci == "" || RLENGTH == ci) sub(/ipv6:.*/, "ipv6: " v6) }
    { if (ci == "" && $0 !~ /^[ \t]*$/) { match($0, /^ */); ci = RLENGTH } print }'
}

# ---------------------------------------------------------------- base profile -----------
CUR=$(current_id)
MODE=legacy
[ -n "$CUR" ] && MODE=$(meta_get "$CUR" mode)
[ -n "$CUR" ] && [ "$MODE" != full ] && MODE=nodes
SRC=
[ -n "$CUR" ] && SRC=$PROF/$CUR/config.yaml

case "$MODE" in
  legacy)
    if grep -q '__SUB_URL__' "$DIR/profile.yaml"; then
      if [ -n "$SUB_URL" ]; then
        esc=$(printf '%s' "$SUB_URL" | sed -e 's/[\\&#]/\\&/g')
        sed "s#__SUB_URL__#$esc#" "$DIR/profile.yaml" > "$W/base"
      else
        # fix22: first install, nothing to proxy yet. Start the core DIRECT-only so the panel
        # (which needs the controller) can be set up and a profile added; that profile then
        # hot-reloads over this one.
        awk "$AWK_TOP"'
          function flush() { if (g != "") { printf "%s", g; if (!hp) print "    proxies: [DIRECT]" } g = ""; hp = 0 }
          { k = topkey($0) }
          k != "" { flush(); inpp = (k == "proxy-providers"); ing = (k == "proxy-groups") }
          inpp { next }
          ing && /^  - / { flush() }
          ing && /^    use:/ { next }
          ing && /^    proxies:/ { hp = 1 }
          ing && k == "" { g = g $0 "\n"; next }
          { print }
          END { flush() }' "$DIR/profile.yaml" > "$W/base"
        echo "WARN: 还没有配置，核心先以直连模式运行；在面板「配置」里添加订阅后自动生效" >&2
      fi
    else
      clean "$DIR/profile.yaml" > "$W/base"
    fi
    DNS_SRC=$RUN/providers/sub.yaml
    ;;
  nodes)
    if [ -s "$SRC" ]; then
      clean "$SRC" > "$RUN/providers/sub.yaml"; chmod 600 "$RUN/providers/sub.yaml"
      # provider "sub" becomes a local file provider (we download it ourselves)
      awk "$AWK_TOP"'
        { k = topkey($0) }
        k != "" { inpp = (k == "proxy-providers") }
        inpp && /^  [^ #]/ { insub = ($0 ~ /^  sub:/) }
        inpp && insub && /^ +type: *http/ { sub(/http/, "file") }
        inpp && insub && /^    url:/ { next }
        { print }' "$TPL" > "$W/base"
    else
      url=$(cat "$PROF/$CUR/url" 2>/dev/null)
      [ -n "$url" ] || fail "profile has no downloaded config yet (press update)"
      esc=$(printf '%s' "$url" | sed -e 's/[\\&#]/\\&/g')
      sed "s#__SUB_URL__#$esc#" "$TPL" > "$W/base"
      echo "WARN: not downloaded yet, the core fetches the subscription itself" >&2
    fi
    DNS_SRC=$RUN/providers/sub.yaml
    ;;
  full)
    [ -s "$SRC" ] || fail "profile has no downloaded config yet (press update)"
    clean "$SRC" > "$W/base"
    DNS_SRC=$W/base
    ;;
esac

grep -Eq '^(proxies|proxy-providers|proxy-groups|rules):' "$W/base" || fail "not a Clash/mihomo YAML profile"

# fix17: the profile's override script (FlClash style: const main = (config) => config)
if [ -n "$CUR" ] && [ -s "$PROF/$CUR/script.js" ] && [ "$(meta_get "$CUR" script_off)" != 1 ]; then
  if run_override "$W/base" "$PROF/$CUR/script.js" "$W/base.js" 2> "$W/js.err"; then
    mv -f "$W/base.js" "$W/base"; echo "INFO: override script applied" >&2
  else
    echo "WARN: 覆写脚本未执行（$(head -n 1 "$W/js.err")），配置照常应用" >&2
  fi
fi

# fix16: nodes the core cannot parse are dropped (and taken out of the groups) instead of
# making the core reject the whole profile; the names go to run/skipped.txt for the panel
: > "$RUN/skipped.txt"
SAN=; case "$MODE" in full) SAN=$W/base ;; nodes) [ -s "$RUN/providers/sub.yaml" ] && SAN=$RUN/providers/sub.yaml ;; esac
if [ -n "$SAN" ] && [ "${SKIP_BAD_NODES:-1}" = 1 ]; then
  sanitize "$SAN" "$RUN/skipped.txt"
  if [ -s "$RUN/skipped.txt" ]; then
    echo "WARN: 已跳过 $(grep -c . "$RUN/skipped.txt") 个核心不支持的节点：$(head -n 5 "$RUN/skipped.txt" | awk 'NR>1{printf "、"}{printf "%s",$0}')$([ "$(grep -c . "$RUN/skipped.txt")" -gt 5 ] && echo ' 等')" >&2
  fi
fi

# ---------------------------------------------------------------- overrides ---------------
LOG_LEVEL=$(opt_get LOG_LEVEL); [ -n "$LOG_LEVEL" ] || LOG_LEVEL=$(scalar "$W/base" log-level)
case "$LOG_LEVEL" in silent|error|warning|info|debug) ;; *) LOG_LEVEL=warning ;; esac
V6=false; [ "$(opt_get IPV6)" = 1 ] && V6=true
# IPv6 TProxy hands apps' IPv6 to the core, so the core must speak IPv6. Not in eBPF mode: kited
# takes IPv4 only and apps' IPv6 is rejected there, so AAAA answers and IPv6 dials by the core
# would only add failed attempts (IPV6_TPROXY is ignored in eBPF mode).
[ "${IPV6_TPROXY:-0}" = 1 ] && [ "${DATAPLANE:-iptables}" != ebpf ] && V6=true
SNIFF=$(opt_get SNIFFER); [ -n "$SNIFF" ] || SNIFF=1

# DNS block
DNS_DONE=
if [ "$SUB_DNS" = 1 ] && [ "$NO_SUB_DNS" != 1 ]; then
  if [ -s "$DNS_SRC" ]; then
    block "$DNS_SRC" dns > "$W/sdns"
    if [ -s "$W/sdns" ] && grep -q 'nameserver' "$W/sdns" && ! head -n1 "$W/sdns" | grep -Eq '^dns:[ \t]*[^ \t#]'; then
      KEEP=
      [ "$MODE" = full ] && KEEP=$(ruleset_names "$W/base" | tr '\n' ' ')
      fix_sub_dns "$W/sdns" "$KEEP" "$V6" > "$W/dns"
      DNS_DONE=sub
    else
      echo "WARN: subscription has no usable dns block, using built-in DNS" >&2
    fi
  else
    echo "WARN: subscription not downloaded yet, using built-in DNS" >&2
  fi
fi
[ -n "$DNS_DONE" ] || builtin_dns "$V6" > "$W/dns"

# Sniffer block
if [ "$SNIFF" = 1 ]; then
  block "$TPL" sniffer > "$W/sniff"
else
  printf 'sniffer:\n  enable: false\n' > "$W/sniff"
fi

# profile: always remember group selections across reloads/restarts. Many subscriptions ship
# "profile:" without store-selected (or with false); every apply then reset the selectors.

DROP="port socks-port redir-port mixed-port tproxy-port allow-lan bind-address routing-mark
 external-controller external-controller-tls external-controller-unix external-controller-pipe
 external-controller-cors secret external-ui external-ui-url external-ui-name external-doh-server
 tun listeners interface-name log-level ipv6 dns sniffer lan-allowed-ips lan-disallowed-ips
 tuic-server ss-config vmess-config shadowsocks-config profile"
# fix15: TCP keep-alive tuned for phones (fewer radio wake-ups on idle long connections)
[ "${KEEPALIVE_TUNE:-1}" = 1 ] && DROP="$DROP keep-alive-interval keep-alive-idle disable-keep-alive tcp-concurrent"
DROP=$(echo $DROP)

T=$(token)
{
  echo "# generated by Concord TProxy ($MODE) - edit the profile in the panel, not this file"
  echo "mixed-port: 0"
  echo "tproxy-port: $TPROXY_PORT"
  echo "allow-lan: true"
  echo 'bind-address: "*"'
  echo "routing-mark: $(core_routing_mark)"
  echo "external-controller: 127.0.0.1:$CONTROLLER_PORT"
  echo "secret: \"$T\""
  echo "external-ui: ui"
  echo "log-level: $LOG_LEVEL"
  echo "ipv6: $V6"
  printf 'profile:\n  store-selected: true\n  store-fake-ip: true\n'
  [ "${KEEPALIVE_TUNE:-1}" = 1 ] && printf 'keep-alive-interval: 60\nkeep-alive-idle: 600\ntcp-concurrent: false\n'
  drop_keys "$W/base" "$DROP"
  cat "$W/sniff"
  cat "$W/dns"
} > "$W/out"

# fix15: health checks only when a group is in use, and not more often than HEALTH_MIN_INTERVAL
if [ "${HEALTH_TUNE:-1}" = 1 ]; then
  _min=$(printf '%s' "${HEALTH_MIN_INTERVAL:-1800}" | tr -cd 0-9); _min=${_min:-1800}
  awk -v MIN="$_min" -f "$DIR/scripts/tune_health.awk" "$W/out" > "$W/out2" && mv -f "$W/out2" "$W/out"
fi

# custom rules go first (per profile; legacy uses override/rules). A rule whose target
# group does not exist in this profile is skipped, since the core would reject the profile.
RULES_FILE=$OVR/rules
[ -n "$CUR" ] && RULES_FILE=$PROF/$CUR/rules
if [ -s "$RULES_FILE" ]; then
  target_names "$W/out" > "$W/names"
  awk -v nf="$W/names" 'BEGIN { while ((getline n < nf) > 0) N[n] = 1 }
    { sub(/\r$/, ""); if ($0 ~ /^[ \t]*$/ || $0 ~ /^#/) next
      c = split($0, f, ","); t = f[c]
      if ((t == "no-resolve" || t == "src") && c > 1) t = f[c - 1]
      if (t in N) print; else print "WARN: custom rule skipped, target not in this profile: " t > "/dev/stderr" }' \
    "$RULES_FILE" > "$W/rules"
fi
if [ -s "$W/rules" ]; then
  awk -v rf="$W/rules" "$AWK_TOP"'
    BEGIN { while ((getline r < rf) > 0) { sub(/\r$/, "", r); if (r ~ /^[ \t]*$/ || r ~ /^#/) continue
              gsub(/'"'"'/, "'"'"''"'"'", r); R[++n] = r } }
    function flush(ind,  i) { for (i = 1; i <= n; i++) print ind "- '"'"'" R[i] "'"'"'"; done = 1 }
    { k = topkey($0) }
    inr && !done && k != "" { flush("  ") }
    k == "rules" && !done { print; inr = 1; next }
    inr && !done && $0 !~ /^[ \t]*$/ && $0 !~ /^[ \t]*#/ {
      if (match($0, /^ *- /)) flush(substr($0, 1, RLENGTH - 2)); else flush("  ") }
    { print }
    END { if (!done && n) { if (!inr) print "rules:"; flush("  ") } }' \
    "$W/out" > "$W/out2" && mv -f "$W/out2" "$W/out"
fi

mv -f "$W/out" "$OUT" && chmod 600 "$OUT"
[ "$DNS_DONE" = sub ] && echo "INFO: using the subscription's dns block" >&2
exit 0

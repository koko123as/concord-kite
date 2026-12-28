#!/system/bin/sh
# Build the profile the core runs: sh gen.sh OUT_FILE
#   current profile (profiles/current) in "full" mode  -> the subscription's own config, with
#       our ports/controller/secret forced and inbounds removed;
#   current profile in "nodes" mode                  -> profile.yaml template, subscription used
#       as a proxy-provider only (r7 behaviour);
#   no profiles at all                               -> r7 behaviour exactly (SUB_URL / profile.yaml).
# Env: NO_SUB_DNS=1 forces the built-in DNS. Prints one warning line per fallback to stderr.
# r8-fix30: the YAML work is structured (scripts/gen.mjs on the bundled QuickJS + js-yaml) instead
# of line-based awk; this script only picks the inputs.
DIR=${DIR:-/data/adb/concord}
. "$DIR/scripts/lib.sh"

OUT=$1
[ -n "$OUT" ] || { echo "usage: gen.sh OUT" >&2; exit 2; }
W=$RUN/gen.$$
mkdir -p "$RUN/providers"
trap 'rm -rf "$W"' EXIT
mkdir -p "$W"; chmod 700 "$W"

fail() { echo "ERROR: $*" >&2; exit 1; }
[ -x "$DIR/bin/qjs" ] || fail "bin/qjs missing (the module is incomplete; reinstall it)"

# CRLF / BOM clean copy
BOM=$(printf '\357\273\277')
clean() { sed -e "1s/^$BOM//" -e 's/\r$//' "$1"; }

TPL=$DIR/profile.yaml
grep -q '__SUB_URL__' "$TPL" 2>/dev/null || TPL=$DIR/scripts/profile.default.yaml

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
        gen_js base legacy-url "$DIR/profile.yaml" "$W/base" "$SUB_URL" || exit 1
      else
        # fix22: first install, nothing to proxy yet. Start the core DIRECT-only so the panel
        # (which needs the controller) can be set up and a profile added; that profile then
        # hot-reloads over this one.
        gen_js base legacy-direct "$DIR/profile.yaml" "$W/base" || exit 1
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
      gen_js base nodes-file "$TPL" "$W/base" || exit 1
    else
      url=$(cat "$PROF/$CUR/url" 2>/dev/null)
      [ -n "$url" ] || fail "profile has no downloaded config yet (press update)"
      gen_js base nodes-url "$TPL" "$W/base" "$url" || exit 1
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

# fix17: the profile's override script (FlClash style: const main = (config) => config)
if [ -n "$CUR" ] && [ -s "$PROF/$CUR/script.js" ] && [ "$(meta_get "$CUR" script_off)" != 1 ]; then
  if run_override "$W/base" "$PROF/$CUR/script.js" "$W/base.js" 2> "$W/js.err"; then
    mv -f "$W/base.js" "$W/base"; echo "INFO: override script applied" >&2
  else
    echo "WARN: 覆写脚本未执行（$(head -n 1 "$W/js.err")），配置照常应用" >&2
  fi
fi

# parse the profile once: the later steps (sanitize, generate) read the JSON copy fast
gen_js tojson "$W/base" "$W/base" 2> "$W/tj.err" || { _e=$(grep -m1 ERROR "$W/tj.err"); fail "${_e#ERROR: }"; }
[ "$MODE" = nodes ] && [ -s "$RUN/providers/sub.yaml" ] && gen_js tojson "$RUN/providers/sub.yaml" "$RUN/providers/sub.yaml" 2>/dev/null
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

# ---------------------------------------------------------------- generate ----------------
V6=false; [ "$(opt_get IPV6)" = 1 ] && V6=true
# IPv6 TProxy hands apps' IPv6 to the core, so the core must speak IPv6 (kited takes it; where its
# IPv6 cannot be active, apps' IPv6 fails fast and they fall back to IPv4).
[ "${IPV6_TPROXY:-0}" = 1 ] && V6=true
SNIFF=$(opt_get SNIFFER); [ -n "$SNIFF" ] || SNIFF=1
SUBDNS=false; [ "$SUB_DNS" = 1 ] && SUBDNS=true
NOSUB=false; [ "$NO_SUB_DNS" = 1 ] && NOSUB=true
KA=false; [ "${KEEPALIVE_TUNE:-1}" = 1 ] && KA=true
HT=false; [ "${HEALTH_TUNE:-1}" = 1 ] && HT=true
_min=$(printf '%s' "${HEALTH_MIN_INTERVAL:-1800}" | tr -cd 0-9); _min=${_min:-1800}
RULES_FILE=$OVR/rules
[ -n "$CUR" ] && RULES_FILE=$PROF/$CUR/rules
[ -s "$RULES_FILE" ] || RULES_FILE=
num() { _n=$(printf '%s' "$1" | tr -cd 0-9); echo "${_n:-0}"; }
T=$(token)
# parameters as JSON (every string through json_str; the token is read from the file, never argv)
{
  printf '{"mode":%s,"base":%s,"tpl":%s,"dnsSrc":%s,"rulesFile":%s,' "$(json_str "$MODE")" "$(json_str "$W/base")" \
    "$(json_str "$TPL")" "$(json_str "$DNS_SRC")" "$(json_str "$RULES_FILE")"
  printf '"logLevel":%s,"ipv6":%s,"sniffer":%s,"subDns":%s,"noSubDns":%s,"keepalive":%s,"healthTune":%s,"healthMin":%s,' \
    "$(json_str "$(opt_get LOG_LEVEL)")" "$V6" "$([ "$SNIFF" = 1 ] && echo true || echo false)" "$SUBDNS" "$NOSUB" "$KA" "$HT" "$_min"
  printf '"tproxyPort":%s,"dnsPort":%s,"controllerPort":%s,"probePort":%s,"routingMark":%s,"secret":' \
    "$(num "$TPROXY_PORT")" "$(num "$DNS_PORT")" "$(num "$CONTROLLER_PORT")" "$(num "${PROBE_PORT:-7894}")" "$(core_routing_mark)"
  json_str "$T"; printf '}\n'
} > "$W/params.json"
chmod 600 "$W/params.json"
gen_js build "$W/params.json" "$W/out" || exit 1
mv -f "$W/out" "$OUT" && chmod 600 "$OUT"
exit 0

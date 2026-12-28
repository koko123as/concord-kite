#!/bin/sh
# Golden tests for the profile generator (concordd gen, was scripts/gen.sh): subscription / profile
# input -> generated profile.gen.yaml. CONCORDD=path to the binary.
# Outputs are compared by meaning (tests/gen/norm.py parses both sides into canonical JSON, so
# anchors / merge keys / quoting / key order do not matter); stderr (the WARN / INFO / ERROR lines
# `concordd service` shows) and run/skipped.txt are compared exactly.
# No device: the core used by sanitize is a stub that rejects nodes of "type: bogus" (python3).
# Run from the repository root:  sh tests/gen.sh   (also under mksh / busybox sh)
# UPDATE_GOLDEN=1 rewrites tests/gen/golden/ from the current output (review the diff!); ONLY=case
# limits a run to one case. The goldens were recorded from the r8-fix29 awk generator; the cases
# where it was wrong were re-recorded from gen.mjs (see CHANGELOG r8-fix30).
# shellcheck disable=SC2015
set -u
REPO=$(cd "$(dirname "$0")/.." && pwd)
. "$REPO/tests/helpers.sh"
T=$(mktemp -d "${TMPDIR:-/tmp}/gen-test.XXXXXX")
trap 'rm -rf "$T"' EXIT
FX=$REPO/tests/gen/fixtures
GOLD=$REPO/tests/gen/golden
mkdir -p "$GOLD"
command -v python3 > /dev/null 2>&1 && python3 -c 'import yaml' 2> /dev/null || { echo "python3 with PyYAML is needed"; exit 1; }
CONCORDD=${CONCORDD:-$REPO/native/concordd/target/release/concordd}
[ -x "$CONCORDD" ] || { echo "concordd binary not found ($CONCORDD); build native/concordd or set CONCORDD"; exit 1; }
make_tools "$T/tools"
[ "$QJS_OK" = 1 ] || { echo "no runnable qjs (aarch64 host or qemu-aarch64 needed)"; exit 1; }

# ---------------------------------------------------------------- fixture
setup() {
  D=$T/data; rm -rf "$D"; mkdir -p "$D/scripts" "$D/bin" "$D/lib" "$D/run" "$D/profiles" "$D/override"
  for f in "$REPO"/files/scripts/*; do cp "$f" "$D/scripts/"; done
  cp "$REPO/files/settings.ini" "$D/settings.ini"
  cp "$REPO/files/profile.yaml" "$D/profile.yaml"
  echo tok123 > "$D/token"
  printf 'LOG_LEVEL=\nIPV6=0\nSNIFFER=1\n' > "$D/override/options"
  cp "$T/tools/qjs" "$D/bin/qjs"
  # core stub for sanitize: "proxy N error" for the first node of type bogus in p.yaml
  cat > "$D/lib/ld-musl-aarch64.so.1" <<'EOF'
#!/bin/sh
while [ $# -gt 0 ]; do [ "$1" = -d ] && d=$2; shift; done
python3 - "$d/p.yaml" <<'PY'
import sys, yaml
px = (yaml.safe_load(open(sys.argv[1], encoding="utf-8")) or {}).get("proxies") or []
bad = [i for i, p in enumerate(px) if isinstance(p, dict) and p.get("type") == "bogus"]
print("ERROR initial proxy provider v error: proxy %d error" % bad[0] if bad else "INFO started")
PY
EOF
  chmod 755 "$D/lib/ld-musl-aarch64.so.1"; : > "$D/bin/concord"
  export CONCORD_DIR="$D" CONCORD_JS_TMP="$T" NO_SUB_DNS= OVERRIDE_NO_DROP=1
}
# (the value goes through sed: & and | escaped, so it lands as written)
set_ini() { _v=$(printf '%s' "$2" | sed 's/[&|\\]/\\&/g'); sed -i "s|^$1=.*|$1=$_v|" "$D/settings.ini"; grep -q "^$1=" "$D/settings.ini" || echo "$1=$2" >> "$D/settings.ini"; }
set_opt() { sed -i "s|^$1=.*|$1=$2|" "$D/override/options"; }
# profile ID MODE [FIXTURE]: a downloaded profile (no fixture: URL only, not downloaded yet)
profile() {
  mkdir -p "$D/profiles/$1"
  printf 'name=%s\ntype=url\nmode=%s\nupdated=1700000000\n' "$1" "$2" > "$D/profiles/$1/meta"
  echo "https://sub.example.com/$1?token=secret" > "$D/profiles/$1/url"
  [ -n "${3:-}" ] && cp "$FX/$3" "$D/profiles/$1/config.yaml"
  echo "$1" > "$D/profiles/current"; echo "$1" >> "$D/profiles/order"
}

# run_case NAME [EXPECTED_EXIT]
run_case() {
  _want=${2:-0}
  [ -n "${ONLY:-}" ] && [ "$ONLY" != "$1" ] && return 0
  ( cd "$D" && "$CONCORDD" gen "$T/out.yaml" ) 2> "$T/err.raw"; _rc=$?
  grep -E '^(WARN|INFO|ERROR):' "$T/err.raw" > "$T/err"
  cp "$D/run/skipped.txt" "$T/skipped" 2>/dev/null || : > "$T/skipped"
  if [ "$_rc" != "$_want" ]; then bad "$1: exit $_rc, want $_want"; sed 's/^/     | /' "$T/err.raw" | tail -n 5; return; fi
  if [ "${UPDATE_GOLDEN:-0}" = 1 ]; then
    if [ "$_rc" = 0 ]; then cp "$T/out.yaml" "$GOLD/$1.yaml"; else rm -f "$GOLD/$1.yaml"; fi
    cp "$T/err" "$GOLD/$1.err"; cp "$T/skipped" "$GOLD/$1.skipped"
    [ -s "$GOLD/$1.skipped" ] || rm -f "$GOLD/$1.skipped"
    ok "$1 (golden written)"; return
  fi
  _f=
  if [ "$_rc" = 0 ]; then
    python3 "$REPO/tests/gen/norm.py" "$T/out.yaml" > "$T/got.json" 2> "$T/norm.err" || { bad "$1: output is not YAML: $(head -n 1 "$T/norm.err")"; return; }
    python3 "$REPO/tests/gen/norm.py" "$GOLD/$1.yaml" > "$T/want.json"
    if ! cmp -s "$T/got.json" "$T/want.json"; then _f="output differs"; diff -u "$T/want.json" "$T/got.json" | head -n 40 | sed 's/^/     | /'; fi
    [ "$(head -c 4 "$T/out.yaml")" = "# ge" ] || _f="$_f header comment missing"
  fi
  if ! cmp -s "$T/err" "$GOLD/$1.err"; then _f="$_f stderr differs"; diff -u "$GOLD/$1.err" "$T/err" | sed 's/^/     | /'; fi
  [ -f "$GOLD/$1.skipped" ] || : > "$T/skipped.want"
  [ -f "$GOLD/$1.skipped" ] && cp "$GOLD/$1.skipped" "$T/skipped.want"
  cmp -s "$T/skipped" "$T/skipped.want" || { _f="$_f skipped.txt differs"; diff -u "$T/skipped.want" "$T/skipped" | sed 's/^/     | /'; }
  if [ -z "$_f" ]; then ok "$1"; else bad "$1:$_f"; fi
}

# ---------------------------------------------------------------- legacy (no profiles)
setup; run_case legacy-first-install                                    # template, no SUB_URL: DIRECT only
setup; set_ini SUB_URL '"https://sub.example.com/x?a=1&b=2#frag"'; run_case legacy-sub-url
setup; cp "$FX/full.yaml" "$D/profile.yaml"; cp "$FX/rules.txt" "$D/override/rules"; run_case legacy-own-profile-rules

# ---------------------------------------------------------------- nodes mode
setup; profile pa nodes nodes.yaml; set_ini SKIP_BAD_NODES 0; run_case nodes-basic
setup; profile pa nodes nodes.yaml; run_case nodes-sanitize             # bogus node dropped from the provider file
if [ -z "${ONLY:-}" ]; then cp "$D/run/providers/sub.yaml" "$T/provider.yaml" 2>/dev/null
grep -q dummy-bad "$T/provider.yaml" && bad "nodes-sanitize: provider file still has the bad node" || ok "nodes-sanitize: provider file cleaned"; fi
setup; profile pa nodes; run_case nodes-not-downloaded
setup; profile pa nodes nodes.yaml; set_ini SKIP_BAD_NODES 0; set_ini SUB_DNS 1; run_case nodes-sub-dns   # provider's own dns block
setup; profile pa nodes nodes.yaml; set_ini SKIP_BAD_NODES 0; cp "$FX/rules.txt" "$D/profiles/pa/rules"; run_case nodes-rules

# ---------------------------------------------------------------- full mode
setup; profile pf full full.yaml; run_case full-basic
setup; profile pf full full.yaml; set_ini SUB_DNS 1; run_case full-sub-dns-missing     # no dns block: built-in
setup; profile pf full full-dns.yaml; set_ini SUB_DNS 1; run_case full-sub-dns          # undefined rule-set dropped
setup; profile pf full full-dns-flow.yaml; set_ini SUB_DNS 1; run_case full-sub-dns-flow       # flow-style dns block, "rule-set:a,b"
setup; profile pf full full-dns.yaml; set_ini SUB_DNS 1; export NO_SUB_DNS=1; run_case full-no-sub-dns-env; NO_SUB_DNS=
setup; profile pf full full-dns.yaml; set_ini SUB_DNS 0; run_case full-sub-dns-off
setup; profile pf full full.yaml; cp "$FX/rules.txt" "$D/profiles/pf/rules"; run_case full-custom-rules
setup; profile pf full sanitize.yaml; run_case full-sanitize
setup; profile pf full sanitize.yaml; set_ini SKIP_BAD_NODES 0; run_case full-sanitize-off
setup; profile pf full full.yaml; set_opt IPV6 1; run_case full-ipv6-option
setup; profile pf full full.yaml; set_ini IPV6_TPROXY 1; run_case full-ipv6-tproxy
setup; profile pf full full.yaml; set_opt SNIFFER 0; run_case full-sniffer-off
setup; profile pf full full.yaml; set_opt LOG_LEVEL debug; run_case full-log-level-option
setup; profile pf full full.yaml; sed -i 's/^log-level: info/log-level: verbose/' "$D/profiles/pf/config.yaml"; run_case full-log-level-invalid
setup; profile pf full providers.yaml; run_case full-health-tune
setup; profile pf full providers.yaml; set_ini HEALTH_MIN_INTERVAL 90; run_case full-health-min-90
setup; profile pf full full.yaml; set_ini HEALTH_TUNE 0; set_ini KEEPALIVE_TUNE 0; run_case full-no-tune
setup; profile pf full anchors.yaml; run_case full-anchors
setup; profile pf full bom-crlf.yaml; run_case full-bom-crlf
setup; profile pf full full.yaml; cp "$FX/script.js" "$D/profiles/pf/script.js"; run_case full-override-script
setup; profile pf full full.yaml; echo 'const main = (c) => { throw new Error("boom") }' > "$D/profiles/pf/script.js"; run_case full-override-error

# ---------------------------------------------------------------- errors
setup; profile pf full; run_case full-not-downloaded 1
setup; profile pf full notprofile.yaml; run_case full-not-a-profile 1

summary

#!/system/bin/sh
# Settings from the single definition scripts/settings.def (POSIX sh + awk).
#   settings.sh ini            print the default settings.ini (files/settings.ini is this output)
#   settings.sh migrate FILE   bring an installed settings.ini to the current schema: run the
#                              migration steps newer than its SETTINGS_SCHEMA, add the keys it lacks
#                              (with their comments), never touch a value the user set; prints one
#                              line per change
#   settings.sh list NAME      a list from the definition (RESERVED4, RESERVED6)
#   settings.sh default KEY    the default value of KEY (unquoted)
#   settings.sh schema         the current schema version
DEF=${SETTINGS_DEF:-$(cd "$(dirname "$0")" && pwd)/settings.def}
[ -r "$DEF" ] || { echo "settings.sh: $DEF missing" >&2; exit 1; }

schema() { awk '$1 == "@schema" { print $2; exit }' "$DEF"; }

# KEY | type | flags | value  ->  KEY=value ; comments / blank lines copied ; #! and @ lines skipped
ini() {
  awk -F' [|] ' '
    /^#!/ || /^@/ { next }
    /^#/ || /^[ \t]*$/ { print; next }
    NF >= 4 { v = $0; sub(/^[^|]*[|][^|]*[|][^|]*[|] /, "", v); print $1 "=" v }' "$DEF"
  printf '\n# schema of this file (scripts/settings.def); keep it, the installer migrates from it\nSETTINGS_SCHEMA=%s\n' "$(schema)"
}

list() { awk -v n="$1" '$1 == "@list" && $2 == n { $1 = ""; $2 = ""; sub(/^ +/, ""); print; exit }' "$DEF"; }

default() {
  awk -F' [|] ' -v k="$1" '$1 == k && NF >= 4 { v = $0; sub(/^[^|]*[|][^|]*[|][^|]*[|] /, "", v); gsub(/^"|"$/, "", v); print v; exit }' "$DEF"
}

# ---- migration steps, keyed by the schema they lead to -------------------------------------
# 2 (r8-fix30): everything the installer did by hand before settings.def existed
step_2() {   # $1 file
  # r3 moved Concord's DNS listener from 1053 to 1153 (1053 is commonly taken by FlClash)
  if grep -q '^DNS_PORT=1053$' "$1"; then sed -i 's/^DNS_PORT=1053$/DNS_PORT=1153/' "$1"; echo "DNS_PORT 1053 -> 1153"; fi
  # r5 added these as 1 for installs that predate them (their defaults are 0 for new installs)
  grep -q '^DNS_HIJACK=' "$1" || { printf '\n# 1 = phone DNS to core fake-ip DNS; 0 = leave DNS to system, sniffer picks route by domain\nDNS_HIJACK=1\n' >> "$1"; echo "DNS_HIJACK=1 added (r5 default for old installs)"; }
  grep -q '^SUB_DNS=' "$1" || { printf '\n# 1 = use the subscription dns block when it has one\nSUB_DNS=1\n' >> "$1"; echo "SUB_DNS=1 added (r5 default for old installs)"; }
  # r8-fix29: eBPF is the only data plane; drop DATAPLANE and the comment lines right above it
  if grep -q '^DATAPLANE=' "$1"; then
    awk '/^#/ { buf = buf $0 "\n"; next }
      /^DATAPLANE=/ { buf = ""; next }
      { printf "%s", buf; buf = ""; print }
      END { printf "%s", buf }' "$1" > "$1.tmp" && mv -f "$1.tmp" "$1"
    echo "DATAPLANE removed (eBPF is the only data plane)"
  fi
}

# 3 (r8-fix31): FAKE6_PREFER / FAKE6 are added like any missing key (FAKE6_PREFER=ipv4); a FAKE6
# line the user wrote by hand is kept and still wins. Only says what changes for IPV6_FAKE=1.
step_3() {   # $1 file
  grep -q '^IPV6_FAKE="\{0,1\}1"\{0,1\}$' "$1" || return 0
  if grep -q '^FAKE6=..*' "$1" && ! grep -q '^FAKE6=""$' "$1"; then
    echo "IPV6_FAKE: your own FAKE6 address is kept"
  else
    echo "IPV6_FAKE: fake IPv6 is now fd00:c0c0::1 (FAKE6_PREFER=ipv4, dual-stack sites use IPv4); FAKE6_PREFER=ipv6 restores 2001:db8:c0c0::1"
  fi
}

migrate() {
  _f=$1; [ -f "$_f" ] || { echo "settings.sh: $_f missing" >&2; return 1; }
  _new=$(schema)
  _cur=$(sed -n 's/^SETTINGS_SCHEMA=//p' "$_f" | tail -n 1 | tr -cd 0-9); _cur=${_cur:-1}
  _s=$((_cur + 1))
  while [ "$_s" -le "$_new" ]; do
    command -v "step_$_s" > /dev/null 2>&1 && "step_$_s" "$_f"
    _s=$((_s + 1))
  done
  # keys the file lacks, each with the comment lines right above it in the definition
  awk -F' [|] ' 'NR == FNR { if ($0 ~ /^[A-Za-z_][A-Za-z0-9_]*=/) { k = $0; sub(/=.*/, "", k); have[k] = 1 } next }
    /^#!/ || /^@/ { next }
    /^#/ { c = c $0 "\n"; next }
    /^[ \t]*$/ { c = ""; next }
    NF >= 4 { if (!($1 in have)) { v = $0; sub(/^[^|]*[|][^|]*[|][^|]*[|] /, "", v); printf "\n%s%s=%s\n", c, $1, v > "/dev/stderr"; print $1 " added" }; c = "" }' \
    "$_f" "$DEF" 2> "$_f.add"
  [ -s "$_f.add" ] && cat "$_f.add" >> "$_f"
  rm -f "$_f.add"
  if [ "$_cur" != "$_new" ]; then
    if grep -q '^SETTINGS_SCHEMA=' "$_f"; then sed -i "s/^SETTINGS_SCHEMA=.*/SETTINGS_SCHEMA=$_new/" "$_f"
    else printf '\n# schema of this file (scripts/settings.def); keep it, the installer migrates from it\nSETTINGS_SCHEMA=%s\n' "$_new" >> "$_f"; fi
    echo "schema $_cur -> $_new"
  fi
}

case "$1" in
  ini) ini ;;
  migrate) migrate "$2" ;;
  list) list "$2" ;;
  default) default "$2" ;;
  schema) schema ;;
  *) echo "usage: settings.sh ini | migrate FILE | list NAME | default KEY | schema" >&2; exit 2 ;;
esac

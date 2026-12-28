#!/bin/sh
# Subscription / profile store (concordd profile ...): every command with its input, exit status,
# stdout, stderr and the resulting profiles/ tree, compared with tests/profile/golden.txt.
# The golden transcript was recorded from the old scripts/profiles.sh (r8-fix32); the new
# implementation matches it except where the behaviour changed on purpose (see CHANGELOG): the
# download failure reasons (curl's reason in words instead of wget's text: add-url E, put-script
# missing.js, update-all), no grep noise on stderr from groups, and the usage line.
# Run from the repository root:
#   sh tests/profile.sh            (CONCORDD=path to the binary; also under mksh / busybox sh)
#   UPDATE_GOLDEN=1 sh tests/profile.sh   rewrites the golden file from the current binary
# Plus checks the transcript cannot show: size limit, UA, no address in errors, privilege drop.
# shellcheck disable=SC2015
set -u
REPO=$(cd "$(dirname "$0")/.." && pwd)
. "$REPO/tests/helpers.sh"
B=${CONCORDD:-$REPO/native/concordd/target/release/concordd}
[ -x "$B" ] || { echo "concordd binary not found ($B)"; exit 1; }
command -v python3 > /dev/null 2>&1 || { echo "python3 is needed (fake server)"; exit 1; }
command -v curl > /dev/null 2>&1 || { echo "curl is needed (stands in for bin/curl)"; exit 1; }
T=$(mktemp -d "${TMPDIR:-/tmp}/profile-test.XXXXXX")
cleanup() { [ -n "${HS:-}" ] && kill "$HS" 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT
F=$REPO/tests/profile
HP=$((21000 + $$ % 20000))
( exec python3 "$F/server.py" "$HP" "$F" ) > /dev/null 2>&1 &
HS=$!
H=http://127.0.0.1:$HP
_i=0; until curl -s -o /dev/null "$H/sub.yaml"; do _i=$((_i + 1)); [ $_i -gt 50 ] && { echo "server did not start"; exit 1; }; sleep 0.1; done

# module dir: settings, bin/curl = the host's curl (no DoH, no CA needed for http), no gidrun
D=$T/data
mkdir -p "$D/bin" "$D/run" "$D/scripts" "$T/js"
cp "$REPO/files/settings.ini" "$D/settings.ini"
cp "$REPO/files/scripts/profile.default.yaml" "$D/scripts/"
ln -s "$(command -v curl)" "$D/bin/curl"
echo tok > "$D/token"
export CONCORD_DIR="$D" CURL_NO_DOH=1 CONCORD_JS_TMP="$T/js" PROFILE_NO_DROP=1
OUT=$T/transcript

# P ARGS... : one command, stdin from $IN (a file) or empty; appends its record to the transcript
IN=/dev/null
P() {
  "$B" profile "$@" < "$IN" > "$T/o" 2> "$T/e"; _rc=$?
  { printf '## profile'; for a; do printf ' [%s]' "$a"; done; printf '\n'
    echo "rc=$_rc"; sed 's/^/out: /' "$T/o"; sed 's/^/err: /' "$T/e"
    # (unchanged) ignores the clock: a timestamp rewritten in the same state is no change
    tree > "$T/tree.new"
    if [ "$(sed 's/[0-9]\{10\}/T/g' "$T/tree.new")" = "$(sed 's/[0-9]\{10\}/T/g' "$T/tree.old" 2>/dev/null)" ]; then echo "tree: (unchanged)"; else cat "$T/tree.new"; fi
    mv -f "$T/tree.new" "$T/tree.old"; } >> "$OUT"
  IN=/dev/null
}
inp() { printf '%s\n' "$1" > "$T/in"; IN=$T/in; }
# the profiles/ tree: order, current, then each profile dir (files with mode, meta and url text)
tree() {
  [ -d "$D/profiles" ] || { echo "tree: (none)"; return 0; }
  echo "tree: order=$(cat "$D/profiles/order" 2>/dev/null | tr '\n' ' ') current=$(cat "$D/profiles/current" 2>/dev/null)"
  # in list order (the ids are random, so not in directory order)
  for _id in $({ cat "$D/profiles/order" 2>/dev/null; ls "$D/profiles"; } | awk '!s[$0]++'); do
    d=$D/profiles/$_id/
    [ -d "$d" ] || continue
    echo "tree: $_id/ $(stat -c %a "$d")"
    for f in "$d"*; do
      [ -e "$f" ] || continue
      _n=$(basename "$f")
      case "$_n" in
        meta|url|script_url|rules) sed "s|^|tree:   $_n: |" "$f" ;;
        *) echo "tree:   $_n $(stat -c %a "$f") $(cksum < "$f" | awk '{print $1}')" ;;
      esac
    done
  done
}

P list
inp "$H/sub.yaml?token=s3cret"; P add-url "" nodes
inp "$H/bom.yaml"; P add-url "Mine" full
inp "$H/b64"; P add-url "B" full
inp "$H/empty"; P add-url "E" full
inp "ftp://x.example/a"; P add-url "C" full
inp "$H/a b"; P add-url "C" full
inp "$H/sub.yaml"; P add-url "D" weird
IN=$F/pasted.yaml; P add-yaml "" nodes
IN=$F/notprofile.yaml; P add-yaml "X" full
P list
ID1=$(sed -n 1p "$D/profiles/order"); ID2=$(sed -n 2p "$D/profiles/order"); ID3=$(sed -n 3p "$D/profiles/order")
P set "$ID1" name ' new\na me '
P set "$ID1" name ''
P set "$ID1" mode full
P set "$ID1" mode weird
P set "$ID1" interval 12h
P set "$ID1" interval 99999
P set "$ID1" color red
P set zz name x
inp "$H/sub2.yaml"; P set-url "$ID1"
inp "nope"; P set-url "$ID1"
P get-url "$ID1"
P update "$ID1"
P update "$ID3"
P update zz
P update ../x
P get-yaml "$ID2"
IN=$F/notprofile.yaml; P put-yaml "$ID2"
IN=$F/pasted.yaml; P put-yaml "$ID2"
printf 'DOMAIN,x.example,DIRECT\n# comment\njunk\n  IP-CIDR,192.0.2.0/24,REJECT,no-resolve  \r\n\nMATCH,PROXY\n' > "$T/in"; IN=$T/in; P put-rules "$ID2"
P rules "$ID2"
IN=$F/script.js; P put-script "$ID2" ""
P get-script "$ID2"
P put-script "$ID2" ""
P put-script "$ID1" "$H/script.js"
P get-script-url "$ID1"
P get-script "$ID1"
P put-script "$ID1" "$H/missing.js"
P put-script "$ID1" "ftp://x.example/s.js"
P update "$ID1"
P groups "$ID1"
P groups "$ID3"
P groups zz
P select "$ID3"
P select zz
inp "$H/missing.yaml"; P set-url "$ID2"
P update-all
P delete "$ID3"
P delete zz
P list
P delete "$ID1"
P delete "$ID2"
P list
P bogus
# r7 -> r8: SUB_URL in settings.ini becomes the "默认订阅" profile, reusing the downloaded provider
rm -rf "$D/profiles"; mkdir -p "$D/run/providers"; cp "$F/sub.yaml" "$D/run/providers/sub.yaml"
TZ=UTC0 touch -d '2026-01-02 03:04:05' "$D/run/providers/sub.yaml"
cp "$D/settings.ini" "$T/settings.keep"; sed -i "s|^SUB_URL=.*|SUB_URL=\"$H/sub.yaml\"|" "$D/settings.ini"
P migrate
P migrate
cp "$T/settings.keep" "$D/settings.ini"

# normalise: random ids, the server's port, timestamps of this run
python3 - "$OUT" "$HP" > "$T/norm" <<'PY'
import re, sys, time
t = open(sys.argv[1], encoding="utf-8", errors="replace").read()
ids = {}
def idn(m):
    return ids.setdefault(m.group(0), "P%d" % (len(ids) + 1))
t = re.sub(r"\bp[0-9a-f]{8}\b", idn, t)
t = t.replace("127.0.0.1:" + sys.argv[2], "HOST")
now = int(time.time())
t = re.sub(r"\b1[0-9]{9}\b", lambda m: "NOW" if abs(int(m.group(0)) - now) < 3600 else m.group(0), t)
sys.stdout.write(t)
PY
if [ "${UPDATE_GOLDEN:-0}" = 1 ]; then
  cp "$T/norm" "$F/golden.txt"; echo "golden rewritten"
fi
if cmp -s "$T/norm" "$F/golden.txt"; then
  ok "transcript matches the golden ($(grep -c '^## ' "$F/golden.txt") commands)"
else
  bad "transcript differs from tests/profile/golden.txt"; diff "$F/golden.txt" "$T/norm" | head -n 60
fi

# ---- beyond the transcript
rm -rf "$D/profiles"; mkdir -p "$D/profiles"
# the address never appears in an error
inp "$H/missing.yaml?token=s3cret"; "$B" profile add-url L full < "$IN" > /dev/null 2> "$T/e"
grep -q s3cret "$T/e" && bad "error shows the address: $(cat "$T/e")" || ok "download error without the address ($(cat "$T/e"))"
# more than 20 MB is refused, nothing kept
inp "$H/big"; "$B" profile add-url Big full < "$IN" > /dev/null 2> "$T/e"; rc=$?
[ "$rc" = 1 ] && grep -q '超过' "$T/e" && ok "subscription over 20 MB refused" || bad "big: rc=$rc $(cat "$T/e")"
n=$(ls "$D/profiles" | grep -c '^p'); [ "$n" = 0 ] && ok "nothing kept from a refused download" || bad "left $n profile dirs: $(ls -R "$D/profiles")"
[ -z "$(ls -A "$T/js")" ] && ok "worker scratch removed" || bad "scratch left: $(ls -A "$T/js")"
# SUB_UA reaches the server
sed -i 's/^SUB_UA=.*/SUB_UA=test-agent\/1.0/' "$D/settings.ini"
inp "$H/ua"; id=$("$B" profile add-url U full < "$IN" 2> "$T/e")
grep -q 'ua=test-agent/1.0' "$D/profiles/$id/config.yaml" 2>/dev/null && ok "SUB_UA sent as User-Agent" || bad "UA: $(cat "$D/profiles/$id/config.yaml" "$T/e" 2>&1)"
# the download and the content checks run in a worker that drops root; without root and without
# the test switch it refuses instead of running as the caller
if [ "$(id -u)" != 0 ]; then
  inp "$H/sub.yaml"; PROFILE_NO_DROP= "$B" profile add-url R full < "$IN" > /dev/null 2> "$T/e"; rc=$?
  [ "$rc" = 1 ] && grep -q '无法降权' "$T/e" && ok "not root: refuses to download (no privilege drop possible)" || bad "no-drop: rc=$rc $(cat "$T/e")"
else
  skip "running as root: privilege drop test needs a non-root run"
fi
summary

#!/bin/sh
# Static checks of what ships in the module (no device needed).
# Run from the repository root:  sh tests/static.sh   (also under mksh / busybox sh)
# shellcheck disable=SC2015
set -u
REPO=$(cd "$(dirname "$0")/.." && pwd)
. "$REPO/tests/helpers.sh"
UI=$REPO/files/run/ui

# panel bundle: the data plane selector is gone (eBPF is the only data plane since r8-fix29)
for pat in 'DATAPLANE' 'iptables（默认）' 'eBPF（实验）' '只接管本机 IPv4' 'eBPF 模式下这些设置不生效'; do
  if grep -rqF -- "$pat" "$UI"; then bad "panel bundle still contains '$pat'"; else ok "panel bundle: no '$pat'"; fi
done
grep -qF 'disabled:!0' "$UI"/assets/index-*.js 2>/dev/null && grep -o '.\{80\}disabled:!0' "$UI"/assets/index-*.js | grep -qi 'toggle' \
  && bad "panel bundle: a settings toggle is hard-disabled" || ok "panel bundle: no settings toggle hard-disabled"
# every precached file exists with the recorded revision, index.html points at existing assets
if command -v python3 > /dev/null 2>&1; then
  if python3 - "$UI" <<'PY'
import re, hashlib, os, sys
os.chdir(sys.argv[1]); s = open("sw.js", encoding="utf-8").read(); bad = 0
for url, rev in re.findall(r'\{url:"([^"]+)",revision:"?([0-9a-f]+|null)"?\}', s):
    if not os.path.exists(url): print("missing", url); bad = 1; continue
    if rev != "null" and hashlib.md5(open(url, "rb").read()).hexdigest() != rev: print("stale revision", url); bad = 1
for ref in re.findall(r'src="\./(assets/[^"]+)"', open("index.html", encoding="utf-8").read()):
    if not os.path.exists(ref): print("index.html references missing", ref); bad = 1
for f in os.listdir("assets"):
    if f.endswith(".js"):
        for ref in re.findall(r'(?:from|import\()\s*["`\x27]\./([A-Za-z0-9_.-]+\.js)', open("assets/" + f, encoding="utf-8").read()):
            if not os.path.exists("assets/" + ref): print(f, "imports missing", ref); bad = 1
sys.exit(bad)
PY
  then ok "panel: service worker precache and imports consistent"; else bad "panel: precache / imports inconsistent"; fi
else skip "python3 missing: precache check"; fi
summary

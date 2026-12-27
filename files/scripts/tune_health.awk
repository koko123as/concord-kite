# tune_health: url-test/fallback/load-balance groups and provider health-checks get
# lazy: true and interval >= MIN (0 stays 0 = off). Handles block and one-line flow styles.
function ind(l) { match(l, /^ */); return RLENGTH }
function fixflow(l,   n, v) {
  if (match(l, /interval:[ \t]*[0-9]+/)) {
    v = substr(l, RSTART, RLENGTH); n = v; sub(/^interval:[ \t]*/, "", n); n += 0
    if (n > 0 && n < MIN) l = substr(l, 1, RSTART - 1) "interval: " MIN substr(l, RSTART + RLENGTH)
  } else if (!PROV) {
    sub(/}[ \t]*$/, ", interval: " MIN "}", l)
  }
  if (l ~ /lazy:[ \t]*(false|true)/) sub(/lazy:[ \t]*(false|true)/, "lazy: true", l)
  else sub(/}[ \t]*$/, ", lazy: true}", l)
  return l
}
function tuned(t) { return t ~ /^["']?(url-test|fallback|load-balance|smart)["']?$/ }
# block item buffered in B[1..nb]; key indent KI
function flushitem(   i, l, t, hasi, hasl, v, n) {
  if (nb == 0) return
  t = ""; hasi = 0; hasl = 0
  for (i = 1; i <= nb; i++) {
    l = B[i]
    if (i == 1) { sub(/^ *- /, "", l) } else if (ind(l) != KI) continue; else l = substr(l, KI + 1)
    if (l ~ /^type:/) { t = l; sub(/^type:[ \t]*/, "", t); sub(/[ \t]+#.*$/, "", t) }
  }
  if (GROUP && !tuned(t)) { for (i = 1; i <= nb; i++) print B[i]; nb = 0; return }
  for (i = 1; i <= nb; i++) {
    l = B[i]
    if ((i == 1 && GROUP) || (ind(l) == KI && l !~ /^ *- /)) {
      if (match(l, /interval:[ \t]*[0-9]+/)) {
        hasi = 1; v = substr(l, RSTART, RLENGTH); n = v; sub(/^interval:[ \t]*/, "", n); n += 0
        if (n > 0 && n < MIN) l = substr(l, 1, RSTART - 1) "interval: " MIN substr(l, RSTART + RLENGTH)
      }
      if (l ~ /lazy:[ \t]*(true|false)/) { hasl = 1; sub(/lazy:[ \t]*(true|false)/, "lazy: true", l) }
    }
    O[i] = l
  }
  # new keys go right after the item's first line (before any nested list)
  for (i = 1; i <= nb; i++) {
    print O[i]
    if (i == 1) {
      if (!hasi && GROUP) printf "%" KI "s%s\n", "", "interval: " MIN
      if (!hasl) printf "%" KI "s%s\n", "", "lazy: true"
    }
  }
  nb = 0
}
function topkey(l,  k) {
  if (l ~ /^[ \t]/ || l ~ /^#/ || l ~ /^-/ || l == "") return ""
  if (l !~ /:([ \t]|$)/) return ""
  k = l; sub(/:.*/, "", k); gsub(/^["']|["']$/, "", k); return k
}
{
  k = topkey($0)
  if (k != "") { flushitem(); sec = k; GROUP = 0; PROV = 0; hc = 0; LI = ""; print; next }
  if (sec == "proxy-groups") {
    GROUP = 1; PROV = 0
    if (LI == "" && $0 ~ /^ *- /) LI = ind($0)
    if (ind($0) == LI && $0 ~ /^ *- *\{.*\}[ \t]*$/) {
      flushitem(); t = ""
      if (match($0, /type:[ \t]*["']?[a-z-]+/)) { t = substr($0, RSTART, RLENGTH); sub(/^type:[ \t]*["']?/, "", t) }
      print (tuned(t) ? fixflow($0) : $0); next
    }
    if (ind($0) == LI && $0 ~ /^ *- /) { flushitem(); KI = ind($0) + 2; B[++nb] = $0; next }
    if (nb > 0 && ($0 ~ /^[ \t]*$/ || $0 ~ /^[ \t]*#/ || ind($0) >= KI)) { B[++nb] = $0; next }
    flushitem(); print; next
  }
  if (sec == "proxy-providers") {
    GROUP = 0; PROV = 1
    if ($0 ~ /^ +health-check:[ \t]*\{.*\}[ \t]*$/) { flushitem(); print fixflow($0); next }
    if ($0 ~ /^ +health-check:[ \t]*(#.*)?$/) { flushitem(); hcind = ind($0); print; hc = 1; KI = -1; next }
    if (hc) {
      if ($0 ~ /^[ \t]*$/ || $0 ~ /^[ \t]*#/) { if (nb) B[++nb] = $0; else print; next }
      if (ind($0) > hcind) { if (KI < 0) KI = ind($0); B[++nb] = $0; next }
      hc = 0; flushitem()
    }
    print; next
  }
  print
}
END { flushitem() }

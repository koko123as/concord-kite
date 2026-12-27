# Shared helpers for the script tests (sourced; POSIX sh: dash, mksh, busybox sh).
# shellcheck shell=sh
PASS=0; FAIL=0; SKIP=0
ok() { PASS=$((PASS + 1)); echo "ok   $*"; }
bad() { FAIL=$((FAIL + 1)); echo "FAIL $*"; }
skip() { SKIP=$((SKIP + 1)); echo "skip $*"; }
has() { grep -q -- "$2" "$1" 2>/dev/null; }
check_has() { if has "$1" "$2"; then ok "$3"; else bad "$3 (no '$2' in $(basename "$1"))"; sed 's/^/     | /' "$1" 2>/dev/null | tail -n 15; fi; }
check_not() { if has "$1" "$2"; then bad "$3 ('$2' found in $(basename "$1"))"; else ok "$3"; fi; }
summary() { echo; echo "passed $PASS, failed $FAIL${SKIP:+, skipped $SKIP}"; [ "$FAIL" -eq 0 ]; }

# make_tools DIR: helper binaries the module expects on a phone
#   DIR/bbwrap   busybox stand-in (chpst drops nothing, httpd -d url-decodes, the rest runs as is)
#   DIR/qjs      QuickJS: the module's aarch64 qjs, natively or through qemu-aarch64
# QJS_OK=1 when a qjs can run here.
make_tools() {
  mkdir -p "$1"
  cat > "$1/bbwrap" <<'EOF'
#!/bin/sh
case "$1" in
  chpst) shift 3; exec "$@" ;;
  httpd) [ "$2" = -d ] || exit 1
    printf '%s\n' "$3" | LC_ALL=C awk 'function h(c) { return index("0123456789abcdef", tolower(c)) - 1 }
      { s = $0; gsub(/\+/, " ", s); o = ""
        while (match(s, /%[0-9A-Fa-f][0-9A-Fa-f]/)) { o = o substr(s, 1, RSTART - 1) sprintf("%c", h(substr(s, RSTART + 1, 1)) * 16 + h(substr(s, RSTART + 2, 1))); s = substr(s, RSTART + 3) }
        print o s }' ;;
  *) exec "$@" ;;
esac
EOF
  chmod 755 "$1/bbwrap"
  QJS_OK=0
  _q=${QJS_BIN:-$REPO/files/bin/qjs}
  if [ -x "$_q" ] && "$_q" -e 'void 0' > /dev/null 2>&1; then
    ln -sf "$_q" "$1/qjs"; QJS_OK=1
  elif [ -f "$_q" ] && command -v qemu-aarch64 > /dev/null 2>&1; then
    printf '#!/bin/sh\nexec qemu-aarch64 "%s" "$@"\n' "$_q" > "$1/qjs"; chmod 755 "$1/qjs"; QJS_OK=1
  fi
}

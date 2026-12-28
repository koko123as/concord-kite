#!/system/bin/sh
# Per-app selection helpers (sourced by ebpf.sh, which provides log; the iptables command is the
# first argument): the uid list for kited and the per-app parts of the helper netfilter chains.
#   APP_MODE=bypass (default): BYPASS_PACKAGES skip the proxy.
#   APP_MODE=proxy: only PROXY_PACKAGES go through the proxy.
PKG_LIST=${PKG_LIST:-/data/system/packages.list}
USER_DIR=${USER_DIR:-/data/user}

# uids of the listed packages, for every user on the device (main user 0, Flyme app clones 999,
# work profiles...): uid = user * 100000 + appId
# A missing package is logged only by the call that writes kited's uid list ("report"; once per
# start); the helper chains and the supervisor's refreshes look the same list up quietly.
pkg_uids() {   # $1 = package list, $2 = report (log missing packages)
  users=$(ls "$USER_DIR" 2>/dev/null | grep -E '^[0-9]+$'); [ -n "$users" ] || users=0
  for p in $1; do
    app=$(awk -v p="$p" '$1==p{print $2}' "$PKG_LIST" 2>/dev/null)
    if [ -z "$app" ]; then [ "${2:-}" = report ] && log "package not found: $p" >&2; continue; fi
    for u in $users; do
      if [ "$u" = 0 ]; then echo "$app"
      elif [ -d "$USER_DIR/$u/$p" ]; then echo $((u * 100000 + app % 100000))
      fi
    done
  done
}

# the package list APP_MODE selects (bypass: apps kept out; proxy: the only apps proxied)
app_packages() {
  if [ "${APP_MODE:-bypass}" = proxy ]; then echo "$PROXY_PACKAGES"; else echo "$BYPASS_PACKAGES"; fi
}

# is per-app selection in effect? (bypass with an empty list = everything proxied = off)
app_selecting() {
  [ "${APP_MODE:-bypass}" = proxy ] || [ -n "$(printf '%s' "$BYPASS_PACKAGES" | tr -d ' ')" ]
}

# Per-app selection in a chain: apps kept out of the proxy RETURN, the rest falls through to the
# chain's next rules (bit SEL tags the selected apps for one rule in proxy mode).
SELV=0x8000000
app_filter() {   # $1 = iptables cmd, $2 = table, $3 = chain
  if [ "${APP_MODE:-bypass}" = proxy ]; then
    for uid in $(pkg_uids "$PROXY_PACKAGES"); do
      $1 -t $2 -A $3 -m owner --uid-owner "$uid" -j MARK --set-xmark $SELV/$SELV
    done
    $1 -t $2 -A $3 -m mark ! --mark $SELV/$SELV -j RETURN
    $1 -t $2 -A $3 -j MARK --set-xmark 0/$SELV
  else
    for uid in $(pkg_uids "$BYPASS_PACKAGES"); do
      $1 -t $2 -A $3 -m owner --uid-owner "$uid" -j RETURN
    done
  fi
}

# The opposite: apply TARGET (e.g. "REJECT", or "MARK --set-xmark M/M") to the packets of apps
# kept out of the proxy, extra match arguments in $4 (e.g. "-s 2001:db8:c0c0::1").
app_apply_unproxied() {   # $1 = iptables cmd, $2 = table, $3 = chain, $4 = extra match, $5.. = target
  _c=$1; _t=$2; _ch=$3; _m=$4; shift 4
  if [ "${APP_MODE:-bypass}" = proxy ]; then
    for uid in $(pkg_uids "$PROXY_PACKAGES"); do
      $_c -t $_t -A $_ch -m owner --uid-owner "$uid" -j MARK --set-xmark $SELV/$SELV
    done
    # shellcheck disable=SC2086
    $_c -t $_t -A $_ch $_m -m mark ! --mark $SELV/$SELV -j "$@"
    $_c -t $_t -A $_ch -j MARK --set-xmark 0/$SELV
  else
    for uid in $(pkg_uids "$BYPASS_PACKAGES"); do
      # shellcheck disable=SC2086
      $_c -t $_t -A $_ch $_m -m owner --uid-owner "$uid" -j "$@"
    done
  fi
}

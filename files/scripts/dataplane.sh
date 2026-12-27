#!/system/bin/sh
# Data plane dispatcher: up | down | check [iptables|ebpf] | status | mode
# DATAPLANE in settings.ini picks one: iptables (default, tproxy.sh) or ebpf (experimental,
# ebpf.sh + bin/kited). Only one is ever active: "up" takes both down first, "down" takes both
# down. A failing eBPF data plane is never replaced by iptables on its own.
DIR=${DIR:-/data/adb/concord}
. "$DIR/scripts/lib.sh"
S=$DIR/scripts

mode() { case "${DATAPLANE:-iptables}" in ebpf) echo ebpf ;; *) echo iptables ;; esac; }

down_all() {
  sh "$S/tproxy.sh" down
  sh "$S/ebpf.sh" down
  rm -f "$RUN/dataplane"
}

case "$1" in
  up)
    m=$(mode)
    down_all > /dev/null 2>&1
    if [ "$m" = ebpf ]; then
      sh "$S/ebpf.sh" up || exit 1
    else
      sh "$S/tproxy.sh" up || exit 1
    fi
    echo "$m" > "$RUN/dataplane"
    ;;
  down)
    down_all
    ;;
  check)
    # can the given (or configured) data plane be used? prints the reasons when not
    m=${2:-$(mode)}
    case "$m" in
      ebpf) sh "$S/ebpf.sh" check ;;
      iptables) exit 0 ;;
      *) echo "unknown data plane $m"; exit 2 ;;
    esac
    ;;
  mode)
    mode
    ;;
  status)
    a=$(cat "$RUN/dataplane" 2>/dev/null)
    echo "dataplane: $(mode) (active: ${a:-none})"
    [ "$(mode)" = ebpf ] || [ "$a" = ebpf ] && sh "$S/ebpf.sh" status
    exit 0
    ;;
  *)
    echo "usage: $0 up|down|check [iptables|ebpf]|status|mode"; exit 1 ;;
esac

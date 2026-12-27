# kited (eBPF data plane of Concord TProxy)

Steers the phone's own IPv4 TCP/UDP into the concord core's tproxy listener (`127.0.0.1:7893`)
with tc eBPF and `bpf_sk_assign()` – no iptables TPROXY. It is the optional `DATAPLANE=ebpf`
of the module: `files/scripts/ebpf.sh` runs `kited probe`, checks for other transparent proxies,
then starts `kited up` under a small supervisor and calls `kited down` when the core stops, the
watchdog takes the rules down (`FAIL_MODE=open`) or the data plane is switched back to iptables.
The binary ships in the module as `bin/kited` (static aarch64 musl, built by CI).

Originally written for SeasonCat's root mode (koko123as/LineCat `services/kited`, root-mode
@ e53aeb7) and tested against this module's core; adapted here.

## How it works

```
app socket ──► routing ──► wlan0 / rmnet_data* egress (tc)
                              kited_egress_{eth,rawip}: eligible? (IPv4 TCP/UDP, no core mark,
                              not bypass/local/port 53) → zero dst MAC (or push an Ethernet
                              header on raw-IP), mark |= 0x10000000, bpf_redirect(lo, INGRESS)
                                         │
lo ingress (tc) ◄────────────────────────┘
   kited_lo_ingress: existing socket for the original tuple, else listener 127.0.0.1:7893
   → bpf_sk_assign()
   │
ip rule fwmark 0x10000000 iif lo → table 2026: local 0.0.0.0/0 dev lo   (RTN_LOCAL delivery)
lo accept_local=1 (the source is our own address)                       → concord tproxy socket
```

`bpf_sk_assign` only works at tc **ingress**, and local traffic leaves at **egress**, so the
egress program hands the packet to lo's ingress. The full reasoning, with the Linux 5.15 functions
each step relies on, is the header comment of [ebpf/src/main.rs](ebpf/src/main.rs). Replies from
the core are addressed to the phone itself and are routed through lo normally.

Marks (values from `settings.ini`, the single source of truth; the module passes them as flags):

| bit | owner |
| --- | --- |
| `0x2000000` (`ROUTING_MARK`) | the core's own sockets (core routing-mark `0x2020000`); kited never steers them (`--mark`) |
| `0x10000000` (`EBPF_STEER_MARK`) | packets kited steered (`--steer-mark`); free of the iptables data plane's `0x1000000` / `0x4000000` / `0x8000000` and of netd's low 21 bits |

The core runs with gid 3005; tc programs cannot see a socket's gid, so the module adds one
netfilter rule (`mangle OUTPUT -m owner --gid-owner 3005 -j MARK --set-xmark 0x2020000`) and
kited sees that mark too (second guard besides the core's SO_MARK).

The egress programs check both `skb->mark` and the owning socket's SO_MARK
(`bpf_sk_fullsock(skb->sk)->mark`, before the raw-IP header push): on some phones a vendor/Android
rule in `mangle POSTROUTING` (or a qos/IPA hook) rewrites `skb->mark` on `rmnet_data*` before tc
egress, which made the core's own upstream packets loop back into the core on mobile data. The
socket mark is never rewritten, so the core's routing-mark is always seen there. The gid rule only
sets `skb->mark`, so it does not survive such a rewrite; the core's routing-mark does. The
`bypass_sk_mark` counter (a subset of `bypass_mark`) counts packets that only the socket mark
caught. Minisockets (SYN-ACK, TIME_WAIT) have no full socket and are judged by `skb->mark` alone.
Forwarded packets (hotspot / USB-tethered clients: `skb->ingress_ifindex != 0`, or no socket at
all) are never steered (`bypass_forwarded`): shared devices go direct in eBPF mode, as documented.

Uplinks (`--ifaces auto`): every interface that is up and can carry IP (ARPHRD Ethernet, raw-IP,
PPP, or none as clat's `v4-*` and MediaTek `ccmni*`), except loopback, `tun*` (VPN), `ims*`,
`dummy*`, `ifb*`, `p2p*`, tethering downstreams (`ap*`, `swlan*`, `rndis*`, `ncm*`, `bt-pan`) and
the Qualcomm modem base devices (`rmnet_ipa*`, `rmnet_mhi*`). Not only Android's default network
and not only once it has routes: Wi-Fi and mobile both up, per-app default networks, apps bound to
a network, vendor dual-channel rules and the old network lingering after a switch all leave through
an interface that already carries the filter. On IPv6-only mobile networks (464XLAT) the IPv4
default route points at `v4-*`, which is attached as a raw-IP uplink at tc prio 1, ahead of clat's
own program (PRIO_CLAT 4). The default network (netd's `from all fwmark 0x0/0xffff iif lo lookup
<table>` rule) is still computed, for `status` and to detect a network change.

Resyncs run on netlink link/address/route/rule/tc events (700 ms after the last event, at most 2 s
after the first of a burst; at once when an interface without a filter comes up) plus every 15 s.
tc events kited's own attach/detach caused (the next 1.5 s) are ignored, so a resync never triggers
the next one. On every resync kited drops attachments whose interface is gone, was re-created
(new ifindex) or changed link type, reads the filters back from the kernel and re-attaches any that
someone removed (lo ingress included: lo stays wanted for the whole run, so a failed re-attach is
retried every time), removes leftover kited filters before attaching, re-adds its rule/route and
sets lo's `accept_local` / `rp_filter` again if something reset them. A wanted uplink that fails to
attach is recorded as missing (status STALE, `stale` event) and retried with backoff (1, 2, 4, 8,
16, 30 s; repeated repairs also damp event-triggered resyncs). If lo or an uplink stays missing for
30 s for a reason a fresh start may cure (not a conflict, unsupported device or permission), kited
rebuilds in process (loads the programs again, re-pins, re-attaches everything); still missing
`--stale-exit` seconds after that, it exits with status 9 and leaves its filters in place so the
supervisor's restart keeps working uplinks steered. When the default network or its address changes
(also a Wi-Fi AP switch on the same `wlan0`), kited emits `netchange` so the module can reset the
core's connections. Lines that can repeat (retried errors) are written at most once a minute; when
stderr (kited.log) passes 512 KiB kited emits `log_big` for the supervisor to trim it. kited never
deletes a clsact qdisc (lo included); its own filters are found by program name, so nobody else's
filter is touched. Inspired by the reconcile/backoff design of sing-box reF1nd's eBPF inbound
(NetProxy), reimplemented here: no code taken from it.

## Interface

```
kited up [--port 7893] [--proxy-ip 127.0.0.1] [--mark 0x2000000] [--steer-mark 0x10000000]
         [--table 2026] [--rule-pref 7990] [--ifaces auto|wlan0,rmnet_data0]
         [--bypass-cidr LIST]... [--no-default-bypass] [--steer-dns] [--no-tcp] [--no-udp]
         [--tc-prio 1] [--allow-no-listener] [--stale-exit SECS] [--daemon] [--log FILE] [--json]
kited down    [--json]
kited status  [--json]
kited probe   [--json]
kited version [--json]
common: --run-dir DIR (default /data/adb/kited; the module uses /data/adb/concord/run/kited)
        --pin-dir DIR (default /sys/fs/bpf/kited)
```

- `up` stays in the foreground; SIGTERM/SIGINT tear everything down, SIGHUP forces a resync. With
  `--json`, stdout carries one JSON object per line: `{"event":"ready",...}`,
  `{"event":"ifaces","ifaces":[...]}`, `{"event":"attach_error",...}`,
  `{"event":"stale","lo":bool,"missing":[...],"missing_ifaces":"a b","message":"..."}`,
  `{"event":"healthy"}`, `{"event":"netchange","from":"...","to":"..."}`, `{"event":"log_big"}`,
  `{"event":"error","code":N,"message":"..."}`, `{"event":"down"}`. Logs go to stderr, in local
  time when `TZ` is set (POSIX form, e.g. `LCL-08:00`; the module passes the phone's offset).
  A closed stdout never stops kited.
- `--tc-prio` is used as is: another filter (not kited's) at that priority on lo ingress makes
  `up` fail with exit 8; on an uplink's egress that uplink is left unsteered and reported as a
  conflict (status, `stale` event) instead of sharing the priority.
- `down` is idempotent and also cleans up after a crashed/killed instance: it removes kited's
  filters (by program name), its ip rule and route, restores the sysctls it changed and removes
  the pinned maps. It does not remove clsact qdiscs.
- `status --json`: `running`, `pid`, `ifaces`, `listener`, `rule_present`, `counters`, `config`,
  `stale_state`, `network` (default rule pref/table/ifaces and the uplinks wanted now),
  `uplink_check` (per attached uplink: `attached_ifindex`, `ifindex_now`, `filter_present`,
  `wanted`, `ok`), `missing` (wanted but not attached, with the last error), `lo_filter_present`,
  `healthy`, `default_network`, `sysctls`.
- `probe --json`: `ok` plus `checks[]` (`name`, `ok`, `critical`, `detail`). Critical: root,
  `bpf_load` (programs pass the verifier: needs `bpf_sk_assign`, Linux 5.7+), `clsact_lo`,
  the tc priority being free on lo ingress and on the default network's uplink (a warning on the
  other uplinks), the steer mark being unused.

| exit | meaning |
|-----:|---------|
| 0 | ok (status: running) |
| 1 | error |
| 2 | usage |
| 3 | not running (status) |
| 4 | unsupported kernel/device (probe, or a load/attach EINVAL) |
| 5 | already running |
| 6 | permission denied (not root / EPERM) |
| 7 | nothing listens on the proxy port (`up` without `--allow-no-listener`) |
| 8 | conflict: tc priority or fwmark bit already used by something else |
| 9 | `--stale-exit`: lo or an uplink stayed without its filter after retries and a rebuild |

## Scope

IPv4 only (IPv6 passes untouched; the module's `BLOCK_IPV6` fail-fast rules handle it), phone-local
traffic only (hotspot/USB clients are not steered: forwarded packets pass), no per-app selection, port 53 left alone (the
module's `DNS_HIJACK` uses an iptables nat REDIRECT), IPv4 fragments pass direct.

## Build

CI: `.github/workflows/release.yml` job `kited` (artifact `kited-arm64`), packaged into the module
zip as `files/bin/kited`. Locally: rustup stable + nightly with `rust-src`,
`rustup target add aarch64-unknown-linux-musl`, `bpf-linker`, then `./build.sh`. `cargo test`
(with `KITED_BPF_OBJ` pointing at the built object) runs the unit tests.

Layout: `ebpf/` kernel programs (aya-ebpf, own workspace, `bpfel-unknown-none`), `common/` shared
map types, `src/` loader/CLI (aya): `main.rs` CLI + lifecycle, `steer.rs` load/attach/verify,
`netlink.rs` rtnetlink (incl. tc filter dump), `sys.rs` state/sysctl/uplink choice, `cidr.rs`.

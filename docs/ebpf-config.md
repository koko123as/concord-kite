# The core's `ebpf:` section and the concord-core-ebpf API

Since the two-process layout (concordd + concord core), the eBPF data plane that used to be the
`kited` process is the library crate `native/core-ebpf` (`concord-core-ebpf`, lib
`concord_core_ebpf`). The concord core links it, reads the top-level `ebpf:` section of its
profile and runs it; concordd only writes the section and reads `GET /ebpf`.

Kernel objects keep kited's names (programs `kited_*`, maps `KITED_*`, tc handle `0x4b49`, pin
dir `/sys/fs/bpf/kited`, dummy link `concord6`), so the crate cleans up after an old kited and an
old kited's `down` cleans up after the crate.

## The section

Keys are kebab-case. Unknown keys are refused (a typo must not fall back to a default). Every
default is kited's own default for the same flag, so an empty section is `kited up` without
options. Numbers that are bit masks accept YAML integers or strings (`0x2000000`, `"0x2000000"`).
Lists accept a YAML list or one string separated by commas / spaces.

```yaml
tproxy-port: 7893
ebpf:
  enable: true                 # default false: the core does not touch eBPF
  # port: 7893                 # default: the core's tproxy-port, else 7893
  proxy-ip: 127.0.0.1
  mark: 0x2000000              # ROUTING_MARK bit(s): never steered
  steer-mark: 0x10000000       # EBPF_STEER_MARK
  table: 2026                  # EBPF_ROUTE_TABLE
  rule-pref: 7990              # EBPF_RULE_PREF
  tc-prio: 1                   # EBPF_TC_PRIO
  ifaces: auto                 # or [wlan0, rmnet_data0]
  exclude-ifaces: []           # patterns, `prefix+`
  default-bypass: false        # concordd passes RESERVED4 + DNS_UPSTREAMS itself
  bypass-cidr: 0.0.0.0/8 10.0.0.0/8 223.5.5.5
  direct-cn: true              # CN networks go direct in eBPF (default false)
  direct-v4-file: run/kited/cn4.txt   # relative = to the module directory
  direct-v6-file: run/kited/cn6.txt
  direct-cn-modes: [rule, direct]     # core modes direct-cn applies in (default: every mode)
  steer-dns: false
  tcp: true
  udp: true
  allow-no-listener: false
  stale-exit: 30               # EBPF_STALE_EXIT
  uid-mode: proxy              # off | bypass | proxy   (APP_MODE / per-app selection)
  uids: [10123, 1010123]       # and/or
  uid-file: /data/adb/concord/run/kited/uids
  shared-ifaces: ap+ swlan+ rndis+ ncm+ bt-pan   # PROXY_HOTSPOT=1 + HOTSPOT_IFACES
  v6: true                     # IPV6_TPROXY
  fake6: fd00:c0c0::1          # IPV6_FAKE=1 + FAKE6 / FAKE6_PREFER
  run-dir: /data/adb/concord/run/kited
  pin-dir: /sys/fs/bpf/concord_kited
  log-file: /data/adb/concord/run/kited.log
  events-file: /data/adb/concord/run/kited.events
```

| key | default | kited flag | set by concordd from |
| --- | --- | --- | --- |
| `enable` | `false` | (running `kited up`) | `DATAPLANE=ebpf` and the core running |
| `port` | core `tproxy-port`, else `7893` | `--port` | `TPROXY_PORT` |
| `proxy-ip` | `127.0.0.1` | `--proxy-ip` | fixed `127.0.0.1` |
| `mark` | `0x2000000` | `--mark` | `ROUTING_MARK` |
| `steer-mark` | `0x10000000` | `--steer-mark` | `EBPF_STEER_MARK` |
| `table` | `2026` | `--table` | `EBPF_ROUTE_TABLE` |
| `rule-pref` | `7990` | `--rule-pref` | `EBPF_RULE_PREF` |
| `tc-prio` | `1` | `--tc-prio` | `EBPF_TC_PRIO` |
| `ifaces` | `auto` | `--ifaces` | (auto) |
| `exclude-ifaces` | `[]` | new (auto exclusions were built in only) | — |
| `bypass-cidr` | `[]` | `--bypass-cidr` | `@list RESERVED4` + `DNS_UPSTREAMS` |
| `default-bypass` | `true` | not `--no-default-bypass` | `false` |
| `direct-cn` | `false` | `EBPF_DIRECT_CN` 1 + gate, or 2 | CN direct switch (see below) |
| `direct-v4-file` | none | — (new) | `run/kited/cn4.txt` |
| `direct-v6-file` | none | — (new) | `run/kited/cn6.txt` |
| `direct-cn-exclude-uid-file` | none | — (new) | `run/kited/cn_exclude_uids.txt` (see below) |
| `direct-cn-modes` | `[]` (every mode) | — (new) | `[rule, direct]` in strict mode, unset in loose mode (see below) |
| `steer-dns` | `false` | `--steer-dns` | — (DNS stays with `DNS_HIJACK`) |
| `tcp` / `udp` | `true` | not `--no-tcp` / `--no-udp` | — |
| `allow-no-listener` | `false` | `--allow-no-listener` | (restarts) |
| `stale-exit` | `0` | `--stale-exit` | `EBPF_STALE_EXIT` (30; not in settings.def, so only as a line added to settings.ini by hand) |
| `uid-mode` | `off` | `--uid-mode` | per-app selection mode (`concordd apps`) |
| `uids` | `[]` | — (new, inline list) | selected apps' uids |
| `uid-file` | none | `--uid-file` | `run/kited/uids` (written by concordd) |
| `shared-ifaces` | `[]` | `--shared-ifaces` | `PROXY_HOTSPOT=1` → `HOTSPOT_IFACES` |
| `v6` | `false` | `--v6` | `IPV6_TPROXY` |
| `fake6` | none | `--fake6` | `IPV6_FAKE=1` → `FAKE6` / `FAKE6_PREFER` |
| `run-dir` | `/data/adb/kited` (Android), `/run/kited` | `--run-dir` | `run/kited` |
| `pin-dir` | `/sys/fs/bpf/kited` | `--pin-dir` | `/sys/fs/bpf/concord_kited` (`Layout::kited_pin`, `CONCORD_KITED_PIN_DIR`) |
| `log-file` | none (log crate only) | stderr → kited.log | `run/kited.log` |
| `events-file` | none | `up --json` stdout → kited.events | `run/kited.events` |

Validation (`Config::validate`, kited's argument checks): `steer-mark` non-zero and disjoint from
`mark`; `tc-prio >= 1`; `port != 0`; `uid-mode` other than `off` needs `uids` or `uid-file`;
`fake6` not `::/96`, IPv4-mapped, link-local, multicast or a real global address (2000::/3
outside 2001:db8::/32); every `bypass-cidr` entry an IPv4 address or CIDR; every
`direct-cn-modes` entry `rule`, `global` or `direct`.

### CN direct (`direct-cn`)

With `direct-cn: true` the crate reads the two files whenever it takes the section (start and
every reload) and fills the direct tables: `KITED_DIRECT4` = `bypass-cidr` (+ reserved ranges and
DNS upstreams with `default-bypass`) + the networks of `direct-v4-file`, `KITED_DIRECT6` = the
networks of `direct-v6-file`. Destinations in them are never steered to the core.

- File format: one network per line (`a.b.c.d/n`, `x::/n`; an address alone is a host), lines
  starting with `#` and blank lines ignored. The IPv4 file holds IPv4 only, the IPv6 file IPv6
  only; `/0` is refused. Host bits are cleared, the list is sorted and deduplicated.
- A relative path is taken from the module directory, the parent of the core's working directory
  (concordd runs the core in `<module>/run`), so `run/kited/cn4.txt` is
  `/data/adb/concord/run/kited/cn4.txt`.
- All or nothing, and never fatal: a file that is not set, missing, unreadable or invalid (the
  warning names the line), or more networks than a table holds (1<<17 per family, the bypass list
  counted), leaves the CN networks out of both tables with a `WARNING` in `log-file`; the IPv4
  table keeps the bypass list, the IPv6 table is empty, the data plane starts as without
  `direct-cn`. The same happens when the kernel refuses to fill the tables with them (at start
  the programs are loaded again without them; on reload the bypass list alone is tried).
- `validate()` does not look at the files, so a bad file never makes the core refuse the section.
- `direct-cn-modes` (a list, or a string of words): the core's modes (`rule` / `global` /
  `direct`, as `GET /configs` reports `mode`) in which `direct-cn` applies; empty or unset = every
  mode. The core takes the section for the mode it runs in (`Config::for_core_mode`), at start and
  after every reload, `PATCH /configs` included: in a mode not listed `direct-cn` is off (the
  files and the other fields stay), and `GET /ebpf` shows `direct-cn: false`; back in a listed
  mode it is on again. Both are taken in place (a new direct-table generation).

### CN direct exclusion by uid (`direct-cn-exclude-uid-file`)

One uid per line (`#` comments and blank lines ignored, a line that is not a uid is skipped with a
warning). For these uids a destination that is direct **only because it is a CN network** is
steered to the core like any other, so the core's own rules decide (a process rule before
`GEOIP,CN,DIRECT`, such as `PROCESS-NAME,com.app,Proxy`, sees the app). Reserved ranges, DNS
upstreams, `bypass-cidr` and the phone's own addresses stay direct for every uid. Hotspot clients
have no uid and are not affected.

- The direct tries carry why an entry is direct (value `DIRECT_ALWAYS` = 1, `DIRECT_CN` = 2); a CN
  network inside an always entry is left out of the trie, so the longest match is the always
  entry. The uplink programs look up `bpf_get_socket_uid()` in `KITED_UID` only on a CN-only hit
  (bit `U_CNX`); the IPv6 lo ingress assigns such a steered packet to the core. Counter
  `cn_excluded`.
- Read only while CN networks are in the tables; relative paths as for `direct-v4-file`. Not set,
  missing or unreadable: nobody is excluded, a `WARNING` in `log-file`, never fatal. The file is
  re-read when it changes (checked on every resync, at least every 15 s) and on reload; the field
  itself is taken in place. `state.json` / `GET /ebpf` report `cn_exclude_count`.
- concordd writes the file (see below) and the field whenever `direct-cn` is on.

### Local plane (`local-plane`, experimental)

```yaml
ebpf:
  local-plane: cgroup          # tc (default) | cgroup   (settings.ini EBPF_LOCAL_PLANE)
  # cgroup-path: /sys/fs/cgroup   # absolute, only with cgroup; default: the cgroup2 mount
```

`tc` (default) is the data plane above: every packet of the phone's own apps is judged at uplink
tc egress. `cgroup` moves that decision to the socket: cgroup v2 sock_addr hooks
(`kited_connect4/6` at connect() of TCP and connected UDP, `kited_sendmsg4/6` at each sendmsg()
of an unconnected UDP socket) decide with the same maps and meaning as the tc path (marks,
`tcp`/`udp`, `steer-dns`, the per-app list with the calling process's uid, uid 1000/1001/1029 for
IPv6, `KITED_DIRECT4/6` with `bypass-cidr` / reserved ranges / DNS upstreams / `direct-cn`, the
phone's own addresses, IPv6 only while the IPv6 feature is active) and record a steer verdict in
`KITED_SOCK` (LRU hash, 65536 entries: socket cookie + destination). They never rewrite the
address and always allow the call. The uplink programs of this plane (`kited_egress_{eth,rawip}_c`)
keep the mark / forwarded checks and steer a packet only when its socket has a verdict for its
destination; the packet then goes the tc plane's way (redirect to lo ingress, `kited_lo_ingress[6]`
assigns it to the core), so the core still sees TPROXY-style original destinations. Hotspot / USB
tethering clients always stay on the downstream tc programs; no iptables.

- Needs Linux 5.7+ (the hooks are bpf links, released with the process: a crashed core leaves no
  hook behind) and cgroup v2 (`cgroup-path`, else the cgroup2 mount from /proc/self/mountinfo,
  `/sys/fs/cgroup` preferred). The hooks are attached with BPF_F_ALLOW_MULTI next to Android's own
  programs. A missing capability, a rejected program or a refused attach fails the start
  (`Error::Unsupported` / `Conflict`, the message says why); there is **no fallback to tc**.
- Only sockets that pass a hook after it was attached are steered: connections opened before the
  switch, and sockets of processes outside `cgroup-path`, stay direct (stat `cg_no_verdict`).
  Decisions are per socket: a later change of the per-app list or the direct tables applies to new
  sockets (and to the next datagram of an unconnected UDP socket).
- `cgroup-path` must be absolute and is refused without `local-plane: cgroup`. Changing either key
  is a full restart. The tc plane loads none of the plane's programs (`KITED_SOCK` gets 1 entry).
- `GET /ebpf` `features.cgroup`: `active`, or `failed: …` (only with `local-plane: cgroup`);
  counters `cg_steer`, `cg_direct`, `cg_no_verdict`.
- Inferred, not verified on a device: the hooks use the uid of the process calling connect() /
  sendmsg(), the tc plane the socket's owner uid (they differ only for sockets handed to another
  uid, e.g. netd's DNS on behalf of apps, and port 53 is left alone by default); TCP Fast Open
  (sendto with MSG_FASTOPEN) may bypass the connect hook on some kernels.

`stale-exit` differs in one way: kited exited with status 9 for its supervisor to restart it; the
crate restarts the data plane itself (event `restart`, `reason: stale`) and keeps the handle.

### `direct-cn` and the rule-order gate (concordd)

`direct-cn: true` (with `direct-v4-file: run/kited/cn4.txt` and `direct-v6-file:
run/kited/cn6.txt`) sends mainland-China destinations direct in the data plane, without the core.
settings.ini `EBPF_DIRECT_CN` picks the mode: `0` off (default), `1` strict, `2` loose. In strict
mode concordd writes it only when the generated profile passes `cngate::cn_direct_gate`, together
with `direct-cn-modes: [rule, direct]`, so the core turns CN direct off when it is switched to
`global` at run time (`PATCH /configs`) and on again back in `rule` (in `direct` every destination
goes direct anyway, which keeps Wi-Fi auto direct as it was); otherwise the section gets
`direct-cn: false` and no file fields. In loose mode (NetProxy's
`bypass_rule_set: ["geoip/cn"]`: matching traffic never enters ordinary routing and Proxy mode
cannot override the early bypass) it is written whatever the rules or the profile's `mode:` say, without `direct-cn-modes` (every core mode);
the gate is still computed and every rule it would stop at becomes a warning. The gate is the prefix proof of honk's `domain_final` (daeuniverse/honk
doc/en/design/routing.md) applied to Clash rules: the profile runs in rule mode, and its rules
reach `GEOIP,CN,DIRECT` (any options but `src`) before any rule that could give a CN address
another target. Rules targeting the built-in `DIRECT`, `GEOIP` of another country and `IP-CIDR` /
`IP-CIDR6` inside `RESERVED4` / `RESERVED6` do not count; everything else with another target
does (domain / `GEOSITE` / `RULE-SET` / IP / process / port / source / logic rules, `REJECT`,
any proxy group, even one holding only `DIRECT`), as does a `MATCH` before it. Each generation
writes the outcome to `run/cn_direct.json` (`enabled`, `mode` = `off` / `strict` / `loose`,
`active`, `gateOk`, `reason`, `index`, `rule`, `warnings` = in loose mode the rules, and a
non-rule profile mode, that no longer apply to CN addresses, at most 20 plus a count), reported as `cnDirect` by the panel's status API and shown on the panel's 网络 page.
The two list files come from `run/Country.mmdb` (`mmdb::write_cn_lists`, CN IPv4 and IPv6
networks, merged): `concordd geo update` rewrites them when the database changed, and a
generation that turns `direct-cn` on writes them when they are missing.

Process rules (`cnx.rs`): a rule before `GEOIP,CN,DIRECT` whose target is not `DIRECT` and that
names apps the data plane can tell apart by uid — `PROCESS-NAME,<package>` (a package found in
`/data/system/packages.list`; its uid for every Android user that has it) or `UID,<n>` — is not a
barrier: each generation writes those uids to `run/kited/cn_exclude_uids.txt` and the section
gets `direct-cn-exclude-uid-file: run/kited/cn_exclude_uids.txt`, so those apps' CN traffic still
reaches the core and its rules (honk routing.md: a process predicate is decided first, by the
kernel's uid, so it is not a barrier to the destination-only decision of every other app). Apps
the per-app selection keeps out of the proxy anyway are left out of the file (exclusion first).
`PROCESS-PATH`, regex forms, a package that is not installed and a rule with `src` stay barriers.
`run/cn_direct.json` lists the covered rules in `uidRules` and the uid count in `excludeUids`
(present only when there are any). The core takes a missing or unreadable exclude file as "nobody
excluded", so the generation does not count on a file it could not write: when writing it fails
and there are uids to exclude, the covered rules are barriers again (strict mode closes the gate on
the first, loose mode lists them as overridden), the section drops `direct-cn-exclude-uid-file`
and a `WARN` says why. While direct-cn is active with covered rules, the watch writes the file
again when it goes missing. The uids are resolved again at every generation (start,
apply, reload), so a reinstalled app or a new clone / work profile is picked up then.

## Capability probe

`Ebpf::probe(&cfg)` returns the checks of the old `kited probe` plus raw kernel capability checks
that need no embedded eBPF object (`caps.rs`, all non-critical in the probe itself): `tc_prog`
(a BPF_PROG_TYPE_SCHED_CLS program loads), `lpm_v4` / `lpm_v6` (an LPM trie with
BPF_F_NO_PREALLOC, one update + delete, inside a 1-slot ARRAY_OF_MAPS, as the direct tables),
`btf` (BPF_BTF_LOAD; the detail says whether /sys/kernel/btf/vmlinux exists) and `cgroup_sock`
(cgroup v2 mounted, connect4 / connect6 / sendmsg4 / sendmsg6 programs load, the cgroup plane's hooks; as root also
attached to and detached from a throw-away child cgroup). Without an embedded object (concordd)
`bpf_load` is replaced by a non-critical `bpf_object` line.

concordd: `concordd ebpf probe [--json]` and the panel API `a=ebpf_probe` answer
`{tc, lpm_v4, lpm_v6, cgroup_sock, btf, kernel, ok, reasons[], plane, conclusion, warnings[], items[], checks[], at}`
and save it to `run/ebpf.probe.json` (the fake IPv6 status reads `dummy_link` from `checks`).
Required: root, tc (classifier + clsact on lo), LPM v4 and v6, no tc priority / fwmark conflict,
and `cgroup_sock` only with `EBPF_LOCAL_PLANE=cgroup`. `concordd service start` runs the probe
(as root, while the core is not running) before it starts the core; a missing required
capability stops the start with the reason in service.log and run/last_error. Nothing switches to
another plane on its own.

## Rust API

```rust
use concord_core_ebpf::{Config, Ebpf, Handle, Status, Error, Event, Probe};

Ebpf::start(cfg: Config) -> Result<Handle, Error>
Ebpf::start_with_events(cfg: Config, sink: Option<EventSink>) -> Result<Handle, Error>
Ebpf::probe(cfg: &Config) -> Probe          // kited probe --json
Ebpf::cleanup(cfg: &Config) -> Result<(), Error>   // kited down (idempotent, crash cleanup)

Handle::reload(&self, cfg: Config) -> Result<(), Error>
Handle::status(&self) -> Status             // Serialize; the body of GET /ebpf
Handle::stop(self) -> Result<(), Error>     // Drop does the same, errors ignored
```

- One `Handle` per process; a second `start` fails with `Error::Already`, as does `start` while a
  kited process from an older module still runs (its pid in `run-dir/state.json`).
- `start` returns after the first resync: programs loaded, lo ingress attached, uplinks attached
  (or recorded as missing and retried), maps pinned. `allow-no-listener: false` refuses to start
  while nothing listens on the port (`Error::NoListener`): the core starts the data plane after
  its tproxy listener is bound.
- `reload` takes in place what needs no new programs: uid list, bypass list, `direct-cn` and its
  two files (switch, paths and contents: a new direct-table generation is installed only when
  either family's list changed), `steer-dns`/`tcp`/
  `udp`, `ifaces`/`exclude-ifaces`, the hotspot pattern list (while hotspot stays on or off),
  `stale-exit`, `allow-no-listener`. Anything else (port, marks, table, pref, prio, `v6`, `fake6`,
  `uid-mode` on/off, hotspot on/off, dirs) is a full restart: everything detached, programs loaded
  again, attached again (`Config::needs_restart`). `enable: false` stops the data plane and keeps
  the handle (status `running: false`); `enable: true` again starts it.
- `stop` / `Drop`: every tc filter of ours detached (lo, uplinks, downstreams), ip rules and the
  local routes in `table` removed (IPv4 and IPv6), the dummy link `concord6` and its routes removed,
  the sysctls it changed restored, the map pins removed, `state.json` removed, the worker joined.
  clsact qdiscs are never deleted (others share them).
- `Error::code()` is kited's exit status for the same failure (1 error, 2 config, 4 unsupported,
  5 already running, 6 permission, 7 no listener, 8 conflict), so concordd's messages stay.

### Status (`GET /ebpf`)

```json
{"running":true,"healthy":true,"missing":{},"lo_attached":true,
 "attached":[{"ifname":"wlan0","ifindex":26,"hook":"egress","prog":"kited_egress_eth_u6","prio":1},
             {"ifname":"lo","ifindex":1,"hook":"ingress","prog":"kited_lo_ingress6","prio":1}],
 "features":{"uid":"ok","v6":"ok","shared":"off","shared6":"off","fake6":"ok"},
 "default_network":"wlan0","counters":{"steered_tcp":1234,"bypass_mark":99},
 "v6_active":true,"reattached":0,"generation":1,"started_at":1767000000,
 "last_error":null,"config":{"enable":true,"…":"…"},"events":[{"time":1767000000,"event":"ready"}]}
```

### Events

The same objects kited printed with `up --json`, plus `time` (unix seconds): `ready`, `ifaces`,
`attach_error`, `stale` (`lo`, `missing`, `missing_ifaces`, `message`), `healthy`, `netchange`
(`from`, `to`: the core should close its connections and clear its DNS cache), `feature` (`name`,
`state`, `message`), `shared`, `error` (`code`, `message`), `restart` (`reason`), `down`. They go
to the `EventSink` (called on the worker thread; must not block), to `events-file` (one JSON object
per line) and to the last 32 in `Status::events`. kited's `log_big` is gone: the crate trims
`log-file` itself at 512 KiB.

## Threading

The crate runs one OS thread of its own (`core-ebpf`) and needs no async runtime. kited's loop is
blocking by nature: `poll(2)` on an rtnetlink socket subscribed to link/address/route/rule/tc
groups, plus timers (resync 700 ms after the last event of a burst, at most 2 s after the first,
every 15 s, backoff 1–30 s), and aya's loads/attaches are blocking syscalls. Run inside a tokio
task this would need `spawn_blocking` or an `AsyncFd` rewrite of every netlink call, and would tie
the crate to the core's tokio version. The thread waits on the netlink socket and an eventfd; the
handle wakes it through the eventfd for `reload`, `resync` (kited's SIGHUP) and `stop`, and joins
it on `stop`. `status` reads a snapshot the thread publishes after every change (plus the pinned
counters) and never waits for the thread. A `reload` for a running data plane only queues the new
options and returns (its outcome shows in `status` and the `restart` / `error` events); `start`,
a `reload` that starts a stopped data plane, and `stop` block until the thread is ready / gone
(bounded by one load + attach), so the core calls those from `spawn_blocking`.

The core fills `port` from its own `tproxy-port` before calling `start` / `reload`
(`cfg.port = Some(cfg.port_or(tproxy_port))`).

## Building

`build.rs` builds the programs (`ebpf/`, own workspace) with `cargo +nightly build --release
-Z build-std=core --target bpfel-unknown-none` (bpf-linker on PATH, `AYA_BPF_TARGET_ARCH` = the
crate's target arch) into `OUT_DIR` and embeds the object with `include_bytes_aligned!`. Set
`CORE_EBPF_BPF_OBJ` to use an object built elsewhere (CI builds it once and runs the stack check
on it). Needs rustup with nightly + `rust-src` and `bpf-linker`, as `cargo xtask build-kited` did.

## Wi-Fi auto direct (WIFI_DIRECT_SSIDS)

Not part of the `ebpf:` section: concordd's watcher (the pass that reads `GET /ebpf` every 2 s
while the helper rules are up) switches the core's mode with `PATCH /configs {"mode":"direct"}`
while Android's default network (`default_network` in `GET /ebpf`) is a Wi-Fi whose SSID is in
settings.ini `WIFI_DIRECT_SSIDS`, and puts the previous mode back when it leaves. The data plane is
not touched: in `direct` mode the core still receives what the programs steer to it and dials it
directly, and the CN direct tables keep sending mainland destinations direct, which matches
`direct`. State and the reason a name could not be read are in `run/wifi_direct.json`, shown as
`wifiDirect` by the panel's status API. Names are separated by spaces; a name with spaces in it
goes between single quotes (`Home 'My Cafe 5G' 家里`; a quote opens a name only at the start of a
word and closes it only before a space or the end, so `Bob's` needs none). The Wi-Fi name is read
without the module's state lock (`cmd wifi status` / `dumpsys wifi` can take seconds); the lock
is taken only to switch the mode.


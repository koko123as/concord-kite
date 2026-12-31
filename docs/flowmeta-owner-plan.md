# FlowMeta: process owner by socket cookie, source MAC (round 19, plan only)

Status: behaviour list and design; F2–F5 (and F5's by-pid path) are implemented and tested in
`native/core-ebpf/selfbypass/src/process_info_cache.rs` (P1–P10, generic over the owner record,
not wired yet). The core patch (step 1) and the ext wiring (step 2) are **not implemented**: the
ext crate and concord core only build in the prepared core source (`cargo xtask build-core
--prepare`), which round 19 c1 did not set up locally. Every line below is checked against sing-box
e04d310 and concord 7305c41 (`tools/core.lock`) unless marked inferred.

## What exists already (confirmed)

- `core_ebpf_tc::tc_conn::TcRouteMeta { process_socket_cookie, source_mac }` is computed by
  `tcp_route_meta` (C6, tc_connection.go:58-65): cookie `None` for 0, MAC only on the shared path
  with `SourceMACValid != 0`.
- `ext/src/tc_conn.rs::tcp_flow_meta` drops both: concord's `FlowMeta { network, inbound, src, dst,
  dscp }` (crates/common/src/meta.rs:167-175) has no place for them.
- The process tracker owner runs (`StartState::process_tracker`, `SharedTracker`,
  `selfbypass/src/process_tracker.rs:372 lookup_owner(cookie) -> ProcessSocketOwner`).
- concord resolves the owner itself: `tunnel/src/route.rs:253-267 lookup_process` keys
  `owner_cache` / `platform.find_owner` on the flow's `FlowKey` (src, dst tuple). Concord rules
  have no source-MAC item (no `mac` in crates/rules/src, confirmed by grep).

## Behaviour list (upstream sing-box e04d310 unless named; one unit test each when ported)

| # | Behaviour | Upstream |
|---|---|---|
| F1 | TCP: `ProcessInfo = lookupProcessInfo(assignment.SocketCookie)` before routing | protocol/ebpf/tc_connection.go:59 |
| F2 | cookie 0 → no owner, no tracker call | tc_connection.go:145-147 |
| F3 | no tracker running → no owner | tc_connection.go:148-151 |
| F4 | tracker lookup error → no owner (trace log only), flow still routed | tc_connection.go:152-156 |
| F5 | owner (pid, uid) resolved to path/package via `FindProcessInfoByPID`, cached by (pid, uid): 256 entries, 1s lifetime, 200ms for a failed resolve; a path error still returns the partial owner (trace log) | tc_connection.go:157-168; process_info_cache.go:17-21, :53, :119 |
| F6 | TCP: source MAC set only on the shared path with `SourceMACValid != 0`, copied (6 bytes) | tc_connection.go:60-64 (already C6 in TcRouteMeta) |
| F7 | UDP: the client state keeps the session's socket cookie and source MAC; a shared assignment with a valid MAC must match the stored MAC to reuse the state, else it is replaced | udp_client_state.go:306-307, :329-330, :355-356 |
| F8 | UDP: the routed packet connection carries `sourceMACAddress()` and `lookupProcessInfo(processSocketCookie())` | inbound_connection.go:185-186; udp_client_state.go:502-512 |
| F9 | a pre-set `ProcessInfo` stops the router's own tuple lookup | route/process_cache.go:47 |
| F10 | source MAC is matched by `source_mac_address` rules | route/rule/rule_default.go:288-289, rule_item_source_mac_address.go:17 |

## Design (decision proposed for review, per NetProxy-first rule: NetProxy does not route by
process cookie, so the reference is sing-box; inferred)

1. Core patch (new `0006-flow-owner.patch`, smallest surface): add to concord
   `InboundInfo` (8 literal constructions, vs 33 non-test `FlowMeta {` literals) two fields
   `owner: Option<Arc<ProcessInfo>>` and `source_mac: Option<[u8; 6]>`, both `None` in
   `InboundInfo::new`. `tunnel/src/route.rs::lookup_process` takes `flow.meta.inbound.owner`
   when set and skips `owner_cache` / `find_owner` (F9). Keep 0005's Cargo.lock section untouched
   (no new dependency).
2. ext: `tcp_flow_meta` fills `inbound.owner` from a new `ProcessInfoCache` (port of
   process_info_cache.go, F5) over `SharedTracker::lookup_owner` (F1–F4), and `inbound.source_mac`
   from `TcRouteMeta::source_mac` (F6). UDP (F7–F8) follows once the B1d UDP path (b1b-a,
   `ext/src/tc_udp.rs`) is merged — do not touch it before.
3. F10 has no concord consumer: source MAC is carried for the connections view only; a
   source-MAC rule item is out of scope (registered, not ported).
4. `ProcessInfo { uid, name, path }` from the owner: uid = owner.UserID, path from
   `/proc/<pid>/exe` (F5; Android package name via uid is the PackageManager part of
   `FindProcessInfoByPID`, inferred to map to concord's existing Android uid→package lookup in
   crates/platform/src/owner/linux.rs — to be checked).

## Tests to add when implemented

F1–F5 in a new `ext/src/process_owner.rs` with a fake tracker; F6 is C6; F7–F8 in the UDP client
state tests after B1d; F9 as a core-patch unit test in crates/tunnel (route.rs) run by the core
job.

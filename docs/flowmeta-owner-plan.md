# FlowMeta: process owner by socket cookie (round 19; source MAC deferred)

Status: behaviour list and design; F2–F5 (and F5's by-pid path) are implemented and tested in
`native/core-ebpf/selfbypass/src/process_info_cache.rs` (P1–P10, generic over the owner record,
not wired yet) and the core patch 0006 (design 1, F9) is in `native/core-patches`; the TCP ext wiring
(design 3) is in `ext/src/process_owner.rs`; UDP: F7 is the ported client state (udp-nat `client_state.rs`
`bind_tc_assignment` / `replace_tc_assignment`, tests `c2_shared_path_hit_needs_equal_mac`, `c6_replace_writes_cookie_mac_and_whole_binding`,
`shared_path_tracks_the_source_mac`) and F8 is `ext/src/tc_udp.rs::session_owner` (round 21, test `f8_*`): the ext crate and concord core only build in the prepared
core source (`cargo xtask build-core --prepare`), so both are verified by the CI core job. Every line below is checked against sing-box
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

## Design (settled by review/round7 §168, 2026-12-31; NetProxy does not route by process cookie, so the reference is sing-box)

1. Core patch `native/core-patches/0006-inbound-owner.patch` (**done**, round 19 c2): concord
   `InboundInfo` gets one field `owner: Option<Arc<ProcessInfo>>`, `None` in `InboundInfo::new`.
   There are 3 `InboundInfo` literals (crates/common/src/meta.rs:147 `new`,
   crates/common/src/serve.rs:70, crates/inbound/src/ctx.rs:237; confirmed against 7305c41), not 8.
   The landing point is `FlowState::new` (crates/tunnel/src/flow.rs:134-141), following concord's
   own precedent there for `InboundKind::Inner`: `process = owner.or_else(<the Inner core owner>)`,
   `process_looked_up = inner || owner.is_some()`. `tunnel/src/route.rs` is **not** patched:
   `lookup_process` already returns at once on `process_looked_up` (route.rs:254), and
   `FindProcessMode::Off` (route.rs:313) only sets the flag, so the preset owner is kept there too
   — the same as sing-box keeping a pre-set `metadata.ProcessInfo` (route/process_cache.go:47, F9).
   None of the four files is in 0001–0005; no new dependency, so 0005's Cargo.lock section is
   unchanged. F9 tests: `crates/tunnel/src/flow.rs` tests (`f9_*`, three), run by the core job.
2. `source_mac` is **not** added for now (decision, §168.4): concord rules have no source-MAC item
   (F10 not ported) and the connections view does not show one, so the field would have no
   consumer. Registered as a gap; when a consumer appears, add it to 0006 (same files).
3. ext (**done**, round 19 c2, `ext/src/process_owner.rs` + `tc_conn.rs`, F1–F5 tests): `tcp_flow_meta` fills `inbound.owner` through
   `selfbypass::process_info_cache` (F5, done P1–P10) over `SharedTracker::lookup_owner` (F1–F4).
   `load_or_resolve` blocks (Mutex + Condvar + readlink), so it runs in `spawn_blocking` or an
   already blocking context. The `android` flag of `find_process_info_by_pid` is a run-time
   argument (Go's `C.IsAndroid` is compile-time): pass `true` on the phone, with a unit test.
   UDP (F8, round 21): `TcUdpDeps::new_session` sets the session's `inbound.owner` from the client
   state's socket cookie through the same `FlowOwners` (one cache for TCP and UDP).
4. Owner → `ProcessInfo` (decision; reference concord crates/platform/src/owner/linux.rs:141-155
   and sing-box searcher_linux.go:131-155): `uid = Some(owner.user_id)`; `path` = the filtered
   `/proc/<pid>/exe` (empty when filtered or unreadable); `name` = the basename of `path` (the
   same rule as concord's own lookup, linux.rs:147-150). concord has **no** Android uid→package
   lookup (linux.rs gives only uid, exe path and its basename); sing-box fills the package name
   through its package manager (`completeProcessInfo`), ported in round 21 as
   `process_info_cache::complete_process_info` (P11–P12, user name and package names on the owner
   record) but not read into `ProcessInfo`: concord has no field or rule for them (no consumer). Known difference (inferred, not a regression): an Android app flow gets empty
   name/path from the eBPF owner (upstream filters `app_process` too, then names the package),
   while concord's own lookup would say `app_process64`; neither matches a PROCESS-NAME rule on
   the app's package.
5. F10 (source-MAC rule item) is out of scope (registered, not ported).

## Tests to add when implemented

F1–F4 and the owner→`ProcessInfo` mapping in a new `ext/src/process_owner.rs` with a fake
tracker; F5 is P1–P10; F6 is C6 (carried only once a consumer exists); F7–F8 in the UDP client
state tests after B1d; F9 is the `f9_*` tests of 0006 (crates/tunnel/src/flow.rs), run by the core
job.

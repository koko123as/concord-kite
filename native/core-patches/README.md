# Patches to the concord core

The module's core is upstream [concord-net/concord](https://github.com/concord-net/concord) (GPL-3.0-or-later)
at the commit pinned in `tools/core.lock`, with the `*.patch` files here applied in name order and
built by `cargo xtask build-core` (static `aarch64-unknown-linux-musl`, no Go: the optional
Tailscale library is not built). The patches stay as small as possible; everything the module adds
lives in this repository (`native/core-ebpf` is copied into the checkout as `kite/core-ebpf`).

The core also embeds a CA bundle (`assets/ca-certificates.crt`, read by `crates/engine/src/trust.rs`): the
checkout has an empty placeholder that upstream's release workflow fills with curl's bundle; `build-core` puts
the bundle `tools/core.lock` pins (`ca-bundle=`, `ca-bundle-sha256=`) there after the patches and refuses a
core that embeds fewer than 100 certificates. On the phone concordd also points the core at Android's CA
store with `SSL_CERT_DIR` (a musl core does not know it).

Each patch starts with a one-line description, then `git diff` output against the pinned commit.

## Changing or adding a patch

    cargo xtask build-core --prepare          # target/core-src = pinned commit + patches
    cd target/core-src                        # edit, build, test there
    git diff -- <files of one patch> > ../../native/core-patches/NNNN-topic.patch
    # (new files: `git add -N FILE` first; put the description line back on top)

## Moving to a newer upstream commit

Change `commit=` (and `version=`, and `files/bin/concord.tag` to match) in `tools/core.lock`, then
`cargo xtask build-core --prepare`. A patch that no longer applies stops it with the patch's name,
the commit and `git apply`'s reason: rebase that patch on the new commit as above.
`Cargo.lock` hunks are regenerated with `cargo metadata` in the prepared tree.

## The patches

The generic extension-point set (B2): the patches add extension points with no eBPF semantics of
their own; everything eBPF stays in `native/core-ebpf`. Patches may span several crates; no file is
shared between two of them. What the core installs comes from `native/core-ebpf/ext`
(`concord-core-ebpf-ext`, copied in as `kite/core-ebpf/ext`): `pub fn extensions() ->
concord_common::ext::Extensions`. It depends on `concord-common` by path `../../../crates/common`, so it
is excluded from the `native/core-ebpf` workspace and only built inside the prepared core; the rest of
`native/core-ebpf` (and concordd, which uses core-ebpf-config by path) stays independent of the core. Today it is a
stub that registers nothing; the listener factory, socket hook, `tools ebpf` and exit hook come from
the B1 crates when they are wired in (their types: `concord_common::ext`). Built with
`CORE_FEATURES=ebpf` and `CORE_EBPF_TC_OBJ_DIR` (CI builds the ebpf-progs objects core-ebpf-tc embeds,
since `kite/core-ebpf` is copied without `ebpf-progs/`).

Settled S0 decisions (Q1–Q12 "follow NetProxy", `docs/ebpf-config.md` §13) that shape the patches:

- Route pre-match yields an empty prefix on concord rules (the outbound mode acts like NetProxy's
  leading `clash_mode: Direct` rule, a barrier), so the engine hooks expose no mode, no rule snapshot
  and no rule-status / mode-change events; no new rule target is added.
- Diagnostics follow NetProxy: concordd runs `concord tools ebpf status --json` and serves the result
  through its own API. The controller's `GET /ebpf` diagnostics hook is optional (kept as `0004`);
  if kept it only displays `EBPFRuntimeDiagnostics`.

| patch | upstream files | extension point |
| --- | --- | --- |
| `0001-ext-registry.patch` | `crates/common`: new `ext.rs` (+ `serde_json` dependency) | `install(Extensions)` once per process; `ListenerFactory` / `ListenerSpec` / `ParseEnv`, `ExtensionListener` (initialize / start / close), `ListenerDeps` (`FlowHandler`, `ListenerDns`, `EngineHooks`, routing mark), `EngineHooks` / `EngineEvent` / `RuleProviderView` / `RuleView`, `SocketHook` (`created` / `released`, and `before_connect` / `redial_after` with no-op defaults) / `SocketRole`, `DiagnosticsHook`, `ToolCommand`, `on_exit` |
| `0002-listener-factory-engine-hooks.patch` | `crates/config/src/listener/{mod,parse}.rs` (`ListenerKind::Extension`, `parse_listener` asks the factory before `unsupport proxy type`, `from_general_with` / `read_with` carry `ParseEnv`), `crates/config/src/profile.rs` (fake-ip ranges, rule-provider names), `crates/engine/src/ext.rs` (new: `Hooks`, event bus, `ExtensionListeners`), `inbounds.rs`, `engine/listeners.rs` (`ListenerSet::hand_over` reconciles them, `stop` closes them first), `engine/reconcile.rs`, `engine.rs` (`Arc::new_cyclic`, `reset_network` → network change), `engine/install.rs` (`Reloaded` after `settle`), `engine/update.rs` (`ModeChanged`), `engine/views.rs` (`RuleStatusChanged`), `resources/rule_providers.rs` (`RuleProviderUpdated`), `crates/rules/src/ruleset/mod.rs` (`RuleSet::destination_ranges`) | listener factory, engine hooks, listener-level `dns-hijack` (tun's `DnsMatcher` + `tunnel.live_dns()`) |
| `0003-socket-hook.patch` | `crates/net/src/sockets.rs` (`Sockets::route`: every outbound / UDP / listener / ICMP / foreign socket, released when routing it fails; `listen_tcp` keeps its registration through `route_kept`), `crates/common/src/outbound.rs` (`SocketFactory::listen_tcp` returns `(TcpListener, ext::Registered)`), `crates/proxy/src/easytier/{underlay,sockets,host}.rs` (EasyTier's `Listener` holds it) and their tests, `crates/inbound/src/{bind,listeners,socks_udp}.rs`, `crates/platform/src/{tproxy_udp,listen}.rs`, `crates/engine/src/dns_server.rs`, `crates/tun/src/redirect/{listener,runtime}.rs`, `crates/controller/src/lib.rs` | socket registration; listening sockets keep their `Registered` beside them (`Port`, `DedicatedRelay`, `DnsServer`, `AutoRedirect`, the controller's serve loop, EasyTier's node `Listener`) and report it released when they close; outbound TCP: `Sockets::open_tcp` calls `before_connect` once the socket is routed, `connect_tcp` / `connect_endpoint` redial while `redial_after` asks, `CONNECT_RETRIES` (3) times then once more (sing-box `common/dialer/ebpf_self_bypass_linux.go::dialWithSelfBypassRetry`) |
| `0004-controller-diagnostics.patch` | `crates/controller/src/routes.rs` | optional `GET /<route>` (decision 2026-12-30: diagnostics go through `concord tools ebpf status`): 200 with the hook's snapshot, 404 only when the hook has none, 500 `{"message"}` with the reason when the snapshot's blocking task panicked or was cancelled (r13) |
| `0005-desktop-tools-install.patch` | `Cargo.toml` (`exclude` += `kite`), `Cargo.lock`, `bins/desktop/{Cargo.toml,src/main.rs,src/extensions.rs,src/standalone.rs}` | install from feature `ebpf` (`kite/core-ebpf/ext`); `concord tools <name> …` (before `run`, refused when setuid like `run` / `-t`); exit hooks after `standalone::run` shut down |
| `0006-inbound-owner.patch` | `crates/common/src/meta.rs` (`InboundInfo.owner: Option<Arc<ProcessInfo>>`, `None` in `new`), `crates/common/src/serve.rs`, `crates/inbound/src/ctx.rs` (the two other `InboundInfo` literals), `crates/tunnel/src/flow.rs` (`FlowState::new` presets `process` from it and sets `process_looked_up`, as for `Inner`; tests) | a listener that knows a flow's process (the eBPF data plane, by socket cookie) hands it over; `route::lookup_process` is untouched and returns at once (sing-box `route/process_cache.go:47`) |

`docs/engine-hooks.rs` is `ext.rs` of `0001` verbatim (decided 2026-12-30: the socket hook takes its
shape from `0001`; code that needs core types lives in `native/core-ebpf/ext`). Where it differs from
the S0 draft: the raw listener is the
`serde_json::Map` the config crate already holds (no `RawListener` trait); flows go to concord's own
`FlowHandler` instead of a new `InboundSink` / `PacketConn`; extension listeners are reconciled by the
engine's `ListenerSet`, not inside `concord_inbound::Listeners::reconcile_with` (they bind no core
socket); the mode type is upstream's `TunnelMode` mapped to `ext::Mode`; `RuleView` has no children /
params; socket roles are `Outbound / Listener / TransparentReply / Icmp` (the draft's `Dns` was removed
2026-12-30: sing-box dials DNS upstreams with its ordinary dialer and sing-ebpf `SocketRegistry` has no
roles, so DNS upstream and NTP sockets are `Outbound`).

TODO:
- `cargo test -p concord-common -p concord-config -p concord-engine` of the prepared tree (the build
  itself is checked by `release.yml`).
- `Cargo.lock` hunk of `0005` was resolved against today's `native/core-ebpf`; regenerate it with the
  B1 crate (`cargo metadata` in the prepared tree).
- Flows of an extension listener carry `InboundKind` of the extension's choosing (no `ebpf` kind
  upstream; `IN-TYPE` matching shows what it picks, e.g. `TProxy`).
- `register_socket` returns `Registered` (decided 2026-12-30): a listening socket reports `released` when
  it closes (its holder drops the guard; the release can come a little before the descriptor is closed
  by a serving task that is still winding down). Other sockets that close normally are not reported
  (`TransparentReply` calls `Registered::forget`; `Sockets::route` drops the token once routed);
  `Sockets::listen_tcp` (EasyTier's direct / manual-connect listeners) keeps its `Registered` too
  (decided 2026-12-30, plan A of docs/next-gaps/02); the extension's record for them must die with the
  socket (e.g. a `BPF_MAP_TYPE_SK_STORAGE` entry). DNS upstream sockets come through
  `Sockets::route` as `Outbound`, as upstream's do; the controller listener is registered
  after tokio binds it.
- `EngineHooks::need_find_process` under `find-process-mode: strict` is
  `RouteProgram::demands().process` of the runtime in force (decided 2026-12-30, gap 3 of
  docs/next-gaps/02; sing-box `route/router.go::NeedFindProcess`): process conditions inside
  logical rules, sub-rules and the rule sets the rules use (their current contents) count. A rule
  disabled at run time still counts (more lookups, none missed). Its engine-level tests (classical
  rule set with `PROCESS-NAME` → true, `AND` with `PROCESS-NAME` → true, only `DOMAIN-SUFFIX` → false,
  rule set updated without process lines → false) need the engine's test harness
  (`crate::engine::tests::running`, private to `engine`), so they wait for the core unit-test job.
- Tests touched by removing `SocketRole::Dns` (principle 2: upstream has no such role): the second
  `created` of `native/core-ebpf/selfbypass/src/tests.rs::hook_roundtrip` passed `Dns` and now passes
  `Outbound` (same assertion: the hook ignores the role); no core test used `Dns`. No test was deleted.
- Outbound port reservation (decided 2026-12-30, docs/next-gaps/01: NetProxy's bundled reF1nd
  sing-box runs it under local `socket_assign`): the hook binds the source port in `before_connect`
  (`native/core-ebpf/selfbypass/src/outbound_port.rs`, from sing-box
  `common/dialer/ebpf_outbound_port_linux.go`) and asks for a redial on `EADDRNOTAVAIL`. concord's
  `SockOpts` has no bind address, `IP_BIND_ADDRESS_NO_PORT` or netns, so upstream's three exclusions
  never apply; only TCP is offered. As upstream, a TFO connection whose first write fails with
  `EADDRNOTAVAIL` is not redialed (the handshake is deferred past `connect_endpoint`).
- In a full apply the extension listener starts before the new config's rule providers are in force;
  it gets `Reloaded` once they are and `RuleProviderUpdated` after each load.
- `RuleProviderView::destination_cidrs` reads `ipcidr` sets and the bare ranges of mixed lists only;
  `IP-CIDR` lines compiled inside a `classical` provider are not extracted.

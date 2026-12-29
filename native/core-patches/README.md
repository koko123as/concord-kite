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

| patch | what it changes upstream |
| --- | --- |
| `0001-controller-ebpf-hooks.patch` | `crates/controller`: a new `kite` module with two hooks the binary sets; `GET /ebpf` answers with the first (404 without it), a successful `PUT` / `PATCH /configs` calls the second. |
| `0002-desktop-ebpf.patch` | workspace `exclude` gets `kite`; `bins/desktop` gets feature `ebpf` (optional `kite/core-ebpf` on Linux / Android only, `concord-config`) and the new module `kite_ebpf.rs`: `concord run` starts the data plane after the core started with the `ebpf:` section of the `-c` profile when there is one (a profile the core refuses, falling back to the built-in default, leaves the working `config.yaml` of an earlier run in place, whose section must not take over), re-reads the section from the working `config.yaml` the core just saved (else `-c`) after SIGHUP and controller reloads (`Handle::reload`), takes the section for the core's current mode every time (`Config::for_core_mode`: with `direct-cn-modes` set, `direct-cn` is off in a mode not listed, so concordd's strict CN mode stops sending CN direct after `PATCH /configs` switches to `global`), stops it before the core shuts down, serves `Handle::status()` as `GET /ebpf`, and on the crate's `netchange` event (Android's default network changed) calls `Engine::reset_network` (connections closed, DNS cache and resolver connections dropped, as upstream does for an interface change); `Cargo.lock` gains the crate's packages. Built with `CORE_FEATURES=ebpf` and `CORE_EBPF_BPF_OBJ` (CI builds the eBPF object, since `kite/core-ebpf` is copied without `ebpf/`). |

## Planned (S0 contract, built in B2)

The eBPF inbound becomes a concord listener (`type: ebpf`, see `docs/ebpf-config.md`); the top-level
`ebpf:` section and `Handle::reload` go away. The patches then only add generic extension points
(draft: `docs/engine-hooks.rs`), with no eBPF semantics of their own; everything eBPF stays in
`native/core-ebpf`. Patches may span several crates.

| patch | crates | extension point |
| --- | --- | --- |
| `0001-controller-ebpf-hooks.patch` (reworked) | `controller` | diagnostics hook: `GET /ebpf` served by the registered hook, 404 without it (transport pending, Q4) |
| `0002-…` (replaces today's 0002) | `common`, `config`, `engine`, `inbound`, `bins/desktop` | listener factory (`type` registered by an extension), engine hooks (mode, rules and rule-provider views, events after reload / mode change / `PATCH /rules/disable` / provider update, network change after `Engine::reset_network`, `need_find_process`, `routing_mark`), listener-level `dns-hijack` (tun's `DnsMatcher` + `DnsHijack` reused), install from `bins/desktop` |
| `0003-…` | `common`, `net`, `dns`, `inbound`, `platform`, `engine`, `controller`, `tun` | socket registration hook: every socket the core creates is registered after creation and released on close or on a failed dial |
| `0004-…` | `bins/desktop` | `concord tools <name> …` subcommands (before the `run` branch); exit hook before `standalone::run` returns |

## B2 status (`next/`, not applied yet)

`next/*.patch` is the generic extension-point set that replaces today's `0001` / `0002`. `cargo xtask
build-core` only reads `*.patch` directly in this directory, so `next/` changes no build until it is
moved up (and `0001-controller-ebpf-hooks.patch` / `0002-desktop-ebpf.patch` deleted). What the core
installs comes from `native/core-ebpf/ext` (`concord-core-ebpf-ext`, copied in as `kite/core-ebpf/ext`):
`pub fn extensions() -> concord_common::ext::Extensions`. It depends on `concord-common` by path
`../../../crates/common`, so it is excluded from the `native/core-ebpf` workspace and only built inside the
prepared core; the rest of `native/core-ebpf` (and concordd, which uses it by path) stays independent of the
core. Today it is a stub that registers nothing; the listener factory, socket hook, `tools ebpf` and exit
hook come from the B1 crates when they are wired in (their types: `concord_common::ext`). All five apply cleanly, in order and
each on its own, to the pinned commit (`git apply --check`); no file is shared between two of them.

| patch | upstream files | extension point |
| --- | --- | --- |
| `next/0001-ext-registry.patch` | `crates/common`: new `ext.rs` (+ `serde_json` dependency) | `install(Extensions)` once per process; `ListenerFactory` / `ListenerSpec` / `ParseEnv`, `ExtensionListener` (initialize / start / close), `ListenerDeps` (`FlowHandler`, `ListenerDns`, `EngineHooks`, routing mark), `EngineHooks` / `EngineEvent` / `RuleProviderView` / `RuleView`, `SocketHook` / `SocketRole`, `DiagnosticsHook`, `ToolCommand`, `on_exit` |
| `next/0002-listener-factory-engine-hooks.patch` | `crates/config/src/listener/{mod,parse}.rs` (`ListenerKind::Extension`, `parse_listener` asks the factory before `unsupport proxy type`, `from_general_with` / `read_with` carry `ParseEnv`), `crates/config/src/profile.rs` (fake-ip ranges, rule-provider names), `crates/engine/src/ext.rs` (new: `Hooks`, event bus, `ExtensionListeners`), `inbounds.rs`, `engine/listeners.rs` (`ListenerSet::hand_over` reconciles them, `stop` closes them first), `engine/reconcile.rs`, `engine.rs` (`Arc::new_cyclic`, `reset_network` → network change), `engine/install.rs` (`Reloaded` after `settle`), `engine/update.rs` (`ModeChanged`), `engine/views.rs` (`RuleStatusChanged`), `resources/rule_providers.rs` (`RuleProviderUpdated`), `crates/rules/src/ruleset/mod.rs` (`RuleSet::destination_ranges`) | listener factory, engine hooks, listener-level `dns-hijack` (tun's `DnsMatcher` + `tunnel.live_dns()`) |
| `next/0003-socket-hook.patch` | `crates/net/src/sockets.rs` (`Sockets::route`: every outbound / UDP / listener / ICMP / foreign socket, released when routing it fails), `crates/inbound/src/bind.rs`, `crates/platform/src/{tproxy_udp,listen}.rs`, `crates/engine/src/dns_server.rs`, `crates/tun/src/redirect/listener.rs`, `crates/controller/src/lib.rs` | socket registration |
| `next/0004-controller-diagnostics.patch` | `crates/controller/src/routes.rs` | optional `GET /<route>` (decision 2026-12-30: diagnostics go through `concord tools ebpf status`) |
| `next/0005-desktop-tools-install.patch` | `Cargo.toml` (`exclude` += `kite`), `Cargo.lock`, `bins/desktop/{Cargo.toml,src/main.rs,src/extensions.rs,src/standalone.rs}` | install from feature `ebpf` (`kite/core-ebpf/ext`); `concord tools <name> …` (before `run`, refused when setuid like `run` / `-t`); exit hooks after `standalone::run` shut down |

Deviations from the draft `docs/engine-hooks.rs` (judgment calls, to confirm): the raw listener is the
`serde_json::Map` the config crate already holds (no `RawListener` trait); flows go to concord's own
`FlowHandler` instead of a new `InboundSink` / `PacketConn`; extension listeners are reconciled by the
engine's `ListenerSet`, not inside `concord_inbound::Listeners::reconcile_with` (they bind no core
socket); the mode type is upstream's `TunnelMode` mapped to `ext::Mode`; `RuleView` has no children /
params; socket roles are `Outbound / Dns / Listener / TransparentReply / Icmp`.

TODO before moving `next/` up:
- `cargo check -p concord-desktop` of the pinned commit + `next/` has not been run to the end yet
  (memory kills); it must pass, plus `cargo test -p concord-common -p concord-config -p concord-engine`.
- `Cargo.lock` hunk of `0005` was resolved against today's `native/core-ebpf`; regenerate it with the
  B1 crate (`cargo metadata` in the prepared tree).
- Flows of an extension listener carry `InboundKind` of the extension's choosing (no `ebpf` kind
  upstream; `IN-TYPE` matching shows what it picks, e.g. `TProxy`).
- A socket that closes normally is not reported to `SocketHook::released`; the extension's record must
  die with the socket (e.g. a `BPF_MAP_TYPE_SK_STORAGE` entry). DNS upstream sockets come through
  `Sockets::route` as `Outbound` (no separate `Dns` role yet); the controller listener is registered
  after tokio binds it.
- In a full apply the extension listener starts before the new config's rule providers are in force;
  it gets `Reloaded` once they are and `RuleProviderUpdated` after each load.
- `RuleProviderView::destination_cidrs` reads `ipcidr` sets and the bare ranges of mixed lists only;
  `IP-CIDR` lines compiled inside a `classical` provider are not extracted.
- Update `release.yml` (`CORE_FEATURES=ebpf`, cache key) and `docs/engine-hooks.rs` when `next/` moves up.

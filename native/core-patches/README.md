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

## Planned (S0 contract, final 2026-12-30; built in B2)

The eBPF inbound becomes a concord listener (`type: ebpf`, see `docs/ebpf-config.md`); the top-level
`ebpf:` section and `Handle::reload` go away. The patches then only add generic extension points
(draft: `docs/engine-hooks.rs`), with no eBPF semantics of their own; everything eBPF stays in
`native/core-ebpf`. Patches may span several crates. Open questions Q1–Q12 are settled ("follow
NetProxy", see `docs/ebpf-config.md` §13); what that means for the patches:

- Route pre-match yields an empty prefix on concord rules (the outbound mode acts like NetProxy's
  leading `clash_mode: Direct` rule, a barrier), so the engine hooks expose no mode, no rule snapshot
  and no rule-status / mode-change events; no new rule target is added.
- Diagnostics follow NetProxy: concordd runs `concord tools ebpf status --json` and serves the result
  through its own API. The controller's `GET /ebpf` diagnostics hook is optional (B2 may drop it);
  if kept it only displays `EBPFRuntimeDiagnostics`.

| patch | crates | extension point |
| --- | --- | --- |
| `0001-controller-ebpf-hooks.patch` (reworked, optional) | `controller` | diagnostics hook: `GET /ebpf` served by the registered hook, 404 without it. Optional since Q4 (concordd uses the `tools ebpf status` subcommand); the reload hook of today's 0001 goes away with `Handle::reload` |
| `0002-…` (replaces today's 0002) | `common`, `config`, `engine`, `inbound`, `bins/desktop` | listener factory (`type` registered by an extension), engine hooks (rule-provider views, events after reload / provider update, network change after `Engine::reset_network`, `need_find_process`, `routing_mark`), listener-level `dns-hijack` (tun's `DnsMatcher` + `DnsHijack` reused), install from `bins/desktop` |
| `0003-…` | `common`, `net`, `dns`, `inbound`, `platform`, `engine`, `controller`, `tun` | socket registration hook: every socket the core creates is registered after creation and released on close or on a failed dial |
| `0004-…` | `bins/desktop` | `concord tools <name> …` subcommands (before the `run` branch; `tools ebpf status --json` is concordd's diagnostics source); exit hook before `standalone::run` returns |

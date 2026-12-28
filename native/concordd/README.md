# concordd (resident daemon of Concord TProxy)

One process (r8-fix30) for what used to be three shell parts:

- **panel**: static files from `run/ui` and the panel API (`/cgi-bin/api?a=...`) on
  `127.0.0.1:WEB_PORT`, answered natively with the contract of the r8-fix29 CGI (token / Host /
  Origin checks, status codes, JSON shapes, messages; `tests/api.sh` holds the recorded answers).
  Reads never start a process; changes that need the module's scripts (concord.sh
  apply / start / stop / rollback, ebpf.sh) run them under the state lock.
- **core supervision** (was `watchdog.sh`): `concordd ctl core-start [GIDRUN]` / `core-stop` from
  concord.sh; the core is the daemon's child and a thread blocks in `wait()`; a core that outlives
  a daemon restart is adopted through its pidfd.
- **auto update** (was `updater.sh`): due times from `profiles/*/meta` and `run/geo.stamp`, one
  timerfd on CLOCK_BOOTTIME plus an eventfd the API pokes after a change.

kited stays the eBPF data plane; `ebpf.sh` keeps supervising it and reading its JSON events.

Settings keys, defaults and validation come from `files/scripts/settings.def`, embedded at build
time. `concordd settings ini | migrate FILE | list NAME | default KEY | schema` (was
`settings.sh`, `src/settings.rs`): the default settings.ini, the installer's migration of an
installed one, the reserved ranges ebpf.sh reads.

- **profile generation** (was `gen.sh` + `gen.mjs` on QuickJS + js-yaml): `concordd gen OUT`
  (`src/gen.rs`, YAML in `src/yaml.rs`, JSON in `src/json.rs`); concord.sh calls it.
- **module / core updates** (was `upgrade.sh`): `concordd update check|module|core [CHANNEL]`
  (`src/update.rs`); downloads through `bin/curl` (`src/fetch.rs`, the old vcurl rules), sha256 in
  `src/sha256.rs`. The panel API calls it in-process; the terminal runs `bin/concordd update` (no script).
- **Geo databases** (was `geo.sh`): `concordd geo update [force]` (`src/geo.rs`), downloads through
  `src/fetch.rs` with sha256 checks; `a=geo_update` and the updater call it in-process.
- **proxy-group icons** (was `fetchicon.sh`): `fetch::icon`, called in-process by `a=groupicon`.
- **profiles / subscriptions** (was `profiles.sh`): `concordd profile ...` (`src/profile.rs`); the
  panel API and the updater call it in-process. Downloads run in a worker without root
  (`concordd profile-worker`: uid 9999, the core's gid 3005 so the TProxy rules skip it; gid 9999
  for the try through the core), at most 20 MB, curl's time limits and `CONCORDD_LIMIT_DOWNLOAD`.

Dependencies (locked in Cargo.lock): `libc` (already used by kited) for kill / setsid / pidfd_open /
timerfd / eventfd / poll / localtime_r / setresuid, and `saphyr-parser` (YAML events; pulls
`arraydeque` and `thiserror`) for the profile generator. No HTTP or async crates; JSON is our own
small module. Device paths come from `src/paths.rs` (`Layout`).

Build: `cargo build --release --target aarch64-unknown-linux-musl` (CI: `.github/workflows/release.yml`).
Tests: `cargo test`, `tests/api.sh`, `tests/daemon.sh` (CONCORDD=path to the binary).

Usage: `concordd serve | start | guard | web start|stop|restart|status | ctl core-start [GIDRUN] | ctl core-stop | ctl replan | ctl ping | gen OUT | gen check FILE | gen json FILE | update ... | geo update [force] | settings ... | profile ... | version`.
Env for tests: `CONCORD_DIR`, `CONCORD_PKG_LIST`, `CONCORD_MODULE_PROP`, `CONCORD_DIAG_FILE`,
`CONCORD_NO_SUPERVISE=1`, `CONCORDD_UPDATE_GRACE` (seconds, default 60), `PROFILE_NO_DROP=1` and
`CONCORD_JS_TMP` (profile worker without the privilege drop, scratch elsewhere than /dev).

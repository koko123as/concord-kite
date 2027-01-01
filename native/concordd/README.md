# concordd (resident daemon of Concord TProxy)

One process (r8-fix30) for what used to be three shell parts:

- **panel**: static files from `run/ui` and the panel API (`/cgi-bin/api?a=...`) on
  `127.0.0.1:WEB_PORT`, answered natively with the contract of the r8-fix29 CGI (token / Host /
  Origin checks, status codes, JSON shapes, messages; `tests/api.rs` holds the recorded answers).
  Reads never start a process; changes run `concordd service apply / start / stop / rollback`
  (and `concordd service rules`) as a child process under the state lock, with a time limit for its process group.
- **service** (was `concord.sh`): `concordd service start|stop|restart|status|apply|reload|
  rollback|revisions|token|panel|diag|web|action` (`src/service.rs`), same output and service.log
  lines (`tests/service.rs` golden from the old script).
- **its own lifecycle** (was `web.sh`): `concordd web start|stop|restart|status` (`src/web.rs`):
  `serve` runs in its own session with oom_score_adj -1000; nothing restarts it after a crash.
- **core supervision** (was `watchdog.sh`): `concordd ctl core-start [GIDRUN]` / `core-stop` from
  `concordd service`; the core is the daemon's child and a thread blocks in `wait()`; a core that outlives
  a daemon restart is adopted through its pidfd.
- **auto update** (was `updater.sh`): due times from `profiles/*/meta` and `run/geo.stamp`, one
  timerfd on CLOCK_BOOTTIME plus an eventfd the API pokes after a change.

- **eBPF data plane**: it runs inside the concord core (no kited process). `concordd ebpf
  status|diag` (`src/ebpf.rs`) read it from the core's `GET /ebpf` (external controller, core-ebpf's
  `Status`); its helper netfilter rules (was `ebpf-rules.sh`, `src/rules.rs`, unchanged) are
  `concordd service rules up|down` (internal: service start / stop, the supervisor, the panel; `up`
  waits for the core's data plane), and `serve` follows `GET /ebpf` while they are up
  (`src/watch.rs`): FAIL_MODE=closed guard, last_error, feature fallbacks. `concordd apps uids`
  (`src/apps.rs`, per-app selection). Same helper-rule calls as the old scripts
  (`tests/dataplane.rs` golden, re-recorded without the kited calls).

- **module manager entries** (were the bodies of `customize.sh`, `service.sh`, `uninstall.sh`):
  `concordd install MODPATH [BOOTMODE]` (the installer step; every message one line on stdout,
  customize.sh hands each to `ui_print`), `concordd boot` (late_start: waits for
  `sys.boot_completed`, then `web start` / `service start` per `WEB_AUTO_START` / `AUTO_START`,
  caller "service.sh boot"), `concordd uninstall` (stop, then remove the data directory)
  (`src/module.rs`; `tests/entries.sh` golden from the old entry scripts).

Settings keys, defaults and validation come from `files/scripts/settings.def`, embedded at build
time. `concordd settings ini | migrate FILE | list NAME | default KEY | schema` (was
`settings.sh`, `src/settings.rs`): the default settings.ini, the installer's migration of an
installed one, the reserved ranges (`concordd ebpf` uses the embedded copy).

- **profile generation** (was `gen.sh` + `gen.mjs` on QuickJS + js-yaml): `concordd gen OUT`
  (`src/gen.rs`, YAML in `src/yaml.rs`, JSON in `src/json.rs`); `concordd service` calls it.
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
Tests: `cargo test` runs the unit tests and the integration tests in `tests/*.rs` (settings, lock,
static checks, gen, profile, geo, service, api, daemon, dataplane, panel_e2e, core_listener (the packed
real core, Q-G; `CONCORD_CORE=path` names another); `CONCORDD=path` tests
another build of the binary, `UPDATE_GOLDEN=1` rewrites a golden file). Their doubles are Rust, in
`tests/common/`: the phone's programs are the multi-call `concord-stub` (`tests/common/stub.rs`, a
test-only `[[bin]]` picked by argv[0], calls recorded in `$STUB_DIR/calls`), the network peers run
in the test process (`doubles.rs`, `http.rs`). The four module manager entries stay a shell test:
`sh ../../tests/entries.sh` (dash, mksh, busybox sh).

Usage: `concordd install MODPATH [BOOTMODE] | boot | uninstall | serve | web start|stop|restart|status | service start|stop|restart|status|apply|reload|rollback TS|revisions|token|panel|diag|action | ctl core-start [GIDRUN] | ctl core-stop | ctl replan | ctl ping | ebpf status|diag | apps uids | gen OUT | gen check FILE | gen json FILE | update ... | geo update [force] | settings ... | profile ... | version`.
Env for tests: `CONCORD_DIR`, `CONCORD_PKG_LIST`, `CONCORD_MODULE_PROP`, `CONCORD_DIAG_FILE`,
`CONCORD_NO_SUPERVISE=1`, `CONCORDD_UPDATE_GRACE` (seconds, default 60), `PROFILE_NO_DROP=1` and
`CONCORD_JS_TMP` (profile worker without the privilege drop, scratch elsewhere than /dev),
`CONCORD_USER_DIR` / `CONCORD_MODULES_DIR` / `CONCORD_KITED_PIN_DIR` (data plane paths),
`CONCORDD_EBPF_CMD` / `CONCORDD_SERVICE_CMD` (stubs for the data plane's `up` / `down` / `status`
children and `concordd service`), `CONCORD_EBPF_WAIT` (seconds `rules up` waits for the core's data
plane, default 15), `CONCORD_EBPF_POLL_MS` (the daemon's `GET /ebpf` interval, default 2000).
`CONCORDD_BOOT_POLL_MS` / `CONCORDD_BOOT_DELAY_MS` (`concordd boot`'s 2 s poll and 10 s delay).

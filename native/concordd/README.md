# concordd (resident daemon of Concord TProxy)

One process (r8-fix30) for what used to be three shell parts:

- **panel**: static files from `run/ui` and the panel API (`/cgi-bin/api?a=...`) on
  `127.0.0.1:WEB_PORT`, answered natively with the contract of the r8-fix29 CGI (token / Host /
  Origin checks, status codes, JSON shapes, messages; `tests/api.sh` holds the recorded answers).
  Reads never start a process; changes that need the module's scripts (profiles.sh, concord.sh
  apply / start / stop / rollback, geo.sh, upgrade.sh, ebpf.sh) run them under the state lock.
- **core supervision** (was `watchdog.sh`): `concordd ctl core-start [GIDRUN]` / `core-stop` from
  concord.sh; the core is the daemon's child and a thread blocks in `wait()`; a core that outlives
  a daemon restart is adopted through its pidfd.
- **auto update** (was `updater.sh`): due times from `profiles/*/meta` and `run/geo.stamp`, one
  timerfd on CLOCK_BOOTTIME plus an eventfd the API pokes after a change.

kited stays the eBPF data plane; `ebpf.sh` keeps supervising it and reading its JSON events.

Settings keys, defaults and validation come from `files/scripts/settings.def`, embedded at build
time.

Dependencies: std and `libc` (already used by kited) for kill / setsid / pidfd_open / timerfd /
eventfd / poll / localtime_r. No HTTP, JSON or async crates: the API is small and its JSON is
written by hand to match the old CGI byte for byte where it matters.

Build: `cargo build --release --target aarch64-unknown-linux-musl` (CI: `.github/workflows/release.yml`).
Tests: `cargo test`, `tests/api.sh`, `tests/daemon.sh` (CONCORDD=path to the binary).

Usage: `concordd serve | start | stop | status | ctl core-start [GIDRUN] | ctl core-stop | ctl replan | ctl ping | version`.
Env for tests: `CONCORD_DIR`, `CONCORD_PKG_LIST`, `CONCORD_MODULE_PROP`, `CONCORD_DIAG_FILE`,
`CONCORD_NO_SUPERVISE=1`, `CONCORDD_UPDATE_GRACE` (seconds, default 60).

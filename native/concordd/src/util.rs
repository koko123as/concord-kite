//! Small helpers shared by the API, the supervisor and the updater: paths, JSON strings, the
//! redaction the shell scripts used, pid files, the state lock, logging and running scripts.
use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use crate::paths::Layout as Paths;

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// File contents as text (lossy), None when unreadable.
pub fn read_text(p: &Path) -> Option<String> {
    fs::read(p).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// Like `$(cat file)`: contents without the trailing newlines, "" when missing.
pub fn cat(p: &Path) -> String {
    let mut s = read_text(p).unwrap_or_default();
    while s.ends_with('\n') {
        s.pop();
    }
    s
}

pub fn nonempty(p: &Path) -> bool {
    fs::metadata(p).map(|m| m.is_file() && m.len() > 0).unwrap_or(false)
}

pub fn mtime(p: &Path) -> Option<u64> {
    fs::metadata(p).ok()?.modified().ok()?.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs())
}

/// Write through a temporary file and rename, with the given mode.
pub fn write_atomic(p: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let tmp = p.with_extension("tmp.concordd");
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(&tmp, p)
}

/// JSON string literal, the way lib.sh json_str wrote it: backslash, quote and tab escaped,
/// newlines as \n, carriage returns and other control characters dropped.
pub fn json_str(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '"' => o.push_str("\\\""),
            '\t' => o.push_str("\\t"),
            '\n' => o.push_str("\\n"),
            c if c.is_control() => {}
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// Token and subscription addresses out of text before it is shown (lib.sh redact): the token
/// becomes <token>, every http(s) address that is not 127.0.0.1 / localhost becomes <url>.
pub fn redact(text: &str, token: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (i, line) in text.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let l = if token.is_empty() { line.to_string() } else { line.replace(token, "<token>") };
        let mut rest = l.as_str();
        loop {
            let pos = [rest.find("http://"), rest.find("https://")].into_iter().flatten().min();
            let Some(p) = pos else {
                out.push_str(rest);
                break;
            };
            out.push_str(&rest[..p]);
            let u = &rest[p..];
            let end = u.find(|c: char| c == ' ' || c == '"' || c == '\'' || c == '<' || c == '>').unwrap_or(u.len());
            let url = &u[..end];
            let after = url.split_once("://").map(|x| x.1).unwrap_or("");
            let local = ["127.0.0.1", "localhost"]
                .iter()
                .any(|h| after.strip_prefix(h).map(|r| r.starts_with(':') || r.starts_with('/')).unwrap_or(false));
            out.push_str(if local { url } else { "<url>" });
            rest = &u[end..];
        }
    }
    out
}

/// The last `n` lines of text (like `tail -n`), keeping a trailing newline out of the count.
pub fn tail_lines(text: &str, n: usize) -> String {
    let t = text.strip_suffix('\n').unwrap_or(text);
    if t.is_empty() {
        return String::new();
    }
    let lines: Vec<&str> = t.split('\n').collect();
    let start = lines.len().saturating_sub(n);
    lines[start..].join("\n")
}

/// pid from a pid file when that process is alive and its command line contains `needle`
/// (lib.sh alive). Only for processes of older installs that are not this module's binaries
/// (r8 busybox httpd / shell updater / watchdog, r9's guard); concordd and the core are checked
/// by their executable ([`core_alive`], [`daemon_alive`]).
pub fn alive(pidfile: &Path, needle: &str) -> Option<u32> {
    let s = read_text(pidfile)?;
    let pid: u32 = s.lines().next()?.trim().parse().ok()?;
    let cmd = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let needle = needle.as_bytes();
    cmd.windows(needle.len()).any(|w| w == needle).then_some(pid)
}

// ------------------------------------------------------------------ pid files (BUG-3)
// Decision: a pid file names our process only when /proc/<pid>/exe is exactly the binary we start
// (a " (deleted)" target after an upgrade still counts), the pid is not this process, the process
// is not a zombie, and the boot the file was written in is this boot (`<pidfile>.boot` holds
// /proc/sys/kernel/random/boot_id); `concordd boot` drops pid files and api.lock left from an
// earlier boot. NetProxy reference: service/control.go:381-406 (processMatches: readlink exe ==
// executable, cmdline argv0 when readlink fails, own pid excluded), host/service_process_unix.go
// (Z / X are not alive), host/config_transaction.go:344/:364 (boot id recorded and compared).
// Reason: "cmdline contains concord" also matched `concordd boot|serve|web`, service.sh, so a pid
// reused after a reboot was adopted as the core (no start at boot) or killed by `service stop`.

/// this boot's id ("" when the kernel has none)
pub fn boot_id() -> String {
    read_text(Path::new("/proc/sys/kernel/random/boot_id")).map(|s| s.trim().to_string()).unwrap_or_default()
}

/// `<pidfile>.boot`: the boot a pid file was written in
pub fn boot_stamp(pidfile: &Path) -> PathBuf {
    let mut s = pidfile.as_os_str().to_owned();
    s.push(".boot");
    PathBuf::from(s)
}

/// Write a pid file (`PID\n`, the format every reader takes) and its boot stamp.
pub fn write_pid(pidfile: &Path, pid: u32) -> std::io::Result<()> {
    let b = boot_id();
    let stamp = boot_stamp(pidfile);
    if b.is_empty() {
        let _ = fs::remove_file(&stamp);
    } else {
        let _ = fs::write(&stamp, format!("{b}\n"));
    }
    fs::write(pidfile, format!("{pid}\n"))
}

/// NetProxy executableMatches (service/control.go:396-406): the same path once " (deleted)" is
/// dropped; a target that is a symlink also matches what it resolves to
pub fn exe_matches(candidate: &str, target: &Path) -> bool {
    let c = candidate.strip_suffix(" (deleted)").unwrap_or(candidate);
    if c.is_empty() || target.as_os_str().is_empty() {
        return false;
    }
    let c = Path::new(c);
    c == target || fs::canonicalize(target).is_ok_and(|t| t == c)
}

/// Whether `pid` is a live process (not this one, not a zombie) running one of `exes`
/// (NetProxy processMatches, service/control.go:381-394).
pub fn pid_matches(pid: u32, exes: &[&Path]) -> bool {
    if pid == 0 || pid == std::process::id() {
        return false;
    }
    let dir = format!("/proc/{pid}");
    let Some(stat) = read_text(Path::new(&format!("{dir}/stat"))) else { return false };
    let state = stat.rfind(')').and_then(|i| stat[i + 1..].trim_start().chars().next());
    if matches!(state, Some('Z' | 'X') | None) {
        return false;
    }
    let cand = match fs::read_link(format!("{dir}/exe")) {
        Ok(t) => t.to_string_lossy().into_owned(),
        Err(_) => {
            let cmd = fs::read(format!("{dir}/cmdline")).unwrap_or_default();
            String::from_utf8_lossy(cmd.split(|b| *b == 0).next().unwrap_or(&[])).into_owned()
        }
    };
    exes.iter().any(|e| exe_matches(&cand, e))
}

/// pid from a pid file when it was written in this boot and names a live process running one
/// of `exes`.
pub fn alive_exe(pidfile: &Path, exes: &[&Path]) -> Option<u32> {
    let s = read_text(pidfile)?;
    let pid: u32 = s.lines().next()?.trim().parse().ok()?;
    if let Some(b) = read_text(&boot_stamp(pidfile)) {
        let now = boot_id();
        if !now.is_empty() && b.trim() != now {
            return None;
        }
    }
    pid_matches(pid, exes).then_some(pid)
}

/// The running core (run/concord.pid): bin/concord, or bin/gidrun in the instant between its
/// exec and the core's (service.rs start: gidrun execs bin/concord).
pub fn core_alive(p: &Paths) -> Option<u32> {
    alive_exe(&p.run.join("concord.pid"), &[p.bin("concord").as_path(), p.bin("gidrun").as_path()])
}

/// The running daemon (run/concordd.pid): the concordd binary `web start` runs (self_exe).
pub fn daemon_alive(p: &Paths) -> Option<u32> {
    alive_exe(&p.run.join("concordd.pid"), &[self_exe(p).as_path()])
}

/// `concordd boot`: pid files and the state lock of an earlier boot are dropped before anything
/// starts (a reused pid must not be taken for ours). A pid file stamped with this boot stays.
pub fn clean_stale_run(p: &Paths) {
    let now = boot_id();
    for n in ["concord.pid", "concordd.pid"] {
        let f = p.run.join(n);
        let stamp = boot_stamp(&f);
        let this_boot = !now.is_empty() && read_text(&stamp).is_some_and(|b| b.trim() == now);
        if !this_boot {
            let _ = fs::remove_file(&f);
            let _ = fs::remove_file(&stamp);
        }
    }
    // run/api.lock (StateLock / `service` take_lock): its holder is a concordd process; one whose
    // pid is no concordd any more is left from before the reboot
    let lock = p.run.join("api.lock");
    let holder = cat(&lock.join("pid")).trim().parse::<u32>().unwrap_or(0);
    if lock.exists() && !pid_matches(holder, &[self_exe(p).as_path()]) {
        let _ = fs::remove_dir_all(&lock);
    }
    // R1 (r12): a core killed during a profile change blocks its start until the device reboots;
    // the marker of an earlier boot goes
    let cf = p.run.join(CLEANUP_FAILED_FILE);
    if !cleanup_blocks(read_text(&cf).as_deref(), &now) {
        let _ = fs::remove_file(&cf);
    }
}

// ------------------------------------------------------------------ forced kill in a transaction (R1)
// Decision (r12 R1): a core that had to be killed (SIGKILL after the stop timeout) while an apply,
// a rollback or a reload changed its profile is not started again, neither by the transaction's
// runtime recovery (api.rs RuntimeFix::Forced) nor by a later `service start`, until the device
// has rebooted: run/cleanup_failed holds the boot it happened in.
// NetProxy dfa0788: config_transaction.go:332-335 markCleanupFailed (phase cleanup_failed + boot
// id), :341-349 rollbackConfigApply (ErrForcedTermination: the files restored, runtime recovery
// paused, config.unsafe_recovery), :363-368 restoreConfigApply (cleanup_failed in the same boot,
// or with no boot id to compare: ErrForcedTermination), lifecycle.go:114-120 startService
// (recoverConfigApply first, :118, so a start in that boot fails too), lifecycle.go:100-103 (restart:
// a failed stop starts nothing).
// Reason: the killed core's inbounds, eBPF programs and routes may still be in place; a new core
// started beside them takes the same ports and hooks (NetProxy ErrForcedTermination 「无法确认入站及路由
// 清理，请重启设备后重试」). A forced stop outside a profile change (`service stop`) blocks nothing, as in
// NetProxy (markCleanupFailed only with a transaction, lifecycle.go:89-91).

/// run/cleanup_failed: the boot id of a forced kill during a profile change (R1)
pub const CLEANUP_FAILED_FILE: &str = "cleanup_failed";

/// R1: whether the marker (its content, None when absent) still blocks a start in boot `now`:
/// the same boot, or no boot id on either side to tell (NetProxy restoreConfigApply :363-368)
pub fn cleanup_blocks(marker: Option<&str>, now: &str) -> bool {
    match marker {
        None => false,
        Some(b) => {
            let b = b.trim();
            b.is_empty() || now.is_empty() || b == now
        }
    }
}

/// R1 (r12): the core had to be killed while a profile change ran: run/apply.phase =
/// cleanup_failed (the API's runtime recovery starts nothing, api.rs RuntimeFix::Forced) and
/// run/cleanup_failed = this boot's id (`service start` is refused until the device reboots).
/// Written by `service apply` (service.rs Svc::mark_cleanup_failed) and by the API's recovery
/// start that had to kill the core (api.rs RuntimeFix::Start, M1). NetProxy
/// config_transaction.go:332-335 markCleanupFailed (BootID + phase cleanup_failed)
pub fn mark_cleanup_failed(p: &Paths) {
    let _ = fs::write(p.run.join(crate::service::APPLY_PHASE_FILE), "cleanup_failed\n");
    let _ = fs::write(p.run.join(CLEANUP_FAILED_FILE), format!("{}\n", boot_id()));
}

/// R1: `service start` is refused (run/cleanup_failed of this boot)
pub fn start_blocked(p: &Paths) -> bool {
    cleanup_blocks(read_text(&p.run.join(CLEANUP_FAILED_FILE)).as_deref(), &boot_id())
}

/// A socket of /proc/net/<files> bound to local port `port` in state `st` (the local-address
/// column only; "0A" = TCP LISTEN, "07" = UDP bound).
fn port_state(files: &[&str], port: u64, st: &str) -> bool {
    let hex = format!(":{:04X}", port);
    files.iter().any(|f| {
        fs::read_to_string(f)
            .map(|t| {
                t.lines().skip(1).any(|l| {
                    let c: Vec<&str> = l.split_whitespace().collect();
                    c.len() > 3 && c[1].to_ascii_uppercase().ends_with(&hex) && c[3] == st
                })
            })
            .unwrap_or(false)
    })
}

/// A TCP socket listens on local port `port`.
pub fn port_listening(port: u64) -> bool {
    port_state(&["/proc/net/tcp", "/proc/net/tcp6"], port, "0A")
}

/// A UDP socket is bound to local port `port`.
pub fn udp_bound(port: u64) -> bool {
    port_state(&["/proc/net/udp", "/proc/net/udp6"], port, "07")
}

/// This program for a child process: the installed bin/concordd when there is one (a module
/// upgrade replaces the file while the daemon runs; /proc/self/exe would then name the deleted
/// old copy), else the running binary (tests run it from the build directory).
pub fn self_exe(p: &Paths) -> PathBuf {
    let b = p.bin("concordd");
    if b.is_file() {
        b
    } else {
        std::env::current_exe().unwrap_or_else(|_| "concordd".into())
    }
}

pub fn pid_alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

/// The panel token (first line of the token file), "" when there is none.
pub fn token(p: &Paths) -> String {
    read_text(&p.token).and_then(|s| s.lines().next().map(|l| l.trim_end_matches('\r').to_string())).unwrap_or_default()
}

/// Local time as "YYYY-MM-DD HH:MM:SS" (TZ comes from the launching script, like kited's log).
pub fn local_time() -> String {
    let t = now_secs() as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&t, &mut tm) };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

static LOG_LOCK: Mutex<()> = Mutex::new(());

/// One line in run/service.log, "[time] who: message" like the scripts write.
pub fn log(p: &Paths, who: &str, msg: &str) {
    let _g = LOG_LOCK.lock();
    let line = format!("[{}] {who}: {msg}\n", local_time());
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&p.svc) {
        let _ = f.write_all(line.as_bytes());
    }
    eprint!("{line}");
}

/// Keep a log small without breaking writers that hold it open (lib.sh trim_log): over `max`
/// bytes, keep the last 1000 lines (rewritten in place).
pub fn trim_log(p: &Path, max: u64) {
    let Ok(m) = fs::metadata(p) else { return };
    if m.len() <= max {
        return;
    }
    if let Some(t) = read_text(p) {
        let kept = tail_lines(&t, 1000) + "\n";
        if let Ok(mut f) = fs::OpenOptions::new().write(true).truncate(true).open(p) {
            let _ = f.write_all(kept.as_bytes());
        }
    }
}

// ------------------------------------------------------------------ state lock
/// The module's state lock (run/api.lock, the directory the old lib.sh take_lock used). Inside
/// the daemon one more mutex serializes its own threads, since the directory only names the pid.
pub struct StateLock {
    inner: Mutex<()>,
}

pub struct LockGuard<'a> {
    _g: std::sync::MutexGuard<'a, ()>,
    dir: PathBuf,
}

impl Drop for LockGuard<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl StateLock {
    pub const fn new() -> Self {
        StateLock { inner: Mutex::new(()) }
    }

    /// Wait up to `wait` (zero: try once) for the lock.
    pub fn take<'a>(&'a self, p: &Paths, wait: Duration) -> Option<LockGuard<'a>> {
        let deadline = Instant::now() + wait;
        let g = loop {
            match self.inner.try_lock() {
                Ok(g) => break g,
                Err(_) => {
                    if Instant::now() >= deadline {
                        return None;
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
        };
        let dir = p.run.join("api.lock");
        let me = std::process::id();
        loop {
            match fs::create_dir(&dir) {
                Ok(()) => {
                    // a lock whose pid could not be written names no holder: given up at once
                    // (r13 http-review #3; NetProxy host/service_lock.go:65-67 removes the lock
                    // directory when its pid file cannot be written)
                    if fs::write(dir.join("pid"), format!("{me}\n")).is_err() {
                        let _ = fs::remove_dir_all(&dir);
                        return None;
                    }
                    return Some(LockGuard { _g: g, dir });
                }
                Err(_) => {
                    if lock_left_behind(p, &dir, me) {
                        let _ = fs::remove_dir_all(&dir);
                        continue;
                    }
                    if Instant::now() >= deadline {
                        return None;
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
        }
    }
}

/// How long run/api.lock may name no holder (its pid file empty, missing or not a number) before
/// it counts as left behind: its taker writes the pid right after making the directory, so only a
/// taker that died in between (or could not write, ENOSPC) leaves it like that for longer.
const LOCK_NO_PID_STALE: Duration = Duration::from_secs(5);

/// Whether run/api.lock was left behind and may be taken over (r13 http-review #3). Before, a
/// lock without a readable pid never counted as stale, and a holder counted as alive as long as
/// any process had its pid, so a `concordd service` killed with -9 whose pid was then reused, or
/// a taker that died before writing its pid, made every change answer 409 until a reboot.
/// Now: no pid for LOCK_NO_PID_STALE (by the directory's mtime), this process's own pid (left by
/// an earlier daemon with it), or a pid that is not a live concordd: pid_matches, the check the
/// boot cleanup already made (clean_stale_run) and NetProxy's processMatches
/// (service/control.go:381-394: /proc/<pid>/exe, else cmdline, against the executable; zombies
/// do not count, host/service_process_unix.go). Every taker of this lock is a concordd: the
/// daemon, `concordd service`, the update job and the installer (run from bin/concordd; a
/// binary replaced by an upgrade still matches through its " (deleted)" name). NetProxy holds
/// its service lock with an flock the kernel drops when the holder dies
/// (processlock/lock.go:23-65, host/service_lock.go:36-43); the directory lock stays here for
/// the scripts and CLI that know it, with the holder checked instead.
fn lock_left_behind(p: &Paths, dir: &Path, me: u32) -> bool {
    match cat(&dir.join("pid")).trim().parse::<u32>() {
        Ok(h) => h == me || !pid_matches(h, &concordd_exes(p).iter().map(PathBuf::as_path).collect::<Vec<_>>()),
        Err(_) => fs::metadata(dir)
            .and_then(|m| m.modified())
            .map(|t| t.elapsed().is_ok_and(|age| age >= LOCK_NO_PID_STALE))
            // gone already: nothing to remove, the next create_dir tells
            .unwrap_or(true),
    }
}

/// The concordd binaries a state lock holder may run: the installed one (self_exe) and this one
fn concordd_exes(p: &Paths) -> Vec<PathBuf> {
    let mut v = vec![self_exe(p)];
    if let Ok(me) = std::env::current_exe() {
        if !v.contains(&me) {
            v.push(me);
        }
    }
    v
}

pub static STATE_LOCK: StateLock = StateLock::new();

/// The state lock a terminal command needs: none when CONCORD_LOCKED names the live holder of
/// run/api.lock (its parent holds it), else taken here (wait: up to 120 s; else: once).
pub fn cli_lock(p: &Paths, wait: bool) -> Result<Option<LockGuard<'static>>, ()> {
    if let Ok(h) = std::env::var("CONCORD_LOCKED") {
        let holder = cat(&p.run.join("api.lock").join("pid"));
        if !h.is_empty() && holder.trim() == h.trim() && pid_alive(h.trim().parse().unwrap_or(0)) {
            return Ok(None);
        }
    }
    let d = if wait { Duration::from_secs(120) } else { Duration::ZERO };
    STATE_LOCK.take(p, d).map(Some).ok_or(())
}

// ------------------------------------------------------------------ scripts
pub struct Out {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
    /// the deadline passed and the whole process group was killed
    pub timed_out: bool,
}

/// Time limits of the scripts the daemon runs, by kind of work. A script still running at its
/// limit is killed with its whole process group (kill -9), so a hung `nc`, `curl`, `kited` or
/// core can never keep the state lock or a panel request forever. Tests shorten a limit with
/// CONCORDD_LIMIT_<NAME>=SECONDS.
#[derive(Clone, Copy, Debug)]
pub enum Limit {
    /// service diag (every probe has its own 5-15 s cap)
    Diag,
    /// the update check (update.rs: module and core read in parallel)
    Check,
    /// one download: subscription, geo databases, module / core upgrade
    Download,
    /// `profile update-all` (one download per profile, one after the other)
    UpdateAll,
    /// service apply / rollback (regenerate, override script, reload). API-3: the sum of its worst
    /// steps ([`APPLY_WORST_SECS`]), not a guess
    Apply,
    /// service start / restart (waits for the core's listener)
    Start,
    /// R1-3 (r12): the runtime recovery after an apply that did not keep the new settings (a start
    /// or a re-apply on the restored files): [`APPLY_RECOVER_SECS`]
    Recover,
    /// service stop (supervisor stop, kill -9 fallback, data plane down)
    Stop,
    /// quick reads (service status, pm)
    Quick,
    /// one proxy-group icon download
    Icon,
}

impl Limit {
    fn name_secs(self) -> (&'static str, u64) {
        match self {
            // r14 A3-5: the probes' caps add up to 86 s; at 60 s a slow network (DNS hanging, every
            // probe at its cap) lost the whole report. Their sum plus a margin for the report's
            // own work.
            Limit::Diag => ("DIAG", crate::service::DIAG_PROBES_WORST_SECS + 34),
            Limit::Check => ("CHECK", 30),
            Limit::Download => ("DOWNLOAD", 180),
            Limit::UpdateAll => ("UPDATE_ALL", 300),
            Limit::Apply => ("APPLY", APPLY_WORST_SECS),
            Limit::Start => ("START", 120),
            Limit::Recover => ("RECOVER", APPLY_RECOVER_SECS),
            Limit::Stop => ("STOP", 45),
            Limit::Quick => ("QUICK", 15),
            Limit::Icon => ("ICON", 20),
        }
    }
    pub fn secs(self) -> u64 {
        let (n, d) = self.name_secs();
        std::env::var(format!("CONCORDD_LIMIT_{n}"))
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .filter(|&v| v > 0)
            .unwrap_or(d)
    }
    pub fn dur(self) -> Duration {
        Duration::from_secs(self.secs())
    }
}

/// API-3: the steps of `service apply` in its worst case, each at its own cap (NetProxy gives every
/// lifecycle step its own timeout, host/lifecycle.go:23-24 serviceReadyTimeout 30 s /
/// serviceStopTimeout 10 s, and the rollback its own budget, config_transaction.go:339):
/// generation, the hot reload (PUT /configs, API_MAX_TIME 60 s), the put-back of the running
/// profile (another PUT) and the stop of a core whose listeners still fail (STOP_TIMEOUT 10 s + 1 s),
/// and a margin. The restart path (PUT with no answer, stop 11 s + 1 s + start with its 30 s
/// ready wait) is shorter. Was 90 s, less than two PUTs.
pub const APPLY_GEN_SECS: u64 = 15;
pub const APPLY_PUT_SECS: u64 = 60;
pub const APPLY_STOP_SECS: u64 = 11;
pub const APPLY_READY_SECS: u64 = 30;
pub const APPLY_WORST_SECS: u64 = APPLY_GEN_SECS + 2 * APPLY_PUT_SECS + APPLY_STOP_SECS + 4;

/// R1-3 (r12): the whole runtime recovery after a failed apply (the rollback stage) has one budget:
/// two ready waits, two stop timeouts and 10 s, NetProxy dfa0788 host/config_transaction.go:339
/// rollbackConfigApply `2*serviceReadyTimeout+2*serviceStopTimeout+10*time.Second` (lifecycle.go
/// :23-24: 30 s / 10 s) = 90 s. Was a second open-ended `service start` (START 120 s) or a whole
/// second apply (APPLY). A recovery that runs out of it is killed and reported; nothing starts
/// the core after it (R1-1).
pub const APPLY_RECOVER_SECS: u64 = 2 * APPLY_READY_SECS + 2 * (APPLY_STOP_SECS - 1) + 10;

/// API-3: the end of the time limit a script runs under (unix ms), set by the daemon on every
/// script it starts; a step inside the script takes at most what is left of it
pub const DEADLINE_ENV: &str = "CONCORDD_DEADLINE_MS";

fn now_ms() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0)
}

/// What is left of this process's deadline (DEADLINE_ENV); None without one (run by hand)
pub fn deadline_left() -> Option<Duration> {
    let end: u128 = std::env::var(DEADLINE_ENV).ok()?.trim().parse().ok()?;
    Some(Duration::from_millis(end.saturating_sub(now_ms()).min(u64::MAX as u128) as u64))
}

/// API-3: the time a step may take: its own cap, at most what is left of the deadline less
/// `reserve` (what must still run after it), and never under 1 s
pub fn step_cap(want: Duration, left: Option<Duration>, reserve: Duration) -> Duration {
    match left {
        Some(l) => want.min(l.saturating_sub(reserve)).max(Duration::from_secs(1)),
        None => want,
    }
}

thread_local! {
    /// Who this thread runs scripts for (CONCORD_CALLER of the scripts it starts: "api:<action>",
    /// "watchdog", "updater:<job>"); the scripts log it with every state change.
    static CALLER: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

/// Name the trigger of the scripts this thread runs from now on.
pub fn set_caller(who: &str) {
    CALLER.with(|c| *c.borrow_mut() = who.to_string());
}

fn caller() -> String {
    CALLER.with(|c| c.borrow().clone())
}

/// Run `concordd service args` (this binary; the start / stop / apply / diag work that keeps its
/// own time limit and process group) like a script. Tests put a stub in its place with
/// CONCORDD_SERVICE_CMD (a program that gets the same arguments).
pub fn run_service<S: AsRef<OsStr>>(p: &Paths, args: &[S], locked: bool, limit: Limit) -> Out {
    let c = match std::env::var_os("CONCORDD_SERVICE_CMD") {
        Some(stub) => Command::new(stub),
        None => {
            let mut c = Command::new(self_exe(p));
            c.arg("service");
            c
        }
    };
    let mut c = c;
    c.args(args).env("CONCORD_DIR", &p.dir);
    run_child(p, "service", c, args, None, locked, limit)
}

fn run_child<S: AsRef<OsStr>>(
    p: &Paths,
    what: &str,
    mut c: Command,
    args: &[S],
    stdin: Option<&[u8]>,
    locked: bool,
    limit: Limit,
) -> Out {
    c.env("DIR", &p.dir);
    for k in ["HTTP_X_TOKEN", "HTTP_COOKIE", "QUERY_STRING", "CONTENT_LENGTH", "CONTENT_TYPE", "REQUEST_METHOD"] {
        c.env_remove(k);
    }
    // always set: the daemon itself may have inherited a CONCORD_CALLER from the shell that
    // started it, which must not be passed on as the trigger of its own work
    let who = caller();
    c.env("CONCORD_CALLER", if who.is_empty() { "concordd".to_string() } else { format!("concordd {who}") });
    if locked {
        c.env("CONCORD_LOCKED", std::process::id().to_string());
    } else {
        c.env_remove("CONCORD_LOCKED");
    }
    // API-3: the script learns its own deadline (what it starts itself inherits it); always this
    // run's, never one the daemon may have inherited from the script that started it
    c.env(DEADLINE_ENV, (now_ms() + limit.dur().as_millis()).to_string());
    let o = run_limited(c, stdin, limit.dur());
    if o.timed_out {
        log(p, "concordd", &format!("{what} {} timed out after {} s, killed", arg_line(args), limit.secs()));
    }
    o
}

fn arg_line<S: AsRef<OsStr>>(args: &[S]) -> String {
    let v: Vec<String> = args.iter().map(|a| a.as_ref().to_string_lossy().into_owned()).collect();
    v.join(" ")
}

/// Run a command in its own process group with a deadline. Output is collected by reader
/// threads; once the child has exited (or was killed) the readers get one more second, so a
/// background process that kept the pipes open (a daemon a script started) cannot hold the
/// caller either. At the deadline the whole group gets SIGKILL.
pub fn run_limited(mut c: Command, stdin: Option<&[u8]>, limit: Duration) -> Out {
    use std::os::unix::process::CommandExt;
    use std::sync::{mpsc, Arc};
    c.process_group(0);
    c.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = match c.spawn() {
        Ok(ch) => ch,
        Err(e) => {
            return Out {
                code: 127,
                stdout: String::new(),
                stderr: format!("cannot run {:?}: {e}", c.get_program()),
                timed_out: false,
            }
        }
    };
    let pgid = child.id() as i32;
    if let Some(data) = stdin {
        if let Some(mut si) = child.stdin.take() {
            let d = data.to_vec();
            std::thread::spawn(move || {
                let _ = si.write_all(&d);
            });
        }
    }
    let so = Arc::new(Mutex::new(Vec::new()));
    let se = Arc::new(Mutex::new(Vec::new()));
    let (done_tx, done_rx) = mpsc::channel::<()>();
    fn reader<R: Read + Send + 'static>(r: Option<R>, buf: Arc<Mutex<Vec<u8>>>, done: mpsc::Sender<()>) {
        std::thread::spawn(move || {
            if let Some(mut r) = r {
                let mut b = [0u8; 8192];
                loop {
                    match r.read(&mut b) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if let Ok(mut v) = buf.lock() {
                                // a runaway script cannot fill the daemon's memory
                                if v.len() < 4 << 20 {
                                    v.extend_from_slice(&b[..n]);
                                }
                            }
                        }
                    }
                }
            }
            let _ = done.send(());
        });
    }
    reader(child.stdout.take(), so.clone(), done_tx.clone());
    reader(child.stderr.take(), se.clone(), done_tx);
    let deadline = Instant::now() + limit;
    let mut timed_out = false;
    let code = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s.code().unwrap_or(1),
            Ok(None) => {}
            Err(_) => break 1,
        }
        if Instant::now() >= deadline {
            timed_out = true;
            unsafe { libc::kill(-pgid, libc::SIGKILL) };
            let _ = child.kill();
            let _ = child.wait();
            break 124;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    // both readers at EOF, or one more second for output still in flight
    let grace = Instant::now() + Duration::from_secs(1);
    for _ in 0..2 {
        if done_rx.recv_timeout(grace.saturating_duration_since(Instant::now())).is_err() {
            break;
        }
    }
    let take = |b: &Arc<Mutex<Vec<u8>>>| {
        String::from_utf8_lossy(&b.lock().map(|v| v.clone()).unwrap_or_default()).into_owned()
    };
    Out { code, stdout: take(&so), stderr: take(&se), timed_out }
}

/// First line of `key=value` meta files (profiles/<id>/meta, override/options), "" when absent.
pub fn kv_get(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|l| l.split_once('=').filter(|(k, _)| *k == key).map(|(_, v)| v.to_string()))
}

/// Set `key=value` in a meta file (lib.sh meta_set).
pub fn meta_set(path: &Path, key: &str, val: &str) {
    let text = read_text(path).unwrap_or_default();
    let mut done = false;
    let mut out = String::new();
    for l in text.lines() {
        if l.split_once('=').map(|(k, _)| k == key).unwrap_or(false) {
            out.push_str(&format!("{key}={val}\n"));
            done = true;
        } else {
            out.push_str(l);
            out.push('\n');
        }
    }
    if !done {
        out.push_str(&format!("{key}={val}\n"));
    }
    let _ = write_atomic(path, out.as_bytes(), 0o600);
}

pub fn digits(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_digit()).collect()
}

pub fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 16 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// Id of the current profile when its directory exists.
pub fn current_id(p: &Paths) -> String {
    let c = cat(&p.prof.join("current"));
    if !c.is_empty() && p.prof.join(&c).is_dir() {
        c
    } else {
        String::new()
    }
}

/// Protect a process from lmkd (oom_score_adj -1000).
pub fn protect_pid(pid: u32) {
    let _ = fs::write(format!("/proc/{pid}/oom_score_adj"), "-1000");
}

#[cfg(test)]
mod tests {
    use super::*;

    // R1 (r12): a forced kill during a profile change blocks the start in its own boot only
    // (NetProxy config_transaction.go:363-368)
    #[test]
    fn cleanup_marker_blocks_its_own_boot_only() {
        assert!(!cleanup_blocks(None, "b1"));
        assert!(cleanup_blocks(Some("b1\n"), "b1"));
        assert!(!cleanup_blocks(Some("b1\n"), "b2"));
        // no boot id to compare: blocked, as NetProxy
        assert!(cleanup_blocks(Some(""), "b1"));
        assert!(cleanup_blocks(Some("b1"), ""));
    }

    // API-3: a step takes its own cap, at most what is left less what must still run after it
    #[test]
    fn step_cap_keeps_to_the_deadline() {
        let s = Duration::from_secs;
        assert_eq!(step_cap(s(60), None, s(20)), s(60));
        assert_eq!(step_cap(s(60), Some(s(200)), s(20)), s(60));
        assert_eq!(step_cap(s(60), Some(s(50)), s(20)), s(30));
        assert_eq!(step_cap(s(60), Some(s(10)), s(20)), s(1));
    }

    // R1-3 (r12): the recovery budget is NetProxy's rollback budget (config_transaction.go:339,
    // 2×30 s + 2×10 s + 10 s), and its stop timeout is the supervisor's
    #[test]
    fn recover_limit_is_netproxys_rollback_budget() {
        assert_eq!(APPLY_RECOVER_SECS, 90);
        assert_eq!(Limit::Recover.secs(), 90);
        assert_eq!(APPLY_READY_SECS, 30);
        assert_eq!(APPLY_STOP_SECS - 1, crate::supervisor::STOP_TIMEOUT.as_secs());
    }

    // R1-3 (r12): the panel waits at least the daemon's limits (panel/src/api.ts timeoutFor)
    #[test]
    fn panel_waits_for_the_apply_and_recover_limits() {
        let ts = include_str!("../../../panel/src/api.ts");
        assert!(ts.contains(&format!("export const APPLY_LIMIT_SECS = {APPLY_WORST_SECS};")));
        assert!(ts.contains(&format!("export const RECOVER_LIMIT_SECS = {APPLY_RECOVER_SECS};")));
    }

    // API-3: the apply limit is the sum of its worst steps (two PUTs + generation + a stop), and
    // the restart path fits in it too
    #[test]
    fn apply_limit_covers_the_worst_steps() {
        assert!(Limit::Apply.secs() >= APPLY_GEN_SECS + 2 * APPLY_PUT_SECS + APPLY_STOP_SECS);
        assert!(Limit::Apply.secs() >= APPLY_GEN_SECS + APPLY_PUT_SECS + APPLY_STOP_SECS + 1 + APPLY_READY_SECS);
        assert_eq!(APPLY_STOP_SECS, crate::supervisor::STOP_TIMEOUT.as_secs() + 1);
    }

    #[test]
    fn json_escapes_like_json_str() {
        assert_eq!(json_str("a\"b\\c\td"), "\"a\\\"b\\\\c\\td\"");
        assert_eq!(json_str("l1\nl2\r\x01"), "\"l1\\nl2\"");
        assert_eq!(json_str("中文"), "\"中文\"");
        // (the cases the old tests/static.sh checked on lib.sh json_str)
        assert_eq!(json_str("a\nb"), "\"a\\nb\"");
        assert_eq!(json_str("a\tb"), "\"a\\tb\"");
        assert_eq!(json_str("plain text"), "\"plain text\"");
    }

    #[test]
    fn redact_hides_token_and_remote_urls() {
        let r = redact("tok abc url https://sub.example.com/x?k=1 ok http://127.0.0.1:9090/x", "abc");
        assert_eq!(r, "tok <token> url <url> ok http://127.0.0.1:9090/x");
        assert_eq!(redact("http://localhost/x http://localhostx.com", ""), "http://localhost/x <url>");
    }

    #[test]
    fn tail() {
        assert_eq!(tail_lines("a\nb\nc\n", 2), "b\nc");
        assert_eq!(tail_lines("", 2), "");
    }

    #[test]
    fn ids() {
        assert!(valid_id("pa1"));
        assert!(!valid_id("../x"));
        assert!(!valid_id(""));
        assert!(!valid_id("abcdefghijklmnopq"));
    }
}

#[cfg(test)]
mod pid_tests {
    // BUG-3: NetProxy service/control.go:381-406 (processMatches / executableMatches),
    // host/service_process_unix.go (Z / X), host/config_transaction.go:344/:364 (boot id)
    use super::*;

    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("concordd-bug3-{n}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn exe_matches_exact_path_only() {
        let t = Path::new("/data/adb/concord/bin/concord");
        assert!(exe_matches("/data/adb/concord/bin/concord", t));
        assert!(exe_matches("/data/adb/concord/bin/concord (deleted)", t));
        assert!(exe_matches("/data/adb/concord//bin/concord", t));
        assert!(!exe_matches("/data/adb/concord/bin/concordd", t));
        assert!(!exe_matches("/system/bin/sh", t));
        assert!(!exe_matches("concord", t));
        assert!(!exe_matches("", t));
        assert!(!exe_matches("/x", Path::new("")));
    }

    #[test]
    fn pid_file_names_only_a_live_process_of_that_binary() {
        let d = tmp("match");
        let pf = d.join("concord.pid");
        let sh = fs::canonicalize("/bin/sh").unwrap();
        let mut ch = Command::new("/bin/sh").args(["-c", "sleep 30"]).spawn().unwrap();
        let pid = ch.id();
        write_pid(&pf, pid).unwrap();
        assert_eq!(read_text(&pf).unwrap(), format!("{pid}\n"));
        assert_eq!(alive_exe(&pf, &[sh.as_path()]), Some(pid));
        // another binary (the old check took any cmdline containing the word)
        assert_eq!(alive_exe(&pf, &[Path::new("/data/adb/concord/bin/concord")]), None);
        // written in another boot
        if !boot_id().is_empty() {
            fs::write(boot_stamp(&pf), "00000000-0000-0000-0000-000000000000\n").unwrap();
            assert_eq!(alive_exe(&pf, &[sh.as_path()]), None);
            write_pid(&pf, pid).unwrap();
            assert_eq!(alive_exe(&pf, &[sh.as_path()]), Some(pid));
        }
        // a zombie is not alive
        ch.kill().unwrap();
        let t = Instant::now();
        while !read_text(Path::new(&format!("/proc/{pid}/stat"))).is_some_and(|s| s.contains(") Z"))
            && t.elapsed() < Duration::from_secs(5)
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!pid_matches(pid, &[sh.as_path()]));
        let _ = ch.wait();
        assert_eq!(alive_exe(&pf, &[sh.as_path()]), None);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn boot_drops_pid_files_and_lock_of_an_earlier_boot() {
        let d = tmp("boot");
        let p = Paths::at(d.clone(), |_, v| PathBuf::from(v));
        fs::create_dir_all(&p.run).unwrap();
        let (core, daemon, lock) = (p.run.join("concord.pid"), p.run.join("concordd.pid"), p.run.join("api.lock"));
        // left from an earlier boot: no stamp (older concordd) / another boot's stamp
        fs::write(&core, "4242\n").unwrap();
        fs::write(&daemon, "4243\n").unwrap();
        fs::write(boot_stamp(&daemon), "00000000-0000-0000-0000-000000000000\n").unwrap();
        fs::create_dir_all(&lock).unwrap();
        fs::write(lock.join("pid"), "4244\n").unwrap();
        clean_stale_run(&p);
        assert!(!core.exists() && !daemon.exists() && !boot_stamp(&daemon).exists());
        assert!(!lock.exists());
        // written in this boot: kept
        if !boot_id().is_empty() {
            write_pid(&core, 4242).unwrap();
            clean_stale_run(&p);
            assert!(core.exists());
        }
        let _ = fs::remove_dir_all(&d);
    }

    // R1 / M1 (r12): the marker that both `service apply` and the API's recovery start write
    // (NetProxy config_transaction.go:332-335 markCleanupFailed: phase cleanup_failed + boot id;
    // :363-368 the same boot is refused; :390-394 a recovery that had to kill the core marks it)
    #[test]
    fn cleanup_marker_is_phase_and_boot() {
        let d = tmp("cleanup");
        let p = Paths::at(d.clone(), |_, v| PathBuf::from(v));
        fs::create_dir_all(&p.run).unwrap();
        assert!(!start_blocked(&p));
        mark_cleanup_failed(&p);
        assert_eq!(read_text(&p.run.join(crate::service::APPLY_PHASE_FILE)).unwrap(), "cleanup_failed\n");
        assert_eq!(read_text(&p.run.join(CLEANUP_FAILED_FILE)).unwrap(), format!("{}\n", boot_id()));
        // this boot (or no boot id at all): the start is refused, and the boot clean-up keeps it
        assert!(start_blocked(&p));
        clean_stale_run(&p);
        assert!(p.run.join(CLEANUP_FAILED_FILE).exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn own_pid_never_matches() {
        let me = fs::read_link("/proc/self/exe").unwrap();
        assert!(!pid_matches(std::process::id(), &[me.as_path()]));
        let d = tmp("self");
        let pf = d.join("concordd.pid");
        write_pid(&pf, std::process::id()).unwrap();
        assert_eq!(alive_exe(&pf, &[me.as_path()]), None);
        let _ = fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod state_lock_tests {
    // r13 http-review #3: when run/api.lock counts as left behind (util.rs lock_left_behind;
    // NetProxy service/control.go:381-394 processMatches, host/service_lock.go:58-70)
    use super::*;

    fn paths(n: &str) -> Paths {
        let d = std::env::temp_dir().join(format!("concordd-r13-lock-{n}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("run")).unwrap();
        fs::create_dir_all(d.join("bin")).unwrap();
        Paths { dir: d.clone(), run: d.join("run"), ..Paths::from_env() }
    }

    fn hold(p: &Paths, pid: &str) {
        fs::create_dir_all(p.run.join("api.lock")).unwrap();
        fs::write(p.run.join("api.lock/pid"), pid).unwrap();
    }

    /// a live process running the installed concordd (a copy of sleep in its place)
    fn concordd_holder(p: &Paths) -> std::process::Child {
        let sleep = ["/bin/sleep", "/usr/bin/sleep"].into_iter().find(|s| Path::new(s).exists()).unwrap();
        fs::copy(sleep, p.bin("concordd")).unwrap();
        Command::new(p.bin("concordd")).arg("30").spawn().unwrap()
    }

    #[test]
    fn a_live_concordd_holder_keeps_it() {
        let p = paths("live");
        let l = StateLock::new();
        let mut h = concordd_holder(&p);
        // give the child its exec
        std::thread::sleep(Duration::from_millis(100));
        hold(&p, &format!("{}\n", h.id()));
        assert!(l.take(&p, Duration::ZERO).is_none());
        assert!(p.run.join("api.lock").is_dir());
        let _ = h.kill();
        let _ = h.wait();
        // the holder gone: taken over
        assert!(l.take(&p, Duration::ZERO).is_some());
        let _ = fs::remove_dir_all(&p.dir);
    }

    #[test]
    fn a_reused_pid_is_no_holder() {
        // the holder killed with -9 and its pid taken by some other program: taken over at once
        let p = paths("reused");
        let l = StateLock::new();
        let mut other = Command::new("sleep").arg("30").spawn().unwrap();
        hold(&p, &format!("{}\n", other.id()));
        let g = l.take(&p, Duration::ZERO).expect("taken over");
        assert_eq!(cat(&p.run.join("api.lock/pid")).trim(), std::process::id().to_string());
        drop(g);
        assert!(!p.run.join("api.lock").exists());
        let _ = other.kill();
        let _ = other.wait();
        let _ = fs::remove_dir_all(&p.dir);
    }

    #[test]
    fn no_pid_is_stale_after_a_few_seconds() {
        let p = paths("nopid");
        let l = StateLock::new();
        for pid in ["", "\n", "x\n"] {
            // just made (its taker about to write the pid): waited for
            hold(&p, pid);
            assert!(l.take(&p, Duration::ZERO).is_none(), "{pid:?}");
            // older than LOCK_NO_PID_STALE: left behind, taken over
            let old = SystemTime::now() - LOCK_NO_PID_STALE - Duration::from_secs(1);
            fs::File::open(p.run.join("api.lock")).unwrap().set_modified(old).unwrap();
            let g = l.take(&p, Duration::ZERO).expect("taken over");
            drop(g);
        }
        let _ = fs::remove_dir_all(&p.dir);
    }
}

#[cfg(test)]
mod limit_tests {
    use super::*;

    #[test]
    fn deadline_kills_the_whole_group() {
        let mut c = Command::new("sh");
        // a child that never ends and a grandchild holding stdout
        c.arg("-c").arg("echo started; (sleep 600) & sleep 600");
        let t = Instant::now();
        let o = run_limited(c, None, Duration::from_millis(500));
        assert!(o.timed_out);
        assert_eq!(o.code, 124);
        assert!(o.stdout.contains("started"));
        assert!(t.elapsed() < Duration::from_secs(4), "took {:?}", t.elapsed());
    }

    #[test]
    fn background_holding_the_pipe_does_not_block() {
        let mut c = Command::new("sh");
        c.arg("-c").arg("(sleep 5) & echo done");
        let t = Instant::now();
        let o = run_limited(c, None, Duration::from_secs(30));
        assert!(!o.timed_out);
        assert_eq!(o.code, 0);
        assert_eq!(o.stdout.trim(), "done");
        assert!(t.elapsed() < Duration::from_secs(3), "took {:?}", t.elapsed());
    }

    #[test]
    fn stdin_and_exit_code() {
        let mut c = Command::new("sh");
        c.arg("-c").arg("cat; exit 3");
        let o = run_limited(c, Some(b"abc"), Duration::from_secs(10));
        assert_eq!(o.code, 3);
        assert_eq!(o.stdout, "abc");
    }
}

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
/// (lib.sh alive).
pub fn alive(pidfile: &Path, needle: &str) -> Option<u32> {
    let s = read_text(pidfile)?;
    let pid: u32 = s.lines().next()?.trim().parse().ok()?;
    let cmd = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let needle = needle.as_bytes();
    cmd.windows(needle.len()).any(|w| w == needle).then_some(pid)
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
                    let _ = fs::write(dir.join("pid"), format!("{me}\n"));
                    return Some(LockGuard { _g: g, dir });
                }
                Err(_) => {
                    let holder = cat(&dir.join("pid"));
                    if let Ok(h) = holder.trim().parse::<u32>() {
                        if !pid_alive(h) || h == me {
                            // stale (holder gone), or left behind by this daemon before a restart
                            let _ = fs::remove_dir_all(&dir);
                            continue;
                        }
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
    /// service apply / rollback (regenerate, override script, reload)
    Apply,
    /// service start / restart (waits for the core's listener)
    Start,
    /// service stop (supervisor stop, kill -9 fallback, data plane down)
    Stop,
    /// `concordd service rules up / down` (up / down) and `concordd ebpf status / diag`
    Dataplane,
    /// quick reads (service status, pm)
    Quick,
    /// one proxy-group icon download
    Icon,
}

impl Limit {
    fn name_secs(self) -> (&'static str, u64) {
        match self {
            Limit::Diag => ("DIAG", 60),
            Limit::Check => ("CHECK", 30),
            Limit::Download => ("DOWNLOAD", 180),
            Limit::UpdateAll => ("UPDATE_ALL", 300),
            Limit::Apply => ("APPLY", 90),
            Limit::Start => ("START", 120),
            Limit::Stop => ("STOP", 45),
            Limit::Dataplane => ("DATAPLANE", 60),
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

/// Run the data plane's `up` / `down` (`concordd service rules up|down`: the helper rules around
/// the core's eBPF data plane) with a time limit and its own process group. Tests put a stub in its
/// place with CONCORDD_EBPF_CMD (a program that gets the same arguments).
pub fn run_ebpf<S: AsRef<OsStr>>(p: &Paths, args: &[S], locked: bool, limit: Limit) -> Out {
    let first = args.first().map(|a| a.as_ref().to_string_lossy().into_owned()).unwrap_or_default();
    let mut c = ebpf_cmd(p, &first);
    c.args(args.iter().skip(1));
    run_child(p, "ebpf", c, args, None, locked, limit)
}

/// The data plane command for `arg`: `up` / `down` are `concordd service rules up|down`, anything
/// else (status, diag) `concordd ebpf ARG`; the test stub CONCORDD_EBPF_CMD gets `arg` as it is.
/// CONCORD_DIR set.
pub fn ebpf_cmd(p: &Paths, arg: &str) -> Command {
    let mut c = match std::env::var_os("CONCORDD_EBPF_CMD") {
        Some(stub) => Command::new(stub),
        None => {
            let mut c = Command::new(self_exe(p));
            if matches!(arg, "up" | "down") {
                c.args(["service", "rules"]);
            } else {
                c.arg("ebpf");
            }
            c
        }
    };
    c.arg(arg);
    c.env("CONCORD_DIR", &p.dir);
    c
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

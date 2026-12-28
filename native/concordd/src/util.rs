//! Small helpers shared by the API, the supervisor and the updater: paths, JSON strings, the
//! redaction the shell scripts used, pid files, the state lock, logging and running scripts.
use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Where everything lives. Defaults are the device paths; tests override them through the env.
#[derive(Clone, Debug)]
pub struct Paths {
    pub dir: PathBuf,
    pub run: PathBuf,
    pub prof: PathBuf,
    pub ovr: PathBuf,
    pub token: PathBuf,
    pub svc: PathBuf,
    pub pkg_list: PathBuf,
    pub module_prop: PathBuf,
    pub diag_file: PathBuf,
}

impl Paths {
    pub fn from_env() -> Self {
        let env = |k: &str, d: &str| std::env::var_os(k).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(d));
        let dir = env("CONCORD_DIR", "/data/adb/concord");
        let run = dir.join("run");
        Paths {
            prof: dir.join("profiles"),
            ovr: dir.join("override"),
            token: dir.join("token"),
            svc: run.join("service.log"),
            pkg_list: env("CONCORD_PKG_LIST", "/data/system/packages.list"),
            module_prop: env("CONCORD_MODULE_PROP", "/data/adb/modules/concord_tproxy/module.prop"),
            diag_file: env("CONCORD_DIAG_FILE", "/sdcard/concord-diag.txt"),
            run,
            dir,
        }
    }
    pub fn script(&self, name: &str) -> PathBuf {
        self.dir.join("scripts").join(name)
    }
}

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
/// The module's state lock (run/api.lock, shared with the scripts, see lib.sh take_lock). Inside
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

// ------------------------------------------------------------------ scripts
pub struct Out {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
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

/// Run `sh SCRIPT args` with the module's env; `locked` passes the lock to the child
/// (CONCORD_LOCKED=<daemon pid>) so it does not wait for the lock the daemon holds.
pub fn run_script<S: AsRef<OsStr>>(p: &Paths, script: &str, args: &[S], stdin: Option<&[u8]>, locked: bool) -> Out {
    let mut c = Command::new("sh");
    c.arg(p.script(script)).args(args).env("DIR", &p.dir);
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
    c.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = match c.spawn() {
        Ok(ch) => ch,
        Err(e) => return Out { code: 127, stdout: String::new(), stderr: format!("cannot run {script}: {e}") },
    };
    if let Some(data) = stdin {
        if let Some(mut si) = child.stdin.take() {
            let d = data.to_vec();
            std::thread::spawn(move || {
                let _ = si.write_all(&d);
            });
        }
    }
    let mut so = Vec::new();
    let mut se = Vec::new();
    let mut out = child.stdout.take();
    let mut err = child.stderr.take();
    let t = std::thread::spawn(move || {
        if let Some(e) = err.as_mut() {
            let _ = e.read_to_end(&mut se);
        }
        se
    });
    if let Some(o) = out.as_mut() {
        let _ = o.read_to_end(&mut so);
    }
    let se = t.join().unwrap_or_default();
    let code = child.wait().map(|s| s.code().unwrap_or(1)).unwrap_or(1);
    Out { code, stdout: String::from_utf8_lossy(&so).into_owned(), stderr: String::from_utf8_lossy(&se).into_owned() }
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

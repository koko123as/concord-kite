//! The daemon's own lifecycle and the `web` command group (replaces scripts/web.sh).
//!
//!   concordd web start | stop | restart | status    (same output as web.sh had)
//!
//! Process tree after `web start` (or any daemon start: `service start`, the boot entry):
//!
//!   concordd guard   (setsid; blocks in wait(), oom_score_adj -1000)
//!     └─ concordd serve   (panel / API, core supervision, auto updates; writes run/concordd.pid)
//!
//! The guard restarts `serve` when it dies unexpectedly (killed by lmkd, a panic, a crash) with a
//! doubling delay of 1 s up to 30 s, reset after a minute of uptime (the same retry curve NetProxy's
//! netproxyd uses for its API host). A normal exit (status 0) or SIGTERM (`web stop`) ends the
//! guard too. The core outlives `serve` (it is in its own session) and the next `serve` adopts it.
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, Instant};

use crate::settings::Ini;
use crate::util::{alive, local_time, pid_alive, port_listening, protect_pid, Paths};

pub fn sock(p: &Paths) -> std::path::PathBuf {
    p.run.join("concordd.sock")
}

fn pidfile(p: &Paths) -> std::path::PathBuf {
    p.run.join("concordd.pid")
}

fn guardfile(p: &Paths) -> std::path::PathBuf {
    p.run.join("concordd.guard.pid")
}

pub fn port(p: &Paths) -> u16 {
    Ini::load(&p.settings_ini()).num("WEB_PORT", 9091) as u16
}

/// Pid of the running `serve` (the panel / supervisor process).
pub fn running(p: &Paths) -> Option<u32> {
    alive(&pidfile(p), "concordd")
}

/// One request on the control socket (`concordd ctl ...`).
pub fn ctl(p: &Paths, cmd: &str) -> Result<String, String> {
    let mut s = UnixStream::connect(sock(p)).map_err(|e| format!("concordd is not running ({e})"))?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(if cmd.starts_with("core-stop") { 20 } else { 90 })));
    writeln!(s, "{cmd}").map_err(|e| e.to_string())?;
    let mut line = String::new();
    BufReader::new(&s).read_line(&mut line).map_err(|e| e.to_string())?;
    Ok(line.trim_end().to_string())
}

/// The daemons are static musl binaries without zoneinfo: give them (and this process's own log
/// lines) the phone's current UTC offset as a POSIX TZ, read from the system `date +%z` (what
/// lib.sh tz_posix did). Only when TZ is not set already; call before any thread starts.
pub fn ensure_tz() {
    if std::env::var_os("TZ").is_some() {
        return;
    }
    let z = Command::new("date")
        .arg("+%z")
        .stderr(Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    std::env::set_var("TZ", tz_posix(&z));
}

fn tz_posix(z: &str) -> String {
    let b = z.as_bytes();
    if b.len() != 5 || !(b[0] == b'+' || b[0] == b'-') || !b[1..].iter().all(u8::is_ascii_digit) {
        return "UTC0".into();
    }
    // POSIX TZ counts west of UTC as positive
    let s = if b[0] == b'-' { '+' } else { '-' };
    format!("LCL{s}{}:{}", &z[1..3], &z[3..5])
}

fn exe() -> std::path::PathBuf {
    std::env::current_exe().unwrap_or_else(|_| "concordd".into())
}

fn web_log(p: &Paths) -> (Stdio, Stdio) {
    match std::fs::OpenOptions::new().create(true).append(true).open(p.run.join("web.log")) {
        Ok(f) => match f.try_clone() {
            Ok(g) => (Stdio::from(f), Stdio::from(g)),
            Err(_) => (Stdio::null(), Stdio::null()),
        },
        Err(_) => (Stdio::null(), Stdio::null()),
    }
}

fn wait_ping(p: &Paths, d: Duration) -> bool {
    let t = Instant::now();
    while t.elapsed() < d {
        if ctl(p, "ping").is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// Start the daemon when it is not running (guard + serve); its pid once the control socket
/// answers. Errors name what went wrong (written to run/web.log by the caller).
pub fn daemon_start(p: &Paths) -> Result<u32, String> {
    if let Some(pid) = running(p) {
        return Ok(pid);
    }
    let _ = std::fs::create_dir_all(&p.run);
    if let Some(g) = alive(&guardfile(p), "concordd") {
        // the guard is waiting to restart serve after a crash: now
        unsafe { libc::kill(g as i32, libc::SIGUSR1) };
    } else {
        let (o, e) = web_log(p);
        let mut c = Command::new(exe());
        c.arg("guard").stdin(Stdio::null()).stdout(o).stderr(e).env_remove("CONCORD_LOCKED");
        unsafe {
            c.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        c.spawn().map_err(|e| format!("cannot start concordd: {e}"))?;
    }
    // started: the control socket answers (bounded wait right after the start)
    if wait_ping(p, Duration::from_secs(5)) {
        if let Some(pid) = running(p) {
            return Ok(pid);
        }
    }
    Err("concordd did not start, see run/web.log".into())
}

/// Stop the daemon (guard first, so it does not restart serve). Quiet.
pub fn daemon_stop(p: &Paths) {
    let g = alive(&guardfile(p), "concordd");
    let s = running(p);
    for pid in [g, s].into_iter().flatten() {
        unsafe { libc::kill(pid as i32, libc::SIGTERM) };
    }
    let t = Instant::now();
    while [g, s].into_iter().flatten().any(pid_alive) && t.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = std::fs::remove_file(pidfile(p));
    let _ = std::fs::remove_file(guardfile(p));
    let _ = std::fs::remove_file(sock(p));
}

// ------------------------------------------------------------------ guard
static CHILD: AtomicI32 = AtomicI32::new(0);
static STOP: AtomicBool = AtomicBool::new(false);
static KICK: AtomicBool = AtomicBool::new(false);

extern "C" fn on_term(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
    let c = CHILD.load(Ordering::SeqCst);
    if c > 0 {
        unsafe { libc::kill(c, libc::SIGTERM) };
    }
}

extern "C" fn on_usr1(_: libc::c_int) {
    KICK.store(true, Ordering::SeqCst);
}

fn guard_log(p: &Paths, msg: &str) {
    crate::util::log(p, "concordd", msg);
}

/// `concordd guard`: run `concordd serve` and start it again when it dies unexpectedly.
pub fn guard(p: &Paths) -> i32 {
    let me = std::process::id();
    protect_pid(me);
    let gf = guardfile(p);
    let _ = std::fs::write(&gf, format!("{me}\n"));
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_term as extern "C" fn(libc::c_int) as usize;
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        let mut su: libc::sigaction = std::mem::zeroed();
        su.sa_sigaction = on_usr1 as extern "C" fn(libc::c_int) as usize;
        libc::sigaction(libc::SIGUSR1, &su, std::ptr::null_mut());
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
    }
    let mut delay = 1u64;
    while !STOP.load(Ordering::SeqCst) {
        let t0 = Instant::now();
        let mut c = Command::new(exe());
        c.arg("serve").stdin(Stdio::null()).env_remove("CONCORD_LOCKED");
        let mut child = match c.spawn() {
            Ok(ch) => ch,
            Err(e) => {
                guard_log(p, &format!("guard: cannot start serve: {e}"));
                break;
            }
        };
        CHILD.store(child.id() as i32, Ordering::SeqCst);
        if STOP.load(Ordering::SeqCst) {
            unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
        }
        let st = child.wait();
        CHILD.store(0, Ordering::SeqCst);
        if STOP.load(Ordering::SeqCst) {
            break;
        }
        let how = match st {
            Ok(s) if s.code() == Some(0) => break,
            Ok(s) if s.signal() == Some(libc::SIGTERM) => break,
            Ok(s) => match (s.code(), s.signal()) {
                (Some(c), _) => format!("exit status {c}"),
                (_, Some(sig)) => format!("signal {sig}"),
                _ => "unknown status".into(),
            },
            Err(e) => format!("wait failed: {e}"),
        };
        if t0.elapsed() >= Duration::from_secs(60) {
            delay = 1;
        }
        guard_log(p, &format!("serve (pid {}) died ({how}); restarting in {delay} s", child.id()));
        let until = Instant::now() + Duration::from_secs(delay);
        while Instant::now() < until && !STOP.load(Ordering::SeqCst) && !KICK.swap(false, Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(100));
        }
        delay = (delay * 2).min(30);
    }
    if crate::util::cat(&gf).trim() == me.to_string() {
        let _ = std::fs::remove_file(&gf);
    }
    0
}

// ------------------------------------------------------------------ web command group
/// lib.sh log: one line in service.log, the message on stderr.
pub fn log_err(p: &Paths, msg: &str) {
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&p.svc) {
        let _ = writeln!(f, "[{}] {msg}", local_time());
    }
    eprintln!("{msg}");
}

/// Random hex token (32 characters) from /dev/urandom.
pub fn new_token() -> String {
    let mut b = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = std::io::Read::read_exact(&mut f, &mut b);
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Start the daemon when it is not running; false (the reason logged through `log`) when it
/// cannot run (lib.sh daemon_ensure).
pub fn ensure(p: &Paths, log: &dyn Fn(&str)) -> bool {
    if running(p).is_some() {
        return true;
    }
    match daemon_start(p) {
        Ok(_) => true,
        Err(e) => {
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(p.run.join("web.log")) {
                let _ = writeln!(f, "{e}");
            }
            log("ERROR: concordd did not start (see run/web.log)");
            false
        }
    }
}

fn start(p: &Paths) -> i32 {
    use std::os::unix::fs::PermissionsExt;
    if !p.token.exists() {
        let _ = std::fs::write(&p.token, new_token());
    }
    let _ = std::fs::set_permissions(&p.token, std::fs::Permissions::from_mode(0o600));
    if let Some(pid) = running(p) {
        println!("panel running pid {pid}");
        return 0;
    }
    let port = port(p);
    if port_listening(port as u64) {
        log_err(p, &format!("web: port {port} already in use"));
        return 1;
    }
    if !ensure(p, &|m| log_err(p, m)) {
        return 1;
    }
    log_err(p, &format!("web: panel on http://127.0.0.1:{port}/"));
    println!("panel running pid {}", running(p).map(|x| x.to_string()).unwrap_or_default());
    0
}

pub fn status_line(p: &Paths) -> String {
    match running(p) {
        Some(pid) => format!("panel running pid {pid} on 127.0.0.1:{}", port(p)),
        None => "panel stopped".into(),
    }
}

pub fn main(p: &Paths, args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("start") => start(p),
        Some("stop") => {
            daemon_stop(p);
            println!("panel stopped");
            0
        }
        Some("restart") => {
            daemon_stop(p);
            std::thread::sleep(Duration::from_millis(500));
            start(p)
        }
        Some("status") => {
            println!("{}", status_line(p));
            0
        }
        _ => {
            println!("usage: concordd web start|stop|restart|status");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tz_like_tz_posix() {
        assert_eq!(tz_posix("+0800"), "LCL-08:00");
        assert_eq!(tz_posix("-0330"), "LCL+03:30");
        assert_eq!(tz_posix("+0000"), "LCL-00:00");
        assert_eq!(tz_posix(""), "UTC0");
        assert_eq!(tz_posix("CST"), "UTC0");
    }

    #[test]
    fn token_is_32_hex() {
        let t = new_token();
        assert_eq!(t.len(), 32);
        assert!(t.bytes().all(|b| b.is_ascii_hexdigit()));
    }
}

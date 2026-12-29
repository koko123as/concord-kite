//! Core supervision (replaces watchdog.sh). `concordd service` builds the profile, checks ports and
//! handles a rejected profile; it asks the daemon to start and stop the core (`concordd ctl
//! core-start | core-stop`). The core is the daemon's child; a thread blocks in wait() on it (an
//! adopted core from before a daemon restart: poll() on its pidfd), so nothing is polled while it
//! runs. When it dies unexpectedly, first Ebpf::cleanup (concord-core-ebpf): the core runs the
//! eBPF data plane in-process and takes it down in its Drop, which a SIGKILL or an OOM kill never
//! runs, so its tc filters (kited_*, handle 0x4b49), ip rule / local routes, sysctls, fake IPv6
//! link and pins (the profile's ebpf: pin-dir) would be left behind; then by FAIL_MODE:
//!   FAIL_MODE=open (default): take the data plane's helper rules down (`concordd service rules
//!                             down`, util::run_ebpf "down") so apps go direct, then restart
//!                             the core with backoff (2 s, 5 s, 15 s, 60 s); after the restart
//!                             `concordd service rules up` (run_ebpf "up")
//!   FAIL_MODE=closed:         keep the helper rules (apps stay offline) and restart with backoff
//! More than WATCHDOG_MAX crashes within 10 minutes: give up and write run/last_error.
//! Every step that changes state takes the state lock without waiting; when it is busy (someone
//! is starting / stopping the module) the step is retried 5 s later.
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use concord_core_ebpf::{Config as EbpfConfig, Ebpf};

use crate::json::Value;
use crate::settings::Ini;
use crate::util::{alive, log, now_secs, pid_alive, port_listening, protect_pid, run_ebpf, Limit, Paths, STATE_LOCK};

pub enum Ev {
    Start { gidrun: String, reply: Sender<String> },
    Stop { reply: Sender<String> },
    Exited { gen: u64, code: i32 },
}

#[derive(Clone, Copy, Default)]
pub struct State {
    pub supervising: bool,
    pub pid: u32,
}

static STATE: Mutex<State> = Mutex::new(State { supervising: false, pid: 0 });
static TX: OnceLock<Sender<Ev>> = OnceLock::new();

pub fn state() -> State {
    *STATE.lock().unwrap()
}

pub fn send(ev: Ev) -> bool {
    TX.get().map(|t| t.send(ev).is_ok()).unwrap_or(false)
}

fn backoff(n: u32) -> Duration {
    Duration::from_secs(match n {
        1 => 2,
        2 => 5,
        3 => 15,
        _ => 60,
    })
}

#[derive(PartialEq, Clone, Copy)]
enum Pending {
    /// crash seen; data plane / give-up handling waits for the lock
    Crash,
    /// restart the core
    Restart,
}

struct Sup {
    p: Arc<Paths>,
    tx: Sender<Ev>,
    gen: u64,
    pid: u32,
    stopping: bool,
    gidrun: String,
    crashes: u32,
    t0: u64,
    pending: Option<(Pending, Instant)>,
}

impl Sup {
    fn publish(&self) {
        let mut s = STATE.lock().unwrap();
        s.supervising = self.pid != 0 && !self.stopping;
        s.pid = self.pid;
    }

    fn spawn_core(&mut self) -> Result<u32, String> {
        let p = &self.p;
        let log = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p.run.join("concord.log"))
            .map_err(|e| e.to_string())?;
        let log2 = log.try_clone().map_err(|e| e.to_string())?;
        // the static core, directly (bin/concord; with bin/gidrun in front for its group)
        let mut c = p.core_cmd(&self.gidrun);
        c.arg("run")
            .arg("-c")
            .arg(p.run.join("profile.gen.yaml"))
            .arg("-d")
            .arg(&p.run)
            .current_dir(&p.run)
            .stdin(Stdio::null())
            .stdout(log)
            .stderr(log2);
        for k in ["HTTP_X_TOKEN", "QUERY_STRING", "CONCORD_LOCKED"] {
            c.env_remove(k);
        }
        // the core must not die with the daemon (a daemon restart adopts it); it gets the open-file
        // limit `service start` sets for itself (the daemon may have been started before that)
        unsafe {
            c.pre_exec(|| {
                libc::setsid();
                let mut r = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
                if libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) == 0 {
                    if let Some((cur, max)) = nofile_raise(r.rlim_cur as u64, r.rlim_max as u64, CORE_NOFILE) {
                        let n = libc::rlimit { rlim_cur: cur as libc::rlim_t, rlim_max: max as libc::rlim_t };
                        libc::setrlimit(libc::RLIMIT_NOFILE, &n);
                    }
                }
                Ok(())
            });
        }
        let mut child = c.spawn().map_err(|e| format!("cannot start the core: {e}"))?;
        let pid = child.id();
        let _ = fs::write(p.run.join("concord.pid"), format!("{pid}\n"));
        protect_pid(pid);
        self.gen += 1;
        self.pid = pid;
        let (gen, tx) = (self.gen, self.tx.clone());
        std::thread::spawn(move || {
            let code = child.wait().map(|s| s.code().unwrap_or(-1)).unwrap_or(-1);
            let _ = tx.send(Ev::Exited { gen, code });
        });
        self.publish();
        Ok(pid)
    }

    /// a core that outlived a previous daemon: watch it through its pidfd
    fn adopt(&mut self, pid: u32) {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) } as i32;
        if fd < 0 {
            log(&self.p, "watchdog", &format!("cannot watch the running core (pid {pid}): pidfd_open failed"));
            return;
        }
        self.gen += 1;
        self.pid = pid;
        let (gen, tx) = (self.gen, self.tx.clone());
        std::thread::spawn(move || {
            let mut pf = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            while unsafe { libc::poll(&mut pf, 1, -1) } < 0 {}
            unsafe { libc::close(fd) };
            let _ = tx.send(Ev::Exited { gen, code: -1 });
        });
        log(&self.p, "watchdog", &format!("watching the running core (pid {pid})"));
        self.publish();
    }

    fn stop_core(&mut self) {
        self.stopping = true;
        self.pending = None;
        let pid = self.pid;
        if pid != 0 && pid_alive(pid) {
            unsafe { libc::kill(pid as i32, libc::SIGTERM) };
            let t = Instant::now();
            while pid_alive(pid) && t.elapsed() < Duration::from_secs(1) {
                std::thread::sleep(Duration::from_millis(50));
                // reap it if it is our child (the waiter thread does), zombie otherwise counts
                if fs::read_to_string(format!("/proc/{pid}/stat")).map(|s| s.contains(") Z ")).unwrap_or(false) {
                    break;
                }
            }
            if pid_alive(pid)
                && !fs::read_to_string(format!("/proc/{pid}/stat")).map(|s| s.contains(") Z ")).unwrap_or(false)
            {
                unsafe { libc::kill(pid as i32, libc::SIGKILL) };
                // killed: its Drop did not take the eBPF data plane down
                let t = Instant::now();
                while pid_alive(pid)
                    && !fs::read_to_string(format!("/proc/{pid}/stat")).map(|s| s.contains(") Z ")).unwrap_or(false)
                    && t.elapsed() < Duration::from_secs(1)
                {
                    std::thread::sleep(Duration::from_millis(50));
                }
                ebpf_cleanup(&self.p, "core killed");
            }
        }
        self.pid = 0;
        let _ = fs::remove_file(self.p.run.join("concord.pid"));
        self.publish();
    }

    fn on_exit(&mut self, code: i32) {
        self.pid = 0;
        self.publish();
        if self.stopping {
            return;
        }
        let now = now_secs();
        if now.saturating_sub(self.t0) > 600 {
            self.crashes = 0;
            self.t0 = now;
        }
        self.crashes += 1;
        log(
            &self.p,
            "watchdog",
            &format!("core exited unexpectedly (status {code}, crash {} in this window)", self.crashes),
        );
        self.pending = Some((Pending::Crash, Instant::now()));
    }

    fn run_pending(&mut self) {
        let Some((what, _)) = self.pending else { return };
        if self.stopping {
            self.pending = None;
            return;
        }
        let Some(_g) = STATE_LOCK.take(&self.p, Duration::ZERO) else {
            self.pending = Some((what, Instant::now() + Duration::from_secs(5)));
            return;
        };
        let ini = Ini::load(&self.p.dir.join("settings.ini"));
        match what {
            Pending::Crash => {
                // FAIL_MODE=closed: block everything now, before the dead core's hooks go (the
                // watcher would only notice on its next pass)
                if crate::ebpf::Eb::new(&self.p).core_died() {
                    log(&self.p, "watchdog", "FAIL_MODE=closed: everything blocked until the core is back");
                }
                // what the dead core's Drop would have removed, whatever FAIL_MODE says
                ebpf_cleanup(&self.p, "core exited");
                if ini.get("FAIL_MODE") != "closed" {
                    run_ebpf(&self.p, &["down"], true, Limit::Dataplane);
                }
                let max = ini.num("WATCHDOG_MAX", 5) as u32;
                if self.crashes > max {
                    let _ = fs::write(
                        self.p.run.join("last_error"),
                        format!("核心 10 分钟内退出超过 {max} 次，已停止自动重启\n"),
                    );
                    log(&self.p, "watchdog", &format!("giving up after {} crashes", self.crashes));
                    let _ = fs::remove_file(self.p.run.join("concord.pid"));
                    self.pending = None;
                    return;
                }
                self.pending = Some((Pending::Restart, Instant::now() + backoff(self.crashes)));
            }
            Pending::Restart => {
                self.pending = None;
                match self.spawn_core() {
                    Ok(pid) => {
                        let port = ini.num("TPROXY_PORT", 7893);
                        let t = Instant::now();
                        // the new core's listener (bounded wait right after the start)
                        while t.elapsed() < Duration::from_secs(15) && pid_alive(pid) && !port_listening(port) {
                            std::thread::sleep(Duration::from_millis(500));
                        }
                        if pid_alive(pid) && port_listening(port) {
                            let o = run_ebpf(&self.p, &["up"], true, Limit::Dataplane);
                            if o.code == 0 {
                                log(&self.p, "watchdog", &format!("core restarted (pid {pid}), data plane up"));
                            } else {
                                log(
                                    &self.p,
                                    "watchdog",
                                    &format!("core restarted (pid {pid}), data plane did not come up"),
                                );
                            }
                        }
                    }
                    Err(e) => {
                        log(&self.p, "watchdog", &e);
                        self.crashes += 1;
                        self.pending = Some((Pending::Crash, Instant::now()));
                    }
                }
            }
        }
    }

    fn handle(&mut self, ev: Ev) {
        match ev {
            Ev::Start { gidrun, reply } => {
                if self.pid != 0 && pid_alive(self.pid) && !self.stopping {
                    let _ = reply.send(format!("OK running {}", self.pid));
                    return;
                }
                self.stopping = false;
                self.pending = None;
                self.crashes = 0;
                self.t0 = now_secs();
                self.gidrun = gidrun;
                let _ = reply.send(match self.spawn_core() {
                    Ok(pid) => format!("OK {pid}"),
                    Err(e) => format!("ERROR {e}"),
                });
            }
            Ev::Stop { reply } => {
                self.stop_core();
                let _ = reply.send("OK stopped".into());
            }
            Ev::Exited { gen, code } => {
                if gen == self.gen {
                    self.on_exit(code);
                }
            }
        }
    }
}

/// The open-file limit the core runs with: `service start` sets 65535 for itself and the core it
/// starts unsupervised; the supervised core is the daemon's child and gets it here.
pub const CORE_NOFILE: u64 = 65535;

/// (soft, hard) that bring the soft open-file limit up to `want`; None when it is there already (a
/// limit is never lowered).
pub fn nofile_raise(cur: u64, max: u64, want: u64) -> Option<(u64, u64)> {
    (cur < want).then(|| (want, max.max(want)))
}

/// "0x10000000" or "4096" (the ebpf: section writes marks in hex, numbers as numbers)
fn num_u32(v: Option<&Value>) -> Option<u32> {
    match v? {
        Value::Num(n) if *n >= 0.0 && *n <= u32::MAX as f64 => Some(*n as u32),
        Value::Str(s) => {
            let s = s.trim();
            match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                Some(h) => u32::from_str_radix(h, 16).ok(),
                None => s.parse().ok(),
            }
        }
        _ => None,
    }
}

/// What Ebpf::cleanup needs of the `ebpf:` section the core ran with (run/profile.gen.yaml, from
/// gen): the state directory, the pin directory, the table, the rule priority and the marks; the
/// crate's defaults (with run/kited and the module's pin directory) where the profile has none.
fn cleanup_config(p: &Paths) -> EbpfConfig {
    let mut c =
        EbpfConfig { run_dir: Some(p.run.join("kited")), pin_dir: p.kited_pin.clone(), ..EbpfConfig::default() };
    let sec = fs::read_to_string(p.run.join("profile.gen.yaml"))
        .ok()
        .and_then(|t| crate::yaml::load(&t).ok())
        .and_then(|v| v.get("ebpf").cloned());
    let Some(s) = sec else { return c };
    let dir = |k: &str| s.get(k).and_then(Value::as_str).filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(d) = dir("run-dir") {
        c.run_dir = Some(d);
    }
    if let Some(d) = dir("pin-dir") {
        c.pin_dir = d;
    }
    if let Some(n) = num_u32(s.get("table")) {
        c.table = n;
    }
    if let Some(n) = num_u32(s.get("rule-pref")) {
        c.rule_pref = n;
    }
    if let Some(n) = num_u32(s.get("steer-mark")) {
        c.steer_mark = n;
    }
    if let Some(n) = num_u32(s.get("mark")) {
        c.mark = n;
    }
    c
}

/// Ebpf::cleanup once the core is gone (concord-core-ebpf, the code the core runs the data plane
/// with): its filters on every interface by program name, its ip rules and routes, sysctls, the
/// fake IPv6 link, the pins. The daemon does it because it outlives the core, as netproxyd
/// removes sing-box's rules itself after sing-box exits.
fn ebpf_cleanup(p: &Paths, why: &str) {
    let msg = match Ebpf::cleanup(&cleanup_config(p)) {
        Ok(()) => format!("{why}: eBPF cleanup done"),
        Err(e) => format!("{why}: eBPF cleanup failed: {e}"),
    };
    log(p, "watchdog", &msg);
}

pub fn start(p: Arc<Paths>) {
    let (tx, rx) = channel::<Ev>();
    let _ = TX.set(tx.clone());
    let mut s = Sup {
        p: p.clone(),
        tx,
        gen: 0,
        pid: 0,
        stopping: false,
        gidrun: String::new(),
        crashes: 0,
        t0: now_secs(),
        pending: None,
    };
    // a core started by a previous daemon keeps running across a daemon restart
    if let Some(pid) = alive(&p.run.join("concord.pid"), "concord") {
        if Ini::load(&p.dir.join("settings.ini")).get("WATCHDOG") == "1" {
            s.adopt(pid);
        }
    }
    std::thread::spawn(move || loop {
        crate::util::set_caller("watchdog");
        let ev = match s.pending {
            Some((_, at)) => match rx.recv_timeout(at.saturating_duration_since(Instant::now())) {
                Ok(ev) => Some(ev),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => return,
            },
            None => match rx.recv() {
                Ok(ev) => Some(ev),
                Err(_) => return,
            },
        };
        match ev {
            Some(ev) => s.handle(ev),
            None => s.run_pending(),
        }
        // a crash is handled at once (its lock attempt decides when it really runs)
        if matches!(s.pending, Some((_, at)) if at <= Instant::now()) {
            s.run_pending();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nofile_is_raised_never_lowered() {
        assert_eq!(nofile_raise(1024, 4096, CORE_NOFILE), Some((65535, 65535)));
        assert_eq!(nofile_raise(32768, 1 << 20, CORE_NOFILE), Some((65535, 1 << 20)));
        assert_eq!(nofile_raise(65535, 65535, CORE_NOFILE), None);
        assert_eq!(nofile_raise(1 << 20, 1 << 20, CORE_NOFILE), None);
    }
}

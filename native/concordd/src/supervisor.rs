//! Core supervision (replaces watchdog.sh). `concordd service` builds the profile, checks ports and
//! handles a rejected profile; it asks the daemon to start and stop the core (`concordd ctl
//! core-start | core-stop`). The core is the daemon's child; a thread blocks in wait() on it (an
//! adopted core from before a daemon restart: poll() on its pidfd), so nothing is polled while it
//! runs.
//!
//! When it dies unexpectedly, the daemon only records it (NetProxy
//! `internal/host/lifecycle.go::StartService` exit callback, `unexpectedExit`: the exit is
//! reported, sing-box is not restarted): service.log and run/last_error say so and the pid file
//! goes. Nothing is cleaned up here and nothing is restarted: the core's eBPF inbound reclaims what
//! a killed instance left behind at its next start (core-ebpf, sing-box
//! `box_ebpf_cleanup.go`), and the user starts it again. Schema 6 retired WATCHDOG, WATCHDOG_MAX
//! and FAIL_MODE (docs/settings-schema-6.md §2.4); the backoff restart, the give-up after
//! WATCHDOG_MAX crashes, the FAIL_MODE=closed guard and the daemon's Ebpf::cleanup went with them.
use std::fs;
use std::os::unix::process::CommandExt;
use std::process::Stdio;
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::util::{alive, log, pid_alive, protect_pid, Paths};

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

struct Sup {
    p: Arc<Paths>,
    tx: Sender<Ev>,
    gen: u64,
    pid: u32,
    stopping: bool,
    gidrun: String,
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
                // killed: the core's eBPF inbound reclaims its leftovers at the next start
                let t = Instant::now();
                while pid_alive(pid)
                    && !fs::read_to_string(format!("/proc/{pid}/stat")).map(|s| s.contains(") Z ")).unwrap_or(false)
                    && t.elapsed() < Duration::from_secs(1)
                {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
        self.pid = 0;
        let _ = fs::remove_file(self.p.run.join("concord.pid"));
        self.publish();
    }

    /// NetProxy lifecycle.go: an unexpected exit of the ready core is reported, never restarted
    fn on_exit(&mut self, code: i32) {
        self.pid = 0;
        self.publish();
        if self.stopping {
            return;
        }
        log(&self.p, "watchdog", &format!("core exited unexpectedly (status {code}); not restarted"));
        let _ = fs::write(
            self.p.run.join("last_error"),
            format!("核心意外退出（状态 {code}），未自动重启；请查看核心日志后重新启动\n"),
        );
        let _ = fs::remove_file(self.p.run.join("concord.pid"));
    }

    fn handle(&mut self, ev: Ev) {
        match ev {
            Ev::Start { gidrun, reply } => {
                if self.pid != 0 && pid_alive(self.pid) && !self.stopping {
                    let _ = reply.send(format!("OK running {}", self.pid));
                    return;
                }
                self.stopping = false;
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

pub fn start(p: Arc<Paths>) {
    let (tx, rx) = channel::<Ev>();
    let _ = TX.set(tx.clone());
    let mut s = Sup { p: p.clone(), tx, gen: 0, pid: 0, stopping: false, gidrun: String::new() };
    // a core started by a previous daemon keeps running across a daemon restart
    if let Some(pid) = alive(&p.run.join("concord.pid"), "concord") {
        s.adopt(pid);
    }
    std::thread::spawn(move || {
        crate::util::set_caller("watchdog");
        while let Ok(ev) = rx.recv() {
            s.handle(ev);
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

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

use crate::util::{core_alive, log, pid_alive, protect_pid, write_pid, Paths};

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
        let _ = write_pid(&p.run.join("concord.pid"), pid);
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

    /// a core that outlived a previous daemon: watch it through its pidfd; fix14-2 #7: when
    /// pidfd_open fails (a kernel before 5.3, a seccomp filter) it is adopted all the same and
    /// watched through /proc ([`Sup::adopt_by_proc`]). It used to be left with pid 0: stop then
    /// answered OK, the pid file went and the core kept running, unseen by `service stop` and
    /// `status`; a start spawned a second core beside it.
    fn adopt(&mut self, pid: u32) {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) } as i32;
        if fd < 0 {
            let e = std::io::Error::last_os_error();
            log(
                &self.p,
                "watchdog",
                &format!("pidfd_open failed for the running core (pid {pid}: {e}); watching it through /proc"),
            );
            self.adopt_by_proc(pid, PROC_POLL);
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

    /// fix14-2 #7: the pid recorded and a thread that looks at /proc every `every` until the
    /// process is gone, a zombie, or its pid is taken by another process (its start time in
    /// /proc/PID/stat changed). NetProxy has no adopted-child watcher: its StopService / status
    /// find the core by the state's pid in /proc every time (service/control.go:343-370
    /// FindProcess, processExists :376), and waitServiceExit polls /proc (lifecycle_process.go
    /// :159-172); this is that /proc look, done on a timer.
    fn adopt_by_proc(&mut self, pid: u32, every: Duration) {
        self.gen += 1;
        self.pid = pid;
        let start = proc_start_time(pid);
        let (gen, tx) = (self.gen, self.tx.clone());
        std::thread::spawn(move || {
            while !gone(pid, start) {
                std::thread::sleep(every);
            }
            let _ = tx.send(Ev::Exited { gen, code: -1 });
        });
        log(&self.p, "watchdog", &format!("watching the running core (pid {pid}) through /proc"));
        self.publish();
    }

    /// The core down (NetProxy dfa0788 `lifecycle_process.go::terminateService`, :134-157): SIGTERM,
    /// up to [`stop_timeout`] for its own teardown, SIGKILL after that. A forced kill is an error
    /// (the `ERROR` reply): its teardown did not finish, so nobody can say its inbounds and routes
    /// are gone (NetProxy `ErrForcedTermination`).
    fn stop_core(&mut self) -> Result<(), String> {
        self.stopping = true;
        let r = match terminate(self.pid, stop_timeout()) {
            Stopped::Forced { gone } => {
                let why = forced_message(gone);
                log(&self.p, "watchdog", &format!("core did not exit within {:?} of SIGTERM, killed", stop_timeout()));
                let _ = fs::write(self.p.run.join("last_error"), format!("{why}\n"));
                Err(why)
            }
            Stopped::NotRunning | Stopped::Exited => Ok(()),
        };
        // fix14-2 #7: the pid file goes only with a core this supervisor had and stopped. With
        // none (pid 0: never started here, or not adopted) it is left for `service stop`, which
        // stops what it names by pid (service.rs core_kill). NetProxy lifecycle.go:293-304
        // StopService: the core is found from the state's pid and terminated before the runtime
        // files are cleaned up, never the other way round.
        if self.pid != 0 {
            let _ = fs::remove_file(self.p.run.join("concord.pid"));
        }
        self.pid = 0;
        self.publish();
        r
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
                let _ = reply.send(match self.stop_core() {
                    Ok(()) => "OK stopped".into(),
                    Err(e) => format!("ERROR {e}"),
                });
            }
            Ev::Exited { gen, code } => {
                if gen == self.gen {
                    self.on_exit(code);
                }
            }
        }
    }
}

/// NetProxy dfa0788 `internal/host/lifecycle.go:24` `serviceStopTimeout`: how long a core has
/// for its own teardown after SIGTERM (the core's exit cleanup alone may take 3 s,
/// bins/desktop main.rs `EXIT_CLEANUP_TIMEOUT`). CONCORDD_STOP_TIMEOUT_MS (tests only) shortens it.
pub const STOP_TIMEOUT: Duration = Duration::from_secs(10);

pub fn stop_timeout() -> Duration {
    std::env::var("CONCORDD_STOP_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map(Duration::from_millis)
        .unwrap_or(STOP_TIMEOUT)
}

/// How [`terminate`] ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stopped {
    /// no such process (pid 0, gone already)
    NotRunning,
    /// it exited within the timeout after SIGTERM
    Exited,
    /// SIGKILL after the timeout; `gone`: it was gone one second after that
    /// (NetProxy `waitServiceExit(pid, time.Second)`)
    Forced { gone: bool },
}

/// The words every forced-termination text starts with ([`forced_message`]); [`is_forced`] reads
/// them back from run/last_error (NetProxy `errors.Is(err, ErrForcedTermination)`)
pub const FORCED_TEXT: &str = "核心已强制终止";

/// R1 (r12): whether an error text reports a core that had to be killed (NetProxy
/// `errors.Is(err, ErrForcedTermination)`, config_transaction.go:341 / :377 / :392)
pub fn is_forced(text: &str) -> bool {
    text.contains(FORCED_TEXT)
}

/// R1 (r12): the text of a profile change whose core had to be killed: the files are back, the
/// core is not started again until the device reboots. NetProxy dfa0788
/// config_transaction.go:341-349 (config.unsafe_recovery 「旧配置已恢复；内核被强制终止，自动恢复运行已暂停，
/// 请重启设备后重试」)
pub const CLEANUP_PAUSED: &str =
    "核心在应用配置时被强制终止，无法确认入站及路由清理，自动恢复运行已暂停，请重启设备后重试";

/// NetProxy `ErrForcedTermination` (lifecycle_process.go:132), with `waitServiceExit`'s error
/// when the killed core had not gone a second later.
pub fn forced_message(gone: bool) -> String {
    let mut m = format!("{FORCED_TEXT}，无法确认入站及路由清理，请重启设备后重试");
    if !gone {
        m.push_str("（强制终止后核心仍未退出）");
    }
    m
}

/// A process that has exited: gone from /proc, or a zombie nobody reaped yet (the daemon's waiter
/// thread reaps its own child; anything else is reaped by init).
fn exited(pid: u32) -> bool {
    !pid_alive(pid) || fs::read_to_string(format!("/proc/{pid}/stat")).map(|s| s.contains(") Z ")).unwrap_or(false)
}

/// fix14-2 #7: how often an adopted core without a pidfd is looked at in /proc (inferred: an
/// unexpected exit is only recorded, never acted on, so a second is soon enough)
const PROC_POLL: Duration = Duration::from_secs(1);

/// the start time of `pid` (field 22 of /proc/PID/stat, clock ticks since boot): a pid taken by
/// another process later has another one
fn proc_start_time(pid: u32) -> Option<u64> {
    let s = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // fields after the command's ")": state is field 3, starttime field 22
    s.rsplit_once(')')?.1.split_whitespace().nth(19)?.parse().ok()
}

/// the adopted core `pid` (started at `start`) is no longer there
fn gone(pid: u32, start: Option<u64>) -> bool {
    exited(pid) || (start.is_some() && proc_start_time(pid) != start)
}

/// Waits up to `t` for `pid` to exit, polling every 50 ms (NetProxy polls every 100 ms).
fn wait_exit(pid: u32, t: Duration) -> bool {
    let start = Instant::now();
    loop {
        if exited(pid) {
            return true;
        }
        if start.elapsed() >= t {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// NetProxy `terminateService` (lifecycle_process.go:134-157): SIGTERM, wait `timeout`, SIGKILL,
/// wait one more second.
pub fn terminate(pid: u32, timeout: Duration) -> Stopped {
    if pid == 0 || exited(pid) {
        return Stopped::NotRunning;
    }
    unsafe { libc::kill(pid as i32, libc::SIGTERM) };
    if wait_exit(pid, timeout) {
        return Stopped::Exited;
    }
    unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    Stopped::Forced { gone: wait_exit(pid, Duration::from_secs(1)) }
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
    if let Some(pid) = core_alive(&p) {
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

    fn reaped(mut c: std::process::Child) -> u32 {
        let pid = c.id();
        std::thread::spawn(move || {
            let _ = c.wait();
        });
        pid
    }

    /// NetProxy lifecycle_process.go:134-157 terminateService: a core that exits on SIGTERM is
    /// not killed, whatever time it takes within the timeout.
    #[test]
    fn terminate_waits_for_a_core_that_exits_on_sigterm() {
        let c = std::process::Command::new("sh")
            .args(["-c", "trap 'sleep 0.4; exit 0' TERM; while :; do sleep 0.05; done"])
            .spawn()
            .unwrap();
        let pid = reaped(c);
        std::thread::sleep(Duration::from_millis(200));
        let t = Instant::now();
        assert_eq!(terminate(pid, Duration::from_secs(5)), Stopped::Exited);
        // it had its time for the teardown (more than the old 1 s cut would matter here: 0.4 s
        // after SIGTERM), and no SIGKILL came
        assert!(t.elapsed() >= Duration::from_millis(300), "{:?}", t.elapsed());
    }

    /// terminateService: SIGKILL once the timeout passes, reported as forced (ErrForcedTermination).
    #[test]
    fn terminate_kills_after_the_timeout_and_says_so() {
        let c = std::process::Command::new("sh").args(["-c", "trap '' TERM; exec sleep 30"]).spawn().unwrap();
        let pid = reaped(c);
        std::thread::sleep(Duration::from_millis(100));
        let t = Instant::now();
        assert_eq!(terminate(pid, Duration::from_millis(300)), Stopped::Forced { gone: true });
        assert!(t.elapsed() >= Duration::from_millis(300));
        assert!(exited(pid));
    }

    #[test]
    fn terminate_of_nothing_is_not_running() {
        assert_eq!(terminate(0, Duration::from_millis(10)), Stopped::NotRunning);
        let c = std::process::Command::new("true").spawn().unwrap();
        let pid = reaped(c);
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(terminate(pid, Duration::from_millis(10)), Stopped::NotRunning);
    }

    fn sup(tag: &str) -> (Sup, std::sync::mpsc::Receiver<Ev>, std::path::PathBuf) {
        let d = std::env::temp_dir().join(format!("concordd-sup-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("run")).unwrap();
        let p = Paths { dir: d.clone(), run: d.join("run"), svc: d.join("service.log"), ..Paths::from_env() };
        let (tx, rx) = channel();
        (Sup { p: Arc::new(p), tx, gen: 0, pid: 0, stopping: false, gidrun: String::new() }, rx, d)
    }

    /// fix14-2 #7: a core adopted without a pidfd keeps its pid and is seen to exit through /proc
    #[test]
    fn adopt_by_proc_keeps_the_pid_and_sees_the_exit() {
        let (mut s, rx, d) = sup("proc");
        let mut c = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let pid = c.id();
        assert!(proc_start_time(pid).is_some());
        s.adopt_by_proc(pid, Duration::from_millis(50));
        assert_eq!(s.pid, pid);
        assert_eq!(s.gen, 1);
        // not gone while it runs
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
        c.kill().unwrap();
        let _ = c.wait();
        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ev::Exited { gen, .. }) => assert_eq!(gen, 1),
            _ => panic!("no exit seen"),
        }
        // a pid taken by another process (another start time) is gone too; the same one is not
        let me = std::process::id();
        assert!(!gone(me, proc_start_time(me)));
        assert!(gone(me, Some(u64::MAX)));
        let _ = fs::remove_dir_all(&d);
    }

    /// fix14-2 #7: a stop with no core of its own (pid 0) answers OK but leaves concord.pid for
    /// `service stop`, which stops that core by pid; a stop of its own core removes it
    #[test]
    fn stop_without_a_pid_keeps_the_pid_file() {
        let (mut s, _rx, d) = sup("stop");
        let pf = d.join("run/concord.pid");
        fs::write(&pf, "4242\n").unwrap();
        assert_eq!(s.stop_core(), Ok(()));
        assert!(pf.exists(), "pid file removed with pid 0");
        let c = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        s.stopping = false;
        s.pid = reaped(c);
        assert_eq!(s.stop_core(), Ok(()));
        assert!(!pf.exists(), "pid file kept after stopping its own core");
        assert_eq!(s.pid, 0);
        let _ = fs::remove_dir_all(&d);
    }

    /// lifecycle.go:24 serviceStopTimeout, ErrForcedTermination's text
    #[test]
    fn forced_text_is_recognised() {
        // R1 (r12): both forced texts are read back as forced, a supervisor error is not
        assert!(is_forced(&forced_message(true)));
        assert!(is_forced(&forced_message(false)));
        assert!(is_forced(&format!("监听器没有启动：x\n{}", forced_message(true))));
        assert!(!is_forced("supervisor: core not running"));
        assert!(!is_forced(""));
        assert!(CLEANUP_PAUSED.contains("自动恢复运行已暂停") && CLEANUP_PAUSED.contains("请重启设备后重试"));
    }

    #[test]
    fn stop_timeout_and_forced_text_are_netproxys() {
        assert_eq!(STOP_TIMEOUT, Duration::from_secs(10));
        assert_eq!(forced_message(true), "核心已强制终止，无法确认入站及路由清理，请重启设备后重试");
        assert!(forced_message(false).ends_with("（强制终止后核心仍未退出）"));
    }
}

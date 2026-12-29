//! The worker thread and the `Handle` the core holds.
//!
//! One OS thread runs kited's loop (`runner::up`: poll(2) on rtnetlink + timers). The handle
//! talks to it through a queue and an eventfd that sits in the same poll set; see
//! docs/ebpf-config.md "Threading" for why this is a thread and not a tokio task.
use std::collections::VecDeque;
use std::os::fd::RawFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;

use serde_json::json;

use crate::api::{Attachment, Ebpf, Error, EventSink, Probe, ProbeCheck, Status};
use crate::args::Opts;
use crate::config::{Config, UidMode};
use crate::runner::{self, Runner, UpEnd};
use crate::{emit, log, sink, steer, Fail};

/// A message for the worker.
pub(crate) enum Msg {
    Stop,
    Resync,
    Reload(Box<Opts>),
}

/// The worker's mailbox: a queue plus an eventfd in its poll set.
pub(crate) struct Ctl {
    fd: RawFd,
    q: Mutex<VecDeque<Msg>>,
}

impl Ctl {
    fn new() -> Result<Self, Error> {
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            return Err(Error::Error(format!("eventfd: {}", std::io::Error::last_os_error())));
        }
        Ok(Ctl { fd, q: Mutex::new(VecDeque::new()) })
    }

    pub(crate) fn fd(&self) -> RawFd {
        self.fd
    }

    fn send(&self, m: Msg) {
        self.q.lock().unwrap_or_else(|e| e.into_inner()).push_back(m);
        let one: u64 = 1;
        unsafe { libc::write(self.fd, (&one as *const u64).cast(), 8) };
    }

    /// Everything queued (clears the eventfd).
    pub(crate) fn take(&self) -> Vec<Msg> {
        let mut v: u64 = 0;
        unsafe { libc::read(self.fd, (&mut v as *mut u64).cast(), 8) };
        self.q.lock().unwrap_or_else(|e| e.into_inner()).drain(..).collect()
    }

    /// Block until a message arrives (used while the data plane is down after a failed restart).
    fn wait(&self) -> Vec<Msg> {
        loop {
            let m = self.take();
            if !m.is_empty() {
                return m;
            }
            let mut p = libc::pollfd { fd: self.fd, events: libc::POLLIN, revents: 0 };
            unsafe { libc::poll(&mut p, 1, -1) };
        }
    }
}

impl Drop for Ctl {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

/// The last snapshot the worker published (`Handle::status` adds the counters).
static STATUS: Mutex<Option<Status>> = Mutex::new(None);
/// One data plane per process.
static RUNNING: AtomicBool = AtomicBool::new(false);

fn status_mut<R>(f: impl FnOnce(&mut Status) -> R) -> R {
    let mut g = STATUS.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(Status::default))
}

/// Called by `Runner::save` after every change: what `GET /ebpf` shows.
pub(crate) fn publish(r: &Runner) {
    let mut attached: Vec<Attachment> =
        r.st.attached
            .iter()
            .map(|a| Attachment {
                ifname: a.ifname.clone(),
                ifindex: a.ifindex,
                hook: "egress".into(),
                prog: a.egress_prog(),
                prio: a.prio,
            })
            .collect();
    attached.extend(r.st.shared.iter().map(|a| Attachment {
        ifname: a.ifname.clone(),
        ifindex: a.ifindex,
        hook: "ingress".into(),
        prog: a.prog.clone(),
        prio: a.prio,
    }));
    if r.st.lo_attached {
        attached.push(Attachment {
            ifname: "lo".into(),
            ifindex: r.st.lo_ifindex,
            hook: "ingress".into(),
            prog: r.steer.choice.lo.into(),
            prio: r.st.tc_prio,
        });
    }
    let missing: std::collections::BTreeMap<String, String> =
        r.st.missing.iter().chain(&r.st.shared_missing).map(|m| (m.ifname.clone(), m.error.clone())).collect();
    let healthy = missing.is_empty() && r.st.lo_attached;
    status_mut(|s| {
        s.running = true;
        s.healthy = healthy;
        s.missing = missing;
        s.lo_attached = r.st.lo_attached;
        s.attached = attached;
        s.features = r.st.features.clone();
        s.default_network = r.st.default_network.clone();
        s.v6_active = r.v6_routing;
        s.reattached = r.steer.reattached();
        s.started_at = r.st.started_unix;
        s.last_error = (!r.last_problem.is_empty()).then(|| r.last_problem.clone());
    });
}

fn to_error(f: &Fail) -> Error {
    let m = f.msg().to_string();
    match f {
        Fail::Error(_) => Error::Error(m),
        Fail::Usage(_) => Error::Config(m),
        Fail::Unsupported(_) => Error::Unsupported(m),
        Fail::Perm(_) => Error::Permission(m),
        Fail::Already(_) => Error::Already(m),
        Fail::NoListener(_) => Error::NoListener(m),
        Fail::Conflict(_) => Error::Conflict(m),
    }
}

/// The inline uid list (and `uid-file`) merged into `run-dir/uids.list`, which the runner reads
/// like kited's `--uid-file`. None when only `uid-file` is given (the runner follows it itself).
fn write_uids(c: &Config) -> Result<Option<PathBuf>, Error> {
    if c.uid_mode == UidMode::Off || c.uids.is_empty() {
        return Ok(None);
    }
    let mut uids = c.uids.clone();
    if let Some(f) = &c.uid_file {
        uids.extend(crate::sys::parse_uids(&std::fs::read_to_string(f).unwrap_or_default()));
    }
    uids.sort_unstable();
    uids.dedup();
    let dir = c.run_dir();
    std::fs::create_dir_all(&dir).map_err(|e| Error::Error(format!("mkdir {}: {e}", dir.display())))?;
    let p = dir.join("uids.list");
    let text: String = uids.iter().map(|u| format!("{u}\n")).collect();
    std::fs::write(&p, text).map_err(|e| Error::Error(format!("{}: {e}", p.display())))?;
    Ok(Some(p))
}

fn opts_of(c: &Config) -> Result<Opts, Error> {
    let uf = write_uids(c)?;
    Opts::from_config(c, uf).map_err(Error::Config)
}

/// The worker: runs the data plane, starts it again on a restarting reload or a stale
/// episode, waits for a new configuration when a restart failed.
fn work(mut o: Opts, ctl: Arc<Ctl>, ready_tx: mpsc::Sender<Result<(), Error>>) {
    let mut ready_tx = Some(ready_tx);
    loop {
        status_mut(|s| s.generation += 1);
        let mut ready = |r: Result<&crate::sys::State, &Fail>| {
            if let (Some(tx), Ok(_)) = (ready_tx.take(), r) {
                let _ = tx.send(Ok(()));
            }
        };
        let end = runner::up(o.clone(), &mut ready, &ctl);
        status_mut(|s| s.running = false);
        match end {
            Ok(UpEnd::Stopped) => return,
            Ok(UpEnd::Restart(n, reason)) => {
                emit(true, json!({"event": "restart", "reason": reason}));
                o = *n;
            }
            Err(e) => {
                log!("{}", e.msg());
                emit(true, json!({"event": "error", "code": e.code(), "message": e.msg()}));
                status_mut(|s| s.last_error = Some(e.msg().to_string()));
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(Err(to_error(&e)));
                    return;
                }
                // a restart failed: down until the next reload (or stop)
                loop {
                    let mut next = None;
                    for m in ctl.wait() {
                        match m {
                            Msg::Stop => return,
                            Msg::Resync => {}
                            Msg::Reload(n) => next = Some(n),
                        }
                    }
                    if let Some(n) = next {
                        o = *n;
                        break;
                    }
                }
            }
        }
    }
}

struct Worker {
    ctl: Arc<Ctl>,
    thread: JoinHandle<()>,
}

impl Worker {
    fn spawn(c: &Config) -> Result<Worker, Error> {
        let o = opts_of(c)?;
        let _ = steer::VERIFIER_LOG_DIR.set(o.run_dir.clone());
        let ctl = Arc::new(Ctl::new()?);
        let (tx, rx) = mpsc::channel();
        let c2 = ctl.clone();
        let thread = std::thread::Builder::new()
            .name("core-ebpf".into())
            .spawn(move || work(o, c2, tx))
            .map_err(|e| Error::Error(format!("spawning the worker: {e}")))?;
        match rx.recv() {
            Ok(Ok(())) => Ok(Worker { ctl, thread }),
            Ok(Err(e)) => {
                let _ = thread.join();
                Err(e)
            }
            Err(_) => {
                let _ = thread.join();
                Err(Error::Error("the worker ended before it was ready".into()))
            }
        }
    }

    fn stop(self) {
        self.ctl.send(Msg::Stop);
        let _ = self.thread.join();
    }
}

/// A running data plane. One per process (a second `start` fails with `Error::Already`).
/// Dropping it is `stop()` with the error ignored.
pub struct Handle {
    inner: Mutex<Inner>,
}

struct Inner {
    cfg: Config,
    worker: Option<Worker>,
}

impl Ebpf {
    /// Validate `cfg`, load the programs, attach lo and the uplinks and start the worker thread
    /// (netlink events, resyncs, re-attach). Returns once the data plane is ready (kited's
    /// `ready` event) or failed. With `enable: false` it returns a handle with nothing running.
    pub fn start(cfg: Config) -> Result<Handle, Error> {
        Self::start_with_events(cfg, None)
    }

    /// `start`, with a callback for every event (also written to `events-file` when set).
    pub fn start_with_events(cfg: Config, events: Option<EventSink>) -> Result<Handle, Error> {
        cfg.validate().map_err(Error::Config)?;
        if RUNNING.swap(true, Ordering::SeqCst) {
            return Err(Error::Already("the eBPF data plane already runs in this process".into()));
        }
        sink::configure(cfg.log_file.clone(), cfg.events_file.clone(), events);
        *STATUS.lock().unwrap_or_else(|e| e.into_inner()) = Some(Status::default());
        let worker = if cfg.enable {
            match Worker::spawn(&cfg) {
                Ok(w) => Some(w),
                Err(e) => {
                    sink::clear();
                    RUNNING.store(false, Ordering::SeqCst);
                    return Err(e);
                }
            }
        } else {
            None
        };
        Ok(Handle { inner: Mutex::new(Inner { cfg, worker }) })
    }

    /// kited `probe`: can this kernel / device run the data plane with `cfg`?
    pub fn probe(cfg: &Config) -> Probe {
        let o = match opts_of(&Config { uids: Vec::new(), direct_cn: false, ..cfg.clone() }) {
            Ok(o) => o,
            Err(e) => {
                return Probe {
                    ok: false,
                    checks: vec![ProbeCheck {
                        name: "config".into(),
                        ok: false,
                        critical: true,
                        detail: e.to_string(),
                    }],
                }
            }
        };
        let (ok, _, checks) = crate::probe::probe(&o);
        let checks = checks
            .iter()
            .map(|c| ProbeCheck {
                name: c["name"].as_str().unwrap_or_default().into(),
                ok: c["ok"].as_bool().unwrap_or(false),
                critical: c["critical"].as_bool().unwrap_or(false),
                detail: c["detail"].as_str().unwrap_or_default().into(),
            })
            .collect();
        Probe { ok, checks }
    }

    /// kited `down`: remove everything an earlier run (this crate or a kited process, also a
    /// crashed one) left: filters by program name, ip rules/routes, sysctls, the dummy link, pins.
    /// Refused with `Error::Already` while a `Handle` of this process is running.
    pub fn cleanup(cfg: &Config) -> Result<(), Error> {
        if RUNNING.load(Ordering::SeqCst) {
            return Err(Error::Already("the data plane of this process is running: stop its handle".into()));
        }
        let o = Opts::from_config(&Config { uid_mode: UidMode::Off, direct_cn: false, ..cfg.clone() }, None)
            .map_err(Error::Config)?;
        crate::state::down(&o).map_err(|e| to_error(&e))
    }
}

impl Handle {
    /// Apply a new section: in place when only the uid list, the bypass list, the per-packet
    /// flags, the interface selection or stale-exit changed (`Config::needs_restart` false),
    /// else a full restart (detach, load, attach) on the worker. `enable: false` stops the data
    /// plane but keeps the handle; `enable: true` starts it again (and returns its start error).
    /// A change for a running worker returns once queued: its outcome shows in `status()` and
    /// in the events (`restart`, `error`).
    pub fn reload(&self, cfg: Config) -> Result<(), Error> {
        cfg.validate().map_err(Error::Config)?;
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        sink::set_files(cfg.log_file.clone(), cfg.events_file.clone());
        match (cfg.enable, g.worker.take()) {
            (false, Some(w)) => w.stop(),
            (false, None) => {}
            (true, None) => g.worker = Some(Worker::spawn(&cfg)?),
            (true, Some(w)) if w.thread.is_finished() => {
                let _ = w.thread.join();
                g.worker = Some(Worker::spawn(&cfg)?);
            }
            (true, Some(w)) => {
                w.ctl.send(Msg::Reload(Box::new(opts_of(&cfg)?)));
                g.worker = Some(w);
            }
        }
        g.cfg = cfg;
        Ok(())
    }

    /// Ask the worker for a resync now (kited's SIGHUP).
    pub fn resync(&self) {
        if let Some(w) = &self.inner.lock().unwrap_or_else(|e| e.into_inner()).worker {
            w.ctl.send(Msg::Resync);
        }
    }

    /// A snapshot for `GET /ebpf`.
    pub fn status(&self) -> Status {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut s = status_mut(|s| s.clone());
        s.running = s.running && g.worker.as_ref().is_some_and(|w| !w.thread.is_finished());
        if !s.running {
            s.healthy = false;
        }
        s.config = g.cfg.clone();
        s.events = sink::recent();
        if s.running {
            if let Ok(c) = steer::read_stats(&g.cfg.pin_dir) {
                s.counters = c.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
            }
        }
        s
    }

    /// Detach every filter, delete the ip rules/routes and the dummy link, restore sysctls,
    /// remove the map pins and join the worker thread.
    pub fn stop(self) -> Result<(), Error> {
        self.shutdown();
        Ok(())
    }

    fn shutdown(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(w) = g.worker.take() {
            w.stop();
        }
        if RUNNING.swap(false, Ordering::SeqCst) {
            sink::clear();
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

//! The listener's own rtnetlink monitors (B1b b.8): link / address / route (and on Android rule)
//! notifications, debounced, and the default interface they imply.
//!
//! sing-tun @6aa3075 (reF1nd, the version reF1nd/sing-box e04d310 ships; monitor_linux.go is
//! identical to @561a769, monitor_shared.go to @302c492) `monitor_linux.go::{NewNetworkUpdateMonitor, Start, loopRead, isNetworkUpdate,
//! loopUpdate, Close}` and `monitor_shared.go::{emit, defaultInterfaceMonitor.{Start,
//! delayCheckUpdate, postCheckUpdate, Close}}`, `monitor_linux_default.go::checkUpdate`
//! (the lookup itself is `core-ebpf-probe::default_iface`, which also does Android's rule-table
//! walk). concord's hooks give the default network only after `Engine::reset_network`
//! (`InterfaceUpdated`, interface_events.go:31); these are sing-box's owned-monitor path
//! (`startTCInterfaceMonitor` when `networkManager.NetworkMonitor() == nil`, line 148).
//!
//! Threads replace goroutines: one reader (blocking `recv` with a poll timeout so `close` is seen),
//! one debouncer, and one delayed-check timer for the default interface. Callbacks run on those
//! threads, never under a monitor lock.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use core_ebpf_maps::Errno;

use crate::assignment_store::errno_text;

pub const RTMGRP_LINK: u32 = 0x1;
pub const RTMGRP_IPV4_IFADDR: u32 = 0x10;
pub const RTMGRP_IPV4_ROUTE: u32 = 0x40;
pub const RTMGRP_IPV4_RULE: u32 = 0x80;
pub const RTMGRP_IPV6_IFADDR: u32 = 0x100;
pub const RTMGRP_IPV6_ROUTE: u32 = 0x400;
/// monitor_linux.go:92 `unix.RTNLGRP_TC`
pub const RTNLGRP_TC: i32 = 4;
pub const RTNLGRP_IPV6_RULE: u32 = 19;
/// monitor_linux.go:26 `netlinkReceiveBufferSize`
pub const NETLINK_RECEIVE_BUFFER_SIZE: i32 = 1 << 20;
/// monitor_linux.go:102 `loopUpdate(time.Second)`
pub const UPDATE_MIN_INTERVAL: Duration = Duration::from_secs(1);
/// monitor_shared.go:80 `time.AfterFunc(time.Second, m.postCheckUpdate)`
pub const DEFAULT_CHECK_DELAY: Duration = Duration::from_secs(1);

const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTA_GATEWAY: u16 = 5;
const RTA_OIF: u16 = 4;
const RTA_VIA: u16 = 18;
const RTMSG_LEN: usize = 12;
const NLMSG_HDRLEN: usize = 16;

/// monitor_linux.go:21-25, 74-76: the groups the monitor joins.
pub fn network_groups(android: bool) -> u32 {
    let mut groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE;
    if android {
        groups |= RTMGRP_IPV4_RULE | 1 << (RTNLGRP_IPV6_RULE - 1);
    }
    groups
}

/// monitor_linux.go:128 `isNetworkUpdate`: everything but a route change that only adds or removes
/// a gatewayless on-link prefix route is an update; an unparsable buffer counts as one.
///
/// The buffer is split as Go's `syscall.ParseNetlinkMessage` does (syscall/netlink_linux.go:125-146):
/// while at least a header's 16 bytes remain, a message whose length is under 16 or whose 4-aligned
/// length passes the end of the buffer is EINVAL (→ update, N2); fewer than 16 trailing bytes end
/// the loop without an error (N1). Every message is split before any is judged, so a malformed one
/// anywhere makes the buffer an update.
pub fn is_network_update(buffer: &[u8]) -> bool {
    let mut messages = Vec::new();
    let mut rest = buffer;
    while rest.len() >= NLMSG_HDRLEN {
        let len = u32::from_ne_bytes(rest[0..4].try_into().unwrap()) as usize;
        let ty = u16::from_ne_bytes(rest[4..6].try_into().unwrap());
        let aligned = len.saturating_add(3) & !3;
        if len < NLMSG_HDRLEN || aligned > rest.len() {
            return true;
        }
        messages.push((ty, &rest[NLMSG_HDRLEN..len]));
        rest = &rest[aligned..];
    }
    // syscall.ParseNetlinkMessage of an empty buffer yields no message: ContainsFunc is false
    messages.into_iter().any(|(ty, payload)| route_message_is_update(ty, payload))
}

fn route_message_is_update(ty: u16, payload: &[u8]) -> bool {
    if ty != RTM_NEWROUTE && ty != RTM_DELROUTE {
        return true;
    }
    // nl.DeserializeRtMsg reads the fixed header; a short payload reads as zeros upstream
    let dst_len = payload.get(1).copied().unwrap_or(0);
    if dst_len == 0 {
        return true;
    }
    if payload.len() < RTMSG_LEN {
        // Decision (review N4): keep `true`. Reference: sing-tun monitor_linux.go route branch —
        // Go slices `m.Data[SizeofRtMsg:]` past the end and panics (the whole process) on such a
        // payload with dst_len != 0, and may read stale bytes from the slice's capacity for
        // dst_len. Reason: a panic cannot be ported meaningfully; only malformed kernel input gets
        // here, and treating it as a network update errs on re-checking.
        return true;
    }
    let Some(types) = route_attribute_types(&payload[RTMSG_LEN..]) else { return true };
    let (mut has_interface, mut has_next_hop) = (false, false);
    for kind in types {
        match kind {
            RTA_OIF => has_interface = true,
            RTA_GATEWAY | RTA_VIA => has_next_hop = true,
            _ => {}
        }
    }
    has_interface && !has_next_hop
}

/// `syscall.ParseNetlinkRouteAttr` for a route message (syscall/netlink_linux.go:157-188): the raw
/// attribute types (no NLA_F_NESTED / NLA_F_NET_BYTEORDER masking: Go compares `Attr.Type` as it
/// is, N3); `None` for its EINVAL, an attribute shorter than 4 bytes or longer than what remains.
/// Its own parser rather than `probe::netlink::attributes`, which masks the type and stops quietly.
///
/// Decision: an attribute whose unaligned length fits but whose 4-aligned length passes the end is
/// `None` too, so the buffer is an update. Reference (NetProxy): NetProxy builds sing-box with
/// GOOS=android (NetProxy-Magisk .github/workflows/update-resources.yml:107, tests/ci_verify.sh:37),
/// and on android sing-tun's `loopRead` never calls `isNetworkUpdate` (monitor_linux.go:118): every
/// read, this buffer included, is an update — which our Android path does too ([`read_is_update`]
/// with `filter == false`). Reason: on the platform NetProxy runs on, such a buffer is observably
/// an update; only the non-Android path parses it, where Go's `b = b[rtaAlignOf(a.Len):]` panics
/// (the slice's low bound passes its length) and a panic cannot be ported.
fn route_attribute_types(mut b: &[u8]) -> Option<Vec<u16>> {
    let mut types = Vec::new();
    while b.len() >= 4 {
        let len = u16::from_ne_bytes(b[0..2].try_into().unwrap()) as usize;
        let ty = u16::from_ne_bytes(b[2..4].try_into().unwrap());
        if len < 4 || len > b.len() {
            return None;
        }
        types.push(ty);
        let aligned = (len + 3) & !3;
        if aligned > b.len() {
            return None;
        }
        b = &b[aligned..];
    }
    Some(types)
}

/// monitor_linux.go:157 `loopUpdate`: the first update is emitted at once and opens a one-second
/// window; updates inside it collapse into one emitted when it closes, which opens the next
/// window; a window that closes with nothing pending ends.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UpdateDebounce {
    window_open: bool,
    pending: bool,
}

impl UpdateDebounce {
    /// An update arrived: true when it is emitted now (the timer is then (re)started).
    pub fn on_update(&mut self) -> bool {
        if self.window_open {
            self.pending = true;
            return false;
        }
        self.window_open = true;
        true
    }

    /// The window closed: true when the collapsed update is emitted (a new window opens).
    pub fn on_timer(&mut self) -> bool {
        if self.pending {
            self.pending = false;
            return true;
        }
        self.window_open = false;
        false
    }

    pub fn window_open(&self) -> bool {
        self.window_open
    }
}

type Callback = Arc<dyn Fn() + Send + Sync>;

/// A registered callback (`*list.Element[...]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallbackId(u64);

#[derive(Default)]
struct Callbacks {
    next: AtomicU64,
    list: Mutex<Vec<(u64, Callback)>>,
}

impl Callbacks {
    fn register(&self, callback: Callback) -> CallbackId {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.list.lock().unwrap_or_else(|e| e.into_inner()).push((id, callback));
        CallbackId(id)
    }

    fn unregister(&self, id: CallbackId) {
        self.list.lock().unwrap_or_else(|e| e.into_inner()).retain(|(i, _)| *i != id.0);
    }

    fn len(&self) -> usize {
        self.list.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// monitor_shared.go:29 `emit`: copy under the lock, call outside it.
    fn emit(&self) {
        let callbacks: Vec<Callback> =
            self.list.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|(_, c)| c.clone()).collect();
        for c in callbacks {
            c();
        }
    }
}

/// tun.NetworkUpdateMonitor
pub trait NetworkUpdates: Send + Sync {
    fn register(&self, callback: Arc<dyn Fn() + Send + Sync>) -> CallbackId;
    fn unregister(&self, id: CallbackId);
}

/// The level of a monitor log line (`logger.Error` / `logger.Debug`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorLevel {
    Debug,
    Error,
}

/// What a monitor thread logs, with upstream's level.
pub type MonitorLog = Arc<dyn Fn(MonitorLevel, &str) + Send + Sync>;

/// monitor_linux.go `networkUpdateMonitor`.
pub struct NetworkUpdateMonitor {
    callbacks: Arc<Callbacks>,
    closed: Arc<AtomicBool>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    started: AtomicBool,
    log: MonitorLog,
    android: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MonitorError {
    /// monitor_linux.go:37 `ErrNetlinkBanned`
    NetlinkBanned,
    Os(String),
    Closed,
}

impl std::fmt::Display for MonitorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NetlinkBanned => f.write_str(
                "netlink socket in Android is banned by Google, use the root or system (ADB) user to run sing-box, or switch to the sing-box Android graphical interface client",
            ),
            Self::Os(m) => f.write_str(m),
            Self::Closed => f.write_str("file already closed"),
        }
    }
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn os_err(context: &str) -> MonitorError {
    MonitorError::Os(format!("{context}: {}", std::io::Error::last_os_error()))
}

fn netlink_socket(flags: i32) -> Result<OwnedFd, i32> {
    // SAFETY: plain socket(2); the fd is owned below.
    let fd = unsafe { libc::socket(libc::AF_NETLINK, flags, libc::NETLINK_ROUTE) };
    if fd < 0 {
        return Err(errno());
    }
    // SAFETY: fd is a fresh, valid descriptor nobody else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn bind_groups(fd: &OwnedFd, groups: u32) -> Result<(), i32> {
    // SAFETY: zeroed sockaddr_nl is a valid value; we set family and groups.
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    addr.nl_groups = groups;
    // SAFETY: addr outlives the call, length matches its type.
    let r = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as u32,
        )
    };
    if r < 0 {
        return Err(errno());
    }
    Ok(())
}

/// monitor_linux.go:73-88 (sing-tun @6aa3075): bind the network groups (Android adds the rule groups).
fn subscribe(fd: &OwnedFd, android: bool) -> Result<(), i32> {
    bind_groups(fd, network_groups(android))
}

/// monitor_linux.go:89-95 (sing-tun @6aa3075, the version reF1nd/sing-box e04d310 go.mod replaces
/// sing-tun with): on Android, after the groups are bound, also join RTNLGRP_TC. The membership is
/// optional: a refusal is logged at Debug ("TC notifications unavailable: <err>", the error as Go's
/// `unix.Errno` text) and Start goes on
/// with the existing subscriptions. Off Android nothing is joined.
fn join_tc_notifications(fd: &OwnedFd, android: bool, log: &MonitorLog) {
    if !android {
        return;
    }
    if let Err(e) = setsockopt_int(fd, libc::SOL_NETLINK, libc::NETLINK_ADD_MEMBERSHIP, RTNLGRP_TC) {
        log(MonitorLevel::Debug, &format!("TC notifications unavailable: {}", errno_text(Errno(e))));
    }
}

fn setsockopt_int(fd: &OwnedFd, level: i32, name: i32, value: i32) -> Result<(), i32> {
    // SAFETY: value is a c_int that outlives the call.
    let r = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            name,
            &value as *const i32 as *const libc::c_void,
            std::mem::size_of::<i32>() as u32,
        )
    };
    if r < 0 {
        return Err(errno());
    }
    Ok(())
}

impl NetworkUpdateMonitor {
    /// monitor_linux.go:45 `NewNetworkUpdateMonitor`: on Android, refuse when an unprivileged app
    /// cannot even bind a netlink route socket.
    pub fn new(android: bool, log: MonitorLog) -> Result<Arc<Self>, MonitorError> {
        if android {
            let fd = netlink_socket(libc::SOCK_DGRAM | libc::SOCK_CLOEXEC).map_err(|_| MonitorError::NetlinkBanned)?;
            bind_groups(&fd, 0).map_err(|_| MonitorError::NetlinkBanned)?;
        }
        Ok(Arc::new(Self {
            callbacks: Arc::default(),
            closed: Arc::default(),
            threads: Mutex::default(),
            started: AtomicBool::new(false),
            log,
            android,
        }))
    }

    /// monitor_linux.go:68 `Start`. A kernel (gVisor) that refuses the groups with EOPNOTSUPP or
    /// EACCES leaves the monitor silent instead of failing.
    pub fn start(&self) -> Result<(), MonitorError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(MonitorError::Closed);
        }
        if self.started.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let fd = netlink_socket(libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK)
            .map_err(|_| os_err("create netlink socket"))?;
        if let Err(e) = subscribe(&fd, self.android) {
            if e == libc::EOPNOTSUPP || e == libc::EACCES {
                return Ok(());
            }
            return Err(MonitorError::Os(format!("subscribe netlink groups: {}", errno_text(Errno(e)))));
        }
        join_tc_notifications(&fd, self.android, &self.log);
        if setsockopt_int(&fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, NETLINK_RECEIVE_BUFFER_SIZE).is_err() {
            let _ = setsockopt_int(&fd, libc::SOL_SOCKET, libc::SO_RCVBUF, NETLINK_RECEIVE_BUFFER_SIZE);
        }
        let (tx, rx) = mpsc::sync_channel::<()>(1);
        let reader = {
            let closed = self.closed.clone();
            let log = self.log.clone();
            let filter = !self.android;
            std::thread::Builder::new()
                .name("ebpf-netlink-read".into())
                .spawn(move || read_loop(fd, closed, log, filter, tx))
                .map_err(|e| MonitorError::Os(e.to_string()))?
        };
        let debouncer = {
            let closed = self.closed.clone();
            let callbacks = self.callbacks.clone();
            std::thread::Builder::new()
                .name("ebpf-netlink-update".into())
                .spawn(move || update_loop(rx, closed, UPDATE_MIN_INTERVAL, move || callbacks.emit()))
                .map_err(|e| MonitorError::Os(e.to_string()))?
        };
        self.threads.lock().unwrap_or_else(|e| e.into_inner()).extend([reader, debouncer]);
        Ok(())
    }

    /// monitor_linux.go:190 `Close`: a second close is `os.ErrClosed`.
    pub fn close(&self) -> Result<(), MonitorError> {
        if self.closed.swap(true, Ordering::AcqRel) {
            return Err(MonitorError::Closed);
        }
        let threads = std::mem::take(&mut *self.threads.lock().unwrap_or_else(|e| e.into_inner()));
        for t in threads {
            let _ = t.join();
        }
        Ok(())
    }

    pub fn callback_count(&self) -> usize {
        self.callbacks.len()
    }
}

impl NetworkUpdates for NetworkUpdateMonitor {
    fn register(&self, callback: Arc<dyn Fn() + Send + Sync>) -> CallbackId {
        self.callbacks.register(callback)
    }

    fn unregister(&self, id: CallbackId) {
        self.callbacks.unregister(id)
    }
}

impl Drop for NetworkUpdateMonitor {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

const POLL_INTERVAL_MS: i32 = 200;

/// monitor_linux.go:106 `loopRead`: ENOBUFS (receive overrun) still means "something changed".
fn read_loop(fd: OwnedFd, closed: Arc<AtomicBool>, log: MonitorLog, filter: bool, updates: mpsc::SyncSender<()>) {
    // SAFETY: getpagesize has no preconditions.
    let mut buffer = vec![0u8; unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as usize];
    loop {
        if closed.load(Ordering::Acquire) {
            return;
        }
        let mut pfd = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd.
        let r = unsafe { libc::poll(&mut pfd, 1, POLL_INTERVAL_MS) };
        if r == 0 || (r < 0 && errno() == libc::EINTR) {
            continue;
        }
        // SAFETY: buffer is valid for its length.
        let n = unsafe { libc::recv(fd.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len(), 0) };
        let read_ok = match read_step(n, if n < 0 { Some(errno()) } else { None }) {
            ReadStep::Retry => continue,
            ReadStep::Process { read_ok } => read_ok,
            ReadStep::Fail(message) => {
                if !closed.load(Ordering::Acquire) {
                    log(MonitorLevel::Error, &message);
                }
                return;
            }
        };
        if !read_is_update(read_ok, filter, &buffer[..n.max(0) as usize]) {
            continue;
        }
        let _ = updates.try_send(());
    }
}

/// What one `recv` on the monitor socket leads to.
#[derive(Debug, PartialEq, Eq)]
enum ReadStep {
    /// EAGAIN / EINTR: Go's `os.File.Read` waits in the poller and retries EINTR itself.
    Retry,
    /// Data, or ENOBUFS (`read_ok == false`, monitor_linux.go:110 `!errors.Is(err, unix.ENOBUFS)`).
    Process { read_ok: bool },
    /// monitor_linux.go:110-116: any other error ends the loop with `read netlink socket: ` + err.
    Fail(String),
}

/// monitor_linux.go:100,108-116 (6aa3075): the socket is `os.NewFile(fd, "netlink")`, so a failed
/// read is an `*os.PathError` reading `read netlink: <errno>`, and a 0-byte read on a non-empty
/// buffer is `io.EOF` (poll.FD ZeroReadIsEOF; os.File.wrapErr leaves EOF unwrapped).
fn read_step(n: isize, err: Option<i32>) -> ReadStep {
    match err {
        Some(libc::EAGAIN) | Some(libc::EINTR) => ReadStep::Retry,
        Some(libc::ENOBUFS) => ReadStep::Process { read_ok: false },
        Some(e) => ReadStep::Fail(format!("read netlink socket: read netlink: {}", errno_text(Errno(e)))),
        None if n == 0 => ReadStep::Fail("read netlink socket: EOF".to_owned()),
        None => ReadStep::Process { read_ok: true },
    }
}

/// monitor_linux.go:118 `if err == nil && runtime.GOOS != "android" && !isNetworkUpdate(buffer[:n])
/// { continue }`: `filter` is `!android`; a read that failed with ENOBUFS (`read_ok == false`) and
/// every read on Android are updates without looking at the buffer.
fn read_is_update(read_ok: bool, filter: bool, buffer: &[u8]) -> bool {
    !(read_ok && filter && !is_network_update(buffer))
}

/// The debouncer thread around [`UpdateDebounce`].
fn update_loop(rx: mpsc::Receiver<()>, closed: Arc<AtomicBool>, min: Duration, emit: impl Fn()) {
    let mut state = UpdateDebounce::default();
    let mut deadline: Option<Instant> = None;
    loop {
        if closed.load(Ordering::Acquire) {
            return;
        }
        let wait = match deadline {
            Some(d) => d.saturating_duration_since(Instant::now()).min(Duration::from_millis(POLL_INTERVAL_MS as u64)),
            None => Duration::from_millis(POLL_INTERVAL_MS as u64),
        };
        match rx.recv_timeout(wait) {
            Ok(()) => {
                if state.on_update() {
                    emit();
                    deadline = Some(Instant::now() + min);
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if deadline.is_some_and(|d| d <= Instant::now()) {
                    if state.on_timer() {
                        emit();
                        deadline = Some(Instant::now() + min);
                    } else {
                        deadline = None;
                    }
                }
            }
        }
    }
}

/// The default interface as the monitor compares it: index and name. sing-tun's `InterfaceChanged`
/// (monitor.go:47) also compares MTU, flags, hardware address and addresses; the TC loop only
/// reads the name (`defaultInterfaceUpdated`), so a change of those alone emits nothing here
/// (difference, recorded in the behaviour list).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultInterface {
    pub index: u32,
    pub name: String,
}

/// The default-route lookup (`checkDefaultRoute` / Android's rule walk): `Ok(None)` is
/// `ErrNoRoute`.
pub type DefaultLookup = Arc<dyn Fn() -> Result<Option<DefaultInterface>, String> + Send + Sync>;

/// A default-interface change (`DefaultInterfaceUpdateCallback`), None when the route is gone.
pub type DefaultCallback = Arc<dyn Fn(Option<&DefaultInterface>) + Send + Sync>;

type TimerSignal = Arc<(Mutex<bool>, std::sync::Condvar)>;

#[derive(Default)]
struct DefaultState {
    current: Option<DefaultInterface>,
    no_route: bool,
    /// the delayed check's deadline (`checkUpdateTimer`)
    check_at: Option<Instant>,
    callbacks: Vec<(u64, DefaultCallback)>,
    next_id: u64,
    element: Option<CallbackId>,
}

/// monitor_shared.go:38-53 `defaultInterfaceMonitor` (sing-tun @6aa3075): re-checks the default
/// route one second after the last network update and calls back on a change.
///
/// Decision (review, closing behaviour): as monitor_shared.go:38-110 there is no closed flag.
/// `close` only unregisters the network callback (:105-110); an armed check still runs and a
/// failing check still re-arms itself every second until one succeeds (:81-103, :71-79). Like
/// Go's `time.AfterFunc`, which holds the monitor until it fires, the timer thread keeps the
/// monitor alive while a check is armed and lets it go when nothing is armed.
pub struct DefaultInterfaceMonitor {
    state: Mutex<DefaultState>,
    /// `checkAccess`: one check at a time.
    check: Mutex<()>,
    lookup: DefaultLookup,
    log: MonitorLog,
    timer: Mutex<Option<(JoinHandle<()>, TimerSignal)>>,
    me: std::sync::Weak<Self>,
    /// The monitor as the armed check holds it (the `time.AfterFunc` closure's `m`), from
    /// `delay_check_update` until the timer runs the check.
    armed: Mutex<Option<Arc<Self>>>,
}

impl DefaultInterfaceMonitor {
    pub fn new(lookup: DefaultLookup, log: MonitorLog) -> Arc<Self> {
        Arc::new_cyclic(|me| Self {
            state: Mutex::default(),
            check: Mutex::default(),
            lookup,
            log,
            timer: Mutex::default(),
            me: me.clone(),
            armed: Mutex::default(),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, DefaultState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// monitor_shared.go:65-69 `Start`: subscribe, then check synchronously once.
    pub fn start(self: &Arc<Self>, network: &dyn NetworkUpdates) {
        let weak = Arc::downgrade(self);
        let id = network.register(Arc::new(move || {
            if let Some(m) = weak.upgrade() {
                m.delay_check_update();
            }
        }));
        self.lock().element = Some(id);
        self.start_timer_thread();
        self.post_check_update();
    }

    fn start_timer_thread(self: &Arc<Self>) {
        let signal: TimerSignal = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let weak = Arc::downgrade(self);
        let sig = signal.clone();
        let handle = std::thread::Builder::new().name("ebpf-default-iface".into()).spawn(move || {
            loop {
                let Some(m) = weak.upgrade() else { return };
                let due = m.lock().check_at;
                let now = Instant::now();
                if due.is_some_and(|d| d <= now) {
                    m.lock().check_at = None;
                    let held = m.armed.lock().unwrap_or_else(|e| e.into_inner()).take();
                    m.post_check_update();
                    drop(held);
                    continue;
                }
                // the thread itself never holds the monitor while waiting: an armed check is held by
                // `armed`; an idle thread is woken by `kick_timer` or by the monitor's drop
                drop(m);
                let (lock, cvar) = &*sig;
                let woke = lock.lock().unwrap_or_else(|e| e.into_inner());
                let mut woke = match due {
                    Some(d) => cvar.wait_timeout_while(woke, d - now, |w| !*w).unwrap_or_else(|e| e.into_inner()).0,
                    None => cvar.wait_while(woke, |w| !*w).unwrap_or_else(|e| e.into_inner()),
                };
                *woke = false;
            }
        });
        if let Ok(h) = handle {
            *self.timer.lock().unwrap_or_else(|e| e.into_inner()) = Some((h, signal));
        }
    }

    fn kick_timer(&self) {
        if let Some((_, sig)) = self.timer.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            *sig.0.lock().unwrap_or_else(|e| e.into_inner()) = true;
            sig.1.notify_all();
        }
    }

    /// monitor_shared.go:71-79 `delayCheckUpdate`: (re)arms the one-second check, closed or not.
    pub fn delay_check_update(&self) {
        self.lock().check_at = Some(Instant::now() + DEFAULT_CHECK_DELAY);
        // Only a running timer thread ever releases `armed`, so a monitor that was never started
        // (no thread: the check is run by its owner) must not hold itself (review §8).
        let hold =
            if self.timer.lock().unwrap_or_else(|e| e.into_inner()).is_some() { self.me.upgrade() } else { None };
        let previous = std::mem::replace(&mut *self.armed.lock().unwrap_or_else(|e| e.into_inner()), hold);
        drop(previous);
        self.kick_timer();
    }

    /// The armed check deadline (tests, diagnostics).
    pub fn pending_check(&self) -> Option<Instant> {
        self.lock().check_at
    }

    /// monitor_shared.go:81-103 `postCheckUpdate` + monitor_linux_default.go `checkUpdate`;
    /// runs after `close` too (no closed check upstream).
    pub fn post_check_update(&self) {
        let _check = self.check.lock().unwrap_or_else(|e| e.into_inner());
        match (self.lookup)() {
            Ok(None) => {
                let emit = {
                    let mut s = self.lock();
                    if s.no_route {
                        false
                    } else {
                        s.no_route = true;
                        s.current = None;
                        true
                    }
                };
                if emit {
                    self.emit(None);
                }
            }
            Err(e) => {
                (self.log)(MonitorLevel::Error, &format!("check interface: {e}"));
                self.delay_check_update();
            }
            Ok(Some(new)) => {
                let changed = {
                    let mut s = self.lock();
                    s.no_route = false;
                    let old = s.current.replace(new.clone());
                    old.as_ref() != Some(&new)
                };
                if changed {
                    self.emit(Some(&new));
                }
            }
        }
    }

    fn emit(&self, iface: Option<&DefaultInterface>) {
        let callbacks: Vec<DefaultCallback> = self.lock().callbacks.iter().map(|(_, c)| c.clone()).collect();
        for c in callbacks {
            c(iface);
        }
    }

    pub fn default_interface(&self) -> Option<DefaultInterface> {
        self.lock().current.clone()
    }

    pub fn register(&self, callback: DefaultCallback) -> CallbackId {
        let mut s = self.lock();
        let id = s.next_id;
        s.next_id += 1;
        s.callbacks.push((id, callback));
        CallbackId(id)
    }

    pub fn unregister(&self, id: CallbackId) {
        self.lock().callbacks.retain(|(i, _)| *i != id.0);
    }

    pub fn callback_count(&self) -> usize {
        self.lock().callbacks.len()
    }

    /// monitor_shared.go:105-110 `Close`: only unregisters the network callback (when `start`
    /// registered one); the armed check and its retries are left running, and callbacks stay.
    pub fn close(&self, network: &dyn NetworkUpdates) {
        let element = self.lock().element.take();
        if let Some(id) = element {
            network.unregister(id);
        }
    }
}

/// interface_events.go:274-280 `currentDefaultInterfaceName`: the default interface the monitor
/// holds, through `hostDefaultInterfaceName` (:282-288; a delivery pair's host end is empty).
/// concord has no core monitor that keeps the value current between calls, so the caller's
/// listener-lifetime monitor is checked once first (`postCheckUpdate`, monitor_shared.go:87-115):
/// a new default replaces the held one, `ErrNoRoute` clears it, and a failed check is logged
/// ("check interface: ") and keeps the previous one (inferred, docs/open-questions.md Q-D2).
pub fn current_default_interface_name(monitor: &DefaultInterfaceMonitor) -> String {
    monitor.post_check_update();
    let current = monitor.default_interface();
    crate::interfaces::host_default_interface_name(current.as_ref().map(|i| i.name.as_str())).to_string()
}

impl Drop for DefaultInterfaceMonitor {
    fn drop(&mut self) {
        // wake an idle timer thread so it sees the monitor is gone and exits
        self.kick_timer();
    }
}

#[cfg(test)]
mod tests;

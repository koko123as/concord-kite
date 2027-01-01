//! The production [`crate::delivery::DeliveryKernel`] (b.2 B2, part 5): the TC network namespace,
//! the udev settle and [`ProdDeliveryKernel`], which puts parts 1-4 behind the trait.
//!
//! Behaviour list (one test each, in `delivery_prod_tests.rs`; `ns` / `udev` = sing-ebpf @57b271b
//! runtime/tc_namespace.go / tc_udev.go, `iso` = runtime/tc_isolated_delivery.go):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | DK13 | `tcUdevAddedInterface`: a libudev monitor message (prefix "libudev\0", big-endian magic 0xfeedcafe, native header size / properties offset / length, offset ≥ 40, in bounds) names an interface only for ACTION=add, SUBSYSTEM=net and a non-empty INTERFACE | udev:139-174 |
//! | DK14 | `beginTCUdevSettle` subscribes only when /run/udev/control exists and the thread's namespace is PID 1's (none otherwise: Android, containers); `wait` reads until every name was added or the timeout (3 s) passed, EINTR / ENOBUFS retried, any other receive error back to poll, a poll error other than EINTR ends it; `close` releases it, twice is harmless | udev:14-20, 57-137 |
//! | DK15 | `TCNamespace.with`: a nil namespace is "TC network namespace is required", a closed one `os.ErrClosed` ("file already closed"); the block runs on a thread switched into the namespace that never returns to the caller's (`runTCNamespaceThread`: a thread left in a foreign namespace is never reused), the caller's own namespace untouched; `Close` waits for running blocks, then closes the handle once | ns:62-72, 74-126, 128-140 |
//! | DK16 | `NewTCNamespace`: a fresh namespace (on its own thread) whose loopback is set up, the handle kept; an error is "create TC socket-assignment network namespace: …" | ns:22-43 |
//! | DK17 | [`ProdDeliveryKernel`]: each trait call is parts 1-4's call, made in the namespace between `enter_namespace` and `leave_namespace` and in the caller's otherwise; `add_pair` holds the namespace open (`Ok(false)` once closed) and passes its handle as the peer's namespace | iso:93-128 |

use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use core_ebpf_probe::go_errno::go_errno_text;

use crate::delivery::{DeliveryKernel, DeliveryLinkInfo, DeliveryRoute, Family, LinkAddress, Neighbor, PairRequest};
use crate::delivery_kernel as dk;
use crate::delivery_netlink as dn;
use crate::error::{KernelError, TcError};

/// udev:19 `tcUdevSettleTimeout`
pub const TC_UDEV_SETTLE_TIMEOUT: Duration = Duration::from_secs(3);
const TC_UDEV_CONTROL_SOCKET: &str = "/run/udev/control";
const TC_UDEV_MONITOR_GROUP: u32 = 2;
const TC_UDEV_MONITOR_BUFFER_SIZE: libc::c_int = 1 << 20;
const TC_UDEV_MONITOR_HEADER_SIZE: u64 = 40;
const TC_UDEV_MONITOR_MAGIC: u32 = 0xfeedcafe;

/// DK13: udev:139-174 `tcUdevAddedInterface`. The name is returned as its raw bytes, like Go's
/// `string(value)` (tc_udev.go:174), which keeps bytes that are not valid UTF-8 as they are.
pub fn tc_udev_added_interface(message: &[u8]) -> Option<Vec<u8>> {
    if (message.len() as u64) < TC_UDEV_MONITOR_HEADER_SIZE || !message.starts_with(b"libudev\0") {
        return None;
    }
    if u32::from_be_bytes(message[8..12].try_into().unwrap()) != TC_UDEV_MONITOR_MAGIC {
        return None;
    }
    let offset = u32::from_ne_bytes(message[16..20].try_into().unwrap()) as u64;
    let length = u32::from_ne_bytes(message[20..24].try_into().unwrap()) as u64;
    if offset < TC_UDEV_MONITOR_HEADER_SIZE || offset + length > message.len() as u64 {
        return None;
    }
    let (mut action, mut subsystem, mut interface) = (&b""[..], &b""[..], &b""[..]);
    for property in message[offset as usize..(offset + length) as usize].split(|&b| b == 0) {
        let Some(eq) = property.iter().position(|&b| b == b'=') else {
            continue;
        };
        let (key, value) = (&property[..eq], &property[eq + 1..]);
        match key {
            b"ACTION" => action = value,
            b"SUBSYSTEM" => subsystem = value,
            b"INTERFACE" => interface = value,
            _ => {}
        }
    }
    if action != b"add" || subsystem != b"net" || interface.is_empty() {
        return None;
    }
    Some(interface.to_vec())
}

fn same_inode(a: &str, b: &str) -> bool {
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(a), Ok(b)) => {
            use std::os::unix::fs::MetadataExt;
            a.dev() == b.dev() && a.ino() == b.ino()
        }
        _ => false,
    }
}

/// DK14: udev:86-95 `tcUdevManagesNetworkNamespace`.
pub fn tc_udev_manages_network_namespace() -> bool {
    std::path::Path::new(TC_UDEV_CONTROL_SOCKET).exists() && same_inode("/proc/thread-self/ns/net", "/proc/1/ns/net")
}

/// DK14: udev:44-55 `tcUdevSettle`.
#[derive(Debug)]
pub struct TcUdevSettle {
    fd: Option<OwnedFd>,
    pending: Vec<String>,
}

/// DK14: udev:57-79 `beginTCUdevSettle`; `None` when udevd does not manage this namespace or the
/// subscription fails.
pub fn begin_tc_udev_settle(names: &[&str]) -> Option<TcUdevSettle> {
    if !tc_udev_manages_network_namespace() {
        return None;
    }
    use std::os::fd::FromRawFd;
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::NETLINK_KOBJECT_UEVENT,
        )
    };
    if raw < 0 {
        return None;
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let size = TC_UDEV_MONITOR_BUFFER_SIZE;
    let set = |opt| unsafe { libc::setsockopt(raw, libc::SOL_SOCKET, opt, (&size as *const libc::c_int).cast(), 4) };
    if set(libc::SO_RCVBUFFORCE) != 0 {
        set(libc::SO_RCVBUF);
    }
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    addr.nl_groups = TC_UDEV_MONITOR_GROUP;
    let len = std::mem::size_of::<libc::sockaddr_nl>() as u32;
    if unsafe { libc::bind(raw, (&addr as *const libc::sockaddr_nl).cast(), len) } != 0 {
        return None;
    }
    let mut pending: Vec<String> = Vec::new();
    for n in names {
        if !pending.iter().any(|p| p == n) {
            pending.push((*n).to_owned());
        }
    }
    Some(TcUdevSettle { fd: Some(fd), pending })
}

impl TcUdevSettle {
    /// DK14: udev:101-128 `wait`; releases the subscription either way.
    pub fn wait(&mut self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut buffer = vec![0u8; 16 << 10];
        while let (false, Some(fd)) = (self.pending.is_empty(), self.fd.as_ref()) {
            let raw = fd.as_raw_fd();
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let mut poll = libc::pollfd { fd: raw, events: libc::POLLIN, revents: 0 };
            let ms = (remaining.as_millis() as libc::c_int).saturating_add(1);
            if unsafe { libc::poll(&mut poll, 1, ms) } < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
            while !self.pending.is_empty() {
                let n = unsafe { libc::recv(raw, buffer.as_mut_ptr().cast(), buffer.len(), 0) };
                if n < 0 {
                    // ENOBUFS reports that older events were dropped; any other error (EAGAIN:
                    // nothing more yet) goes back to poll (udev:117-125)
                    if matches!(std::io::Error::last_os_error().raw_os_error(), Some(libc::EINTR | libc::ENOBUFS)) {
                        continue;
                    }
                    break;
                }
                if let Some(name) = tc_udev_added_interface(&buffer[..n as usize]) {
                    self.pending.retain(|p| p.as_bytes() != name.as_slice());
                }
            }
        }
        self.close();
    }

    /// DK14: udev:130-136 `close`.
    pub fn close(&mut self) {
        self.fd = None;
    }

    pub fn is_open(&self) -> bool {
        self.fd.is_some()
    }
}

#[derive(Debug)]
struct NamespaceState {
    open: bool,
    readers: usize,
    handle: Option<OwnedFd>,
}

/// DK15: ns:14-18 `TCNamespace`: the namespace handle behind a read / write lock.
#[derive(Debug)]
pub struct TcNamespace {
    state: Mutex<NamespaceState>,
    idle: Condvar,
}

/// The namespace's read lock, held from `enter` to `leave` (`access.RLock`).
#[derive(Debug)]
pub struct NamespaceGuard<'a> {
    namespace: &'a TcNamespace,
    fd: i32,
}

impl NamespaceGuard<'_> {
    /// The namespace handle (`n.handle`).
    pub fn fd(&self) -> i32 {
        self.fd
    }

    /// Keep the read lock past the guard (an [`OwnedNamespaceGuard`] releases it).
    fn leak(self) -> i32 {
        let fd = self.fd;
        std::mem::forget(self);
        fd
    }
}

impl Drop for NamespaceGuard<'_> {
    fn drop(&mut self) {
        self.namespace.release();
    }
}

/// [`NamespaceGuard`] over a shared namespace, so a kernel that owns its handle can hold it while
/// entered (the plane keeps the caller's namespace as `Arc`, `TCRuntimeConfig.Namespace`).
#[derive(Debug)]
pub struct OwnedNamespaceGuard {
    namespace: Arc<TcNamespace>,
    fd: i32,
}

impl OwnedNamespaceGuard {
    pub fn fd(&self) -> i32 {
        self.fd
    }
}

impl Drop for OwnedNamespaceGuard {
    fn drop(&mut self) {
        self.namespace.release();
    }
}

fn closed() -> TcError {
    // os.ErrClosed
    TcError::kernel("file already closed")
}

/// DK16: vishvananda/netns netns_linux.go:35-45, 101-105 return the bare `unix.Errno` of
/// setns/unshare/open, so the text is Go's `Errno.Error()` ("operation not permitted").
pub(crate) fn last_errno() -> KernelError {
    let errno = std::io::Error::last_os_error().raw_os_error();
    KernelError { errno, message: go_errno_text(errno.unwrap_or(0) as i64) }
}

#[cfg(test)]
pub(crate) fn last_errno_for_test(errno: i32) -> KernelError {
    unsafe { *libc::__errno_location() = errno };
    last_errno()
}

/// DK15: run `block` on a fresh thread switched into the namespace `fd`; the thread exits with it,
/// so it never runs anything else (ns:74-126).
pub fn run_in_namespace<T: Send>(fd: i32, block: impl FnOnce() -> T + Send) -> Result<T, KernelError> {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                if fd >= 0 && unsafe { libc::setns(fd, libc::CLONE_NEWNET) } != 0 {
                    return Err(last_errno());
                }
                Ok(block())
            })
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

impl TcNamespace {
    /// A namespace over an open handle.
    pub fn from_handle(handle: OwnedFd) -> Self {
        TcNamespace {
            state: Mutex::new(NamespaceState { open: true, readers: 0, handle: Some(handle) }),
            idle: Condvar::new(),
        }
    }

    /// DK16: ns:22-43 `NewTCNamespace`.
    pub fn new() -> Result<Self, TcError> {
        let made = run_in_namespace(-1, || -> Result<OwnedFd, KernelError> {
            use std::os::fd::FromRawFd;
            if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
                return Err(last_errno());
            }
            let raw = unsafe { libc::open(c"/proc/thread-self/ns/net".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if raw < 0 {
                return Err(last_errno());
            }
            let handle = unsafe { OwnedFd::from_raw_fd(raw) };
            let lo = dk::delivery_link_by_name("lo")?
                .ok_or_else(|| KernelError { errno: Some(libc::ENODEV), message: "Link not found".into() })?;
            dk::execute_link_request(&dk::link_set_up_request(lo.index))?;
            Ok(handle)
        });
        match made.and_then(|r| r) {
            Ok(handle) => Ok(TcNamespace::from_handle(handle)),
            Err(e) => Err(TcError::kernel(e.message).cause("create TC socket-assignment network namespace")),
        }
    }

    /// `access.RLock` with the `open` check: the guard keeps `Close` waiting.
    pub fn acquire(&self) -> Result<NamespaceGuard<'_>, TcError> {
        let mut s = self.state.lock().unwrap();
        if !s.open {
            return Err(closed());
        }
        s.readers += 1;
        let fd = s.handle.as_ref().map_or(-1, |h| h.as_raw_fd());
        Ok(NamespaceGuard { namespace: self, fd })
    }

    /// [`acquire`](Self::acquire) holding a reference to the shared namespace.
    pub fn acquire_owned(self: &Arc<Self>) -> Result<OwnedNamespaceGuard, TcError> {
        let fd = self.acquire()?.leak();
        Ok(OwnedNamespaceGuard { namespace: self.clone(), fd })
    }

    fn release(&self) {
        let mut s = self.state.lock().unwrap();
        s.readers -= 1;
        self.idle.notify_all();
    }

    /// DK15: ns:62-72 `with`.
    pub fn with<T: Send>(&self, block: impl FnOnce() -> Result<T, TcError> + Send) -> Result<T, TcError> {
        let guard = self.acquire()?;
        let fd = guard.fd();
        let r = run_in_namespace(fd, block).map_err(|e| TcError::kernel(e.message))?;
        drop(guard);
        r
    }

    pub fn is_open(&self) -> bool {
        self.state.lock().unwrap().open
    }

    /// tc_namespace.go:50-59 `Path`: `/proc/<pid>/fd/<handle>` while open, empty once closed
    /// (read by `TCDiagnostics`, T2 of tc_diagnostics.rs).
    pub fn path(&self) -> String {
        use std::os::fd::AsRawFd;
        let s = self.state.lock().unwrap();
        match (&s.handle, s.open) {
            (Some(h), true) => format!("/proc/{}/fd/{}", std::process::id(), h.as_raw_fd()),
            _ => String::new(),
        }
    }

    /// DK15: ns:128-140 `Close`.
    pub fn close(&self) -> Result<(), TcError> {
        let mut s = self.state.lock().unwrap();
        while s.readers > 0 {
            s = self.idle.wait(s).unwrap();
        }
        if !s.open {
            return Ok(());
        }
        s.open = false;
        s.handle = None;
        Ok(())
    }
}

/// DK15: `TCNamespace.with` when the data plane has no namespace (`n == nil`).
pub fn namespace_required() -> TcError {
    TcError::kernel("TC network namespace is required")
}

/// DK17: the delivery link's kernel, over a TC namespace.
pub struct ProdDeliveryKernel {
    namespace: Option<Arc<TcNamespace>>,
    entered: Option<OwnedNamespaceGuard>,
    udev: Option<TcUdevSettle>,
}

impl ProdDeliveryKernel {
    pub fn new(namespace: Option<Arc<TcNamespace>>) -> Self {
        ProdDeliveryKernel { namespace, entered: None, udev: None }
    }

    /// Whether calls run in the namespace now.
    pub fn in_namespace(&self) -> bool {
        self.entered.is_some()
    }

    /// The namespace handle while entered (`n.handle` inside `with`).
    pub fn entered_namespace_fd(&self) -> Option<i32> {
        self.entered.as_ref().map(OwnedNamespaceGuard::fd)
    }

    /// The TC namespace this kernel works with, if any.
    pub fn namespace_handle(&self) -> Option<&TcNamespace> {
        self.namespace.as_deref()
    }

    /// Run a call in the namespace while entered, in the caller's namespace otherwise.
    pub fn run<T: Send>(&self, call: impl FnOnce() -> Result<T, KernelError> + Send) -> Result<T, KernelError> {
        match &self.entered {
            Some(guard) => run_in_namespace(guard.fd(), call)?,
            None => call(),
        }
    }
}

impl DeliveryKernel for ProdDeliveryKernel {
    fn link_by_name(&mut self, name: &str) -> Result<Option<DeliveryLinkInfo>, KernelError> {
        self.run(|| dk::delivery_link_by_name(name))
    }
    fn pid(&self) -> u32 {
        dk::process_id()
    }
    fn next_sequence(&mut self) -> u32 {
        dk::next_tc_veth_sequence()
    }
    fn random_bytes(&mut self) -> Result<[u8; 6], KernelError> {
        dk::random_bytes()
    }
    fn udev_begin(&mut self, name: &str) {
        self.udev = begin_tc_udev_settle(&[name]);
    }
    fn udev_wait(&mut self) {
        if let Some(mut u) = self.udev.take() {
            u.wait(TC_UDEV_SETTLE_TIMEOUT);
        }
    }
    fn udev_close(&mut self) {
        if let Some(mut u) = self.udev.take() {
            u.close();
        }
    }
    fn add_pair(&mut self, request: &PairRequest) -> Result<bool, KernelError> {
        let Some(namespace) = self.namespace.as_deref() else {
            return Ok(false);
        };
        let Ok(guard) = namespace.acquire() else {
            return Ok(false);
        };
        let fd = guard.fd();
        self.run(|| dn::add_pair_with(request, fd, |r| dn::send(r, 0)))?;
        Ok(true)
    }
    fn set_dormant(&mut self, index: i32) -> Result<(), KernelError> {
        self.run(|| dk::execute_link_request(&dk::dormant_request(index)))
    }
    fn link_set_up(&mut self, index: i32) -> Result<(), KernelError> {
        self.run(|| dk::execute_link_request(&dk::link_set_up_request(index)))
    }
    fn link_del(&mut self, index: i32) -> Result<(), KernelError> {
        self.run(|| dk::execute_link_request(&dk::link_del_request(index)))
    }
    fn enter_namespace(&mut self) -> Result<(), TcError> {
        let namespace = self.namespace.as_ref().ok_or_else(namespace_required)?;
        self.entered = Some(namespace.acquire_owned()?);
        Ok(())
    }
    fn leave_namespace(&mut self) {
        self.entered = None;
    }
    fn read_file(&mut self, path: &str) -> Result<String, KernelError> {
        self.run(|| dk::read_sysctl_file(path))
    }
    fn write_file(&mut self, path: &str, value: &str) -> Result<(), KernelError> {
        self.run(|| dk::write_sysctl_file(path, value))
    }
    fn addr_list(&mut self, index: i32, family: Family) -> Result<Vec<LinkAddress>, KernelError> {
        self.run(|| dn::addr_list(index, family))
    }
    fn interface_addresses(&mut self, index: i32, family: Family) -> Result<Vec<LinkAddress>, KernelError> {
        self.run(|| dn::interface_addresses(index, family))
    }
    fn addr_add(&mut self, index: i32, address: LinkAddress) -> Result<(), KernelError> {
        self.run(|| dn::addr_change(index, address, true))
    }
    fn addr_del(&mut self, index: i32, address: LinkAddress) -> Result<(), KernelError> {
        self.run(|| dn::addr_change(index, address, false))
    }
    fn neigh_list(&mut self, index: i32, family: Family) -> Result<Vec<Neighbor>, KernelError> {
        self.run(|| dn::neigh_list(index, family))
    }
    fn neigh_set(&mut self, neighbor: &Neighbor) -> Result<(), KernelError> {
        self.run(|| dn::neigh_set(neighbor))
    }
    fn route_list_main(&mut self, family: Family) -> Result<Vec<DeliveryRoute>, KernelError> {
        self.run(|| dn::route_list_main(family))
    }
    fn route_replace(&mut self, route: &DeliveryRoute) -> Result<(), KernelError> {
        self.run(|| dn::route_change(route, true))
    }
    fn interface_routes(&mut self, index: i32, family: Family) -> Result<Vec<DeliveryRoute>, KernelError> {
        self.run(|| dn::interface_routes(index, family))
    }
    fn route_del(&mut self, route: &DeliveryRoute) -> Result<(), KernelError> {
        self.run(|| dn::route_change(route, false))
    }
}

#[cfg(test)]
#[path = "delivery_prod_tests.rs"]
mod tests;

//! Shared helpers of the privileged (`#[ignore]`, `KITE_EBPF_PRIV=1`) tests, from sing-ebpf
//! c897f17c110c `internal/core/integration_test.go::requireEBPFIntegration` and
//! `cgroup_integration_test.go::{createIntegrationCgroup, moveCurrentProcessToCgroup}`.
//!
//! Run them alone as root: `KITE_EBPF_PRIV=1 cargo test -p core-ebpf-selfbypass -- --ignored
//! --test-threads=1` (release.yml sudo job). Without `KITE_EBPF_PRIV=1` they return early like
//! upstream's skip.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use crate::RawSock;

/// integration_test.go::requireEBPFIntegration
pub fn require_ebpf_integration(action: &str) -> bool {
    if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
        eprintln!("set KITE_EBPF_PRIV=1 to {action}");
        return false;
    }
    assert_eq!(unsafe { libc::geteuid() }, 0, "eBPF integration test requires root");
    true
}

/// A dedicated cgroup v2 child holding the test process; dropping it moves the process back to
/// the cgroup it came from and removes the child.
pub struct DedicatedCgroup {
    pub path: String,
    original: String,
}

impl Drop for DedicatedCgroup {
    fn drop(&mut self) {
        let _ = std::fs::write(format!("{}/cgroup.procs", self.original), std::process::id().to_string());
        let _ = std::fs::remove_dir(&self.path);
    }
}

/// cgroup_integration_test.go::createIntegrationCgroup + moveCurrentProcessToCgroup:
/// `<root>/sing-ebpf-test-<pid>-<index>`; `None` (after a note) where upstream skips.
pub fn enter_dedicated_cgroup(index: u32) -> Option<DedicatedCgroup> {
    let root =
        crate::kernel_compat::detect_cgroup2_root().map_err(|e| eprintln!("cgroup v2 is unavailable: {e}")).ok()?;
    let original = crate::kernel_compat::detect_process_cgroup2_path()
        .map_err(|e| eprintln!("process cgroup v2 path is unavailable: {e}"))
        .ok()?;
    let path = format!("{root}/sing-ebpf-test-{}-{index}", std::process::id());
    if std::fs::create_dir(&path).is_err() {
        eprintln!("cannot create a dedicated cgroup");
        return None;
    }
    let guard = DedicatedCgroup { path: path.clone(), original };
    if let Err(e) = std::fs::write(format!("{path}/cgroup.procs"), std::process::id().to_string()) {
        eprintln!("cannot move integration process into {path}: {e}");
        return None;
    }
    Some(guard)
}

/// `unix.Socket(family, kind|SOCK_CLOEXEC, 0)`.
pub fn socket(family: i32, kind: i32) -> io::Result<OwnedFd> {
    let fd = unsafe { libc::socket(family, kind | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// `unix.GetsockoptUint64(fd, SOL_SOCKET, SO_COOKIE)`.
pub fn cookie(fd: &OwnedFd) -> io::Result<u64> {
    crate::procfs::so_cookie(fd.as_raw_fd() as RawSock)
}

/// `unix.Connect` (stream) or `unix.Sendto(fd, []byte{1}, 0, …)` (datagram) to loopback `port`
/// (127.0.0.1 or ::1); ECONNREFUSED still ran the cgroup hook and is not an error.
pub fn connect_or_send_loopback(fd: &OwnedFd, ipv6: bool, stream: bool, port: u16) -> io::Result<()> {
    let payload = [1u8];
    let r = if ipv6 {
        let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        addr.sin6_port = port.to_be();
        addr.sin6_addr.s6_addr[15] = 1;
        let (p, l) = (&addr as *const _ as *const libc::sockaddr, std::mem::size_of_val(&addr) as libc::socklen_t);
        if stream {
            unsafe { libc::connect(fd.as_raw_fd(), p, l) as isize }
        } else {
            unsafe { libc::sendto(fd.as_raw_fd(), payload.as_ptr().cast(), 1, 0, p, l) }
        }
    } else {
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_port = port.to_be();
        addr.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
        let (p, l) = (&addr as *const _ as *const libc::sockaddr, std::mem::size_of_val(&addr) as libc::socklen_t);
        if stream {
            unsafe { libc::connect(fd.as_raw_fd(), p, l) as isize }
        } else {
            unsafe { libc::sendto(fd.as_raw_fd(), payload.as_ptr().cast(), 1, 0, p, l) }
        }
    };
    if r < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::ECONNREFUSED) {
            return Err(e);
        }
    }
    Ok(())
}

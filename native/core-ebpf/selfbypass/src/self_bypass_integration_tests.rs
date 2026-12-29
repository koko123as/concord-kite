//! Privileged self-bypass tests on the real kernel, from sing-ebpf c897f17c110c
//! `internal/core/self_bypass_integration_test.go`. They move the test process into a dedicated
//! cgroup v2 child; see [`crate::priv_test_support`] for how to run them.
//!
//! Upstream's helper process (`TestSelfBypassHelperProcess` re-executing the test binary) is a
//! forked child here: it creates the socket, reads its cookie and writes it to a pipe.

use super::*;
use crate::kernel::{CgroupPrograms, ProbeKind};
use crate::priv_test_support::{enter_dedicated_cgroup, require_ebpf_integration, DedicatedCgroup};
use crate::real::SysKernel;
use std::io::Read;
use std::os::fd::FromRawFd;

/// self_bypass_integration_test.go::requireOwnerMetadataHelper
fn require_owner_metadata_helper() -> bool {
    let ok = SysKernel::default().have_current_pid_tgid_helper();
    if !ok {
        eprintln!("cgroup programs cannot read the current thread group");
    }
    ok
}

/// self_bypass_integration_test.go::selfBypassTestSocket — UDP IPv4 socket, optionally connected
/// to loopback port 9; returns (cookie, fd).
fn self_bypass_test_socket(connect: bool) -> io::Result<(u64, std::os::fd::OwnedFd)> {
    let kind = if connect {
        ProbeKind::SocketAddr { ipv6: false, stream: false }
    } else {
        ProbeKind::SocketCreate { ipv6: false }
    };
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
    if let ProbeKind::SocketAddr { .. } = kind {
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_port = PROBE_PORT.to_be();
        addr.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
        let r = unsafe {
            libc::connect(
                std::os::fd::AsRawFd::as_raw_fd(&fd),
                &addr as *const _ as *const libc::sockaddr,
                std::mem::size_of_val(&addr) as libc::socklen_t,
            )
        };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let cookie = crate::procfs::so_cookie(std::os::fd::AsRawFd::as_raw_fd(&fd) as RawSock)?;
    Ok((cookie, fd))
}

/// The cookie of a socket a child process creates (upstream's helper process).
fn child_socket_cookie(connect: bool) -> u64 {
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
    if pid == 0 {
        // Child: async-signal-safe calls only, then _exit.
        let cookie = self_bypass_test_socket(connect).map(|(c, _)| c).unwrap_or(0);
        unsafe {
            libc::write(fds[1], &cookie as *const u64 as *const libc::c_void, 8);
            libc::_exit(0);
        }
    }
    unsafe { libc::close(fds[1]) };
    let mut reader = unsafe { std::fs::File::from_raw_fd(fds[0]) };
    let mut buf = [0u8; 8];
    reader.read_exact(&mut buf).expect("self-bypass helper exited");
    let mut status = 0;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    let cookie = u64::from_ne_bytes(buf);
    assert_ne!(cookie, 0, "self-bypass helper could not create a socket");
    cookie
}

/// self_bypass_integration_test.go::selfBypassMetadataPresent
fn self_bypass_metadata_present(bypass: &SelfBypass, cookie: u64) -> bool {
    let s = bypass.read();
    let Some(map) = s.sockets.as_ref() else { return false };
    matches!(map.lookup(cookie), Ok(Some(m)) if m & SOCKET_METADATA_SELF_BYPASS != 0)
}

/// self_bypass_integration_test.go::enterDedicatedSelfBypassCgroup
fn enter_dedicated_self_bypass_cgroup(index: u32) -> Option<DedicatedCgroup> {
    enter_dedicated_cgroup(index)
}

fn new_bypass(kernel: Box<dyn SelfBypassKernel>) -> SelfBypass {
    SelfBypass::with_capacity(64, kernel, Box::new(crate::procfs::SoCookie), Box::new(crate::procfs::ProcSelfFd))
        .unwrap()
}

// self_bypass_integration_test.go::TestSelfBypassCgroupRecordsOnlyOwnerProcess
#[test]
#[ignore = "root, CAP_BPF, cgroup v2; KITE_EBPF_PRIV=1 --test-threads=1"]
fn self_bypass_cgroup_records_only_owner_process() {
    if !require_ebpf_integration("attach self-bypass hooks to an exclusive process cgroup")
        || !require_owner_metadata_helper()
    {
        return;
    }
    if let Err(e) = SysKernel::default().owner_tgid() {
        eprintln!("automatic self-bypass cookie registration is unavailable: {e}");
        return;
    }
    let Some(_cgroup) = enter_dedicated_self_bypass_cgroup(300) else { return };
    let bypass = new_bypass(Box::new(SysKernel::default()));
    let attach_err = bypass.attach_cgroup(SelfBypassCgroupConfig {
        enable_tcp: true,
        enable_udp: true,
        enable_ipv6: true,
        ..Default::default()
    });
    assert!(
        bypass.cgroup_attached(),
        "self-bypass hooks were not attached to the exclusive cgroup (mode {}): {attach_err:?}",
        bypass.mode().as_str()
    );
    let (own_cookie, _own_fd) = self_bypass_test_socket(true).unwrap();
    assert!(self_bypass_metadata_present(&bypass, own_cookie), "socket of the owner process was not recorded");
    for connect in [false, true] {
        let cookie = child_socket_cookie(connect);
        assert!(
            !self_bypass_metadata_present(&bypass, cookie),
            "socket of a child process in the owner cgroup was recorded (mode {}, connect {connect})",
            bypass.mode().as_str()
        );
    }
    bypass.close().unwrap();
}

// self_bypass_integration_test.go::TestSelfBypassSocketAddrHooksRecordOnlyOwnerProcess
#[test]
#[ignore = "root, CAP_BPF, cgroup v2; KITE_EBPF_PRIV=1 --test-threads=1"]
fn self_bypass_socket_addr_hooks_record_only_owner_process() {
    if !require_ebpf_integration("attach self-bypass socket-address hooks") || !require_owner_metadata_helper() {
        return;
    }
    let owner = match SysKernel::default().owner_tgid() {
        Ok(owner) => owner,
        Err(e) => {
            eprintln!("automatic self-bypass cookie registration is unavailable: {e}");
            return;
        }
    };
    let Some(cgroup) = enter_dedicated_self_bypass_cgroup(301) else { return };
    let bypass = new_bypass(Box::new(SysKernel::default()));
    bypass.prepared_map_fd().unwrap();
    for config in [
        SelfBypassCgroupConfig { enable_tcp: true, enable_udp: true, enable_ipv6: true, ..Default::default() },
        SelfBypassCgroupConfig { enable_udp: true, ..Default::default() },
    ] {
        let mut s = bypass.write();
        bypass
            .attach_cgroup_socket_addr(&mut s, &cgroup.path, config, owner, -1)
            .unwrap_or_else(|e| panic!("attach socket-address hooks {config:?}: {e}"));
        bypass
            .verify_owner_metadata(&s, true, config, false)
            .unwrap_or_else(|e| panic!("socket-address hooks {config:?} did not record the owner: {e}"));
        drop(s);
        if config.enable_tcp {
            let cookie = child_socket_cookie(true);
            assert!(
                !self_bypass_metadata_present(&bypass, cookie),
                "connect of a child process was recorded with {config:?}"
            );
        }
        let mut s = bypass.write();
        if let Some(e) = bypass.close_hooks(&mut s) {
            panic!("{e}");
        }
    }
    bypass.close().unwrap();
}

/// A kernel whose owner TGID is not this process (upstream replaces `selfBypassOwner`).
struct WrongOwner(SysKernel);

impl CgroupPrograms for WrongOwner {
    fn load(&self, spec: &ProgramSpec) -> io::Result<Box<dyn crate::kernel::LoadedProgram>> {
        self.0.load(spec)
    }
    fn attach(
        &self,
        path: &str,
        program: Box<dyn crate::kernel::LoadedProgram>,
        attach: AttachType,
        policy: AttachPolicy,
    ) -> io::Result<Box<dyn CgroupLink>> {
        self.0.attach(path, program, attach, policy)
    }
}

impl SelfBypassKernel for WrongOwner {
    fn create_socket_map(&self, capacity: u32) -> io::Result<Box<dyn CookieMap>> {
        self.0.create_socket_map(capacity)
    }
    fn create_storage_map(&self) -> io::Result<Box<dyn crate::kernel::StorageMap>> {
        self.0.create_storage_map()
    }
    fn process_cgroup2_path(&self) -> io::Result<String> {
        self.0.process_cgroup2_path()
    }
    fn process_cgroup_exclusive(&self, path: &str) -> io::Result<bool> {
        self.0.process_cgroup_exclusive(path)
    }
    fn owner_tgid(&self) -> io::Result<u32> {
        Ok(self.0.owner_tgid()? + 1)
    }
    fn have_current_pid_tgid_helper(&self) -> bool {
        self.0.have_current_pid_tgid_helper()
    }
    fn probe_socket(&self, kind: ProbeKind) -> Result<Box<dyn crate::kernel::ProbeSocket>, crate::kernel::ProbeError> {
        self.0.probe_socket(kind)
    }
}

// self_bypass_integration_test.go::TestSelfBypassFallsBackWhenHooksRecordNothing
#[test]
#[ignore = "root, CAP_BPF, cgroup v2; KITE_EBPF_PRIV=1 --test-threads=1"]
fn self_bypass_falls_back_when_hooks_record_nothing() {
    if !require_ebpf_integration("verify the self-bypass probe fallback") {
        return;
    }
    if let Err(e) = SysKernel::default().owner_tgid() {
        eprintln!("automatic self-bypass cookie registration is unavailable: {e}");
        return;
    }
    let Some(_cgroup) = enter_dedicated_self_bypass_cgroup(302) else { return };
    let bypass = new_bypass(Box::new(WrongOwner(SysKernel::default())));
    let attach_err =
        bypass.attach_cgroup(SelfBypassCgroupConfig { enable_tcp: true, enable_udp: true, ..Default::default() });
    let mode = bypass.mode();
    assert!(
        !bypass.cgroup_attached() && matches!(mode, SelfBypassMode::UserspaceRelease | SelfBypassMode::Userspace),
        "hooks that mark nothing were kept (mode {}): {attach_err:?}",
        mode.as_str()
    );
    let (cookie, _fd) = self_bypass_test_socket(true).unwrap();
    assert!(!self_bypass_metadata_present(&bypass, cookie), "a removed hook still recorded a socket");
    bypass.close().unwrap();
}

//! The real kernel behind [`SelfBypassKernel`] and [`ProcessTrackerKernel`]: raw `bpf(2)`
//! ([`crate::sys`]), the hand-assembled programs (`core-ebpf-asm`), cgroup attachment
//! ([`crate::cgroup_attach`]) and `/proc` ([`crate::procfs`], [`crate::kernel_compat`]).
//!
//! Ported from reF1nd/sing-ebpf @ c897f17c110c:
//! - `internal/core/self_bypass.go::{ensureMapLocked (sb_self_sockets), selfBypassStorageMapSpec,
//!   newSelfBypassCreateProgram, newSelfBypassReleaseProgram, newSelfBypassSocketAddrProgram,
//!   verifyOwnerSocketCreate, verifyOwnerSocketAddr, kernelCurrentTGID}`
//! - `internal/core/process_tracker.go::{NewProcessTracker (sb_proc_owner, sb_proc_stats,
//!   sb_proc_uid), newProcessTrackerProgram, newProcessTrackerReleaseProgram,
//!   populateUIDPolicyMap, LookupOwner, Stats}`
//! - cilium `features.HaveProgramHelper(CGroupSockAddr, FnGetCurrentPidTgid)` as a load probe.
//! - `internal/core/cgroup_mark_probe.go::probeCgroupMarkSupport` ([`SysMarkProbe`]).

use std::any::Any;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::{Arc, Mutex};

use core_ebpf_asm::insn::{call, exit, func, Alu, Program, Reg};
use core_ebpf_asm::{probes, self_bypass as sb};

use crate::bpf_permission::{explain_bpf_permission_error, raise_memlock_limit};
use crate::cgroup_attach::{attach_cgroup_program, CgroupOps};
use crate::error::{cause, new};
use crate::kernel::{
    program_name, AttachPolicy, AttachType, CgroupLink, CgroupPrograms, CookieMap, LoadedProgram, OwnerMap,
    PerCpuStats, ProbeError, ProbeKind, ProbeSocket, ProcessTrackerKernel, ProgramSpec, SelfBypassKernel, StorageMap,
    UidPolicyMap,
};
use crate::process_tracker::{ProcessSocketOwner, UidLpmKey};
use crate::sys::{
    load_btf, load_program, map_type, prog_type, storage_btf_blob, MapFd, MapSpec, ProgFd, SysCgroupOps, BPF_ANY,
    BPF_F_NO_PREALLOC,
};
use crate::RawSock;

/// A map that can be closed through `&self` (the traits close by shared reference).
#[derive(Debug)]
struct SharedMap(Mutex<Option<MapFd>>);

impl SharedMap {
    fn new(map: MapFd) -> SharedMap {
        SharedMap(Mutex::new(Some(map)))
    }
    fn with<T>(&self, f: impl FnOnce(&MapFd) -> io::Result<T>) -> io::Result<T> {
        match self.0.lock().unwrap().as_ref() {
            Some(map) => f(map),
            None => Err(io::Error::from_raw_os_error(libc::EBADF)),
        }
    }
    fn fd(&self) -> i32 {
        self.0.lock().unwrap().as_ref().map_or(-1, MapFd::fd)
    }
    fn close(&self) -> io::Result<()> {
        self.0.lock().unwrap().take();
        Ok(())
    }
}

/// Create a map with the memlock limit raised first and EPERM explained.
fn create_map(spec: &MapSpec) -> io::Result<MapFd> {
    let memlock_err = raise_memlock_limit().err();
    MapFd::create(spec).map_err(|e| explain_bpf_permission_error(e, memlock_err.as_ref()))
}

/// `sb_self_sockets` / the process tracker's metadata map view.
#[derive(Debug)]
pub struct SysCookieMap(SharedMap);

impl CookieMap for SysCookieMap {
    fn insert(&self, cookie: u64) -> io::Result<()> {
        self.update(cookie, crate::direct::SOCKET_METADATA_SELF_BYPASS)
    }
    fn delete(&self, cookie: u64) -> io::Result<()> {
        self.0.with(|m| m.delete(&cookie.to_ne_bytes()))
    }
    fn update(&self, cookie: u64, value: u32) -> io::Result<()> {
        self.0.with(|m| m.update(&cookie.to_ne_bytes(), &value.to_ne_bytes(), BPF_ANY))
    }
    fn lookup(&self, cookie: u64) -> io::Result<Option<u32>> {
        self.0.with(|m| {
            let mut value = [0u8; 4];
            Ok(m.lookup(&cookie.to_ne_bytes(), &mut value)?.then(|| u32::from_ne_bytes(value)))
        })
    }
    fn entries(&self) -> io::Result<Vec<(u64, u32)>> {
        self.0.with(|m| {
            let mut out = Vec::new();
            let mut key: Option<[u8; 8]> = None;
            loop {
                let mut next = [0u8; 8];
                if !m.next_key(key.as_ref().map(|k| &k[..]), &mut next)? {
                    break;
                }
                let mut value = [0u8; 4];
                // An entry deleted between NextKey and Lookup is skipped.
                if m.lookup(&next, &mut value)? {
                    out.push((u64::from_ne_bytes(next), u32::from_ne_bytes(value)));
                }
                key = Some(next);
            }
            Ok(out)
        })
    }
    fn fd(&self) -> i32 {
        self.0.fd()
    }
    fn close(&self) -> io::Result<()> {
        self.0.close()
    }
}

/// `sb_self_store` (SK_STORAGE): userspace keys are socket FDs.
#[derive(Debug)]
pub struct SysStorageMap {
    map: SharedMap,
    _btf: OwnedFd,
}

impl StorageMap for SysStorageMap {
    fn update(&self, socket: RawSock, value: u32) -> io::Result<()> {
        self.map.with(|m| m.update(&(socket as i32).to_ne_bytes(), &value.to_ne_bytes(), BPF_ANY))
    }
    fn lookup(&self, socket: RawSock) -> io::Result<Option<u32>> {
        self.map.with(|m| {
            let mut value = [0u8; 4];
            Ok(m.lookup(&(socket as i32).to_ne_bytes(), &mut value)?.then(|| u32::from_ne_bytes(value)))
        })
    }
    fn fd(&self) -> i32 {
        self.map.fd()
    }
    fn close(&self) -> io::Result<()> {
        self.map.close()
    }
}

/// `sb_proc_owner`: cookie -> `{process_id, user_id}`.
#[derive(Debug)]
pub struct SysOwnerMap(SharedMap);

impl OwnerMap for SysOwnerMap {
    fn lookup(&self, cookie: u64) -> io::Result<Option<ProcessSocketOwner>> {
        self.0.with(|m| {
            let mut value = [0u8; 8];
            if !m.lookup(&cookie.to_ne_bytes(), &mut value)? {
                return Ok(None);
            }
            Ok(Some(ProcessSocketOwner {
                process_id: u32::from_ne_bytes(value[..4].try_into().unwrap()),
                user_id: u32::from_ne_bytes(value[4..].try_into().unwrap()),
            }))
        })
    }
    fn fd(&self) -> i32 {
        self.0.fd()
    }
    fn close(&self) -> io::Result<()> {
        self.0.close()
    }
}

/// Possible CPUs (`/sys/devices/system/cpu/possible`, e.g. `0-7`), the per-CPU value count.
pub fn possible_cpus() -> io::Result<usize> {
    let text = std::fs::read_to_string("/sys/devices/system/cpu/possible")?;
    parse_cpu_list(text.trim()).ok_or_else(|| new(format!("parse possible CPUs {text:?}")))
}

/// Number of CPUs in a kernel CPU list (`0-3,5`): the highest index plus one.
pub fn parse_cpu_list(list: &str) -> Option<usize> {
    let mut max = None;
    for part in list.split(',') {
        let last = part.rsplit('-').next()?.trim().parse::<usize>().ok()?;
        max = Some(max.map_or(last, |m: usize| m.max(last)));
    }
    max.map(|m| m + 1)
}

/// `sb_proc_stats`: per-CPU u64 counters.
#[derive(Debug)]
pub struct SysPerCpuStats {
    map: SharedMap,
    cpus: usize,
}

impl PerCpuStats for SysPerCpuStats {
    fn lookup(&self, index: u32) -> io::Result<Vec<u64>> {
        self.map.with(|m| {
            let mut value = vec![0u8; 8 * self.cpus];
            if !m.lookup(&index.to_ne_bytes(), &mut value)? {
                return Err(io::Error::from_raw_os_error(libc::ENOENT));
            }
            Ok(value.chunks_exact(8).map(|c| u64::from_ne_bytes(c.try_into().unwrap())).collect())
        })
    }
    fn fd(&self) -> i32 {
        self.map.fd()
    }
    fn close(&self) -> io::Result<()> {
        self.map.close()
    }
}

/// `sb_proc_uid`: LPM trie of network-order UID prefixes -> 1.
#[derive(Debug)]
pub struct SysUidPolicyMap(SharedMap);

impl UidPolicyMap for SysUidPolicyMap {
    /// process_tracker.go::populateUIDPolicyMap
    fn populate(&self, entries: &[UidLpmKey]) -> io::Result<()> {
        self.0.with(|m| {
            for entry in entries {
                let mut key = [0u8; 8];
                key[..4].copy_from_slice(&entry.prefix_length.to_ne_bytes());
                key[4..].copy_from_slice(&entry.uid);
                m.update(&key, &[1], BPF_ANY)?;
            }
            Ok(())
        })
    }
    fn fd(&self) -> i32 {
        self.0.fd()
    }
    fn close(&self) -> io::Result<()> {
        self.0.close()
    }
}

/// A loaded program awaiting attachment.
#[derive(Debug)]
pub struct SysProgram(ProgFd);

impl LoadedProgram for SysProgram {
    fn close(self: Box<Self>) -> io::Result<()> {
        Ok(())
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any + Send> {
        self
    }
}

/// A probe socket; dropping it closes the descriptor.
#[derive(Debug)]
pub struct SysProbeSocket(OwnedFd);

impl ProbeSocket for SysProbeSocket {
    fn cookie(&self) -> io::Result<u64> {
        crate::procfs::so_cookie(self.0.as_raw_fd() as RawSock)
    }
    fn fd(&self) -> RawSock {
        self.0.as_raw_fd() as RawSock
    }
}

fn socket(family: i32, kind: i32) -> io::Result<OwnedFd> {
    // SAFETY: plain socket(2); the descriptor is owned on success.
    let fd = unsafe { libc::socket(family, kind | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { std::os::fd::FromRawFd::from_raw_fd(fd) })
}

/// self_bypass.go::verifyOwnerSocketAddr's trigger: TCP connect, or UDP sendto, to loopback
/// port 9 (`selfBypassProbePort`); ECONNREFUSED still ran the hook.
fn trigger_socket_addr(fd: &OwnedFd, ipv6: bool, stream: bool) -> io::Result<()> {
    let port = crate::self_bypass::PROBE_PORT.to_be();
    let r = if ipv6 {
        let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        addr.sin6_port = port;
        addr.sin6_addr.s6_addr[15] = 1;
        let (p, l) = (&addr as *const _ as *const libc::sockaddr, std::mem::size_of_val(&addr) as libc::socklen_t);
        // Upstream connects for both TCP and UDP over IPv6.
        unsafe { libc::connect(fd.as_raw_fd(), p, l) }
    } else {
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_port = port;
        addr.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
        let (p, l) = (&addr as *const _ as *const libc::sockaddr, std::mem::size_of_val(&addr) as libc::socklen_t);
        if stream {
            unsafe { libc::connect(fd.as_raw_fd(), p, l) }
        } else {
            unsafe { libc::sendto(fd.as_raw_fd(), std::ptr::null(), 0, 0, p, l) as i32 }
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

/// `BPF_PROG_TEST_RUN` of a program that takes no context; returns its R0.
fn test_run(prog: &ProgFd) -> io::Result<u32> {
    let mut attr = [0u8; 80];
    attr[..4].copy_from_slice(&(prog.fd() as u32).to_ne_bytes());
    // SAFETY: zero-padded bpf_attr for BPF_PROG_TEST_RUN (cmd 10).
    let r = unsafe { libc::syscall(libc::SYS_bpf, 10, attr.as_mut_ptr(), attr.len() as u32) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(u32::from_ne_bytes(attr[8..12].try_into().unwrap()))
}

/// self_bypass.go::kernelCurrentTGID — a raw tracepoint program run once reports the TGID in the
/// initial PID namespace.
pub fn kernel_current_tgid() -> io::Result<u32> {
    const BPF_PROG_TYPE_RAW_TRACEPOINT: u32 = 17;
    let insns = sb::kernel_current_tgid_instructions();
    let prog =
        load_program("", BPF_PROG_TYPE_RAW_TRACEPOINT, None, &insns).map_err(|e| cause(e, "load kernel TGID probe"))?;
    let tgid = test_run(&prog).map_err(|e| cause(e, "run kernel TGID probe"))?;
    if tgid == 0 || tgid > i32::MAX as u32 {
        return Err(new(format!("kernel TGID out of range: {tgid}")));
    }
    Ok(tgid)
}

/// The `HaveProgramHelper` load probe: `call helper; r0 = ret; exit`.
fn helper_probe_instructions(helper_id: i32, ret: i32) -> Program {
    [call(helper_id), Alu::Mov.imm(Reg::R0, ret), exit()].into_iter().collect()
}

/// cilium `features.HaveProgramHelper(programType, helper)`: a minimal program calling the
/// helper is loaded; only a verifier verdict that the function is unknown means unsupported
/// (argument complaints still prove the helper exists). `ErrorKind::Unsupported` when missing.
pub fn have_program_helper(program_type: u32, attach: AttachType, helper_id: i32) -> io::Result<()> {
    let insns = helper_probe_instructions(helper_id, 0);
    let memlock_err = raise_memlock_limit().err();
    match load_program("", program_type, Some(attach), &insns) {
        Ok(_) => Ok(()),
        Err(e) => {
            let text = e.to_string();
            if text.contains("invalid func") || text.contains("unknown func") {
                Err(io::Error::new(io::ErrorKind::Unsupported, format!("helper {helper_id}: {text}")))
            } else if crate::cgroup_attach::errno_of(&e) == Some(libc::EPERM) {
                Err(explain_bpf_permission_error(e, memlock_err.as_ref()))
            } else {
                Ok(())
            }
        }
    }
}

/// cgroup_mark_probe.go::probeCgroupMarkSupport — the real [`crate::cgroup_mark::MarkProbe`].
/// Linux 5.10 lets connect programs call getsockopt but implements neither SO_MARK there nor
/// the helper in sendmsg programs, so a helper probe alone cannot establish mark bypass: the
/// probe loads every selected hook, attaches the connect4 one (multi only, never displacing an
/// owner) to the calling thread's cgroup and reads `SO_MARK` of a private socket back.
/// Unsupported kernels answer `ErrorKind::Unsupported` (cilium `ErrNotSupported`).
#[derive(Clone, Copy, Debug, Default)]
pub struct SysMarkProbe;

impl crate::cgroup_mark::MarkProbe for SysMarkProbe {
    fn probe(&self, enable_udp: bool, enable_ipv6: bool) -> io::Result<()> {
        probe_cgroup_mark_support(enable_udp, enable_ipv6)
    }
}

fn mark_hook_attach_type(hook: crate::cgroup_mark::CgroupHook) -> AttachType {
    use crate::cgroup_mark::CgroupHook as H;
    match hook {
        H::Inet4Connect => AttachType::Inet4Connect,
        H::Inet6Connect => AttachType::Inet6Connect,
        H::Udp4Sendmsg => AttachType::Udp4Sendmsg,
        H::Udp6Sendmsg => AttachType::Udp6Sendmsg,
    }
}

fn unsupported(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

/// cgroup_mark_probe.go::probeCgroupMarkSupport
pub fn probe_cgroup_mark_support(enable_udp: bool, enable_ipv6: bool) -> io::Result<()> {
    have_program_helper(prog_type::CGROUP_SOCK_ADDR, AttachType::Inet4Connect, func::GET_SOCKOPT)?;
    let result_map = create_map(&MapSpec {
        name: "",
        map_type: map_type::ARRAY,
        key_size: 4,
        value_size: 8,
        max_entries: 1,
        flags: 0,
        btf: None,
    })?;
    // Sockets inherit the creating thread's cgroup (Rust threads stay on their OS thread). Do
    // not move any task or attach to the configured interception scope just to test this.
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").map_err(|e| cause(e, "open process mount info"))?;
    let thread_cgroup =
        std::fs::read_to_string("/proc/thread-self/cgroup").map_err(|e| cause(e, "read process cgroup"))?;
    let path = crate::kernel_compat::task_cgroup2_path(&mountinfo, &thread_cgroup).map_err(new)?;
    let fd = socket(libc::AF_INET, libc::SOCK_DGRAM)?;
    let mark: libc::c_int = probes::CGROUP_MARK_PROBE_VALUE;
    // SAFETY: setsockopt with a c_int option value.
    let r = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    let cookie = crate::procfs::so_cookie(fd.as_raw_fd() as RawSock)?;
    let insns = probes::cgroup_mark_probe_instructions(result_map.fd(), cookie);
    let mut programs = Vec::new();
    let mut connect = None;
    for hook in crate::cgroup_mark::cgroup_mark_probe_hooks(enable_udp, enable_ipv6) {
        let attach = mark_hook_attach_type(hook);
        let program = match load_program("", prog_type::CGROUP_SOCK_ADDR, Some(attach), &insns) {
            Ok(p) => p,
            Err(e) => {
                // A verifier log (ErrnoMessage) or EINVAL: the hook cannot read SO_MARK.
                let verifier = e.get_ref().is_some_and(|i| i.is::<crate::cgroup_attach::ErrnoMessage>());
                if verifier || crate::cgroup_attach::errno_of(&e) == Some(libc::EINVAL) {
                    return Err(unsupported(format!(
                        "not supported: bpf_getsockopt(SO_MARK) on {}: {e}",
                        attach.cilium_name()
                    )));
                }
                return Err(e);
            }
        };
        if attach == AttachType::Inet4Connect {
            connect = Some(program);
        } else {
            programs.push(program);
        }
    }
    let connect = connect.ok_or_else(|| new("cgroup SO_MARK probe has no connect4 hook"))?;
    // Multi-only attachment never displaces an existing cgroup owner. Every socket is allowed
    // unchanged; only the private cookie writes the result.
    let mut attached = attach_cgroup_program(
        Arc::new(SysCgroupOps),
        &path,
        connect.into_raw(),
        AttachType::Inet4Connect,
        AttachPolicy::Shared,
    )
    .map_err(|e| cause(e, "attach cgroup SO_MARK probe"))?;
    let result = (|| {
        // UDP connect invokes the hook without sending a packet; its routing outcome is
        // irrelevant, the option is read before route lookup.
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_port = crate::self_bypass::PROBE_PORT.to_be();
        addr.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
        // SAFETY: connect with a sockaddr_in of its own size.
        let r = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                &addr as *const _ as *const libc::sockaddr,
                std::mem::size_of_val(&addr) as libc::socklen_t,
            )
        };
        let connect_err = if r == 0 { "<nil>".to_string() } else { io::Error::last_os_error().to_string() };
        let mut value = [0u8; 8];
        result_map.lookup(&0u32.to_ne_bytes(), &mut value)?;
        let called = u32::from_ne_bytes(value[..4].try_into().unwrap());
        let status = i32::from_ne_bytes(value[4..].try_into().unwrap());
        if called == 0 {
            return Err(new(format!("cgroup SO_MARK probe did not observe its socket (connect: {connect_err})")));
        }
        if status != 0 {
            return Err(unsupported(format!(
                "not supported: bpf_getsockopt(SO_MARK) returned {}",
                io::Error::from_raw_os_error(-status)
            )));
        }
        Ok(())
    })();
    let close = attached.close();
    drop(programs);
    join_probe_and_close(result, close)
}

/// cgroup_mark_probe.go `E.Errors(retErr, attached.Close())` through [`crate::error::join`] (sing
/// multi.go:24-38): either error alone is itself, two texts are `(a | b)` with both errnos
/// reachable, the same text twice is one error.
fn join_probe_and_close(result: io::Result<()>, close: io::Result<()>) -> io::Result<()> {
    crate::error::join([result.err(), close.err()]).map_or(Ok(()), Err)
}

/// The real kernel.
#[derive(Clone)]
pub struct SysKernel {
    ops: Arc<dyn CgroupOps>,
}

impl Default for SysKernel {
    fn default() -> Self {
        SysKernel { ops: Arc::new(SysCgroupOps) }
    }
}

impl SysKernel {
    /// The program name, type, attach type and upstream load-error cause of a spec.
    fn describe(spec: &ProgramSpec) -> (&'static str, u32, AttachType, String) {
        match spec {
            ProgramSpec::SelfCreate { .. } => (
                program_name::SELF_CREATE,
                prog_type::CGROUP_SOCK,
                AttachType::InetSockCreate,
                "load eBPF self-bypass socket-create hook".into(),
            ),
            ProgramSpec::SelfRelease { .. } => (
                program_name::SELF_RELEASE,
                prog_type::CGROUP_SOCK,
                AttachType::InetSockRelease,
                "load eBPF self-bypass socket-release hook".into(),
            ),
            ProgramSpec::SelfSocketAddr { hook, .. } => (
                hook.kernel_program_name,
                prog_type::CGROUP_SOCK_ADDR,
                hook.attach_type,
                format!("load eBPF self-bypass {} hook", hook.hook_name),
            ),
            ProgramSpec::ProcessTracker { hook, .. } => (
                hook.kernel_program_name,
                prog_type::CGROUP_SOCK_ADDR,
                hook.attach_type,
                format!("load eBPF process tracker {} hook", hook.hook_name),
            ),
            ProgramSpec::ProcessRelease { .. } => (
                program_name::PROCESS_RELEASE,
                prog_type::CGROUP_SOCK,
                AttachType::InetSockRelease,
                "load eBPF process tracker socket-release hook".into(),
            ),
        }
    }
}

impl CgroupPrograms for SysKernel {
    fn load(&self, spec: &ProgramSpec) -> io::Result<Box<dyn LoadedProgram>> {
        let (name, kind, attach, what) = Self::describe(spec);
        let memlock_err = raise_memlock_limit().err();
        let prog = load_program(name, kind, Some(attach), &spec.instructions())
            .map_err(|e| cause(explain_bpf_permission_error(e, memlock_err.as_ref()), what))?;
        Ok(Box::new(SysProgram(prog)))
    }

    fn attach(
        &self,
        cgroup_path: &str,
        program: Box<dyn LoadedProgram>,
        attach: AttachType,
        policy: AttachPolicy,
    ) -> io::Result<Box<dyn CgroupLink>> {
        let program = program
            .into_any()
            .downcast::<SysProgram>()
            .map_err(|_| new("cgroup attach of a program this kernel did not load"))?;
        attach_cgroup_program(self.ops.clone(), cgroup_path, program.0.into_raw(), attach, policy)
    }
}

impl SelfBypassKernel for SysKernel {
    fn create_socket_map(&self, capacity: u32) -> io::Result<Box<dyn CookieMap>> {
        let map = create_map(&MapSpec {
            name: "sb_self_sockets",
            map_type: map_type::HASH,
            key_size: 8,
            value_size: 4,
            max_entries: capacity,
            flags: BPF_F_NO_PREALLOC,
            btf: None,
        })?;
        Ok(Box::new(SysCookieMap(SharedMap::new(map))))
    }

    /// self_bypass.go::selfBypassStorageMapSpec
    fn create_storage_map(&self) -> io::Result<Box<dyn StorageMap>> {
        let memlock_err = raise_memlock_limit().err();
        let btf = load_btf(&storage_btf_blob()).map_err(|e| explain_bpf_permission_error(e, memlock_err.as_ref()))?;
        let map = MapFd::create(&MapSpec {
            name: "sb_self_store",
            map_type: map_type::SK_STORAGE,
            key_size: 4,
            value_size: 4,
            max_entries: 0,
            flags: BPF_F_NO_PREALLOC,
            btf: Some((btf.as_raw_fd(), 1, 2)),
        })
        .map_err(|e| explain_bpf_permission_error(e, memlock_err.as_ref()))?;
        Ok(Box::new(SysStorageMap { map: SharedMap::new(map), _btf: btf }))
    }

    fn process_cgroup2_path(&self) -> io::Result<String> {
        crate::kernel_compat::detect_process_cgroup2_path().map_err(new)
    }

    fn process_cgroup_exclusive(&self, path: &str) -> io::Result<bool> {
        crate::procfs::process_cgroup_exclusive(std::path::Path::new(path), std::process::id())
    }

    fn owner_tgid(&self) -> io::Result<u32> {
        crate::procfs::self_bypass_owner_tgid(&kernel_current_tgid)
    }

    /// `features.HaveProgramHelper(CGroupSockAddr, FnGetCurrentPidTgid)`: a minimal program
    /// calling the helper loads.
    fn have_current_pid_tgid_helper(&self) -> bool {
        let insns = helper_probe_instructions(func::GET_CURRENT_PID_TGID, 1);
        load_program("", prog_type::CGROUP_SOCK_ADDR, Some(AttachType::Inet4Connect), &insns).is_ok()
    }

    fn probe_socket(&self, kind: ProbeKind) -> Result<Box<dyn ProbeSocket>, ProbeError> {
        match kind {
            ProbeKind::SocketCreate { ipv6 } => {
                let family = if ipv6 { libc::AF_INET6 } else { libc::AF_INET };
                let fd = socket(family, libc::SOCK_DGRAM).map_err(ProbeError::Create)?;
                Ok(Box::new(SysProbeSocket(fd)))
            }
            ProbeKind::SocketAddr { ipv6, stream } => {
                let family = if ipv6 { libc::AF_INET6 } else { libc::AF_INET };
                let kind = if stream { libc::SOCK_STREAM } else { libc::SOCK_DGRAM };
                let fd = socket(family, kind).map_err(ProbeError::Create)?;
                trigger_socket_addr(&fd, ipv6, stream).map_err(ProbeError::Trigger)?;
                Ok(Box::new(SysProbeSocket(fd)))
            }
        }
    }
}

impl ProcessTrackerKernel for SysKernel {
    fn cgroup2_root(&self) -> io::Result<String> {
        crate::kernel_compat::detect_cgroup2_root().map_err(new)
    }

    fn create_owner_map(&self, capacity: u32) -> io::Result<Box<dyn OwnerMap>> {
        let map = create_map(&MapSpec {
            name: "sb_proc_owner",
            map_type: map_type::LRU_HASH,
            key_size: 8,
            value_size: 8,
            max_entries: capacity,
            flags: 0,
            btf: None,
        })?;
        Ok(Box::new(SysOwnerMap(SharedMap::new(map))))
    }

    fn create_stats_map(&self, entries: u32) -> io::Result<Box<dyn PerCpuStats>> {
        let cpus = possible_cpus()?;
        let map = create_map(&MapSpec {
            name: "sb_proc_stats",
            map_type: map_type::PERCPU_ARRAY,
            key_size: 4,
            value_size: 8,
            max_entries: entries,
            flags: 0,
            btf: None,
        })?;
        Ok(Box::new(SysPerCpuStats { map: SharedMap::new(map), cpus }))
    }

    fn check_lpm_policy(&self, label: &str, entries: usize) -> io::Result<()> {
        crate::kernel_compat::check_lpm_trie_policy_compatibility(label, entries).map_err(new)
    }

    fn create_uid_policy_map(&self, max_entries: u32) -> io::Result<Box<dyn UidPolicyMap>> {
        let map = create_map(&MapSpec {
            name: "sb_proc_uid",
            map_type: map_type::LPM_TRIE,
            key_size: 8,
            value_size: 1,
            max_entries,
            flags: BPF_F_NO_PREALLOC,
            btf: None,
        })?;
        Ok(Box::new(SysUidPolicyMap(SharedMap::new(map))))
    }

    fn map_id(&self, fd: i32) -> io::Result<u32> {
        crate::sys::map_id_by_fd(fd)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // cgroup_mark_probe.go `E.Errors(retErr, attached.Close())`, sing multi.go:24-38
    #[test]
    fn probe_and_close_errors_join_like_sing() {
        assert!(join_probe_and_close(Ok(()), Ok(())).is_ok());
        let einval = || io::Error::from_raw_os_error(libc::EINVAL);
        let ebadf = || io::Error::from_raw_os_error(libc::EBADF);
        assert_eq!(join_probe_and_close(Err(einval()), Ok(())).unwrap_err().raw_os_error(), Some(libc::EINVAL));
        assert_eq!(join_probe_and_close(Ok(()), Err(ebadf())).unwrap_err().raw_os_error(), Some(libc::EBADF));
        let both = join_probe_and_close(Err(einval()), Err(ebadf())).unwrap_err();
        assert_eq!(both.to_string(), format!("({} | {})", einval(), ebadf()));
        assert_eq!(crate::error::errno(&both), Some(libc::EINVAL));
        let same = join_probe_and_close(Err(einval()), Err(einval())).unwrap_err();
        assert_eq!(same.to_string(), einval().to_string(), "a repeated text is one error");
    }

    #[test]
    fn cpu_lists() {
        assert_eq!(parse_cpu_list("0-7"), Some(8));
        assert_eq!(parse_cpu_list("0"), Some(1));
        assert_eq!(parse_cpu_list("0-3,5"), Some(6));
        assert_eq!(parse_cpu_list(""), None);
        assert!(possible_cpus().unwrap() >= 1);
    }

    #[test]
    fn specs_map_to_upstream_names_and_causes() {
        let (name, kind, attach, what) = SysKernel::describe(&ProgramSpec::SelfRelease { map_fd: 3 });
        assert_eq!((name, kind, attach), ("sb_self_release", prog_type::CGROUP_SOCK, AttachType::InetSockRelease));
        assert_eq!(what, "load eBPF self-bypass socket-release hook");
        let (name, _, attach, what) =
            SysKernel::describe(&ProgramSpec::ProcessRelease { owner_map_fd: 1, metadata_map_fd: -1 });
        assert_eq!((name, attach), ("sb_proc_release", AttachType::InetSockRelease));
        assert_eq!(what, "load eBPF process tracker socket-release hook");
    }

    #[test]
    fn probe_sockets_open_unprivileged() {
        let k = SysKernel::default();
        let s = match k.probe_socket(ProbeKind::SocketCreate { ipv6: false }) {
            Ok(s) => s,
            Err(e) => panic!("{e:?}"),
        };
        assert!(s.fd() >= 0);
        assert!(s.cookie().unwrap() != 0);
        if let Err(e) = k.probe_socket(ProbeKind::SocketAddr { ipv6: false, stream: true }) {
            panic!("{e:?}");
        }
    }

    // self_bypass_integration_test.go: the full self-bypass on the real kernel (KITE_EBPF_PRIV=1,
    // release.yml sudo job).
    #[test]
    #[ignore = "needs CAP_BPF and cgroup v2; KITE_EBPF_PRIV=1"]
    fn privileged_kernel_maps_and_tgid() {
        if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
            return;
        }
        let k = SysKernel::default();
        let map = k.create_socket_map(64).unwrap();
        map.insert(9).unwrap();
        assert_eq!(map.lookup(9).unwrap(), Some(1));
        assert_eq!(map.entries().unwrap(), vec![(9, 1)]);
        map.delete(9).unwrap();
        let storage = k.create_storage_map().unwrap();
        let s = k.probe_socket(ProbeKind::SocketCreate { ipv6: false }).ok().unwrap();
        storage.update(s.fd(), 1).unwrap();
        assert_eq!(storage.lookup(s.fd()).unwrap(), Some(1));
        // Kernels built without CONFIG_BPF_EVENTS reject raw tracepoint programs (EINVAL);
        // upstream's integration tests skip the owner check then (owner TGID unavailable).
        match kernel_current_tgid() {
            Ok(tgid) => assert_eq!(tgid, std::process::id()),
            Err(e) => eprintln!("kernel TGID probe is unavailable: {e}"),
        }
        assert!(k.have_current_pid_tgid_helper());
        let stats = k.create_stats_map(2).unwrap();
        assert_eq!(stats.lookup(0).unwrap().iter().sum::<u64>(), 0);
        let uid = k.create_uid_policy_map(1).unwrap();
        uid.populate(&[UidLpmKey { prefix_length: 32, uid: 1000u32.to_be_bytes() }]).unwrap();
        let owner = k.create_owner_map(16).unwrap();
        assert_eq!(owner.lookup(1).unwrap(), None);
        let cgroup = k.process_cgroup2_path().unwrap();
        let prog = k.load(&ProgramSpec::SelfRelease { map_fd: map.fd() }).unwrap();
        let mut link = k.attach(&cgroup, prog, AttachType::InetSockRelease, AttachPolicy::Shared).unwrap();
        link.close().unwrap();
    }
}

//! In-memory kernel: maps, programs and cgroup links without `bpf(2)`.
//!
//! [`NoKernel`] refuses every kernel object (configuration checks without privilege, the
//! userspace-only [`crate::SelfBypass::new`]). [`MemoryKernel`] simulates the hooks closely
//! enough to drive sing-ebpf's selection and fallback paths in tests: an attached create /
//! connect / sendmsg program marks the probe socket in the cookie map (and in the storage map
//! when it was loaded with a storage FD), as the real programs do.

use std::any::Any;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::direct::SOCKET_METADATA_SELF_BYPASS;
use crate::error::{self, new};
use crate::kernel::*;
use crate::process_tracker::{ProcessSocketOwner, UidLpmKey};
use crate::RawSock;

fn errno(n: i32) -> io::Error {
    io::Error::from_raw_os_error(n)
}

fn unsupported(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, format!("{what} is unavailable without BPF"))
}

/// A kernel without BPF.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoKernel;

impl CgroupPrograms for NoKernel {
    fn load(&self, _: &ProgramSpec) -> io::Result<Box<dyn LoadedProgram>> {
        Err(unsupported("eBPF program load"))
    }
    fn attach(
        &self,
        _: &str,
        _: Box<dyn LoadedProgram>,
        _: AttachType,
        _: AttachPolicy,
    ) -> io::Result<Box<dyn CgroupLink>> {
        Err(unsupported("cgroup attach"))
    }
}

impl SelfBypassKernel for NoKernel {
    fn create_socket_map(&self, _: u32) -> io::Result<Box<dyn CookieMap>> {
        Err(unsupported("eBPF map creation"))
    }
    fn create_storage_map(&self) -> io::Result<Box<dyn StorageMap>> {
        Err(unsupported("eBPF map creation"))
    }
    fn process_cgroup2_path(&self) -> io::Result<String> {
        Err(unsupported("cgroup v2 detection"))
    }
    fn process_cgroup_exclusive(&self, _: &str) -> io::Result<bool> {
        Ok(false)
    }
    fn owner_tgid(&self) -> io::Result<u32> {
        crate::procfs::self_bypass_owner_tgid(&crate::procfs::no_kernel_tgid)
    }
    fn have_current_pid_tgid_helper(&self) -> bool {
        false
    }
    fn probe_socket(&self, _: ProbeKind) -> Result<Box<dyn ProbeSocket>, ProbeError> {
        Err(ProbeError::Create(unsupported("probe socket")))
    }
}

/// A BPF hash map `u64 -> u32` with `max_entries` (insert of a new key when full: E2BIG).
#[derive(Clone, Default)]
pub struct MemoryCookieMap {
    pub entries: Arc<Mutex<BTreeMap<u64, u32>>>,
    pub capacity: usize,
    pub fd: i32,
    pub closed: Arc<Mutex<bool>>,
}

impl MemoryCookieMap {
    pub fn new(capacity: usize) -> Self {
        Self { capacity, fd: 100, ..Default::default() }
    }
    pub fn contains(&self, cookie: u64) -> bool {
        self.entries.lock().unwrap().contains_key(&cookie)
    }
}

impl CookieMap for MemoryCookieMap {
    fn insert(&self, cookie: u64) -> io::Result<()> {
        self.update(cookie, SOCKET_METADATA_SELF_BYPASS)
    }
    fn delete(&self, cookie: u64) -> io::Result<()> {
        if self.entries.lock().unwrap().remove(&cookie).is_some() {
            Ok(())
        } else {
            Err(errno(error::ENOENT))
        }
    }
    fn update(&self, cookie: u64, value: u32) -> io::Result<()> {
        let mut m = self.entries.lock().unwrap();
        if !m.contains_key(&cookie) && m.len() >= self.capacity {
            return Err(errno(error::E2BIG));
        }
        m.insert(cookie, value);
        Ok(())
    }
    fn lookup(&self, cookie: u64) -> io::Result<Option<u32>> {
        Ok(self.entries.lock().unwrap().get(&cookie).copied())
    }
    fn entries(&self) -> io::Result<Vec<(u64, u32)>> {
        Ok(self.entries.lock().unwrap().iter().map(|(k, v)| (*k, *v)).collect())
    }
    fn fd(&self) -> i32 {
        self.fd
    }
    fn close(&self) -> io::Result<()> {
        *self.closed.lock().unwrap() = true;
        Ok(())
    }
}

/// SK_STORAGE keyed by FD.
#[derive(Clone, Default)]
pub struct MemoryStorage {
    pub entries: Arc<Mutex<HashMap<RawSock, u32>>>,
    /// Updates fail with this errno (a socket whose family has no storage, a full map …).
    pub fail_updates: Option<i32>,
    pub fd: i32,
}

impl StorageMap for MemoryStorage {
    fn update(&self, socket: RawSock, value: u32) -> io::Result<()> {
        if let Some(n) = self.fail_updates {
            return Err(errno(n));
        }
        self.entries.lock().unwrap().insert(socket, value);
        Ok(())
    }
    fn lookup(&self, socket: RawSock) -> io::Result<Option<u32>> {
        Ok(self.entries.lock().unwrap().get(&socket).copied())
    }
    fn fd(&self) -> i32 {
        self.fd
    }
}

struct MemoryProgram(ProgramSpec);
impl LoadedProgram for MemoryProgram {
    fn close(self: Box<Self>) -> io::Result<()> {
        Ok(())
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any + Send> {
        self
    }
}

/// A cgroup link; `close_failures` legacy detaches fail with EBUSY before one succeeds.
pub struct MemoryLink {
    pub id: u64,
    pub spec: ProgramSpec,
    pub attach: AttachType,
    pub policy: AttachPolicy,
    pub mechanism: &'static str,
    pub close_failures: u32,
    pub closed: bool,
    registry: Option<Arc<Mutex<Vec<Attached>>>>,
}

impl MemoryLink {
    /// A bare retryable legacy link (sing-ebpf `retryableTestCgroupProgramLink`).
    pub fn retryable(failures: u32) -> Self {
        Self {
            id: 0,
            spec: ProgramSpec::SelfRelease { map_fd: -1 },
            attach: AttachType::InetSockRelease,
            policy: AttachPolicy::Shared,
            mechanism: "legacy_attach",
            close_failures: failures,
            closed: false,
            registry: None,
        }
    }
}

impl CgroupLink for MemoryLink {
    fn close(&mut self) -> io::Result<()> {
        if self.closed {
            return Ok(());
        }
        if self.close_failures > 0 {
            self.close_failures -= 1;
            return Err(errno(error::EBUSY));
        }
        self.closed = true;
        if let Some(r) = &self.registry {
            r.lock().unwrap().retain(|a| a.id != self.id);
        }
        Ok(())
    }
    fn is_closed(&self) -> bool {
        self.closed
    }
    fn mechanism(&self) -> &'static str {
        self.mechanism
    }
    /// The simulated program's descriptor: `1000 + id` while attached (none once closed).
    fn program_fd(&self) -> Option<i32> {
        (!self.closed).then_some(1000 + self.id as i32)
    }
}

/// One attached program as the simulated kernel sees it.
#[derive(Clone, Debug)]
pub struct Attached {
    pub id: u64,
    pub path: String,
    pub spec: ProgramSpec,
    pub attach: AttachType,
    pub policy: AttachPolicy,
}

/// Knobs of the simulated kernel.
#[derive(Clone, Debug)]
pub struct MemoryKernelConfig {
    pub cgroup_path: Result<String, String>,
    pub exclusive: Result<bool, String>,
    pub owner_tgid: Result<u32, String>,
    pub pid_tgid_helper: bool,
    pub storage_map: bool,
    /// Attach types the kernel rejects.
    pub reject_attach: HashSet<AttachType>,
    /// Programs loaded with a storage FD fail to load (verifier rejects the storage writer).
    pub reject_storage_writer: bool,
    /// Attached hooks do not mark sockets (vendor kernel quirk): verification fails.
    pub hooks_do_not_mark: bool,
    pub link_mechanism: &'static str,
    pub map_capacity_override: Option<usize>,
}

impl Default for MemoryKernelConfig {
    fn default() -> Self {
        Self {
            cgroup_path: Ok("/sys/fs/cgroup/concord".into()),
            exclusive: Ok(true),
            owner_tgid: Ok(4242),
            pid_tgid_helper: false,
            storage_map: true,
            reject_attach: HashSet::new(),
            reject_storage_writer: false,
            hooks_do_not_mark: false,
            link_mechanism: "bpf_link",
            map_capacity_override: None,
        }
    }
}

/// The simulated kernel. Cheap to clone; clones share state.
#[derive(Clone, Default)]
pub struct MemoryKernel {
    pub config: Arc<Mutex<MemoryKernelConfig>>,
    pub attached: Arc<Mutex<Vec<Attached>>>,
    pub sockets: Arc<Mutex<Option<MemoryCookieMap>>>,
    pub storage: Arc<Mutex<Option<MemoryStorage>>>,
    pub loads: Arc<Mutex<Vec<ProgramSpec>>>,
    next: Arc<AtomicU64>,
    next_fd: Arc<AtomicI32>,
}

impl MemoryKernel {
    pub fn new(config: MemoryKernelConfig) -> Self {
        Self { config: Arc::new(Mutex::new(config)), ..Default::default() }
    }
    pub fn attached(&self) -> Vec<Attached> {
        self.attached.lock().unwrap().clone()
    }
    fn cfg(&self) -> std::sync::MutexGuard<'_, MemoryKernelConfig> {
        self.config.lock().unwrap()
    }
}

fn storage_fd_of(spec: &ProgramSpec) -> i32 {
    match spec {
        ProgramSpec::SelfCreate { storage_fd, .. } | ProgramSpec::SelfSocketAddr { storage_fd, .. } => *storage_fd,
        _ => -1,
    }
}

impl CgroupPrograms for MemoryKernel {
    fn load(&self, spec: &ProgramSpec) -> io::Result<Box<dyn LoadedProgram>> {
        self.loads.lock().unwrap().push(spec.clone());
        if self.cfg().reject_storage_writer && storage_fd_of(spec) >= 0 {
            return Err(new("load program: permission denied: invalid access to map value (storage writer)"));
        }
        Ok(Box::new(MemoryProgram(spec.clone())))
    }
    fn attach(
        &self,
        path: &str,
        program: Box<dyn LoadedProgram>,
        attach: AttachType,
        policy: AttachPolicy,
    ) -> io::Result<Box<dyn CgroupLink>> {
        let spec = program.into_any().downcast::<MemoryProgram>().map_err(|_| new("foreign program"))?.0;
        if self.cfg().reject_attach.contains(&attach) {
            return Err(errno(22)); // EINVAL
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        self.attached.lock().unwrap().push(Attached { id, path: path.into(), spec: spec.clone(), attach, policy });
        Ok(Box::new(MemoryLink {
            id,
            spec,
            attach,
            policy,
            mechanism: self.cfg().link_mechanism,
            close_failures: 0,
            closed: false,
            registry: Some(self.attached.clone()),
        }))
    }
}

struct MemoryProbe {
    cookie: u64,
    fd: RawSock,
}
impl ProbeSocket for MemoryProbe {
    fn cookie(&self) -> io::Result<u64> {
        Ok(self.cookie)
    }
    fn fd(&self) -> RawSock {
        self.fd
    }
}

impl SelfBypassKernel for MemoryKernel {
    fn create_socket_map(&self, capacity: u32) -> io::Result<Box<dyn CookieMap>> {
        let cap = self.cfg().map_capacity_override.unwrap_or(capacity as usize);
        let m = MemoryCookieMap::new(cap);
        *self.sockets.lock().unwrap() = Some(m.clone());
        Ok(Box::new(m))
    }
    fn create_storage_map(&self) -> io::Result<Box<dyn StorageMap>> {
        if !self.cfg().storage_map {
            // sys::map_create_error_text for a kernel without sk_storage: EINVAL, BTF retry
            // dropped (map.go:646-651), no spec hint applies.
            return Err(new("creating map: map create: invalid argument"));
        }
        let st = MemoryStorage { fd: 101, ..Default::default() };
        *self.storage.lock().unwrap() = Some(st.clone());
        Ok(Box::new(st))
    }
    fn process_cgroup2_path(&self) -> io::Result<String> {
        self.cfg().cgroup_path.clone().map_err(new)
    }
    fn process_cgroup_exclusive(&self, _: &str) -> io::Result<bool> {
        self.cfg().exclusive.clone().map_err(new)
    }
    fn owner_tgid(&self) -> io::Result<u32> {
        self.cfg().owner_tgid.clone().map_err(new)
    }
    fn have_current_pid_tgid_helper(&self) -> bool {
        self.cfg().pid_tgid_helper
    }
    fn probe_socket(&self, kind: ProbeKind) -> Result<Box<dyn ProbeSocket>, ProbeError> {
        let cookie = 0x5000 + self.next.fetch_add(1, Ordering::Relaxed);
        let fd = 200 + self.next_fd.fetch_add(1, Ordering::Relaxed) as RawSock;
        if !self.cfg().hooks_do_not_mark {
            let want = match kind {
                ProbeKind::SocketCreate { .. } => Some(AttachType::InetSockCreate),
                ProbeKind::SocketAddr { ipv6: false, stream: true } => Some(AttachType::Inet4Connect),
                ProbeKind::SocketAddr { ipv6: true, stream: true } => Some(AttachType::Inet6Connect),
                ProbeKind::SocketAddr { ipv6: false, stream: false } => Some(AttachType::Udp4Sendmsg),
                ProbeKind::SocketAddr { ipv6: true, stream: false } => Some(AttachType::Udp6Sendmsg),
            };
            let hook = self.attached.lock().unwrap().iter().find(|a| Some(a.attach) == want).cloned();
            if let Some(a) = hook {
                if let Some(m) = self.sockets.lock().unwrap().as_ref() {
                    let _ = m.update(cookie, SOCKET_METADATA_SELF_BYPASS);
                }
                if storage_fd_of(&a.spec) >= 0 {
                    if let Some(st) = self.storage.lock().unwrap().as_ref() {
                        st.entries.lock().unwrap().insert(fd, SOCKET_METADATA_SELF_BYPASS);
                    }
                }
            }
        }
        Ok(Box::new(MemoryProbe { cookie, fd }))
    }
}

// ---------------------------------------------------------------- process tracker

#[derive(Clone, Default)]
pub struct MemoryOwnerMap(pub Arc<Mutex<HashMap<u64, ProcessSocketOwner>>>);
impl OwnerMap for MemoryOwnerMap {
    fn lookup(&self, cookie: u64) -> io::Result<Option<ProcessSocketOwner>> {
        Ok(self.0.lock().unwrap().get(&cookie).copied())
    }
    fn fd(&self) -> i32 {
        110
    }
}

#[derive(Clone, Default)]
pub struct MemoryStats(pub Arc<Mutex<HashMap<u32, Vec<u64>>>>);
impl PerCpuStats for MemoryStats {
    fn lookup(&self, index: u32) -> io::Result<Vec<u64>> {
        Ok(self.0.lock().unwrap().get(&index).cloned().unwrap_or_else(|| vec![0; 2]))
    }
    fn fd(&self) -> i32 {
        111
    }
}

#[derive(Clone, Default)]
pub struct MemoryUidPolicy(pub Arc<Mutex<Vec<UidLpmKey>>>);
impl UidPolicyMap for MemoryUidPolicy {
    fn populate(&self, entries: &[UidLpmKey]) -> io::Result<()> {
        self.0.lock().unwrap().extend_from_slice(entries);
        Ok(())
    }
    fn fd(&self) -> i32 {
        112
    }
}

/// Process-tracker side of the simulated kernel.
#[derive(Clone, Default)]
pub struct MemoryTrackerKernel {
    pub programs: MemoryKernel,
    pub owners: MemoryOwnerMap,
    pub stats: MemoryStats,
    pub uid_policy: MemoryUidPolicy,
    pub lpm_error: Option<String>,
}

impl CgroupPrograms for MemoryTrackerKernel {
    fn load(&self, spec: &ProgramSpec) -> io::Result<Box<dyn LoadedProgram>> {
        self.programs.load(spec)
    }
    fn attach(
        &self,
        p: &str,
        prog: Box<dyn LoadedProgram>,
        a: AttachType,
        pol: AttachPolicy,
    ) -> io::Result<Box<dyn CgroupLink>> {
        self.programs.attach(p, prog, a, pol)
    }
}

impl ProcessTrackerKernel for MemoryTrackerKernel {
    fn cgroup2_root(&self) -> io::Result<String> {
        Ok("/sys/fs/cgroup".into())
    }
    fn create_owner_map(&self, _: u32) -> io::Result<Box<dyn OwnerMap>> {
        Ok(Box::new(self.owners.clone()))
    }
    fn create_stats_map(&self, _: u32) -> io::Result<Box<dyn PerCpuStats>> {
        Ok(Box::new(self.stats.clone()))
    }
    fn check_lpm_policy(&self, _: &str, _: usize) -> io::Result<()> {
        match &self.lpm_error {
            Some(e) => Err(new(e.clone())),
            None => Ok(()),
        }
    }
    fn create_uid_policy_map(&self, _: u32) -> io::Result<Box<dyn UidPolicyMap>> {
        Ok(Box::new(self.uid_policy.clone()))
    }
    /// The in-memory kernel names a map's id after its fd number (a fake fd is never reused).
    fn map_id(&self, fd: i32) -> io::Result<u32> {
        Ok(fd as u32)
    }
}

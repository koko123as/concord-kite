//! sing-ebpf `SelfBypass`: lazy map, cgroup hook selection with fallback, socket-local storage
//! publication / rollback, diagnostics and userspace registration.
//!
//! Ported from sing-ebpf `internal/core/self_bypass.go` (c897f17c110c). Function-by-function:
//! `NewSelfBypassWithCapacity`, `Prepare`, `PreparedMap`, `prepareMapLocked`,
//! `prepareStorageLocked`, `beginStorageSelection`, `ActivateStorage`, `setStorageFallback`,
//! `recordFallbackAttemptLocked`, `setCookiePathDiagnosticsLocked`,
//! `rollbackStorageProducerLocked`, `closeStorageLocked`, `Map`, `AttachCgroup`,
//! `applySelfBypassPathLocked`, `setLifecycleNeeds`, `currentAttachmentBackend`,
//! `Diagnostics`, `verifyDirectCgroup`, `NeedsUserspaceRegistration`,
//! `NeedsUserspaceUnregister`, `CleanupBackend`, `CgroupAttached`, `Mode`, `DirectCgroupTGID`,
//! `fallbackDirectCgroup`, `FallbackReason`, `attachCgroupSocket`, `attachCgroupRelease`,
//! `attachCgroupSocketAddr`, `selfBypassSocketAddrHooks`, `SocketCookie`, `registerSocket`,
//! `reclaimClosedSockets`, `RegisterSocket`, `UnregisterSocket`, `verifyOwnerMetadata`,
//! `verifyOwnerSocketCreate`, `verifyOwnerSocketAddr`, `verifyOwnerSocketMetadata`,
//! `closeHooks`, `Close`, `IsClosed`.
//!
//! Go's `access sync.RWMutex` is [`RwLock`]; `mode` / `lifecycle` / counters stay atomics so
//! the lock-free readers (`NeedsUserspace*`, `Mode`, `CgroupAttached`) keep their semantics.

use std::io;
use std::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::direct::{
    reclaim_closed_sockets_counted, validate_capacity, OpenSockets, SocketMetadataMap, SOCKET_CAPACITY,
    SOCKET_METADATA_SELF_BYPASS,
};
use crate::error::{self, cause, is_errno, join, new};
use crate::kernel::{
    link_close_complete, open_links, AttachPolicy, AttachType, CgroupHook, CgroupLink, CookieMap, ProbeError,
    ProbeKind, ProgramSpec, SelfBypassKernel, StorageMap,
};
use crate::selection::{
    new_fallback_attempt, selected_backend, BackendSelections, FallbackAttempt, MAX_FALLBACK_ATTEMPTS,
};
use crate::{
    RawSock, SelfBypassMode, SocketCookies, SocketRegistration, SocketRegistry, LIFECYCLE_CONFIGURED,
    LIFECYCLE_REGISTRATION, LIFECYCLE_UNREGISTER,
};

/// self_bypass.go::errSelfBypassClosed
pub const ERR_CLOSED: &str = "eBPF self-bypass is closed";
const ERR_MAP_UNAVAILABLE: &str = "eBPF self-bypass map is unavailable";

/// self_bypass.go::SelfBypassCgroupConfig
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SelfBypassCgroupConfig {
    pub enable_tcp: bool,
    pub enable_udp: bool,
    pub enable_ipv6: bool,
    pub direct: bool,
    /// Optional TC socket-local visibility backend; never changes the selected data plane.
    pub enable_socket_storage: bool,
}

/// Backend names (self_bypass.go `selfBypassDecision*` … `selfBypassReclaimProcFD`).
pub mod backend {
    pub const DECISION_CGROUP_TGID: &str = "cgroup_tgid";
    pub const DECISION_DIRECT_TGID: &str = "direct_tgid";
    pub const DECISION_USERSPACE: &str = "userspace_control";
    pub const PRODUCER_SOCKET_CREATE: &str = "cgroup_sock_create";
    pub const PRODUCER_CGROUP_ADDR: &str = "cgroup_addr";
    pub const PRODUCER_USERSPACE: &str = "userspace_control";
    pub const PRODUCER_NONE: &str = "none";
    pub const VISIBILITY_COOKIE_HASH: &str = "cookie_hash";
    pub const VISIBILITY_SK_STORAGE: &str = "sk_storage";
    pub const VISIBILITY_DIRECT_TGID: &str = "direct_tgid";
    pub const CLEANUP_SOCKET_RELEASE: &str = "socket_release";
    pub const CLEANUP_USERSPACE: &str = "userspace_unregister";
    pub const CLEANUP_NONE: &str = "none";
    pub const CLEANUP_SK_STORAGE: &str = "sk_storage";
    pub const RECLAIM_PROC_FD: &str = "proc_fd_reclaim";
    pub const RECLAIM_NONE: &str = "none";
}
use backend::*;

/// self_bypass.go::bpfSockAddrSocketOffset (the value the asm builders use).
pub const BPF_SOCK_ADDR_SOCKET_OFFSET: i32 = core_ebpf_asm::self_bypass::BPF_SOCK_ADDR_SOCKET_OFFSET as i32;
/// self_bypass.go::selfBypassProbePort
pub const PROBE_PORT: u16 = 9;

/// self_bypass.go::selfBypassPath: the resolved ownership contract of one running backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelfBypassPath {
    pub decision: &'static str,
    pub producer: &'static str,
    pub visibility: &'static str,
    pub cleanup: &'static str,
    pub reclaim: &'static str,
    pub register: bool,
    pub unregister: bool,
}

pub const USERSPACE_PATH: SelfBypassPath = SelfBypassPath {
    decision: DECISION_USERSPACE,
    producer: PRODUCER_USERSPACE,
    visibility: VISIBILITY_COOKIE_HASH,
    cleanup: CLEANUP_USERSPACE,
    reclaim: RECLAIM_PROC_FD,
    register: true,
    unregister: true,
};
pub const CGROUP_SOCKET_PATH: SelfBypassPath = SelfBypassPath {
    decision: DECISION_CGROUP_TGID,
    producer: PRODUCER_SOCKET_CREATE,
    visibility: VISIBILITY_COOKIE_HASH,
    cleanup: CLEANUP_SOCKET_RELEASE,
    reclaim: RECLAIM_NONE,
    register: false,
    unregister: false,
};
pub const CGROUP_ADDRESS_PATH: SelfBypassPath = SelfBypassPath {
    decision: DECISION_CGROUP_TGID,
    producer: PRODUCER_CGROUP_ADDR,
    visibility: VISIBILITY_COOKIE_HASH,
    cleanup: CLEANUP_USERSPACE,
    reclaim: RECLAIM_PROC_FD,
    register: true,
    unregister: true,
};
pub const CGROUP_ADDRESS_RELEASE_PATH: SelfBypassPath = SelfBypassPath {
    decision: DECISION_CGROUP_TGID,
    producer: PRODUCER_CGROUP_ADDR,
    visibility: VISIBILITY_COOKIE_HASH,
    cleanup: CLEANUP_SOCKET_RELEASE,
    reclaim: RECLAIM_NONE,
    register: false,
    unregister: false,
};
pub const USERSPACE_RELEASE_PATH: SelfBypassPath = SelfBypassPath {
    decision: DECISION_USERSPACE,
    producer: PRODUCER_USERSPACE,
    visibility: VISIBILITY_COOKIE_HASH,
    cleanup: CLEANUP_USERSPACE,
    reclaim: RECLAIM_PROC_FD,
    register: true,
    unregister: true,
};
pub const DIRECT_TGID_PATH: SelfBypassPath = SelfBypassPath {
    decision: DECISION_DIRECT_TGID,
    producer: PRODUCER_NONE,
    visibility: VISIBILITY_DIRECT_TGID,
    cleanup: CLEANUP_NONE,
    reclaim: RECLAIM_NONE,
    register: false,
    unregister: false,
};

/// self_bypass.go::SelfBypassDiagnostics (JSON: `selections`, `mode`, `decision_backend`,
/// `producer_backend`, `visibility_backend`, `cleanup_backend`, `reclaim_backend`,
/// `attachment_backend`, `fallback_reason,omitempty`, `reclaim_attempts`, `reclaimed_sockets`,
/// `reclaim_failures`, `reclaim_last_at,omitempty`, `storage_write_failures`,
/// `cookie_fallbacks`, `fallback_attempts,omitempty`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SelfBypassDiagnostics {
    pub selections: BackendSelections,
    pub mode: String,
    pub decision_backend: String,
    pub producer_backend: String,
    pub visibility_backend: String,
    pub cleanup_backend: String,
    pub reclaim_backend: String,
    pub attachment_backend: String,
    pub fallback_reason: String,
    pub reclaim_attempts: u64,
    pub reclaimed_sockets: u64,
    pub reclaim_failures: u64,
    pub reclaim_last_at: i64,
    pub storage_write_failures: u64,
    pub cookie_fallbacks: u64,
    pub fallback_attempts: Vec<FallbackAttempt>,
}

/// What [`SelfBypass::with_runtime_fds`] hands over (runtime_resources.go:139-143): kernel FDs,
/// `-1` where Go holds nil.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SelfBypassRuntimeFds {
    /// `b.programs`: one per held cgroup link.
    pub programs: Vec<i32>,
    /// `b.sockets` (`sb_self_sockets`).
    pub sockets: i32,
    /// `b.storage` (`sb_self_store`).
    pub storage: i32,
}

#[derive(Default)]
struct State {
    sockets: Option<Box<dyn CookieMap>>,
    storage: Option<Box<dyn StorageMap>>,
    storage_requested: bool,
    storage_preferred: bool,
    storage_producer: bool,
    storage_active: bool,
    closed: bool,
    links: Vec<Option<Box<dyn CgroupLink>>>,
    decision_backend: &'static str,
    producer_backend: &'static str,
    visibility_backend: &'static str,
    cleanup_backend: &'static str,
    reclaim_backend: &'static str,
    attachment_backend: &'static str,
    fallback_reason: &'static str,
    fallback_attempts: Vec<FallbackAttempt>,
    direct_tgid: u32,
    direct_verified: bool,
    requested_decision: &'static str,
    decision_probe: &'static str,
    direct_fallback: SelfBypassCgroupConfig,
    cgroup_path: String,
    cgroup_config: SelfBypassCgroupConfig,
    cgroup_owner_tgid: u32,
}

/// sing-ebpf `SelfBypass`.
pub struct SelfBypass {
    capacity: u32,
    state: RwLock<State>,
    mode: AtomicU32,
    lifecycle: AtomicU32,
    reclaim_attempts: AtomicU64,
    reclaimed_sockets: AtomicU64,
    reclaim_failures: AtomicU64,
    reclaim_last_at: AtomicI64,
    storage_write_fails: AtomicU64,
    cookie_fallbacks: AtomicU64,
    kernel: Box<dyn SelfBypassKernel>,
    cookies: Box<dyn SocketCookies>,
    open: Box<dyn OpenSockets + Send + Sync>,
}

/// Adapter so `reclaim_closed_sockets_counted` can walk the cookie map.
struct MapView<'a>(&'a dyn CookieMap);
impl SocketMetadataMap for MapView<'_> {
    fn entries(&self) -> io::Result<Vec<(u64, u32)>> {
        self.0.entries()
    }
    fn delete(&self, cookie: u64) -> io::Result<bool> {
        match self.0.delete(cookie) {
            Ok(()) => Ok(true),
            Err(e) if is_errno(&e, error::ENOENT) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

fn now_nanos() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as i64).unwrap_or(0)
}

impl SelfBypass {
    /// self_bypass.go::NewSelfBypass (default capacity).
    pub fn with_kernel(
        kernel: Box<dyn SelfBypassKernel>,
        cookies: Box<dyn SocketCookies>,
        open: Box<dyn OpenSockets + Send + Sync>,
    ) -> Self {
        Self::with_capacity(SOCKET_CAPACITY, kernel, cookies, open).expect("default capacity is valid")
    }

    /// self_bypass.go::NewSelfBypassWithCapacity: creates no kernel object.
    pub fn with_capacity(
        capacity: u32,
        kernel: Box<dyn SelfBypassKernel>,
        cookies: Box<dyn SocketCookies>,
        open: Box<dyn OpenSockets + Send + Sync>,
    ) -> io::Result<Self> {
        let capacity = validate_capacity(capacity)?;
        Ok(Self {
            capacity,
            state: RwLock::new(State::default()),
            mode: AtomicU32::new(SelfBypassMode::Userspace as u32),
            lifecycle: AtomicU32::new(0),
            reclaim_attempts: AtomicU64::new(0),
            reclaimed_sockets: AtomicU64::new(0),
            reclaim_failures: AtomicU64::new(0),
            reclaim_last_at: AtomicI64::new(0),
            storage_write_fails: AtomicU64::new(0),
            cookie_fallbacks: AtomicU64::new(0),
            kernel,
            cookies,
            open,
        })
    }

    /// A userspace-only instance around an already created cookie map (no cgroup hooks).
    pub fn new(map: Box<dyn CookieMap>, cookies: Box<dyn SocketCookies>) -> Self {
        let b = Self::with_kernel(Box::new(crate::memory::NoKernel), cookies, Box::new(crate::procfs::ProcSelfFd));
        b.write().sockets = Some(map);
        b
    }

    /// Test seam: overwrite the lifecycle bits directly.
    pub fn set_lifecycle(&self, state: u32) {
        self.lifecycle.store(state, Ordering::Release);
    }

    fn read(&self) -> RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(|e| e.into_inner())
    }
    fn write(&self) -> RwLockWriteGuard<'_, State> {
        self.state.write().unwrap_or_else(|e| e.into_inner())
    }

    fn mode_load(&self) -> SelfBypassMode {
        SelfBypassMode::from_u32(self.mode.load(Ordering::Acquire))
    }
    fn mode_store(&self, m: SelfBypassMode) {
        self.mode.store(m as u32, Ordering::Release)
    }

    // ------------------------------------------------------------------ maps

    /// self_bypass.go::Prepare
    pub fn prepare(&self) -> io::Result<()> {
        self.with_prepared_map(|_| ())
    }

    /// self_bypass.go::PreparedMap: runs `f` on the map, creating it first if needed.
    pub fn with_prepared_map<T>(&self, f: impl FnOnce(&dyn CookieMap) -> T) -> io::Result<T> {
        let mut s = self.write();
        self.prepare_map_locked(&mut s)?;
        Ok(f(s.sockets.as_deref().expect("prepared")))
    }

    /// FD of the prepared map, for the TC / cgroup program builders.
    pub fn prepared_map_fd(&self) -> io::Result<i32> {
        self.with_prepared_map(|m| m.fd())
    }

    fn prepare_map_locked(&self, s: &mut State) -> io::Result<()> {
        if s.closed {
            return Err(new(ERR_CLOSED));
        }
        if s.sockets.is_some() {
            return Ok(());
        }
        if self.capacity == 0 {
            return Err(new(ERR_MAP_UNAVAILABLE));
        }
        let m =
            self.kernel.create_socket_map(self.capacity).map_err(|e| cause(e, "create eBPF self-bypass socket map"))?;
        s.sockets = Some(m);
        Ok(())
    }

    fn prepare_storage_locked(&self, s: &mut State) -> io::Result<i32> {
        if s.closed {
            return Err(new(ERR_CLOSED));
        }
        if let Some(st) = &s.storage {
            return Ok(st.fd());
        }
        let st =
            self.kernel.create_storage_map().map_err(|e| cause(e, "create eBPF self-bypass socket storage map"))?;
        let fd = st.fd();
        s.storage = Some(st);
        Ok(fd)
    }

    /// self_bypass.go::Map: true once the map exists (the map itself is borrowed through
    /// [`Self::with_prepared_map`]).
    pub fn has_map(&self) -> bool {
        self.read().sockets.is_some()
    }

    /// self_bypass.go::beginStorageSelection: the storage map FD for a new TC object load
    /// (`None` when not requested); clears the previous reader's activation.
    pub fn begin_storage_selection(&self) -> Option<i32> {
        let mut s = self.write();
        if !s.storage_requested || s.closed {
            return None;
        }
        s.storage_active = false;
        s.storage.as_ref().map(|st| st.fd())
    }

    /// self_bypass.go::ActivateStorage: the representative TC storage object loaded.
    pub fn activate_storage(&self) {
        let mut s = self.write();
        if s.closed || s.storage.is_none() || self.mode_load() == SelfBypassMode::DirectTgid {
            return;
        }
        s.storage_active = true;
        if s.storage_producer {
            let base = match self.mode_load() {
                SelfBypassMode::CgroupSocketAddr => CGROUP_ADDRESS_PATH,
                SelfBypassMode::CgroupSocketAddrRelease => CGROUP_ADDRESS_RELEASE_PATH,
                _ => CGROUP_SOCKET_PATH,
            };
            let path = SelfBypassPath { visibility: VISIBILITY_SK_STORAGE, cleanup: CLEANUP_SK_STORAGE, ..base };
            self.apply_path_locked(&mut s, path);
            return;
        }
        // A non-exclusive cgroup cannot publish metadata for only this process: userspace
        // writes storage through the live socket FD instead.
        let path = SelfBypassPath { visibility: VISIBILITY_SK_STORAGE, cleanup: CLEANUP_SK_STORAGE, ..USERSPACE_PATH };
        self.apply_path_locked(&mut s, path);
    }

    /// self_bypass.go::setStorageFallback: the TC storage object did not load.
    pub fn set_storage_fallback(&self, reason: &'static str) {
        if reason.is_empty() {
            return;
        }
        let mut s = self.write();
        if s.storage_requested && !s.storage_active {
            let mut reason = reason;
            let mut mode = self.mode_load();
            if s.storage_producer && self.rollback_storage_producer_locked(&mut s).is_err() {
                self.mode_store(SelfBypassMode::Userspace);
                self.apply_path_locked(&mut s, USERSPACE_PATH);
                reason = "tc_storage_writer_rollback_failed";
                mode = SelfBypassMode::Userspace;
            }
            self.set_cookie_path_diagnostics_locked(&mut s, mode);
            s.storage_requested = false;
            let _ = Self::close_storage_locked(&mut s);
            s.fallback_reason = reason;
            Self::record_fallback_attempt_locked(&mut s, "sk_storage", "representative_object_load", reason, None);
        }
    }

    fn record_fallback_attempt_locked(
        s: &mut State,
        candidate: &str,
        stage: &str,
        reason: &str,
        err: Option<&io::Error>,
    ) {
        if s.fallback_attempts.len() >= MAX_FALLBACK_ATTEMPTS {
            return;
        }
        if matches!(stage, "helper_probe" | "ownership" | "owner" | "path_detect") {
            return;
        }
        s.fallback_attempts.push(new_fallback_attempt(candidate, stage, reason, err));
    }

    fn set_cookie_path_diagnostics_locked(&self, s: &mut State, mode: SelfBypassMode) {
        let path = match mode {
            SelfBypassMode::CgroupSocket => CGROUP_SOCKET_PATH,
            SelfBypassMode::CgroupSocketAddrRelease => CGROUP_ADDRESS_RELEASE_PATH,
            SelfBypassMode::CgroupSocketAddr => CGROUP_ADDRESS_PATH,
            _ => USERSPACE_PATH,
        };
        self.apply_path_locked(s, path);
    }

    /// self_bypass.go::rollbackStorageProducerLocked: re-attach the same hooks with the
    /// cookie-only programs.
    fn rollback_storage_producer_locked(&self, s: &mut State) -> io::Result<()> {
        let mode = self.mode_load();
        self.close_hooks(s).map_or(Ok(()), Err)?;
        let path = s.cgroup_path.clone();
        let (config, owner) = (s.cgroup_config, s.cgroup_owner_tgid);
        let result = match mode {
            SelfBypassMode::CgroupSocket => self
                .attach_cgroup_socket(s, &path, owner, -1)
                .and_then(|_| self.verify_owner_metadata(s, false, config, false))
                .map(|_| self.apply_path_locked(s, CGROUP_SOCKET_PATH)),
            SelfBypassMode::CgroupSocketAddr | SelfBypassMode::CgroupSocketAddrRelease => {
                let mut r = self
                    .attach_cgroup_socket_addr(s, &path, config, owner, -1)
                    .and_then(|_| self.verify_owner_metadata(s, true, config, false));
                if r.is_ok() && mode == SelfBypassMode::CgroupSocketAddrRelease {
                    r = self.attach_cgroup_release(s, &path, false);
                }
                r.map(|_| {
                    self.apply_path_locked(
                        s,
                        if mode == SelfBypassMode::CgroupSocketAddr {
                            CGROUP_ADDRESS_PATH
                        } else {
                            CGROUP_ADDRESS_RELEASE_PATH
                        },
                    )
                })
            }
            _ => return Ok(()),
        };
        if let Err(e) = result {
            let close = self.close_hooks(s);
            return Err(join([Some(e), close]).expect("non-empty"));
        }
        self.mode_store(mode);
        s.storage_producer = false;
        Ok(())
    }

    fn close_storage_locked(s: &mut State) -> io::Result<()> {
        let Some(st) = &s.storage else { return Ok(()) };
        st.close()?;
        s.storage = None;
        Ok(())
    }

    // ------------------------------------------------------------------ attach

    /// self_bypass.go::AttachCgroup
    pub fn attach_cgroup(&self, config: SelfBypassCgroupConfig) -> io::Result<()> {
        let mut guard = self.write();
        let s = &mut *guard;
        self.prepare_map_locked(s)?;
        if self.mode_load() != SelfBypassMode::Userspace {
            return Ok(());
        }
        let mut config = config;
        s.fallback_reason = "";
        s.fallback_attempts.clear();
        if s.requested_decision.is_empty() {
            s.requested_decision = if config.direct { "direct_tgid" } else { "cgroup_tgid" };
        }
        if config.direct {
            let owner = self.kernel.owner_tgid();
            match owner {
                Ok(tgid) if self.kernel.have_current_pid_tgid_helper() => {
                    config.direct = false;
                    s.direct_tgid = tgid;
                    s.direct_verified = false;
                    s.decision_probe = "pass";
                    s.direct_fallback = config;
                    self.apply_path_locked(s, DIRECT_TGID_PATH);
                    self.mode_store(SelfBypassMode::DirectTgid);
                    return Ok(());
                }
                Err(e) => {
                    s.decision_probe = "unknown";
                    s.fallback_reason = "direct_tgid_owner_unavailable";
                    {
                        let r = s.fallback_reason;
                        Self::record_fallback_attempt_locked(s, "direct_tgid", "owner", r, Some(&e));
                    }
                }
                Ok(_) => {
                    s.decision_probe = "fail";
                    s.fallback_reason = "direct_tgid_helper_unavailable";
                    {
                        let r = s.fallback_reason;
                        Self::record_fallback_attempt_locked(s, "direct_tgid", "helper_probe", r, None);
                    }
                }
            }
        }
        s.storage_requested = config.enable_socket_storage;
        s.storage_preferred = config.enable_socket_storage;
        let mut storage_fd = -1;
        if s.storage_requested {
            match self.prepare_storage_locked(s) {
                Ok(fd) => storage_fd = fd,
                Err(e) => {
                    s.fallback_reason = "sk_storage_map_unavailable";
                    {
                        let r = s.fallback_reason;
                        Self::record_fallback_attempt_locked(s, "sk_storage", "map_create", r, Some(&e));
                    }
                }
            }
        }
        if open_links(&s.links) > 0 {
            if let Some(e) = self.close_hooks(s) {
                return Err(cause(e, "finish previous eBPF self-bypass cleanup"));
            }
        }
        let cgroup_path = match self.kernel.process_cgroup2_path() {
            Ok(p) => p,
            Err(e) => {
                s.fallback_reason = "cgroup_path_unavailable";
                {
                    let r = s.fallback_reason;
                    Self::record_fallback_attempt_locked(s, "cgroup", "path_detect", r, Some(&e));
                }
                return Err(cause(e, "detect process cgroup v2"));
            }
        };
        let (mut exclusive, exclusive_err) = match self.kernel.process_cgroup_exclusive(&cgroup_path) {
            Ok(x) => (x, None),
            Err(e) => (false, Some(e)),
        };
        let exclusive_failed = exclusive_err.is_some();
        let mut attach_errors: Vec<Option<io::Error>> = vec![exclusive_err];
        let mut owner_tgid = 0;
        if exclusive {
            match self.kernel.owner_tgid() {
                Ok(t) => owner_tgid = t,
                Err(e) => {
                    attach_errors.push(Some(e));
                    exclusive = false;
                }
            }
        } else if !exclusive_failed {
            attach_errors.push(Some(new("process cgroup contains other processes")));
        }
        if !exclusive {
            let summary = join(attach_errors.iter().map(|e| e.as_ref().map(clone_err)));
            Self::record_fallback_attempt_locked(
                s,
                "cgroup_tgid",
                "ownership",
                "exclusive_cgroup_unavailable",
                summary.as_ref(),
            );
        }
        if exclusive {
            s.cgroup_path = cgroup_path.clone();
            s.cgroup_config = config;
            s.cgroup_owner_tgid = owner_tgid;

            // 1. socket create + release, with storage writer if requested.
            let create_storage_fd = storage_fd;
            let mut r = self.attach_cgroup_socket(s, &cgroup_path, owner_tgid, create_storage_fd);
            if r.is_ok() {
                r = self.verify_owner_metadata(s, false, config, create_storage_fd >= 0);
                if r.is_ok() {
                    s.storage_producer = create_storage_fd >= 0;
                    self.apply_path_locked(s, CGROUP_SOCKET_PATH);
                    self.mode_store(SelfBypassMode::CgroupSocket);
                    return Ok(());
                }
                if let Some(ce) = self.close_hooks(s) {
                    return Err(join([r.err(), Some(ce)]).expect("non-empty"));
                }
            }
            let e = r.err().expect("failed");
            Self::record_fallback_attempt_locked(
                s,
                "cgroup_sock_create",
                "attach_and_verify",
                "cgroup_socket_create_unavailable",
                Some(&e),
            );
            attach_errors.push(Some(e));
            if open_links(&s.links) > 0 {
                return Err(join(attach_errors).expect("non-empty"));
            }
            if create_storage_fd >= 0 {
                // The storage writer is optional: retry the same hook cookie-only first.
                let mut r = self.attach_cgroup_socket(s, &cgroup_path, owner_tgid, -1);
                if r.is_ok() {
                    r = self.verify_owner_metadata(s, false, config, false);
                    if r.is_ok() {
                        s.fallback_reason = "sk_storage_cgroup_writer_unavailable";
                        self.apply_path_locked(s, CGROUP_SOCKET_PATH);
                        self.mode_store(SelfBypassMode::CgroupSocket);
                        return Ok(());
                    }
                    if let Some(ce) = self.close_hooks(s) {
                        return Err(join([r.err(), Some(ce)]).expect("non-empty"));
                    }
                }
                let e = r.err().expect("failed");
                Self::record_fallback_attempt_locked(
                    s,
                    "cgroup_sock_create",
                    "cookie_retry",
                    "sk_storage_cgroup_writer_unavailable",
                    Some(&e),
                );
                attach_errors.push(Some(e));
                if open_links(&s.links) > 0 {
                    return Err(join(attach_errors).expect("non-empty"));
                }
            }

            // 2. connect / sendmsg hooks (+ release when possible).
            let addr_storage_fd = storage_fd;
            let mut r = self.attach_cgroup_socket_addr(s, &cgroup_path, config, owner_tgid, addr_storage_fd);
            if r.is_ok() {
                r = self.verify_owner_metadata(s, true, config, addr_storage_fd >= 0);
                if r.is_ok() {
                    match self.attach_cgroup_release(s, &cgroup_path, false) {
                        Ok(()) => {
                            s.storage_producer = addr_storage_fd >= 0;
                            self.apply_path_locked(s, CGROUP_ADDRESS_RELEASE_PATH);
                            self.mode_store(SelfBypassMode::CgroupSocketAddrRelease);
                            return Ok(());
                        }
                        Err(re) => Self::record_fallback_attempt_locked(
                            s,
                            "cgroup_addr_release",
                            "release_attach",
                            "socket_release_unavailable",
                            Some(&re),
                        ),
                    }
                    // Keep the address hooks and pair them with userspace cookie registration.
                    s.fallback_reason = "socket_release_unavailable";
                    s.storage_producer = addr_storage_fd >= 0;
                    self.apply_path_locked(s, CGROUP_ADDRESS_PATH);
                    self.mode_store(SelfBypassMode::CgroupSocketAddr);
                    return Ok(());
                }
                if let Some(ce) = self.close_hooks(s) {
                    return Err(join([r.err(), Some(ce)]).expect("non-empty"));
                }
            }
            let e = r.err().expect("failed");
            Self::record_fallback_attempt_locked(
                s,
                "cgroup_addr",
                "attach_and_verify",
                "cgroup_addr_unavailable",
                Some(&e),
            );
            attach_errors.push(Some(e));
            if open_links(&s.links) > 0 {
                return Err(join(attach_errors).expect("non-empty"));
            }
            if addr_storage_fd >= 0 {
                let mut r = self.attach_cgroup_socket_addr(s, &cgroup_path, config, owner_tgid, -1);
                if r.is_ok() {
                    r = self.verify_owner_metadata(s, true, config, false);
                    if r.is_ok() {
                        match self.attach_cgroup_release(s, &cgroup_path, false) {
                            Ok(()) => {
                                s.fallback_reason = "sk_storage_cgroup_writer_unavailable";
                                self.apply_path_locked(s, CGROUP_ADDRESS_RELEASE_PATH);
                                self.mode_store(SelfBypassMode::CgroupSocketAddrRelease);
                                return Ok(());
                            }
                            Err(re) => Self::record_fallback_attempt_locked(
                                s,
                                "cgroup_addr_release",
                                "release_attach",
                                "socket_release_unavailable",
                                Some(&re),
                            ),
                        }
                        s.fallback_reason = "socket_release_unavailable";
                        self.apply_path_locked(s, CGROUP_ADDRESS_PATH);
                        self.mode_store(SelfBypassMode::CgroupSocketAddr);
                        return Ok(());
                    }
                    if let Some(ce) = self.close_hooks(s) {
                        return Err(join([r.err(), Some(ce)]).expect("non-empty"));
                    }
                }
                let e = r.err().expect("failed");
                Self::record_fallback_attempt_locked(
                    s,
                    "cgroup_addr",
                    "cookie_retry",
                    "sk_storage_cgroup_writer_unavailable",
                    Some(&e),
                );
                attach_errors.push(Some(e));
                if open_links(&s.links) > 0 {
                    return Err(join(attach_errors).expect("non-empty"));
                }
            }
        }

        // 3. A release-only hook is safe on a shared cgroup: it only deletes our cookies.
        match self.attach_cgroup_release(s, &cgroup_path, true) {
            Ok(()) => {
                self.apply_path_locked(s, USERSPACE_RELEASE_PATH);
                self.mode_store(SelfBypassMode::UserspaceRelease);
                s.fallback_reason = "cgroup_socket_hooks_unavailable";
                Ok(())
            }
            Err(re) => {
                s.fallback_reason = "cgroup_hooks_unavailable";
                {
                    let r = s.fallback_reason;
                    Self::record_fallback_attempt_locked(s, "userspace_release", "attach", r, Some(&re));
                }
                attach_errors.push(Some(re));
                Err(join(attach_errors).expect("non-empty"))
            }
        }
    }

    fn apply_path_locked(&self, s: &mut State, path: SelfBypassPath) {
        s.decision_backend = path.decision;
        s.producer_backend = path.producer;
        s.visibility_backend = path.visibility;
        s.cleanup_backend = path.cleanup;
        s.reclaim_backend = path.reclaim;
        s.attachment_backend = Self::current_attachment_backend(s);
        self.set_lifecycle_needs(path.register, path.unregister);
    }

    fn set_lifecycle_needs(&self, registration: bool, unregister: bool) {
        let mut state = LIFECYCLE_CONFIGURED;
        if registration {
            state |= LIFECYCLE_REGISTRATION;
        }
        if unregister {
            state |= LIFECYCLE_UNREGISTER;
        }
        self.lifecycle.store(state, Ordering::Release);
    }

    fn current_attachment_backend(s: &State) -> &'static str {
        if s.links.is_empty() {
            return "none";
        }
        let mut selected = "";
        for l in s.links.iter().flatten() {
            let m = l.mechanism();
            if selected.is_empty() {
                selected = m;
            } else if selected != m {
                return "mixed";
            }
        }
        if selected.is_empty() {
            "none"
        } else {
            selected
        }
    }

    // ------------------------------------------------------------------ runtime resources

    /// sing-ebpf @57b271b runtime_resources.go:134-145 `SelfBypass.RuntimeResources` up to
    /// `r.add`: under `b.access.RLock()`, `b.programs` (here one per held link, the program it
    /// keeps attached) and the maps `sockets` / `storage` as kernel FDs, `-1` for Go's nil. `f`
    /// runs under the read lock so the descriptors stay open while their infos are read.
    pub fn with_runtime_fds<T>(&self, f: impl FnOnce(&SelfBypassRuntimeFds) -> T) -> T {
        let s = self.read();
        let fds = SelfBypassRuntimeFds {
            programs: s.links.iter().flatten().map(|l| l.program_fd().unwrap_or(-1)).collect(),
            sockets: s.sockets.as_ref().map_or(-1, |m| m.fd()),
            storage: s.storage.as_ref().map_or(-1, |m| m.fd()),
        };
        f(&fds)
    }

    // ------------------------------------------------------------------ diagnostics

    /// self_bypass.go::Diagnostics: the selected paths after fallback; performs no probing.
    pub fn diagnostics(&self) -> SelfBypassDiagnostics {
        let s = self.read();
        let or = |v: &'static str, d: &'static str| if v.is_empty() { d } else { v };
        let mut result = SelfBypassDiagnostics {
            mode: self.mode_load().as_str().into(),
            decision_backend: or(s.decision_backend, DECISION_USERSPACE).into(),
            producer_backend: or(s.producer_backend, PRODUCER_USERSPACE).into(),
            visibility_backend: or(s.visibility_backend, VISIBILITY_COOKIE_HASH).into(),
            cleanup_backend: or(s.cleanup_backend, CLEANUP_USERSPACE).into(),
            reclaim_backend: or(s.reclaim_backend, RECLAIM_PROC_FD).into(),
            attachment_backend: or(s.attachment_backend, "none").into(),
            fallback_reason: s.fallback_reason.into(),
            fallback_attempts: s.fallback_attempts.clone(),
            reclaim_attempts: self.reclaim_attempts.load(Ordering::Relaxed),
            reclaimed_sockets: self.reclaimed_sockets.load(Ordering::Relaxed),
            reclaim_failures: self.reclaim_failures.load(Ordering::Relaxed),
            reclaim_last_at: self.reclaim_last_at.load(Ordering::Relaxed),
            storage_write_failures: self.storage_write_fails.load(Ordering::Relaxed),
            cookie_fallbacks: self.cookie_fallbacks.load(Ordering::Relaxed),
            selections: BackendSelections::new(),
        };
        let requested = or(s.requested_decision, "userspace_control");
        let mut verified = !s.closed && (open_links(&s.links) > 0 || s.sockets.is_some());
        let mut stage = "map_ready";
        if self.mode_load() == SelfBypassMode::DirectTgid {
            verified = s.direct_verified && !s.closed;
            stage = "object_load";
        }
        let mut decision = selected_backend(requested, &result.decision_backend, stage, verified);
        if !s.decision_probe.is_empty() {
            decision.probed = s.decision_probe.into();
        }
        decision.fallback_reason = s.fallback_reason.into();
        decision.fallback_attempts = s.fallback_attempts.clone();
        let visibility_requested =
            if s.storage_preferred || s.storage_requested || s.storage_active { "sk_storage" } else { "cookie_hash" };
        let visibility_verified = verified && (result.visibility_backend != "sk_storage" || s.storage_active);
        let mut attachment =
            selected_backend("bpf_link", &result.attachment_backend, "attach", !s.closed && open_links(&s.links) > 0);
        for l in s.links.iter().flatten() {
            if let Some(fallback) = l.legacy_fallback_error() {
                attachment.reject("bpf_link", "attach", "bpf_link_unavailable", Some(&new(fallback)));
            }
        }
        result.selections.insert("self_bypass".into(), decision);
        result.selections.insert(
            "self_visibility".into(),
            selected_backend(visibility_requested, &result.visibility_backend, stage, visibility_verified),
        );
        result.selections.insert(
            "self_cleanup".into(),
            selected_backend(&result.cleanup_backend, &result.cleanup_backend, stage, verified),
        );
        result.selections.insert("self_attachment".into(), attachment);
        result
    }

    /// self_bypass.go::verifyDirectCgroup: the direct-TGID cgroup object loaded.
    pub fn verify_direct_cgroup(&self) {
        let mut s = self.write();
        if s.direct_tgid != 0 && !s.closed {
            s.direct_verified = true;
        }
    }

    /// self_bypass.go::CleanupBackend
    pub fn cleanup_backend(&self) -> String {
        self.diagnostics().cleanup_backend
    }

    /// self_bypass.go::CgroupAttached
    pub fn cgroup_attached(&self) -> bool {
        self.mode_load().cgroup_attached()
    }

    /// self_bypass.go::Mode
    pub fn mode(&self) -> SelfBypassMode {
        self.mode_load()
    }

    /// self_bypass.go::DirectCgroupTGID
    pub fn direct_cgroup_tgid(&self) -> u32 {
        self.read().direct_tgid
    }

    /// self_bypass.go::fallbackDirectCgroup: the direct-TGID object failed to load; switch to
    /// the cookie bridge before the interception programs attach.
    pub fn fallback_direct_cgroup(&self) -> io::Result<()> {
        let (config, attempts) = {
            let mut guard = self.write();
            let s = &mut *guard;
            if s.direct_tgid == 0 {
                return Ok(());
            }
            let config = s.direct_fallback;
            s.direct_tgid = 0;
            s.direct_verified = false;
            s.direct_fallback = SelfBypassCgroupConfig::default();
            self.mode_store(SelfBypassMode::Userspace);
            s.decision_backend = "";
            s.producer_backend = "";
            s.visibility_backend = "";
            s.cleanup_backend = "";
            s.reclaim_backend = "";
            s.attachment_backend = "none";
            self.set_lifecycle_needs(true, true);
            s.fallback_reason = "direct_tgid_program_load_failed";
            {
                let r = s.fallback_reason;
                Self::record_fallback_attempt_locked(s, "direct_tgid", "representative_object_load", r, None);
            }
            (config, s.fallback_attempts.clone())
        };
        let r = self.attach_cgroup(config);
        let mut s = self.write();
        let mut merged = attempts;
        merged.append(&mut s.fallback_attempts);
        merged.truncate(MAX_FALLBACK_ATTEMPTS);
        s.fallback_attempts = merged;
        if r.is_ok() {
            s.fallback_reason = "direct_tgid_program_load_failed";
        }
        r
    }

    /// self_bypass.go::FallbackReason
    pub fn fallback_reason(&self) -> String {
        self.read().fallback_reason.into()
    }

    fn push_link(s: &mut State, l: Box<dyn CgroupLink>) {
        s.links.push(Some(l));
    }

    /// self_bypass.go::attachCgroupSocket
    fn attach_cgroup_socket(&self, s: &mut State, path: &str, owner: u32, storage_fd: i32) -> io::Result<()> {
        let map_fd = s.sockets.as_ref().map_or(-1, |m| m.fd());
        let create = self.kernel.load(&ProgramSpec::SelfCreate { map_fd, owner_tgid: owner, storage_fd })?;
        let release = match self.kernel.load(&ProgramSpec::SelfRelease { map_fd }) {
            Ok(p) => p,
            Err(e) => {
                let _ = create.close();
                return Err(e);
            }
        };
        let create_link =
            match self.kernel.attach(path, create, AttachType::InetSockCreate, AttachPolicy::AllowExclusive) {
                Ok(l) => l,
                Err(e) => {
                    let _ = release.close();
                    return Err(cause(e, "attach eBPF self-bypass socket-create hook"));
                }
            };
        match self.kernel.attach(path, release, AttachType::InetSockRelease, AttachPolicy::AllowExclusive) {
            Ok(release_link) => {
                s.links = vec![Some(create_link), Some(release_link)];
                Ok(())
            }
            Err(e) => {
                s.links = vec![Some(create_link)];
                let close = self.close_hooks(s);
                Err(join([Some(cause(e, "attach eBPF self-bypass socket-release hook")), close]).expect("non-empty"))
            }
        }
    }

    /// self_bypass.go::attachCgroupRelease
    fn attach_cgroup_release(&self, s: &mut State, path: &str, shared: bool) -> io::Result<()> {
        let map_fd = s.sockets.as_ref().map_or(-1, |m| m.fd());
        let program = self.kernel.load(&ProgramSpec::SelfRelease { map_fd })?;
        let policy = if shared { AttachPolicy::Shared } else { AttachPolicy::AllowExclusive };
        let l = self
            .kernel
            .attach(path, program, AttachType::InetSockRelease, policy)
            .map_err(|e| cause(e, "attach eBPF self-bypass socket-release cleanup hook"))?;
        Self::push_link(s, l);
        Ok(())
    }

    /// self_bypass.go::attachCgroupSocketAddr
    fn attach_cgroup_socket_addr(
        &self,
        s: &mut State,
        path: &str,
        config: SelfBypassCgroupConfig,
        owner: u32,
        storage_fd: i32,
    ) -> io::Result<()> {
        let map_fd = s.sockets.as_ref().map_or(-1, |m| m.fd());
        let mut links: Vec<Option<Box<dyn CgroupLink>>> = Vec::new();
        for hook in socket_addr_hooks(config) {
            let program =
                match self.kernel.load(&ProgramSpec::SelfSocketAddr { map_fd, hook, owner_tgid: owner, storage_fd }) {
                    Ok(p) => p,
                    Err(e) => {
                        s.links = links;
                        let close = self.close_hooks(s);
                        return Err(join([Some(e), close]).expect("non-empty"));
                    }
                };
            match self.kernel.attach(path, program, hook.attach_type, AttachPolicy::AllowExclusive) {
                Ok(l) => links.push(Some(l)),
                Err(e) => {
                    s.links = links;
                    let close = self.close_hooks(s);
                    let e = cause(e, format!("attach eBPF self-bypass {} hook", hook.hook_name));
                    return Err(join([Some(e), close]).expect("non-empty"));
                }
            }
        }
        s.links = links;
        Ok(())
    }

    // ------------------------------------------------------------------ registration

    /// self_bypass.go::SocketCookie: an empty cookie is an error.
    pub fn socket_cookie_checked(&self, socket: RawSock) -> io::Result<u64> {
        let c = self.cookies.cookie(socket)?;
        if c == 0 {
            return Err(new("socket returned an empty eBPF self-bypass cookie"));
        }
        Ok(c)
    }

    /// self_bypass.go::registerSocket
    fn register_socket_inner(&self, socket: RawSock) -> io::Result<SocketRegistration> {
        let needs_map = {
            let s = self.read();
            s.sockets.is_none() && !s.closed
        };
        if needs_map {
            // First registration before a data plane prepared the map: create it now so the
            // socket is excluded once interception starts.
            match self.prepare() {
                Err(e) if e.to_string() != ERR_CLOSED => return Err(e),
                _ => {}
            }
        }
        let s = self.read();
        let Some(sockets) = s.sockets.as_deref() else { return Ok(SocketRegistration::default()) };
        let value = SOCKET_METADATA_SELF_BYPASS;
        if s.storage_active {
            if let Some(storage) = s.storage.as_deref() {
                if storage.update(socket, value).is_ok() {
                    // Address-hook mode without sock_release still owns a cookie shadow.
                    if s.storage_producer && self.needs_userspace_unregister() {
                        let cookie = self
                            .socket_cookie_checked(socket)
                            .map_err(|e| cause(e, "read socket cookie for eBPF self-bypass cleanup"))?;
                        return Ok(SocketRegistration { cookie });
                    }
                    return Ok(SocketRegistration::default());
                }
                self.storage_write_fails.fetch_add(1, Ordering::Relaxed);
                self.cookie_fallbacks.fetch_add(1, Ordering::Relaxed);
            }
        }
        let cookie =
            self.socket_cookie_checked(socket).map_err(|e| cause(e, "read socket cookie for eBPF self-bypass"))?;
        let mut r = sockets.update(cookie, value);
        if matches!(&r, Err(e) if is_errno(e, error::E2BIG)) {
            self.reclaim_attempts.fetch_add(1, Ordering::Relaxed);
            self.reclaim_last_at.store(now_nanos(), Ordering::Relaxed);
            let (reclaimed, reclaim_err) = reclaim_closed_sockets_counted(&MapView(sockets), self.open.as_ref());
            self.reclaimed_sockets.fetch_add(reclaimed as u64, Ordering::Relaxed);
            if reclaim_err.is_some() {
                self.reclaim_failures.fetch_add(1, Ordering::Relaxed);
            }
            if reclaimed > 0 {
                r = sockets.update(cookie, value);
            }
        }
        r.map_err(|e| cause(e, "register eBPF self-bypass socket"))?;
        Ok(SocketRegistration { cookie })
    }

    // ------------------------------------------------------------------ verification

    /// self_bypass.go::verifyOwnerMetadata
    fn verify_owner_metadata(
        &self,
        s: &State,
        socket_addr: bool,
        config: SelfBypassCgroupConfig,
        storage: bool,
    ) -> io::Result<()> {
        if socket_addr {
            if !config.enable_tcp && !config.enable_udp {
                return Err(new("eBPF self-bypass socket-address hooks have no enabled protocol"));
            }
            if config.enable_tcp {
                self.verify_probe(s, ProbeKind::SocketAddr { ipv6: false, stream: true }, "TCP IPv4 connect", storage)?;
                if config.enable_ipv6 {
                    self.verify_probe(
                        s,
                        ProbeKind::SocketAddr { ipv6: true, stream: true },
                        "TCP IPv6 connect",
                        storage,
                    )?;
                }
            }
            if config.enable_udp {
                self.verify_probe(
                    s,
                    ProbeKind::SocketAddr { ipv6: false, stream: false },
                    "UDP IPv4 sendmsg",
                    storage,
                )?;
                if config.enable_ipv6 {
                    self.verify_probe(
                        s,
                        ProbeKind::SocketAddr { ipv6: true, stream: false },
                        "UDP IPv6 sendmsg",
                        storage,
                    )?;
                }
            }
            return Ok(());
        }
        self.verify_probe(s, ProbeKind::SocketCreate { ipv6: false }, "socket-create IPv4", storage)?;
        if config.enable_ipv6 {
            self.verify_probe(s, ProbeKind::SocketCreate { ipv6: true }, "socket-create IPv6", storage)?;
        }
        Ok(())
    }

    /// verifyOwnerSocketCreate / verifyOwnerSocketAddr + verifyOwnerSocketMetadata
    fn verify_probe(&self, s: &State, kind: ProbeKind, label: &str, storage: bool) -> io::Result<()> {
        let probe = self.kernel.probe_socket(kind).map_err(|e| match e {
            ProbeError::Create(e) => cause(e, format!("create eBPF self-bypass {label} probe socket")),
            ProbeError::Trigger(e) => cause(e, format!("trigger eBPF self-bypass {label} hook")),
        })?;
        let cookie =
            probe.cookie().map_err(|e| cause(e, format!("read eBPF self-bypass {label} probe socket cookie")))?;
        let sockets = s.sockets.as_deref().ok_or_else(|| new(ERR_MAP_UNAVAILABLE))?;
        let lookup = sockets.lookup(cookie);
        let _ = sockets.delete(cookie);
        match lookup {
            Ok(Some(m)) if m & SOCKET_METADATA_SELF_BYPASS != 0 => {}
            _ => return Err(new(format!("eBPF self-bypass {label} hook did not mark a socket of this process"))),
        }
        if storage {
            let ok = s
                .storage
                .as_deref()
                .and_then(|st| st.lookup(probe.fd()).ok().flatten())
                .is_some_and(|m| m & SOCKET_METADATA_SELF_BYPASS != 0);
            if !ok {
                return Err(new(format!("eBPF self-bypass {label} hook did not publish socket-local metadata")));
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------ close

    /// self_bypass.go::closeHooks: `None` on success. A failed legacy detach keeps its link
    /// (and every program) for a retry.
    fn close_hooks(&self, s: &mut State) -> Option<io::Error> {
        let mut errs: Vec<Option<io::Error>> = Vec::new();
        let mut all_closed = true;
        for slot in s.links.iter_mut().rev() {
            if let Some(l) = slot {
                let r = l.close();
                let complete = link_close_complete(l.as_ref(), &r);
                errs.push(r.err());
                if complete {
                    *slot = None;
                } else {
                    all_closed = false;
                }
            }
        }
        if !all_closed {
            return join(errs);
        }
        s.links.clear();
        self.mode_store(SelfBypassMode::Userspace);
        s.decision_backend = DECISION_USERSPACE;
        s.producer_backend = PRODUCER_USERSPACE;
        s.visibility_backend = VISIBILITY_COOKIE_HASH;
        s.cleanup_backend = CLEANUP_USERSPACE;
        s.reclaim_backend = RECLAIM_PROC_FD;
        s.attachment_backend = "none";
        s.direct_tgid = 0;
        s.direct_fallback = SelfBypassCgroupConfig::default();
        s.storage_producer = false;
        join(errs)
    }

    /// self_bypass.go::Close: no new map may be created once closing began; retry while a
    /// legacy attachment is still held.
    pub fn close(&self) -> io::Result<()> {
        let mut guard = self.write();
        let s = &mut *guard;
        s.closed = true;
        let close = self.close_hooks(s);
        if open_links(&s.links) > 0 {
            return close.map_or(Ok(()), Err);
        }
        let mut errs = vec![close, Self::close_storage_locked(s).err()];
        s.storage_active = false;
        if let Some(m) = s.sockets.take() {
            errs.push(m.close().err());
        }
        join(errs).map_or(Ok(()), Err)
    }

    /// self_bypass.go::IsClosed
    pub fn is_closed(&self) -> bool {
        let s = self.read();
        s.closed && s.sockets.is_none() && s.storage.is_none() && open_links(&s.links) == 0
    }

    #[cfg(test)]
    pub(crate) fn test_state<T>(&self, f: impl FnOnce(&mut TestState<'_>) -> T) -> T {
        let mut g = self.write();
        let mut t = TestState { s: &mut *g, b: self };
        f(&mut t)
    }
}

/// Test access to the private state (upstream tests build `&SelfBypass{...}` literals).
#[cfg(test)]
pub(crate) struct TestState<'a> {
    s: &'a mut State,
    b: &'a SelfBypass,
}

#[cfg(test)]
impl TestState<'_> {
    pub fn set_storage(&mut self, st: Box<dyn StorageMap>) {
        self.s.storage = Some(st);
    }
    pub fn set_storage_flags(&mut self, requested: bool, producer: bool, active: bool) {
        self.s.storage_requested = requested;
        self.s.storage_producer = producer;
        self.s.storage_active = active;
    }
    pub fn storage_flags(&self) -> (bool, bool, bool) {
        (self.s.storage_requested, self.s.storage_producer, self.s.storage_active)
    }
    pub fn set_mode(&mut self, m: SelfBypassMode) {
        self.b.mode_store(m)
    }
    pub fn apply_path(&mut self, p: SelfBypassPath) {
        self.b.apply_path_locked(self.s, p)
    }
    pub fn record_attempt(&mut self, candidate: &str, stage: &str, reason: &str, err: Option<&io::Error>) {
        SelfBypass::record_fallback_attempt_locked(self.s, candidate, stage, reason, err)
    }
    pub fn push_link(&mut self, l: Box<dyn CgroupLink>) {
        SelfBypass::push_link(self.s, l)
    }
}

fn clone_err(e: &io::Error) -> io::Error {
    io::Error::new(e.kind(), e.to_string())
}

/// self_bypass.go::selfBypassSocketAddrHooks
pub fn socket_addr_hooks(config: SelfBypassCgroupConfig) -> Vec<CgroupHook> {
    use crate::kernel::program_name as n;
    let mut hooks = Vec::with_capacity(4);
    if config.enable_tcp {
        hooks.push(CgroupHook {
            hook_name: "connect4",
            kernel_program_name: n::SELF_CONNECT4,
            attach_type: AttachType::Inet4Connect,
        });
        if config.enable_ipv6 {
            hooks.push(CgroupHook {
                hook_name: "connect6",
                kernel_program_name: n::SELF_CONNECT6,
                attach_type: AttachType::Inet6Connect,
            });
        }
    }
    if config.enable_udp {
        hooks.push(CgroupHook {
            hook_name: "sendmsg4",
            kernel_program_name: n::SELF_SENDMSG4,
            attach_type: AttachType::Udp4Sendmsg,
        });
        if config.enable_ipv6 {
            hooks.push(CgroupHook {
                hook_name: "sendmsg6",
                kernel_program_name: n::SELF_SENDMSG6,
                attach_type: AttachType::Udp6Sendmsg,
            });
        }
    }
    hooks
}

impl SocketRegistry for SelfBypass {
    /// self_bypass.go::NeedsUserspaceRegistration — unconfigured (0) means userspace.
    fn needs_userspace_registration(&self) -> bool {
        let s = self.lifecycle.load(Ordering::Acquire);
        s == 0 || s & LIFECYCLE_REGISTRATION != 0
    }
    /// self_bypass.go::NeedsUserspaceUnregister
    fn needs_userspace_unregister(&self) -> bool {
        let s = self.lifecycle.load(Ordering::Acquire);
        s == 0 || s & LIFECYCLE_UNREGISTER != 0
    }
    /// self_bypass.go::RegisterSocket
    fn register_socket(&self, socket: RawSock) -> io::Result<SocketRegistration> {
        if !self.needs_userspace_registration() {
            return Ok(SocketRegistration::default());
        }
        self.register_socket_inner(socket)
    }
    fn socket_cookie(&self, socket: RawSock) -> io::Result<u64> {
        self.socket_cookie_checked(socket)
    }
    /// self_bypass.go::UnregisterSocket — idempotent (a release hook may have won the race).
    fn unregister_cookie(&self, cookie: u64) -> io::Result<()> {
        if cookie == 0 || !self.needs_userspace_unregister() {
            return Ok(());
        }
        let s = self.read();
        let Some(sockets) = s.sockets.as_deref() else { return Ok(()) };
        match sockets.delete(cookie) {
            Ok(()) => Ok(()),
            Err(e) if is_errno(&e, error::ENOENT) => Ok(()),
            Err(e) => Err(cause(e, "unregister eBPF self-bypass socket")),
        }
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
#[path = "self_bypass_integration_tests.rs"]
mod integration_tests;

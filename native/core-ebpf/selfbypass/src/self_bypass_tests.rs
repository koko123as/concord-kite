//! sing-ebpf `internal/core/self_bypass_test.go` (logic parts) and selection / fallback paths
//! of `AttachCgroup` on the in-memory kernel.
use super::direct::OpenSockets;
use super::error;
use super::kernel::{AttachPolicy, AttachType, ProgramSpec};
use super::memory::*;
use super::procfs::process_cgroup_exclusive;
use super::self_bypass::*;
use super::*;
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

struct FdCookie;
impl SocketCookies for FdCookie {
    fn cookie(&self, s: RawSock) -> io::Result<u64> {
        Ok(s as u64 + 1000)
    }
}
#[derive(Default)]
struct OpenSet(Mutex<HashSet<u64>>);
impl OpenSockets for OpenSet {
    fn open_cookies(&self) -> io::Result<HashSet<u64>> {
        Ok(self.0.lock().unwrap().clone())
    }
}
struct SharedOpen(Arc<OpenSet>);
impl OpenSockets for SharedOpen {
    fn open_cookies(&self) -> io::Result<HashSet<u64>> {
        self.0.open_cookies()
    }
}

fn bypass_with(cfg: MemoryKernelConfig) -> (SelfBypass, MemoryKernel) {
    let k = MemoryKernel::new(cfg);
    let b =
        SelfBypass::with_capacity(64, Box::new(k.clone()), Box::new(FdCookie), Box::new(OpenSet::default())).unwrap();
    (b, k)
}
fn bare() -> SelfBypass {
    bypass_with(MemoryKernelConfig::default()).0
}
fn tcp_udp6() -> SelfBypassCgroupConfig {
    SelfBypassCgroupConfig { enable_tcp: true, enable_udp: true, enable_ipv6: true, ..Default::default() }
}

fn tempdir(tag: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let p = std::env::temp_dir().join(format!("sb-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

/// TestSelfBypassFallbackAttemptsAreBoundedSnapshots
#[test]
fn fallback_attempts_are_bounded_snapshots() {
    let b = bare();
    b.test_state(|t| {
        for _ in 0..selection::MAX_FALLBACK_ATTEMPTS + 2 {
            t.record_attempt("cgroup_addr", "attach", "unavailable", Some(&io::Error::other("\0".repeat(512))));
        }
    });
    let mut d = b.diagnostics();
    assert_eq!(d.fallback_attempts.len(), selection::MAX_FALLBACK_ATTEMPTS);
    assert!(d.fallback_attempts[0].detail.len() <= selection::MAX_FALLBACK_DETAIL + 3);
    d.fallback_attempts[0].reason = "changed".into();
    assert_eq!(b.diagnostics().fallback_attempts[0].reason, "unavailable");
}

/// TestProcessCgroupExclusive
#[test]
fn process_cgroup_exclusive_members() {
    let dir = tempdir("excl");
    let pid = std::process::id();
    fs::write(dir.join("cgroup.procs"), format!("{pid}\n")).unwrap();
    assert!(process_cgroup_exclusive(&dir, pid).unwrap());
    fs::write(dir.join("cgroup.procs"), format!("{pid}\n{}\n", pid + 1)).unwrap();
    assert!(!process_cgroup_exclusive(&dir, pid).unwrap());
    let _ = fs::remove_dir_all(dir);
}

/// TestProcessCgroupExclusiveRejectsPopulatedDescendant
#[test]
fn process_cgroup_exclusive_rejects_populated_descendant() {
    let dir = tempdir("desc");
    let pid = std::process::id();
    fs::write(dir.join("cgroup.procs"), format!("{pid}\n")).unwrap();
    let child = dir.join("child");
    fs::create_dir(&child).unwrap();
    fs::write(child.join("cgroup.procs"), format!("{}\n", pid + 1)).unwrap();
    assert!(!process_cgroup_exclusive(&dir, pid).unwrap());
    fs::write(child.join("cgroup.procs"), "").unwrap();
    assert!(process_cgroup_exclusive(&dir, pid).unwrap());
    let _ = fs::remove_dir_all(dir);
}

/// TestSelfBypassCloseRetainsFailedLegacyAttachment
#[test]
fn close_retains_failed_legacy_attachment() {
    let b = bare();
    b.test_state(|t| t.push_link(Box::new(MemoryLink::retryable(1))));
    let e = b.close().unwrap_err();
    assert!(error::is_errno(&e, error::EBUSY), "{e}");
    assert!(!b.is_closed());
    b.close().unwrap();
    assert!(b.is_closed());
}

/// TestSelfBypassSocketAddrHooks
#[test]
fn socket_addr_hooks_follow_config() {
    assert!(socket_addr_hooks(SelfBypassCgroupConfig::default()).is_empty());
    let names = |c| socket_addr_hooks(c).iter().map(|h| (h.hook_name, h.kernel_program_name)).collect::<Vec<_>>();
    assert_eq!(
        names(SelfBypassCgroupConfig { enable_tcp: true, ..Default::default() }),
        [("connect4", "sb_self_conn4")]
    );
    assert_eq!(
        names(tcp_udp6()),
        [
            ("connect4", "sb_self_conn4"),
            ("connect6", "sb_self_conn6"),
            ("sendmsg4", "sb_self_send4"),
            ("sendmsg6", "sb_self_send6")
        ]
    );
    let udp4 = socket_addr_hooks(SelfBypassCgroupConfig { enable_udp: true, ..Default::default() });
    assert_eq!(udp4.len(), 1);
    assert_eq!(udp4[0].attach_type, AttachType::Udp4Sendmsg);
}

/// TestSelfBypassLifecycleDimensions
#[test]
fn lifecycle_dimensions() {
    let b = bare();
    assert!(b.needs_userspace_registration() && b.needs_userspace_unregister());
    b.test_state(|t| t.apply_path(CGROUP_SOCKET_PATH));
    let d = b.diagnostics();
    assert_eq!(
        (
            d.decision_backend.as_str(),
            d.producer_backend.as_str(),
            d.visibility_backend.as_str(),
            d.cleanup_backend.as_str(),
            d.reclaim_backend.as_str()
        ),
        ("cgroup_tgid", "cgroup_sock_create", "cookie_hash", "socket_release", "none")
    );
    assert!(!b.needs_userspace_registration() && !b.needs_userspace_unregister());
}

/// TestSelfBypassResolvedPathsKeepLifecycleDimensionsTogether
#[test]
fn resolved_paths_keep_lifecycle_dimensions_together() {
    for (path, reg, unreg) in [
        (USERSPACE_PATH, true, true),
        (CGROUP_SOCKET_PATH, false, false),
        (CGROUP_ADDRESS_PATH, true, true),
        (CGROUP_ADDRESS_RELEASE_PATH, false, false),
        (DIRECT_TGID_PATH, false, false),
    ] {
        let b = bare();
        b.test_state(|t| t.apply_path(path));
        let d = b.diagnostics();
        assert_eq!(d.decision_backend, path.decision);
        assert_eq!(d.producer_backend, path.producer);
        assert_eq!(d.visibility_backend, path.visibility);
        assert_eq!(d.cleanup_backend, path.cleanup);
        assert_eq!(d.reclaim_backend, path.reclaim);
        assert_eq!((b.needs_userspace_registration(), b.needs_userspace_unregister()), (reg, unreg));
    }
}

/// TestSelfBypassStorageActivationUsesActualProducer
#[test]
fn storage_activation_uses_actual_producer() {
    let cases = [
        (SelfBypassMode::CgroupSocket, CGROUP_SOCKET_PATH, true, "cgroup_sock_create", false),
        (SelfBypassMode::CgroupSocketAddr, CGROUP_ADDRESS_PATH, true, "cgroup_addr", true),
        (SelfBypassMode::Userspace, USERSPACE_PATH, false, "userspace_control", true),
    ];
    for (mode, path, producer, want_producer, userspace) in cases {
        let b = bare();
        b.test_state(|t| {
            t.set_storage(Box::new(MemoryStorage::default()));
            t.set_storage_flags(false, producer, false);
            t.set_mode(mode);
            t.apply_path(path);
        });
        b.activate_storage();
        let d = b.diagnostics();
        assert_eq!(d.visibility_backend, "sk_storage");
        assert_eq!(d.producer_backend, want_producer);
        assert_eq!(d.cleanup_backend, "sk_storage");
        assert_eq!((b.needs_userspace_registration(), b.needs_userspace_unregister()), (userspace, userspace));
    }
}

/// TestSelfBypassPathCombinationMatrix
#[test]
fn path_combination_matrix() {
    use SelfBypassMode::*;
    for (mode, path, producer, decision, producer_id, reg, unreg) in [
        (Userspace, USERSPACE_PATH, false, "userspace_control", "userspace_control", true, true),
        (CgroupSocket, CGROUP_SOCKET_PATH, true, "cgroup_tgid", "cgroup_sock_create", false, false),
        (CgroupSocketAddr, CGROUP_ADDRESS_PATH, true, "cgroup_tgid", "cgroup_addr", true, true),
        (CgroupSocketAddrRelease, CGROUP_ADDRESS_RELEASE_PATH, true, "cgroup_tgid", "cgroup_addr", false, false),
        (UserspaceRelease, USERSPACE_RELEASE_PATH, false, "userspace_control", "userspace_control", true, true),
        (DirectTgid, DIRECT_TGID_PATH, false, "direct_tgid", "none", false, false),
    ] {
        let b = bare();
        b.test_state(|t| {
            t.set_storage(Box::new(MemoryStorage::default()));
            t.set_storage_flags(false, producer, false);
            t.set_mode(mode);
            t.apply_path(path);
        });
        b.activate_storage();
        let d = b.diagnostics();
        assert_eq!((d.decision_backend.as_str(), d.producer_backend.as_str()), (decision, producer_id), "{mode:?}");
        assert_eq!((b.needs_userspace_registration(), b.needs_userspace_unregister()), (reg, unreg), "{mode:?}");
        if mode == DirectTgid {
            assert_eq!((d.visibility_backend.as_str(), d.cleanup_backend.as_str()), ("direct_tgid", "none"));
        } else {
            assert_eq!((d.visibility_backend.as_str(), d.cleanup_backend.as_str()), ("sk_storage", "sk_storage"));
        }
    }
}

/// TestSelfBypassStorageSelectionRequiresCurrentReader
#[test]
fn storage_selection_requires_current_reader() {
    let b = bare();
    b.test_state(|t| {
        t.set_storage(Box::new(MemoryStorage { fd: 77, ..Default::default() }));
        t.set_storage_flags(true, false, true);
    });
    assert_eq!(b.begin_storage_selection(), Some(77));
    assert!(!b.test_state(|t| t.storage_flags()).2, "storage selection retained the previous TC reader state");
}

/// TestSelfBypassStorageFallbackRestoresCookieDiagnostics
#[test]
fn storage_fallback_restores_cookie_diagnostics() {
    let b = bare();
    b.test_state(|t| {
        t.set_storage_flags(true, false, false);
        t.set_mode(SelfBypassMode::CgroupSocket);
        t.apply_path(SelfBypassPath { visibility: "sk_storage", cleanup: "sk_storage", ..CGROUP_SOCKET_PATH });
    });
    b.set_storage_fallback("tc_storage_object_load_failed");
    let d = b.diagnostics();
    assert_eq!(d.visibility_backend, "cookie_hash");
    assert_eq!(d.producer_backend, "cgroup_sock_create");
    assert_eq!(d.cleanup_backend, "socket_release");
    assert_eq!(d.fallback_reason, "tc_storage_object_load_failed");
    assert!(!b.test_state(|t| t.storage_flags()).0);
}

/// TestNewSelfBypassCreatesNoKernelObject
#[test]
fn new_self_bypass_creates_no_kernel_object() {
    let (b, k) = bypass_with(MemoryKernelConfig::default());
    assert!(!b.has_map() && k.sockets.lock().unwrap().is_none());
    assert!(!b.is_closed());
    b.close().unwrap();
    assert!(b.is_closed());
    assert_eq!(b.prepare().unwrap_err().to_string(), ERR_CLOSED);
    assert_eq!(b.register_socket(3).unwrap(), SocketRegistration::default());
}

/// TestNewSelfBypassRejectsInvalidCapacity
#[test]
fn new_self_bypass_rejects_invalid_capacity() {
    for cap in [0, direct::MAX_CONFIGURABLE_MAP_CAPACITY + 1] {
        assert!(SelfBypass::with_capacity(cap, Box::new(NoKernel), Box::new(FdCookie), Box::new(OpenSet::default()))
            .is_err());
    }
}

/// TestSelfBypassReclaimsClosedSocketsWhenFull (in-memory map).
#[test]
fn reclaims_closed_sockets_when_full() {
    let k = MemoryKernel::new(MemoryKernelConfig::default());
    let open = Arc::new(OpenSet::default());
    let b = SelfBypass::with_capacity(3, Box::new(k.clone()), Box::new(FdCookie), Box::new(SharedOpen(open.clone())))
        .unwrap();
    b.prepare().unwrap();
    let map = k.sockets.lock().unwrap().clone().unwrap();
    b.register_socket(1).unwrap(); // live 1001
    b.register_socket(2).unwrap(); // closed 1002
    open.0.lock().unwrap().insert(1001);
    map.update(u64::MAX, process_tracker::SOCKET_METADATA_POLICY_BYPASS as u32).unwrap();
    open.0.lock().unwrap().insert(1003);
    b.register_socket(3).unwrap();
    assert!(map.contains(1001) && map.contains(1003) && map.contains(u64::MAX));
    assert!(!map.contains(1002));
    let d = b.diagnostics();
    assert_eq!((d.reclaim_attempts, d.reclaimed_sockets, d.reclaim_failures), (1, 1, 0));
    assert!(d.reclaim_last_at != 0);
}

/// TestSelfBypassPreparedMapIsStable / TestSelfBypassRegisterSocketCreatesMap
#[test]
fn prepared_map_is_stable_and_registration_creates_it() {
    let (b, k) = bypass_with(MemoryKernelConfig::default());
    let r = b.register_socket(5).unwrap();
    assert_eq!(r.cookie, 1005);
    let map = k.sockets.lock().unwrap().clone().unwrap();
    assert_eq!(map.lookup(1005).unwrap(), Some(1));
    assert_eq!(b.prepared_map_fd().unwrap(), map.fd);
    b.prepare().unwrap();
    assert!(Arc::ptr_eq(&k.sockets.lock().unwrap().as_ref().unwrap().entries, &map.entries));
    b.unregister_cookie(r.cookie).unwrap();
    b.unregister_cookie(r.cookie).unwrap();
    assert!(!map.contains(1005));
}

// ---------------------------------------------------------------- AttachCgroup selection

#[test]
fn attach_selects_socket_create_on_exclusive_cgroup() {
    let (b, k) = bypass_with(MemoryKernelConfig::default());
    b.attach_cgroup(tcp_udp6()).unwrap();
    assert_eq!(b.mode(), SelfBypassMode::CgroupSocket);
    assert!(!b.needs_userspace_registration() && !b.needs_userspace_unregister());
    let a = k.attached();
    assert_eq!(
        a.iter().map(|x| x.attach).collect::<Vec<_>>(),
        [AttachType::InetSockCreate, AttachType::InetSockRelease]
    );
    assert!(a.iter().all(|x| x.policy == AttachPolicy::AllowExclusive));
    assert!(matches!(a[0].spec, ProgramSpec::SelfCreate { owner_tgid: 4242, storage_fd: -1, map_fd: 100 }));
    let d = b.diagnostics();
    assert_eq!(d.attachment_backend, "bpf_link");
    assert_eq!(d.fallback_reason, "");
    let sel = &d.selections["self_bypass"];
    assert!(sel.verified && sel.selected == "cgroup_tgid" && sel.requested == "cgroup_tgid");
    // Second attach is a no-op once a hook mode is selected.
    b.attach_cgroup(tcp_udp6()).unwrap();
    assert_eq!(k.attached().len(), 2);
    b.close().unwrap();
    assert!(k.attached().is_empty() && b.is_closed());
}

#[test]
fn attach_falls_back_to_socket_addr_with_and_without_release() {
    let mut cfg = MemoryKernelConfig::default();
    cfg.reject_attach.insert(AttachType::InetSockCreate);
    let (b, k) = bypass_with(cfg.clone());
    b.attach_cgroup(tcp_udp6()).unwrap();
    assert_eq!(b.mode(), SelfBypassMode::CgroupSocketAddrRelease);
    assert_eq!(k.attached().len(), 5);
    let d = b.diagnostics();
    assert_eq!(d.fallback_attempts[0].candidate, "cgroup_sock_create");
    assert_eq!(d.fallback_attempts[0].reason, "cgroup_socket_create_unavailable");
    assert!(d.fallback_attempts[0].detail.starts_with("attach eBPF self-bypass socket-create hook"));

    cfg.reject_attach.insert(AttachType::InetSockRelease);
    let (b, _) = bypass_with(cfg);
    b.attach_cgroup(tcp_udp6()).unwrap();
    assert_eq!(b.mode(), SelfBypassMode::CgroupSocketAddr);
    assert_eq!(b.fallback_reason(), "socket_release_unavailable");
    assert!(b.needs_userspace_registration() && b.needs_userspace_unregister());
}

#[test]
fn attach_shared_cgroup_uses_release_only_hook() {
    let cfg = MemoryKernelConfig { exclusive: Ok(false), ..Default::default() };
    let (b, k) = bypass_with(cfg);
    b.attach_cgroup(tcp_udp6()).unwrap();
    assert_eq!(b.mode(), SelfBypassMode::UserspaceRelease);
    assert_eq!(b.fallback_reason(), "cgroup_socket_hooks_unavailable");
    let a = k.attached();
    assert_eq!(a.len(), 1);
    assert_eq!((a[0].attach, a[0].policy), (AttachType::InetSockRelease, AttachPolicy::Shared));
    // ownership stage is not a recorded fallback attempt
    assert!(b.diagnostics().fallback_attempts.is_empty());
    assert!(b.needs_userspace_registration());
}

#[test]
fn attach_reports_every_error_when_nothing_attaches() {
    let mut cfg = MemoryKernelConfig { exclusive: Ok(false), ..Default::default() };
    cfg.reject_attach.insert(AttachType::InetSockRelease);
    let (b, _) = bypass_with(cfg);
    let e = b.attach_cgroup(tcp_udp6()).unwrap_err().to_string();
    assert!(
        e.starts_with("(process cgroup contains other processes | attach eBPF self-bypass socket-release cleanup hook"),
        "{e}"
    );
    assert_eq!(b.fallback_reason(), "cgroup_hooks_unavailable");
    assert_eq!(b.mode(), SelfBypassMode::Userspace);

    let (b, _) = bypass_with(MemoryKernelConfig { cgroup_path: Err("no cgroup2 mount".into()), ..Default::default() });
    assert_eq!(b.attach_cgroup(tcp_udp6()).unwrap_err().to_string(), "detect process cgroup v2: no cgroup2 mount");
    assert_eq!(b.fallback_reason(), "cgroup_path_unavailable");
}

#[test]
fn attach_rejects_hooks_that_do_not_mark() {
    let (b, k) = bypass_with(MemoryKernelConfig { hooks_do_not_mark: true, ..Default::default() });
    b.attach_cgroup(tcp_udp6()).unwrap();
    // create and address hooks both failed verification; release-only remains.
    assert_eq!(b.mode(), SelfBypassMode::UserspaceRelease);
    let reasons: Vec<_> = b.diagnostics().fallback_attempts.iter().map(|a| a.detail.clone()).collect();
    assert_eq!(reasons[0], "eBPF self-bypass socket-create IPv4 hook did not mark a socket of this process");
    assert_eq!(reasons[1], "eBPF self-bypass TCP IPv4 connect hook did not mark a socket of this process");
    assert_eq!(k.attached().len(), 1);
}

#[test]
fn direct_tgid_selection_and_fallback() {
    let cfg = MemoryKernelConfig { pid_tgid_helper: true, ..Default::default() };
    let (b, k) = bypass_with(cfg);
    let direct = SelfBypassCgroupConfig { direct: true, ..tcp_udp6() };
    b.attach_cgroup(direct).unwrap();
    assert_eq!(b.mode(), SelfBypassMode::DirectTgid);
    assert_eq!(b.direct_cgroup_tgid(), 4242);
    assert!(k.attached().is_empty());
    assert!(!b.diagnostics().selections["self_bypass"].verified);
    b.verify_direct_cgroup();
    let sel = b.diagnostics().selections["self_bypass"].clone();
    assert!(sel.verified && sel.selected == "direct_tgid" && sel.probed == "pass" && sel.stage == "object_load");

    // representative object load failed → cookie bridge with the saved config
    b.fallback_direct_cgroup().unwrap();
    assert_eq!(b.mode(), SelfBypassMode::CgroupSocket);
    assert_eq!(b.direct_cgroup_tgid(), 0);
    assert_eq!(b.fallback_reason(), "direct_tgid_program_load_failed");
    let d = b.diagnostics();
    assert_eq!(d.fallback_attempts[0].stage, "representative_object_load");
    assert_eq!(d.selections["self_bypass"].requested, "direct_tgid");

    // helper missing: recorded as probe result, not a fallback attempt
    let (b, _) = bypass_with(MemoryKernelConfig::default());
    b.attach_cgroup(direct).unwrap();
    assert_eq!(b.mode(), SelfBypassMode::CgroupSocket);
    assert_eq!(b.diagnostics().selections["self_bypass"].probed, "fail");
    // fallback_direct_cgroup outside direct mode is a no-op
    b.fallback_direct_cgroup().unwrap();
}

#[test]
fn storage_writer_publication_activation_and_rollback() {
    let (b, k) = bypass_with(MemoryKernelConfig::default());
    let cfg = SelfBypassCgroupConfig { enable_socket_storage: true, ..tcp_udp6() };
    b.attach_cgroup(cfg).unwrap();
    assert_eq!(b.mode(), SelfBypassMode::CgroupSocket);
    assert!(matches!(k.attached()[0].spec, ProgramSpec::SelfCreate { storage_fd: 101, .. }));
    let d = b.diagnostics();
    // requested sk_storage, but until the TC reader loads the cookie hash is what is selected
    assert_eq!(d.selections["self_visibility"].requested, "sk_storage");
    assert_eq!(d.selections["self_visibility"].selected, "cookie_hash");
    // TC storage object loaded
    assert_eq!(b.begin_storage_selection(), Some(101));
    b.activate_storage();
    let d = b.diagnostics();
    assert_eq!((d.visibility_backend.as_str(), d.cleanup_backend.as_str()), ("sk_storage", "sk_storage"));
    assert!(d.selections["self_visibility"].verified);
    assert_eq!(d.selections["self_visibility"].selected, "sk_storage");
    // next TC runtime falls back: writer hooks are re-attached cookie-only
    assert_eq!(b.begin_storage_selection(), Some(101));
    b.set_storage_fallback("tc_storage_object_load_failed");
    assert_eq!(b.mode(), SelfBypassMode::CgroupSocket);
    assert!(matches!(k.attached()[0].spec, ProgramSpec::SelfCreate { storage_fd: -1, .. }));
    assert_eq!(k.attached().len(), 2);
    let d = b.diagnostics();
    assert_eq!((d.visibility_backend.as_str(), d.cleanup_backend.as_str()), ("cookie_hash", "socket_release"));
    assert_eq!(d.fallback_reason, "tc_storage_object_load_failed");
    assert!(k.storage.lock().unwrap().is_some()); // the kernel object; ours is closed and dropped
    assert_eq!(b.begin_storage_selection(), None);
}

#[test]
fn storage_writer_rejected_retries_cookie_only() {
    let (b, k) = bypass_with(MemoryKernelConfig { reject_storage_writer: true, ..Default::default() });
    b.attach_cgroup(SelfBypassCgroupConfig { enable_socket_storage: true, ..tcp_udp6() }).unwrap();
    assert_eq!(b.mode(), SelfBypassMode::CgroupSocket);
    assert_eq!(b.fallback_reason(), "sk_storage_cgroup_writer_unavailable");
    assert!(matches!(k.attached()[0].spec, ProgramSpec::SelfCreate { storage_fd: -1, .. }));
    // map unavailable entirely
    let (b, _) = bypass_with(MemoryKernelConfig { storage_map: false, ..Default::default() });
    b.attach_cgroup(SelfBypassCgroupConfig { enable_socket_storage: true, ..tcp_udp6() }).unwrap();
    let d = b.diagnostics();
    assert_eq!(d.fallback_attempts[0].reason, "sk_storage_map_unavailable");
    assert_eq!(d.fallback_attempts[0].stage, "map_create");
}

#[test]
fn userspace_storage_registration_and_cookie_fallback() {
    // shared cgroup + storage: userspace writes socket-local storage, no cookie token
    let cfg = MemoryKernelConfig { exclusive: Ok(false), ..Default::default() };
    let (b, k) = bypass_with(cfg);
    b.attach_cgroup(SelfBypassCgroupConfig { enable_socket_storage: true, ..tcp_udp6() }).unwrap();
    b.begin_storage_selection();
    b.activate_storage();
    assert_eq!(b.register_socket(9).unwrap(), SocketRegistration::default());
    let st = k.storage.lock().unwrap().clone().unwrap();
    assert_eq!(st.entries.lock().unwrap().get(&9), Some(&1));
    assert_eq!(b.diagnostics().storage_write_failures, 0);

    // address hooks without release: storage publish still returns the cookie shadow token
    let mut cfg = MemoryKernelConfig::default();
    cfg.reject_attach.insert(AttachType::InetSockCreate);
    cfg.reject_attach.insert(AttachType::InetSockRelease);
    let (b, _) = bypass_with(cfg);
    b.attach_cgroup(SelfBypassCgroupConfig { enable_socket_storage: true, ..tcp_udp6() }).unwrap();
    assert_eq!(b.mode(), SelfBypassMode::CgroupSocketAddr);
    b.activate_storage();
    assert_eq!(b.register_socket(4).unwrap().cookie, 1004);
}

#[test]
fn storage_write_failure_counts_and_falls_back_to_cookie() {
    let b = SelfBypass::new(Box::new(MemoryCookieMap::new(8)), Box::new(FdCookie));
    b.test_state(|t| {
        t.set_storage(Box::new(MemoryStorage { fail_updates: Some(95), ..Default::default() }));
        t.set_storage_flags(true, false, true);
    });
    assert_eq!(b.register_socket(2).unwrap().cookie, 1002);
    let d = b.diagnostics();
    assert_eq!((d.storage_write_failures, d.cookie_fallbacks), (1, 1));
}

#[test]
fn empty_cookie_is_an_error() {
    struct Zero;
    impl SocketCookies for Zero {
        fn cookie(&self, _: RawSock) -> io::Result<u64> {
            Ok(0)
        }
    }
    let b = SelfBypass::new(Box::new(MemoryCookieMap::new(8)), Box::new(Zero));
    let e = b.register_socket(1).unwrap_err().to_string();
    assert_eq!(e, "read socket cookie for eBPF self-bypass: socket returned an empty eBPF self-bypass cookie");
}

#[test]
fn error_join_flattens_and_dedups() {
    assert!(error::join([None, None]).is_none());
    let one = error::join([Some(io::Error::from_raw_os_error(16))]).unwrap();
    assert_eq!(one.raw_os_error(), Some(16));
    let inner = error::join([Some(error::new("a")), Some(error::new("b"))]);
    let outer =
        error::join([inner, Some(error::new("a")), Some(error::cause(io::Error::from_raw_os_error(16), "c"))]).unwrap();
    assert_eq!(outer.to_string(), format!("(a | b | c: {})", io::Error::from_raw_os_error(16)));
    assert!(error::is_errno(&outer, 16));
}

/// TestOpenSocketCookiesTracksDescriptors (real /proc and SO_COOKIE, no privilege needed).
#[test]
fn open_socket_cookies_tracks_descriptors() {
    use std::os::fd::AsRawFd;
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let cookie = match procfs::so_cookie(sock.as_raw_fd() as RawSock) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("SO_COOKIE unavailable here: {e}");
            return;
        }
    };
    assert_ne!(cookie, 0);
    assert!(procfs::ProcSelfFd.open_cookies().unwrap().contains(&cookie));
    drop(sock);
    assert!(!procfs::ProcSelfFd.open_cookies().unwrap().contains(&cookie));
}

/// SB1 — sing-ebpf @57b271b internal/core/runtime_resources.go:134-145 (`b.programs`,
/// `b.sockets`, `b.storage` under `b.access.RLock()`) with self_bypass.go:1038-1047 (the
/// socket-create path keeps both programs) and :1736-1766 (a failed close keeps the programs, a
/// completed one drops them and the maps): an unused instance holds nothing (-1 = Go's nil), an
/// attached one its links' programs and both maps, a link whose close failed still its program,
/// a closed one nothing.
#[test]
fn sb1_runtime_fds_follow_the_held_links_and_maps() {
    let (b, _) = bypass_with(MemoryKernelConfig::default());
    let none = SelfBypassRuntimeFds { programs: vec![], sockets: -1, storage: -1 };
    assert_eq!(b.with_runtime_fds(Clone::clone), none);
    b.attach_cgroup(SelfBypassCgroupConfig { enable_socket_storage: true, ..tcp_udp6() }).unwrap();
    assert_eq!(b.mode(), SelfBypassMode::CgroupSocket);
    assert_eq!(
        b.with_runtime_fds(Clone::clone),
        SelfBypassRuntimeFds { programs: vec![1001, 1002], sockets: 100, storage: 101 }
    );
    b.close().unwrap();
    assert_eq!(b.with_runtime_fds(Clone::clone), none);

    let b = bare();
    b.test_state(|t| t.push_link(Box::new(MemoryLink::retryable(1))));
    assert!(b.close().is_err());
    assert_eq!(b.with_runtime_fds(|f| f.programs.clone()), vec![1000], "a link that failed to close keeps its program");
    b.close().unwrap();
    assert_eq!(b.with_runtime_fds(Clone::clone), none);
}

//! R1-R2 of [`super`]. R2 is an `#[ignore]`d privileged test in a throwaway network namespace:
//! `KITE_EBPF_PRIV=1 cargo test -p core-ebpf-tc delivery_handles_prod -- --ignored` (root).

use super::*;
use crate::delivery::{create_isolated_tc_delivery_link, DeliveryHooks};
use crate::delivery_backend_prod::tests::{backend, prepared, Controls};
use crate::prepare::kernel_name;

/// R1: tc_isolated_delivery.go:56-58, 90-211; tc_dataplane.go:150-152, 228
#[test]
fn r1_handles_read_the_plane() {
    let c = Controls::default();
    let b = Arc::new(backend(&prepared(true, true), vec![(kernel_name::TC_RETURN, 10)], None, &c));
    let mut h =
        ProdDeliveryHandles { namespace: None, backend: b.clone(), enable_ipv6: true, reply_mtu: 1400, priority: 7 };
    let cfg = h.candidate_config();
    assert_eq!((cfg.enable_ipv6, cfg.reply_mtu), (true, 1400));
    let (k, mut shared) = h.handles().unwrap();
    assert!(!k.in_namespace() && k.namespace_handle().is_none());
    // the backend is the plane's: what the link publishes is the plane's control
    assert_eq!(Arc::strong_count(&b), 3);
    shared.set_delivery_target(9, [2, 0, 0, 0, 0, 3], false, false).unwrap();
    assert_eq!(b.control().delivery_ifindex, 9);
    assert_eq!(HookBackend::program_fd(&shared, HookProgram::IsolatedReturn), Some(10));
    assert_eq!(HookBackend::program_fd(&shared, HookProgram::UdpSkLookup), None);
    assert_eq!(shared.network_generation(), b.network_generation());
    // a fresh hook half per candidate, with the plane's priority
    let hooks = h.new_hooks();
    assert_eq!(hooks.priority, 7);
    assert!(DeliveryHooks::<ProdDeliveryKernel, SharedTcBackend>::is_closed(&hooks));
    // the namespace handed on
    let n = std::sync::Arc::new(TcNamespace::from_handle(std::fs::File::open("/dev/null").unwrap().into()));
    let mut h2 = ProdDeliveryHandles {
        namespace: Some(n.clone()),
        backend: b,
        enable_ipv6: false,
        reply_mtu: 1500,
        priority: 1,
    };
    assert!(std::ptr::eq(h2.handles().unwrap().0.namespace_handle().unwrap(), &*n));
}

fn privileged() -> bool {
    if std::env::var("KITE_EBPF_PRIV").as_deref() == Ok("1") {
        return true;
    }
    eprintln!("skipped: set KITE_EBPF_PRIV=1 (root)");
    false
}

fn delivery_links() -> Vec<String> {
    let out = std::process::Command::new("ip").args(["-o", "link", "show"]).output().unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.split(": ").nth(1))
        .map(|n| n.split('@').next().unwrap().to_string())
        .filter(|n| n.starts_with("sbt") || n.starts_with("sbd"))
        .collect()
}

/// R2: tc_isolated_delivery.go:59-86, tc_delivery_hooks.go:59-62 over the real kernel
#[test]
#[ignore]
fn r2_failed_candidates_leave_nothing() {
    if !privileged() {
        return;
    }
    std::thread::scope(|s| {
        s.spawn(|| {
            assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
            let n = std::sync::Arc::new(TcNamespace::new().unwrap());
            let c = Controls::default();
            let b = Arc::new(backend(&prepared(true, false), vec![], None, &c));
            let mut h = ProdDeliveryHandles {
                namespace: Some(n.clone()),
                backend: b,
                enable_ipv6: false,
                reply_mtu: 1500,
                priority: 1,
            };
            let (link, r) = create_isolated_tc_delivery_link(&mut h);
            assert!(link.is_none());
            let e = r.unwrap_err();
            assert!(e.message.contains("TC eBPF program is unavailable"), "{}", e.message);
            // whether the netkit candidate is tried first depends on the kernel (review §94):
            // only the veth candidate's failure is asserted
            assert_eq!(delivery_links(), Vec::<String>::new());
            assert_eq!(n.with(|| Ok(delivery_links())).unwrap(), Vec::<String>::new());
            n.close().unwrap();
        })
        .join()
        .unwrap();
    });
}

/// R3: tc.go:651-673, 714-727, 1368-1372, 1450-1482
#[test]
fn r3_backend_for_health_and_close() {
    use crate::dataplane_close::DataPlaneBackend;
    use crate::dataplane_health::BackendHealth;
    let c = Controls::default();
    let b = Arc::new(backend(&prepared(true, false), vec![], None, &c));
    let mut s = SharedTcBackend(b.clone());
    assert!(!BackendHealth::is_closed(&s) && !s.requires_rebuild());
    assert_eq!(BackendHealth::network_generation(&s), b.control().network_generation);
    b.enable().unwrap();
    assert_eq!(b.control().enabled, 1);
    s.disable().unwrap();
    assert_eq!(b.control().enabled, 0);
    DataPlaneBackend::close(&mut s).unwrap();
    assert!(BackendHealth::is_closed(&s) && b.is_closed());
    DataPlaneBackend::close(&mut s).unwrap();
}

#[derive(Default)]
struct Lock(Arc<std::sync::atomic::AtomicUsize>);

impl InterfaceLock for Lock {
    fn slot(&self) -> usize {
        0
    }
    fn close(&mut self) -> Result<(), TcError> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

/// R4: tc_dataplane.go:984-1010 without filters: the owned lock is closed, then nothing is owned
#[test]
fn r4_attachment_without_filters_closes_its_lock() {
    use crate::attach::{InterfaceAttachment, LinkFraming};
    let lock = Lock::default();
    let closes = lock.0.clone();
    let mut a: OwnedAttachment<AttachedFilter, Lock> = OwnedAttachment {
        attachment: InterfaceAttachment::new("wlan0", 3, 0, LinkFraming::Ethernet),
        lock: Some(lock),
        lock_owned: true,
        closing: false,
    };
    assert!(!Closable::is_closed(&a));
    Closable::close(&mut a).unwrap();
    assert!(Closable::is_closed(&a) && a.closing);
    assert_eq!(closes.load(std::sync::atomic::Ordering::SeqCst), 1);
    Closable::close(&mut a).unwrap();
    assert_eq!(closes.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// R4 over rtnetlink: filters whose interface or qdisc is gone detach as done (ENODEV / ENOENT /
/// EINVAL with no listing), and the attachment is closed.
#[test]
#[ignore]
fn r4_attachment_close_over_netlink() {
    use crate::attach::{InterfaceAttachment, LinkFraming};
    use core_ebpf_config::tc_cleanup::HANDLE_MIN_EGRESS;
    if !privileged() {
        return;
    }
    std::thread::scope(|s| {
        s.spawn(|| {
            assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
            let filter = |ifindex| AttachedFilter {
                ifindex,
                parent: HANDLE_MIN_EGRESS,
                handle: 0x5300,
                priority: 1,
                name: "sb_tc_local_l2".into(),
            };
            let mut attachment = InterfaceAttachment::new("lo", 1, 0, LinkFraming::Ethernet);
            // lo has no clsact; ifindex 9999 is no interface
            attachment.local = Some(filter(1));
            attachment.shared = Some(filter(9999));
            let mut a: OwnedAttachment<AttachedFilter, Lock> =
                OwnedAttachment { attachment, lock: Some(Lock::default()), lock_owned: true, closing: false };
            Closable::close(&mut a).unwrap();
            assert!(Closable::is_closed(&a));
        })
        .join()
        .unwrap();
    });
}

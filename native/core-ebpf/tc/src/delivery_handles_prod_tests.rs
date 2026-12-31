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
    assert!(DeliveryHooks::<ProdDeliveryKernel<'_>, SharedTcBackend>::is_closed(&hooks));
    // the namespace handed on
    let n = TcNamespace::from_handle(std::fs::File::open("/dev/null").unwrap().into());
    let mut h2 =
        ProdDeliveryHandles { namespace: Some(&n), backend: b, enable_ipv6: false, reply_mtu: 1500, priority: 1 };
    assert!(std::ptr::eq(h2.handles().unwrap().0.namespace_handle().unwrap(), &n));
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
            let n = TcNamespace::new().unwrap();
            let c = Controls::default();
            let b = Arc::new(backend(&prepared(true, false), vec![], None, &c));
            let mut h = ProdDeliveryHandles {
                namespace: Some(&n),
                backend: b,
                enable_ipv6: false,
                reply_mtu: 1500,
                priority: 1,
            };
            let (link, r) = create_isolated_tc_delivery_link(&mut h);
            assert!(link.is_none());
            let e = r.unwrap_err();
            assert!(e.message.contains("TC eBPF program is unavailable"), "{}", e.message);
            assert!(e.message.contains("netkit"), "{}", e.message);
            assert_eq!(delivery_links(), Vec::<String>::new());
            assert_eq!(n.with(|| Ok(delivery_links())).unwrap(), Vec::<String>::new());
            n.close().unwrap();
        })
        .join()
        .unwrap();
    });
}

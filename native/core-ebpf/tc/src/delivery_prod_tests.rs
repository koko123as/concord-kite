//! DK13-DK17 of [`super`]. The namespace and kernel steps are `#[ignore]`d privileged tests:
//! `KITE_EBPF_PRIV=1 cargo test -p core-ebpf-tc delivery_prod -- --ignored --test-threads=1` (root).

use super::*;
use crate::delivery::{PairKind, TC_NAMESPACE_TIME_WAIT_PATH};

fn monitor_message(properties: &[&str], magic: u32, offset: Option<u32>) -> Vec<u8> {
    let body: Vec<u8> = properties.iter().flat_map(|p| p.bytes().chain([0])).collect();
    let mut m = b"libudev\0".to_vec();
    m.extend(magic.to_be_bytes());
    m.extend(40u32.to_ne_bytes());
    m.extend(offset.unwrap_or(40).to_ne_bytes());
    m.extend((body.len() as u32).to_ne_bytes());
    m.resize(40, 0);
    m.extend(body);
    m
}

/// DK13: tc_udev.go:139-174
#[test]
fn dk13_udev_added_interface() {
    let add = ["ACTION=add", "SUBSYSTEM=net", "INTERFACE=sbt0000beef", "NOEQUALS"];
    assert_eq!(tc_udev_added_interface(&monitor_message(&add, 0xfeedcafe, None)).as_deref(), Some(&b"sbt0000beef"[..]));
    for props in [
        &["ACTION=remove", "SUBSYSTEM=net", "INTERFACE=sbt0000beef"][..],
        &["ACTION=add", "SUBSYSTEM=block", "INTERFACE=sbt0000beef"],
        &["ACTION=add", "SUBSYSTEM=net", "INTERFACE="],
        &["ACTION=add", "SUBSYSTEM=net"],
    ] {
        assert_eq!(tc_udev_added_interface(&monitor_message(props, 0xfeedcafe, None)), None, "{props:?}");
    }
    // magic, header bounds and prefix
    assert_eq!(tc_udev_added_interface(&monitor_message(&add, 0xcafefeed, None)), None);
    assert_eq!(tc_udev_added_interface(&monitor_message(&add, 0xfeedcafe, Some(39))), None);
    assert_eq!(tc_udev_added_interface(&monitor_message(&add, 0xfeedcafe, Some(48))), None);
    let mut kernel = monitor_message(&add, 0xfeedcafe, None);
    kernel[..8].copy_from_slice(b"add@/dev");
    assert_eq!(tc_udev_added_interface(&kernel), None);
    assert_eq!(tc_udev_added_interface(b"libudev\0"), None);
}

/// DK13: tc_udev.go:162-180 keeps the INTERFACE value as Go `string(value)`: raw bytes, no
/// UTF-8 validation or replacement (goref_dk found the earlier lossy conversion)
#[test]
fn dk13_udev_added_interface_keeps_raw_bytes() {
    let body: &[&[u8]] = &[b"ACTION=add", b"SUBSYSTEM=net", b"INTERFACE=sbt\xff\xfe\xc3("];
    let mut m = monitor_message(&[], 0xfeedcafe, None);
    let start = m.len();
    for p in body {
        m.extend_from_slice(p);
        m.push(0);
    }
    let len = (m.len() - start) as u32;
    m[20..24].copy_from_slice(&len.to_ne_bytes());
    assert_eq!(tc_udev_added_interface(&m).as_deref(), Some(&b"sbt\xff\xfe\xc3("[..]));
    // a later INTERFACE overrides an earlier one, as the Go switch does (tc_udev.go:173-174)
    let props = ["ACTION=add", "INTERFACE=first", "SUBSYSTEM=net", "INTERFACE=second"];
    assert_eq!(tc_udev_added_interface(&monitor_message(&props, 0xfeedcafe, None)).as_deref(), Some(&b"second"[..]));
}

/// DK14: tc_udev.go:57-95, 101-137
#[test]
fn dk14_udev_settle() {
    let manages = tc_udev_manages_network_namespace();
    assert_eq!(
        manages,
        std::path::Path::new("/run/udev/control").exists() && same_inode("/proc/thread-self/ns/net", "/proc/1/ns/net")
    );
    let settle = begin_tc_udev_settle(&["sbt0000beef", "sbt0000beef"]);
    assert_eq!(settle.is_some(), manages);
    if let Some(mut s) = settle {
        assert_eq!(s.pending, ["sbt0000beef"]);
        let start = Instant::now();
        s.wait(Duration::from_millis(50));
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(!s.is_open());
        s.close();
    }
    // nothing pending: wait returns at once and closes
    let mut empty = TcUdevSettle { fd: None, pending: Vec::new() };
    empty.wait(TC_UDEV_SETTLE_TIMEOUT);
    empty.close();
    // a kernel without udevd in it
    let mut k = ProdDeliveryKernel::new(None);
    k.udev_begin("sbt0000beef");
    k.udev_wait();
    k.udev_close();
}

/// DK15: tc_namespace.go:62-72, 128-140 (no namespace / closed); the caller's namespace stays.
#[test]
fn dk15_namespace_without_handle() {
    let mut k = ProdDeliveryKernel::new(None);
    assert_eq!(k.enter_namespace().unwrap_err().message, "TC network namespace is required");
    assert!(!k
        .add_pair(&PairRequest {
            kind: PairKind::Veth,
            host_name: "sbt0000beef".into(),
            peer_name: "sbd0000beef".into(),
            host_mac: None,
            peer_mac: None,
        })
        .unwrap());
    let devnull = std::fs::File::open("/dev/null").unwrap();
    let n = std::sync::Arc::new(TcNamespace::from_handle(devnull.into()));
    let before = std::fs::read_link("/proc/thread-self/ns/net").unwrap();
    // setns on a handle that is not a namespace fails on the block's own thread
    let e = n.with(|| Ok(())).unwrap_err();
    assert_eq!(e.message, "invalid argument");
    assert_eq!(std::fs::read_link("/proc/thread-self/ns/net").unwrap(), before);
    // a running block keeps Close waiting
    let guard = n.acquire().unwrap();
    std::thread::scope(|s| {
        let closer = s.spawn(|| n.close());
        std::thread::sleep(Duration::from_millis(50));
        assert!(n.is_open());
        drop(guard);
        closer.join().unwrap().unwrap();
    });
    assert!(!n.is_open());
    n.close().unwrap();
    assert_eq!(n.with(|| Ok(())).unwrap_err().message, "file already closed");
    let mut k = ProdDeliveryKernel::new(Some(n.clone()));
    assert_eq!(k.enter_namespace().unwrap_err().message, "file already closed");
}

fn privileged() -> bool {
    if std::env::var("KITE_EBPF_PRIV").as_deref() == Ok("1") {
        return true;
    }
    eprintln!("skipped: set KITE_EBPF_PRIV=1 (root)");
    false
}

/// DK16 + DK15: tc_namespace.go:22-43, 74-126: a fresh namespace with its loopback up; blocks run
/// in it, the caller stays where it was.
#[test]
#[ignore]
fn dk16_new_namespace() {
    if !privileged() {
        return;
    }
    let before = std::fs::read_link("/proc/thread-self/ns/net").unwrap();
    let n = std::sync::Arc::new(TcNamespace::new().unwrap());
    let inside = n.with(|| Ok(std::fs::read_link("/proc/thread-self/ns/net").unwrap())).unwrap();
    assert_ne!(inside, before);
    assert_eq!(std::fs::read_link("/proc/thread-self/ns/net").unwrap(), before);
    let lo = n.with(|| dk::delivery_link_by_name("lo").map_err(|e| TcError::kernel(e.message))).unwrap().unwrap();
    assert!(lo.up);
    // the same namespace each time
    assert_eq!(n.with(|| Ok(std::fs::read_link("/proc/thread-self/ns/net").unwrap())).unwrap(), inside);
    n.close().unwrap();
}

/// DK17: tc_isolated_delivery.go:93-128 through the trait: a veth pair whose peer lands in the
/// namespace, its peer configured inside, the caller's namespace untouched.
#[test]
#[ignore]
fn dk17_prod_kernel_pair() {
    if !privileged() {
        return;
    }
    std::thread::spawn(|| {
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        let n = std::sync::Arc::new(TcNamespace::new().unwrap());
        let mut k = ProdDeliveryKernel::new(Some(n.clone()));
        let request = PairRequest {
            kind: PairKind::Veth,
            host_name: "sbt0000cafe".into(),
            peer_name: "sbd0000cafe".into(),
            host_mac: Some([2, 0, 0, 0, 0, 1]),
            peer_mac: Some([2, 0, 0, 0, 0, 2]),
        };
        k.udev_begin(&request.host_name);
        assert!(k.add_pair(&request).unwrap());
        k.udev_wait();
        let host = k.link_by_name("sbt0000cafe").unwrap().unwrap();
        assert_eq!(host.kind, "veth");
        assert!(k.link_by_name("sbd0000cafe").unwrap().is_none());
        k.set_dormant(host.index).unwrap();
        k.link_set_up(host.index).unwrap();
        k.enter_namespace().unwrap();
        assert!(k.in_namespace());
        let peer = k.link_by_name("sbd0000cafe").unwrap().unwrap();
        k.link_set_up(peer.index).unwrap();
        let path = crate::delivery::tc_interface_sysctl_path("sbd0000cafe", "accept_local");
        k.write_file(&path, "1").unwrap();
        assert_eq!(k.read_file(&path).unwrap().trim(), "1");
        // the namespace's own sysctl, optional where the kernel lacks it
        let _ = k.read_file(TC_NAMESPACE_TIME_WAIT_PATH);
        let a = LinkAddress { addr: "169.254.0.2".parse().unwrap(), bits: 32, nodad: true };
        k.addr_add(peer.index, a).unwrap();
        // IPv4 does not report IFA_F_NODAD back; `Addr.Equal` compares IP and prefix only
        let listed: Vec<_> = k.addr_list(peer.index, Family::V4).unwrap().iter().map(|l| (l.addr, l.bits)).collect();
        assert_eq!(listed, [(a.addr, a.bits)]);
        let nb = Neighbor {
            link_index: peer.index,
            ip: "169.254.0.1".parse().unwrap(),
            permanent: true,
            hardware_addr: host.hardware_addr.clone(),
        };
        k.neigh_set(&nb).unwrap();
        assert_eq!(k.neigh_list(peer.index, Family::V4).unwrap(), [nb]);
        let route = DeliveryRoute {
            family: Family::V4,
            link_index: peer.index,
            dst: None,
            gateway: Some("169.254.0.1".parse().unwrap()),
            table: 254,
            unicast: true,
            onlink: true,
            mtu: 1500,
            extra: crate::delivery::RouteExtra { protocol: libc::RTPROT_STATIC, ..Default::default() },
        };
        k.route_replace(&route).unwrap();
        assert!(k.route_list_main(Family::V4).unwrap().iter().any(|r| r.gateway == route.gateway && r.onlink));
        k.leave_namespace();
        assert!(!k.in_namespace());
        // the host end is clean and gone with the pair
        assert!(k.interface_addresses(host.index, Family::V4).unwrap().is_empty());
        k.link_del(host.index).unwrap();
        assert!(k.link_by_name("sbt0000cafe").unwrap().is_none());
        n.close().unwrap();
        assert!(!k.add_pair(&request).unwrap());
    })
    .join()
    .unwrap();
}

/// DK16: tc_namespace.go:24-43 wraps the bare errno of netns.New (vishvananda/netns
/// netns_linux.go:41-45, 101-105: unix.Unshare / unix.Open) in E.Cause, so the text is Go's
/// `Errno.Error()`, not the C library's "Operation not permitted (os error 1)".
#[test]
fn dk16_new_namespace_error_is_go_errno_text() {
    match TcNamespace::new() {
        Ok(n) => n.close().unwrap(),
        Err(e) => {
            assert_eq!(e.message, "create TC socket-assignment network namespace: operation not permitted");
        }
    }
    assert_eq!(super::last_errno_for_test(libc::EINVAL).message, "invalid argument");
}

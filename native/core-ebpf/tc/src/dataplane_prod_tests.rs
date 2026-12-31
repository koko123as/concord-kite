//! S1-S8 of [`super`] (sing-ebpf @57b271b). Without clsact / a private namespace on the build
//! kernel, the start is checked up to the first kernel step that needs them; the runtime calls
//! over a plane whose parts are already gone or hand-made.

use super::*;
use crate::attach::{AttachmentType, InterfaceAttachment};
use crate::dataplane_attach::OwnedAttachment;
use crate::dataplane_close::DataPlaneParts;
use crate::delivery_backend_prod::tests::{backend, prepared, Controls};
use crate::prepare::kernel_name;

#[path = "dataplane_prod_isolated_tests.rs"]
mod isolated_paths;

fn tc_backend() -> Arc<TcBackend> {
    Arc::new(backend(&prepared(true, true), vec![(kernel_name::TC_LOCAL_ETHERNET, 21)], None, &Controls::default()))
}

fn config(backend: Arc<TcBackend>, namespace: Option<Arc<TcNamespace>>, priority: u16) -> TcRuntimeConfig {
    TcRuntimeConfig {
        namespace,
        backend,
        ipv6_enabled: false,
        local_interface: String::new(),
        shared_interfaces: Vec::new(),
        host_addresses: Vec::new(),
        shared_source_mac_policy: false,
        priority,
    }
}

/// S1: api.go:14-19, 106-108; tc_dataplane.go:225-235
#[test]
fn s1_start_without_namespace_closes_everything() {
    let b = tc_backend();
    let (plane, r) = ProdTcDataPlane::start(config(b.clone(), None, 0));
    assert!(plane.is_none());
    assert_eq!(r.unwrap_err().message, "socket assignment requires a private listener namespace");
    assert!(b.is_closed(), "the backend closed with the plane");
    assert_eq!(DEFAULT_TC_PRIORITY, 1);
    let ops = ProdReconcileOps::new(tc_backend(), None, false, DEFAULT_TC_PRIORITY);
    let p = ProdTcDataPlane { plane: empty_plane(None), ops, enable_ipv6: false };
    assert_eq!(p.priority(), 1);
}

/// S2: tc_dataplane.go:236-251 (a namespace that cannot be entered), tc.go:601-617
#[test]
fn s2_start_fails_entering_the_namespace_and_routing_mark_zero() {
    let b = tc_backend();
    let n = Arc::new(TcNamespace::from_handle(std::fs::File::open("/dev/null").unwrap().into()));
    let (plane, r) = ProdTcDataPlane::start(config(b.clone(), Some(n), 3));
    assert!(plane.is_none());
    assert_eq!(r.unwrap_err().message, "invalid argument");
    assert!(b.is_closed());
    // SetRoutingMark
    let b = tc_backend();
    assert_eq!(b.set_routing_mark(0).unwrap_err().message, "invalid TC eBPF routing mark");
    b.set_routing_mark(0x2a).unwrap();
    assert_eq!(b.control().routing_mark, 0x2a);
    b.close().unwrap();
    assert_eq!(b.set_routing_mark(0x2b).unwrap_err().message, TcError::closed().message);
}

/// S3: tc_dataplane.go:280-351 over the real host links: a missing shared-only link is skipped,
/// a missing local one is `find TC eBPF interface …: Link not found`
#[test]
fn s3_attach_interfaces_finds_links() {
    let mut ops = ProdReconcileOps::new(tc_backend(), None, false, 1);
    let mut steps = ProdStartSteps { ops: &mut ops, enable_ipv6: false, reply_mtu: 1500 };
    let (a, r) = steps.attach_interfaces("", &["sbnosuchlink1".to_string()]);
    assert!(a.is_empty());
    r.unwrap();
    let (a, r) = steps.attach_interfaces("sbnosuchlink1", &[]);
    assert!(a.is_empty());
    assert_eq!(r.unwrap_err().message, "find TC eBPF interface sbnosuchlink1: Link not found");
}

/// S3 / review §101 non-blocking (A5): `lockAndAttachInterface` works on the link
/// `attachTCInterfaces` found (tc_dataplane.go:311-319, 332-351) and does not look the name up
/// again: a name that is gone by now still reaches the framing check with the link it was given.
#[test]
fn s3_lock_and_attach_uses_the_found_link() {
    let mut nl = ProdReconcileNetlink;
    let link = LinkInfo { index: 4242, encap_type: "infiniband".into(), hardware_addr_len: 20 };
    let (a, r) = lock_and_attach(&mut nl, &tc_backend(), false, 1, "sbnosuchlink1", &link, InterfaceRole::default());
    assert!(a.is_none());
    assert_eq!(
        r.unwrap_err().message,
        "TC eBPF interface sbnosuchlink1 has unsupported link encapsulation infiniband",
        "the given link is classified, not a fresh lookup's `Link not found`"
    );
}

fn empty_plane(backend: Option<SharedTcBackend>) -> ProdPlane {
    StartedPlane {
        parts: DataPlaneParts { backend, ..Default::default() },
        reply_mtu: 1500,
        local_interface: String::new(),
        shared_interfaces: Vec::new(),
        host_addresses: Vec::new(),
    }
}

fn plane_over(b: &Arc<TcBackend>) -> ProdTcDataPlane {
    ProdTcDataPlane {
        plane: empty_plane(Some(SharedTcBackend(b.clone()))),
        ops: ProdReconcileOps::new(b.clone(), None, false, 1),
        enable_ipv6: false,
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// S4: api.go:233-255
#[test]
fn s4_runtime_calls_over_the_plane() {
    let b = tc_backend();
    let mut p = plane_over(&b);
    // host addresses go to the backend and are recorded; unchanged is a no-op
    p.update_host_addresses(&[ip("10.0.0.1")]).unwrap();
    assert_eq!(p.plane.host_addresses, vec![ip("10.0.0.1")]);
    assert!(b.control().flags & core_ebpf_abi::tc::flag::HOST_IPV4 != 0);
    p.update_host_addresses(&[ip("10.0.0.1")]).unwrap();
    // no routing: unhealthy; no attachments wanted and none present: the state is unchanged
    assert!(!p.health_check("", &[], &[ip("10.0.0.1")]).unwrap());
    assert!(!p.attachment_state_changed("", &[]).unwrap());
    // repair without routing: the error, no changed flag
    assert_eq!(p.repair_infrastructure().unwrap_err().message, "TC eBPF policy routing is unavailable");
    // reconcile to the same empty state with new host addresses
    p.reconcile("", &[], &[ip("10.0.0.2")]).unwrap();
    assert_eq!(p.plane.host_addresses, vec![ip("10.0.0.2")]);
    // a closed backend makes the plane unhealthy
    b.close().unwrap();
    assert!(!p.health_check("", &[], &[ip("10.0.0.2")]).unwrap());
    // the ops a call uses track the MTU it measured
    let mut ops = ProdReconcileOps::new(tc_backend(), None, false, 1);
    let mut o = PlaneOps { ops: &mut ops, enable_ipv6: false, reply_mtu: 9000 };
    assert_eq!(o.isolated_reply_mtu("", &[]).unwrap(), 1500);
    assert_eq!(o.reply_mtu, 1500);
}

/// S5: api.go:73-90
#[test]
fn s5_set_network_generation() {
    let b = tc_backend();
    let mut p = plane_over(&b);
    p.set_network_generation(7).unwrap();
    assert_eq!(b.network_generation(), 7);
    p.plane.parts.closing = true;
    assert_eq!(p.set_network_generation(8).unwrap_err().message, "TC eBPF data plane is closed");
    let mut gone = ProdTcDataPlane { plane: empty_plane(None), ..plane_over(&b) };
    assert_eq!(gone.set_network_generation(8).unwrap_err().message, "TC eBPF data plane is closed");
    // the backend's error
    let mut p = plane_over(&b);
    b.close().unwrap();
    assert!(p.set_network_generation(9).is_err());
}

fn attachment(name: &str, index: i32, framing: LinkFraming, role: InterfaceRole, slot: usize) -> ProdAttachment {
    let mut a = InterfaceAttachment::new(name, index, slot, framing);
    a.role = role;
    a.attachment_type = Some(AttachmentType::Clsact);
    OwnedAttachment { attachment: a, lock: None, lock_owned: false, closing: false }
}

/// S6: tc_dataplane.go:369-404, link.go:30-39
#[test]
fn s6_attachment_diagnostics() {
    let b = tc_backend();
    let mut p = plane_over(&b);
    p.plane.parts.attachments = vec![
        attachment("wlan0", 30, LinkFraming::Ethernet, InterfaceRole { local: true, shared: true }, 1),
        attachment("rmnet0", 12, LinkFraming::Raw, InterfaceRole { local: true, shared: false }, 0),
    ];
    let d = p.attachment_diagnostics().unwrap();
    assert_eq!(d.iter().map(|x| x.interface_name.as_str()).collect::<Vec<_>>(), vec!["rmnet0", "wlan0"]);
    assert_eq!((d[0].interface_index, d[0].role.as_str(), d[0].framing.as_str()), (12, "local", "l3"));
    assert_eq!((d[1].role.as_str(), d[1].framing.as_str(), d[1].slot), ("local+shared", "l2", 1));
    assert_eq!(d[1].mechanism, "clsact");
    assert!(!d[1].icmp_echo_reply);
    let f = &d[1].selections["framing"];
    assert_eq!(
        (f.requested.as_str(), f.probed.as_str(), f.verified, f.selected.as_str(), f.stage.as_str()),
        ("auto", "unknown", true, "l2", "interface_classification")
    );
    p.plane.parts.attachments.clear();
}

/// S9 / tc_diagnostics T2-T9: api.go:143-230 over the plane's recorded parts — no namespace,
/// routing or delivery here (empty network info, no link selections), the attachments' clsact
/// mode and count, the plane's priority and the backend's snapshot; a closed backend answers no
/// selections or lookup modes.
#[test]
fn s9_tc_diagnostics_over_the_plane() {
    use crate::tc_diagnostics::{BackendSnapshot, TcNetworkInfo};
    let b = tc_backend();
    let mut p = plane_over(&b);
    p.plane.parts.attachments = vec![
        attachment("wlan0", 30, LinkFraming::Ethernet, InterfaceRole { local: true, shared: true }, 1),
        attachment("rmnet0", 12, LinkFraming::Raw, InterfaceRole { local: true, shared: false }, 0),
    ];
    let d = p.tc_diagnostics();
    assert_eq!(d.network_info, TcNetworkInfo::default());
    assert_eq!((d.attachment_mode.as_str(), d.attachment_count, d.priority), ("clsact", 2, 1));
    assert_eq!((d.retired_attachment_count, d.retired_delivery_count), (0, 0));
    let want = BackendSnapshot::of(&b);
    assert_eq!(d.listener_lookup_mode, want.tcp_listener_lookup_mode);
    assert_eq!(d.listener_lookup_mode, b.tcp_listener_lookup_mode());
    assert_eq!(d.udp_listener_lookup_mode, b.udp_listener_lookup_mode());
    assert!(!d.selections.contains_key("delivery_link") && !d.selections.contains_key("shared_redirect"));
    assert!(!d.selections.contains_key("udp_sk_lookup"));
    assert_eq!(<ProdTcDataPlane as crate::tc_start::TcRuntime>::tc_diagnostics(&p), d);
    p.plane.parts.attachments.clear();
    b.close().unwrap();
    let d = p.tc_diagnostics();
    assert!(d.selections.is_empty() && d.listener_lookup_mode.is_empty() && !d.requires_rebuild);
}

/// S6a / D12: tc_dataplane.go:391-397 — `shared_redirect` per shared attachment only with a
/// delivery link: the link's own selection (attempts included) on Ethernet, the ordinary
/// `bpf_redirect` at `interface_classification` on a raw link; never for a local-only one.
#[test]
fn s6a_d12_shared_redirect_selection() {
    use core_ebpf_selfbypass::selection::{BackendSelection, FallbackAttempt};
    let both = InterfaceRole { local: true, shared: true };
    let shared = InterfaceRole { local: false, shared: true };
    let local = InterfaceRole { local: true, shared: false };
    let attachments = vec![
        attachment("wlan0", 30, LinkFraming::Ethernet, both, 1),
        attachment("rmnet0", 12, LinkFraming::Raw, shared, 2),
        attachment("eth0", 5, LinkFraming::Ethernet, local, 0),
    ];
    let peer = BackendSelection {
        requested: "bpf_redirect_peer".into(),
        probed: "available".into(),
        verified: true,
        selected: "bpf_redirect".into(),
        stage: "delivery_link".into(),
        fallback_reason: "peer probe failed".into(),
        fallback_attempts: vec![FallbackAttempt {
            candidate: "bpf_redirect_peer".into(),
            stage: "probe".into(),
            reason: "unsupported".into(),
            detail: "EOPNOTSUPP".into(),
        }],
    };
    // no delivery link: no shared_redirect anywhere
    let d = attachment_diagnostics(&attachments, None);
    assert!(d.iter().all(|x| !x.selections.contains_key("shared_redirect")));
    let d = attachment_diagnostics(&attachments, Some(&peer));
    let by = |n: &str| d.iter().find(|x| x.interface_name == n).unwrap();
    assert!(!by("eth0").selections.contains_key("shared_redirect"), "local only");
    let w = &by("wlan0").selections["shared_redirect"];
    assert_eq!(
        (w.requested.as_str(), w.probed.as_str(), w.verified, w.selected.as_str(), w.stage.as_str()),
        ("bpf_redirect_peer", "available", true, "bpf_redirect", "delivery_link")
    );
    assert_eq!(w.fallback_reason, "peer probe failed");
    assert_eq!(w.fallback_attempts.len(), 1);
    assert_eq!(
        (w.fallback_attempts[0].candidate.as_str(), w.fallback_attempts[0].detail.as_str()),
        ("bpf_redirect_peer", "EOPNOTSUPP")
    );
    let r = &by("rmnet0").selections["shared_redirect"];
    assert_eq!(
        (r.requested.as_str(), r.probed.as_str(), r.verified, r.selected.as_str(), r.stage.as_str()),
        ("bpf_redirect", "unknown", true, "bpf_redirect", "interface_classification")
    );
    assert!(r.fallback_attempts.is_empty() && r.fallback_reason.is_empty());
    // framing is still there, and the order is by name
    assert_eq!(d.iter().map(|x| x.interface_name.as_str()).collect::<Vec<_>>(), vec!["eth0", "rmnet0", "wlan0"]);
    assert!(d.iter().all(|x| x.selections.contains_key("framing")));
}

/// S7: tc_dataplane.go:1098-1140
#[test]
fn s7_close() {
    let b = tc_backend();
    let mut p = plane_over(&b);
    assert!(!p.is_closed());
    p.close().unwrap();
    assert!(p.is_closed());
    assert!(b.is_closed());
    p.close().unwrap();
}

/// S8: the interface loop's `TcPlane`
#[test]
fn s8_plane_is_send() {
    fn send<T: Send>() {}
    send::<ProdTcDataPlane>();
    let b = tc_backend();
    let boxed: Box<dyn TcDataPlaneOps + Send> = Box::new(plane_over(&b));
    assert!(!boxed.is_closed());
}

mod privileged_paths {
    //! S2-S4 success paths over the real kernel (review §101 non-blocking, A5): `#[ignore]`d
    //! privileged tests, each in a throwaway network namespace, run by the
    //! core-ebpf-privileged-tc job: `KITE_EBPF_PRIV=1 cargo test -p core-ebpf-tc dataplane_prod
    //! -- --ignored --test-threads=1` (root). Programs are `r0 = 0; exit` stand-ins
    //! (`TC_ACT_OK`), so the plane's own kernel steps run without the production object. A kernel
    //! without clsact, or with clsact but without cls_bpf, is skipped unless
    //! `KITE_TC_REQUIRE_FEATURES=1`.

    use super::*;
    use crate::delivery::DeliveryKernel;
    use crate::delivery_hook_prod::tests::{cls_bpf, clsact, isolated, load_test_program, privileged};
    use crate::delivery_prod::ProdDeliveryKernel;
    use std::os::fd::{AsRawFd, OwnedFd};

    const SCHED_CLS: u32 = 3;
    const SK_LOOKUP: u32 = 30;
    const ATTACH_SK_LOOKUP: u32 = 36;

    fn sh(args: &[&str]) {
        let out = std::process::Command::new(args[0]).args(&args[1..]).output().unwrap();
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// The local filter's `TCA_BPF_NAME` as `tc filter show` prints it (run 52951396922).
    const LOCAL_FILTER: &str = "sb_tc_local";

    fn tc_filters(dev: &str) -> String {
        let mut all = String::new();
        for dir in ["ingress", "egress"] {
            let out = std::process::Command::new("tc").args(["filter", "show", "dev", dev, dir]).output().unwrap();
            all.push_str(&String::from_utf8_lossy(&out.stdout));
        }
        all
    }

    /// A veth pair `sbv0a` / `sbv0b` (both up) and the stand-in programs; `None` when the kernel
    /// has no clsact or no cls_bpf (the plane's filter steps would fail with ENOENT, review §91).
    pub(super) fn setup() -> Option<(Arc<TcBackend>, Vec<OwnedFd>)> {
        sh(&["ip", "link", "add", "sbv0a", "type", "veth", "peer", "name", "sbv0b"]);
        sh(&["ip", "link", "set", "sbv0a", "up"]);
        sh(&["ip", "link", "set", "sbv0b", "up"]);
        sh(&["ip", "link", "set", "lo", "up"]);
        let mut k = ProdDeliveryKernel::new(None);
        let index = k.link_by_name("sbv0a").unwrap().unwrap().index;
        if !clsact(&mut k, index) {
            return None;
        }
        if !cls_bpf(&mut k, index) {
            return None;
        }
        let cls: Vec<OwnedFd> = (0..7).map(|_| load_test_program(SCHED_CLS, 0, 0)).collect();
        let lookup =
            [load_test_program(SK_LOOKUP, ATTACH_SK_LOOKUP, 1), load_test_program(SK_LOOKUP, ATTACH_SK_LOOKUP, 1)];
        let names = [
            kernel_name::TC_LOCAL_ETHERNET,
            kernel_name::TC_LOCAL_RAW_IP,
            kernel_name::TC_SHARED_ETHERNET,
            kernel_name::TC_SHARED_RAW_IP,
            kernel_name::TC_DELIVERY,
            kernel_name::TC_DELIVERY_SK_LOOKUP,
            kernel_name::TC_RETURN,
        ];
        let mut programs: Vec<(&'static str, i32)> =
            names.iter().zip(&cls).map(|(n, fd)| (*n, fd.as_raw_fd())).collect();
        // the sk_lookup halves are SkLookup programs
        programs.retain(|(n, _)| *n != kernel_name::TC_DELIVERY_SK_LOOKUP);
        programs.push((kernel_name::TC_DELIVERY_SK_LOOKUP, lookup[0].as_raw_fd()));
        programs.push((kernel_name::UDP_SK_LOOKUP, lookup[1].as_raw_fd()));
        let b = Arc::new(backend(&prepared(true, true), programs, None, &Controls::default()));
        let mut fds = cls;
        fds.extend(lookup);
        Some((b, fds))
    }

    fn config_for(b: &Arc<TcBackend>, n: &Arc<TcNamespace>, host: &[IpAddr]) -> TcRuntimeConfig {
        TcRuntimeConfig {
            namespace: Some(n.clone()),
            backend: b.clone(),
            ipv6_enabled: false,
            local_interface: "sbv0a".into(),
            // a shared-only interface that is not there is skipped (tc_dataplane.go:312-314)
            shared_interfaces: vec!["sbnosuchlink2".into()],
            host_addresses: host.to_vec(),
            shared_source_mac_policy: false,
            priority: 0,
        }
    }

    /// S2 + S3 success: tc_dataplane.go:236-276 (reply MTU, routing inside the namespace, routing
    /// mark, delivery link, attachments, host addresses) and 280-351 (the local filter on the
    /// found link, the missing shared-only link skipped), tc.go:601-617; S7 Close afterwards.
    #[test]
    #[ignore]
    fn s2_s3_start_success_path() {
        if !privileged() {
            return;
        }
        isolated(|| {
            let Some((b, _fds)) = setup() else { return };
            let n = Arc::new(TcNamespace::new().unwrap());
            let host = [ip("10.0.0.1")];
            let (plane, r) = ProdTcDataPlane::start(config_for(&b, &n, &host));
            r.unwrap();
            let mut p = plane.expect("a started plane");
            assert_eq!(p.priority(), DEFAULT_TC_PRIORITY);
            // S2: the reply MTU over the host links (the veth's), the routing and its mark
            assert_eq!(p.plane.reply_mtu, 1500);
            let mark = p.plane.parts.routing.as_ref().expect("routing").ids.mark;
            assert_ne!(mark, 0);
            assert_eq!(b.control().routing_mark, mark);
            assert!(p.plane.parts.delivery.is_some(), "the delivery link");
            assert_eq!(p.plane.local_interface, "sbv0a");
            assert_eq!(p.plane.shared_interfaces, vec!["sbnosuchlink2".to_string()]);
            assert_eq!(p.plane.host_addresses, host.to_vec());
            assert!(b.control().flags & core_ebpf_abi::tc::flag::HOST_IPV4 != 0);
            // S3: one attachment, on the found link, Ethernet framing, local role, lock owned
            let a = &p.plane.parts.attachments;
            assert_eq!(a.len(), 1);
            let index = ProdDeliveryKernel::new(None).link_by_name("sbv0a").unwrap().unwrap().index;
            assert_eq!((a[0].attachment.interface_name.as_str(), a[0].attachment.interface_index), ("sbv0a", index));
            assert_eq!(a[0].attachment.framing, LinkFraming::Ethernet);
            assert_eq!(a[0].role(), InterfaceRole { local: true, shared: false });
            assert!(a[0].lock.is_some() && a[0].lock_owned);
            assert!(a[0].attachment.local.is_some());
            assert!(p.ops.filters_attached(&a[0]).unwrap());
            assert!(tc_filters("sbv0a").contains(LOCAL_FILTER), "{}", tc_filters("sbv0a"));
            let d = p.attachment_diagnostics().unwrap();
            assert_eq!((d[0].role.as_str(), d[0].framing.as_str(), d[0].mechanism.as_str()), ("local", "l2", "clsact"));
            // S9: TCDiagnostics over the started plane (api.go:150-229)
            let t = p.tc_diagnostics();
            assert_eq!(t.network_info.namespace, n.path());
            assert!(t.network_info.namespace.starts_with("/proc/"));
            assert_eq!(t.network_info.routing_mark, mark);
            assert!(!t.network_info.delivery_interface.is_empty());
            assert!(t.network_info.delivery_interface_index > 0);
            assert_eq!((t.attachment_mode.as_str(), t.attachment_count), ("clsact", 1));
            assert_eq!(t.priority, DEFAULT_TC_PRIORITY);
            assert!(t.selections.contains_key("delivery_link") && t.selections.contains_key("delivery_hook"));
            // S7
            p.close().unwrap();
            assert!(p.is_closed() && b.is_closed());
            assert!(!tc_filters("sbv0a").contains(LOCAL_FILTER));
            n.close().unwrap();
        });
    }

    /// S4 success: api.go:233-255 over a started plane: healthy, unchanged state, a repair of a
    /// healthy plane changes nothing (tc_reconcile.go:550-577), reconcile moves the
    /// local interface (an empty one keeps it), host addresses update.
    #[test]
    #[ignore]
    fn s4_runtime_calls_success_path() {
        if !privileged() {
            return;
        }
        isolated(|| {
            let Some((b, _fds)) = setup() else { return };
            let n = Arc::new(TcNamespace::new().unwrap());
            let host = [ip("10.0.0.1")];
            let (plane, r) = ProdTcDataPlane::start(config_for(&b, &n, &host));
            r.unwrap();
            let mut p = plane.expect("a started plane");
            let shared = vec!["sbnosuchlink2".to_string()];
            assert!(p.health_check("sbv0a", &shared, &host).unwrap(), "a started plane is healthy");
            assert!(!p.attachment_state_changed("sbv0a", &shared).unwrap());
            assert!(!p.repair_infrastructure().unwrap(), "nothing to repair");
            // another host address set: unhealthy until it is applied
            let host2 = [ip("10.0.0.2")];
            assert!(!p.health_check("sbv0a", &shared, &host2).unwrap());
            p.update_host_addresses(&host2).unwrap();
            assert_eq!(p.plane.host_addresses, host2.to_vec());
            assert!(p.health_check("sbv0a", &shared, &host2).unwrap());
            // review §101 3: a repair measures the reply MTU again and writes it back to the plane
            // and its delivery link (tc_reconcile.go:564-570); the delivery's route takes it
            sh(&["ip", "link", "set", "sbv0a", "mtu", "1400"]);
            let changed = p.repair_infrastructure().unwrap();
            eprintln!("repair after the MTU change: changed={changed}");
            assert_eq!(p.plane.reply_mtu, 1400);
            assert_eq!(
                crate::dataplane_reconcile::DeliveryOps::reply_mtu(p.plane.parts.delivery.as_ref().unwrap()),
                1400
            );
            assert!(p.health_check("sbv0a", &shared, &host2).unwrap(), "healthy after the repair");
            // an empty local interface keeps the local attachment through a handoff
            // (tc_reconcile.go:235-238, tc_topology.go:11-38): nothing changed
            assert!(!p.attachment_state_changed("", &shared).unwrap());
            p.reconcile("", &shared, &host2).unwrap();
            assert_eq!(p.plane.parts.attachments.len(), 1);
            assert!(tc_filters("sbv0a").contains(LOCAL_FILTER));
            // the local interface moves to sbv0b: attached there, gone from sbv0a
            assert!(p.attachment_state_changed("sbv0b", &shared).unwrap());
            p.reconcile("sbv0b", &shared, &host2).unwrap();
            let names: Vec<&str> =
                p.plane.parts.attachments.iter().map(|a| a.attachment.interface_name.as_str()).collect();
            assert_eq!(names, vec!["sbv0b"]);
            assert!(!tc_filters("sbv0a").contains(LOCAL_FILTER), "{}", tc_filters("sbv0a"));
            assert!(tc_filters("sbv0b").contains(LOCAL_FILTER), "{}", tc_filters("sbv0b"));
            assert!(p.health_check("sbv0b", &shared, &host2).unwrap());
            // and back
            p.reconcile("sbv0a", &shared, &host2).unwrap();
            assert_eq!(p.plane.parts.attachments.len(), 1);
            assert!(tc_filters("sbv0a").contains(LOCAL_FILTER));
            assert!(!tc_filters("sbv0b").contains(LOCAL_FILTER));
            assert!(p.health_check("sbv0a", &shared, &host2).unwrap());
            p.close().unwrap();
            assert!(p.is_closed());
            n.close().unwrap();
        });
    }
}

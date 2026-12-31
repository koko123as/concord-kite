//! Tests of `cgroup_dataplane.rs` (E1–E4) against sing-box e04d310 `protocol/ebpf`.

use std::collections::HashSet;

use core_ebpf_config::inbound::{new_inbound, InboundEnv};
use core_ebpf_config::options::decode;
use core_ebpf_config::prefix::Prefix;

use super::*;

fn spec(v: serde_json::Value) -> InboundSpec {
    let known = HashSet::new();
    let env = InboundEnv {
        goos: "linux",
        fakeip_v4: None,
        fakeip_v6: None,
        rule_providers: &known,
        network_manager: true,
        self_bypass: true,
    };
    new_inbound(&decode(&v).unwrap(), &env).unwrap()
}

fn redirect(v6: bool) -> RedirectPrefixes {
    RedirectPrefixes { v4: Prefix::must("127.128.0.0/9"), v6: v6.then(|| Prefix::must("fd7f:5a4e:3d2c:1b0a::/64")) }
}

fn cgroup_spec(ipv6: bool) -> InboundSpec {
    spec(serde_json::json!({"network": "tcp", "local": {"data-plane": "cgroup", "ipv6": ipv6}}))
}

/// E1: ipv6.go `cgroupIPv6Enabled`; listener.go:113-130 with IPv4 always on.
#[test]
fn e1_listener_plan_and_ipv6() {
    let s = cgroup_spec(true);
    assert!(cgroup_ipv6_enabled(&s, &redirect(true)));
    assert!(!cgroup_ipv6_enabled(&s, &redirect(false)));
    assert!(!cgroup_ipv6_enabled(&cgroup_spec(false), &redirect(true)));
    let plan = cgroup_listener_plan(&s, true);
    assert_eq!(plan, ListenerPlan { enable_tcp: true, enable_udp: false, enable_ipv4: true, enable_ipv6: true });
}

/// E1: listener.go:41-50 without a namespace: both protocols on the unspecified address.
#[test]
fn e1_host_listeners_bind_unspecified() {
    assert_eq!(host_listen_address(false), "0.0.0.0".parse::<IpAddr>().unwrap());
    assert_eq!(host_listen_address(true), "::".parse::<IpAddr>().unwrap());
}

/// E2: lifecycle_resources.go:17-45 — path, prefixes (IPv6 only when enabled), capacity,
/// timeout, marks, UID count; compact capacity on Android.
#[test]
fn e2_prepare_inputs() {
    let s = cgroup_spec(false);
    let policy = CompiledPolicy::default();
    let c = cgroup_prepare_config(&s, &redirect(true), &policy, cgroup_map_capacity(true), 9);
    assert_eq!(c.path, s.data_planes.cgroup_path);
    assert_eq!(c.redirect_ipv4, Some(Prefix::must("127.128.0.0/9")));
    assert_eq!(c.redirect_ipv6, None);
    assert!(!c.enable_ipv6 && !c.enable_udp);
    assert_eq!(c.udp_timeout_ns, s.udp_timeout);
    assert_eq!(c.capacity.tcp_redirect, CgroupMapCapacity::COMPACT.tcp_redirect);
    assert_eq!(c.netns_cookie, 9);
    assert_eq!(cgroup_map_capacity(false), CgroupMapCapacity::DEFAULT);
    let six = cgroup_prepare_config(&cgroup_spec(true), &redirect(true), &policy, CgroupMapCapacity::DEFAULT, 0);
    assert!(six.enable_ipv6);
    assert_eq!(six.redirect_ipv6, Some(Prefix::must("fd7f:5a4e:3d2c:1b0a::/64")));
}

/// E2: the second half reads the compiled policy's counts and the self-bypass TGID / map
/// (access.go:35-46).
#[test]
fn e2_open_config_and_map_request() {
    let s = cgroup_spec(false);
    let mut policy = CompiledPolicy::default();
    policy.local_force.ipv4.push(Prefix::must("1.1.1.1/32"));
    policy.local_initial_bypass.ipv6.push(Prefix::must("2001:db8::/32"));
    let o = cgroup_open_config(&s, false, &policy, 77);
    assert_eq!((o.local_force_ipv4, o.local_bypass_ipv6, o.self_bypass_tgid), (1, 1, 77));
    assert!(o.enable_tcp && !o.enable_udp && !o.enable_ipv6);
    let r = cgroup_map_request(CgroupMapCapacity::DEFAULT, &policy, true);
    assert_eq!((r.force_ipv4, r.force_ipv6, r.self_bypass), (1, 0, true));
}

/// E3: inbound_connection.go:62-93.
#[test]
fn e3_connection_decision() {
    let r = redirect(true);
    let local: SocketAddr = "127.128.0.7:40000".parse().unwrap();
    let original =
        OriginalDestination { destination: "1.1.1.1:443".parse().unwrap(), connected_udp: false, socket_cookie: 5 };
    assert_eq!(
        cgroup_conn_decision(&r, local, true, |l| {
            assert_eq!(l, local);
            Ok(original)
        }),
        CgroupConnDecision::Route(original)
    );
    // not a redirect address, or no backend: closed without a lookup
    let other: SocketAddr = "10.0.0.1:40000".parse().unwrap();
    assert_eq!(cgroup_conn_decision(&r, other, true, |_| unreachable!()), CgroupConnDecision::Close(None));
    assert_eq!(cgroup_conn_decision(&r, local, false, |_| unreachable!()), CgroupConnDecision::Close(None));
    // ENOENT is silent, another error logged
    let enoent = TcError::kernel("no such file or directory").with_errno(Some(libc::ENOENT));
    assert_eq!(cgroup_conn_decision(&r, local, true, |_| Err(enoent)), CgroupConnDecision::Close(None));
    let eperm = TcError::kernel("lookup original destination: operation not permitted").with_errno(Some(libc::EPERM));
    assert_eq!(
        cgroup_conn_decision(&r, local, true, |_| Err(eperm)),
        CgroupConnDecision::Close(Some(
            "lookup cgroup eBPF TCP original destination: lookup original destination: operation not permitted".into()
        ))
    );
    // an IPv4-mapped local address is the IPv4 token; an IPv6 token in the IPv6 prefix
    assert!(is_cgroup_redirect_address(&r, "::ffff:127.128.0.7".parse().unwrap()));
    assert!(is_cgroup_redirect_address(&r, "fd7f:5a4e:3d2c:1b0a::9".parse().unwrap()));
    assert!(!is_cgroup_redirect_address(&redirect(false), "fd7f:5a4e:3d2c:1b0a::9".parse().unwrap()));
}

/// E3: routeMetadata — the listener's name and kind, the remote as source, the original
/// destination, the token address kept as the inbound address.
#[test]
fn e3_flow_meta() {
    let inbound = crate::tc_conn::TcConnDeps::inbound_info("kite-ebpf");
    let original =
        OriginalDestination { destination: "1.1.1.1:443".parse().unwrap(), connected_udp: false, socket_cookie: 5 };
    let local: SocketAddr = "127.128.0.7:40000".parse().unwrap();
    let src: SocketAddr = "192.168.1.2:5555".parse().unwrap();
    let flow = cgroup_flow_meta(&inbound, src, local, &original);
    assert!(matches!(flow.network, Network::Tcp));
    assert_eq!(&*flow.inbound.name, "kite-ebpf");
    assert_eq!(flow.inbound.addr, Some(local));
    assert_eq!(flow.src, src);
    assert_eq!(flow.dst, Address::from(original.destination));
}

/// E4: lifecycle_start.go:130-133 — no backend, nothing to attach.
#[test]
fn e4_attach_without_backend_is_ok() {
    assert_eq!(attach_cgroup_backend(&CurrentCgroupBackend::default()), Ok(()));
}

/// E5: lifecycle_start.go:272-287 with UDP — the cgroup listener set plans UDP too (the start no
/// longer refuses UDP, MIGRATION.md e2_udp_refused_before_listeners), and the UDP read loops of
/// a set without UDP listeners start nothing.
#[test]
fn e5_udp_listeners_planned_and_loops_start() {
    let s = spec(serde_json::json!({"network": ["tcp", "udp"], "local": {"data-plane": "cgroup"}}));
    let plan = cgroup_listener_plan(&s, false);
    assert!(plan.enable_tcp && plan.enable_udp && plan.enable_ipv4 && !plan.enable_ipv6);
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let listeners = CgroupListeners::default();
    let deps = Arc::new(crate::cgroup_udp_packet::CgroupUdpDeps {
        handler: Arc::new(NoHandler),
        inbound: crate::tc_conn::TcConnDeps::inbound_info("kite-ebpf"),
        backend: CurrentCgroupBackend::default(),
        redirect: redirect(false),
        listeners: listeners.clone(),
        table: Arc::default(),
        recovery: Arc::default(),
        packet_info_warning: Default::default(),
        original_destination_warning: Default::default(),
        cleanup_warning: Default::default(),
        owners: Arc::new(crate::process_owner::FlowOwners::new(Default::default(), false)),
        runtime: rt.handle().clone(),
    });
    let nat = deps.nat(std::time::Duration::from_secs(60));
    assert_eq!(crate::cgroup_udp_packet::start_cgroup_udp_loops(&listeners, &deps, &nat), Ok(()));
    // G2: a datagram without packet info, or outside the redirect prefixes, is dropped before the NAT
    deps.new_packet(&nat, b"x", &[], "10.0.0.2:5000".parse().unwrap());
    let info = core_ebpf_udp_nat::client_state::source_packet_info("10.9.9.9".parse().unwrap());
    deps.new_packet(&nat, b"x", &info, "10.0.0.2:5000".parse().unwrap());
    assert_eq!(nat.diagnostics().created_sessions, 0);
}

/// LN3 — tc_connection.go:176-181: the cgroup path's side of the inbound's one NAT (round 25,
/// crate::local_udp_nat) claims a `LocalCgroup` key's client state in the shared table and
/// prepares a `cgroupPacketWriter` session with its close; routed through `LocalUdpNat`, the
/// session is created on that NAT (LN4) and counted in the shared table once.
#[test]
fn ln3_cgroup_udp_path_on_the_inbound_nat() {
    use crate::local_udp_nat::{LocalUdpNat, LocalUdpPath};
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let local = LocalUdpNat::default();
    let (nat, table) = local.acquire(std::time::Duration::from_secs(60));
    let deps = Arc::new(crate::cgroup_udp_packet::CgroupUdpDeps {
        handler: Arc::new(NoHandler),
        inbound: crate::tc_conn::TcConnDeps::inbound_info("kite-ebpf"),
        backend: CurrentCgroupBackend::default(),
        redirect: redirect(false),
        listeners: CgroupListeners::default(),
        table: table.clone(),
        recovery: Arc::default(),
        packet_info_warning: Default::default(),
        original_destination_warning: Default::default(),
        cleanup_warning: Default::default(),
        owners: Arc::new(crate::process_owner::FlowOwners::new(Default::default(), false)),
        runtime: rt.handle().clone(),
    });
    let path = Arc::new(crate::cgroup_udp_packet::CgroupUdpPath(deps));
    let key = core_ebpf_config::udp::UdpSessionKey {
        source: "10.0.0.2:5000".parse().unwrap(),
        scope: core_ebpf_config::udp::UdpSessionScope::LocalCgroup,
        socket_cookie: 9,
        interface_index: 0,
    };
    let prepared = path.prepare(&key).expect("prepared");
    assert!(prepared.on_close.is_some());
    assert_eq!(table.count(), 1);
    drop(prepared);
    local.set_cgroup(path);
    nat.new_packet(key, &[b"x"], key.source, "1.1.1.1:53".parse().unwrap(), &());
    assert_eq!(nat.diagnostics().created_sessions, 1);
    assert_eq!(table.count(), 1);
}

struct NoHandler;

impl FlowHandler for NoHandler {
    fn handle_tcp(&self, _: FlowMeta, _: concord_common::BoxStream) {}
    fn handle_udp(
        &self,
        _: concord_common::meta::UdpFlow<'_>,
        _: concord_common::UdpPayload<'_>,
        _: &Arc<dyn concord_common::UdpReply>,
    ) {
    }
}

/// SetupLocalRoutes: redirect_route.go:39-47 — IPv4 always, IPv6 only when the cgroup path or the
/// shared rewrite uses IPv6 (ipv6.go:5-15). Batch 40: the stage runs on B5's
/// `core_ebpf_tc::redirect_route_setup::LocalRoutesPlan` (review §170), so the case reads its plan.
#[test]
fn lr_local_route_prefixes() {
    use core_ebpf_tc::redirect_route_setup::LocalRoutesPlan;
    let r = redirect(true);
    let plan =
        |local_cgroup, local_ipv6, shared_rewrite, shared_ipv6, r: &core_ebpf_config::redirect::RedirectPrefixes| {
            LocalRoutesPlan {
                local_cgroup,
                local_ipv6,
                shared_rewrite,
                shared_ipv6,
                redirect_ipv4: Some(r.v4),
                redirect_ipv6: r.v6,
            }
            .prefixes()
        };
    assert_eq!(plan(true, false, false, false, &r), vec![r.v4]);
    assert_eq!(plan(true, true, false, false, &r), vec![r.v4, r.v6.unwrap()]);
    assert_eq!(plan(true, true, false, false, &redirect(false)), vec![r.v4]);
    assert_eq!(plan(false, false, true, true, &r), vec![r.v4, r.v6.unwrap()]);
}

//! SC1–SC8 of [`super`] (sing-box reF1nd @e04d310 `protocol/ebpf/shared_rewrite_connection.go`,
//! `shared_rewrite.go`, `routing_helpers.go`).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use core_ebpf_config::prefix::Prefix;
use core_ebpf_tc::shared_network::OriginalKey;
use core_ebpf_tc::TcError;

use super::*;

/// A backend answering one lookup with `answer`, recording the lookups and the releases.
struct Backend {
    answer: Mutex<Option<Result<(SocketAddr, Vec<u8>, FlowHandle), TcError>>>,
    lookups: Mutex<Vec<(u8, SocketAddr, SocketAddr)>>,
    released: Mutex<Vec<FlowHandle>>,
}

impl Backend {
    fn new(answer: Result<(SocketAddr, Vec<u8>, FlowHandle), TcError>) -> Arc<Self> {
        Arc::new(Self { answer: Mutex::new(Some(answer)), lookups: Mutex::default(), released: Mutex::default() })
    }
}

impl SharedFlowBackend for Backend {
    fn lookup_flow(
        &self,
        protocol: u8,
        client: SocketAddr,
        token_destination: SocketAddr,
    ) -> Result<(SocketAddr, Vec<u8>, FlowHandle), TcError> {
        self.lookups.lock().unwrap().push((protocol, client, token_destination));
        self.answer.lock().unwrap().take().expect("one lookup")
    }
    fn release_flow(&self, flow: &FlowHandle) {
        self.released.lock().unwrap().push(*flow);
    }
}

fn redirect() -> RedirectPrefixes {
    RedirectPrefixes { v4: Prefix::must("127.128.0.0/9"), v6: Some(Prefix::must("fd7f:5a4e:3d2c:1b0a::/64")) }
}

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn flow() -> FlowHandle {
    FlowHandle {
        original_key: OriginalKey { ifindex: 7, family: 2, protocol: 6, client_port: 5555, ..Default::default() },
        token_addr: [0; 16],
        listener_port: 40000,
        generation: 3,
    }
}

fn enoent() -> TcError {
    TcError::kernel("lookup shared-network flow: no such file or directory").with_errno(Some(libc::ENOENT))
}

const CLIENT: &str = "192.168.43.2:5555";
const TOKEN: &str = "127.128.0.9:40000";

/// SC1 — shared_rewrite_connection.go:24-28
#[test]
fn sc1_no_backend_closes_silently() {
    let d = shared_tcp_decision(None, addr(CLIENT), addr(TOKEN), || panic!("not read"), &redirect());
    assert_eq!(d, SharedTcpDecision::Close(None));
}

/// SC2 — shared_rewrite_connection.go:29-31, 46
#[test]
fn sc2_lookup_is_tcp_from_the_client_to_the_token() {
    let b = Backend::new(Ok((addr("1.1.1.1:443"), vec![2, 0, 0, 0, 0, 1], flow())));
    let d = shared_tcp_decision(Some(&*b), addr(CLIENT), addr(TOKEN), || 40000, &redirect());
    assert_eq!(
        d,
        SharedTcpDecision::Route { original: addr("1.1.1.1:443"), source_mac: vec![2, 0, 0, 0, 0, 1], flow: flow() }
    );
    assert_eq!(*b.lookups.lock().unwrap(), [(6, addr(CLIENT), addr(TOKEN))]);
    assert!(b.released.lock().unwrap().is_empty(), "a routed flow is released by the close only");
}

/// SC3 — shared_rewrite_connection.go:32-36, 54-68
#[test]
fn sc3_missing_state_is_logged_only_on_the_selected_redirect_listener() {
    let r = redirect();
    let d = shared_tcp_decision(Some(&*Backend::new(Err(enoent()))), addr(CLIENT), addr(TOKEN), || 40000, &r);
    assert_eq!(
        d,
        SharedTcpDecision::Close(Some(
            "missing shared-network TCP redirect state: client=192.168.43.2:5555 listener=127.128.0.9:40000".into()
        ))
    );
    // another port: closed silently
    let d = shared_tcp_decision(Some(&*Backend::new(Err(enoent()))), addr(CLIENT), addr(TOKEN), || 40001, &r);
    assert_eq!(d, SharedTcpDecision::Close(None));
    // an address outside the redirect prefixes: closed silently
    let d =
        shared_tcp_decision(Some(&*Backend::new(Err(enoent()))), addr(CLIENT), addr("10.0.0.1:40000"), || 40000, &r);
    assert_eq!(d, SharedTcpDecision::Close(None));
    // IPv6 token in the IPv6 prefix
    assert_eq!(
        missing_shared_tcp_redirect(addr("[fe80::2]:5555"), addr("[fd7f:5a4e:3d2c:1b0a::9]:40000"), 40000, &r),
        Some(
            "missing shared-network TCP redirect state: client=[fe80::2]:5555 listener=[fd7f:5a4e:3d2c:1b0a::9]:40000"
                .into()
        )
    );
}

/// SC4 — shared_rewrite_connection.go:37-45
#[test]
fn sc4_another_lookup_error_is_logged() {
    let b = Backend::new(Err(TcError::kernel("bad file descriptor").with_errno(Some(libc::EBADF))));
    let d = shared_tcp_decision(Some(&*b), addr(CLIENT), addr(TOKEN), || panic!("not read"), &redirect());
    assert_eq!(
        d,
        SharedTcpDecision::Close(Some("lookup shared-network TCP original destination: bad file descriptor".into()))
    );
}

/// SC5 — shared_rewrite_connection.go:33, 38-42; warning_limiter.go:115-124: a repeat within the
/// limiter's window is held back
#[test]
fn sc5_lines_go_through_the_tcp_limiter() {
    let limiter = WarningLimiter::default();
    let logged = Mutex::new(Vec::new());
    let line = "lookup shared-network TCP original destination: boom";
    limiter.error_context(line, |l| logged.lock().unwrap().push(l));
    limiter.error_context(line, |l| logged.lock().unwrap().push(l));
    assert_eq!(*logged.lock().unwrap(), [line.to_owned()]);
}

/// SC6 — shared_rewrite_connection.go:46; routing_helpers.go:12-18
#[test]
fn sc6_flow_meta() {
    let inbound = crate::tc_conn::TcConnDeps::inbound_info("kite-ebpf");
    let meta = shared_flow_meta(&inbound, addr(CLIENT), addr(TOKEN), addr("1.1.1.1:443"));
    assert!(matches!(meta.network, Network::Tcp));
    assert_eq!(&*meta.inbound.name, "kite-ebpf");
    assert_eq!(meta.inbound.addr, Some(addr(TOKEN)));
    assert_eq!(meta.src, addr(CLIENT));
    assert_eq!(meta.dst, Address::from(addr("1.1.1.1:443")));
}

/// SC7 — shared_rewrite_connection.go:48-50, 159-170
#[test]
fn sc7_the_close_releases_through_the_current_backend() {
    let b = Backend::new(Err(enoent()));
    let held: Arc<dyn SharedFlowBackend> = b.clone();
    let current: Arc<Mutex<Option<Arc<dyn SharedFlowBackend>>>> = Arc::new(Mutex::new(Some(held)));
    let reads = Arc::new(AtomicUsize::new(0));
    let (c, r) = (current.clone(), reads.clone());
    let source: FlowBackendSource = Arc::new(move || {
        r.fetch_add(1, Ordering::SeqCst);
        c.lock().unwrap().clone()
    });
    let guard = SharedFlowRelease { source: source.clone(), flow: flow() };
    assert_eq!(reads.load(Ordering::SeqCst), 0, "read at the close, not before");
    drop(guard);
    assert_eq!(*b.released.lock().unwrap(), [flow()]);
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    // no backend at the close: nothing released
    *current.lock().unwrap() = None;
    drop(SharedFlowRelease { source, flow: flow() });
    assert_eq!(b.released.lock().unwrap().len(), 1);
}

/// SC8 — shared_rewrite.go:228-234: the source reads the published plane; none without one
#[test]
fn sc8_the_source_reads_the_published_plane() {
    let interfaces: SharedInterfaces = Arc::new(Mutex::new(crate::interfaces::Interfaces {
        state: core_ebpf_tc::interfaces::TcInterfaceState::new(false, vec!["wlan0".into()], false, true),
        tc: None,
        shared: None,
        maintenance: None,
        tc_backend: Default::default(),
        shared_reconcile_failures: Default::default(),
        udp_resets: Default::default(),
        cgroup: None,
        cgroup_recovery: Default::default(),
        fakeip_icmp_route: Default::default(),
    }));
    let source = plane_flow_backend_source(interfaces.clone());
    assert!(source().is_none());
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

fn interfaces() -> SharedInterfaces {
    Arc::new(Mutex::new(crate::interfaces::Interfaces {
        state: core_ebpf_tc::interfaces::TcInterfaceState::new(false, vec!["wlan0".into()], false, true),
        tc: None,
        shared: None,
        maintenance: None,
        tc_backend: Default::default(),
        shared_reconcile_failures: Default::default(),
        udp_resets: Default::default(),
        cgroup: None,
        cgroup_recovery: Default::default(),
        fakeip_icmp_route: Default::default(),
    }))
}

fn parts(rt: &tokio::runtime::Runtime, plan: ListenerPlan, ifs: SharedInterfaces) -> ProdSharedParts {
    let conn = Arc::new(SharedConnDeps {
        handler: Arc::new(NoHandler),
        inbound: crate::tc_conn::TcConnDeps::inbound_info("kite-ebpf"),
        backend: plane_flow_backend_source(ifs.clone()),
        redirect: redirect(),
        selected_port: Arc::new(|| -> u16 { 0 }),
        warnings: Arc::default(),
        runtime: rt.handle().clone(),
    });
    let (events, _) = std::sync::mpsc::channel();
    ProdSharedParts {
        plan,
        listeners: SharedListeners::default(),
        self_bypass: None,
        conn,
        interfaces: ifs,
        inputs: SharedBackendInputs::default(),
        starting: Arc::new(|| -> Result<Vec<CidrDecision>, TcError> { Ok(Vec::new()) }),
        events,
        janitor: Arc::default(),
        janitor_warnings: Arc::default(),
        published_backend: Arc::default(),
        udp: None,
    }
}

/// SP1 — shared_rewrite.go:151-160; ipv6.go:13-15
#[test]
fn sp1_listener_plan_and_ipv6() {
    assert!(shared_rewrite_ipv6_enabled(true, &redirect()));
    assert!(!shared_rewrite_ipv6_enabled(false, &redirect()));
    let v4_only = RedirectPrefixes { v6: None, ..redirect() };
    assert!(!shared_rewrite_ipv6_enabled(true, &v4_only));
    assert_eq!(
        shared_listener_plan(true, false, true),
        ListenerPlan { enable_tcp: true, enable_udp: false, enable_ipv4: true, enable_ipv6: true }
    );
}

/// SP2 / SP9 — shared_rewrite.go:185, 189-191 (@8fcc403:212, 216-218): closing the never-started set is clean, and Close
/// closes the shared UDP NAT when there is one (nothing without). (The refusal of UDP this case
/// held before shared UDP landed is gone; the started path binds with IP_TRANSPARENT and needs
/// CAP_NET_ADMIN: left to a privileged case.)
#[test]
fn sp2_sp9_close_listeners_and_udp_nat() {
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let mut p = parts(&rt, shared_listener_plan(true, true, false), interfaces());
    assert!(p.listeners_closed());
    p.close_listeners().expect("nothing to close");
    p.close_udp_nat().expect("no NAT");
    let deps = Arc::new(crate::shared_udp::SharedUdpDeps {
        handler: Arc::new(NoHandler),
        inbound: crate::tc_conn::TcConnDeps::inbound_info("kite-ebpf"),
        backend: crate::shared_udp::udp_backend_source(Arc::new(|| None)),
        listeners: p.listeners.clone(),
        table: Arc::default(),
        packet_info_warning: Default::default(),
        original_destination_warning: Default::default(),
        cleanup_warning: Arc::default(),
        runtime: rt.handle().clone(),
    });
    let nat = deps.nat(std::time::Duration::from_secs(60));
    p.udp = Some(crate::shared_udp::SharedUdpStart { deps, nat: nat.clone() });
    assert!(!nat.is_closed());
    p.close_udp_nat().expect("closed");
    assert!(nat.is_closed());
}

/// SP5 — shared_rewrite.go:84-85; shared_runtime.go:12-28: the runtime is published into the
/// interface slot; with no interface wanted it holds no backend and prepares none
#[test]
fn sp5_new_runtime_is_published() {
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let ifs = interfaces();
    let mut p = parts(&rt, shared_listener_plan(true, false, false), ifs.clone());
    let mut handle = p.new_runtime(0);
    assert!(ifs.lock().unwrap().shared.is_some());
    SharedKernelRuntime::reconcile(&mut handle, &[], &[]).expect("reconcile");
    assert!(!handle.has_backend() && !handle.enabled() && handle.flow_backend().is_none());
    SharedKernelRuntime::close(&mut handle).expect("close");
    assert!(ifs.lock().unwrap().shared.is_none());
}

/// SP4 — inbound_policy.go:296-301
#[test]
fn sp4_starting_policy() {
    use core_ebpf_config::policy::Decision;
    let pass = |s: &str| CidrDecision::new(Prefix::must(s), Decision::PASS);
    let published = vec![pass("10.0.0.0/8")];
    assert_eq!(shared_starting_policy(&published, &[pass("192.168.0.0/16")]).unwrap(), published);
    let initial = vec![pass("192.168.0.0/16")];
    assert_eq!(
        shared_starting_policy(&[], &initial).unwrap(),
        core_ebpf_config::action_policy::combine_destination_decisions(&initial, &[]).unwrap()
    );
    let bad = vec![CidrDecision::new(Prefix::must("10.0.0.0/8"), Decision::INTERCEPT)];
    assert_eq!(shared_starting_policy(&[], &bad).unwrap_err().message, "invalid eBPF destination pass decision");
}

/// SP6 — shared_rewrite.go:91-93, 137-148; logging.go `ebpfStructuredEvent`
#[test]
fn sp6_debug_line() {
    let line = shared_debug_line(
        "shared_active",
        vec![
            ("attachments", format!("{:?}", vec!["wlan0(clsact)".to_owned()])),
            ("listener_port", "7891".into()),
            ("dns_mode", "respect_policy".into()),
            ("ipv6", "false".into()),
        ],
    );
    assert_eq!(
        line,
        r#"eBPF {"attachments":["wlan0(clsact)"],"dns_mode":"respect_policy","event":"shared_active","ipv6":false,"listener_port":7891}"#
    );
}

/// SP7 — shared_rewrite_maintenance.go:13-39: the janitor starts once and Close stops it
#[test]
fn sp7_janitor_start_and_stop() {
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let ifs = interfaces();
    let mut p = parts(&rt, shared_listener_plan(true, false, false), ifs.clone());
    p.start_janitor();
    p.start_janitor();
    assert!(p.janitor.running());
    // no plane: not enabled, no backend
    assert!(!plane_enabled_source(ifs.clone())());
    p.stop_janitor();
    assert!(!p.janitor.running());
    p.stop_janitor();
}

/// SP7 — shared_runtime.go:24-26; warning_limiter.go:104-113: the janitor's warnings go through
/// `janitorWarnings`, once per interval
#[test]
fn sp7_janitor_warnings_are_limited() {
    use core_ebpf_tc::shared_flow_janitor::JanitorLog;
    let warnings: Arc<WarningLimiter> = Arc::default();
    let mut log = janitor_log(warnings.clone());
    log.warn("flush released shared-network flows: boom".into());
    log.warn("flush released shared-network flows: boom".into());
    assert_eq!(warnings.last().0, "flush released shared-network flows: boom");
    // the second was held back: the limiter counts it
    assert!(!warnings.allow(std::time::Instant::now()).0);
}

/// SP8 — inbound_policy.go:55-59; shared_rewrite.go:98-127: a failed prepare publishes nothing
#[test]
fn sp8_a_failed_prepare_publishes_nothing() {
    let slot: SharedBackendSlot = Arc::default();
    let e = publish_prepared_backend(&slot, Err(TcError::invalid("no object"))).err().expect("the error");
    assert_eq!(e.message, "no object");
    assert!(slot.lock().unwrap().is_none());
}

// SW1 — diagnostics_test.go:655-665 TestDiagnosticsLastErrorIncludesSharedRewriteWarnings (the
// shared half), diagnostics_snapshot.go:187-196: every shared limiter can be the newest; without
// a UDP path only TCP and janitor count; a tie keeps the earlier limiter.
#[test]
fn sw1_shared_newest_warning() {
    let (tcp, janitor, info, orig, cleanup) = (
        WarningLimiter::default(),
        WarningLimiter::default(),
        WarningLimiter::default(),
        WarningLimiter::default(),
        WarningLimiter::default(),
    );
    let now = std::time::Instant::now();
    assert_eq!(shared_newest_warning(&tcp, &janitor, Some([&info, &orig, &cleanup])), None);
    tcp.record(now - std::time::Duration::from_secs(3), "tcp");
    janitor.record(now - std::time::Duration::from_secs(2), "janitor");
    orig.record(now, "newer: shared UDP issue");
    assert_eq!(
        shared_newest_warning(&tcp, &janitor, Some([&info, &orig, &cleanup])),
        Some(("newer: shared UDP issue".into(), now))
    );
    assert_eq!(shared_newest_warning(&tcp, &janitor, None).map(|w| w.0), Some("janitor".into()));
    cleanup.record(now, "tie");
    assert_eq!(
        shared_newest_warning(&tcp, &janitor, Some([&info, &orig, &cleanup])).unwrap().0,
        "newer: shared UDP issue"
    );
}

// SW2 — diagnostics_snapshot.go:187 `if shared := runtime.sharedRewrite; shared != nil`: no owned
// shared rewrite, no shared warning.
#[test]
fn sw2_no_owned_shared_rewrite_no_warning() {
    let owner: crate::shared_rewrite::SharedRewriteOwner<ProdSharedParts> = Arc::default();
    assert_eq!(owned_shared_newest_warning(&owner), None);
}

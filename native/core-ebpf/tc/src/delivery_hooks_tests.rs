//! K1-K10 of [`crate::delivery_hooks`] over a fake kernel and backend.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use super::*;
use crate::delivery::{DeliveryLinkInfo, DeliveryRoute, Family, LinkAddress, Neighbor, PairRequest};

type Log = Arc<Mutex<Vec<String>>>;

#[derive(Debug)]
struct Res {
    name: String,
    fd: i32,
    info: Result<Option<HookLinkInfo>, KernelError>,
    close_err: Option<KernelError>,
    log: Log,
}

impl HookResource for Res {
    fn close(&mut self) -> Result<(), KernelError> {
        self.log.lock().unwrap().push(format!("close:{}", self.name));
        if let Some(e) = self.close_err.clone() {
            return Err(e);
        }
        self.fd = -1;
        Ok(())
    }
    fn fd(&self) -> i32 {
        self.fd
    }
    fn info(&mut self) -> Result<Option<HookLinkInfo>, KernelError> {
        self.info.clone()
    }
}

fn res(log: &Log, name: &str, fd: i32, info: Option<HookLinkInfo>) -> Owned {
    Box::new(Res { name: name.into(), fd, info: Ok(info), close_err: None, log: log.clone() })
}

#[derive(Default)]
struct K {
    log: Log,
    in_ns: bool,
    /// operation -> error
    fail: BTreeMap<String, KernelError>,
    tc_fail: BTreeMap<String, TcError>,
    netns_nil: bool,
    probe: Option<Result<(), TcError>>,
    attached_filters: Vec<(i32, String)>,
}

impl K {
    fn at(&self) -> &'static str {
        if self.in_ns {
            "ns"
        } else {
            "host"
        }
    }
    fn op(&mut self, s: String) -> Result<(), KernelError> {
        let key = s.split(':').next().unwrap().to_owned();
        self.log.lock().unwrap().push(format!("{s}@{}", self.at()));
        self.fail.get(&key).cloned().map_or(Ok(()), Err)
    }
    fn entries(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
}

impl DeliveryKernel for K {
    fn link_by_name(&mut self, _: &str) -> Result<Option<DeliveryLinkInfo>, KernelError> {
        unimplemented!()
    }
    fn pid(&self) -> u32 {
        unimplemented!()
    }
    fn next_sequence(&mut self) -> u32 {
        unimplemented!()
    }
    fn random_bytes(&mut self) -> Result<[u8; 6], KernelError> {
        unimplemented!()
    }
    fn udev_begin(&mut self, _: &str) {}
    fn udev_wait(&mut self) {}
    fn udev_close(&mut self) {}
    fn add_pair(&mut self, _: &PairRequest) -> Result<bool, KernelError> {
        unimplemented!()
    }
    fn set_dormant(&mut self, _: i32) -> Result<(), KernelError> {
        unimplemented!()
    }
    fn link_set_up(&mut self, _: i32) -> Result<(), KernelError> {
        unimplemented!()
    }
    fn link_del(&mut self, _: i32) -> Result<(), KernelError> {
        unimplemented!()
    }
    fn enter_namespace(&mut self) -> Result<(), TcError> {
        self.in_ns = true;
        Ok(())
    }
    fn leave_namespace(&mut self) {
        self.in_ns = false;
    }
    fn read_file(&mut self, _: &str) -> Result<String, KernelError> {
        unimplemented!()
    }
    fn write_file(&mut self, _: &str, _: &str) -> Result<(), KernelError> {
        unimplemented!()
    }
    fn addr_list(&mut self, _: i32, _: Family) -> Result<Vec<LinkAddress>, KernelError> {
        unimplemented!()
    }
    fn addr_add(&mut self, _: i32, _: LinkAddress) -> Result<(), KernelError> {
        unimplemented!()
    }
    fn addr_del(&mut self, _: i32, _: LinkAddress) -> Result<(), KernelError> {
        unimplemented!()
    }
    fn neigh_list(&mut self, _: i32, _: Family) -> Result<Vec<Neighbor>, KernelError> {
        unimplemented!()
    }
    fn neigh_set(&mut self, _: &Neighbor) -> Result<(), KernelError> {
        unimplemented!()
    }
    fn route_list_main(&mut self, _: Family) -> Result<Vec<DeliveryRoute>, KernelError> {
        unimplemented!()
    }
    fn route_replace(&mut self, _: &DeliveryRoute) -> Result<(), KernelError> {
        unimplemented!()
    }
    fn interface_routes(&mut self, _: i32, _: Family) -> Result<Vec<DeliveryRoute>, KernelError> {
        unimplemented!()
    }
    fn route_del(&mut self, _: &DeliveryRoute) -> Result<(), KernelError> {
        unimplemented!()
    }
}

impl HookKernel for K {
    fn attach_tcx(&mut self, ifindex: i32, fd: i32) -> Result<Owned, KernelError> {
        self.op(format!("tcx:{ifindex}/{fd}"))?;
        Ok(res(
            &self.log,
            &format!("tcx{ifindex}"),
            100,
            Some(HookLinkInfo { ifindex: ifindex as u32, point: AttachPoint::TcxIngress }),
        ))
    }
    fn attach_netkit(&mut self, ifindex: i32, fd: i32, peer: bool) -> Result<Owned, KernelError> {
        self.op(format!("netkit:{ifindex}/{fd}/{peer}"))?;
        // link info reports the peer device for a peer hook
        let (i, point) =
            if peer { (21, AttachPoint::NetkitPeer) } else { (ifindex as u32, AttachPoint::NetkitPrimary) };
        Ok(res(
            &self.log,
            &format!("netkit{}", if peer { "peer" } else { "primary" }),
            101,
            Some(HookLinkInfo { ifindex: i, point }),
        ))
    }
    fn attach_netns(&mut self, fd: i32) -> Result<Option<Owned>, KernelError> {
        self.op(format!("netns:{fd}"))?;
        if self.netns_nil {
            return Ok(None);
        }
        Ok(Some(res(&self.log, &format!("netns{fd}"), 102, None)))
    }
    fn ensure_clsact(&mut self, ifindex: i32) -> Result<(), TcError> {
        self.op(format!("clsact:{ifindex}")).map_err(kerr)?;
        self.tc_fail.get("clsact").cloned().map_or(Ok(()), Err)
    }
    fn attach_filter(
        &mut self,
        ifindex: i32,
        fd: i32,
        name: &str,
        handle: u16,
        priority: u16,
    ) -> Result<Owned, TcError> {
        self.op(format!("filter:{ifindex}/{fd}/{name}/{handle:#x}/{priority}")).map_err(kerr)?;
        if let Some(e) = self.tc_fail.get("filter") {
            return Err(e.clone());
        }
        self.attached_filters.push((ifindex, name.into()));
        Ok(res(&self.log, name, 103, None))
    }
    fn filter_attached(&mut self, ifindex: i32, name: &str, _: u16, _: u16) -> Result<bool, TcError> {
        Ok(self.attached_filters.contains(&(ifindex, name.into())))
    }
    fn probe_peer(
        &mut self,
        _: &PairView,
        _: u16,
        return_hook: &mut Option<Owned>,
        _: &mut Option<Owned>,
    ) -> Result<(), TcError> {
        self.op("probe".into()).map_err(kerr)?;
        *return_hook = Some(res(&self.log, "probe_hook", 104, None));
        self.probe.clone().unwrap_or(Ok(()))
    }
}

struct B {
    log: Log,
    return_fd: Option<i32>,
    private_ready: bool,
    udp: bool,
    candidate: (BackendSelection, bool),
    load_err: Option<TcError>,
    private_err: Option<TcError>,
}

impl B {
    fn new(log: &Log) -> Self {
        B {
            log: log.clone(),
            return_fd: Some(5),
            private_ready: true,
            udp: false,
            candidate: Default::default(),
            load_err: None,
            private_err: None,
        }
    }
}

impl DeliveryBackend for B {
    fn isolated_return_program_available(&self) -> bool {
        self.return_fd.is_some()
    }
    fn udp_enabled(&self) -> bool {
        self.udp
    }
    fn udp_sk_lookup_program_available(&self) -> bool {
        true
    }
    fn udp_sk_lookup_ready(&self) -> bool {
        true
    }
    fn udp_listener_lookup_mode(&self) -> String {
        "sockmap".into()
    }
    fn network_generation(&self) -> u32 {
        7
    }
    fn set_delivery_target(&mut self, _: u32, _: [u8; 6], _: bool, _: bool) -> Result<(), TcError> {
        Ok(())
    }
}

impl HookBackend for B {
    fn program_fd(&self, p: HookProgram) -> Option<i32> {
        match p {
            HookProgram::IsolatedReturn => self.return_fd,
            HookProgram::DeliveryIngress { sk_lookup: false } => Some(6),
            HookProgram::DeliveryIngress { sk_lookup: true } => Some(8),
            HookProgram::UdpSkLookup => Some(9),
        }
    }
    fn private_lookup_ready(&self) -> bool {
        self.private_ready
    }
    fn load_private_lookup(&mut self, peer: u32, generation: u32) -> Result<Owned, TcError> {
        self.log.lock().unwrap().push(format!("load_private_lookup:{peer}/{generation}"));
        if let Some(e) = self.private_err.clone() {
            return Err(e);
        }
        Ok(res(&self.log, "private_lookup", 40, None))
    }
    fn load_netkit_delivery_programs(&mut self, peer: bool, reserved: bool) -> Result<Vec<Owned>, TcError> {
        self.log.lock().unwrap().push(format!("load_netkit:{peer}/{reserved}"));
        if let Some(e) = self.load_err.clone() {
            return Err(e);
        }
        Ok(vec![res(&self.log, "nk0", 41, None), res(&self.log, "nk1", 42, None)])
    }
    fn shared_redirect_candidate(&self) -> (BackendSelection, bool) {
        self.candidate.clone()
    }
}

fn pair(kind: &str) -> PairView {
    PairView {
        redirect_name: "sbt".into(),
        delivery_name: "sbd".into(),
        redirect: Some(DeliveryLinkInfo { index: 20, kind: kind.into(), ..Default::default() }),
        delivery: Some(DeliveryLinkInfo { index: 21, kind: kind.into(), ..Default::default() }),
    }
}

fn setup() -> (K, B, IsolatedHooks) {
    let k = K::default();
    let b = B::new(&k.log);
    (k, b, IsolatedHooks::new(3))
}

fn sel(s: &BackendSelection) -> (&str, &str, &str, &str) {
    (s.requested.as_str(), s.selected.as_str(), s.stage.as_str(), s.fallback_reason.as_str())
}

/// tc_delivery_hooks.go:27-58
#[test]
fn k1_netkit_native_then_fallback() {
    let (mut k, mut b, mut h) = setup();
    h.attach(&pair("netkit"), &mut k, &mut b).unwrap();
    assert_eq!(sel(&h.hook_selection), ("netkit", "netkit", "attach", ""));
    assert_eq!(
        k.entries(),
        [
            "load_private_lookup:21/7",
            "netns:40@ns",
            "load_netkit:false/false",
            "netkit:20/41/false@host",
            "netkit:20/42/true@host"
        ]
    );
    // native fails: rejected, hooks closed, TCX tried (fails: not done), clsact
    let (mut k, mut b, mut h) = setup();
    b.load_err = Some(TcError::kernel("verifier"));
    k.fail.insert("tcx".into(), KernelError::errno(libc::EOPNOTSUPP));
    h.attach(&pair("netkit"), &mut k, &mut b).unwrap();
    let s = &h.hook_selection;
    assert_eq!(sel(s), ("netkit", "clsact", "attach", "tcx_hook_unavailable"));
    let attempts: Vec<(&str, &str, &str)> =
        s.fallback_attempts.iter().map(|a| (a.candidate.as_str(), a.stage.as_str(), a.reason.as_str())).collect();
    assert_eq!(attempts, [("netkit", "setup", "netkit_hook_unavailable"), ("tcx", "attach", "tcx_hook_unavailable")]);
    assert_eq!(s.fallback_attempts[0].detail, "verifier");
    assert!(
        k.entries().contains(&"close:private_lookup".to_owned()) && k.entries().contains(&"close:netns40".to_owned())
    );
    // a close error after the native failure returns joined
    let (mut k, mut b, mut h) = setup();
    b.load_err = Some(TcError::kernel("verifier"));
    h.attach_native_delivery(&pair("netkit"), &mut k, &mut b, false, false).unwrap_err();
    h.private_lookup_link = Some(Box::new(Res {
        name: "l".into(),
        fd: 1,
        info: Ok(None),
        close_err: Some(KernelError::other("stuck")),
        log: k.log.clone(),
    }));
    b.private_ready = false;
    assert_eq!(
        h.attach(&pair("netkit"), &mut k, &mut b).unwrap_err().message,
        "(native netkit requires registered SOCKMAP listeners | stuck)"
    );
}

/// tc_delivery_hooks.go:31-48
#[test]
fn k2_peer_experiment_falls_back() {
    let (mut k, mut b, mut h) = setup();
    h.experiment = (true, false);
    b.candidate = (BackendSelection { requested: "bpf_redirect_peer".into(), ..Default::default() }, true);
    // the TCX peer-ingress hook fails, the plain native attach works
    k.fail.insert("tcx".into(), KernelError::errno(libc::EOPNOTSUPP));
    h.attach(&pair("netkit"), &mut k, &mut b).unwrap();
    assert_eq!(sel(&h.hook_selection), ("netkit", "netkit", "attach", ""));
    let s = &h.shared_redirect;
    assert_eq!(
        (s.selected.as_str(), s.stage.as_str(), s.fallback_reason.as_str()),
        ("bpf_redirect", "fallback", "netkit_peer_attach_failed")
    );
    let e = k.entries();
    assert!(e.contains(&"probe@host".to_owned()) && e.contains(&"close:probe_hook".to_owned()));
    assert!(e.contains(&"load_netkit:true/false".to_owned()) && e.contains(&"load_netkit:false/false".to_owned()));
}

/// tc_delivery_hooks.go:59-79
#[test]
fn k3_tcx_path() {
    let (mut k, mut b, mut h) = setup();
    h.attach(&pair("veth"), &mut k, &mut b).unwrap();
    assert_eq!(sel(&h.hook_selection), ("tcx", "tcx", "attach", ""));
    assert_eq!(k.entries(), ["tcx:20/5@host", "tcx:21/6@ns"]);
    // with a UDP lookup link the sk_lookup program
    let (mut k, mut b, mut h) = setup();
    h.udp_lookup_link = Some(res(&k.log, "udp", 1, None));
    h.attach(&pair("veth"), &mut k, &mut b).unwrap();
    assert_eq!(k.entries()[1], "tcx:21/8@ns");
    let (mut k, mut b, mut h) = setup();
    b.return_fd = None;
    assert_eq!(h.attach(&pair("veth"), &mut k, &mut b).unwrap_err().message, "TC eBPF program is unavailable");
}

/// tc_delivery_hooks.go:80-100
#[test]
fn k4_clsact_path() {
    let (mut k, mut b, mut h) = setup();
    k.fail.insert("tcx".into(), KernelError::errno(libc::EINVAL));
    h.attach(&pair("veth"), &mut k, &mut b).unwrap();
    assert_eq!(sel(&h.hook_selection), ("tcx", "clsact", "attach", "tcx_hook_unavailable"));
    assert_eq!(
        k.entries()[1..],
        [
            "clsact:20@host",
            "filter:20/5/sb_tc_return/0x5349/3@host",
            "clsact:21@ns",
            "filter:21/6/sb_tc_deliver/0x5346/3@ns"
        ]
    );
    assert!(h.return_filter.is_some() && h.filter.is_some());
    // a filter error returns as is, not verified
    let (mut k, mut b, mut h) = setup();
    k.fail.insert("tcx".into(), KernelError::errno(libc::EINVAL));
    k.tc_fail.insert("filter".into(), TcError::kernel("busy"));
    assert_eq!(h.attach(&pair("veth"), &mut k, &mut b).unwrap_err().message, "busy");
    assert_eq!(h.hook_selection.selected, "");
}

/// tc_delivery_hooks.go:103-161
#[test]
fn k5_native_attach() {
    let (mut k, mut b, mut h) = setup();
    b.private_ready = false;
    assert_eq!(
        h.attach_native_delivery(&pair("netkit"), &mut k, &mut b, false, false).unwrap_err().message,
        "native netkit requires registered SOCKMAP listeners"
    );
    let (mut k, mut b, mut h) = setup();
    k.netns_nil = true;
    assert_eq!(
        h.attach_native_delivery(&pair("netkit"), &mut k, &mut b, false, false).unwrap_err().message,
        "missing private lookup link"
    );
    // success: the UDP lookup link closed, headroom and the private UDP lookup recorded
    let (mut k, mut b, mut h) = setup();
    b.udp = true;
    h.udp_lookup_link = Some(res(&k.log, "udp", 1, None));
    h.attach_native_delivery(&pair("netkit"), &mut k, &mut b, true, true).unwrap();
    assert!(h.udp_lookup_link.is_none() && h.reserved_headroom && h.udp_private_lookup);
    assert_eq!(h.private_generation, 7);
    let e = k.entries();
    // peer: the gate on private ingress (TCX in the namespace), then the peer hook
    assert_eq!(e[e.len() - 3..], ["tcx:21/41@ns", "netkit:20/42/true@host", "close:udp"]);
    // without UDP nothing about the UDP lookup changes
    let (mut k, mut b, mut h) = setup();
    h.attach_native_delivery(&pair("netkit"), &mut k, &mut b, false, false).unwrap();
    assert!(!h.udp_private_lookup);
}

/// tc_delivery_hooks.go:163-186
#[test]
fn k6_close_order_and_stop() {
    let (mut k, mut b, mut h) = setup();
    h.attach(&pair("netkit"), &mut k, &mut b).unwrap();
    k.log.lock().unwrap().clear();
    h.close_hooks().unwrap();
    assert_eq!(
        k.entries(),
        ["close:netkitprimary", "close:netkitpeer", "close:netns40", "close:private_lookup", "close:nk0", "close:nk1"]
    );
    assert!(DeliveryHooks::<K, B>::is_closed(&h));
    let (mut k, mut b, mut h) = setup();
    h.attach(&pair("netkit"), &mut k, &mut b).unwrap();
    h.netkit_programs[1] = Box::new(Res {
        name: "nk1".into(),
        fd: 1,
        info: Ok(None),
        close_err: Some(KernelError::other("e")),
        log: k.log.clone(),
    });
    assert!(h.close_hooks().is_err());
    assert_eq!(h.netkit_programs.len(), 1, "the closed one is dropped, the failing one kept");
    assert!(h.delivery_hook.is_none() && h.private_lookup.is_none());
}

/// tc_delivery_hooks.go:188-210
#[test]
fn k7_delivery_hook_attached() {
    let log = Log::default();
    let info = |i, p| Some(HookLinkInfo { ifindex: i, point: p });
    assert!(!delivery_hook_attached(&mut None, 1, AttachPoint::TcxIngress).unwrap());
    let mut closed = Some(res(&log, "x", -1, info(1, AttachPoint::TcxIngress)));
    assert!(!delivery_hook_attached(&mut closed, 1, AttachPoint::TcxIngress).unwrap());
    let mut ok = Some(res(&log, "x", 3, info(1, AttachPoint::TcxIngress)));
    assert!(delivery_hook_attached(&mut ok, 1, AttachPoint::TcxIngress).unwrap());
    assert!(!delivery_hook_attached(&mut ok, 2, AttachPoint::TcxIngress).unwrap());
    assert!(!delivery_hook_attached(&mut ok, 1, AttachPoint::NetkitPrimary).unwrap());
    for e in [libc::EBADF, libc::EBADFD, libc::ENODEV, libc::ENOENT] {
        let mut gone: Option<Owned> = Some(Box::new(Res {
            name: "g".into(),
            fd: 3,
            info: Err(KernelError::errno(e)),
            close_err: None,
            log: log.clone(),
        }));
        assert!(!delivery_hook_attached(&mut gone, 1, AttachPoint::TcxIngress).unwrap());
    }
    let mut bad: Option<Owned> = Some(Box::new(Res {
        name: "b".into(),
        fd: 3,
        info: Err(KernelError::errno(libc::EPERM)),
        close_err: None,
        log,
    }));
    assert!(delivery_hook_attached(&mut bad, 1, AttachPoint::TcxIngress).is_err());
}

/// tc_delivery_hooks.go:212-257
#[test]
fn k8_hooks_healthy() {
    let (mut k, mut b, mut h) = setup();
    h.attach(&pair("netkit"), &mut k, &mut b).unwrap();
    assert!(h.hooks_healthy(&pair("netkit"), &mut k).unwrap());
    // the peer hook reported at the host would be wrong
    h.return_hook = Some(res(&k.log, "p", 1, Some(HookLinkInfo { ifindex: 20, point: AttachPoint::NetkitPeer })));
    assert!(!h.hooks_healthy(&pair("netkit"), &mut k).unwrap());
    // the private lookup link's info error is returned; without it unhealthy
    h.private_lookup_link = Some(Box::new(Res {
        name: "l".into(),
        fd: 1,
        info: Err(KernelError::errno(libc::EPERM)),
        close_err: None,
        log: k.log.clone(),
    }));
    assert!(h.hooks_healthy(&pair("netkit"), &mut k).is_err());
    h.private_lookup_link = None;
    assert!(!h.hooks_healthy(&pair("netkit"), &mut k).unwrap());
    // TCX
    let (mut k, mut b, mut h) = setup();
    h.attach(&pair("veth"), &mut k, &mut b).unwrap();
    assert!(h.hooks_healthy(&pair("veth"), &mut k).unwrap());
    h.delivery_hook = None;
    assert!(!h.hooks_healthy(&pair("veth"), &mut k).unwrap());
}

/// tc_redirect_peer_probe.go:21-36
#[test]
fn k9_select_shared_redirect() {
    // netkit: ordinary redirect only when requested
    let (mut k, mut b, mut h) = setup();
    DeliveryHooks::select_shared_redirect(&mut h, &pair("netkit"), &mut k, &mut b).unwrap();
    assert_eq!(h.shared_redirect, BackendSelection::default());
    b.candidate.0.requested = "bpf_redirect_peer".into();
    DeliveryHooks::select_shared_redirect(&mut h, &pair("netkit"), &mut k, &mut b).unwrap();
    assert_eq!(h.shared_redirect, ordinary_redirect("delivery_link"));
    assert!(k.entries().is_empty(), "no probe for netkit");
    // veth: probed
    b.candidate.1 = true;
    DeliveryHooks::select_shared_redirect(&mut h, &pair("veth"), &mut k, &mut b).unwrap();
    assert_eq!(h.shared_redirect.selected, "bpf_redirect_peer");
    assert!(DeliveryHooks::<K, B>::peer_redirect(&h));
}

/// tc_redirect_peer_probe.go:38-60
#[test]
fn k10_probe_shared_redirect() {
    let (mut k, mut b, mut h) = setup();
    h.probe_shared_redirect(&pair("veth"), &mut k, &mut b).unwrap();
    assert!(k.entries().is_empty());
    b.candidate =
        (BackendSelection { requested: "bpf_redirect_peer".into(), probed: "pass".into(), ..Default::default() }, true);
    h.probe_shared_redirect(&pair("veth"), &mut k, &mut b).unwrap();
    assert_eq!(sel(&h.shared_redirect), ("bpf_redirect_peer", "bpf_redirect_peer", "runtime_probe", ""));
    assert!(h.return_hook.is_none(), "the probe's hook is released");
    k.probe = Some(Err(TcError::kernel("TC peer probe frame was not received")));
    h.probe_shared_redirect(&pair("veth"), &mut k, &mut b).unwrap();
    assert_eq!(
        sel(&h.shared_redirect),
        ("bpf_redirect_peer", "bpf_redirect", "fallback", "redirect_peer_delivery_failed")
    );
    assert_eq!(h.shared_redirect.fallback_attempts[0].detail, "TC peer probe frame was not received");
    // not ready: no probe, plain fallback
    b.candidate.1 = false;
    k.log.lock().unwrap().clear();
    h.probe_shared_redirect(&pair("veth"), &mut k, &mut b).unwrap();
    assert!(k.entries().is_empty());
    assert_eq!(sel(&h.shared_redirect), ("bpf_redirect_peer", "bpf_redirect", "fallback", ""));
    // a release failure is worded
    b.candidate.1 = true;
    k.probe = None;
    let mut k2 = K { log: k.log.clone(), ..Default::default() };
    h.return_filter = Some(Box::new(Res {
        name: "f".into(),
        fd: 1,
        info: Ok(None),
        close_err: Some(KernelError::other("busy")),
        log: k.log.clone(),
    }));
    assert_eq!(
        h.probe_shared_redirect(&pair("veth"), &mut k2, &mut b).unwrap_err().message,
        "detach TC peer probe: busy"
    );
}

/// B6 decision (review queue A3): with registered SOCKMAP listeners `PrivateLookupReady` is true,
/// and the native netkit path goes on to `LoadPrivateLookup`, which this port does not have yet
/// (B7) and so fails with `NATIVE_NETKIT_UNAVAILABLE`. That failure is the one Go handles for a
/// native attach that fails (tc_delivery_hooks.go:38-57, :103-112): rejected
/// `netkit`/`setup`/`netkit_hook_unavailable`, the hooks closed, TCX then clsact tried on the same
/// netkit pair. The candidate is not failed and nothing private is left: no lookup, no generation,
/// no private UDP lookup. Only the rejection's detail differs from the not-ready case.
#[test]
fn b6_private_lookup_ready_without_loader_falls_back_like_not_ready() {
    let run = |ready: bool| {
        let (mut k, mut b, mut h) = setup();
        b.private_ready = ready;
        b.udp = true;
        b.private_err = Some(TcError::kernel(crate::delivery_backend_prod::NATIVE_NETKIT_UNAVAILABLE));
        k.fail.insert("tcx".into(), KernelError::errno(libc::EOPNOTSUPP));
        h.attach(&pair("netkit"), &mut k, &mut b).unwrap();
        let s = h.hook_selection.clone();
        let attempts: Vec<(String, String, String)> =
            s.fallback_attempts.iter().map(|a| (a.candidate.clone(), a.stage.clone(), a.reason.clone())).collect();
        assert_eq!(
            attempts,
            [
                ("netkit".to_owned(), "setup".to_owned(), "netkit_hook_unavailable".to_owned()),
                ("tcx".to_owned(), "attach".to_owned(), "tcx_hook_unavailable".to_owned())
            ]
        );
        assert_eq!((s.selected.as_str(), s.stage.as_str()), ("clsact", "attach"));
        assert!(h.private_lookup.is_none() && h.private_lookup_link.is_none());
        // `private_generation()` is `None` without a private lookup: no rebuild on a generation change
        assert!(!h.udp_private_lookup);
        assert!(h.netkit_programs.is_empty());
        (s.fallback_attempts[0].detail.clone(), k.entries())
    };
    let (ready_detail, ready_log) = run(true);
    assert_eq!(ready_detail, crate::delivery_backend_prod::NATIVE_NETKIT_UNAVAILABLE);
    assert!(ready_log.contains(&"load_private_lookup:21/7".to_owned()));
    assert!(!ready_log.iter().any(|e| e.starts_with("load_netkit") || e.starts_with("netns")));
    let (not_ready_detail, not_ready_log) = run(false);
    assert_eq!(not_ready_detail, "native netkit requires registered SOCKMAP listeners");
    assert!(!not_ready_log.iter().any(|e| e.starts_with("load_private_lookup")));
    // past the native attempt both runs take the same steps
    let tail =
        |log: &[String]| log.iter().filter(|e| !e.starts_with("load_private_lookup")).cloned().collect::<Vec<_>>();
    assert_eq!(tail(&ready_log), tail(&not_ready_log));
}

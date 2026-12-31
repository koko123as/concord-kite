//! I1-I8: the isolated delivery link's health and repair over the real kernel (Q6, review §148
//! follow-up: the clsact hook paths of `healthyIsolated` / `repairIsolated` / `repairIsolatedPair`
//! that the fake-kernel tests in `delivery_tests.rs` cannot reach). `#[ignore]`d privileged tests,
//! each in a throwaway network namespace, run by the core-ebpf-privileged-tc job:
//! `KITE_EBPF_PRIV=1 cargo test -p core-ebpf-tc dataplane_prod -- --ignored --test-threads=1`
//! (root). The backend's programs are the `r0 = 0; exit` stand-ins of
//! [`super::privileged_paths`], so the native netkit hooks (which need the real objects and the
//! private lookup) are not selected: a netkit pair falls back to clsact (tc_delivery_hooks.go
//! attach: netkit → tcx → clsact; TCX is not ported, hp1) and both pair kinds run the clsact paths.
//!
//! | # | behaviour | upstream (sing-ebpf @57b271b runtime/) |
//! |---|-----------|----------|
//! | I1 | a fresh candidate is healthy; a repair of a healthy link changes nothing and asks for no replacement | tc_isolated_delivery.go:382-422, 424-445 |
//! | I2 | the return filter gone from the host end: unhealthy; the repair attaches it again (changed, no replacement); healthy | :397-398, :482-491 |
//! | I3 | the delivery filter gone from the private end (inside the namespace): unhealthy; the repair attaches it again inside the namespace; healthy | :409-410, :492-503 |
//! | I4 | the host end set down: unhealthy; the repair sets it up (changed); healthy | :387-389, :467-472 |
//! | I5 | (veth) the private end's MAC changed: unhealthy; the repair moves the delivery target to the new MAC (changed); healthy | :393-395, :455-466 |
//! | I6 | the private end gone: unhealthy; the repair changes nothing and asks for a replacement | :353-380, :425-428 |

use super::*;
use crate::delivery::{
    create_isolated_tc_delivery_candidate, tc_delivery_mac_address, DeliveryHandles, PairKind, TcDeliveryLink,
};
use crate::delivery_handles_prod::{ProdDeliveryHandles, SharedTcBackend};
use crate::delivery_hook_prod::tests::{isolated, privileged};
use crate::delivery_hooks::IsolatedHooks;
use crate::delivery_prod::ProdDeliveryKernel;

type Link = TcDeliveryLink<IsolatedHooks>;

fn sh(args: &[&str]) {
    let out = std::process::Command::new(args[0]).args(&args[1..]).output().unwrap();
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

/// `sh` inside the delivery namespace (the child inherits the entered namespace).
fn sh_in(n: &Arc<TcNamespace>, args: &[&str]) {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    n.with(move || {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        sh(&refs);
        Ok(())
    })
    .unwrap();
}

fn ingress_filters(n: Option<&Arc<TcNamespace>>, dev: &str) -> String {
    let dev = dev.to_string();
    let run = move || {
        let out = std::process::Command::new("tc").args(["filter", "show", "dev", &dev, "ingress"]).output().unwrap();
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    };
    match n {
        Some(n) => n.with(run).unwrap(),
        None => run().unwrap(),
    }
}

fn netkit_configured() -> bool {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    std::fs::read_to_string(format!("/boot/config-{}", release.trim()))
        .map(|c| c.lines().any(|l| l == "CONFIG_NETKIT=y"))
        .unwrap_or(false)
}

struct Fixture {
    n: Arc<TcNamespace>,
    kernel: ProdDeliveryKernel,
    backend: SharedTcBackend,
    link: Link,
    _fds: Vec<std::os::fd::OwnedFd>,
}

impl Fixture {
    fn healthy(&mut self) -> bool {
        self.link.healthy_isolated::<ProdDeliveryKernel, SharedTcBackend>(&mut self.kernel).unwrap()
    }
    fn repair(&mut self) -> (bool, bool) {
        let (changed, replace, r) = self.link.repair_isolated(&mut self.kernel, &mut self.backend);
        r.unwrap_or_else(|e| panic!("repair: {}", e.message));
        (changed, replace)
    }
    fn redirect(&self) -> String {
        self.link.pair.redirect_name.clone()
    }
    fn delivery(&self) -> String {
        self.link.pair.delivery_name.clone()
    }
    fn close(mut self) {
        self.link.close::<ProdDeliveryKernel, SharedTcBackend>(&mut self.kernel).unwrap();
        assert!(self.link.is_closed::<ProdDeliveryKernel, SharedTcBackend>());
        self.n.close().unwrap();
    }
}

/// A delivery candidate of `kind` over the stand-in backend; `None` when the kernel cannot make
/// it (no clsact / cls_bpf, or no netkit where `CONFIG_NETKIT` is unset).
fn candidate(kind: PairKind) -> Option<Fixture> {
    let (b, fds) = super::privileged_paths::setup()?;
    let n = Arc::new(TcNamespace::new().unwrap());
    let mut handles = ProdDeliveryHandles {
        namespace: Some(n.clone()),
        backend: b,
        enable_ipv6: false,
        reply_mtu: 1500,
        priority: DEFAULT_TC_PRIORITY,
    };
    let config = handles.candidate_config();
    let (mut kernel, mut backend) = handles.handles().unwrap();
    let (link, r) = create_isolated_tc_delivery_candidate(&mut kernel, &mut backend, config, kind, || {
        IsolatedHooks::new(DEFAULT_TC_PRIORITY)
    });
    if let Err(e) = r {
        if let Some(mut l) = link {
            let _ = l.close::<ProdDeliveryKernel, SharedTcBackend>(&mut kernel);
        }
        let required = std::env::var("KITE_TC_REQUIRE_FEATURES").as_deref() == Ok("1");
        if kind == PairKind::Netkit && !(required && netkit_configured()) {
            eprintln!("skipped: no netkit candidate ({})", e.message);
            return None;
        }
        panic!("{kind:?} candidate: {}", e.message);
    }
    let link = link.expect("a candidate without error returns its link");
    eprintln!(
        "{kind:?} candidate: redirect {} ({}), hooks {:?}",
        link.pair.redirect_name,
        link.pair.redirect.as_ref().map_or("", |l| l.kind.as_str()),
        link.hooks.hook_selection
    );
    Some(Fixture { n, kernel, backend, link, _fds: fds })
}

/// I1-I5 on one candidate (clsact hooks).
fn clsact_paths(kind: PairKind) {
    let Some(mut f) = candidate(kind) else { return };
    assert_eq!(f.link.hooks.hook_selection.selected, "clsact", "stand-in programs select clsact");
    let (redirect, delivery) = (f.redirect(), f.delivery());
    // I1
    assert!(f.healthy(), "I1: a fresh candidate is healthy");
    assert_eq!(f.repair(), (false, false), "I1: nothing to repair");
    assert!(f.healthy());
    // I2: the return filter on the host end
    assert!(ingress_filters(None, &redirect).contains("sb_tc_return"), "{}", ingress_filters(None, &redirect));
    sh(&["tc", "filter", "del", "dev", &redirect, "ingress"]);
    assert!(!ingress_filters(None, &redirect).contains("sb_tc_return"));
    assert!(!f.healthy(), "I2: no return filter");
    assert_eq!(f.repair(), (true, false), "I2: the return filter is attached again");
    assert!(ingress_filters(None, &redirect).contains("sb_tc_return"), "{}", ingress_filters(None, &redirect));
    assert!(f.healthy(), "I2: healthy after the repair");
    // I3: the delivery filter on the private end, inside the namespace
    let n = f.n.clone();
    assert!(ingress_filters(Some(&n), &delivery).contains("sb_tc_deliver"), "{}", ingress_filters(Some(&n), &delivery));
    sh_in(&n, &["tc", "filter", "del", "dev", &delivery, "ingress"]);
    assert!(!ingress_filters(Some(&n), &delivery).contains("sb_tc_deliver"));
    assert!(!f.healthy(), "I3: no delivery filter");
    assert_eq!(f.repair(), (true, false), "I3: the delivery filter is attached again");
    assert!(ingress_filters(Some(&n), &delivery).contains("sb_tc_deliver"), "{}", ingress_filters(Some(&n), &delivery));
    assert!(f.healthy(), "I3: healthy after the repair");
    // I4: the host end down
    sh(&["ip", "link", "set", &redirect, "down"]);
    assert!(!f.healthy(), "I4: host end down");
    assert_eq!(f.repair(), (true, false), "I4: the host end is set up");
    assert!(f.healthy(), "I4: healthy after the repair");
    // I5 (veth): a new MAC on the private end
    if kind == PairKind::Veth {
        let old = f.link.delivery_mac;
        let new = [0x02, 0, 0, 0, 0x5a, if old[5] == 0x99 { 0x98 } else { 0x99 }];
        let text = new.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":");
        sh_in(&n, &["ip", "link", "set", "dev", &delivery, "address", &text]);
        assert!(!f.healthy(), "I5: the private end's MAC moved");
        assert_eq!(f.repair(), (true, false), "I5: the delivery target follows the MAC");
        assert_eq!(f.link.delivery_mac, new);
        assert_eq!(f.link.pair.delivery.as_ref().and_then(tc_delivery_mac_address), Some(new));
        assert!(f.healthy(), "I5: healthy after the repair");
    }
    assert_eq!(f.repair(), (false, false), "nothing left to repair");
    f.close();
}

/// I6: the private end deleted (a veth / netkit pair goes with it).
fn peer_gone(kind: PairKind) {
    let Some(mut f) = candidate(kind) else { return };
    assert!(f.healthy());
    let delivery = f.delivery();
    sh_in(&f.n.clone(), &["ip", "link", "del", "dev", &delivery]);
    assert!(!f.healthy(), "I6: the pair is gone");
    assert_eq!(f.repair(), (false, true), "I6: a replacement is asked for");
    // the reconcile closes the old link before it makes the replacement (tc_reconcile.go); the
    // pair is gone already, so only report what the close said
    let r = f.link.close::<ProdDeliveryKernel, SharedTcBackend>(&mut f.kernel);
    eprintln!("I6: close of the dead link: {:?}", r.as_ref().map_err(|e| &e.message));
    f.n.close().unwrap();
}

#[test]
#[ignore]
fn i1_i5_clsact_paths_on_veth() {
    if !privileged() {
        return;
    }
    isolated(|| clsact_paths(PairKind::Veth));
}

#[test]
#[ignore]
fn i1_i4_clsact_paths_on_netkit() {
    if !privileged() {
        return;
    }
    isolated(|| clsact_paths(PairKind::Netkit));
}

#[test]
#[ignore]
fn i6_peer_gone_asks_for_a_replacement() {
    if !privileged() {
        return;
    }
    // one candidate per namespace: the stand-in setup makes its own veth pair
    isolated(|| peer_gone(PairKind::Veth));
    isolated(|| peer_gone(PairKind::Netkit));
}

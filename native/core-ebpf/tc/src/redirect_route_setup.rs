//! The listener's redirect routes (B5, fourth part): sing-box `setupLocalRoutes` creates the
//! `LocalRouteSet` of the selected prefixes once the cgroup data plane is up (lifecycle_start.go:
//! 113-117, which runs it only with a local cgroup or a shared packet-rewrite data plane), and
//! `removeLocalRoutes` closes it among the dependencies once every hook has detached.
//!
//! sing-box @e04d310 `protocol/ebpf/redirect_route.go::{setupLocalRoutes (39-53), removeLocalRoutes
//! (55-64)}`, `ipv6.go::{cgroupIPv6Enabled (5-7), sharedRewriteIPv6Enabled (13-15)}`,
//! `lifecycle_close.go:58-84` (routes closed before the process tracker, after the TC namespace and
//! the cgroup backend).
//!
//! Behaviour list (one test each, below):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | SL1 | the IPv6 prefix is set up only with a local cgroup data plane and local IPv6, or a shared packet rewrite and shared IPv6, and a selected IPv6 prefix; the IPv4 prefix whenever one was selected | ipv6.go:5-15, redirect_route.go:39-46 |
//! | SL2 | a failed `NewLocalRouteSet` is returned as it is and registers nothing | redirect_route.go:47-50 |
//! | SL3 | the set is registered as a dependency ahead of the process tracker (and after anything else already registered), so the close joins its error before the tracker's | lifecycle_close.go:58-84 |
//! | SL4 | close: `Close`, then the set is released when `IsClosed` (the close's error still reported) and kept for the next close otherwise | redirect_route.go:55-64 |
//!
//! Not done here (推断): sing-box at e04d310 never calls `ReconcileInterfaceRoutes` (only its tests
//! do), so the set is not reconciled on start or on interface events; the call stays available on
//! [`LocalRouteSet::reconcile_interface_routes`].

use core_ebpf_config::Prefix;
use core_ebpf_runtime_core::lifecycle::{Resource, Resources};

use crate::redirect_route::local_route_prefixes;
use crate::redirect_route_set::{LocalRouteSet, RouteSetOps};

/// The resource name of the listener's redirect routes.
pub const LOCAL_ROUTES: &str = "eBPF redirect routes";
/// The name both process tracker resources carry (ext executor `TrackerResource`,
/// `TrackerSlotResource`).
pub const PROCESS_TRACKER: &str = "eBPF process tracker";

/// The data planes and selected prefixes `setupLocalRoutes` reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LocalRoutesPlan {
    pub local_cgroup: bool,
    pub local_ipv6: bool,
    pub shared_rewrite: bool,
    pub shared_ipv6: bool,
    pub redirect_ipv4: Option<Prefix>,
    pub redirect_ipv6: Option<Prefix>,
}

impl LocalRoutesPlan {
    /// SL1: ipv6.go:5-7 `cgroupIPv6Enabled`.
    pub fn cgroup_ipv6_enabled(&self) -> bool {
        self.local_cgroup && self.local_ipv6 && self.redirect_ipv6.is_some()
    }

    /// SL1: ipv6.go:13-15 `sharedRewriteIPv6Enabled`.
    pub fn shared_rewrite_ipv6_enabled(&self) -> bool {
        self.shared_rewrite && self.shared_ipv6 && self.redirect_ipv6.is_some()
    }

    /// SL1: redirect_route.go:40-46.
    pub fn prefixes(&self) -> Vec<Prefix> {
        local_route_prefixes(
            self.redirect_ipv4,
            self.redirect_ipv6,
            self.cgroup_ipv6_enabled(),
            self.shared_rewrite_ipv6_enabled(),
        )
    }
}

/// `i.localRoutes` with the kernel effects it closes through.
pub struct LocalRoutes<O: RouteSetOps> {
    ops: O,
    set: LocalRouteSet<O::Slot>,
}

impl<O: RouteSetOps> LocalRoutes<O> {
    pub fn set(&self) -> &LocalRouteSet<O::Slot> {
        &self.set
    }
}

impl<O> Resource for LocalRoutes<O>
where
    O: RouteSetOps + Send,
    O::Slot: Send,
{
    fn name(&self) -> &str {
        LOCAL_ROUTES
    }

    /// SL4: redirect_route.go:55-64 `removeLocalRoutes`. A set that closed with an error stays
    /// registered either way; closing a closed set again is a no-op (RS11), so the retry clears it.
    fn close(&mut self) -> Result<(), String> {
        let result = self.set.close(&mut self.ops).map_err(|e| e.to_string());
        if self.set.is_closed() {
            return result;
        }
        result.and(Err("eBPF redirect routes remained open after close".into()))
    }
}

/// SL2 / SL3: redirect_route.go:39-53 `setupLocalRoutes`.
pub fn setup_local_routes<O>(mut ops: O, plan: &LocalRoutesPlan, resources: &mut Resources) -> Result<(), String>
where
    O: RouteSetOps + Send + 'static,
    O::Slot: Send + 'static,
{
    let set = LocalRouteSet::new(&mut ops, &plan.prefixes()).map_err(|e| e.to_string())?;
    let at =
        resources.dependencies.iter().position(|r| r.name() == PROCESS_TRACKER).unwrap_or(resources.dependencies.len());
    resources.dependencies.insert(at, Box::new(LocalRoutes { ops, set }));
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::redirect_route::RouteView;
    use crate::redirect_route_set::{AddressEntry, NlError};

    #[derive(Clone, Default)]
    struct Fake {
        log: Arc<Mutex<Vec<String>>>,
        lock_fail: bool,
        del_fail: Arc<Mutex<bool>>,
        routes: Arc<Mutex<Vec<RouteView>>>,
    }

    impl Fake {
        fn push(&self, s: String) {
            self.log.lock().unwrap().push(s);
        }
    }

    impl RouteSetOps for Fake {
        type Slot = Prefix;
        type Guard = ();
        fn loopback_index(&mut self) -> Result<i32, String> {
            Ok(1)
        }
        fn lock(&mut self) -> Result<(), String> {
            if self.lock_fail {
                return Err("timeout acquiring redirect-routes".into());
            }
            Ok(())
        }
        fn addresses(&mut self, _family: u8) -> Result<Vec<AddressEntry>, String> {
            Ok(Vec::new())
        }
        fn routes(&mut self, f: u8, t: Option<u32>, p: Option<u8>) -> Result<Vec<RouteView>, String> {
            let routes = self.routes.lock().unwrap();
            Ok(routes
                .iter()
                .filter(|r| r.family == f && t.is_none_or(|t| r.table == t) && p.is_none_or(|p| r.protocol == p))
                .copied()
                .collect())
        }
        fn route_add(&mut self, route: &RouteView) -> Result<(), NlError> {
            self.push(format!("add {:?}", route.dst));
            self.routes.lock().unwrap().push(*route);
            Ok(())
        }
        fn route_del(&mut self, route: &RouteView) -> Result<(), NlError> {
            if *self.del_fail.lock().unwrap() {
                return Err(NlError::new(Some(libc::EBUSY), "device or resource busy"));
            }
            self.push(format!("del {:?}", route.dst));
            self.routes.lock().unwrap().retain(|r| r != route);
            Ok(())
        }
        fn acquire_user(&mut self, prefix: &Prefix) -> Result<Prefix, String> {
            self.push(format!("user {prefix}"));
            Ok(*prefix)
        }
        fn has_other_users(&mut self, _prefix: &Prefix) -> Result<bool, String> {
            Ok(false)
        }
        fn release_users(&mut self, users: Vec<Prefix>) -> Result<(), String> {
            self.push(format!("release {}", users.len()));
            Ok(())
        }
    }

    struct Named(&'static str);
    impl Resource for Named {
        fn name(&self) -> &str {
            self.0
        }
        fn close(&mut self) -> Result<(), String> {
            Ok(())
        }
    }

    fn v4() -> Prefix {
        Prefix::must("127.64.0.0/10")
    }
    fn v6() -> Prefix {
        Prefix::must("fd00:5eb::/64")
    }

    /// SL1 — ipv6.go:5-15, redirect_route.go:39-46
    #[test]
    fn sl1_prefixes_follow_the_ipv6_gates() {
        let base = LocalRoutesPlan { redirect_ipv4: Some(v4()), redirect_ipv6: Some(v6()), ..Default::default() };
        assert_eq!(base.prefixes(), vec![v4()], "no data plane wants IPv6");
        let cgroup = LocalRoutesPlan { local_cgroup: true, local_ipv6: true, ..base };
        assert!(cgroup.cgroup_ipv6_enabled());
        assert_eq!(cgroup.prefixes(), vec![v4(), v6()]);
        assert_eq!(LocalRoutesPlan { local_ipv6: false, ..cgroup }.prefixes(), vec![v4()]);
        let shared = LocalRoutesPlan { shared_rewrite: true, shared_ipv6: true, ..base };
        assert!(shared.shared_rewrite_ipv6_enabled() && !shared.cgroup_ipv6_enabled());
        assert_eq!(shared.prefixes(), vec![v4(), v6()]);
        let no_v6 = LocalRoutesPlan { redirect_ipv6: None, ..shared };
        assert!(!no_v6.shared_rewrite_ipv6_enabled());
        assert_eq!(no_v6.prefixes(), vec![v4()]);
        assert!(LocalRoutesPlan::default().prefixes().is_empty(), "nothing selected");
    }

    /// SL2 — redirect_route.go:47-50
    #[test]
    fn sl2_failure_registers_nothing() {
        let fake = Fake { lock_fail: true, ..Default::default() };
        let mut resources = Resources::default();
        let plan = LocalRoutesPlan { redirect_ipv4: Some(v4()), ..Default::default() };
        let e = setup_local_routes(fake, &plan, &mut resources).unwrap_err();
        assert_eq!(e, "timeout acquiring redirect-routes");
        assert!(resources.dependencies.is_empty());
    }

    /// SL3 — lifecycle_close.go:58-84
    #[test]
    fn sl3_registered_before_the_process_tracker() {
        let fake = Fake::default();
        let mut resources = Resources::default();
        resources.dependencies.push(Box::new(Named("eBPF TC namespace")));
        resources.dependencies.push(Box::new(Named(PROCESS_TRACKER)));
        let plan = LocalRoutesPlan { local_cgroup: true, redirect_ipv4: Some(v6()), ..Default::default() };
        setup_local_routes(fake.clone(), &plan, &mut resources).unwrap();
        let names: Vec<&str> = resources.dependencies.iter().map(|r| r.name()).collect();
        assert_eq!(names, vec!["eBPF TC namespace", LOCAL_ROUTES, PROCESS_TRACKER]);
        let mut alone = Resources::default();
        setup_local_routes(fake.clone(), &plan, &mut alone).unwrap();
        assert_eq!(alone.dependencies.len(), 1);
        assert!(fake.log.lock().unwrap().iter().any(|l| l.starts_with("add")), "the IPv6 loopback route is added");
    }

    /// SL4 — redirect_route.go:55-64
    #[test]
    fn sl4_close_keeps_an_open_set() {
        let fake = Fake::default();
        let mut resources = Resources::default();
        let plan = LocalRoutesPlan { redirect_ipv4: Some(v6()), ..Default::default() };
        setup_local_routes(fake.clone(), &plan, &mut resources).unwrap();
        *fake.del_fail.lock().unwrap() = true;
        let e = resources.close().unwrap_err();
        assert!(e.to_string().starts_with("eBPF redirect routes: "), "{e}");
        assert_eq!(resources.dependencies.len(), 1, "kept for the next close");
        *fake.del_fail.lock().unwrap() = false;
        resources.close().unwrap();
        assert!(resources.dependencies.is_empty());
        assert_eq!(fake.log.lock().unwrap().last().unwrap(), "release 1");
    }
}

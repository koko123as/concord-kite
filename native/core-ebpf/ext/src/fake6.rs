//! kite `local.fake6` on a running listener (docs/ebpf-config.md §5): the listener owns the
//! [`core_ebpf_tc::fake6_runtime::Fake6`] runtime as a hook resource (built once the inbound
//! started, removed first on close) and re-plans its routes on each coordinated network change
//! (`EngineHooks::subscribe_network_change`, the same callback the TC interface monitor uses).
//!
//! No upstream counterpart (NetProxy dfa0788 has no fake6; Q6). With `local.data-plane=cgroup` the
//! connect()/sendmsg() hooks already rewrite an IPv6 destination, so the dummy link and its routes
//! are all fake6 needs (Q8). With `socket_assign` Q8 also needs the local egress program on
//! concord6, which is not ported yet: fake6 is then not applied (a warning), because a fake IPv6
//! route without that program would send apps' IPv6 into the dummy, where it is dropped.

use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex};

use concord_common::ext::{ListenerDeps, Subscription};
use core_ebpf_config::config::DataPlaneKind;
use core_ebpf_runtime_core::lifecycle::Resource;
use core_ebpf_tc::fake6_runtime::{Fake6, SysFake6Kernel};

/// What a started listener does with `local.fake6`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fake6Plan {
    /// no `local.fake6`
    Off,
    /// the dummy link and its routes (cgroup data plane)
    Apply(Ipv6Addr),
    /// socket_assign: the egress program on concord6 (Q8) is not ported; not applied
    NotWithSocketAssign(Ipv6Addr),
}

/// The plan for a listener's `local.fake6` and local data plane.
pub fn fake6_plan(fake6: Option<Ipv6Addr>, local: DataPlaneKind) -> Fake6Plan {
    match (fake6, local) {
        (None, _) => Fake6Plan::Off,
        (Some(a), DataPlaneKind::Cgroup) => Fake6Plan::Apply(a),
        (Some(a), DataPlaneKind::SocketAssign) => Fake6Plan::NotWithSocketAssign(a),
        (Some(_), _) => Fake6Plan::Off,
    }
}

/// The warning for [`Fake6Plan::NotWithSocketAssign`].
pub fn socket_assign_warning(addr: Ipv6Addr) -> String {
    format!(
        "local.fake6 {addr} is not applied with local.data-plane=socket_assign: the local egress program \
         on concord6 is not available yet; use local.data-plane=cgroup for fake IPv6"
    )
}

/// The listener's fake6 as a hook resource.
pub struct Fake6Resource {
    state: Arc<Mutex<Fake6>>,
    subscription: Option<Subscription>,
}

impl Fake6Resource {
    /// Builds concord6, its address and routes, then follows network changes.
    pub fn start(addr: Ipv6Addr, deps: &ListenerDeps) -> Result<Self, String> {
        let mut fake6 = Fake6::new(addr);
        if let Err(e) = fake6.start(&mut SysFake6Kernel) {
            // what was built before the failure goes again
            if let Err(close) = fake6.close(&mut SysFake6Kernel) {
                return Err(format!("({e} | {close})"));
            }
            return Err(e);
        }
        let state = Arc::new(Mutex::new(fake6));
        let on_change = state.clone();
        let subscription = deps.engine.subscribe_network_change(Box::new(move || {
            let mut fake6 = on_change.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(e) = fake6.reconcile(&mut SysFake6Kernel) {
                tracing::warn!("{e}");
            }
        }));
        Ok(Fake6Resource { state, subscription: Some(subscription) })
    }
}

impl Resource for Fake6Resource {
    fn name(&self) -> &str {
        "fake6"
    }

    fn close(&mut self) -> Result<(), String> {
        drop(self.subscription.take());
        self.state.lock().unwrap_or_else(|e| e.into_inner()).close(&mut SysFake6Kernel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_by_data_plane() {
        let a: Ipv6Addr = "fd00:c0c0::1".parse().unwrap();
        assert_eq!(fake6_plan(None, DataPlaneKind::Cgroup), Fake6Plan::Off);
        assert_eq!(fake6_plan(Some(a), DataPlaneKind::Cgroup), Fake6Plan::Apply(a));
        assert_eq!(fake6_plan(Some(a), DataPlaneKind::SocketAssign), Fake6Plan::NotWithSocketAssign(a));
        assert!(socket_assign_warning(a).starts_with("local.fake6 fd00:c0c0::1 is not applied"));
    }
}

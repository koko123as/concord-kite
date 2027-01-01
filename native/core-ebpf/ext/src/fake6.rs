//! kite `local.fake6` on a running listener (docs/ebpf-config.md §5): the listener owns the
//! [`core_ebpf_tc::fake6_runtime::Fake6`] runtime as a hook resource (built once the inbound
//! started, removed first on close) and re-plans its routes on each coordinated network change
//! (`EngineHooks::subscribe_network_change`, the same callback the TC interface monitor uses).
//!
//! No upstream counterpart (NetProxy dfa0788 has no fake6; Q6). With `local.data-plane=cgroup` the
//! connect()/sendmsg() hooks already rewrite an IPv6 destination, so the dummy link and its routes
//! are all fake6 needs (Q8). With `socket_assign` Q8 puts the same local egress program (the TC
//! data plane's `LocalEgressProgramFD(Ethernet)`, and its ICMP echo-reply filter when enabled) on
//! concord6 as a clsact egress filter, so apps' IPv6 routed into the dummy is taken over like on
//! the uplink; without it the packets would just be dropped by the dummy. The filter goes with the
//! resource (before the link), and is put back when a network change finds concord6 re-created.
//! Not done: the diagnostics' own `fake6` attachment role (docs §5) is not reported yet.

use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex};

use concord_common::ext::{ListenerDeps, Subscription};
use core_ebpf_config::config::DataPlaneKind;
use core_ebpf_runtime_core::lifecycle::Resource;
use core_ebpf_tc::attach::{
    close_filters, update_interface_attachment, InterfaceAttachment, InterfaceRole, LinkFraming, ProgramFds, TcLinkOps,
};
use core_ebpf_tc::backend::TcBackend;
use core_ebpf_tc::dataplane_ops_prod::BackendPrograms;
use core_ebpf_tc::fake6_runtime::{Fake6, SysFake6Kernel, FAKE6_IFNAME};
use core_ebpf_tc::netlink::{AttachedFilter, NetlinkTcOps};
use core_ebpf_tc::TcError;

/// What a started listener does with `local.fake6`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fake6Plan {
    /// no `local.fake6`
    Off,
    /// the dummy link and its routes (cgroup data plane)
    Apply(Ipv6Addr),
    /// socket_assign: the dummy link, its routes and the local egress program on concord6 (Q8)
    ApplyWithEgress(Ipv6Addr),
}

/// The plan for a listener's `local.fake6` and local data plane.
pub fn fake6_plan(fake6: Option<Ipv6Addr>, local: DataPlaneKind) -> Fake6Plan {
    match (fake6, local) {
        (None, _) => Fake6Plan::Off,
        (Some(a), DataPlaneKind::Cgroup) => Fake6Plan::Apply(a),
        (Some(a), DataPlaneKind::SocketAssign) => Fake6Plan::ApplyWithEgress(a),
        (Some(_), _) => Fake6Plan::Off,
    }
}

/// The filter slot of concord6's attachment: concord6 is this listener's own link (no interface
/// lock is shared with another instance), so the first slot of the cleanup table.
pub const FAKE6_SLOT: usize = 0;

/// Q8: the local role's clsact filters on concord6 (Ethernet framing: a dummy is ARPHRD_ETHER).
/// `update_interface_attachment` rolls its own filters back when a step fails.
pub fn attach_fake6_egress<O: TcLinkOps + ?Sized, P: ProgramFds + ?Sized>(
    ops: &mut O,
    programs: &P,
    priority: u16,
) -> Result<InterfaceAttachment<O::Filter>, TcError> {
    let context = format!("local.fake6: attach TC eBPF interface {FAKE6_IFNAME}");
    let index = ops.link_index(FAKE6_IFNAME).map_err(|e| e.cause(context.clone()))?;
    let mut attachment = InterfaceAttachment::new(FAKE6_IFNAME, index, FAKE6_SLOT, LinkFraming::Ethernet);
    let role = InterfaceRole { local: true, shared: false };
    update_interface_attachment(ops, &mut attachment, role, programs, false, priority).map_err(|e| e.cause(context))?;
    Ok(attachment)
}

/// After a network change: the attachment again when concord6 has another index now (the old
/// link and its filters are gone), else nothing. A missing concord6 is an error (the fake6
/// reconcile has just ensured it).
pub fn refresh_fake6_egress<O: TcLinkOps + ?Sized, P: ProgramFds + ?Sized>(
    ops: &mut O,
    attachment: &mut Option<InterfaceAttachment<O::Filter>>,
    programs: &P,
    priority: u16,
) -> Result<bool, TcError> {
    let index = ops.link_index(FAKE6_IFNAME).map_err(|e| e.cause(format!("local.fake6: find {FAKE6_IFNAME}")))?;
    if attachment.as_ref().is_some_and(|a| a.interface_index == index) {
        return Ok(false);
    }
    *attachment = Some(attach_fake6_egress(ops, programs, priority)?);
    Ok(true)
}

/// The TC data plane's backend and priority the concord6 egress filter is attached with.
#[derive(Clone)]
pub struct Fake6Egress {
    pub backend: Arc<TcBackend>,
    pub priority: u16,
}

impl Fake6Egress {
    fn programs(&self) -> BackendPrograms<'_> {
        BackendPrograms { backend: &self.backend, framing: LinkFraming::Ethernet }
    }
}

struct Fake6State {
    fake6: Fake6,
    egress: Option<(Fake6Egress, Option<InterfaceAttachment<AttachedFilter>>)>,
}

impl Fake6State {
    /// the egress filters first (they live on the link), then the link and its routes
    fn close(&mut self) -> Result<(), String> {
        if let Some((_, Some(a))) = self.egress.as_mut() {
            close_filters(&mut NetlinkTcOps, a).map_err(|e| e.message)?;
        }
        if let Some((_, a)) = self.egress.as_mut() {
            *a = None;
        }
        self.fake6.close(&mut SysFake6Kernel)
    }
}

/// The listener's fake6 as a hook resource.
pub struct Fake6Resource {
    state: Arc<Mutex<Fake6State>>,
    subscription: Option<Subscription>,
}

impl Fake6Resource {
    /// Builds concord6, its address and routes (and with `egress` its local egress filter), then
    /// follows network changes.
    pub fn start(addr: Ipv6Addr, egress: Option<Fake6Egress>, deps: &ListenerDeps) -> Result<Self, String> {
        let mut state = Fake6State { fake6: Fake6::new(addr), egress: None };
        let built = state.fake6.start(&mut SysFake6Kernel).and_then(|()| match egress {
            None => Ok(()),
            Some(egress) => {
                let a = attach_fake6_egress(&mut NetlinkTcOps, &egress.programs(), egress.priority)
                    .map_err(|e| e.message)?;
                state.egress = Some((egress, Some(a)));
                Ok(())
            }
        });
        if let Err(e) = built {
            // what was built before the failure goes again
            if let Err(close) = state.close() {
                return Err(format!("({e} | {close})"));
            }
            return Err(e);
        }
        let state = Arc::new(Mutex::new(state));
        let on_change = state.clone();
        let subscription = deps.engine.subscribe_network_change(Box::new(move || {
            let mut state = on_change.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(e) = state.fake6.reconcile(&mut SysFake6Kernel) {
                tracing::warn!("{e}");
            }
            if let Some((egress, attachment)) = state.egress.as_mut() {
                let programs = egress.programs();
                if let Err(e) = refresh_fake6_egress(&mut NetlinkTcOps, attachment, &programs, egress.priority) {
                    tracing::warn!("{}", e.message);
                }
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
        self.state.lock().unwrap_or_else(|e| e.into_inner()).close()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ebpf_config::tc_cleanup::{tc_slot_filter, TcFilterRole};
    use core_ebpf_tc::attach::{FilterSpec, RolePrograms};

    /// kite Q8 (docs/ebpf-config.md §5; no upstream counterpart, NetProxy dfa0788 has no fake6)
    #[test]
    fn plan_by_data_plane() {
        let a: Ipv6Addr = "fd00:c0c0::1".parse().unwrap();
        assert_eq!(fake6_plan(None, DataPlaneKind::Cgroup), Fake6Plan::Off);
        assert_eq!(fake6_plan(None, DataPlaneKind::SocketAssign), Fake6Plan::Off);
        assert_eq!(fake6_plan(Some(a), DataPlaneKind::Cgroup), Fake6Plan::Apply(a));
        assert_eq!(fake6_plan(Some(a), DataPlaneKind::SocketAssign), Fake6Plan::ApplyWithEgress(a));
    }

    #[derive(Default)]
    struct Ops {
        index: i32,
        fail_attach: Option<String>,
        log: Vec<String>,
    }

    impl TcLinkOps for Ops {
        type Filter = FilterSpec;
        fn link_index(&mut self, name: &str) -> Result<i32, TcError> {
            self.log.push(format!("index {name}"));
            if self.index == 0 {
                return Err(TcError::kernel("Link not found"));
            }
            Ok(self.index)
        }
        fn ensure_clsact(&mut self, ifindex: i32) -> Result<(), TcError> {
            self.log.push(format!("clsact {ifindex}"));
            Ok(())
        }
        fn attach_filter(&mut self, ifindex: i32, spec: &FilterSpec) -> Result<FilterSpec, TcError> {
            if self.fail_attach.as_deref() == Some(spec.name.as_str()) {
                return Err(TcError::kernel("EPERM"));
            }
            self.log.push(format!("attach {ifindex} {} fd={} prio={}", spec.name, spec.program_fd, spec.priority));
            Ok(spec.clone())
        }
        fn detach_filter(&mut self, f: &FilterSpec) -> Result<(), TcError> {
            self.log.push(format!("detach {}", f.name));
            Ok(())
        }
    }

    const PROGS: RolePrograms =
        RolePrograms { local_egress: 10, local_icmp: None, shared_ingress: 12, shared_icmp: None };

    /// Q8: the local egress filter (and only the local role) on concord6, clsact, slot 0 of the
    /// cleanup table, with the listener's tc-priority.
    #[test]
    fn egress_on_concord6_is_the_local_role() {
        let mut ops = Ops { index: 9, ..Default::default() };
        let a = attach_fake6_egress(&mut ops, &PROGS, 3).unwrap();
        let local = tc_slot_filter(FAKE6_SLOT, 0, TcFilterRole::Local);
        assert_eq!(
            ops.log,
            [
                "index concord6".to_string(),
                "index concord6".to_string(),
                "clsact 9".to_string(),
                format!("attach 9 {} fd=10 prio=3", local.name),
            ]
        );
        assert_eq!((a.interface_name.as_str(), a.interface_index, a.framing), (FAKE6_IFNAME, 9, LinkFraming::Ethernet));
        assert!(a.local.is_some() && a.shared.is_none() && a.local_icmp.is_none());
        assert_eq!(a.role, InterfaceRole { local: true, shared: false });
        // with ICMP echo reply on, its local filter too
        let mut ops = Ops { index: 9, ..Default::default() };
        let a = attach_fake6_egress(&mut ops, &RolePrograms { local_icmp: Some(11), ..PROGS }, 1).unwrap();
        assert!(a.local.is_some() && a.local_icmp.is_some());
    }

    /// A failure names concord6 under local.fake6; filters already added are detached again.
    #[test]
    fn egress_failure_rolls_back_and_names_concord6() {
        let mut ops = Ops { index: 0, ..Default::default() };
        let e = attach_fake6_egress(&mut ops, &PROGS, 1).unwrap_err();
        assert!(e.message.starts_with("local.fake6: attach TC eBPF interface concord6: "), "{}", e.message);
        let icmp = tc_slot_filter(FAKE6_SLOT, 0, TcFilterRole::LocalIcmp);
        let mut ops = Ops { index: 9, fail_attach: Some(icmp.name), ..Default::default() };
        let e = attach_fake6_egress(&mut ops, &RolePrograms { local_icmp: Some(11), ..PROGS }, 1).unwrap_err();
        assert!(e.message.contains("concord6"), "{}", e.message);
        let local = tc_slot_filter(FAKE6_SLOT, 0, TcFilterRole::Local);
        assert_eq!(ops.log.last().unwrap(), &format!("detach {}", local.name));
        // an unavailable program fails before any filter
        let mut ops = Ops { index: 9, ..Default::default() };
        assert!(attach_fake6_egress(&mut ops, &RolePrograms { local_egress: -1, ..PROGS }, 1).is_err());
        assert!(!ops.log.iter().any(|l| l.starts_with("attach")));
    }

    /// A network change re-attaches only when concord6 was re-created (another index).
    #[test]
    fn refresh_reattaches_only_a_new_concord6() {
        let mut ops = Ops { index: 9, ..Default::default() };
        let mut a = Some(attach_fake6_egress(&mut ops, &PROGS, 1).unwrap());
        ops.log.clear();
        assert!(!refresh_fake6_egress(&mut ops, &mut a, &PROGS, 1).unwrap());
        assert!(!ops.log.iter().any(|l| l.starts_with("attach")));
        ops.index = 12;
        assert!(refresh_fake6_egress(&mut ops, &mut a, &PROGS, 1).unwrap());
        assert_eq!(a.as_ref().unwrap().interface_index, 12);
        let mut none = None;
        assert!(refresh_fake6_egress(&mut ops, &mut none, &PROGS, 1).unwrap());
        ops.index = 0;
        assert!(refresh_fake6_egress(&mut ops, &mut a, &PROGS, 1).is_err());
    }
}

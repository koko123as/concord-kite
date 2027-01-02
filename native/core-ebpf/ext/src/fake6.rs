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
//! resource (before the link; the link goes even when a filter does not detach), and is put back
//! when a network change finds concord6 re-created or one of its filters missing.
//! GET /ebpf lists concord6's attachment on its own, with role `fake6` (docs §5 Q8;
//! [`fake6_attachment_diagnostics`], read through [`Fake6Resource::diagnostics_reader`]).
//!
//! Re-planning (ck33 DP-2 / DP-4): besides the coordinated network change, the resource owns a
//! [`NetworkUpdateMonitor`] (link / address / route, and on Android rule notifications, debounced
//! 1 s, the monitor the TC interface loop uses) and re-plans on each of its updates, so a table
//! netd flushed, a lost RA route, or a concord6 deleted / set down (F9) is repaired without a
//! default-interface change. Fake6's own route / rule / link changes wake it once more; that
//! reconcile finds nothing to do, so it does not loop. A callback that runs after close (the bus
//! and the monitor do not wait for a running callback) sees `closed` and returns: it never re-plans
//! or re-attaches the old backend's program on a concord6 a newer listener created. Both followers
//! are subscribed before concord6 is built (bughunt2 problem 4, [`subscribe_then_build`]), so a
//! change during the build re-plans once it is done instead of being missed.

use std::collections::BTreeMap;
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex};

use concord_common::ext::{ListenerDeps, Subscription};
use core_ebpf_config::config::DataPlaneKind;
use core_ebpf_config::runtime_diagnostics::{EbpfAttachmentDiagnostics, EbpfBackendSelection};
use core_ebpf_config::tc_cleanup::TcFilterRole;
use core_ebpf_runtime_core::lifecycle::Resource;
use core_ebpf_tc::attach::AttachmentType;
use core_ebpf_tc::attach::{
    close_filters, update_interface_attachment, InterfaceAttachment, InterfaceRole, LinkFraming, ProgramFds, TcLinkOps,
};
use core_ebpf_tc::backend::TcBackend;
use core_ebpf_tc::dataplane_ops_prod::BackendPrograms;
use core_ebpf_tc::dataplane_prod::framing_string;
use core_ebpf_tc::dataplane_reconcile::{clear_stale_attachments, filters_attached, TcFilterQuery};
use core_ebpf_tc::fake6_runtime::{Fake6, Fake6Kernel, SysFake6Kernel, FAKE6_IFNAME};
use core_ebpf_tc::netlink::{AttachedFilter, NetlinkTcOps};
use core_ebpf_tc::rtnl_monitor::{CallbackId, NetworkUpdateMonitor, NetworkUpdates};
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
/// link and its filters are gone); with the same index, the filters the role needs are checked
/// and a missing one is put back (§261: sing-ebpf 57b271b `runtime/tc_reconcile.go:284-382`
/// filtersAttached, then `:384` clearStaleAttachments and the incremental attach, as
/// dataplane_reconcile.rs does for the uplinks). `Ok(true)` when anything was attached. A missing
/// concord6 is an error (the fake6 reconcile has just ensured it).
pub fn refresh_fake6_egress<O: TcFilterQuery + ?Sized, P: ProgramFds + ?Sized>(
    ops: &mut O,
    attachment: &mut Option<InterfaceAttachment<O::Filter>>,
    programs: &P,
    priority: u16,
) -> Result<bool, TcError> {
    let index = ops.link_index(FAKE6_IFNAME).map_err(|e| e.cause(format!("local.fake6: find {FAKE6_IFNAME}")))?;
    if let Some(a) = attachment.as_mut().filter(|a| a.interface_index == index) {
        let icmp = programs.icmp_echo_reply_enabled(TcFilterRole::LocalIcmp);
        let inspect = format!("local.fake6: inspect TC eBPF interface {FAKE6_IFNAME}");
        if filters_attached(ops, a, priority, icmp).map_err(|e| e.cause(inspect.clone()))? {
            return Ok(false);
        }
        clear_stale_attachments(ops, a, priority, icmp).map_err(|e| e.cause(inspect))?;
        let role = InterfaceRole { local: true, shared: false };
        update_interface_attachment(ops, a, role, programs, false, priority)
            .map_err(|e| e.cause(format!("local.fake6: attach TC eBPF interface {FAKE6_IFNAME}")))?;
        return Ok(true);
    }
    *attachment = Some(attach_fake6_egress(ops, programs, priority)?);
    Ok(true)
}

/// Closing fake6: the egress filters first (they live on the link), then the link and its routes
/// even when a filter could not be detached (§261: deleting concord6 takes its clsact and filters
/// with it; leaving the link would black-hole apps' IPv6 until the next close). Both errors are
/// returned together. The attachment is forgotten once its filters are detached or the link is
/// gone; when neither worked it stays for the next close (§247: what cannot be removed is kept).
pub fn close_fake6_egress_then_link<O: TcLinkOps + ?Sized>(
    ops: &mut O,
    attachment: &mut Option<InterfaceAttachment<O::Filter>>,
    close_link: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let filters = match attachment.as_mut() {
        Some(a) => close_filters(ops, a).map_err(|e| e.message),
        None => Ok(()),
    };
    let link = close_link();
    if filters.is_ok() || link.is_ok() {
        *attachment = None;
    }
    match (filters, link) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(e), Ok(())) | (Ok(()), Err(e)) => Err(e),
        (Err(f), Err(l)) => Err(format!("({f} | {l})")),
    }
}

/// The role concord6's attachment is listed with (docs/ebpf-config.md §5 Q8: 「诊断的 attachments 里单列
/// role（`fake6`）」), so it is not read as an uplink's `local` attachment (the waiting roles and
/// `deriveDiagnosticsState` look for `local` on an uplink, runtime_diagnostics.rs
/// `attachment_has_role`).
pub const FAKE6_ROLE: &str = "fake6";

/// GET /ebpf's entry for concord6 (kite Q8, no upstream counterpart: NetProxy dfa0788 and
/// sing-ebpf 57b271b have no fake6). The fields are the TC data plane's own attachment entry
/// (sing-ebpf 57b271b runtime/tc_dataplane.go:369-404 `attachmentDiagnostics`, ported as
/// `core_ebpf_tc::dataplane_prod::attachment_diagnostics` S6): name, index, framing (`l2`),
/// mechanism, ICMP echo reply, slot and the `framing` selection; only the role is `fake6`.
/// `None` once no filter is attached (closed, or every filter gone).
pub fn fake6_attachment_diagnostics<F>(a: &InterfaceAttachment<F>) -> Option<EbpfAttachmentDiagnostics> {
    if !a.has_filters() {
        return None;
    }
    let framing = framing_string(a.framing);
    // tc_dataplane.go:379-386 (the framing selection every attachment carries)
    let selections = BTreeMap::from([(
        "framing".to_string(),
        EbpfBackendSelection {
            requested: "auto".into(),
            probed: "unknown".into(),
            verified: true,
            selected: framing.into(),
            stage: "interface_classification".into(),
            ..Default::default()
        },
    )]);
    Some(EbpfAttachmentDiagnostics {
        selections,
        interface_name: a.interface_name.clone(),
        interface_index: i64::from(a.interface_index),
        role: FAKE6_ROLE.into(),
        framing: framing.into(),
        mechanism: match a.attachment_type {
            Some(AttachmentType::Clsact) => "clsact".into(),
            Some(AttachmentType::Tcx) => "tcx".into(),
            None => String::new(),
        },
        icmp_echo_reply: a.local_icmp.is_some() || a.shared_icmp.is_some(),
        slot: a.slot as i64,
    })
}

/// Reads concord6's GET /ebpf entry of a running [`Fake6Resource`] (`None` without an egress
/// attachment: cgroup data plane, closed, or no filter attached).
pub type Fake6DiagnosticsReader = Arc<dyn Fn() -> Option<EbpfAttachmentDiagnostics> + Send + Sync>;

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

type Fake6Attachment = Option<InterfaceAttachment<AttachedFilter>>;

struct Fake6State {
    fake6: Fake6,
    egress: Option<(Fake6Egress, Fake6Attachment)>,
    /// set by close (ck33 DP-4): a network callback that runs afterwards does nothing
    closed: bool,
}

impl Fake6State {
    /// the egress filters first (they live on the link), then the link and its routes
    /// (`close_fake6_egress_then_link`: the link goes even when a filter did not). Once the
    /// attachment is gone the old backend is released too (DP-4).
    fn close(&mut self) -> Result<(), String> {
        self.closed = true;
        let fake6 = &mut self.fake6;
        let result = match self.egress.as_mut() {
            Some((_, a)) => close_fake6_egress_then_link(&mut NetlinkTcOps, a, || fake6.close(&mut SysFake6Kernel)),
            None => fake6.close(&mut SysFake6Kernel),
        };
        if matches!(self.egress, Some((_, None))) {
            self.egress = None;
        }
        result
    }

    /// concord6, its address, route and rule, then (socket_assign) its egress filter.
    fn build(&mut self, egress: Option<Fake6Egress>) -> Result<(), String> {
        self.fake6.start(&mut SysFake6Kernel)?;
        if let Some(egress) = egress {
            let a =
                attach_fake6_egress(&mut NetlinkTcOps, &egress.programs(), egress.priority).map_err(|e| e.message)?;
            self.egress = Some((egress, Some(a)));
        }
        Ok(())
    }

    /// One network update (coordinated network change or the rtnl monitor): re-plan the link,
    /// route and rule, then put concord6's egress filter back where it went missing. Nothing
    /// after close (DP-4). `refresh` is [`refresh_fake6_egress`] on the system.
    fn network_changed<K: Fake6Kernel>(
        &mut self,
        kernel: &mut K,
        mut refresh: impl FnMut(&Fake6Egress, &mut Fake6Attachment) -> Result<bool, String>,
    ) {
        if self.closed {
            return;
        }
        if let Err(e) = self.fake6.reconcile(kernel) {
            tracing::warn!("{e}");
        }
        if let Some((egress, attachment)) = self.egress.as_mut() {
            if let Err(e) = refresh(&*egress, attachment) {
                tracing::warn!("{e}");
            }
        }
    }
}

/// The system network update: the fake6 runtime on rtnetlink, concord6's filters through
/// `NetlinkTcOps`.
fn system_network_changed(state: &Mutex<Fake6State>) {
    let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
    state.network_changed(&mut SysFake6Kernel, |egress, attachment| {
        refresh_fake6_egress(&mut NetlinkTcOps, attachment, &egress.programs(), egress.priority).map_err(|e| e.message)
    });
}

/// The listener's fake6 as a hook resource.
pub struct Fake6Resource {
    state: Arc<Mutex<Fake6State>>,
    subscription: Option<Subscription>,
    /// DP-2: the resource's own rtnl monitor and its callback
    monitor: Option<(Arc<NetworkUpdateMonitor>, CallbackId)>,
}

impl Fake6Resource {
    /// Builds concord6, its address, route and rule (the rule skips `core_mark`, the core's own
    /// sockets, `local.fake6-core-mark`; and with `egress` its local egress filter), then follows
    /// network changes.
    ///
    /// Problem 4 (bughunt2 2027-01-02): the network change subscription and the rtnl monitor are
    /// in place before anything is built ([`subscribe_then_build`]), so a change that lands while
    /// concord6 and its route / rule are being built is not lost: its callback waits on the state
    /// lock and re-plans once the build is done. A build failure closes the resource the way
    /// [`Resource::close`] does (followers first, then what was built, under the lock).
    pub fn start(
        addr: Ipv6Addr,
        core_mark: u32,
        egress: Option<Fake6Egress>,
        deps: &ListenerDeps,
    ) -> Result<Self, String> {
        let state = Fake6State { fake6: Fake6::new(addr, core_mark), egress: None, closed: false };
        let (state, (subscription, monitor), built) = subscribe_then_build(
            state,
            |state| {
                let subscription = follow_network_change(deps.engine.as_ref(), state, system_network_changed);
                (subscription, start_fake6_monitor(state))
            },
            |state| state.build(egress),
        );
        let mut resource = Fake6Resource { state, subscription: Some(subscription), monitor };
        if let Err(e) = built {
            // what was built before the failure goes again
            if let Err(close) = resource.close() {
                return Err(format!("({e} | {close})"));
            }
            return Err(e);
        }
        Ok(resource)
    }
}

/// The coordinated network change (`EngineHooks::subscribe_network_change`, delivered after
/// `Engine::reset_network`, patch 0002) re-plans fake6 with `on_change`; `system_network_changed` in
/// production (r13 ①: tests reach it through the engine's bus, `crate::dp1_bus_tests`).
fn follow_network_change(
    engine: &dyn concord_common::ext::EngineHooks,
    state: &Arc<Mutex<Fake6State>>,
    on_change: impl Fn(&Mutex<Fake6State>) + Send + Sync + 'static,
) -> Subscription {
    let state = state.clone();
    engine.subscribe_network_change(Box::new(move || on_change(&state)))
}

/// Problem 4 (bughunt2 2027-01-02): subscribe first, then build under the state lock.
/// Decision: `subscribe` (the coordinated network change and the rtnl monitor) runs before
/// `build`, and `build` holds the state lock, so a network update delivered during the build
/// waits and re-plans (`Fake6State::network_changed`) on what was built; one delivered before the
/// build finds no concord6 of ours yet (`Fake6::reconcile` without an index, no egress) and does
/// nothing. Reference: NetProxy dfa0788 src/netproxyd/internal/worker/network_events_unix.go:89-101
/// (route / link / address subscriptions first, then `notify()` so the state is read after the
/// subscription) and worker/network.go:154-155 (the first evaluation without waiting for an
/// event). NetProxy has no fake6; this is its subscribe-then-read order applied to the build.
fn subscribe_then_build<T>(
    state: Fake6State,
    subscribe: impl FnOnce(&Arc<Mutex<Fake6State>>) -> T,
    build: impl FnOnce(&mut Fake6State) -> Result<(), String>,
) -> (Arc<Mutex<Fake6State>>, T, Result<(), String>) {
    let state = Arc::new(Mutex::new(state));
    let followers = subscribe(&state);
    let built = build(&mut state.lock().unwrap_or_else(|e| e.into_inner()));
    (state, followers, built)
}

/// DP-2: an rtnl monitor (sing-tun's NetworkUpdateMonitor port, 1 s debounce) re-planning fake6
/// on link / address / route / rule updates. A monitor that cannot be created or started is
/// logged and left out: the coordinated network change still re-plans.
fn start_fake6_monitor(state: &Arc<Mutex<Fake6State>>) -> Option<(Arc<NetworkUpdateMonitor>, CallbackId)> {
    let android = core_ebpf_probe::default_iface::is_android();
    let monitor = match NetworkUpdateMonitor::new(android, crate::interfaces::monitor_log()) {
        Ok(m) => m,
        Err(e) => {
            tracing::warn!("local.fake6: create network monitor: {e}");
            return None;
        }
    };
    let on_update = state.clone();
    let id = monitor.register(Arc::new(move || system_network_changed(&on_update)));
    if let Err(e) = monitor.start() {
        tracing::warn!("local.fake6: start network monitor: {e}");
        monitor.unregister(id);
        let _ = monitor.close();
        return None;
    }
    Some((monitor, id))
}

impl Fake6Resource {
    /// GET /ebpf's concord6 entry, read under the resource's own lock each time (so a re-attach
    /// after a network change shows the new index, and a closed resource shows nothing).
    pub fn diagnostics_reader(&self) -> Fake6DiagnosticsReader {
        let state = self.state.clone();
        Arc::new(move || {
            let state = state.lock().unwrap_or_else(|e| e.into_inner());
            state.egress.as_ref().and_then(|(_, a)| a.as_ref()).and_then(fake6_attachment_diagnostics)
        })
    }
}

impl Resource for Fake6Resource {
    fn name(&self) -> &str {
        "fake6"
    }

    /// Problem 4 (bughunt2 2027-01-02): the followers go first, then the state is closed under
    /// its lock. A callback already running holds the lock, so close waits for it; one that the
    /// bus or the monitor still delivers afterwards sees `closed` (set under the same lock) and
    /// does nothing, so no route, rule or filter is put back after close. Reference: NetProxy
    /// dfa0788 src/netproxyd/internal/worker/network.go:144-152 (on exit: cancel the running
    /// evaluation and the event source, then wait for both before returning).
    fn close(&mut self) -> Result<(), String> {
        drop(self.subscription.take());
        // the monitor's threads are joined outside the state lock (a running callback waits on it)
        if let Some((monitor, id)) = self.monitor.take() {
            monitor.unregister(id);
            let _ = monitor.close();
        }
        self.state.lock().unwrap_or_else(|e| e.into_inner()).close()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ebpf_config::tc_cleanup::tc_slot_filter;
    use core_ebpf_tc::attach::{FilterSpec, RolePrograms};
    use core_ebpf_tc::dataplane_reconcile::LinkInfo;

    /// A fake6 kernel that only records what is asked of it.
    #[derive(Default)]
    struct Kernel {
        calls: Vec<String>,
    }

    impl Fake6Kernel for Kernel {
        fn link_index(&mut self, _: &str) -> Result<Option<i32>, core_ebpf_tc::redirect_route_set::NlError> {
            self.calls.push("link_index".into());
            Ok(Some(9))
        }
        fn add_dummy(&mut self, _: &str) -> Result<(), core_ebpf_tc::redirect_route_set::NlError> {
            self.calls.push("add_dummy".into());
            Ok(())
        }
        fn set_up(&mut self, _: i32) -> Result<(), core_ebpf_tc::redirect_route_set::NlError> {
            self.calls.push("set_up".into());
            Ok(())
        }
        fn del_link(&mut self, _: i32) -> Result<(), core_ebpf_tc::redirect_route_set::NlError> {
            self.calls.push("del_link".into());
            Ok(())
        }
        fn links(&mut self) -> Result<Vec<core_ebpf_tc::fake6_runtime::Fake6Link>, String> {
            self.calls.push("links".into());
            Ok(vec![core_ebpf_tc::fake6_runtime::Fake6Link {
                index: 9,
                name: FAKE6_IFNAME.into(),
                up: true,
                loopback: false,
            }])
        }
        fn addresses6(&mut self) -> Result<Vec<(i32, Ipv6Addr)>, String> {
            self.calls.push("addresses6".into());
            Ok(vec![(9, "fd00:c0c0::1".parse().unwrap())])
        }
        fn addr_add(&mut self, _: i32, _: Ipv6Addr) -> Result<(), core_ebpf_tc::redirect_route_set::NlError> {
            self.calls.push("addr_add".into());
            Ok(())
        }
        fn addr_del(&mut self, _: i32, _: Ipv6Addr) -> Result<(), core_ebpf_tc::redirect_route_set::NlError> {
            self.calls.push("addr_del".into());
            Ok(())
        }
        fn routes(&mut self, _: u8) -> Result<Vec<core_ebpf_tc::redirect_route::RouteView>, String> {
            self.calls.push("routes".into());
            Ok(Vec::new())
        }
        fn route_add(
            &mut self,
            _: &core_ebpf_tc::redirect_route::RouteView,
        ) -> Result<(), core_ebpf_tc::redirect_route_set::NlError> {
            self.calls.push("route_add".into());
            Ok(())
        }
        fn route_del(
            &mut self,
            _: &core_ebpf_tc::redirect_route::RouteView,
        ) -> Result<(), core_ebpf_tc::redirect_route_set::NlError> {
            self.calls.push("route_del".into());
            Ok(())
        }
        fn rules6(&mut self) -> Result<Vec<core_ebpf_tc::fake6_runtime::Fake6ListedRule>, String> {
            self.calls.push("rules6".into());
            Ok(Vec::new())
        }
        fn rule_add(
            &mut self,
            _: &core_ebpf_tc::fake6_runtime::Fake6Rule,
        ) -> Result<(), core_ebpf_tc::redirect_route_set::NlError> {
            self.calls.push("rule_add".into());
            Ok(())
        }
        fn rule_del(
            &mut self,
            _: &core_ebpf_tc::fake6_runtime::Fake6Rule,
        ) -> Result<(), core_ebpf_tc::redirect_route_set::NlError> {
            self.calls.push("rule_del".into());
            Ok(())
        }
    }

    /// ck33 DP-4: a network update (bus or rtnl monitor) that runs after close does nothing: no
    /// re-plan, and the refresh (which would attach the old backend's program on a concord6 a
    /// newer listener made) is never reached. An open state re-plans.
    #[test]
    fn network_update_after_close_does_nothing() {
        let a: Ipv6Addr = "fd00:c0c0::1".parse().unwrap();
        let mut fake6 = Fake6::new(a, 0x2020000);
        fake6.index = Some(9);
        let mut state = Fake6State { fake6, egress: None, closed: false };
        let mut k = Kernel::default();
        let mut refreshed = 0;
        state.network_changed(&mut k, |_, _| {
            refreshed += 1;
            Ok(false)
        });
        // healthy concord6, route and rule added to an empty kernel
        assert_eq!(k.calls, ["links", "addresses6", "routes", "rules6", "route_add", "rule_add"]);
        state.closed = true;
        let mut k = Kernel::default();
        state.network_changed(&mut k, |_, _| {
            refreshed += 1;
            Ok(false)
        });
        assert!(k.calls.is_empty(), "{:?}", k.calls);
        assert_eq!(refreshed, 0);
    }

    /// r13 ① (DP-1; sing-box e04d310 route/network.go:720-735, :584-611): a default-interface
    /// change on the listener's monitor → `NetworkReset` → `EngineHooks::reset_network` → the
    /// engine's network-change bus (patch 0002's shape, [`crate::dp1_bus_tests::BusHooks`]) →
    /// fake6's subscription re-plans concord6 (`Fake6State::network_changed`), once per real
    /// change; after the resource dropped its subscription nothing reaches it.
    #[test]
    fn r13_dp1_default_change_replans_fake6_through_the_bus() {
        use crate::dp1_bus_tests::{settable_default, BusHooks};
        use core_ebpf_tc::rtnl_monitor::DefaultInterface;
        let bus = BusHooks::new();
        let a: Ipv6Addr = "fd00:c0c0::1".parse().unwrap();
        let mut fake6 = Fake6::new(a, 0x2020000);
        fake6.index = Some(9);
        let state = Arc::new(Mutex::new(Fake6State { fake6, egress: None, closed: false }));
        let kernel = Arc::new(Mutex::new(Kernel::default()));
        let subscription = {
            let kernel = kernel.clone();
            follow_network_change(bus.as_ref(), &state, move |state| {
                let mut k = kernel.lock().unwrap();
                state.lock().unwrap().network_changed(&mut *k, |_, _| Ok(false));
            })
        };
        let (default, next) = settable_default((8, "wlan0"));
        default.post_check_update(); // the start-up check
        let _reset = crate::network_reset::NetworkReset::arm(&default, crate::network_reset::engine_reset(bus.clone()));
        *next.lock().unwrap() = Some(DefaultInterface { index: 19, name: "rmnet_data0".into() });
        default.post_check_update();
        assert!(bus.wait_delivered(1));
        assert_eq!(
            kernel.lock().unwrap().calls,
            ["links", "addresses6", "routes", "rules6", "route_add", "rule_add"],
            "the network change re-planned concord6's route and rule"
        );
        drop(subscription);
        assert_eq!(bus.network_subscribers(), 0);
        kernel.lock().unwrap().calls.clear();
        *next.lock().unwrap() = Some(DefaultInterface { index: 8, name: "wlan0".into() });
        default.post_check_update();
        assert!(bus.wait_delivered(2));
        assert!(kernel.lock().unwrap().calls.is_empty());
        assert_eq!(bus.resets.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// bughunt2 problem 4: the followers are subscribed before the build. An update delivered
    /// before the build finds nothing of ours and does nothing; one delivered during the build
    /// waits on the state lock and re-plans after it, so it is not lost (the old order subscribed
    /// only after `Fake6::start`, and nothing re-read the state).
    #[test]
    fn subscribe_then_build_replans_an_update_during_the_build() {
        use std::sync::mpsc;
        let a: Ipv6Addr = "fd00:c0c0::1".parse().unwrap();
        let kernel = Arc::new(Mutex::new(Kernel::default()));
        let state = Fake6State { fake6: Fake6::new(a, 0x2020000), egress: None, closed: false };
        let (tx, rx) = mpsc::channel::<()>();
        let refreshed = Arc::new(Mutex::new(0));
        let (k, r) = (kernel.clone(), refreshed.clone());
        let (state, event, built) = subscribe_then_build(
            state,
            move |state| {
                k.lock().unwrap().calls.push("subscribe".into());
                // an update before the build: no concord6 of ours yet
                state.lock().unwrap().network_changed(&mut *k.lock().unwrap(), |_, _| {
                    *r.lock().unwrap() += 1;
                    Ok(false)
                });
                assert_eq!(k.lock().unwrap().calls, ["subscribe"]);
                // the follower's thread: an update that lands during the build
                let (state, k, r) = (state.clone(), k.clone(), r.clone());
                std::thread::spawn(move || {
                    rx.recv().unwrap();
                    let mut state = state.lock().unwrap();
                    k.lock().unwrap().calls.push("update".into());
                    state.network_changed(&mut *k.lock().unwrap(), |_, _| {
                        *r.lock().unwrap() += 1;
                        Ok(false)
                    });
                })
            },
            |state| {
                state.fake6.start(&mut *kernel.lock().unwrap())?;
                // the update is delivered while the build still holds the state lock
                tx.send(()).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(50));
                kernel.lock().unwrap().calls.push("built".into());
                Ok(())
            },
        );
        built.unwrap();
        event.join().unwrap();
        let calls = kernel.lock().unwrap().calls.clone();
        assert_eq!(calls[0], "subscribe");
        let built_at = calls.iter().position(|c| c == "built").unwrap();
        // the build: the link, then its route and rule
        assert_eq!(calls[1..3], ["link_index".to_string(), "set_up".to_string()]);
        // the update ran after the build and re-planned concord6's route and rule
        assert_eq!(
            calls[built_at + 1..],
            ["update", "links", "addresses6", "routes", "rules6", "route_add", "rule_add"].map(String::from)
        );
        assert_eq!(*refreshed.lock().unwrap(), 0, "no egress: nothing to refresh");
        assert_eq!(state.lock().unwrap().fake6.index, Some(9));
    }

    /// bughunt2 problem 4: close drops the followers before it takes the state lock, so an
    /// update can still be delivered. One waiting on the lock while close runs finds `closed`
    /// and does nothing (no route or rule put back, no refresh).
    #[test]
    fn update_waiting_on_close_does_nothing() {
        let a: Ipv6Addr = "fd00:c0c0::1".parse().unwrap();
        let mut fake6 = Fake6::new(a, 0x2020000);
        fake6.index = Some(9);
        let state = Arc::new(Mutex::new(Fake6State { fake6, egress: None, closed: false }));
        let kernel = Arc::new(Mutex::new(Kernel::default()));
        let refreshed = Arc::new(Mutex::new(0));
        let mut guard = state.lock().unwrap();
        let update = {
            let (state, k, r) = (state.clone(), kernel.clone(), refreshed.clone());
            std::thread::spawn(move || {
                let mut state = state.lock().unwrap();
                state.network_changed(&mut *k.lock().unwrap(), |_, _| {
                    *r.lock().unwrap() += 1;
                    Ok(true)
                });
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(50));
        // what Fake6State::close does first, under the lock (its kernel work is Fake6::close's)
        guard.closed = true;
        guard.fake6.index = None;
        drop(guard);
        update.join().unwrap();
        assert!(kernel.lock().unwrap().calls.is_empty(), "{:?}", kernel.lock().unwrap().calls);
        assert_eq!(*refreshed.lock().unwrap(), 0);
    }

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
        fail_detach: bool,
        /// filters removed from outside: `filter_attached` says false for these names
        gone: Vec<String>,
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
            if self.fail_detach {
                return Err(TcError::kernel("EBUSY"));
            }
            self.log.push(format!("detach {}", f.name));
            Ok(())
        }
    }

    impl TcFilterQuery for Ops {
        fn link_lookup(&mut self, _: &str) -> Result<Option<LinkInfo>, TcError> {
            Ok((self.index != 0).then(|| LinkInfo {
                index: self.index,
                encap_type: "ether".into(),
                hardware_addr_len: 6,
            }))
        }
        fn filter_attached(&mut self, _: i32, _: u32, name: &str, _: u16, _: u16) -> Result<bool, TcError> {
            self.log.push(format!("query {name}"));
            Ok(!self.gone.iter().any(|g| g == name))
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

    /// Q8 (docs/ebpf-config.md §5): concord6 is listed with role `fake6` and the fields of the TC
    /// data plane's own entry (sing-ebpf 57b271b runtime/tc_dataplane.go:369-404); nothing once
    /// its filters are gone.
    #[test]
    fn diagnostics_list_concord6_as_the_fake6_role() {
        let mut ops = Ops { index: 9, ..Default::default() };
        let a = attach_fake6_egress(&mut ops, &PROGS, 3).unwrap();
        let d = fake6_attachment_diagnostics(&a).unwrap();
        assert_eq!(
            (d.interface_name.as_str(), d.interface_index, d.role.as_str(), d.framing.as_str()),
            (FAKE6_IFNAME, 9, "fake6", "l2")
        );
        assert_eq!((d.mechanism.as_str(), d.icmp_echo_reply, d.slot), ("clsact", false, FAKE6_SLOT as i64));
        let framing = &d.selections["framing"];
        assert_eq!(
            (framing.requested.as_str(), framing.probed.as_str(), framing.selected.as_str(), framing.verified),
            ("auto", "unknown", "l2", true)
        );
        assert_eq!(framing.stage, "interface_classification");
        assert_eq!(d.selections.len(), 1);
        // the ICMP echo-reply filter shows
        let mut ops = Ops { index: 9, ..Default::default() };
        let a = attach_fake6_egress(&mut ops, &RolePrograms { local_icmp: Some(11), ..PROGS }, 1).unwrap();
        assert!(fake6_attachment_diagnostics(&a).unwrap().icmp_echo_reply);
        // no filter left: not listed
        let empty: InterfaceAttachment<FilterSpec> =
            InterfaceAttachment::new(FAKE6_IFNAME, 9, FAKE6_SLOT, LinkFraming::Ethernet);
        assert!(fake6_attachment_diagnostics(&empty).is_none());
        // the role does not count as an uplink's `local` attachment
        assert!(!core_ebpf_config::runtime_diagnostics::attachment_has_role(&[d], "local"));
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

    /// §261 (sing-ebpf 57b271b runtime/tc_reconcile.go:284-382 filtersAttached, :384
    /// clearStaleAttachments): with concord6's index unchanged, a filter removed from outside is
    /// found and only that filter is attached again; with every filter in place nothing is.
    #[test]
    fn refresh_puts_back_a_removed_filter() {
        let progs = RolePrograms { local_icmp: Some(11), ..PROGS };
        let mut ops = Ops { index: 9, ..Default::default() };
        let mut a = Some(attach_fake6_egress(&mut ops, &progs, 2).unwrap());
        let (local, icmp) = (
            tc_slot_filter(FAKE6_SLOT, 0, TcFilterRole::Local),
            tc_slot_filter(FAKE6_SLOT, 0, TcFilterRole::LocalIcmp),
        );
        ops.log.clear();
        assert!(!refresh_fake6_egress(&mut ops, &mut a, &progs, 2).unwrap());
        assert!(ops.log.contains(&format!("query {}", local.name)));
        assert!(ops.log.contains(&format!("query {}", icmp.name)));
        assert!(!ops.log.iter().any(|l| l.starts_with("attach")));
        // the ICMP filter was deleted (tc filter del): it alone comes back, same index
        ops.gone = vec![icmp.name.clone()];
        ops.log.clear();
        assert!(refresh_fake6_egress(&mut ops, &mut a, &progs, 2).unwrap());
        let attached: Vec<_> = ops.log.iter().filter(|l| l.starts_with("attach")).cloned().collect();
        assert_eq!(attached, [format!("attach 9 {} fd=11 prio=2", icmp.name)]);
        assert!(!ops.log.iter().any(|l| l.starts_with("detach")));
        let a = a.unwrap();
        assert_eq!(a.interface_index, 9);
        assert!(a.local.is_some() && a.local_icmp.is_some());
    }

    /// §261: a filter that cannot be detached does not keep concord6: the link is still closed
    /// and both errors come back together; with the link gone the attachment is forgotten, and
    /// when the link stays too the attachment is kept for the next close (§247).
    #[test]
    fn close_removes_the_link_even_when_a_filter_stays() {
        let mut ops = Ops { index: 9, ..Default::default() };
        let mut a = Some(attach_fake6_egress(&mut ops, &PROGS, 1).unwrap());
        ops.fail_detach = true;
        let mut link_closed = false;
        let e = close_fake6_egress_then_link(&mut ops, &mut a, || {
            link_closed = true;
            Ok(())
        })
        .unwrap_err();
        assert!(link_closed);
        assert!(e.contains("EBUSY"), "{e}");
        assert!(a.is_none());
        // neither worked: both errors, the attachment kept
        let mut a = Some(attach_fake6_egress(&mut ops, &PROGS, 1).unwrap());
        let e = close_fake6_egress_then_link(&mut ops, &mut a, || Err("local.fake6: delete concord6: EBUSY".into()))
            .unwrap_err();
        assert!(e.starts_with('(') && e.contains(" | local.fake6: delete concord6"), "{e}");
        assert!(a.is_some());
        // all fine: filters detached first, then the link
        ops.fail_detach = false;
        ops.log.clear();
        let mut order = Vec::new();
        close_fake6_egress_then_link(&mut ops, &mut a, || {
            order.push("link");
            Ok(())
        })
        .unwrap();
        assert!(ops.log.iter().any(|l| l.starts_with("detach")));
        assert_eq!(order, ["link"]);
        assert!(a.is_none());
    }
}

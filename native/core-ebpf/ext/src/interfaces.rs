//! The TC interface monitor of one listener (B1b b.8): sing-box `protocol/ebpf/interface_events.go::
//! {startTCInterfaceMonitor, stopTCInterfaceMonitor, InterfaceUpdated}` and `interface_retry.go::
//! runTCInterfaceUpdates`, on `core_ebpf_tc::{interfaces, rtnl_monitor, monitor}`.
//!
//! concord's hooks expose no network or default-interface monitor, so this is sing-box's owned
//! path (`networkManager.NetworkMonitor() == nil`): the listener's own rtnetlink monitor and a
//! default-interface monitor over `core_ebpf_probe::default_iface`. The coordinated network change
//! (`InterfaceUpdated`) is the core's `EngineHooks::subscribe_network_change` callback, called after
//! `Engine::reset_network` closed the old generation's connections (0002); on Linux/Android the
//! listener itself asks for that reset when its default interface changes ([`crate::network_reset`],
//! DP-1), on the monitor pair this monitor registers on.
//!
//! [`Interfaces`] is what `lifecycleAccess` guards for the loop: the interface state and the data
//! plane slots, which stay empty until the TC data plane (b.2) and the shared packet-rewrite data
//! plane (b.6) land; with both empty a round only refreshes the default-interface state and the
//! bypass rule set, as upstream does for a pure cgroup data plane.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;

use concord_common::ext::{ListenerDeps, Subscription};
use core_ebpf_config::bypass_rule_set::BypassRuleSets;
use core_ebpf_config::cgroup_network::{CgroupNetworkBackend, CgroupRecoverySlot};
use core_ebpf_config::events::EventLevel;
use core_ebpf_config::warning_limiter::WarningLimiter;
use core_ebpf_runtime_core::lifecycle::Resource;
use core_ebpf_runtime_core::retry::{ComponentOutcome, TcUpdateOutcome};
use core_ebpf_tc::bypass_host::{LoopRuleSets, NotifySlot, RuleSetHost};
use core_ebpf_tc::interfaces::{
    interface_drift_check_interval, interface_updated, tc_interface_health_check, update_tc_interfaces, ChannelSource,
    InterfaceEnv, InterfaceMonitor, LoopChannel, NetworkResetHooks, SharedDataPlaneOps, TcInterfaceState,
};
use core_ebpf_tc::monitor::{run_tc_interface_monitor_with_policy_warnings, TcInterfaceUpdater};
use core_ebpf_tc::outcome_history::TcOutcomeHistory;
use core_ebpf_tc::rtnl_monitor::{
    CallbackId, DefaultInterface, DefaultInterfaceMonitor, MonitorLevel, MonitorLog, NetworkUpdateMonitor,
    NetworkUpdates,
};
use core_ebpf_tc::tc_start::{CurrentTcBackend, TcRuntime};

/// The data plane a round reconciles (b.2): the TC runtime (`tcRuntime`, B2d), whose loop view is
/// [`TcRuntime::as_ops`].
pub type TcPlane = Box<dyn TcRuntime>;
/// The shared packet-rewrite data plane (b.6): the one runtime `sharedRewrite` starts and the loop
/// reconciles (review §153 K2, [`crate::shared_rewrite`] SR1).
pub type SharedPlane = Box<dyn core_ebpf_tc::shared_rewrite::SharedPlaneRuntime>;

/// What the lifecycle lock guards for the interface loop.
pub struct Interfaces {
    pub state: TcInterfaceState,
    pub tc: Option<TcPlane>,
    pub shared: Option<SharedPlane>,
    /// `requestTCAssignmentMaintenance` (set while the janitor runs).
    pub maintenance: Option<Arc<dyn Fn() + Send + Sync>>,
    /// `tcBackend()` under its own lock (`tcDataPlaneAccess`), republished whenever `tc` changes,
    /// so the janitor and the rule sets never take this lock for it (review §113).
    pub tc_backend: CurrentTcBackend,
    /// counters.go:22-23 `sharedReconcileFailures` (review §153 K5): failed shared packet-rewrite
    /// reconcile passes, read by the diagnostics without this lock.
    pub shared_reconcile_failures: Arc<AtomicU64>,
    /// K8: the started UDP path's NAT and reply sockets, reset on a network change (B1d).
    pub udp_resets: crate::tc_udp::TcUdpResets,
    /// K6/K7/K10 (B1c): `i.cgroupBackendInstance()`, set once the cgroup data plane started.
    pub cgroup: Option<Arc<dyn CgroupNetworkBackend>>,
    /// K7: `i.cgroupRecoveryScheduler` with its pending expiry sweep (C10).
    pub cgroup_recovery: Arc<CgroupRecoverySlot>,
    /// D6a: the inbound's fakeip-icmp fields, for the reconcile's
    /// `warnIfLocalFakeIPICMPIPv6Unroutable` (interface_reconcile.go:203).
    pub fakeip_icmp_route: crate::fakeip_icmp_route::LocalFakeIpIcmpRoute,
}

/// K7 + K8 (review §153): the coordinated network change's resets of this listener
/// (interface_events.go:57-67): its UDP NAT and reply sockets ([`crate::tc_udp::TcUdpResets`]),
/// then the cgroup backend's network state (None without a backend) and, after a successful
/// reset, the recovery scheduler's expiry sweep (pending until one runs, C10).
#[derive(Clone)]
pub struct ListenerResets {
    pub udp: crate::tc_udp::TcUdpResets,
    pub cgroup: Option<Arc<dyn CgroupNetworkBackend>>,
    pub recovery: Arc<CgroupRecoverySlot>,
}

impl NetworkResetHooks for ListenerResets {
    fn purge_udp_nat(&mut self) {
        self.udp.purge_udp_nat();
    }
    fn reset_udp_reply_sockets(&mut self) -> Result<(), String> {
        self.udp.reset_udp_reply_sockets()
    }
    /// interface_events.go:61-62 `backend.ResetNetworkState()`
    fn reset_cgroup_network_state(&mut self) -> Option<Result<(), String>> {
        self.cgroup.as_ref().map(|b| b.reset_network_state())
    }
    /// interface_events.go:65 `requestCgroupRecoveryExpirySweep`
    fn request_cgroup_recovery_expiry_sweep(&mut self) {
        self.recovery.request_expiry_sweep();
    }
}

impl Interfaces {
    /// The resets a network change runs (K7, K8), cloned out so they run with the plane borrowed.
    pub fn network_resets(&self) -> ListenerResets {
        ListenerResets {
            udp: self.udp_resets.clone(),
            cgroup: self.cgroup.clone(),
            recovery: self.cgroup_recovery.clone(),
        }
    }

    /// K10 (lifecycle_start.go:279-286 `prepareCgroupBackend` → `cgroupBackendInstance()`): the
    /// started cgroup backend is what the reconcile's host refresh (K6) and the network change's
    /// reset (K7) reach from now on.
    pub fn set_cgroup_backend(&mut self, backend: Option<Arc<dyn CgroupNetworkBackend>>) {
        self.cgroup = backend;
    }

    /// sing-box `lifecycle_resources.go:166-171` `setTCDataPlane` (reF1nd e04d310): the data plane
    /// is replaced and a pending network generation of the previous one is dropped, under the same
    /// lock the round and the network-change callback borrow the plane under (I2: so the identity
    /// check of `applyTCNetworkGenerationLocked`, interface_events.go:111-130, always holds here).
    pub fn set_tc_data_plane(&mut self, plane: TcPlane) {
        self.tc_backend.set(plane.backend());
        self.state.replace_tc_data_plane(&mut self.tc, Some(plane));
    }

    /// `lifecycle_resources.go:173-180` `takeTCDataPlane`: the data plane taken out, the pending
    /// network generation dropped with it.
    pub fn take_tc_data_plane(&mut self) -> Option<TcPlane> {
        self.tc_backend.set(None);
        self.state.replace_tc_data_plane(&mut self.tc, None)
    }
}

/// The listener's lifecycle lock over [`Interfaces`].
pub type SharedInterfaces = Arc<Mutex<Interfaces>>;

fn lock(i: &SharedInterfaces) -> MutexGuard<'_, Interfaces> {
    i.lock().unwrap_or_else(|e| e.into_inner())
}

/// sing-ebpf runtime/tc_netlink.go:301-307 `tcLinkNotFound`: ENODEV and ENOENT both mean "no such
/// link"; its third case, netlink's `LinkNotFoundError` from the EINVAL dump fallback, comes back
/// from `link_by_name` with ENODEV too (X1).
fn link_exists(name: &str) -> Result<bool, String> {
    match core_ebpf_probe::netlink::link_by_name(name) {
        Ok(_) => Ok(true),
        Err(e) if matches!(e.errno, Some(libc::ENODEV) | Some(libc::ENOENT)) => Ok(false),
        Err(e) => Err(e.message),
    }
}

/// `InterfaceFinder().Interfaces()` addresses: every address getifaddrs(3) reports.
pub fn system_interface_addresses() -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `head` with a list freed below with freeifaddrs.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return out;
    }
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: cur is a node of the list getifaddrs returned.
        let ifa = unsafe { &*cur };
        if !ifa.ifa_addr.is_null() {
            // SAFETY: ifa_addr points at a sockaddr whose family says its real type.
            match unsafe { (*ifa.ifa_addr).sa_family } as i32 {
                libc::AF_INET => {
                    // SAFETY: AF_INET → sockaddr_in
                    let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                    out.push(IpAddr::from(u32::from_be(sin.sin_addr.s_addr).to_be_bytes()));
                }
                libc::AF_INET6 => {
                    // SAFETY: AF_INET6 → sockaddr_in6
                    let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                    out.push(IpAddr::from(sin6.sin6_addr.s6_addr));
                }
                _ => {}
            }
        }
        cur = ifa.ifa_next;
    }
    // SAFETY: head came from getifaddrs.
    unsafe { libc::freeifaddrs(head) };
    out
}

/// The inbound's parts a round calls, on the running system.
pub struct SystemEnv {
    pub maintenance: Option<Arc<dyn Fn() + Send + Sync>>,
    /// D6a: [`Interfaces::fakeip_icmp_route`] and the state's limiters (`fakeIPICMPRoute`).
    pub fakeip_icmp_route: crate::fakeip_icmp_route::LocalFakeIpIcmpRoute,
    pub warnings: Arc<core_ebpf_tc::interfaces::InterfaceWarnings>,
    /// K6: [`Interfaces::cgroup`]
    pub cgroup: Option<Arc<dyn CgroupNetworkBackend>>,
    /// [`Interfaces::shared_reconcile_failures`] (review §153 K5); `None` unless the round counts
    /// failed shared reconciles ([`SystemEnv::counting_shared_failures`]): the health check does
    /// not.
    pub shared_reconcile_failures: Option<Arc<AtomicU64>>,
}

impl SystemEnv {
    /// The env of one round over `i`; `maintenance` is the janitor request when the round may ask
    /// for it. Every round builds it here, so a field added on another branch is set in one place
    /// (review §170 / §172: E0063 when batches merge struct literals).
    pub fn new(i: &Interfaces, maintenance: Option<Arc<dyn Fn() + Send + Sync>>) -> Self {
        Self::from_parts(i.fakeip_icmp_route, i.state.warnings.clone(), i.cgroup.clone(), maintenance)
    }

    /// [`SystemEnv::new`] from the parts it reads, the one struct literal.
    pub(crate) fn from_parts(
        fakeip_icmp_route: crate::fakeip_icmp_route::LocalFakeIpIcmpRoute,
        warnings: Arc<core_ebpf_tc::interfaces::InterfaceWarnings>,
        cgroup: Option<Arc<dyn CgroupNetworkBackend>>,
        maintenance: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Self {
        Self { maintenance, fakeip_icmp_route, warnings, cgroup, shared_reconcile_failures: None }
    }

    /// Counts failed shared packet-rewrite reconciles into `counter` (interface_reconcile.go:147):
    /// the Updater's update round and the monitor callback (review §172).
    pub fn counting_shared_failures(mut self, counter: &Arc<AtomicU64>) -> Self {
        self.shared_reconcile_failures = Some(counter.clone());
        self
    }
}

impl InterfaceEnv for SystemEnv {
    /// concord keeps no interface finder to refresh; addresses are read fresh each round.
    fn update_interfaces(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn link_exists(&mut self, name: &str) -> Result<bool, String> {
        link_exists(name)
    }
    fn interface_addresses(&mut self) -> Vec<IpAddr> {
        system_interface_addresses()
    }
    fn request_assignment_maintenance(&mut self) {
        if let Some(request) = &self.maintenance {
            request();
        }
    }
    /// K6: interface_topology.go:70-76 `updateCgroupHostAddresses` — nothing without a cgroup
    /// backend, otherwise `backend.UpdateHostAddresses` (core_ebpf_config::cgroup_network C2-C8).
    fn update_cgroup_host_addresses(&mut self, host: &[IpAddr]) -> Result<(), String> {
        match &self.cgroup {
            Some(backend) => backend.update_host_addresses(host),
            None => Ok(()),
        }
    }
    /// interface_reconcile.go:147 `i.counters.sharedReconcileFailures.Add(1)` (review §153 K5).
    fn shared_reconcile_failed(&mut self) {
        if let Some(counter) = &self.shared_reconcile_failures {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }
    /// D6a: interface_reconcile.go:203, after a successful TC reconcile (fakeip_icmp_route.rs).
    fn warn_if_local_fakeip_icmp_ipv6_unroutable(&mut self, local_interface: &str) {
        self.fakeip_icmp_route.warn(local_interface, &self.warnings.fakeip_icmp_route);
    }
    fn log(&mut self, level: EventLevel, line: String) {
        match level {
            EventLevel::Debug => tracing::debug!("{line}"),
            EventLevel::Info => tracing::info!("{line}"),
            EventLevel::Warn => tracing::warn!("{line}"),
        }
    }
}

/// One round of the loop under the lifecycle lock.
struct Updater {
    interfaces: SharedInterfaces,
    monitor: Arc<InterfaceMonitor>,
    channel: Arc<LoopChannel>,
    /// `state.history`, cloned at start so the hooks run outside the lifecycle lock (I3)
    history: Arc<TcOutcomeHistory>,
}

impl Updater {
    /// interface_reconcile.go:84-90 `updateTCInterfaces`: cancelled before the lifecycle lock →
    /// nothing runs and nothing is recorded; otherwise the reconcile time is recorded when the
    /// round returns (`defer i.recordTCReconcile()`), the cancellation re-checked under the lock.
    fn round(&mut self, rule_set: &mut dyn FnMut() -> ComponentOutcome) -> TcUpdateOutcome {
        if self.channel.is_cancelled() {
            return TcUpdateOutcome::default();
        }
        let outcome = {
            let mut guard = lock(&self.interfaces);
            let i = &mut *guard;
            let mut env =
                SystemEnv::new(i, i.maintenance.clone()).counting_shared_failures(&i.shared_reconcile_failures);
            let tc = i.tc.as_deref_mut().map(|p| p.as_ops());
            let shared = i.shared.as_deref_mut().map(|p| p as &mut dyn SharedDataPlaneOps);
            update_tc_interfaces(
                &mut i.state,
                &self.monitor,
                tc,
                shared,
                &mut env,
                rule_set,
                self.channel.is_cancelled(),
            )
        };
        self.history.record_reconcile(std::time::SystemTime::now());
        outcome
    }
}

impl TcInterfaceUpdater for Updater {
    fn update(&mut self) -> TcUpdateOutcome {
        self.round(&mut || ComponentOutcome::Settled)
    }
    fn update_with_rule_set(&mut self, rule_set: &mut dyn FnMut() -> ComponentOutcome) -> TcUpdateOutcome {
        self.round(rule_set)
    }
    /// interface_reconcile.go:18-27: a cancelled check answers healthy before the lock; either way
    /// the answer is recorded when it returns (`defer i.recordTCHealthCheck(healthy)`).
    fn healthy(&mut self) -> bool {
        let healthy = self.channel.is_cancelled() || {
            let mut guard = lock(&self.interfaces);
            let i = &mut *guard;
            let mut env = SystemEnv::new(i, None);
            let tc = i.tc.as_deref_mut().map(|p| p.as_ops());
            let shared = i.shared.as_deref_mut().map(|p| p as &mut dyn SharedDataPlaneOps);
            tc_interface_health_check(&i.state, &self.monitor, tc, shared, &mut env, self.channel.is_cancelled())
        };
        self.history.record_health_check(healthy, std::time::SystemTime::now());
        healthy
    }
    /// interface_retry.go:162 `recordNextRetryDeadline` (Go's zero time when disarmed).
    fn schedule_changed(&mut self, deadline: Option<std::time::Instant>) {
        let at = deadline.map(|d| {
            let now = std::time::Instant::now();
            std::time::SystemTime::now() + d.saturating_duration_since(now)
        });
        self.history.record_next_retry_deadline(at);
    }
    /// interface_retry.go:150-160 `recordTCUpdateOutcome`
    fn record_outcome(&mut self, outcome: TcUpdateOutcome) {
        self.history.record_update_outcome(outcome, std::time::SystemTime::now());
    }
}

/// startTCInterfaceMonitor's running state (`tcInterfaceMonitor`).
pub struct TcInterfaceMonitor {
    monitor: Arc<InterfaceMonitor>,
    channel: Arc<LoopChannel>,
    network: Arc<NetworkUpdateMonitor>,
    default: Arc<DefaultInterfaceMonitor>,
    callbacks: (CallbackId, CallbackId),
    loop_thread: Option<JoinHandle<()>>,
    network_change: Option<Subscription>,
    /// `notifyTCInterfaceUpdate` as the bypass rule-set worker reaches it: set while the loop runs.
    notify: NotifySlot,
}

impl TcInterfaceMonitor {
    /// interface_topology.go:23 `monitoredDefaultInterfaceName` (diagnostics_snapshot.go:558, 565).
    pub fn monitored_default_interface_name(&self) -> String {
        self.monitor.monitored_default_interface_name()
    }
}

pub(crate) fn monitor_log() -> MonitorLog {
    Arc::new(|level: MonitorLevel, line: &str| match level {
        MonitorLevel::Debug => tracing::debug!("{line}"),
        MonitorLevel::Error => tracing::error!("{line}"),
    })
}

/// The default-interface lookup of the owned monitor (`checkDefaultRoute`, Android's
/// `checkUpdate`): core_ebpf_probe::default_iface::check_default_interface on this host, which
/// keeps sing-tun's call order and error texts (review O1-O3).
pub(crate) fn default_lookup() -> Result<Option<DefaultInterface>, String> {
    let android = core_ebpf_probe::default_iface::is_android();
    core_ebpf_probe::default_iface::system_default_interface(android)
        .map(|found| found.map(|(index, name)| DefaultInterface { index, name }))
}

/// Problem 8 (bughunt 2027-01-02): the TC monitor's registration on the listener's shared
/// network / default-interface pair, then its activation on the default read after it.
///
/// Decision: register first, then read the current default and activate. The old order read the
/// default, then registered, so a change between the two never reached this monitor and the TC
/// loop kept the old default until the next change. Now a report before `activate` only records
/// the name on the inactive monitor (`set_default_interface_name` notifies nothing while
/// inactive) and `activate` records the default read after it, which is at least as new (the
/// default monitor sets its value before it calls back, one check at a time); a report after
/// `activate` is delivered as before, and a repeat of the read value records the same name again.
/// The `notify_update` at the end of [`TcInterfaceMonitor::start`] runs the round an update
/// dropped before `activate` would have. Reference: NetProxy dfa0788
/// src/netproxyd/internal/worker/network_events_unix.go:89-101 (subscribe to the netlink updates,
/// then the first `notify()` reads the state). The shared default monitor ran its first
/// synchronous check (monitor_shared.go:70) when the listener started it; the state starts from
/// the current default like upstream's interface_events.go:196. `between` runs after the
/// registration (tests put the racing change there).
fn attach_to_network(
    monitor: &Arc<InterfaceMonitor>,
    channel: &Arc<LoopChannel>,
    network: &dyn NetworkUpdates,
    default: &Arc<DefaultInterfaceMonitor>,
    between: impl FnOnce(),
) -> (CallbackId, CallbackId) {
    let network_cb = {
        let m = monitor.clone();
        network.register(Arc::new(move || m.notify_update()))
    };
    let default_cb = {
        let m = monitor.clone();
        default.register(Arc::new(move |i: Option<&DefaultInterface>| {
            m.default_interface_updated(i.map(|i| i.name.as_str()))
        }))
    };
    between();
    let current = default.default_interface();
    monitor.activate(channel.clone(), current.as_ref().map(|i| i.name.as_str()));
    (network_cb, default_cb)
}

impl TcInterfaceMonitor {
    /// startTCInterfaceMonitor (interface_events.go:147-211). `rule_sets` are the listener's bypass
    /// rule sets: each round retries a failed one (`interface_reconcile.go:95-96`); their own worker
    /// wakes the loop through `notify` (inbound_policy.go:158). `policy_warnings` is the inbound's
    /// one limiter (inbound.go:106), the one the rule sets' host warns through (review §42 ②).
    ///
    /// DP-1: `shared` is the listener's started network / default-interface monitor pair
    /// (`StartState::listener_network`), the one the network reset is armed
    /// on; this monitor registers on it and unregisters on stop, the listener closes it.
    pub fn start(
        interfaces: SharedInterfaces,
        deps: &ListenerDeps,
        shared: (Arc<NetworkUpdateMonitor>, Arc<DefaultInterfaceMonitor>),
        rule_sets: Option<BypassRuleSets<RuleSetHost>>,
        policy_warnings: Arc<WarningLimiter>,
        notify: NotifySlot,
    ) -> Result<Self, String> {
        let (network, default) = shared;
        let (drift, history) = {
            let i = lock(&interfaces);
            (interface_drift_check_interval(i.tc.is_some(), i.shared.is_some()), i.state.history.clone())
        };
        let channel = LoopChannel::new(drift);
        let monitor = Arc::new(InterfaceMonitor::default());
        let (network_cb, default_cb) = attach_to_network(&monitor, &channel, network.as_ref(), &default, || {});
        let mut this = Self {
            monitor: monitor.clone(),
            channel: channel.clone(),
            network: network.clone(),
            default: default.clone(),
            callbacks: (network_cb, default_cb),
            loop_thread: None,
            network_change: None,
            notify,
        };
        let loop_thread = {
            let mut updater =
                Updater { interfaces: interfaces.clone(), monitor: monitor.clone(), channel: channel.clone(), history };
            let ch = channel.clone();
            let mut rule_set = rule_sets.map(LoopRuleSets);
            let policy_warnings = policy_warnings.clone();
            std::thread::Builder::new()
                .name("ebpf-tc-interfaces".into())
                .spawn(move || {
                    let mut source = ChannelSource(ch.clone());
                    let mut timer = ChannelSource(ch);
                    match rule_set.as_mut() {
                        Some(rs) => run_tc_interface_monitor_with_policy_warnings(
                            &mut source,
                            &mut timer,
                            &mut updater,
                            rs,
                            &policy_warnings,
                            &mut |l| tracing::warn!("{l}"),
                        ),
                        None => core_ebpf_tc::monitor::run_tc_interface_monitor(&mut source, &mut timer, &mut updater),
                    }
                })
                .map_err(|e| format!("start TC eBPF interface monitor: {e}"))?
        };
        this.loop_thread = Some(loop_thread);
        // inbound_policy.go:158: the rule sets' worker wakes this loop (review §42 ①: its only wake)
        {
            let m = monitor.clone();
            this.notify.set(Arc::new(move || m.notify_update()));
        }
        // InterfaceUpdated: the coordinated reset after the core picked the new network.
        let sub = {
            let (ifs, m, d, ch) = (interfaces, monitor.clone(), default.clone(), channel.clone());
            deps.engine.subscribe_network_change(Box::new(move || {
                if ch.is_cancelled() {
                    return;
                }
                // Decision (review E1): the default interface comes from our own default-interface
                // monitor's current value. Reference: sing-box protocol/ebpf events.go:52-56 reads
                // `networkManager.InterfaceMonitor()`, and when the inbound owns its monitor
                // (`== nil`) calls `setDefaultInterfaceName("")`, clearing it until that monitor
                // next reports a change. Reason: concord has no networkManager monitor, so the owned
                // monitor is its counterpart; we do not clear, so there is no "TC local path
                // waiting for default interface" window after a switch. This departs from the
                // literal Go path on purpose and is registered, not an unrecorded improvement.
                let current = d.default_interface();
                let mut guard = lock(&ifs);
                let i = &mut *guard;
                let mut env =
                    SystemEnv::new(i, i.maintenance.clone()).counting_shared_failures(&i.shared_reconcile_failures);
                // K8: UDP NAT purge and reply socket reset (B1d); K7: cgroup reset (B1c); cloned
                // out before the plane is borrowed
                let mut resets = i.network_resets();
                let tc = i.tc.as_deref_mut().map(|p| p.as_ops());
                interface_updated(
                    &mut i.state,
                    &m,
                    tc,
                    Some(current.as_ref().map(|c| c.name.as_str())),
                    &mut resets,
                    &mut env,
                    ch.is_cancelled(),
                );
            }))
        };
        this.network_change = Some(sub);
        monitor.notify_update();
        Ok(this)
    }

    /// The loop's update notifier (`notifyTCInterfaceUpdate`).
    pub fn notify_update(&self) {
        self.monitor.notify_update();
    }

    /// stopTCInterfaceMonitor (interface_events.go:213-253).
    pub fn stop(&mut self) -> Result<(), String> {
        self.network_change = None;
        self.notify.clear();
        if !self.monitor.deactivate() && self.loop_thread.is_none() {
            return Ok(());
        }
        self.network.unregister(self.callbacks.0);
        self.default.unregister(self.callbacks.1);
        self.channel.cancel();
        // DP-1: the pair is the listener's (StartState::stop_network closes it)
        if let Some(t) = self.loop_thread.take() {
            let _ = t.join();
        }
        Ok(())
    }
}

impl Drop for TcInterfaceMonitor {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

/// `stopInboundWorkers` (lifecycle_close.go:87): the janitor, then the interface monitor, before
/// any hook closes. Upstream clears both owners even when the monitor's close fails and only
/// reports the error, so this resource never stays held (a held one would keep the dependencies
/// open, which upstream does not do): the error is logged.
#[derive(Default)]
pub struct InboundWorkers {
    pub janitor: Option<crate::tc_maintenance::TcAssignmentJanitorHandle>,
    pub monitor: Option<TcInterfaceMonitor>,
    /// The bypass rule sets and their worker (inbound_policy.go:78-193).
    pub bypass: Option<BypassRuleSets<RuleSetHost>>,
}

pub struct WorkersResource(pub Arc<Mutex<InboundWorkers>>);

/// [`WorkersResource`]'s hook name.
pub const WORKERS: &str = "eBPF inbound workers";

impl Resource for WorkersResource {
    fn name(&self) -> &str {
        WORKERS
    }
    fn close(&mut self) -> Result<(), String> {
        let mut w = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(j) = w.janitor.take() {
            j.stop();
        }
        if let Some(mut m) = w.monitor.take() {
            if let Err(e) = m.stop() {
                tracing::warn!("stop eBPF TC interface monitor: {e}");
            }
        }
        // lifecycle_close.go:88-93 `stopInboundWorkers`: the rule sets after the monitor
        if let Some(b) = w.bypass.take() {
            b.stop();
        }
        Ok(())
    }
}

#[cfg(test)]
mod p8_tests {
    use super::*;

    struct NoNetwork;
    impl NetworkUpdates for NoNetwork {
        fn register(&self, _: Arc<dyn Fn() + Send + Sync>) -> CallbackId {
            // any id: this fake never calls back
            DefaultInterfaceMonitor::new(Arc::new(|| Ok(None)), Arc::new(|_, _: &str| {}))
                .register(Arc::new(|_: Option<&DefaultInterface>| {}))
        }
        fn unregister(&self, _: CallbackId) {}
    }

    /// Problem 8 (bughunt 2027-01-02): a default change between the registration and the read
    /// reaches the TC monitor: it holds the new default, not the one before it, and a later
    /// change is delivered.
    #[test]
    fn p8_tc_monitor_keeps_a_change_made_while_attaching() {
        let next: Arc<Mutex<Option<DefaultInterface>>> =
            Arc::new(Mutex::new(Some(DefaultInterface { index: 8, name: "wlan0".into() })));
        let lookup: core_ebpf_tc::rtnl_monitor::DefaultLookup = {
            let next = next.clone();
            Arc::new(move || Ok(next.lock().unwrap().clone()))
        };
        let default = DefaultInterfaceMonitor::new(lookup, Arc::new(|_, _: &str| {}));
        default.post_check_update(); // wlan0 held before the TC monitor starts
        let monitor = Arc::new(InterfaceMonitor::default());
        let channel = LoopChannel::new(std::time::Duration::ZERO);
        let (_, default_cb) = attach_to_network(&monitor, &channel, &NoNetwork, &default, || {
            *next.lock().unwrap() = Some(DefaultInterface { index: 19, name: "rmnet_data0".into() });
            default.post_check_update(); // the switch lands while the TC monitor attaches
        });
        assert_eq!(monitor.monitored_default_interface_name(), "rmnet_data0");
        *next.lock().unwrap() = Some(DefaultInterface { index: 21, name: "wlan1".into() });
        default.post_check_update();
        assert_eq!(monitor.monitored_default_interface_name(), "wlan1", "later changes still arrive");
        default.unregister(default_cb);
    }
}

#[cfg(test)]
mod k5_tests {
    use super::*;

    /// review §153 K5: interface_reconcile.go:147 `i.counters.sharedReconcileFailures.Add(1)`,
    /// read back as counters.go:49 `SharedReconcileFailures`.
    #[test]
    fn k5_shared_reconcile_failure_is_counted() {
        let counter = Arc::new(AtomicU64::new(0));
        let env = || SystemEnv::from_parts(Default::default(), Default::default(), None, None);
        let mut counting = env().counting_shared_failures(&counter);
        counting.shared_reconcile_failed();
        counting.shared_reconcile_failed();
        assert_eq!(counter.load(Ordering::Relaxed), 2);
        // the health check's env counts nothing
        let mut none = env();
        none.shared_reconcile_failed();
        assert_eq!(counter.load(Ordering::Relaxed), 2);
    }
}

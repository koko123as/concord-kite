//! The TC interface monitor of one listener (B1b b.8): sing-box `protocol/ebpf/interface_events.go::
//! {startTCInterfaceMonitor, stopTCInterfaceMonitor, InterfaceUpdated}` and `interface_retry.go::
//! runTCInterfaceUpdates`, on `core_ebpf_tc::{interfaces, rtnl_monitor, monitor}`.
//!
//! concord's hooks expose no network or default-interface monitor, so this is sing-box's owned
//! path (`networkManager.NetworkMonitor() == nil`): the listener's own rtnetlink monitor and a
//! default-interface monitor over `core_ebpf_probe::default_iface`. The coordinated network change
//! (`InterfaceUpdated`) is the core's `EngineHooks::subscribe_network_change` callback, called after
//! `Engine::reset_network` closed the old generation's connections (0002).
//!
//! [`Interfaces`] is what `lifecycleAccess` guards for the loop: the interface state and the data
//! plane slots, which stay empty until the TC data plane (b.2) and the shared packet-rewrite data
//! plane (b.6) land; with both empty a round only refreshes the default-interface state and the
//! bypass rule set, as upstream does for a pure cgroup data plane.

use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::Duration;

use concord_common::ext::{ListenerDeps, Subscription};
use core_ebpf_config::events::EventLevel;
use core_ebpf_config::policy_update::{PolicyUpdater, Wake as PolicyWake};
use core_ebpf_config::ruleset_retry::PolicyOutcome;
use core_ebpf_config::warning_limiter::WarningLimiter;
use core_ebpf_runtime_core::lifecycle::Resource;
use core_ebpf_runtime_core::retry::{ComponentOutcome, TcUpdateOutcome};
use core_ebpf_tc::interfaces::{
    interface_drift_check_interval, interface_updated, tc_interface_health_check, update_tc_interfaces, ChannelSource,
    InterfaceEnv, InterfaceMonitor, LoopChannel, NetworkResetHooks, SharedDataPlaneOps, TcDataPlaneOps,
    TcInterfaceState,
};
use core_ebpf_tc::monitor::{
    refresh_dirty_rule_sets, run_tc_interface_monitor_with_updater, TcInterfaceUpdater, UpdaterRuleSet,
};
use core_ebpf_tc::outcome_history::TcOutcomeHistory;
use core_ebpf_tc::rtnl_monitor::{
    CallbackId, DefaultInterface, DefaultInterfaceMonitor, MonitorLevel, MonitorLog, NetworkUpdateMonitor,
    NetworkUpdates,
};

/// The data plane a round reconciles (b.2), boxed behind the trait.
pub type TcPlane = Box<dyn TcDataPlaneOps + Send>;
/// The shared packet-rewrite data plane (b.6).
pub type SharedPlane = Box<dyn SharedDataPlaneOps + Send>;

/// What the lifecycle lock guards for the interface loop.
pub struct Interfaces {
    pub state: TcInterfaceState,
    pub tc: Option<TcPlane>,
    pub shared: Option<SharedPlane>,
    /// `requestTCAssignmentMaintenance` (set while the janitor runs).
    pub maintenance: Option<Arc<dyn Fn() + Send + Sync>>,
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
    fn log(&mut self, level: EventLevel, line: String) {
        match level {
            EventLevel::Debug => tracing::debug!("{line}"),
            EventLevel::Info => tracing::info!("{line}"),
            EventLevel::Warn => tracing::warn!("{line}"),
        }
    }
}

/// The resets of the coordinated change that are not ported yet (UDP NAT purge, reply sockets,
/// cgroup network state: B1c/B1d) are no-ops here.
struct NoResets;
impl NetworkResetHooks for NoResets {}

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
            let mut env = SystemEnv { maintenance: i.maintenance.clone() };
            let tc = i.tc.as_deref_mut().map(|p| p as &mut dyn TcDataPlaneOps);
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
            let mut env = SystemEnv { maintenance: None };
            let tc = i.tc.as_deref_mut().map(|p| p as &mut dyn TcDataPlaneOps);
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

/// The bypass rule-set half of a round (`retryBypassRuleSetIfNeededLocked` /
/// `reconcilePolicyLocked`), run by the listener's policy updater. `reconcile` is the
/// executor's closure over the engine's rule providers and the TC backend target (b.1).
pub struct PolicyRuleSet(pub Box<dyn FnMut(bool) -> (PolicyOutcome, Vec<String>) + Send>);

impl UpdaterRuleSet for PolicyRuleSet {
    fn reconcile(&mut self, is_retry: bool, warnings: &mut dyn FnMut(String)) -> PolicyOutcome {
        let (outcome, lines) = (self.0)(is_retry);
        for line in lines {
            warnings(line);
        }
        outcome
    }
}

/// The rule set as both the interface loop's retry and the rule-set worker's refresh reach it;
/// the mutex is `bypassRuleSetAccess` (inbound_policy.go:148, :196), so the two never overlap.
struct SharedRuleSet(Arc<Mutex<PolicyRuleSet>>);

impl UpdaterRuleSet for SharedRuleSet {
    fn reconcile(&mut self, is_retry: bool, warnings: &mut dyn FnMut(String)) -> PolicyOutcome {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).reconcile(is_retry, warnings)
    }
}

/// inbound_policy.go:746, :817, :935 `i.policyWarnings.warn(...)`: every policy WARN line (compile,
/// update, revert) goes through the inbound's one `warningLimiter` (warning_limiter.go:12,104-113),
/// so a rule set that keeps failing logs at most one line per 10 s, the next one carrying the
/// suppressed count (review P2).
fn policy_warning(limiter: &WarningLimiter, line: &str, log: impl FnOnce(String)) {
    limiter.warn(line, log);
}

/// startTCInterfaceMonitor's running state (`tcInterfaceMonitor`).
pub struct TcInterfaceMonitor {
    monitor: Arc<InterfaceMonitor>,
    channel: Arc<LoopChannel>,
    network: Arc<NetworkUpdateMonitor>,
    default: Arc<DefaultInterfaceMonitor>,
    callbacks: (CallbackId, CallbackId),
    loop_thread: Option<JoinHandle<()>>,
    policy_thread: Option<JoinHandle<()>>,
    network_change: Option<Subscription>,
}

fn monitor_log() -> MonitorLog {
    Arc::new(|level: MonitorLevel, line: &str| match level {
        MonitorLevel::Debug => tracing::debug!("{line}"),
        MonitorLevel::Error => tracing::error!("{line}"),
    })
}

/// The default-interface lookup of the owned monitor (`checkDefaultRoute`, Android's rule walk).
fn default_lookup() -> Result<Option<DefaultInterface>, String> {
    let android = core_ebpf_probe::default_iface::is_android();
    match core_ebpf_probe::default_iface::default_interface_index(android) {
        Ok(None) => Ok(None),
        Ok(Some(index)) => core_ebpf_probe::default_iface::link_name(index)
            .map(|name| Some(DefaultInterface { index, name }))
            .map_err(|e| format!("find link by index: {}", e.message)),
        Err(e) => Err(format!("list routes: {}", e.message)),
    }
}

impl TcInterfaceMonitor {
    /// startTCInterfaceMonitor (interface_events.go:147-211). `policy`'s wakes drive the rule-set
    /// worker; `rule_set` is its refresh and the rule-set retry of each loop round.
    pub fn start(
        interfaces: SharedInterfaces,
        deps: &ListenerDeps,
        policy: Option<Arc<PolicyUpdater>>,
        rule_set: Option<PolicyRuleSet>,
    ) -> Result<Self, String> {
        let android = core_ebpf_probe::default_iface::is_android();
        let network = NetworkUpdateMonitor::new(android, monitor_log())
            .map_err(|e| format!("create TC eBPF network monitor: {e}"))?;
        let default = DefaultInterfaceMonitor::new(Arc::new(default_lookup), monitor_log());
        let (drift, history) = {
            let i = lock(&interfaces);
            (interface_drift_check_interval(i.tc.is_some(), i.shared.is_some()), i.state.history.clone())
        };
        let channel = LoopChannel::new(drift);
        let monitor = Arc::new(InterfaceMonitor::default());
        // the default monitor's first synchronous check (monitor_shared.go:70) happens in start()
        // below; the state starts from the current default like upstream's line 196
        monitor.activate(channel.clone(), None);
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
        let mut this = Self {
            monitor: monitor.clone(),
            channel: channel.clone(),
            network: network.clone(),
            default: default.clone(),
            callbacks: (network_cb, default_cb),
            loop_thread: None,
            policy_thread: None,
            network_change: None,
        };
        // inbound.go:106 `policyWarnings`: one limiter for the compile / update / revert lines of
        // both the interface loop and the rule-set worker
        let policy_warnings = Arc::new(WarningLimiter::default());
        let rule_set = rule_set.map(|rs| Arc::new(Mutex::new(rs)));
        let loop_thread = {
            let mut updater =
                Updater { interfaces: interfaces.clone(), monitor: monitor.clone(), channel: channel.clone(), history };
            let ch = channel.clone();
            let mut rule_set = rule_set.clone().map(SharedRuleSet);
            let policy_warnings = policy_warnings.clone();
            std::thread::Builder::new()
                .name("ebpf-tc-interfaces".into())
                .spawn(move || {
                    let mut source = ChannelSource(ch.clone());
                    let mut timer = ChannelSource(ch);
                    let mut warn = |line: String| policy_warning(&policy_warnings, &line, |l| tracing::warn!("{l}"));
                    match rule_set.as_mut() {
                        Some(rs) => {
                            run_tc_interface_monitor_with_updater(&mut source, &mut timer, &mut updater, rs, &mut warn)
                        }
                        None => {
                            core_ebpf_tc::monitor::run_tc_interface_monitor(&mut source, &mut timer, &mut updater, None)
                        }
                    }
                })
                .map_err(|e| format!("start TC eBPF interface monitor: {e}"))?
        };
        this.loop_thread = Some(loop_thread);
        // Q-I: inbound_policy.go:135-161 (beta.6-reF1nd.1) `bypassRuleSetWorker`: each policy wake
        // runs `refreshDirtyRuleSets` here, outside the interface loop; a failed refresh leaves the
        // retry to the loop and wakes it with `notifyTCInterfaceUpdate` (:158).
        if let (Some(policy), Some(rule_set)) = (policy, rule_set) {
            let ch = channel.clone();
            let policy_warnings = policy_warnings.clone();
            let t = std::thread::Builder::new()
                .name("ebpf-policy-wake".into())
                .spawn(move || {
                    let mut rule_set = SharedRuleSet(rule_set);
                    let mut warn = |line: String| policy_warning(&policy_warnings, &line, |l| tracing::warn!("{l}"));
                    loop {
                        if ch.is_cancelled() {
                            return;
                        }
                        match policy.wait_for_wake(Some(Duration::from_millis(200))) {
                            PolicyWake::Woken => {
                                refresh_dirty_rule_sets(&mut rule_set, &mut warn, &mut || ch.notify_update());
                            }
                            PolicyWake::Closed => return,
                            PolicyWake::TimedOut => {}
                        }
                    }
                })
                .map_err(|e| format!("start TC eBPF interface monitor: {e}"))?;
            this.policy_thread = Some(t);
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
                let mut env = SystemEnv { maintenance: i.maintenance.clone() };
                let tc = i.tc.as_deref_mut().map(|p| p as &mut dyn TcDataPlaneOps);
                interface_updated(
                    &mut i.state,
                    &m,
                    tc,
                    Some(current.as_ref().map(|c| c.name.as_str())),
                    &mut NoResets,
                    &mut env,
                    ch.is_cancelled(),
                );
            }))
        };
        this.network_change = Some(sub);
        if let Err(e) = network.start() {
            let stop = this.stop().err();
            return Err(join(format!("start TC eBPF network monitor: {e}"), stop));
        }
        // the first synchronous check emits the current default to the callback above
        default.start(network.as_ref());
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
        if !self.monitor.deactivate() && self.loop_thread.is_none() {
            return Ok(());
        }
        self.network.unregister(self.callbacks.0);
        self.default.unregister(self.callbacks.1);
        self.channel.cancel();
        self.default.close(self.network.as_ref());
        let close = self.network.close().err().map(|e| e.to_string());
        for t in [self.loop_thread.take(), self.policy_thread.take()].into_iter().flatten() {
            let _ = t.join();
        }
        close.map_or(Ok(()), Err)
    }
}

/// `E.Errors(a, b)`
fn join(a: String, b: Option<String>) -> String {
    core_ebpf_runtime_core::cleanup::join_errors([Some(a), b]).unwrap_or_default()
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
}

pub struct WorkersResource(pub Arc<Mutex<InboundWorkers>>);

impl Resource for WorkersResource {
    fn name(&self) -> &str {
        "eBPF inbound workers"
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
        Ok(())
    }
}

#[cfg(test)]
mod policy_warning_tests {
    use super::*;

    // warning_limiter.go:12 (10 s) and :104-113 through inbound_policy.go:746/:817/:935: the three
    // kinds share one limiter; repeats inside the interval are dropped and counted (review P2).
    #[test]
    fn policy_warnings_share_one_ten_second_limiter() {
        let limiter = WarningLimiter::default();
        let mut logged = Vec::new();
        policy_warning(&limiter, "compile eBPF dynamic policy: boom", |l| logged.push(l));
        policy_warning(&limiter, "update eBPF policy: boom", |l| logged.push(l));
        policy_warning(&limiter, "revert eBPF policy on TC: boom", |l| logged.push(l));
        assert_eq!(logged, vec!["compile eBPF dynamic policy: boom".to_string()]);
        // diagnostics keep the latest line even when it was suppressed (warning_limiter.go:56-61)
        assert_eq!(limiter.last().0, "revert eBPF policy on TC: boom");
    }
}

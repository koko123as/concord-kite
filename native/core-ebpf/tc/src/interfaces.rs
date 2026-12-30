//! The TC interface monitor's state and one reconcile pass (B1b b.8, the portable half).
//!
//! sing-box `protocol/ebpf/interface_events.go` (the monitor state, the network generation and the
//! coordinated `InterfaceUpdated`), `interface_reconcile.go::{tcInterfaceHealthCheck,
//! updateTCInterfaces}`, `interface_topology.go` and `interface_retry.go::{runTCInterfaceUpdates,
//! interfaceDriftCheckInterval}`; sing-ebpf `runtime/api.go::AvailableLocalTCInterface`. The kernel
//! side (the TC data plane, b.2; the shared packet-rewrite data plane, b.6) and the inbound's own
//! parts (`networkManager.UpdateInterfaces`, the interface finder, the cgroup backend, the UDP NAT)
//! are behind [`TcDataPlaneOps`], [`SharedDataPlaneOps`] and [`InterfaceEnv`]; ext implements them.
//!
//! Locking (upstream `lifecycleAccess` → `tcDataPlaneAccess`, and the monitor's own `access`):
//! [`TcInterfaceState`] is what `lifecycleAccess` guards, so a caller holds its lock for a whole
//! [`update_tc_interfaces`] / [`tc_interface_health_check`] / [`interface_updated`] call, and
//! passes the data planes in borrowed from under it. [`InterfaceMonitor`] has its own lock, never
//! held while calling out (Go copies `updates` out of `state.access` before notifying).

use std::net::IpAddr;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use core_ebpf_config::events::{
    default_interface_transition, shared_attachments_changed_event, tc_attachments_changed_event,
    tc_network_restored_event, EventLevel,
};
use core_ebpf_config::runtime_diagnostics::EbpfAttachmentDiagnostics;
use core_ebpf_config::warning_limiter::{StateTracker, WarningLimiter};
use core_ebpf_probe::default_iface::is_tc_delivery_interface;
use core_ebpf_runtime_core::retry::{
    ComponentOutcome, LoopSource, RetryTimer, TcUpdateOutcome, Wake, TC_DRIFT_CHECK_INTERVAL,
};

use crate::TcError;

/// interface_events.go:29 `tcNetworkGenerationMask`: sing-ebpf keeps a 31-bit generation.
pub const TC_NETWORK_GENERATION_MASK: u32 = 0x7fff_ffff;

/// interface_events.go:73 `tcNetworkGeneration`: the low 31 bits, 0 normalised to 1.
pub fn tc_network_generation(network_generation: u64) -> u32 {
    let generation = (network_generation as u32) & TC_NETWORK_GENERATION_MASK;
    if generation == 0 {
        1
    } else {
        generation
    }
}

/// The inbound's `networkGeneration` (guarded by `diagnostics.access` upstream).
#[derive(Debug, Default)]
pub struct NetworkGeneration(Mutex<u64>);

impl NetworkGeneration {
    pub fn with_value(value: u64) -> Self {
        Self(Mutex::new(value))
    }

    fn lock(&self) -> MutexGuard<'_, u64> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// interface_events.go:81 `ensureNetworkGeneration`: 0 becomes 1.
    pub fn ensure(&self) -> u64 {
        let mut g = self.lock();
        if *g == 0 {
            *g = 1;
        }
        *g
    }

    /// interface_events.go:91 `advanceNetworkGeneration`: from 1 when unset, skipping values whose
    /// low 31 bits are 0.
    pub fn advance(&self) -> u64 {
        let mut g = self.lock();
        if *g == 0 {
            *g = 1;
        }
        *g = g.wrapping_add(1);
        if (*g as u32) & TC_NETWORK_GENERATION_MASK == 0 {
            *g = g.wrapping_add(1);
        }
        *g
    }

    /// interface_events.go:140 `currentNetworkGeneration`
    pub fn current(&self) -> u64 {
        *self.lock()
    }
}

/// sing-ebpf `runtime/api.go:24` `AvailableLocalTCInterface`: "" when disabled, unnamed or the
/// link does not exist (any more); another lookup error is returned with its cause.
pub fn available_local_tc_interface(
    enabled: bool,
    interface_name: &str,
    link_exists: impl FnOnce(&str) -> Result<bool, String>,
) -> Result<String, String> {
    if !enabled || interface_name.is_empty() {
        return Ok(String::new());
    }
    match link_exists(interface_name) {
        Ok(false) => Ok(String::new()),
        Ok(true) => Ok(interface_name.to_string()),
        Err(e) => Err(format!("find local TC eBPF interface {interface_name}: {e}")),
    }
}

/// interface_topology.go:34 `activeSharedInterfaces`: the configured list without the default
/// upstream (unless allowed); the input is not modified.
pub fn active_shared_interfaces(
    configured: &[String],
    default_interface: &str,
    allow_default_upstream_interface: bool,
) -> Vec<String> {
    if allow_default_upstream_interface {
        return configured.to_vec();
    }
    configured.iter().filter(|name| name.as_str() != default_interface).cloned().collect()
}

/// interface_topology.go:82 `collectHostAddresses`: every interface address, IPv4-mapped IPv6
/// unmapped, unspecified and loopback dropped, sorted (IPv4 before IPv6, then by bytes, as
/// `netip.Addr.Compare`) and de-duplicated.
pub fn collect_host_addresses(addresses: impl IntoIterator<Item = IpAddr>) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = addresses
        .into_iter()
        .map(|a| match a {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            v4 => v4,
        })
        .filter(|a| !a.is_unspecified() && !a.is_loopback())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The wake channel of the update loop: `updates` (capacity 1, coalescing), the policy wake, the
/// retry timer and the drift ticker, as one [`LoopSource`] + [`RetryTimer`] pair.
#[derive(Debug)]
pub struct LoopChannel {
    inner: Mutex<ChannelState>,
    cond: Condvar,
}

#[derive(Debug)]
struct ChannelState {
    update: bool,
    policy: bool,
    cancelled: bool,
    retry_deadline: Option<Instant>,
    drift_interval: Duration,
    drift_next: Option<Instant>,
}

impl LoopChannel {
    /// `drift_interval` zero disables the ticker (interface_retry.go:165: a pure cgroup data plane).
    pub fn new(drift_interval: Duration) -> Arc<Self> {
        let drift_next = (!drift_interval.is_zero()).then(|| Instant::now() + drift_interval);
        Arc::new(Self {
            inner: Mutex::new(ChannelState {
                update: false,
                policy: false,
                cancelled: false,
                retry_deadline: None,
                drift_interval,
                drift_next,
            }),
            cond: Condvar::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, ChannelState> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// interface_events.go:314 `notifyTCInterfaceUpdate(updates)`: a non-blocking send to a
    /// one-slot channel; a pending update absorbs this one.
    pub fn notify_update(&self) {
        let mut s = self.lock();
        if !s.update {
            s.update = true;
            self.cond.notify_all();
        }
    }

    /// The policy wake (`policyWake`, also one slot).
    pub fn notify_policy(&self) {
        let mut s = self.lock();
        if !s.policy {
            s.policy = true;
            self.cond.notify_all();
        }
    }

    /// `len(updates)`
    pub fn pending_updates(&self) -> usize {
        usize::from(self.lock().update)
    }

    /// Takes the pending update (`<-updates` in a test).
    pub fn take_update(&self) -> bool {
        std::mem::take(&mut self.lock().update)
    }

    /// The monitor context's `cancel()`.
    pub fn cancel(&self) {
        self.lock().cancelled = true;
        self.cond.notify_all();
    }

    pub fn is_cancelled(&self) -> bool {
        self.lock().cancelled
    }
}

/// The loop thread's end of a [`LoopChannel`].
#[derive(Debug, Clone)]
pub struct ChannelSource(pub Arc<LoopChannel>);

impl LoopSource for ChannelSource {
    fn wait(&mut self, retry_armed: bool) -> Option<Wake> {
        let ch = &self.0;
        let mut s = ch.lock();
        loop {
            if s.cancelled {
                return None;
            }
            // One ready case per round, in a fixed order (Go's select picks among ready cases at
            // random; every order is a valid interleaving there).
            if std::mem::take(&mut s.update) {
                return Some(Wake::Update);
            }
            if std::mem::take(&mut s.policy) {
                return Some(Wake::Policy);
            }
            let now = Instant::now();
            if retry_armed && s.retry_deadline.is_some_and(|d| d <= now) {
                s.retry_deadline = None;
                return Some(Wake::Timer);
            }
            if let Some(next) = s.drift_next {
                if next <= now {
                    // time.Ticker drops ticks a slow reader misses
                    let interval = s.drift_interval;
                    let mut n = next;
                    while n <= now {
                        n += interval;
                    }
                    s.drift_next = Some(n);
                    return Some(Wake::DriftCheck);
                }
            }
            let deadline =
                [if retry_armed { s.retry_deadline } else { None }, s.drift_next].into_iter().flatten().min();
            s = match deadline {
                Some(d) => {
                    ch.cond.wait_timeout(s, d.saturating_duration_since(now)).unwrap_or_else(|e| e.into_inner()).0
                }
                None => ch.cond.wait(s).unwrap_or_else(|e| e.into_inner()),
            };
        }
    }

    fn cancelled(&self) -> bool {
        self.0.is_cancelled()
    }

    fn now(&self) -> Instant {
        Instant::now()
    }
}

impl RetryTimer for ChannelSource {
    fn arm(&mut self, delay: Duration) {
        self.0.lock().retry_deadline = Some(Instant::now() + delay);
        self.0.cond.notify_all();
    }

    fn disarm(&mut self) {
        self.0.lock().retry_deadline = None;
    }
}

/// interface_retry.go:165 `interfaceDriftCheckInterval`: the drift watchdog runs only while a TC
/// or shared packet-rewrite data plane exists.
pub fn interface_drift_check_interval(has_tc_data_plane: bool, has_shared_rewrite: bool) -> Duration {
    if has_tc_data_plane || has_shared_rewrite {
        TC_DRIFT_CHECK_INTERVAL
    } else {
        Duration::ZERO
    }
}

/// interface_events.go:16 `tcInterfaceMonitor`, the part the callbacks share: the monitored default
/// interface and the update channel while the monitor runs.
#[derive(Debug, Default)]
pub struct InterfaceMonitor {
    access: Mutex<MonitorState>,
}

#[derive(Debug, Default)]
struct MonitorState {
    /// `state.network != nil`
    active: bool,
    default_interface_name: String,
    updates: Option<Arc<LoopChannel>>,
}

impl InterfaceMonitor {
    fn lock(&self) -> MutexGuard<'_, MonitorState> {
        self.access.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// startTCInterfaceMonitor (interface_events.go:173-197): false when a monitor already runs
    /// (the caller then closes what it created and returns nil, line 177).
    pub fn activate(&self, updates: Arc<LoopChannel>, default_interface: Option<&str>) -> bool {
        let mut s = self.lock();
        if s.active {
            return false;
        }
        s.active = true;
        s.updates = Some(updates);
        s.default_interface_name = host_default_interface_name(default_interface).to_string();
        true
    }

    /// stopTCInterfaceMonitor (interface_events.go:213-232): clears the state and cancels the
    /// loop; returns whether a monitor was running.
    pub fn deactivate(&self) -> bool {
        let (was_active, updates) = {
            let mut s = self.lock();
            let was = s.active;
            s.active = false;
            s.default_interface_name.clear();
            (was, s.updates.take())
        };
        if let Some(u) = updates {
            u.cancel();
        }
        was_active
    }

    pub fn is_active(&self) -> bool {
        self.lock().active
    }

    /// interface_events.go:302 `notifyTCInterfaceUpdate`: a no-op while no monitor runs.
    pub fn notify_update(&self) {
        let updates = {
            let s = self.lock();
            if !s.active {
                return;
            }
            s.updates.clone()
        };
        if let Some(u) = updates {
            u.notify_update();
        }
    }

    /// interface_events.go:290 `setDefaultInterfaceName`: records the name, then notifies.
    pub fn set_default_interface_name(&self, name: &str) {
        let updates = {
            let mut s = self.lock();
            s.default_interface_name = name.to_string();
            if s.active {
                s.updates.clone()
            } else {
                None
            }
        };
        if let Some(u) = updates {
            u.notify_update();
        }
    }

    /// interface_events.go:255 `defaultInterfaceUpdated`: a route through a delivery pair's host
    /// end keeps the previous uplink and only schedules a reconcile.
    pub fn default_interface_updated(&self, name: Option<&str>) {
        let name = name.unwrap_or("");
        if is_tc_delivery_interface(name) {
            self.notify_update();
            return;
        }
        self.set_default_interface_name(name);
    }

    /// interface_topology.go:23 `monitoredDefaultInterfaceName`
    pub fn monitored_default_interface_name(&self) -> String {
        self.lock().default_interface_name.clone()
    }
}

/// interface_events.go:282 `hostDefaultInterfaceName`
pub fn host_default_interface_name(name: Option<&str>) -> &str {
    match name {
        Some(n) if !is_tc_delivery_interface(n) => n,
        _ => "",
    }
}

/// sing-ebpf `TCRuntime` as the interface loop uses it (runtime/api.go:39-49), implemented by the
/// TC data plane (b.2).
pub trait TcDataPlaneOps {
    fn is_closed(&self) -> bool;
    fn health_check(&mut self, local: &str, shared: &[String], host: &[IpAddr]) -> Result<bool, TcError>;
    fn repair_infrastructure(&mut self) -> Result<bool, TcError>;
    fn attachment_state_changed(&mut self, local: &str, shared: &[String]) -> Result<bool, TcError>;
    fn attachment_diagnostics(&self) -> Option<Vec<EbpfAttachmentDiagnostics>>;
    fn reconcile(&mut self, local: &str, shared: &[String], host: &[IpAddr]) -> Result<(), TcError>;
    fn update_host_addresses(&mut self, host: &[IpAddr]) -> Result<(), TcError>;
    fn set_network_generation(&mut self, generation: u32) -> Result<(), TcError>;
}

/// The shared packet-rewrite data plane (`sharedKernelRuntime`, b.6).
pub trait SharedDataPlaneOps {
    fn health_check(&mut self, shared: &[String], host: &[IpAddr]) -> Result<bool, TcError>;
    fn reconcile(&mut self, shared: &[String], host: &[IpAddr]) -> Result<(), TcError>;
    fn attachment_diagnostics(&self) -> Option<Vec<EbpfAttachmentDiagnostics>>;
    /// `State()`: `(BackendClosed, RequiresRebuild)`
    fn state(&self) -> (bool, bool);
}

/// The inbound's parts the reconcile calls (ext).
pub trait InterfaceEnv {
    /// `networkManager.UpdateInterfaces()` (refreshes the interface finder).
    fn update_interfaces(&mut self) -> Result<(), String>;
    /// `netlink.LinkByName(name)`: Ok(false) for "link not found".
    fn link_exists(&mut self, name: &str) -> Result<bool, String>;
    /// Every interface address (`InterfaceFinder().Interfaces()`), before [`collect_host_addresses`].
    fn interface_addresses(&mut self) -> Vec<IpAddr>;
    /// interface_reconcile.go:223 `sweepTCAssignments` → `requestTCAssignmentMaintenance`.
    fn request_assignment_maintenance(&mut self);
    /// `updateCgroupHostAddresses` (a no-op without a cgroup backend).
    fn update_cgroup_host_addresses(&mut self, _host: &[IpAddr]) -> Result<(), String> {
        Ok(())
    }
    /// `warnIfLocalFakeIPICMPIPv6Unroutable(localInterface)` (d.5).
    fn warn_if_local_fakeip_icmp_ipv6_unroutable(&mut self, _local_interface: &str) {}
    /// `syncPreparedSharedRewritePolicyVersionLocked` (b.7).
    fn sync_prepared_shared_rewrite_policy_version(&mut self) {}
    /// `counters.sharedReconcileFailures.Add(1)`
    fn shared_reconcile_failed(&mut self) {}
    /// A log line (`logger.Warn/Info/Debug`).
    fn log(&mut self, level: EventLevel, line: String);
}

/// interfaceWarningLimiters (warning_limiter.go:132), the fields the interface loop uses.
#[derive(Debug, Default)]
pub struct InterfaceWarnings {
    pub inventory: WarningLimiter,
    pub default_interface: WarningLimiter,
    pub default_interface_state: StateTracker,
    pub topology: WarningLimiter,
    pub infrastructure: WarningLimiter,
    pub host_policy: WarningLimiter,
    pub reconcile: WarningLimiter,
}

/// What `lifecycleAccess` guards for the interface loop.
#[derive(Debug)]
pub struct TcInterfaceState {
    pub local_socket_assign_enabled: bool,
    pub shared_interfaces: Vec<String>,
    pub allow_default_upstream_interface: bool,
    pub shared_rewrite_enabled: bool,
    pub generation: NetworkGeneration,
    /// `pendingTCNetworkGeneration` (guarded by `tcDataPlaneAccess` upstream).
    pub pending_tc_network_generation: u32,
    /// Shared, as upstream's limiters carry their own locks and live outside `lifecycleAccess`
    /// (warning_limiter.go:132): the janitor thread warns on `reconcile` without the interface
    /// lock, so stopping the janitor while that lock is held cannot deadlock (M2).
    pub warnings: Arc<InterfaceWarnings>,
    /// The loop's diagnostics history (`i.diagnostics`, its own lock upstream, I3).
    pub history: Arc<crate::outcome_history::TcOutcomeHistory>,
}

impl TcInterfaceState {
    pub fn new(
        local_socket_assign_enabled: bool,
        shared_interfaces: Vec<String>,
        allow_default_upstream_interface: bool,
        shared_rewrite_enabled: bool,
    ) -> Self {
        Self {
            local_socket_assign_enabled,
            shared_interfaces,
            allow_default_upstream_interface,
            shared_rewrite_enabled,
            generation: NetworkGeneration::default(),
            pending_tc_network_generation: 0,
            warnings: Arc::default(),
            history: Arc::default(),
        }
    }

    fn warn(&self, limiter: &WarningLimiter, env: &mut dyn InterfaceEnv, message: String) {
        limiter.warn(&message, |line| env.log(EventLevel::Warn, line));
    }

    /// interface_events.go:111 `applyTCNetworkGenerationLocked`: true when there is no live data
    /// plane or the write succeeded; a failure stays pending for the next reconcile.
    /// sing-box `lifecycle_resources.go:166-180` `setTCDataPlane` / `takeTCDataPlane` (reF1nd
    /// e04d310): the caller's data-plane slot is replaced (`Some`) or taken (`None`) and the
    /// pending network generation is dropped in the same step, so a generation left pending by
    /// the previous data plane is never applied to the next one (I2). The slot must live under
    /// the same lock as this state (ext `Interfaces`), which is what keeps the identity check of
    /// interface_events.go:115, :123 (`i.tcDataPlane == tcDataPlane`) true for
    /// [`Self::apply_tc_network_generation`].
    pub fn replace_tc_data_plane<P>(&mut self, slot: &mut Option<P>, plane: Option<P>) -> Option<P> {
        self.pending_tc_network_generation = 0;
        std::mem::replace(slot, plane)
    }

    pub fn apply_tc_network_generation(
        &mut self,
        plane: Option<&mut dyn TcDataPlaneOps>,
        generation: u32,
        env: &mut dyn InterfaceEnv,
    ) -> bool {
        let Some(plane) = plane.filter(|p| !p.is_closed()) else {
            self.pending_tc_network_generation = 0;
            return true;
        };
        match plane.set_network_generation(generation) {
            Ok(()) => {
                self.pending_tc_network_generation = 0;
                true
            }
            Err(e) => {
                self.pending_tc_network_generation = generation;
                self.warn(
                    &self.warnings.reconcile,
                    env,
                    format!("advance TC eBPF network generation after network change: {e}"),
                );
                false
            }
        }
    }
}

/// The coordinated network change's own resets (B1c/B1d): `udpNat.Purge`, `udpReplySockets.reset`,
/// `cgroupBackend.ResetNetworkState` + `requestCgroupRecoveryExpirySweep`.
pub trait NetworkResetHooks {
    fn purge_udp_nat(&mut self) {}
    fn reset_udp_reply_sockets(&mut self) -> Result<(), String> {
        Ok(())
    }
    /// None without a cgroup backend.
    fn reset_cgroup_network_state(&mut self) -> Option<Result<(), String>> {
        None
    }
    fn request_cgroup_recovery_expiry_sweep(&mut self) {}
}

/// interface_events.go:31 `InterfaceUpdated`: the one place network-bound flow state is reset,
/// after the core picked the new default network. `cancelled` is `ctx.Err() != nil` (checked
/// before and, by the caller, after taking the lifecycle lock); `default_interface` is the
/// monitor's current default, None without one.
#[allow(clippy::too_many_arguments)]
pub fn interface_updated(
    state: &mut TcInterfaceState,
    monitor: &InterfaceMonitor,
    plane: Option<&mut dyn TcDataPlaneOps>,
    default_interface: Option<Option<&str>>,
    resets: &mut dyn NetworkResetHooks,
    env: &mut dyn InterfaceEnv,
    cancelled: bool,
) {
    if cancelled {
        return;
    }
    let network_generation = state.generation.advance();
    match default_interface {
        Some(current) => monitor.default_interface_updated(current),
        None => monitor.set_default_interface_name(""),
    }
    resets.purge_udp_nat();
    if let Err(e) = resets.reset_udp_reply_sockets() {
        state.warn(
            &state.warnings.reconcile,
            env,
            format!("reset TC eBPF UDP reply sockets after network change: {e}"),
        );
    }
    match resets.reset_cgroup_network_state() {
        Some(Err(e)) => state.warn(
            &state.warnings.reconcile,
            env,
            format!("reset cgroup eBPF network state after network change: {e}"),
        ),
        Some(Ok(())) => resets.request_cgroup_recovery_expiry_sweep(),
        None => {}
    }
    if !state.apply_tc_network_generation(plane, tc_network_generation(network_generation), env) {
        monitor.notify_update();
    }
}

/// interface_reconcile.go:18 `tcInterfaceHealthCheck`: read-only; false sends the round to the full
/// reconcile. A cancelled context counts as healthy.
pub fn tc_interface_health_check(
    state: &TcInterfaceState,
    monitor: &InterfaceMonitor,
    plane: Option<&mut dyn TcDataPlaneOps>,
    shared: Option<&mut dyn SharedDataPlaneOps>,
    env: &mut dyn InterfaceEnv,
    cancelled: bool,
) -> bool {
    if cancelled {
        return true;
    }
    let default_interface = monitor.monitored_default_interface_name();
    let Ok(local) =
        available_local_tc_interface(state.local_socket_assign_enabled, &default_interface, |n| env.link_exists(n))
    else {
        return false;
    };
    let shared_interfaces =
        active_shared_interfaces(&state.shared_interfaces, &default_interface, state.allow_default_upstream_interface);
    let tc_shared: &[String] = if state.shared_rewrite_enabled { &[] } else { &shared_interfaces };
    let host = collect_host_addresses(env.interface_addresses());
    if let Some(plane) = plane {
        if !matches!(plane.health_check(&local, tc_shared, &host), Ok(true)) {
            return false;
        }
    }
    if let Some(shared) = shared {
        if !matches!(shared.health_check(&shared_interfaces, &host), Ok(true)) {
            return false;
        }
    }
    true
}

/// `Option::as_deref_mut` with the trait-object lifetime shortened to the reborrow.
fn reborrow<'s>(plane: &'s mut Option<&mut dyn TcDataPlaneOps>) -> Option<&'s mut dyn TcDataPlaneOps> {
    match plane {
        Some(p) => Some(&mut **p),
        None => None,
    }
}

/// interface_reconcile.go:84 `updateTCInterfaces`: one reconcile pass. `rule_set` is
/// `retryBypassRuleSetIfNeededLocked` (line 96), run in upstream's place: after the assignment
/// sweep request and before the pending generation.
#[allow(clippy::too_many_arguments)]
pub fn update_tc_interfaces(
    state: &mut TcInterfaceState,
    monitor: &InterfaceMonitor,
    mut plane: Option<&mut dyn TcDataPlaneOps>,
    shared: Option<&mut dyn SharedDataPlaneOps>,
    env: &mut dyn InterfaceEnv,
    rule_set: &mut dyn FnMut() -> ComponentOutcome,
    cancelled: bool,
) -> TcUpdateOutcome {
    use ComponentOutcome::*;
    let mut outcome = TcUpdateOutcome::all(Unknown);
    if cancelled {
        return outcome;
    }
    let network_generation = state.generation.current();
    env.request_assignment_maintenance();
    outcome.bypass_rule_set = rule_set();
    let pending = state.pending_tc_network_generation;
    if pending != 0 && !state.apply_tc_network_generation(reborrow(&mut plane), pending, env) {
        outcome.general = Recoverable;
    }
    if let Err(e) = env.update_interfaces() {
        state.warn(&state.warnings.inventory, env, format!("update interfaces for TC eBPF: {e}"));
        outcome.general = Recoverable;
    }
    let default_interface = monitor.monitored_default_interface_name();
    let enabled = state.local_socket_assign_enabled;
    let local = match available_local_tc_interface(enabled, &default_interface, |n| env.link_exists(n)) {
        Ok(l) => l,
        Err(e) => {
            state.warn(&state.warnings.topology, env, format!("inspect TC eBPF local interface: {e}"));
            outcome.general = Recoverable;
            return outcome;
        }
    };
    if let Some((level, line)) = default_interface_transition(
        &state.warnings.default_interface_state,
        &state.warnings.default_interface,
        Instant::now(),
        enabled,
        &local,
    ) {
        env.log(level, format!("eBPF {line}"));
    }
    let shared_interfaces =
        active_shared_interfaces(&state.shared_interfaces, &default_interface, state.allow_default_upstream_interface);
    let tc_shared: Vec<String> = if state.shared_rewrite_enabled { Vec::new() } else { shared_interfaces.clone() };
    let host = collect_host_addresses(env.interface_addresses());
    match shared {
        Some(shared) => {
            let previous = shared.attachment_diagnostics();
            if let Err(e) = shared.reconcile(&shared_interfaces, &host) {
                env.shared_reconcile_failed();
                state.warn(&state.warnings.reconcile, env, format!("refresh shared packet-rewrite interfaces: {e}"));
                let (closed, rebuild) = shared.state();
                outcome.shared_rewrite = if closed || rebuild { Unrecoverable } else { Recoverable };
            } else {
                env.sync_prepared_shared_rewrite_policy_version();
                outcome.shared_rewrite = Settled;
                let current = shared.attachment_diagnostics();
                if let Some(line) = shared_attachments_changed_event(previous.as_deref(), current.as_deref()) {
                    env.log(EventLevel::Debug, format!("eBPF {line}"));
                }
            }
        }
        None => outcome.shared_rewrite = Settled,
    }
    let (infrastructure_changed, infrastructure_healthy) = match reborrow(&mut plane) {
        None => (false, true),
        Some(p) => match p.repair_infrastructure() {
            Ok(changed) => (changed, true),
            Err(e) => {
                state.warn(&state.warnings.infrastructure, env, format!("repair TC eBPF network state: {e}"));
                outcome.general = Recoverable;
                (false, false)
            }
        },
    };
    let changed = match reborrow(&mut plane) {
        None => false,
        Some(p) => match p.attachment_state_changed(&local, &tc_shared) {
            Ok(c) => c,
            Err(e) => {
                state.warn(&state.warnings.topology, env, format!("inspect TC eBPF interfaces: {e}"));
                outcome.general = Recoverable;
                return outcome;
            }
        },
    };
    if !changed {
        if let Some(p) = reborrow(&mut plane) {
            if let Err(e) = p.update_host_addresses(&host) {
                state.warn(&state.warnings.host_policy, env, format!("refresh TC eBPF host addresses: {e}"));
                outcome.general = Recoverable;
            }
        }
        if let Err(e) = env.update_cgroup_host_addresses(&host) {
            state.warn(&state.warnings.host_policy, env, format!("refresh cgroup eBPF host addresses: {e}"));
            outcome.general = Recoverable;
        }
        if infrastructure_changed && infrastructure_healthy {
            env.log(EventLevel::Info, format!("eBPF {}", tc_network_restored_event(network_generation)));
        }
        if outcome.general == Unknown {
            outcome.general = Settled;
        }
        return outcome;
    }
    // changed is only true with a data plane
    let plane = plane.expect("attachment change without a TC data plane");
    let previous = plane.attachment_diagnostics();
    if let Err(e) = plane.reconcile(&local, &tc_shared, &host) {
        state.warn(&state.warnings.reconcile, env, format!("refresh TC eBPF interfaces: {e}"));
        outcome.general = Recoverable;
        return outcome;
    }
    env.warn_if_local_fakeip_icmp_ipv6_unroutable(&local);
    if let Err(e) = env.update_cgroup_host_addresses(&host) {
        state.warn(&state.warnings.host_policy, env, format!("refresh cgroup eBPF host addresses: {e}"));
        outcome.general = Recoverable;
    }
    let current = plane.attachment_diagnostics();
    if let Some(line) = tc_attachments_changed_event(previous.as_deref(), current.as_deref(), network_generation) {
        env.log(EventLevel::Info, format!("eBPF {line}"));
    }
    if outcome.general == Unknown {
        outcome.general = Settled;
    }
    outcome
}

#[cfg(test)]
mod tests;

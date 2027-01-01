//! sing-box's `sharedRewrite` lifecycle (B6 K2): construction, Start, the backend factory the data
//! plane calls (`prepareBackend`), the ready callback, Close and IsClosed, over the parts the
//! inbound owns (listeners, the flow janitor, the UDP NAT service, the debug log).
//!
//! sing-box reF1nd @e04d310 `protocol/ebpf/shared_rewrite.go:28-234`,
//! `lifecycle_start.go:363-367 (startSharedRewriteDataPlane)`.
//!
//! Behaviour list (one test each, in `shared_rewrite_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | K2-1 | new: the interfaces copied, the map capacity of P8 (compact on Android; bypass 1 without a bypass flow cache, K2-1a), the inbound's TC priority, a UDP NAT service only with UDP | shared_rewrite.go:47-67 |
//! | K2-1a | the bypass flow cache is possible with shared bypass-private-address (8fcc403), a bypass rule set, a source CIDR or a source MAC policy; otherwise the bypass map has 1 entry | e04d310 shared_rewrite.go:52-57; 8fcc403 shared_rewrite.go:55, :69-75 (the `sharedBypassPrivate` term only) |
//! | K2-2 | Start: listeners first (an error is joined with closing them); then a new runtime is the data plane and reconciled (an error is joined with Close); then the janitor starts; without a backend yet `shared_waiting` with the interfaces is logged | shared_rewrite.go:80-95 |
//! | K2-3 | prepareBackend's config: the selected listener port, TCP / UDP, the IPv4 redirect prefix, the IPv6 one only when shared IPv6 is enabled, the compiled policy, the capacity, the UDP timeout and fakeip ICMP reply | shared_rewrite.go:97-113 |
//! | K2-4 | prepareBackend: a prepared backend takes the starting policy (UpdateDestinationDecisions); a starting-policy or update error is joined with closing the backend | shared_rewrite.go:114-126 |
//! | K2-5 | ready: nothing without a data plane or when it is not enabled; otherwise the janitor starts and `shared_active` is logged with the attachments and the shared options | shared_rewrite.go:128-148 |
//! | K2-6 | Close: the janitor stops, the data plane is taken and closed; one that stays open is put back and its error (or `shared packet-rewrite runtime remained open after close`) returned alone; then listeners and the UDP NAT service close, errors joined | shared_rewrite.go:165-187 |
//! | K2-7 | IsClosed: no data plane and the listeners closed | shared_rewrite.go:193-200 |
//! | K3-1 | the runtime hooks: PrepareBackend is the inbound's factory; PurgeUserspaceFlow, Ready and WarnFlowPurge only queue an event (the plane is held while they run) | shared_runtime.go:19-28 |
//! | K3-2 | a queued purge purges the UDP NAT cache (nothing without a UDP NAT service, as `(*udpNATService)(nil).Purge`) | shared_runtime.go:22; udp_nat.go:457-463 |
//! | K3-3 | a queued ready is `sharedRewriteReady(attachments)` (K2-5) | shared_runtime.go:23 |
//! | K3-4 | a queued purge warning goes through the janitor's warning limiter as `purge shared packet-rewrite state for <n>: <e>` | shared_runtime.go:24-26; warning_limiter.go:104-113 |
//! | K2-8 | the production runtime is the `sharedKernelRuntime`: Reconcile, Close and IsClosed are the data plane's, `State().Enabled` its enabled flag, a backend present while the plane holds one; one value serves the lifecycle and the interface loop | shared_runtime.go:9-17; api.go:296-357 |
//!
//! Deviation E1 (decided 2027-01-01, A+B1): the shared rewrite stays on the e04d310 policy model.
//! `prepareBackend` (K2-3/K2-4) prepares the backend with the policy compiled from the inbound's
//! own options and then applies the starting policy (`UpdateDestinationDecisions`), as e04d310
//! shared_rewrite.go:98-127 does; 8fcc403 shared_rewrite.go:134-154 instead prepares with
//! `currentCompiledPolicy()` of its dynamic policy (pre-match, router static rules) and has no
//! starting-policy step. Only one 8fcc403 change is followed: the `sharedBypassPrivate` term of
//! `sharedBypassFlowCachePossible` (K2-1a), so bypass-private-address alone no longer leaves the
//! bypass flow cache at 1 entry (each private-destination packet was re-decided through the LPM).
//! Reference NetProxy: it ships e04d310 and does not depend on a dynamically compiled policy;
//! stability first. The whole dynamic policy (B2) is a separate project: removing only the starting
//! policy without it would proxy traffic that must bypass. Registered in docs/port-baseline-diff.md.

use std::net::IpAddr;

use core_ebpf_config::policy::{CidrDecision, CompiledPolicy};
use core_ebpf_config::Prefix;

use crate::error::join;
use crate::shared_backend_prod::SharedRewriteConfig;
use crate::shared_dataplane_prod::{shared_map_capacity, SharedMapCapacity};
use crate::shared_dataplane_prod::{PrepareBackendFn, SharedPacketRewriteHookFns};
use crate::TcError;

/// K2-6: shared_rewrite.go:178.
pub const REMAINED_OPEN: &str = "shared packet-rewrite runtime remained open after close";

/// What `sharedRewrite` calls on its data plane (`sharedKernelRuntime`).
pub trait SharedKernelRuntime {
    fn reconcile(&mut self, interfaces: &[String], host_addresses: &[IpAddr]) -> Result<(), TcError>;
    fn close(&mut self) -> Result<(), TcError>;
    fn is_closed(&self) -> bool;
    /// `State().Enabled`
    fn enabled(&self) -> bool;
    /// `sharedBackendInstance() != nil`
    fn has_backend(&self) -> bool;
    /// K2-8: `sharedBackendInstance()` as the shared listeners read it.
    fn flow_backend(&self) -> Option<std::sync::Arc<dyn crate::shared_backend_ops::SharedFlowBackend>> {
        None
    }
    /// SH3 ([`crate::owner_resources`]): diagnostics_api.go:90-92 `shared.sharedBackendInstance()`
    /// as a kernel-runtime owner: its resources, nothing without a backend (a nil owner).
    fn runtime_resources(&self) -> crate::runtime_resources::RuntimeResources {
        Default::default()
    }
}

/// K2-8: the shared data plane as both its owners see it: `sharedRewrite` ([`SharedKernelRuntime`])
/// and the interface loop ([`crate::interfaces::SharedDataPlaneOps`]), so the one runtime the
/// lifecycle starts is the one the loop reconciles (review §153 K2).
pub trait SharedPlaneRuntime: crate::interfaces::SharedDataPlaneOps + SharedKernelRuntime + Send {}

impl<T: crate::interfaces::SharedDataPlaneOps + SharedKernelRuntime + Send> SharedPlaneRuntime for T {}

/// K2-8: shared_runtime.go:9-17 (`sharedKernelRuntime = kernelRuntime.SharedPacketRewriteRuntime`).
impl<K, B> SharedKernelRuntime for crate::shared_dataplane::SharedRewriteRuntime<K, B>
where
    K: crate::shared_dataplane::SharedRewriteKernel,
    B: crate::shared_dataplane::SharedRewriteBackendOps,
{
    fn reconcile(&mut self, interfaces: &[String], host_addresses: &[IpAddr]) -> Result<(), TcError> {
        crate::interfaces::SharedDataPlaneOps::reconcile(self, interfaces, host_addresses)
    }
    fn close(&mut self) -> Result<(), TcError> {
        crate::shared_dataplane::SharedRewriteRuntime::close(self)
    }
    fn is_closed(&self) -> bool {
        crate::shared_dataplane::SharedRewriteRuntime::is_closed(self)
    }
    fn enabled(&self) -> bool {
        self.plane.enabled
    }
    fn has_backend(&self) -> bool {
        self.plane.backend.is_some()
    }
    fn flow_backend(&self) -> Option<std::sync::Arc<dyn crate::shared_backend_ops::SharedFlowBackend>> {
        self.plane.backend.as_ref().and_then(|b| b.flow_backend())
    }
    fn runtime_resources(&self) -> crate::runtime_resources::RuntimeResources {
        self.plane.backend.as_ref().map(|b| b.runtime_resources()).unwrap_or_default()
    }
}

/// The inbound's parts `sharedRewrite` drives.
pub trait SharedRewriteParts {
    type Runtime: SharedKernelRuntime;
    /// `startListeners`
    fn start_listeners(&mut self) -> Result<(), TcError>;
    /// `closeListeners`
    fn close_listeners(&mut self) -> Result<(), TcError>;
    /// `listeners.isClosed()`
    fn listeners_closed(&self) -> bool;
    /// `newSharedKernelRuntime(s.kernelRuntimeHooks(), s.tcPriority)`
    fn new_runtime(&mut self, priority: u16) -> Self::Runtime;
    /// `startFlowJanitor`
    fn start_janitor(&mut self);
    /// `stopFlowJanitor`
    fn stop_janitor(&mut self);
    /// `udpNat.Close()` (only called when there is a UDP NAT service)
    fn close_udp_nat(&mut self) -> Result<(), TcError>;
    /// `logger.Debug("eBPF ", ebpfStructuredEvent(event, fields))`
    fn debug(&mut self, event: &str, fields: Vec<(&'static str, String)>);
}

/// The shared options `shared_active` reports (shared_rewrite.go:137-147).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SharedActiveFields {
    pub allow_default_upstream_interface: bool,
    pub listener_port: u16,
    pub dns_mode: String,
    pub ipv6: bool,
    pub bypass_private_address: bool,
    pub source_cidr_include: usize,
    pub source_cidr_exclude: usize,
    pub source_mac_include: usize,
    pub source_mac_exclude: usize,
}

/// `sharedRewrite`.
pub struct SharedRewrite<P: SharedRewriteParts> {
    pub interfaces: Vec<String>,
    pub map_capacity: SharedMapCapacity,
    pub tc_priority: u16,
    /// `udpNat != nil`
    pub udp_nat: bool,
    pub parts: P,
    data_plane: Option<P::Runtime>,
}

/// K2-1 inputs (`inbound` fields and `option.EBPFSharedOptions`).
#[derive(Debug, Clone, Default)]
pub struct SharedRewriteOptions {
    pub interfaces: Vec<String>,
    pub android: bool,
    /// `inbound.sharedBypassPrivate` (8fcc403 shared_rewrite.go:70, E1-B1)
    pub bypass_private: bool,
    pub bypass_rule_sets: usize,
    pub include_source_cidr: usize,
    pub exclude_source_cidr: usize,
    pub include_mac: usize,
    pub exclude_mac: usize,
    pub tc_priority: u16,
    pub enable_udp: bool,
}

impl SharedRewriteOptions {
    /// K2-1a (E1-B1): whether the shared bypass flow cache can be used, so the bypass map gets its
    /// full capacity instead of 1 entry: e04d310 shared_rewrite.go:52-57 (rule sets, source CIDR,
    /// source MAC) plus only the `sharedBypassPrivate` term of 8fcc403 shared_rewrite.go:69-75
    /// `sharedBypassFlowCachePossible` (called at :55). The pre-match and router static-rule terms
    /// of 8fcc403 (:73-101) belong to the dynamic policy (B2) and are not followed (see the module
    /// header, "Deviation E1").
    pub fn bypass_flow_cache_possible(&self) -> bool {
        self.bypass_private
            || self.bypass_rule_sets > 0
            || self.include_source_cidr > 0
            || self.exclude_source_cidr > 0
            || self.include_mac > 0
            || self.exclude_mac > 0
    }
}

impl<P: SharedRewriteParts> SharedRewrite<P> {
    /// K2-1: shared_rewrite.go:47-67 `newSharedRewrite` (capacity by K2-1a).
    pub fn new(options: &SharedRewriteOptions, parts: P) -> Self {
        Self {
            interfaces: options.interfaces.clone(),
            map_capacity: shared_map_capacity(options.android, options.bypass_flow_cache_possible()),
            tc_priority: options.tc_priority,
            udp_nat: options.enable_udp,
            parts,
            data_plane: None,
        }
    }

    /// The current data plane (`dataPlaneInstance()`).
    pub fn data_plane(&mut self) -> Option<&mut P::Runtime> {
        self.data_plane.as_mut()
    }

    /// K2-2: shared_rewrite.go:80-95 `Start`.
    pub fn start(&mut self, interface_names: &[String], host_addresses: &[IpAddr]) -> Result<(), TcError> {
        if let Err(e) = self.parts.start_listeners() {
            let close = self.parts.close_listeners().err();
            return Err(join([Some(e), close]).expect("present"));
        }
        let runtime = self.parts.new_runtime(self.tc_priority);
        self.data_plane = Some(runtime);
        let reconciled = self.data_plane.as_mut().expect("just set").reconcile(interface_names, host_addresses);
        if let Err(e) = reconciled {
            let close = self.close().err();
            return Err(join([Some(e), close]).expect("present"));
        }
        self.parts.start_janitor();
        if !self.data_plane.as_ref().is_some_and(|d| d.has_backend()) {
            self.parts.debug("shared_waiting", vec![("interfaces", format!("{:?}", self.interfaces))]);
        }
        Ok(())
    }

    /// K2-5: shared_rewrite.go:128-148 `sharedRewriteReady`.
    pub fn ready(&mut self, attachments: &[String], fields: &SharedActiveFields) {
        if !self.data_plane.as_ref().is_some_and(|d| d.enabled()) {
            return;
        }
        self.parts.start_janitor();
        self.parts.debug(
            "shared_active",
            vec![
                ("attachments", format!("{attachments:?}")),
                ("allow_default_upstream_interface", fields.allow_default_upstream_interface.to_string()),
                ("listener_port", fields.listener_port.to_string()),
                ("dns_mode", fields.dns_mode.clone()),
                ("ipv6", fields.ipv6.to_string()),
                ("bypass_private_address", fields.bypass_private_address.to_string()),
                ("source_cidr_include", fields.source_cidr_include.to_string()),
                ("source_cidr_exclude", fields.source_cidr_exclude.to_string()),
                ("source_mac_include", fields.source_mac_include.to_string()),
                ("source_mac_exclude", fields.source_mac_exclude.to_string()),
            ],
        );
    }

    /// K2-6: shared_rewrite.go:165-187 `Close`.
    pub fn close(&mut self) -> Result<(), TcError> {
        self.parts.stop_janitor();
        let mut close_err = None;
        if let Some(mut dp) = self.data_plane.take() {
            close_err = dp.close().err();
            if !dp.is_closed() {
                self.data_plane = Some(dp);
                return Err(close_err.unwrap_or_else(|| TcError::kernel(REMAINED_OPEN)));
            }
        }
        let listeners = self.parts.close_listeners().err();
        let udp = if self.udp_nat { self.parts.close_udp_nat().err() } else { None };
        join([close_err, listeners, udp]).map_or(Ok(()), Err)
    }

    /// K2-7: shared_rewrite.go:193-200 `IsClosed`.
    pub fn is_closed(&self) -> bool {
        self.data_plane.is_none() && self.parts.listeners_closed()
    }
}

/// K2-3 inputs: the inbound fields `prepareBackend` reads.
#[derive(Debug, Clone, Default)]
pub struct SharedBackendInputs {
    pub listener_port: u16,
    pub enable_tcp: bool,
    pub enable_udp: bool,
    pub redirect_ipv4: Option<Prefix>,
    pub redirect_ipv6: Option<Prefix>,
    /// `sharedRewriteIPv6Enabled()`
    pub ipv6_enabled: bool,
    pub policy: CompiledPolicy,
    pub map_capacity: SharedMapCapacity,
    pub udp_timeout_ns: i64,
    /// `fakeIPICMPReply`
    pub fakeip_icmp_reply: bool,
}

/// K2-3: shared_rewrite.go:98-113, the `SharedPacketRewriteConfig`.
pub fn shared_backend_config(i: &SharedBackendInputs) -> SharedRewriteConfig {
    SharedRewriteConfig {
        listener_port: i.listener_port,
        enable_tcp: i.enable_tcp,
        enable_udp: i.enable_udp,
        redirect_ipv4: i.redirect_ipv4,
        redirect_ipv6: if i.ipv6_enabled { i.redirect_ipv6 } else { None },
        policy: i.policy.clone(),
        map_capacity: i.map_capacity,
        udp_timeout_ns: i.udp_timeout_ns,
        icmp_echo_reply: i.fakeip_icmp_reply,
    }
}

/// K2-4: shared_rewrite.go:114-126: `prepare` is PrepareSharedPacketRewrite, `starting` the
/// inbound's `sharedStartingPolicy()`, `update` UpdateDestinationDecisions, `close` Close.
pub fn prepare_shared_backend<B>(
    config: &SharedRewriteConfig,
    prepare: impl FnOnce(&SharedRewriteConfig) -> Result<B, TcError>,
    starting: impl FnOnce() -> Result<Vec<CidrDecision>, TcError>,
    update: impl FnOnce(&mut B, &[CidrDecision]) -> Result<bool, TcError>,
    close: impl FnOnce(&mut B) -> Result<(), TcError>,
) -> Result<B, TcError> {
    let mut backend = prepare(config)?;
    let result = match starting() {
        Ok(policy) => update(&mut backend, &policy).map(drop),
        Err(e) => Err(e),
    };
    match result {
        Ok(()) => Ok(backend),
        Err(e) => {
            let c = close(&mut backend).err();
            Err(join([Some(e), c]).expect("present"))
        }
    }
}

/// K3-1: what a hook queued for the inbound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SharedHookEvent {
    PurgeUserspaceFlow,
    Ready(Vec<String>),
    WarnFlowPurge { interface: String, error: TcError },
}

/// K3-1: shared_runtime.go:19-28 `kernelRuntimeHooks`: the factory as given, the other three
/// queue a [`SharedHookEvent`] on `events` (a closed receiver drops it).
pub fn kernel_runtime_hooks<B>(
    prepare_backend: PrepareBackendFn<B>,
    events: std::sync::mpsc::Sender<SharedHookEvent>,
) -> SharedPacketRewriteHookFns<B> {
    let purge = events.clone();
    let ready = events.clone();
    let warn = events;
    SharedPacketRewriteHookFns {
        prepare_backend: Some(prepare_backend),
        purge_userspace_flow: Some(Box::new(move || {
            let _ = purge.send(SharedHookEvent::PurgeUserspaceFlow);
        })),
        ready: Some(Box::new(move |attachments| {
            let _ = ready.send(SharedHookEvent::Ready(attachments));
        })),
        warn_flow_purge: Some(Box::new(move |interface: &str, error: &TcError| {
            let _ = warn.send(SharedHookEvent::WarnFlowPurge { interface: interface.to_owned(), error: error.clone() });
        })),
    }
}

/// K3-4: shared_runtime.go:25.
pub fn flow_purge_warning(interface: &str, error: &TcError) -> String {
    format!("purge shared packet-rewrite state for {interface}: {error}")
}

impl<P: SharedRewriteParts> SharedRewrite<P> {
    /// K3-2..K3-4: apply one queued hook event: `purge_udp` is `udpNat.Purge` (called only with a
    /// UDP NAT service), `warn` the janitor limiter's warn.
    pub fn handle_hook_event(
        &mut self,
        event: SharedHookEvent,
        fields: &SharedActiveFields,
        purge_udp: impl FnOnce(),
        warnings: &core_ebpf_config::warning_limiter::WarningLimiter,
        log: impl FnOnce(String),
    ) {
        match event {
            SharedHookEvent::PurgeUserspaceFlow => {
                if self.udp_nat {
                    purge_udp();
                }
            }
            SharedHookEvent::Ready(attachments) => self.ready(&attachments, fields),
            SharedHookEvent::WarnFlowPurge { interface, error } => {
                warnings.warn(&flow_purge_warning(&interface, &error), log)
            }
        }
    }
}

#[cfg(test)]
#[path = "shared_rewrite_tests.rs"]
mod tests;

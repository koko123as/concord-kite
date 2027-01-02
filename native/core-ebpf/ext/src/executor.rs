//! The 25 stages of sing-box `protocol/ebpf/lifecycle_start.go::startInbound`
//! (`core_ebpf_runtime_core::start::StartStage::ORDER`), run by `start::start_inbound`.
//!
//! Wired here: the stages that need no data plane of their own (the default-interface warning
//! reset, the Android UID policy, the action policy, the kernel probe, the process tracker, the
//! bypass rule sets, the startup summary), the TC interface monitor (b.8, [`crate::interfaces`]),
//! and the TC stages of B2d ([`crate::tc_dataplane`], docs/next-gaps/06): the previous TC data
//! plane, the TC listeners, the TC data plane, `Enable` and the assignment janitor; the shared
//! packet-rewrite data plane (B6, [`crate::shared_rewrite_prod`]). The cgroup, local route and UDP
//! reply stages (B1c / B1d, docs/next-gaps/03) refuse with
//! [`not_wired`] until their crates land, so a listener that needs them fails to start instead of
//! running without a data plane. A production TC start still fails at PrepareTC until the TC
//! objects are built into the binary (docs/next-gaps/06 N3).

use std::sync::{Arc, Mutex};

use concord_common::ext::{EngineEvent, ListenerDeps};
use core_ebpf_config::action_policy::{CompiledActionPolicy, PolicyInputs};
use core_ebpf_config::bypass_rule_set::{BypassRuleSetScopes, BypassRuleSets, ScopeState};
use core_ebpf_config::config::LocalUidPolicy;
use core_ebpf_config::inbound::InboundSpec;
use core_ebpf_config::kernel_probe as probe_cfg;
use core_ebpf_config::prefix::Prefix;
use core_ebpf_config::warning_limiter::WarningLimiter;
use core_ebpf_runtime_core::kernel::{ProbeLevel, ProbeReport, ProbeStatus};
use core_ebpf_runtime_core::lifecycle::{Resource, Resources};
use core_ebpf_runtime_core::start::{
    check_kernel_capabilities, KernelProbeDataPlane, KernelProbeMode, KernelProbeOptions, RuntimeState, StartConfig,
    StartExecutor, StartStage,
};
use core_ebpf_selfbypass::process_tracker::{
    Decision as TrackerDecision, ProcessTracker, ProcessTrackerConfig, UidDecision as TrackerUidDecision,
};
use core_ebpf_tc::bypass_host::{NotifySlot, RuleSetHost};
use core_ebpf_tc::destination_backend::rule_set_backend_provider;
use core_ebpf_tc::rtnl_monitor::{DefaultInterfaceMonitor, NetworkUpdateMonitor};

use crate::android::{android_users, PackagesList};
use crate::interfaces::{
    default_lookup, monitor_log, InboundWorkers, Interfaces, SharedInterfaces, TcInterfaceMonitor, WorkersResource,
};
use crate::socket_hook::Tracker;

/// The error of a start stage whose data plane is not ported yet.
pub fn not_wired(stage: StartStage) -> String {
    format!("eBPF {stage:?}: not available in this build")
}

/// What the start stages leave on the listener (sing-box `Inbound` fields they write).
#[derive(Default)]
pub struct StartState {
    /// android_uid.go::resolveAndroidUIDPolicy writes `i.localPolicy`.
    pub local_policy: Option<LocalUidPolicy>,
    /// The rule-set callbacks (inbound_policy.go:86-87 `RegisterCallback`): the engine callback.
    pub subscriptions: Vec<concord_common::ext::Subscription>,
    /// lifecycle_start.go:82-86 `i.compiledPolicy` (with `localInitialDestinations` /
    /// `sharedInitialDestinations`, action_policy.go:168-169).
    pub compiled_policy: Option<CompiledActionPolicy>,
    /// inbound.go:106 `policyWarnings`: the one limiter of the rule sets' worker and the loop.
    pub policy_warnings: Arc<WarningLimiter>,
    /// `notifyTCInterfaceUpdate` for the rule sets' worker: set while the interface loop runs.
    pub notify: NotifySlot,
    /// What `lifecycleAccess` guards for the TC interface loop (b.8): the monitor state and the
    /// data plane slots.
    pub interfaces: Option<SharedInterfaces>,
    /// The janitor and the interface monitor (`stopInboundWorkers`), closed before every hook.
    pub workers: Arc<Mutex<InboundWorkers>>,
    workers_registered: bool,
    /// The default-interface monitor `currentDefaultInterfaceName` reads (sing-box reads the core's
    /// `networkManager.InterfaceMonitor()`, which concord does not have): created on first use and
    /// kept for the listener's life, so a failed check keeps the last default (review O3).
    default_interface: Option<Arc<DefaultInterfaceMonitor>>,
    /// DP-1: the network monitor the default-interface monitor above runs on once started
    /// (`StartState::listener_network`): one pair per listener, shared by the TC interface
    /// monitor and the network reset (sing-box's `NetworkManager` owns one pair per box,
    /// route/network.go:132-153).
    network_monitor: Option<Arc<NetworkUpdateMonitor>>,
    /// DP-1: the engine reset armed on the pair once the inbound started
    /// ([`crate::network_reset`]).
    network_reset: Option<crate::network_reset::NetworkReset>,
    /// `i.tcListeners` (L2–L10).
    pub tc_listeners: crate::tc_dataplane::TcListeners,
    /// `i.tcNamespace`
    pub tc_namespace: Arc<Mutex<Option<Arc<core_ebpf_tc::delivery_prod::TcNamespace>>>>,
    /// `i.processTracker` (D4 closes it before retrying without process tracking).
    pub process_tracker: crate::tc_dataplane::SharedTracker,
    /// `tcBackend()` under its own lock (shared with [`Interfaces::tc_backend`], review §113).
    pub tc_backend: core_ebpf_tc::tc_start::CurrentTcBackend,
    /// `backend` of this `startInbound` (lifecycle_start.go:118), for `EnableTcBackend` (D7).
    pub started_backend: Option<Arc<core_ebpf_tc::backend::TcBackend>>,
    /// The sweep counters the listener's diagnostics read (tc_maintenance M4).
    pub sweep_diagnostics: Arc<core_ebpf_tc::sweep_diagnostics::TcSweepDiagnostics>,
    /// The listener's name, the inbound its TC connections carry (b.4, `crate::tc_conn`).
    pub listener_name: String,
    /// `i.counters` assignment-lookup fields (counters.go:30-38).
    pub lookup_counters: Arc<core_ebpf_tc::tc_conn::AssignmentLookupCounters>,
    /// `i.tcpWarnings` / `i.udpWarnings` the TC connections use.
    pub conn_warnings: Arc<core_ebpf_tc::tc_conn::TcConnWarnings>,
    /// The started UDP path's NAT, client table and reply sockets `GET /ebpf` reads (N1–N5).
    pub udp_stats: crate::tc_udp::TcUdpStats,
    /// `i.udpNat` / `i.udpClientTable` (inbound.go:81, :422-424): the one local UDP NAT and client
    /// table the TC paths (local, shared socket_assign) and the local cgroup path share (LN1-LN4).
    pub local_udp: crate::local_udp_nat::LocalUdpNat,
    /// `i.redirectIPv4Prefix` / `i.redirectIPv6Prefix` as the initialize phase selected them
    /// (redirect_route.go:14-37), for `setupLocalRoutes`.
    pub redirect: Option<core_ebpf_config::redirect::RedirectPrefixes>,
    /// The cgroup backend's UDP side and the recovery queue overflow counters
    /// ([`crate::cgroup_udp`]).
    pub cgroup_udp: crate::cgroup_udp::CgroupUdpState,
    /// A3 E: `i.listeners` of the cgroup data plane (host namespace).
    pub cgroup_listeners: crate::cgroup_dataplane::CgroupListeners,
    /// A3 E: `i.cgroupBackendInstance()` for the connections and the attach.
    pub cgroup_backend: crate::cgroup_dataplane::CurrentCgroupBackend,
    /// A3 E: the cgroup loader's bpffs directory, kept while the backend lives.
    pub cgroup_pins: Option<core_ebpf_tc::pin_dir::ReplacementPinDir>,
    /// B6: `i.sharedRewrite` (lifecycle_resources.go:141-164).
    pub shared_rewrite: crate::shared_rewrite::SharedRewriteOwner<crate::shared_rewrite_prod::ProdSharedParts>,
    /// B6: `sharedRewrite.listeners`.
    pub shared_listeners: crate::shared_rewrite_prod::SharedListeners,
    /// B6 PB2: the shared rewrite's current backend for the shared rule sets, apart from the
    /// interface lock (the factory sets it).
    pub shared_policy_backend: crate::shared_rewrite_prod::SharedBackendSlot,
    /// `i.sharedDestinationPolicy` (inbound_policy.go:287-292), the rule sets' host writes it.
    pub shared_destination_policy: Arc<Mutex<Vec<core_ebpf_config::policy::CidrDecision>>>,
    /// B6 SU-E7: the started shared UDP path's table and NAT `GET /ebpf` reads.
    pub shared_udp_stats: crate::shared_udp::SharedUdpStats,
}

/// L11 (review §142): the accept loops route each connection on the engine's tokio runtime
/// (`go handleTCPConnection`, tc_connection.go:29-56). Without one, no accepted connection could
/// ever be routed, so the start stage fails (and the start rolls back) instead of leaving
/// listeners that accept and never route.
pub(crate) fn tc_accept_runtime() -> Result<tokio::runtime::Handle, String> {
    tokio::runtime::Handle::try_current()
        .map_err(|e| format!("start eBPF TC listeners: no runtime to route connections on: {e}"))
}

impl StartState {
    /// inbound_policy.go:101-106 `stopBypassRuleSets` (lifecycle_close.go:88-93): the rule-set
    /// callbacks go, then the worker and the scopes stop.
    pub fn stop_policy(&mut self) {
        self.subscriptions.clear();
        let bypass = self.workers.lock().unwrap_or_else(|e| e.into_inner()).bypass.take();
        if let Some(bypass) = bypass {
            bypass.stop();
        }
    }
}

/// `ruleSet.ExtractIPSet()` of an engine rule provider (inbound_policy.go:245-252); a provider the
/// engine no longer has reads as empty.
pub fn engine_ip_set(deps: &ListenerDeps, tag: &str) -> Vec<Prefix> {
    match deps.engine.rule_provider(tag) {
        Some(provider) => {
            provider.destination_cidrs().into_iter().filter_map(|(addr, bits)| Prefix::new(addr, bits)).collect()
        }
        None => Vec::new(),
    }
}

/// One instance's stage runner (sing-box: the `*Inbound` receiver of `startInbound`).
pub struct EbpfExecutor<'a> {
    pub spec: &'a InboundSpec,
    pub deps: &'a ListenerDeps,
    pub self_bypass: Option<&'a Tracker>,
    pub state: &'a mut StartState,
    pub runtime: RuntimeState,
}

/// The StartConfig of a spec: the fields of sing-box's `Inbound` the stage selection reads.
pub fn start_config(spec: &InboundSpec, deps: &ListenerDeps) -> StartConfig {
    use core_ebpf_config::config::DataPlaneKind;
    use core_ebpf_runtime_core::start::{LocalDataPlane, PolicyInputs as RtPolicy, SharedDataPlane};
    let local = match spec.data_planes.local {
        DataPlaneKind::SocketAssign => LocalDataPlane::SocketAssign,
        DataPlaneKind::Cgroup => LocalDataPlane::Cgroup,
        _ => LocalDataPlane::Off,
    };
    let shared = match spec.data_planes.shared {
        DataPlaneKind::SocketAssign => SharedDataPlane::SocketAssign,
        DataPlaneKind::PacketRewrite => SharedDataPlane::PacketRewrite,
        _ => SharedDataPlane::Off,
    };
    let policy = &spec.local_policy;
    StartConfig {
        local,
        shared,
        enable_tcp: spec.enable_tcp,
        enable_udp: spec.enable_udp,
        local_ipv6: spec.local_ipv6,
        shared_ipv6: spec.shared_ipv6,
        android_uid_options: spec.android_uid_options.is_some(),
        router_needs_find_process: deps.engine.need_find_process(),
        // concord has no platform connection-owner finder (sing-box PlatformInterface).
        use_platform_process_finder: false,
        shared_interfaces: spec.shared_options.interface.clone(),
        cgroup_path: spec.data_planes.cgroup_path.clone(),
        policy: RtPolicy {
            // e04d310 needLPMPolicy (lifecycle_start.go:564-587): the inbound's own options only (no pre-match, B4)
            local_bypass_exclude: spec.local_bypass_exclude.len(),
            shared_bypass_exclude: spec.shared_bypass_exclude.len(),
            local_bypass_private: policy.bypass_private_address,
            shared_bypass_private: spec.shared_bypass_private,
            local_include_uid: policy.include_uid.len(),
            local_include_uid_configured: policy.include_uid_configured,
            local_exclude_uid: policy.exclude_uid.len(),
            shared_include_source_cidr: spec.shared_options.include_source_cidr.len(),
            shared_exclude_source_cidr: spec.shared_options.exclude_source_cidr.len(),
            shared_include_mac: spec.shared_include_mac.len(),
            shared_exclude_mac: spec.shared_exclude_mac.len(),
            local_bypass_port: spec.local_bypass_port.len(),
            shared_bypass_port: spec.shared_bypass_port.len(),
            local_dns_off: spec.local_dns_mode == "off",
            shared_dns_off: spec.shared_dns_mode == "off",
            local_bypass_rule_sets: !spec.local_bypass_rule_set.is_empty(),
            shared_bypass_rule_sets: !spec.shared_bypass_rule_set.is_empty(),
            fake_ip_ipv4: spec.fakeip_v4.is_some(),
            fake_ip_ipv6: spec.fakeip_v6.is_some(),
            fake_ip_icmp_reply: spec.fakeip_icmp_reply,
        },
    }
}

/// action_policy.go `Inbound` fields → the compiler's inputs.
pub fn policy_inputs(spec: &InboundSpec, local_policy: &LocalUidPolicy) -> PolicyInputs {
    PolicyInputs {
        data_planes: spec.data_planes.clone(),
        enable_tcp: spec.enable_tcp,
        enable_udp: spec.enable_udp,
        local_dns_mode: spec.local_dns_mode.to_string(),
        shared_dns_mode: spec.shared_dns_mode.to_string(),
        local_ipv6: spec.local_ipv6,
        shared_ipv6: spec.shared_ipv6,
        local_policy: local_policy.clone(),
        shared_bypass_private: spec.shared_bypass_private,
        local_bypass_port: spec.local_bypass_port.clone(),
        shared_bypass_port: spec.shared_bypass_port.clone(),
        local_bypass_exclude: spec.local_bypass_exclude.clone(),
        shared_bypass_exclude: spec.shared_bypass_exclude.clone(),
        shared_include_source_cidr: spec.shared_options.include_source_cidr.clone(),
        shared_exclude_source_cidr: spec.shared_options.exclude_source_cidr.clone(),
        shared_include_mac: spec.shared_include_mac.clone(),
        shared_exclude_mac: spec.shared_exclude_mac.clone(),
        fakeip_v4: spec.fakeip_v4,
        fakeip_v6: spec.fakeip_v6,
        fakeip_icmp_reply: spec.fakeip_icmp_reply,
        local_has_rule_sets: !spec.local_bypass_rule_set.is_empty(),
        shared_has_rule_sets: !spec.shared_bypass_rule_set.is_empty(),
    }
}

/// K2-1 inputs of `newSharedRewrite` from the inbound: shared_rewrite.go:47-67, with
/// `bypass_private` for the `sharedBypassPrivate` term of 8fcc403 shared_rewrite.go:69-75 (K2-1a,
/// E1-B1).
pub fn shared_rewrite_options(spec: &InboundSpec) -> core_ebpf_tc::shared_rewrite::SharedRewriteOptions {
    core_ebpf_tc::shared_rewrite::SharedRewriteOptions {
        interfaces: spec.shared_options.interface.clone(),
        android: cfg!(target_os = "android"),
        bypass_private: spec.shared_bypass_private,
        bypass_rule_sets: spec.shared_bypass_rule_set.len(),
        include_source_cidr: spec.shared_options.include_source_cidr.len(),
        exclude_source_cidr: spec.shared_options.exclude_source_cidr.len(),
        include_mac: spec.shared_include_mac.len(),
        exclude_mac: spec.shared_exclude_mac.len(),
        tc_priority: spec.tc_priority,
        enable_udp: spec.enable_udp,
    }
}

fn plane_str(p: Option<KernelProbeDataPlane>) -> String {
    match p {
        Some(KernelProbeDataPlane::SocketAssign) => "socket_assign",
        Some(KernelProbeDataPlane::Cgroup) => "cgroup",
        Some(KernelProbeDataPlane::PacketRewrite) => "packet_rewrite",
        None => "",
    }
    .to_string()
}

/// lifecycle_start.go::checkKernelCapabilities → `commonEBPF.ProbeKernel` (the config crate's port,
/// on `core_ebpf_probe::SystemProber`), its report as runtime-core's.
pub fn probe_kernel(o: &KernelProbeOptions) -> Result<ProbeReport, String> {
    let options = probe_cfg::KernelProbeOptions {
        mode: Some(
            match o.mode {
                KernelProbeMode::All => "all",
                KernelProbeMode::Local => "local",
                KernelProbeMode::Shared => "shared",
            }
            .to_string(),
        ),
        local_data_plane: plane_str(o.local_data_plane),
        shared_data_plane: plane_str(o.shared_data_plane),
        network: o.network.iter().map(|s| s.to_string()).collect(),
        interface_names: o.interface_names.clone(),
        local_interface: o.local_interface.clone(),
        cgroup_path: o.cgroup_path.clone(),
        enable_ipv6: o.enable_ipv6,
        need_lpm_policy: o.need_lpm_policy,
        need_process_tracking: o.need_process_tracking,
        verify_object_load: false,
        icmp_echo_reply: o.icmp_echo_reply,
    };
    let report =
        probe_cfg::probe_kernel(&options, &mut core_ebpf_probe::SystemProber::<core_ebpf_probe::NoObjects>::default())?;
    let mut out = ProbeReport::default();
    for f in &report.findings {
        let status = match f.status {
            probe_cfg::KernelProbeStatus::Pass => ProbeStatus::Pass,
            probe_cfg::KernelProbeStatus::Warn => ProbeStatus::Warn,
            probe_cfg::KernelProbeStatus::Fail => ProbeStatus::Fail,
            probe_cfg::KernelProbeStatus::Unknown => ProbeStatus::Unknown,
        };
        let level = match f.importance {
            probe_cfg::KernelProbeImportance::Required => ProbeLevel::Required,
            probe_cfg::KernelProbeImportance::Performance => ProbeLevel::Performance,
        };
        out.add(status, &f.scope, level, &f.feature, &f.detail);
    }
    Ok(out)
}

/// The process tracker as a closeable dependency (lifecycle_close.go::closeProcessTrackerOwner).
pub struct TrackerResource(pub ProcessTracker);

impl Resource for TrackerResource {
    fn name(&self) -> &str {
        "eBPF process tracker"
    }
    fn close(&mut self) -> Result<(), String> {
        let err = self.0.close().err().map(|e| e.to_string());
        if self.0.is_closed() {
            return err.map_or(Ok(()), Err);
        }
        Err(err.unwrap_or_else(|| "eBPF process tracker remained open after close".into()))
    }
}

impl EbpfExecutor<'_> {
    fn local_policy(&self) -> &LocalUidPolicy {
        self.state.local_policy.as_ref().unwrap_or(&self.spec.local_policy)
    }

    /// android_uid.go::resolveAndroidUIDPolicy: once per start, from `packages.list` and
    /// `/data/user`.
    fn resolve_android_uid_policy(&mut self) -> Result<(), String> {
        let Some(options) = &self.spec.android_uid_options else { return Ok(()) };
        let mut policy = self.spec.local_policy.clone();
        let packages = PackagesList::read();
        let users = android_users();
        let log = core_ebpf_config::android_uid::resolve_android_uid_policy(
            options,
            &mut policy,
            packages.as_ref().map(|p| p as &dyn core_ebpf_config::android_uid::PackageManager),
            users.as_deref(),
        )
        .map_err(|e| e.to_string())?;
        for line in log.warn {
            tracing::warn!("{line}");
        }
        for line in log.debug {
            tracing::debug!("{line}");
        }
        self.state.local_policy = Some(policy);
        Ok(())
    }

    /// lifecycle_start.go:82-86: `compileActionPolicy` (action_policy.go:118-171) from the inbound's
    /// own options; its initial destinations start the bypass rule sets.
    fn compile_action_policy(&mut self) -> Result<(), String> {
        let compiled =
            policy_inputs(self.spec, self.local_policy()).compile_action_policy().map_err(|e| e.to_string())?;
        self.state.compiled_policy = Some(compiled);
        Ok(())
    }

    /// lifecycle_start.go:122-124 `startBypassRuleSets` (inbound_policy.go:78-99): the engine
    /// callback (each provider's `RegisterCallback(updateRuleSet(shared))`, :86-87), then both scopes'
    /// startup refresh and the worker. A failed start leaves nothing running; the stage's error is
    /// `initialize TC eBPF bypass-rule-set: ...` (lifecycle_start.go:123, the field kebab-case).
    fn start_bypass_rule_sets(&mut self, resources: &mut Resources) -> Result<(), String> {
        self.state.stop_policy();
        let Some(compiled) = &self.state.compiled_policy else {
            return Err("eBPF action policy is not compiled".into());
        };
        let local = ScopeState {
            rule_sets: self.spec.local_bypass_rule_set.clone(),
            initial: compiled.local_initial_destinations.clone(),
            ..Default::default()
        };
        let shared = ScopeState {
            rule_sets: self.spec.shared_bypass_rule_set.clone(),
            initial: compiled.shared_initial_destinations.clone(),
            ..Default::default()
        };
        let deps = self.deps.clone();
        let mut host = RuleSetHost::new(
            Box::new(move |tag: &str| engine_ip_set(&deps, tag)),
            Arc::new(|line: String| tracing::warn!("{line}")),
            self.state.policy_warnings.clone(),
            self.state.notify.clone(),
        );
        // B6 SP4: the shared rewrite's starting policy reads what the rule sets publish
        host.shared_destination_policy = self.state.shared_destination_policy.clone();
        // inbound_policy.go:49-69 `policyBackends`: the current TC backend (CurrentTcBackend's lock
        // only, review §113) first, for a scope whose data plane is socket_assign; then the shared
        // rewrite's backend for the shared scope (B6 PB2, its own slot); cgroup follows once wired.
        let shared_rewrite = self.spec.data_planes.shared == core_ebpf_config::config::DataPlaneKind::PacketRewrite;
        let shared_backend = self.state.shared_policy_backend.clone();
        host.backends = Some(rule_set_backend_provider(
            self.state.tc_backend.clone(),
            self.spec.data_planes.local == core_ebpf_config::config::DataPlaneKind::SocketAssign,
            self.spec.data_planes.shared == core_ebpf_config::config::DataPlaneKind::SocketAssign,
            Box::new(move |shared| {
                let current = shared_backend.lock().unwrap_or_else(|e| e.into_inner()).clone();
                core_ebpf_tc::shared_destination_backend::shared_rewrite_policy_backends(
                    current,
                    shared,
                    shared_rewrite,
                )
            }),
        ));
        let bypass = BypassRuleSets::new(BypassRuleSetScopes::new(local, shared), host);
        let (local_sets, shared_sets) =
            (self.spec.local_bypass_rule_set.clone(), self.spec.shared_bypass_rule_set.clone());
        let callback = bypass.clone();
        let sub = self.deps.engine.subscribe(Box::new(move |event| {
            // e04d310 registers only rule-set callbacks (no route rule status one)
            if let EngineEvent::RuleProviderUpdated { name } = event {
                if local_sets.contains(&name) {
                    callback.update_rule_set(false);
                }
                if shared_sets.contains(&name) {
                    callback.update_rule_set(true);
                }
            }
        }));
        if let Err(e) = bypass.start() {
            drop(sub);
            return Err(e.to_string());
        }
        self.state.subscriptions.push(sub);
        self.state.workers.lock().unwrap_or_else(|e| e.into_inner()).bypass = Some(bypass);
        self.register_workers(resources);
        Ok(())
    }

    /// lifecycle_start.go::startProcessTracker.
    fn start_process_tracker(&mut self, resources: &mut Resources) -> Result<(), String> {
        // lifecycle_start.go startProcessTracker: none while one is held (`i.processTracker != nil`)
        if !self.spec.data_planes.local_enabled()
            || !self.deps.engine.need_find_process()
            || self.state.process_tracker.lock().unwrap_or_else(|e| e.into_inner()).is_some()
        {
            return Ok(());
        }
        let (decisions, default) = policy_inputs(self.spec, self.local_policy()).compile_process_uid_policy();
        let metadata_map_fd = self.self_bypass.and_then(|t| t.registry().prepared_map_fd().ok());
        let config = ProcessTrackerConfig {
            enable_tcp: self.spec.enable_tcp,
            enable_udp: self.spec.enable_udp,
            enable_ipv6: self.spec.local_ipv6,
            uid_decisions: decisions
                .iter()
                .map(|d| TrackerUidDecision { start: d.start, end: d.end, action: TrackerDecision(d.action.0) })
                .collect(),
            default: TrackerDecision(default.0),
            metadata_map_fd,
        };
        let kernel = core_ebpf_selfbypass::real::SysKernel::default();
        match ProcessTracker::attach(&kernel, &config, std::env::consts::OS) {
            Ok(tracker) => {
                // lifecycle_start.go startProcessTracker: `i.setProcessTracker(tracker)`; the slot
                // is shared with startTCDataPlane's retry (D4)
                *self.state.process_tracker.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(tracker));
                resources
                    .dependencies
                    .push(Box::new(crate::tc_dataplane::TrackerSlotResource(self.state.process_tracker.clone())));
                Ok(())
            }
            Err((Some(partial), e)) => {
                resources.dependencies.push(Box::new(TrackerResource(partial)));
                Err(format!("rollback partial eBPF process tracker: {e}"))
            }
            Err((None, e)) => {
                tracing::debug!("eBPF cgroup process tracking unavailable; using userspace process search: {e}");
                Ok(())
            }
        }
    }
}

impl EbpfExecutor<'_> {
    /// The interface loop's state, created on first use with the spec's topology options.
    fn interfaces(&mut self) -> SharedInterfaces {
        use core_ebpf_config::config::DataPlaneKind;
        let spec = self.spec;
        let tc_backend = self.state.tc_backend.clone();
        self.state
            .interfaces
            .get_or_insert_with(|| {
                Arc::new(Mutex::new(Interfaces {
                    state: core_ebpf_tc::interfaces::TcInterfaceState::new(
                        spec.data_planes.local == DataPlaneKind::SocketAssign,
                        spec.shared_options.interface.clone(),
                        spec.shared_allow_default_upstream_interface,
                        spec.data_planes.shared == DataPlaneKind::PacketRewrite,
                    ),
                    tc: None,
                    shared: None,
                    maintenance: None,
                    tc_backend,
                    shared_reconcile_failures: Default::default(),
                    udp_resets: Default::default(),
                    cgroup: None,
                    cgroup_recovery: Default::default(),
                    fakeip_icmp_route: crate::fakeip_icmp_route::LocalFakeIpIcmpRoute {
                        fakeip_icmp_reply: spec.fakeip_icmp_reply,
                        local_ipv6: spec.local_ipv6,
                        fakeip_v6: spec.fakeip_v6,
                    },
                }))
            })
            .clone()
    }

    /// The workers resource, registered once ahead of every hook (`closeResources` stops the
    /// inbound workers first).
    fn register_workers(&mut self, resources: &mut Resources) {
        if !self.state.workers_registered {
            self.state.workers_registered = true;
            resources.hooks.insert(0, Box::new(WorkersResource(self.state.workers.clone())));
        }
    }

    /// interface_events.go::startTCInterfaceMonitor, with the bypass rule-set retry of each round
    /// (interface_reconcile.go:95-96; no backend target until B2d).
    fn start_tc_interface_monitor(&mut self, resources: &mut Resources) -> Result<(), String> {
        let interfaces = self.interfaces();
        let rule_sets = self.state.workers.lock().unwrap_or_else(|e| e.into_inner()).bypass.clone();
        let shared = self.state.listener_network("TC eBPF network monitor")?;
        let monitor = TcInterfaceMonitor::start(
            interfaces,
            self.deps,
            shared,
            rule_sets,
            self.state.policy_warnings.clone(),
            self.state.notify.clone(),
        )?;
        self.state.workers.lock().unwrap_or_else(|e| e.into_inner()).monitor = Some(monitor);
        self.register_workers(resources);
        Ok(())
    }
}

impl EbpfExecutor<'_> {
    /// lifecycle_start.go:118 `socketAssignIPv6Enabled` (inbound.go:201-203).
    fn socket_assign_ipv6_enabled(&self, cfg: &StartConfig) -> bool {
        (cfg.local_socket_assign() && cfg.local_ipv6) || (cfg.shared_socket_assign() && cfg.shared_ipv6)
    }

    /// The TC hook (listeners + data plane) and the namespace dependency, each registered while
    /// not already held (a closed resource leaves `resources`, so a later start registers again).
    fn register_tc_resources(&mut self, resources: &mut Resources) {
        use crate::tc_dataplane::{TC_HOOK, TC_NAMESPACE};
        if !resources.dependencies.iter().any(|r| r.name() == TC_NAMESPACE) {
            resources
                .dependencies
                .push(Box::new(crate::tc_dataplane::TcNamespaceResource(self.state.tc_namespace.clone())));
        }
        if resources.hooks.iter().any(|r| r.name() == TC_HOOK) {
            return;
        }
        let interfaces = self.interfaces();
        resources.hooks.push(Box::new(crate::tc_dataplane::TcHookResource {
            interfaces,
            listeners: self.state.tc_listeners.clone(),
            self_bypass: self.self_bypass.map(|t| t.registry().clone()),
        }));
    }

    /// L2: lifecycle_start.go:265-270 → listener.go:80-100 (runtime-core runs this stage only with
    /// a socket_assign path, L1).
    fn start_tc_listeners(&mut self, cfg: &StartConfig, resources: &mut Resources) -> Result<(), String> {
        self.register_tc_resources(resources);
        let plan = core_ebpf_tc::tc_listeners::ListenerPlan {
            enable_tcp: cfg.enable_tcp,
            enable_udp: cfg.enable_udp,
            enable_ipv4: true,
            enable_ipv6: self.socket_assign_ipv6_enabled(cfg),
        };
        let registry = self.self_bypass.map(|t| t.registry().clone());
        crate::tc_dataplane::start_tc_listeners(&self.state.tc_namespace, &self.state.tc_listeners, plan, registry)?;
        self.start_tc_accept_loops()
    }

    /// L11 (b.4): listener.go:104-111 `Start` runs each TCP listener's accept loop; the
    /// connections go to `tcListenerHandler` (`crate::tc_conn`).
    fn start_tc_accept_loops(&mut self) -> Result<(), String> {
        let runtime = tc_accept_runtime()?;
        let deps = Arc::new(crate::tc_conn::TcConnDeps {
            handler: self.deps.handler.clone(),
            inbound: crate::tc_conn::TcConnDeps::inbound_info(&self.state.listener_name),
            backend: self.state.tc_backend.clone(),
            workers: self.state.workers.clone(),
            counters: self.state.lookup_counters.clone(),
            warnings: self.state.conn_warnings.clone(),
            owners: Arc::new(crate::process_owner::FlowOwners::new(
                self.state.process_tracker.clone(),
                core_ebpf_probe::default_iface::is_android(),
            )),
            runtime,
        });
        crate::tc_conn::start_tc_accept_loops(&self.state.tc_listeners, &deps)?;
        // F8: one `processInfoCache` for the inbound's TCP and UDP paths
        self.start_tc_udp_loops(deps.runtime.clone(), deps.owners.clone())
    }

    /// B1d: listener.go:104-111 `Start` runs each UDP listener's read loop; the datagrams go to
    /// `tcListenerHandler.NewPacket` and the listener's UDP NAT service (`crate::tc_udp`).
    fn start_tc_udp_loops(
        &mut self,
        runtime: tokio::runtime::Handle,
        owners: Arc<crate::process_owner::FlowOwners>,
    ) -> Result<(), String> {
        let timeout = std::time::Duration::from_nanos(self.spec.udp_timeout.max(1) as u64);
        // LN1: the inbound's one NAT and table, shared with the cgroup path
        let (nat, table) = self.state.local_udp.acquire(timeout);
        let deps = Arc::new(crate::tc_udp::TcUdpDeps {
            handler: self.deps.handler.clone(),
            inbound: crate::tc_conn::TcConnDeps::inbound_info(&self.state.listener_name),
            backend: self.state.tc_backend.clone(),
            workers: self.state.workers.clone(),
            counters: self.state.lookup_counters.clone(),
            warnings: self.state.conn_warnings.clone(),
            namespace: self.state.tc_namespace.clone(),
            udp_fragment: self.spec.udp_fragment,
            self_bypass: self.self_bypass.map(|t| t.registry().clone()),
            runtime,
            table,
            // RW2: the inbound's one reply-socket pool (inbound.go:82), swept by
            // StartUdpReplySweeper and closed with the NAT (crate::local_udp_nat RW1, RW3)
            sockets: self.state.local_udp.reply_sockets(),
            // warning_limiter.go:126-131: the inbound's `udpWarnings`, one set for every local path
            capacity_warning: self.state.conn_warnings.reply_socket_capacity.clone(),
            cleanup_warning: self.state.conn_warnings.cleanup.clone(),
            owners,
        });
        // LN3: the TC scopes of the NAT go to this path
        self.state.local_udp.set_tc(Arc::new(crate::tc_udp::TcUdpPath(deps.clone())));
        // K8: the network change resets this NAT and its reply sockets
        self.interfaces().lock().unwrap_or_else(|e| e.into_inner()).udp_resets.set(&nat, &deps.sockets);
        // GET /ebpf: udp.session_count / nat / reply_sockets (diagnostics_snapshot.rs N1-N5)
        self.state.udp_stats.set(&nat, &deps.table, &deps.sockets);
        crate::tc_udp::start_tc_udp_loops(&self.state.tc_listeners, &deps, &nat)
    }

    /// W0 + D2–D6: lifecycle_start.go:89-104, 118-121, 289-361.
    fn start_tc_data_plane(&mut self, cfg: &StartConfig, resources: &mut Resources) -> Result<(), String> {
        use core_ebpf_tc::tc_start::{start_tc_data_plane, tc_start_config, TcStartInputs};
        self.state.started_backend = None;
        let (local, shared) = (cfg.local_socket_assign(), cfg.shared_socket_assign());
        if !local && !shared {
            // D3
            return Ok(());
        }
        self.register_tc_resources(resources);
        // W0: lifecycle_start.go:89-104
        let default_interface = self.state.current_default_interface_name();
        let host_addresses =
            core_ebpf_tc::interfaces::collect_host_addresses(crate::interfaces::system_interface_addresses());
        let local_interface = if local { default_interface.clone() } else { String::new() };
        let shared_interfaces = if shared {
            core_ebpf_tc::interfaces::active_shared_interfaces(
                &self.spec.shared_options.interface,
                &default_interface,
                self.spec.shared_allow_default_upstream_interface,
            )
        } else {
            Vec::new()
        };
        let Some(policy) = self.state.compiled_policy.as_ref().map(|c| c.compiled.clone()) else {
            return Err("eBPF action policy is not compiled".into());
        };
        let interfaces = self.interfaces();
        let (network_generation, warnings) = {
            let i = interfaces.lock().unwrap_or_else(|e| e.into_inner());
            (crate::tc_dataplane::tc_start_network_generation(&i.state.generation), i.state.warnings.clone())
        };
        let inputs = TcStartInputs {
            listener_port: self.state.tc_listeners.lock().unwrap_or_else(|e| e.into_inner()).selected_port(),
            local_enabled: local,
            shared_enabled: shared,
            local_ipv6: cfg.local_ipv6,
            shared_ipv6: cfg.shared_ipv6,
            enable_tcp: cfg.enable_tcp,
            enable_udp: cfg.enable_udp,
            policy,
            bypass_marks: self.spec.bypass_marks.clone(),
            filter_netns: self.spec.filter_netns,
            track_process: self.state.process_tracker.lock().unwrap_or_else(|e| e.into_inner()).is_some(),
            icmp_echo_reply: self.spec.fakeip_icmp_reply,
            network_generation,
            // N1: runtime.GOOS == "android"
            android: cfg!(target_os = "android"),
        };
        let mut ops = crate::tc_dataplane::ExtTcStart {
            interfaces,
            listeners: &self.state.tc_listeners,
            tracker: &self.state.process_tracker,
            self_bypass: self.self_bypass.map(|t| t.registry().clone()),
            runtime: crate::tc_dataplane::RuntimeInputs {
                namespace: self.state.tc_namespace.lock().unwrap_or_else(|e| e.into_inner()).clone(),
                ipv6_enabled: self.socket_assign_ipv6_enabled(cfg),
                local_interface,
                shared_interfaces,
                host_addresses,
                shared_source_mac_policy: !self.spec.shared_include_mac.is_empty()
                    || !self.spec.shared_exclude_mac.is_empty(),
                priority: self.spec.tc_priority,
            },
            // D6a: fakeip_icmp_route.go:29 inputs (inbound.go:338 `localIPv6`) and the inbound's
            // one `fakeIPICMPRoute` limiter (warning_limiter.go:141)
            fakeip_icmp_route: crate::fakeip_icmp_route::LocalFakeIpIcmpRoute {
                fakeip_icmp_reply: self.spec.fakeip_icmp_reply,
                local_ipv6: self.spec.local_ipv6,
                fakeip_v6: self.spec.fakeip_v6,
            },
            warnings,
        };
        let backend = start_tc_data_plane(&mut ops, tc_start_config(&inputs)).map_err(|e| e.message)?;
        if backend.is_some() {
            self.runtime.tc_backend = true;
            self.runtime.tc_data_plane = true;
        }
        self.state.started_backend = backend;
        Ok(())
    }

    /// A3 E: lifecycle_start.go:272-287 `startCgroupDataPlane` over the production backend.
    fn start_cgroup_data_plane(&mut self, cfg: &StartConfig, resources: &mut Resources) -> Result<(), String> {
        if !cfg.local_cgroup() {
            return Ok(());
        }
        let redirect = self.state.redirect.ok_or("eBPF redirect prefixes are not selected")?;
        let Some(policy) = self.state.compiled_policy.as_ref().map(|c| c.compiled.clone()) else {
            return Err("eBPF action policy is not compiled".into());
        };
        let runtime = tc_accept_runtime()?;
        // lifecycle_resources.go:35-41: the listeners' namespace is this one (host)
        let netns_cookie = if self.spec.filter_netns {
            core_ebpf_tc::cgroup_prepare_prod::current_netns_cookie()
                .map_err(|e| format!("initialize cgroup network namespace filter: {e}"))?
        } else {
            0
        };
        let host_addresses =
            core_ebpf_tc::interfaces::collect_host_addresses(crate::interfaces::system_interface_addresses());
        let interfaces = self.interfaces();
        let conn = Arc::new(crate::cgroup_dataplane::CgroupConnDeps {
            handler: self.deps.handler.clone(),
            inbound: crate::tc_conn::TcConnDeps::inbound_info(&self.state.listener_name),
            backend: self.state.cgroup_backend.clone(),
            redirect,
            tcp_warning: self.state.conn_warnings.tcp.clone(),
            runtime,
        });
        // A3 CU: the UDP path (crate::cgroup_udp_packet) on the inbound's one NAT (LN1), reached
        // once by the release reader and the network reset
        let udp = if cfg.enable_udp {
            let recovery = interfaces.lock().unwrap_or_else(|e| e.into_inner()).cgroup_recovery.clone();
            let timeout = std::time::Duration::from_nanos(self.spec.udp_timeout.max(1) as u64);
            // LN1: the inbound's one NAT and table, shared with the TC paths
            let (nat, table) = self.state.local_udp.acquire(timeout);
            let deps = Arc::new(crate::cgroup_udp_packet::CgroupUdpDeps {
                handler: self.deps.handler.clone(),
                inbound: crate::tc_conn::TcConnDeps::inbound_info(&self.state.listener_name),
                backend: self.state.cgroup_backend.clone(),
                redirect,
                listeners: self.state.cgroup_listeners.clone(),
                table,
                recovery,
                // inbound_connection.go:128-152, tc_connection.go:368: the inbound's `udpWarnings`,
                // the same limiters as the TC path's (read for `Recovery.LastError`)
                packet_info_warning: self.state.conn_warnings.packet_info.clone(),
                original_destination_warning: self.state.conn_warnings.original_destination.clone(),
                cleanup_warning: self.state.conn_warnings.cleanup.clone(),
                owners: Arc::new(crate::process_owner::FlowOwners::new(
                    self.state.process_tracker.clone(),
                    core_ebpf_probe::default_iface::is_android(),
                )),
                runtime: conn.runtime.clone(),
            });
            // LN3: the LocalCgroup scope of the NAT goes to this path
            self.state.local_udp.set_cgroup(Arc::new(crate::cgroup_udp_packet::CgroupUdpPath(deps.clone())));
            interfaces.lock().unwrap_or_else(|e| e.into_inner()).udp_resets.set_cgroup(&nat);
            // GET /ebpf: the cgroup path's sessions and NAT counters with the TC path's (N12-N13)
            self.state.udp_stats.set_cgroup(&nat, &deps.table);
            Some(crate::cgroup_udp_packet::CgroupUdpStart { deps, nat })
        } else {
            None
        };
        let mut start = crate::cgroup_dataplane::ProdCgroupStart {
            spec: self.spec,
            redirect,
            policy,
            listeners: self.state.cgroup_listeners.clone(),
            current: self.state.cgroup_backend.clone(),
            self_bypass: self.self_bypass.map(|t| t.registry().clone()),
            conn,
            pins: &mut self.state.cgroup_pins,
            netns_cookie,
            udp,
        };
        start_cgroup_data_plane(&mut start, &interfaces, &mut self.runtime, resources, &host_addresses)
    }

    /// B6: lifecycle_start.go:124-127, 363-367 `startSharedRewriteDataPlane(sharedInterfaces,
    /// hostAddresses)` over the production parts ([`crate::shared_rewrite_prod::ProdSharedParts`]);
    /// the hook events are applied on their own thread from here on (SR5).
    fn start_shared_rewrite_data_plane(&mut self, cfg: &StartConfig, resources: &mut Resources) -> Result<(), String> {
        use core_ebpf_tc::shared_rewrite::{SharedActiveFields, SharedBackendInputs, SharedRewrite};
        if !cfg.shared_rewrite() {
            return Ok(());
        }
        let spec = self.spec;
        let redirect = self.state.redirect.ok_or("eBPF redirect prefixes are not selected")?;
        let Some(compiled) = self.state.compiled_policy.as_ref() else {
            return Err("eBPF action policy is not compiled".into());
        };
        let (policy, initial) = (compiled.compiled.clone(), compiled.shared_initial_destinations.clone());
        let runtime = tc_accept_runtime()?;
        // lifecycle_start.go:93-103
        let default_interface = self.state.current_default_interface_name();
        let host_addresses =
            core_ebpf_tc::interfaces::collect_host_addresses(crate::interfaces::system_interface_addresses());
        let shared_interfaces = core_ebpf_tc::interfaces::active_shared_interfaces(
            &spec.shared_options.interface,
            &default_interface,
            spec.shared_allow_default_upstream_interface,
        );
        let interfaces = self.interfaces();
        let ipv6 = crate::shared_rewrite_prod::shared_rewrite_ipv6_enabled(spec.shared_ipv6, &redirect);
        // K2-1: shared_rewrite.go:47-67
        let options = shared_rewrite_options(spec);
        let listeners = self.state.shared_listeners.clone();
        let port_of = listeners.clone();
        let conn = Arc::new(crate::shared_rewrite_prod::SharedConnDeps {
            handler: self.deps.handler.clone(),
            inbound: crate::tc_conn::TcConnDeps::inbound_info(&self.state.listener_name),
            backend: crate::shared_rewrite_prod::plane_flow_backend_source(interfaces.clone()),
            redirect,
            selected_port: Arc::new(move || port_of.lock().unwrap_or_else(|e| e.into_inner()).selected_port()),
            warnings: Arc::default(),
            runtime,
        });
        // SP9 / SU-E3: shared_rewrite.go:64-66 (@8fcc403:63-65), the shared UDP NAT with UDP enabled
        let udp = if spec.enable_udp {
            let deps = Arc::new(crate::shared_udp::SharedUdpDeps {
                handler: self.deps.handler.clone(),
                inbound: conn.inbound.clone(),
                backend: crate::shared_udp::udp_backend_source(conn.backend.clone()),
                listeners: listeners.clone(),
                table: Arc::default(),
                packet_info_warning: Default::default(),
                original_destination_warning: Default::default(),
                cleanup_warning: Arc::default(),
                runtime: conn.runtime.clone(),
            });
            let timeout = std::time::Duration::from_nanos(spec.udp_timeout.max(1) as u64);
            let nat = deps.nat(timeout);
            // SU-E7: GET /ebpf reads this start's shared table and NAT
            self.state.shared_udp_stats.set(&nat, &deps.table);
            Some(crate::shared_udp::SharedUdpStart { deps, nat })
        } else {
            None
        };
        // K3-2: a queued purge purges the shared UDP NAT (held weakly: the hook thread must not
        // keep a closed shared rewrite's service alive)
        let purge_nat = udp.as_ref().map(|u| Arc::downgrade(&u.nat));
        let published = self.state.shared_destination_policy.clone();
        let starting: crate::shared_rewrite_prod::StartingPolicy = Arc::new(move || {
            let published = published.lock().unwrap_or_else(|e| e.into_inner()).clone();
            crate::shared_rewrite_prod::shared_starting_policy(&published, &initial)
        });
        let (events, queued) = std::sync::mpsc::channel();
        // `janitorWarnings`: the janitor's and the purge warnings' one limiter (SP7)
        let janitor_warnings: Arc<core_ebpf_config::warning_limiter::WarningLimiter> = Arc::default();
        let parts = crate::shared_rewrite_prod::ProdSharedParts {
            plan: crate::shared_rewrite_prod::shared_listener_plan(spec.enable_tcp, spec.enable_udp, ipv6),
            listeners: listeners.clone(),
            self_bypass: self.self_bypass.map(|t| t.registry().clone()),
            conn,
            interfaces,
            inputs: SharedBackendInputs::default(),
            starting,
            events,
            janitor: Arc::default(),
            janitor_warnings: janitor_warnings.clone(),
            published_backend: self.state.shared_policy_backend.clone(),
            udp,
        };
        let mut shared = SharedRewrite::new(&options, parts);
        // K2-3: shared_rewrite.go:98-113 (the port is read when the factory runs)
        shared.parts.inputs = SharedBackendInputs {
            listener_port: 0,
            enable_tcp: spec.enable_tcp,
            enable_udp: spec.enable_udp,
            redirect_ipv4: Some(redirect.v4),
            redirect_ipv6: redirect.v6,
            ipv6_enabled: ipv6,
            policy,
            map_capacity: shared.map_capacity,
            udp_timeout_ns: spec.udp_timeout,
            fakeip_icmp_reply: spec.fakeip_icmp_reply,
        };
        let owner = self.state.shared_rewrite.clone();
        let started = crate::shared_rewrite::start_shared_rewrite_data_plane(
            &owner,
            shared,
            &mut self.runtime,
            resources,
            &shared_interfaces,
            &host_addresses,
        );
        // shared_rewrite.go:137-147: the options `shared_active` reports
        let fields = SharedActiveFields {
            allow_default_upstream_interface: spec.shared_allow_default_upstream_interface,
            listener_port: listeners.lock().unwrap_or_else(|e| e.into_inner()).selected_port(),
            dns_mode: spec.shared_dns_mode.to_owned(),
            ipv6,
            bypass_private_address: spec.shared_bypass_private,
            source_cidr_include: spec.shared_options.include_source_cidr.len(),
            source_cidr_exclude: spec.shared_options.exclude_source_cidr.len(),
            source_mac_include: spec.shared_include_mac.len(),
            source_mac_exclude: spec.shared_exclude_mac.len(),
        };
        let ctx = crate::shared_rewrite::SharedHookContext {
            fields,
            // K3-2: `udpNat.Purge()` (never called without a UDP NAT service)
            purge_udp: Box::new(move || {
                if let Some(nat) = purge_nat.as_ref().and_then(|n| n.upgrade()) {
                    nat.purge();
                }
            }),
            warnings: janitor_warnings,
            log: Box::new(|line| tracing::warn!("{line}")),
        };
        crate::shared_rewrite::spawn_shared_hook_events(queued, owner, ctx).map_err(|e| e.to_string())?;
        started?;
        // SP7 (推断): the TC half of Go's shared janitor (maintainTCAssignments) as the TC
        // assignment janitor, when a TC backend runs beside the shared rewrite
        if self.state.tc_backend.get().is_some() {
            self.start_tc_assignment_janitor(resources)?;
        }
        Ok(())
    }

    /// D8w: tc_maintenance.go:64-75 — once, only with a backend; the sweeper reads the current
    /// backend's store on every pass (CurrentSweeper) without the interface lock.
    fn start_tc_assignment_janitor(&mut self, resources: &mut Resources) -> Result<(), String> {
        if self.state.workers.lock().unwrap_or_else(|e| e.into_inner()).janitor.is_some() {
            return Ok(());
        }
        let interfaces = self.interfaces();
        let warnings = interfaces.lock().unwrap_or_else(|e| e.into_inner()).state.warnings.clone();
        let source = crate::tc_dataplane::janitor_store_source(self.state.tc_backend.clone());
        let handle = crate::tc_maintenance::start_tc_assignment_janitor(
            self.state.tc_backend.get().is_some(),
            core_ebpf_tc::assignment_store::CurrentSweeper(source),
            warnings,
            self.state.sweep_diagnostics.clone(),
        )
        .map_err(|e| e.to_string())?;
        let Some(handle) = handle else { return Ok(()) };
        interfaces.lock().unwrap_or_else(|e| e.into_inner()).maintenance = Some(handle.requester());
        self.state.workers.lock().unwrap_or_else(|e| e.into_inner()).janitor = Some(handle);
        self.register_workers(resources);
        Ok(())
    }
}

impl StartState {
    /// interface_events.go:274-280 `currentDefaultInterfaceName`: the held default of the
    /// listener's monitor (core_ebpf_tc::rtnl_monitor::current_default_interface_name); empty
    /// without a default route or for a delivery pair's host end.
    pub fn current_default_interface_name(&mut self) -> String {
        let monitor = self
            .default_interface
            .get_or_insert_with(|| DefaultInterfaceMonitor::new(Arc::new(default_lookup), monitor_log()));
        core_ebpf_tc::rtnl_monitor::current_default_interface_name(monitor)
    }

    /// DP-1: the listener's network monitor and default-interface monitor, started on first use
    /// and kept until `StartState::stop_network` (sing-box route/network.go:132-153 creates the
    /// pair, :176-206 starts it; the default monitor's `start` runs its first check). `what`
    /// names the monitor in the errors (`create {what}: …`).
    pub(crate) fn listener_network(
        &mut self,
        what: &str,
    ) -> Result<(Arc<NetworkUpdateMonitor>, Arc<DefaultInterfaceMonitor>), String> {
        let default = self
            .default_interface
            .get_or_insert_with(|| DefaultInterfaceMonitor::new(Arc::new(default_lookup), monitor_log()))
            .clone();
        if let Some(network) = &self.network_monitor {
            return Ok((network.clone(), default));
        }
        let android = core_ebpf_probe::default_iface::is_android();
        let network = NetworkUpdateMonitor::new(android, monitor_log()).map_err(|e| format!("create {what}: {e}"))?;
        network.start().map_err(|e| format!("start {what}: {e}"))?;
        default.start(network.as_ref());
        self.network_monitor = Some(network.clone());
        Ok((network, default))
    }

    /// DP-1: arms the engine's network reset on the listener's default-interface monitor once
    /// the inbound runs ([`crate::network_reset`]). A listener without a TC interface monitor
    /// starts the pair here; when it cannot (no rtnetlink), the listener runs without the reset
    /// as before and says so.
    pub(crate) fn arm_network_reset(&mut self, engine: Arc<dyn concord_common::ext::EngineHooks>) {
        if self.network_reset.is_some() {
            return;
        }
        match self.listener_network("eBPF network monitor") {
            Ok((_, default)) => {
                let reset = crate::network_reset::engine_reset(engine);
                self.network_reset = Some(crate::network_reset::NetworkReset::arm(&default, reset));
            }
            Err(e) => tracing::warn!("eBPF: no network reset on default interface changes: {e}"),
        }
    }

    /// DP-1: disarms the reset and closes the pair (upstream closes the monitors with the box,
    /// route/network.go:176-206 `scope.Add`); the next start creates a new pair.
    pub(crate) fn stop_network(&mut self) {
        if let Some(mut reset) = self.network_reset.take() {
            reset.disarm();
        }
        let default = self.default_interface.take();
        if let Some(network) = self.network_monitor.take() {
            if let Some(d) = &default {
                d.close(network.as_ref());
            }
            if let Err(e) = network.close() {
                tracing::debug!("close eBPF network monitor: {e}");
            }
        }
    }
}

impl EbpfExecutor<'_> {
    /// B5 SL1-SL4: sing-box redirect_route.go:39-53 `setupLocalRoutes` over rtnetlink
    /// (core_ebpf_tc::redirect_route_setup); `removeLocalRoutes` is the registered resource's close.
    fn setup_local_routes(&mut self, resources: &mut Resources) -> Result<(), String> {
        use core_ebpf_config::config::DataPlaneKind;
        use core_ebpf_tc::redirect_route_setup::{setup_local_routes, LocalRoutesPlan};
        let redirect = self.state.redirect;
        let plan = LocalRoutesPlan {
            local_cgroup: self.spec.data_planes.local == DataPlaneKind::Cgroup,
            local_ipv6: self.spec.local_ipv6,
            shared_rewrite: self.spec.data_planes.shared == DataPlaneKind::PacketRewrite,
            shared_ipv6: self.spec.shared_ipv6,
            redirect_ipv4: redirect.map(|r| r.v4),
            redirect_ipv6: redirect.and_then(|r| r.v6),
        };
        setup_local_routes(core_ebpf_tc::redirect_route_netlink::NetlinkRouteSet, &plan, resources)
    }
}

impl StartExecutor for EbpfExecutor<'_> {
    fn run(&mut self, stage: StartStage, cfg: &StartConfig, resources: &mut Resources) -> Result<(), String> {
        use StartStage::*;
        match stage {
            // lifecycle_start.go:73 `interfaceWarnings.defaultInterfaceState.reset()`
            ResetDefaultInterfaceWarnings => {
                let interfaces = self.interfaces();
                interfaces.lock().unwrap_or_else(|e| e.into_inner()).state.warnings.default_interface_state.reset();
                Ok(())
            }
            // D11: lifecycle_resources.go:219-221 closeTCDataPlane
            ReclaimPreviousTcDataPlane => {
                let interfaces = self.interfaces();
                let mut i = interfaces.lock().unwrap_or_else(|e| e.into_inner());
                crate::tc_dataplane::close_tc_data_plane(&mut i).map_err(|e| e.message)
            }
            ResolveAndroidUidPolicy => self.resolve_android_uid_policy(),
            CompileActionPolicy => self.compile_action_policy(),
            // lifecycle_start.go: `LocalInterface: i.currentDefaultInterfaceName()`. concord's hooks
            // expose no interface monitor, so this is the listener's own lookup (sing-box's owned
            // monitor path, core_ebpf_probe::default_iface); the monitor itself is B1b b.8.
            CheckKernelCapabilities => {
                let local_interface = self.state.current_default_interface_name();
                check_kernel_capabilities(cfg, &local_interface, probe_kernel)
            }
            StartProcessTracker => self.start_process_tracker(resources),
            StartBypassRuleSets => self.start_bypass_rule_sets(resources),
            LogCgroupRuntime | LogTcRuntime => Ok(()),
            LogStartupSummary => {
                tracing::info!(
                    "eBPF inbound started: local {}, shared {}",
                    self.spec.data_planes.local.as_str(),
                    self.spec.data_planes.shared.as_str()
                );
                Ok(())
            }
            StartTcListeners => self.start_tc_listeners(cfg, resources),
            StartTcDataPlane => self.start_tc_data_plane(cfg, resources),
            // D7: lifecycle_start.go:137-141
            EnableTcBackend => {
                core_ebpf_tc::tc_start::enable_tc_backend(self.state.started_backend.as_ref()).map_err(|e| e.message)
            }
            StartTcAssignmentJanitor => self.start_tc_assignment_janitor(resources),
            StartCgroupDataPlane => self.start_cgroup_data_plane(cfg, resources),
            // A3 E4: lifecycle_start.go:130-133
            AttachCgroupBackend => {
                crate::cgroup_dataplane::attach_cgroup_backend(&self.state.cgroup_backend)?;
                // A3 CU / X6: the attached backend's UDP side for the recovery scheduler and the
                // release reader that follow (lifecycle_start.go:279-286, 133-134)
                if let Some(backend) = self.state.cgroup_backend.get() {
                    if cfg.enable_udp {
                        crate::cgroup_udp::publish_prod_cgroup_udp_backend(&mut self.state.cgroup_udp, backend);
                    }
                }
                Ok(())
            }
            // B5 SL1-SL4: lifecycle_start.go:113-117 → redirect_route.go:39-53
            SetupLocalRoutes => self.setup_local_routes(resources),
            // lifecycle_start.go:133-134 (crate::cgroup_udp X1-X4)
            StartCgroupRecoveryScheduler => {
                let recovery = self.interfaces().lock().unwrap_or_else(|e| e.into_inner()).cgroup_recovery.clone();
                crate::cgroup_udp::start_recovery_scheduler(&self.state.cgroup_udp, self.spec.udp_timeout, &recovery)
            }
            StartCgroupUdpReleaseReader => {
                let (recovery, resets) = {
                    let interfaces = self.interfaces();
                    let i = interfaces.lock().unwrap_or_else(|e| e.into_inner());
                    (i.cgroup_recovery.clone(), i.udp_resets.clone())
                };
                let sink = crate::cgroup_udp::release_sink(resets, crate::cgroup_udp::warn_log());
                crate::cgroup_udp::start_release_reader(&self.state.cgroup_udp, recovery, sink)
            }
            StartSharedRewriteDataPlane => self.start_shared_rewrite_data_plane(cfg, resources),
            // RW1: lifecycle_start.go:258-260 (runtime-core `stage_applies` gates it on UDP with a
            // socket_assign path and a TC data plane or shared rewrite)
            StartUdpReplySweeper => {
                self.state.local_udp.start_reply_sweeper();
                Ok(())
            }
            StartTcInterfaceMonitor => self.start_tc_interface_monitor(resources),
        }
    }

    fn runtime(&self) -> RuntimeState {
        self.runtime
    }
}

/// K10 (review §153): lifecycle_start.go:145 starts the interface monitor for a cgroup backend as
/// for a TC one (runtime-core `stage_applies`). The cgroup data plane stage publishes its backend
/// here once it started (lifecycle_start.go:279-286): into [`Interfaces::cgroup`], where the
/// reconcile's host refresh (K6) and the network change's reset (K7) read it, and into the run's
/// [`RuntimeState`]. The production stage is [`crate::cgroup_dataplane::ProdCgroupStart`] (A3 E).
pub fn publish_cgroup_backend(
    interfaces: &SharedInterfaces,
    runtime: &mut RuntimeState,
    backend: Arc<dyn core_ebpf_config::cgroup_network::CgroupNetworkBackend>,
) {
    interfaces.lock().unwrap_or_else(|e| e.into_inner()).set_cgroup_backend(Some(backend));
    runtime.cgroup_backend = true;
}

/// The cgroup backend owner as a hook of `closeResources` (lifecycle_close.go:40, :108-127):
/// [`core_ebpf_config::cgroup_network::close_cgroup_backend_owner`] over [`Interfaces::cgroup`]
/// and its recovery slot — the recovery scheduler stopped with the listener's close, the backend
/// closed and kept when still open. Decision (推断): registered ahead of the TC hook, since this
/// build closes the TC disable, listeners and runtime as one hook; `cgroupReleaseWait.Wait()`
/// (:116) joins the release readers [`crate::cgroup_udp`] started (RL4).
pub struct CgroupBackendResource(pub SharedInterfaces);

/// [`CgroupBackendResource::name`]
pub const CGROUP_BACKEND: &str = "cgroup eBPF backend";

impl Resource for CgroupBackendResource {
    fn name(&self) -> &str {
        CGROUP_BACKEND
    }
    fn close(&mut self) -> Result<(), String> {
        let (backend, recovery) = {
            let mut i = self.0.lock().unwrap_or_else(|e| e.into_inner());
            (i.cgroup.take(), i.cgroup_recovery.clone())
        };
        let (kept, result) = core_ebpf_config::cgroup_network::close_cgroup_backend_owner(backend, &recovery);
        if kept.is_some() {
            self.0.lock().unwrap_or_else(|e| e.into_inner()).set_cgroup_backend(kept);
        }
        result
    }
}

/// Registers [`CgroupBackendResource`] once, ahead of the cgroup listeners and the TC hook.
pub fn register_cgroup_backend_resource(interfaces: &SharedInterfaces, resources: &mut Resources) {
    if resources.hooks.iter().any(|r| r.name() == CGROUP_BACKEND) {
        return;
    }
    // ahead of the cgroup listeners (定案③) and of the TC hook, whichever comes first
    let at = resources
        .hooks
        .iter()
        .position(|r| r.name() == CGROUP_LISTENERS || r.name() == crate::tc_dataplane::TC_HOOK)
        .unwrap_or(resources.hooks.len());
    resources.hooks.insert(at, Box::new(CgroupBackendResource(interfaces.clone())));
}

/// [`register_cgroup_listeners_resource`]'s hook name: the cgroup data plane's own listeners
/// (`i.listeners`, closed by `closeUDPResources`, lifecycle_close.go:41).
pub const CGROUP_LISTENERS: &str = "cgroup eBPF listeners";

/// Review 定案③: the cgroup listeners' close hook goes right after the cgroup backend hook
/// (lifecycle_close.go:40-41: `closeCgroupBackendOwner` before `closeUDPResources`), so the
/// programs redirecting into the listeners are detached before the listeners go away. Without a
/// cgroup backend hook it goes ahead of the TC hook, where that hook would be. Registered once.
pub fn register_cgroup_listeners_resource(resources: &mut Resources, hook: Box<dyn Resource>) {
    if resources.hooks.iter().any(|r| r.name() == CGROUP_LISTENERS) {
        return;
    }
    let at = match resources.hooks.iter().position(|r| r.name() == CGROUP_BACKEND) {
        Some(backend) => backend + 1,
        None => resources
            .hooks
            .iter()
            .position(|r| r.name() == crate::tc_dataplane::TC_HOOK)
            .unwrap_or(resources.hooks.len()),
    };
    resources.hooks.insert(at, hook);
}

/// The kernel side of `startCgroupDataPlane` (lifecycle_start.go:272-290).
pub trait CgroupDataPlaneStart {
    /// `i.listeners.start(...)`: the close hook of the started listeners.
    fn start_listeners(&mut self) -> Result<Box<dyn Resource>, String>;
    /// `i.prepareCgroupBackend()` (PrepareCgroup + Attach, sing-box cgroup_backend.go).
    fn prepare_backend(&mut self) -> Result<Arc<dyn core_ebpf_config::cgroup_network::CgroupNetworkBackend>, String>;
    /// `i.listeners.selectedPort()`
    fn selected_port(&self) -> u16;
    /// `backend.LoadPrograms(port)`
    fn load_programs(&mut self, port: u16) -> Result<(), String>;
}

/// lifecycle_start.go:272-290 `startCgroupDataPlane`: listeners, then the backend, its host
/// addresses (C11), then the programs. Each resource is owned (registered for the start rollback
/// and the close) the moment it exists, as upstream keeps it in `i.listeners` / `i.cgroupBackend`:
/// the listeners' hook first, then the backend hook ahead of it (定案③), published for the
/// monitor (K10).
pub fn start_cgroup_data_plane<S: CgroupDataPlaneStart>(
    start: &mut S,
    interfaces: &SharedInterfaces,
    runtime: &mut RuntimeState,
    resources: &mut Resources,
    host_addresses: &[std::net::IpAddr],
) -> Result<(), String> {
    let listeners = start.start_listeners()?;
    register_cgroup_listeners_resource(resources, listeners);
    let backend = start.prepare_backend()?;
    publish_cgroup_backend(interfaces, runtime, backend.clone());
    register_cgroup_backend_resource(interfaces, resources);
    core_ebpf_config::cgroup_network::initialize_cgroup_host_addresses(backend.as_ref(), host_addresses)?;
    start.load_programs(start.selected_port())
}

#[cfg(test)]
mod cgroup_backend_tests {
    use super::*;
    use core_ebpf_config::cgroup_network::{CgroupNetworkBackend, CgroupRecoverySlot, ExpirySweeper};
    use core_ebpf_runtime_core::start::stage_applies;
    use core_ebpf_tc::interfaces::{InterfaceEnv, NetworkResetHooks};
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct Backend {
        hosts: Mutex<Vec<Vec<IpAddr>>>,
        resets: AtomicUsize,
        fail: bool,
    }

    impl CgroupNetworkBackend for Backend {
        fn update_host_addresses(&self, addresses: &[IpAddr]) -> Result<(), String> {
            self.hosts.lock().unwrap().push(addresses.to_vec());
            if self.fail {
                return Err("eBPF cgroup host address policy exceeds map capacity".into());
            }
            Ok(())
        }
        fn reset_network_state(&self) -> Result<(), String> {
            self.resets.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err("advance cgroup eBPF network generation: refused".into());
            }
            Ok(())
        }
    }

    fn interfaces() -> SharedInterfaces {
        Arc::new(Mutex::new(Interfaces {
            state: core_ebpf_tc::interfaces::TcInterfaceState::new(false, Vec::new(), false, false),
            tc: None,
            shared: None,
            maintenance: None,
            tc_backend: Default::default(),
            shared_reconcile_failures: Default::default(),
            udp_resets: Default::default(),
            cgroup: None,
            cgroup_recovery: Arc::new(CgroupRecoverySlot::default()),
            fakeip_icmp_route: Default::default(),
        }))
    }

    /// K10 — lifecycle_start.go:145, :279-286
    #[test]
    fn k10_a_published_cgroup_backend_starts_the_monitor() {
        let ifs = interfaces();
        let mut rt = RuntimeState::default();
        let cfg = StartConfig::default();
        assert!(!stage_applies(StartStage::StartTcInterfaceMonitor, &cfg, rt));
        publish_cgroup_backend(&ifs, &mut rt, Arc::new(Backend::default()));
        assert!(rt.cgroup_backend);
        assert!(stage_applies(StartStage::StartTcInterfaceMonitor, &cfg, rt));
        assert!(stage_applies(StartStage::AttachCgroupBackend, &cfg, rt));
        assert!(ifs.lock().unwrap().cgroup.is_some());
    }

    /// K6 — interface_topology.go:70-76 (no backend: nothing; otherwise the backend's update)
    #[test]
    fn k6_host_refresh_reaches_the_cgroup_backend() {
        let ifs = interfaces();
        let mut env = crate::interfaces::SystemEnv::new(&ifs.lock().unwrap(), None);
        assert!(env.update_cgroup_host_addresses(&["10.0.0.1".parse().unwrap()]).is_ok());
        let backend = Arc::new(Backend::default());
        publish_cgroup_backend(&ifs, &mut RuntimeState::default(), backend.clone());
        let mut env = crate::interfaces::SystemEnv::new(&ifs.lock().unwrap(), None);
        let host: Vec<IpAddr> = vec!["10.0.0.1".parse().unwrap(), "2001:db8::1".parse().unwrap()];
        assert!(env.update_cgroup_host_addresses(&host).is_ok());
        assert_eq!(*backend.hosts.lock().unwrap(), [host]);
        let failing = Arc::new(Backend { fail: true, ..Default::default() });
        publish_cgroup_backend(&ifs, &mut RuntimeState::default(), failing);
        let mut env = crate::interfaces::SystemEnv::new(&ifs.lock().unwrap(), None);
        assert_eq!(
            env.update_cgroup_host_addresses(&[]).unwrap_err(),
            "eBPF cgroup host address policy exceeds map capacity"
        );
    }

    #[derive(Default)]
    struct Sweeper(AtomicUsize);
    impl ExpirySweeper for Sweeper {
        fn request_expiry_sweep(&self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct OpenBackend(AtomicUsize);
    impl CgroupNetworkBackend for OpenBackend {
        fn update_host_addresses(&self, _: &[IpAddr]) -> Result<(), String> {
            Ok(())
        }
        fn reset_network_state(&self) -> Result<(), String> {
            Ok(())
        }
        fn close(&self) -> Result<(), String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn is_closed(&self) -> bool {
            self.0.load(Ordering::SeqCst) >= 2
        }
    }

    #[derive(Default)]
    struct Stops(AtomicUsize);
    impl ExpirySweeper for Stops {
        fn request_expiry_sweep(&self) {}
        fn stop(&self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// C14/C15 on the listener — lifecycle_close.go:40, :108-127: the close stops the recovery
    /// scheduler and empties `Interfaces::cgroup`; a backend still open is put back and closed
    /// again by the next close.
    #[test]
    fn c14_listener_close_stops_recovery_and_retries_open_backend() {
        let ifs = interfaces();
        let backend = Arc::new(OpenBackend(AtomicUsize::new(0)));
        publish_cgroup_backend(&ifs, &mut RuntimeState::default(), backend.clone());
        let stops = Arc::new(Stops::default());
        let recovery = ifs.lock().unwrap().cgroup_recovery.clone();
        assert!(recovery.start(stops.clone(), || {}));
        let mut resources = Resources::default();
        register_cgroup_backend_resource(&ifs, &mut resources);
        register_cgroup_backend_resource(&ifs, &mut resources);
        assert_eq!(resources.hooks.len(), 1, "registered once");
        let hook = &mut resources.hooks[0];
        assert_eq!(hook.close().unwrap_err(), "cgroup eBPF backend remained open after close");
        assert_eq!(stops.0.load(Ordering::SeqCst), 1);
        assert!(!recovery.is_running());
        assert!(ifs.lock().unwrap().cgroup.is_some(), "kept for the next close");
        assert_eq!(hook.close(), Ok(()));
        assert!(ifs.lock().unwrap().cgroup.is_none());
        assert_eq!(backend.0.load(Ordering::SeqCst), 2);
        assert_eq!(stops.0.load(Ordering::SeqCst), 1, "stopped once");
        assert_eq!(hook.close(), Ok(()), "nothing left");
    }

    struct Named(&'static str, Arc<Mutex<Vec<&'static str>>>);
    impl Resource for Named {
        fn name(&self) -> &str {
            self.0
        }
        fn close(&mut self) -> Result<(), String> {
            self.1.lock().unwrap().push(self.0);
            Ok(())
        }
    }

    struct Start {
        calls: Arc<Mutex<Vec<&'static str>>>,
        backend: Arc<Backend>,
        fail_load: bool,
    }
    impl CgroupDataPlaneStart for Start {
        fn start_listeners(&mut self) -> Result<Box<dyn Resource>, String> {
            self.calls.lock().unwrap().push("listeners");
            Ok(Box::new(Named(CGROUP_LISTENERS, self.calls.clone())))
        }
        fn prepare_backend(&mut self) -> Result<Arc<dyn CgroupNetworkBackend>, String> {
            self.calls.lock().unwrap().push("prepare");
            Ok(self.backend.clone() as Arc<dyn CgroupNetworkBackend>)
        }
        fn selected_port(&self) -> u16 {
            7890
        }
        fn load_programs(&mut self, port: u16) -> Result<(), String> {
            assert_eq!(port, 7890);
            self.calls.lock().unwrap().push("load");
            if self.fail_load {
                return Err("load eBPF cgroup programs: refused".into());
            }
            Ok(())
        }
    }

    /// 定案③ — lifecycle_start.go:272-290, lifecycle_close.go:40-41: the start order, and the
    /// cgroup backend hook closes before the cgroup listeners' hook (both ahead of the TC hook),
    /// also when the start fails after both exist.
    #[test]
    fn d3_cgroup_hook_closes_before_its_listeners() {
        for fail_load in [false, true] {
            let ifs = interfaces();
            let calls = Arc::new(Mutex::new(Vec::new()));
            let mut resources = Resources::default();
            resources.hooks.push(Box::new(Named(crate::tc_dataplane::TC_HOOK, calls.clone())));
            let backend = Arc::new(Backend::default());
            let mut start = Start { calls: calls.clone(), backend: backend.clone(), fail_load };
            let mut rt = RuntimeState::default();
            let host: Vec<IpAddr> = vec!["10.0.0.2".parse().unwrap()];
            let r = start_cgroup_data_plane(&mut start, &ifs, &mut rt, &mut resources, &host);
            assert_eq!(r.is_err(), fail_load);
            assert_eq!(*calls.lock().unwrap(), ["listeners", "prepare", "load"]);
            assert_eq!(*backend.hosts.lock().unwrap(), [host.clone()], "C11 before the load");
            assert!(rt.cgroup_backend && ifs.lock().unwrap().cgroup.is_some());
            let names: Vec<&str> = resources.hooks.iter().map(|h| h.name()).collect();
            assert_eq!(names, [CGROUP_BACKEND, CGROUP_LISTENERS, crate::tc_dataplane::TC_HOOK]);
            calls.lock().unwrap().clear();
            for hook in resources.hooks.iter_mut() {
                hook.close().unwrap();
            }
            assert!(ifs.lock().unwrap().cgroup.is_none(), "the backend hook ran first");
            assert_eq!(*calls.lock().unwrap(), [CGROUP_LISTENERS, crate::tc_dataplane::TC_HOOK]);
        }
        // a listener hook registered without a backend goes ahead of the TC hook; the backend
        // registered later still goes ahead of it
        let ifs = interfaces();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut resources = Resources::default();
        resources.hooks.push(Box::new(Named(crate::tc_dataplane::TC_HOOK, calls.clone())));
        register_cgroup_listeners_resource(&mut resources, Box::new(Named(CGROUP_LISTENERS, calls.clone())));
        register_cgroup_listeners_resource(&mut resources, Box::new(Named(CGROUP_LISTENERS, calls.clone())));
        register_cgroup_backend_resource(&ifs, &mut resources);
        let names: Vec<&str> = resources.hooks.iter().map(|h| h.name()).collect();
        assert_eq!(names, [CGROUP_BACKEND, CGROUP_LISTENERS, crate::tc_dataplane::TC_HOOK]);
    }

    /// K7 — interface_events.go:61-67, cgroup_recovery.go:39-43, :72-82
    #[test]
    fn k7_network_change_resets_the_cgroup_backend() {
        let ifs = interfaces();
        let mut resets = ifs.lock().unwrap().network_resets();
        assert_eq!(resets.reset_cgroup_network_state(), None, "no backend: nothing to reset");
        let backend = Arc::new(Backend::default());
        publish_cgroup_backend(&ifs, &mut RuntimeState::default(), backend.clone());
        let mut resets = ifs.lock().unwrap().network_resets();
        assert_eq!(resets.reset_cgroup_network_state(), Some(Ok(())));
        assert_eq!(backend.resets.load(Ordering::SeqCst), 1);
        // the expiry sweep waits for the recovery scheduler, then runs once when it starts
        resets.request_cgroup_recovery_expiry_sweep();
        let recovery = ifs.lock().unwrap().cgroup_recovery.clone();
        assert!(recovery.expiry_pending());
        let sweeper = Arc::new(Sweeper::default());
        assert!(recovery.start(sweeper.clone(), || {}));
        assert_eq!(sweeper.0.load(Ordering::SeqCst), 1);
        resets.request_cgroup_recovery_expiry_sweep();
        assert_eq!(sweeper.0.load(Ordering::SeqCst), 2);
        let failing = Arc::new(Backend { fail: true, ..Default::default() });
        publish_cgroup_backend(&ifs, &mut RuntimeState::default(), failing);
        let mut resets = ifs.lock().unwrap().network_resets();
        assert_eq!(
            resets.reset_cgroup_network_state(),
            Some(Err("advance cgroup eBPF network generation: refused".into()))
        );
    }
}

#[cfg(test)]
mod tc_accept_runtime_tests {
    use super::tc_accept_runtime;

    /// Review §142: outside a runtime the TC listener stage reports an error (it used to log and
    /// return Ok, leaving accept loops unstarted).
    #[test]
    fn no_runtime_is_an_error() {
        let err = tc_accept_runtime().unwrap_err();
        assert!(err.starts_with("start eBPF TC listeners: no runtime to route connections on"), "{err}");
    }

    /// Inside the engine's runtime the handle is returned (tc_connection.go:29-56).
    #[test]
    fn inside_a_runtime_returns_its_handle() {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let _guard = rt.enter();
        assert!(tc_accept_runtime().is_ok());
    }
}

#[cfg(test)]
mod shared_rewrite_options_tests {
    use std::collections::HashSet;

    use core_ebpf_config::inbound::{new_inbound, InboundEnv};
    use core_ebpf_config::options::decode;

    use super::*;

    fn spec(v: serde_json::Value) -> InboundSpec {
        let known = HashSet::new();
        let env = InboundEnv {
            goos: "linux",
            fakeip_v4: None,
            fakeip_v6: None,
            rule_providers: &known,
            network_manager: true,
            self_bypass: true,
        };
        new_inbound(&decode(&v).unwrap(), &env).unwrap()
    }

    /// K2-1 / K2-1a (E1-B1): sing-box 8fcc403 shared_rewrite.go:55, :69-75 — the inbound's
    /// `sharedBypassPrivate` (`bypass-private-address`, on unless set to false, inbound.go:344)
    /// reaches `newSharedRewrite`, so bypass-private-address alone gives the bypass flow cache.
    #[test]
    fn k2_1a_shared_rewrite_options_carry_bypass_private() {
        let on = spec(serde_json::json!({"shared": {"enabled": true, "interface": ["wlan0"]}}));
        let options = shared_rewrite_options(&on);
        assert!(options.bypass_private);
        assert_eq!(options.interfaces, ["wlan0"]);
        assert_eq!((options.bypass_rule_sets, options.include_source_cidr, options.include_mac), (0, 0, 0));
        assert!(options.bypass_flow_cache_possible());
        let off = spec(serde_json::json!({
            "shared": {"enabled": true, "interface": ["wlan0"], "bypass-private-address": false}
        }));
        let options = shared_rewrite_options(&off);
        assert!(!options.bypass_private);
        assert!(!options.bypass_flow_cache_possible());
        assert_eq!(options.enable_udp, off.enable_udp);
        assert_eq!(options.tc_priority, off.tc_priority);
    }
}

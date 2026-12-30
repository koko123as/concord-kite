//! The 25 stages of sing-box `protocol/ebpf/lifecycle_start.go::startInbound`
//! (`core_ebpf_runtime_core::start::StartStage::ORDER`), run by `start::start_inbound`.
//!
//! Wired here: the stages that need no data plane of their own (the default-interface warning
//! reset, the previous TC data plane, the Android UID policy, the policy subscriptions and the
//! initial policy, the kernel probe, the process tracker, the startup summary) and the TC interface
//! monitor (b.8, [`crate::interfaces`]; its data plane slots stay empty until b.2). The TC, cgroup,
//! shared rewrite and UDP reply stages (B1b / B1c / B1d, docs/next-gaps/03) refuse with
//! [`not_wired`] until their crates land, so a listener that needs them fails to start instead of
//! running without a data plane.

use std::sync::{Arc, Mutex};

use concord_common::ext::{EngineEvent, ListenerDeps};
use core_ebpf_config::action_policy::{CompiledPolicyCandidate, PolicyInputs};
use core_ebpf_config::config::LocalUidPolicy;
use core_ebpf_config::inbound::InboundSpec;
use core_ebpf_config::kernel_probe as probe_cfg;
use core_ebpf_config::policy::CidrDecision;
use core_ebpf_config::policy_update::{CandidateBuilder, PolicyUpdater, PreparedPolicyPlan, RuleSetSource};
use core_ebpf_config::pre_match::PacketPolicy;
use core_ebpf_config::prefix::Prefix;
use core_ebpf_config::ruleset_retry::{PolicyError, PolicyErrorKind};
use core_ebpf_runtime_core::kernel::{ProbeLevel, ProbeReport, ProbeStatus};
use core_ebpf_runtime_core::lifecycle::{Resource, Resources};
use core_ebpf_runtime_core::start::{
    check_kernel_capabilities, KernelProbeDataPlane, KernelProbeMode, KernelProbeOptions, RuntimeState, StartConfig,
    StartExecutor, StartStage,
};
use core_ebpf_selfbypass::process_tracker::{
    Decision as TrackerDecision, ProcessTracker, ProcessTrackerConfig, UidDecision as TrackerUidDecision,
};
use core_ebpf_tc::rtnl_monitor::DefaultInterfaceMonitor;

use crate::android::{android_users, PackagesList};
use crate::interfaces::{
    default_lookup, monitor_log, InboundWorkers, Interfaces, PolicyRuleSet, SharedInterfaces, TcInterfaceMonitor,
    WorkersResource,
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
    /// inbound_policy.go `ruleStatusUnregister` / the rule-set subscriptions: the engine callback.
    pub subscriptions: Vec<concord_common::ext::Subscription>,
    /// The policy half of the inbound (subscriptions, generations, confirmed policy, policyWake);
    /// its worker is the TC interface update loop (B1b, interface_retry.go).
    pub policy: Option<Arc<PolicyUpdater>>,
    /// prepareInitialPolicyLocked → commitInitialPolicyCandidateLocked.
    pub initial_plan: Option<PreparedPolicyPlan>,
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
}

impl StartState {
    /// stopPolicySubscriptions + stopBypassRuleSets (lifecycle_close.go).
    pub fn stop_policy(&mut self) {
        self.subscriptions.clear();
        if let Some(policy) = self.policy.take() {
            policy.stop();
        }
        self.initial_plan = None;
    }

    /// The confirmed policy candidate (`currentCompiledPolicy`), once committed.
    pub fn confirmed(&self) -> Option<CompiledPolicyCandidate> {
        self.policy.as_ref().map(|p| p.confirmed())
    }
}

/// The engine's rule providers as the policy reads them (`RuleSet.ExtractIPSet`).
pub struct EngineRuleSets<'a>(pub &'a ListenerDeps);

impl RuleSetSource for EngineRuleSets<'_> {
    fn destination_prefixes(&self, tag: &str) -> Option<Vec<Prefix>> {
        let provider = self.0.engine.rule_provider(tag)?;
        Some(provider.destination_cidrs().into_iter().filter_map(|(addr, bits)| Prefix::new(addr, bits)).collect())
    }
}

/// action_policy.go::buildCandidatePolicy over the spec's inputs (concord's pre-match is empty).
pub struct SpecCandidates(pub PolicyInputs);

impl CandidateBuilder for SpecCandidates {
    fn build(
        &self,
        local_dynamic: &[CidrDecision],
        shared_dynamic: &[CidrDecision],
        local_has_rule_sets: bool,
        shared_has_rule_sets: bool,
    ) -> Result<CompiledPolicyCandidate, PolicyError> {
        self.0
            .build_candidate_policy(
                PacketPolicy::default(),
                local_dynamic,
                shared_dynamic,
                local_has_rule_sets,
                shared_has_rule_sets,
            )
            // compile errors carry no sing-ebpf sentinel: retried like a kernel error
            .map_err(|e| PolicyError::new(PolicyErrorKind::Other, e.to_string()))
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
            // concord's pre-match is always empty (docs/ebpf-config.md, settled).
            pre_match_destinations: 0,
            pre_match_sources: 0,
            pre_match_ports: 0,
            pre_match_source_mac: 0,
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
        pre_match: PacketPolicy::default(),
        local_has_rule_sets: !spec.local_bypass_rule_set.is_empty(),
        shared_has_rule_sets: !spec.shared_bypass_rule_set.is_empty(),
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

    /// inbound_policy.go::startPolicySubscriptions: a new session, then the engine callback, before
    /// the initial plan reads any provider. `RuleProviderUpdated` is the rule-set callback
    /// (updateRuleSetSubscription), `Reloaded` / `RuleStatusChanged` the route rule status one.
    fn start_policy_subscriptions(&mut self) {
        self.state.stop_policy();
        let data_planes = &self.spec.data_planes;
        let policy = Arc::new(PolicyUpdater::new(
            data_planes.local_enabled(),
            data_planes.shared_enabled(),
            &self.spec.local_bypass_rule_set,
            &self.spec.shared_bypass_rule_set,
        ));
        let session = policy.start_subscriptions();
        let weak = Arc::downgrade(&policy);
        let sub = self.deps.engine.subscribe(Box::new(move |event| {
            let Some(policy) = weak.upgrade() else { return };
            match event {
                EngineEvent::RuleProviderUpdated { name } => policy.on_rule_set_updated(session, &name),
                EngineEvent::Reloaded | EngineEvent::RuleStatusChanged => policy.on_route_rule_status_changed(session),
                EngineEvent::ModeChanged(_) => {}
            }
        }));
        self.state.subscriptions.push(sub);
        self.state.policy = Some(policy);
    }

    /// inbound_policy.go::prepareInitialPolicyLocked (preparePolicyPlanLocked(startup)).
    fn compile_initial_policy(&mut self) -> Result<(), String> {
        let Some(policy) = self.state.policy.clone() else {
            return Err("eBPF policy subscriptions are not started".into());
        };
        let builder = SpecCandidates(policy_inputs(self.spec, self.local_policy()));
        let plan = policy
            .prepare_policy_plan(true, &EngineRuleSets(self.deps), &builder)
            .map_err(|e| format!("compile eBPF policy: {e}"))?;
        for line in &plan.warnings {
            tracing::warn!("{line}");
        }
        self.state.initial_plan = Some(plan);
        Ok(())
    }

    /// lifecycle_start.go::startProcessTracker.
    fn start_process_tracker(&mut self, resources: &mut Resources) -> Result<(), String> {
        if !self.spec.data_planes.local_enabled() || !self.deps.engine.need_find_process() {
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
                resources.dependencies.push(Box::new(TrackerResource(tracker)));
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
    /// run by the listener's policy updater (no backend target until b.1).
    fn start_tc_interface_monitor(&mut self, resources: &mut Resources) -> Result<(), String> {
        let interfaces = self.interfaces();
        let policy = self.state.policy.clone();
        let rule_set = policy.clone().map(|policy| {
            let deps = self.deps.clone();
            let builder = SpecCandidates(policy_inputs(self.spec, self.local_policy()));
            PolicyRuleSet(Box::new(move |is_retry| {
                policy.reconcile(is_retry, &EngineRuleSets(&deps), &builder, &mut [])
            }))
        });
        let monitor = TcInterfaceMonitor::start(interfaces, self.deps, policy, rule_set)?;
        self.state.workers.lock().unwrap_or_else(|e| e.into_inner()).monitor = Some(monitor);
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
            // lifecycle_resources.go::closeTCDataPlane: nothing is held before B1b.
            ReclaimPreviousTcDataPlane => Ok(()),
            ResolveAndroidUidPolicy => self.resolve_android_uid_policy(),
            StartPolicySubscriptions => {
                self.start_policy_subscriptions();
                Ok(())
            }
            CompileInitialPolicy => self.compile_initial_policy(),
            CommitInitialPolicy => {
                let (Some(policy), Some(plan)) = (self.state.policy.as_ref(), self.state.initial_plan.take()) else {
                    return Err("eBPF initial policy was not compiled".into());
                };
                policy.commit_initial(plan);
                Ok(())
            }
            // lifecycle_start.go: `LocalInterface: i.currentDefaultInterfaceName()`. concord's hooks
            // expose no interface monitor, so this is the listener's own lookup (sing-box's owned
            // monitor path, core_ebpf_probe::default_iface); the monitor itself is B1b b.8.
            CheckKernelCapabilities => {
                let local_interface = self.state.current_default_interface_name();
                check_kernel_capabilities(cfg, &local_interface, probe_kernel)
            }
            StartProcessTracker => self.start_process_tracker(resources),
            // inbound_policy.go::recordInitialPolicyBackendsLocked: no backend exists before B1b/B1c.
            RecordInitialPolicyBackends => {
                if let Some(policy) = &self.state.policy {
                    policy.record_initial_backends(&[]);
                }
                Ok(())
            }
            // A change that arrived during startup wakes the rule-set worker (inbound_policy.go:135-145, Q-I).
            WakePolicyUpdateIfDirty => {
                if let Some(policy) = &self.state.policy {
                    policy.wake_policy_update_if_dirty();
                }
                Ok(())
            }
            LogCgroupRuntime | LogTcRuntime => Ok(()),
            LogStartupSummary => {
                tracing::info!(
                    "eBPF inbound started: local {}, shared {}",
                    self.spec.data_planes.local.as_str(),
                    self.spec.data_planes.shared.as_str()
                );
                Ok(())
            }
            StartTcListeners
            | StartCgroupDataPlane
            | SetupLocalRoutes
            | StartTcDataPlane
            | StartSharedRewriteDataPlane
            | AttachCgroupBackend
            | StartCgroupRecoveryScheduler
            | StartCgroupUdpReleaseReader
            | EnableTcBackend
            | StartUdpReplySweeper => Err(not_wired(stage)),
            // tc_maintenance.rs is ready; the sweep needs the TC backend's SweepFlows (b.1).
            StartTcAssignmentJanitor => Err(not_wired(stage)),
            StartTcInterfaceMonitor => self.start_tc_interface_monitor(resources),
        }
    }

    fn runtime(&self) -> RuntimeState {
        self.runtime
    }
}

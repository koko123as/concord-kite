//! Start-phase model of the eBPF inbound.
//!
//! Ported from sing-box protocol/ebpf/lifecycle_start.go::{startInbound,
//! checkKernelCapabilities,needsLPMPolicy} and action_policy.go::
//! fakeIPForceInterceptRequiredFor. Each upstream phase is one [`StartStage`] in upstream
//! order; whether a stage runs is decided from the static [`StartConfig`] and, for the
//! stages gated on what earlier stages produced, from the executor's [`RuntimeState`].

use crate::lifecycle::{combine_start_error, Resources};

/// inbound.go dataPlanes.local.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LocalDataPlane {
    #[default]
    Off,
    SocketAssign,
    Cgroup,
}

/// inbound.go dataPlanes.shared.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SharedDataPlane {
    #[default]
    Off,
    SocketAssign,
    PacketRewrite,
}

/// Policy inputs needsLPMPolicy / fakeIPForceInterceptRequired read (compiled counts).
#[derive(Clone, Debug, Default)]
pub struct PolicyInputs {
    pub local_bypass_exclude: usize,
    pub shared_bypass_exclude: usize,
    pub local_bypass_private: bool,
    pub shared_bypass_private: bool,
    pub local_include_uid: usize,
    pub local_include_uid_configured: bool,
    pub local_exclude_uid: usize,
    pub shared_include_source_cidr: usize,
    pub shared_exclude_source_cidr: usize,
    pub shared_include_mac: usize,
    pub shared_exclude_mac: usize,
    pub local_bypass_port: usize,
    pub shared_bypass_port: usize,
    pub local_dns_off: bool,
    pub shared_dns_off: bool,
    pub local_bypass_rule_sets: bool,
    pub shared_bypass_rule_sets: bool,
    pub fake_ip_ipv4: bool,
    pub fake_ip_ipv6: bool,
    pub fake_ip_icmp_reply: bool,
}

#[derive(Clone, Debug, Default)]
pub struct StartConfig {
    pub local: LocalDataPlane,
    pub shared: SharedDataPlane,
    pub enable_tcp: bool,
    pub enable_udp: bool,
    pub local_ipv6: bool,
    pub shared_ipv6: bool,
    pub android_uid_options: bool,
    pub router_needs_find_process: bool,
    pub use_platform_process_finder: bool,
    pub shared_interfaces: Vec<String>,
    pub cgroup_path: String,
    pub policy: PolicyInputs,
}

impl StartConfig {
    pub fn local_socket_assign(&self) -> bool {
        self.local == LocalDataPlane::SocketAssign
    }
    pub fn local_cgroup(&self) -> bool {
        self.local == LocalDataPlane::Cgroup
    }
    pub fn shared_socket_assign(&self) -> bool {
        self.shared == SharedDataPlane::SocketAssign
    }
    pub fn shared_rewrite(&self) -> bool {
        self.shared == SharedDataPlane::PacketRewrite
    }
    pub fn local_enabled(&self) -> bool {
        self.local != LocalDataPlane::Off
    }
    pub fn shared_enabled(&self) -> bool {
        self.shared != SharedDataPlane::Off
    }
}

/// e04d310 action_policy.go:187-210 fakeIPForceInterceptRequired (no pre-match terms, B4).
pub fn fake_ip_force_intercept_required(cfg: &StartConfig, shared: bool) -> bool {
    let p = &cfg.policy;
    if !p.fake_ip_ipv4 && !p.fake_ip_ipv6 {
        return false;
    }
    if p.fake_ip_icmp_reply {
        return true;
    }
    if shared {
        return p.shared_bypass_private
            || p.shared_include_source_cidr > 0
            || p.shared_exclude_source_cidr > 0
            || p.shared_include_mac > 0
            || p.shared_exclude_mac > 0
            || p.shared_bypass_port > 0
            || p.shared_dns_off
            || p.shared_bypass_rule_sets;
    }
    p.local_bypass_private
        || p.local_include_uid_configured
        || p.local_exclude_uid > 0
        || p.local_bypass_port > 0
        || p.local_dns_off
        || p.local_bypass_rule_sets
}

/// e04d310 lifecycle_start.go:564-587 needsLPMPolicy (no pre-match terms, B4).
pub fn needs_lpm_policy(cfg: &StartConfig) -> bool {
    let p = &cfg.policy;
    let (local, shared) = (cfg.local_enabled(), cfg.shared_enabled());
    if (local && (p.local_bypass_exclude > 0 || p.local_bypass_private))
        || (shared && (p.shared_bypass_exclude > 0 || p.shared_bypass_private))
    {
        return true;
    }
    if (local && fake_ip_force_intercept_required(cfg, false))
        || (shared && fake_ip_force_intercept_required(cfg, true))
    {
        return true;
    }
    if (cfg.local_socket_assign() || cfg.local_cgroup()) && (p.local_include_uid > 0 || p.local_exclude_uid > 0) {
        return true;
    }
    if (cfg.shared_socket_assign() || cfg.shared_rewrite())
        && (p.shared_include_source_cidr > 0 || p.shared_exclude_source_cidr > 0)
    {
        return true;
    }
    // A configured bypass rule-set can publish CIDRs after a refresh even when its
    // current snapshot is empty, so the LPM capability is reserved up front.
    p.local_bypass_rule_sets || p.shared_bypass_rule_sets
}

/// commonEBPF.KernelProbeMode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelProbeMode {
    Shared,
    Local,
    All,
}

/// commonEBPF.KernelProbeDataPlane ("" is None).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelProbeDataPlane {
    SocketAssign,
    Cgroup,
    PacketRewrite,
}

/// commonEBPF.KernelProbeOptions as built by checkKernelCapabilities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelProbeOptions {
    pub mode: KernelProbeMode,
    pub local_data_plane: Option<KernelProbeDataPlane>,
    pub shared_data_plane: Option<KernelProbeDataPlane>,
    pub network: Vec<&'static str>,
    pub interface_names: Vec<String>,
    pub cgroup_path: String,
    pub local_interface: String,
    pub enable_ipv6: bool,
    pub need_lpm_policy: bool,
    pub need_process_tracking: bool,
    pub icmp_echo_reply: bool,
}

/// lifecycle_start.go::checkKernelCapabilities: probe item selection.
pub fn kernel_probe_options(cfg: &StartConfig, default_interface: &str) -> KernelProbeOptions {
    let local_selected = cfg.local_socket_assign() || cfg.local_cgroup();
    let shared_selected = cfg.shared_socket_assign() || cfg.shared_rewrite();
    let mode = if local_selected && shared_selected {
        KernelProbeMode::All
    } else if local_selected {
        KernelProbeMode::Local
    } else {
        KernelProbeMode::Shared
    };
    let mut network = Vec::with_capacity(2);
    if cfg.enable_tcp {
        network.push("tcp");
    }
    if cfg.enable_udp {
        network.push("udp");
    }
    let local_data_plane = if cfg.local_socket_assign() {
        Some(KernelProbeDataPlane::SocketAssign)
    } else if cfg.local_cgroup() {
        Some(KernelProbeDataPlane::Cgroup)
    } else {
        None
    };
    let shared_data_plane = if cfg.shared_socket_assign() {
        Some(KernelProbeDataPlane::SocketAssign)
    } else if cfg.shared_rewrite() {
        Some(KernelProbeDataPlane::PacketRewrite)
    } else {
        None
    };
    KernelProbeOptions {
        mode,
        local_data_plane,
        shared_data_plane,
        network,
        interface_names: cfg.shared_interfaces.clone(),
        cgroup_path: cfg.cgroup_path.clone(),
        local_interface: default_interface.to_string(),
        enable_ipv6: (local_selected && cfg.local_ipv6) || (shared_selected && cfg.shared_ipv6),
        need_lpm_policy: needs_lpm_policy(cfg),
        need_process_tracking: local_selected && cfg.router_needs_find_process && !cfg.use_platform_process_finder,
        icmp_echo_reply: cfg.policy.fake_ip_icmp_reply,
    }
}

/// Run checkKernelCapabilities against a prober; any required issue fails the start.
pub fn check_kernel_capabilities(
    cfg: &StartConfig,
    default_interface: &str,
    probe: impl FnOnce(&KernelProbeOptions) -> Result<crate::kernel::ProbeReport, String>,
) -> Result<(), String> {
    let report = probe(&kernel_probe_options(cfg, default_interface))
        .map_err(|e| format!("probe eBPF kernel capabilities: {e}"))?;
    match required_error(&report) {
        Some(e) => Err(format!("probe eBPF kernel capabilities: {e}")),
        None => Ok(()),
    }
}

/// sing-ebpf 57b271b kernel_probe_plan.go:195-203 `RequiredError`: the first required finding
/// that failed or is unknown, in report order, as `eBPF capability <FAIL|UNKNOWN>: <feature>
/// (<detail>)` (statuses as kernel_probe_plan.go:33-36 spell them).
///
/// Decision (fix/audit-probe-text): the start error names the finding, as sing-box e04d310
/// lifecycle_start.go `checkKernelCapabilities` does (`E.Cause(report.RequiredError(), "probe
/// eBPF kernel capabilities")`), instead of only counting them. Reference: NetProxy dfa0788 ships
/// that core, so its failed start carries the feature and the kernel's reason. Reason: with only
/// `1 required failure(s), 0 unknown` in run/last_error (docs/device-check.md API 30 run) nobody
/// can tell which capability the phone lacks without a separate diagnosis.
pub fn required_error(report: &crate::kernel::ProbeReport) -> Option<String> {
    use crate::kernel::{ProbeLevel, ProbeStatus};
    report
        .items
        .iter()
        .find(|i| i.level == ProbeLevel::Required && matches!(i.status, ProbeStatus::Fail | ProbeStatus::Unknown))
        .map(|i| {
            let status = if i.status == ProbeStatus::Fail { "FAIL" } else { "UNKNOWN" };
            format!("eBPF capability {status}: {} ({})", i.feature, i.detail)
        })
}

/// The phases of startInbound, in upstream order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartStage {
    ResetDefaultInterfaceWarnings,
    ReclaimPreviousTcDataPlane,
    ResolveAndroidUidPolicy,
    CompileActionPolicy,
    CheckKernelCapabilities,
    StartProcessTracker,
    StartTcListeners,
    StartCgroupDataPlane,
    SetupLocalRoutes,
    StartTcDataPlane,
    StartBypassRuleSets,
    StartSharedRewriteDataPlane,
    AttachCgroupBackend,
    StartCgroupRecoveryScheduler,
    StartCgroupUdpReleaseReader,
    EnableTcBackend,
    StartTcAssignmentJanitor,
    StartTcInterfaceMonitor,
    LogCgroupRuntime,
    LogTcRuntime,
    StartUdpReplySweeper,
    LogStartupSummary,
}

impl StartStage {
    /// e04d310 lifecycle_start.go:70-160 `startInbound`: the action policy is compiled up front
    /// (:82-86, `compileActionPolicy`); the bypass rule sets start once the TC data plane is up
    /// (:122-124), before the shared rewrite. The 8fcc403 policy-updater stages
    /// (startPolicySubscriptions, commitInitialPolicyCandidate, recordInitialPolicyBackends,
    /// wakePolicyUpdateIfDirty) do not exist there (docs/port-baseline-diff.md B3).
    pub const ORDER: [StartStage; 22] = [
        Self::ResetDefaultInterfaceWarnings,
        Self::ReclaimPreviousTcDataPlane,
        Self::ResolveAndroidUidPolicy,
        Self::CompileActionPolicy,
        Self::CheckKernelCapabilities,
        Self::StartProcessTracker,
        Self::StartTcListeners,
        Self::StartCgroupDataPlane,
        Self::SetupLocalRoutes,
        Self::StartTcDataPlane,
        Self::StartBypassRuleSets,
        Self::StartSharedRewriteDataPlane,
        Self::AttachCgroupBackend,
        Self::StartCgroupRecoveryScheduler,
        Self::StartCgroupUdpReleaseReader,
        Self::EnableTcBackend,
        Self::StartTcAssignmentJanitor,
        Self::StartTcInterfaceMonitor,
        Self::LogCgroupRuntime,
        Self::LogTcRuntime,
        Self::StartUdpReplySweeper,
        Self::LogStartupSummary,
    ];

    /// Upstream E.Cause wrapper for the stage's error, if any.
    pub fn error_cause(self) -> Option<&'static str> {
        match self {
            Self::ReclaimPreviousTcDataPlane => Some("reclaim previous TC data plane"),
            Self::ResolveAndroidUidPolicy => Some("resolve Android UID policy"),
            Self::CompileActionPolicy => Some("compile eBPF policy"),
            // lifecycle_start.go:122-124
            Self::StartBypassRuleSets => Some("initialize TC eBPF bypass-rule-set"),
            Self::SetupLocalRoutes => Some("configure eBPF redirect routes"),
            _ => None,
        }
    }
}

/// What earlier stages produced: TC backend / TC data plane (startTCDataPlane), cgroup
/// backend (startCgroupDataPlane) and shared rewrite instance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuntimeState {
    pub tc_backend: bool,
    pub tc_data_plane: bool,
    pub cgroup_backend: bool,
    pub shared_rewrite: bool,
}

/// Whether `stage` runs, given config and what has been produced so far.
pub fn stage_applies(stage: StartStage, cfg: &StartConfig, rt: RuntimeState) -> bool {
    use StartStage::*;
    match stage {
        ResolveAndroidUidPolicy => cfg.local_enabled() && cfg.android_uid_options,
        // startTCListenersIfNeeded
        StartTcListeners => cfg.local_socket_assign() || cfg.shared_socket_assign(),
        SetupLocalRoutes => cfg.local_cgroup() || cfg.shared_rewrite(),
        StartSharedRewriteDataPlane => cfg.shared_rewrite(),
        AttachCgroupBackend | StartCgroupRecoveryScheduler | StartCgroupUdpReleaseReader | LogCgroupRuntime => {
            rt.cgroup_backend
        }
        EnableTcBackend => rt.tc_backend,
        StartTcAssignmentJanitor => rt.tc_backend && !cfg.shared_rewrite(),
        StartTcInterfaceMonitor => rt.tc_backend || rt.cgroup_backend || rt.shared_rewrite,
        // Early return when neither a TC data plane nor a shared rewrite runs.
        LogTcRuntime => rt.tc_data_plane || rt.shared_rewrite,
        StartUdpReplySweeper => {
            (rt.tc_data_plane || rt.shared_rewrite)
                && cfg.enable_udp
                && (cfg.local_socket_assign() || cfg.shared_socket_assign())
        }
        _ => true,
    }
}

/// Performs one stage. Acquired resources go into `resources` so a failed start can be
/// rolled back.
pub trait StartExecutor {
    fn run(&mut self, stage: StartStage, cfg: &StartConfig, resources: &mut Resources) -> Result<(), String>;
    fn runtime(&self) -> RuntimeState;
}

/// lifecycle_start.go::startInbound plus Start's combineStartError(cleanupStartFailure).
pub fn start_inbound(cfg: &StartConfig, exec: &mut dyn StartExecutor, resources: &mut Resources) -> Result<(), String> {
    for stage in StartStage::ORDER {
        if !stage_applies(stage, cfg, exec.runtime()) {
            continue;
        }
        if let Err(e) = exec.run(stage, cfg, resources) {
            let e = match stage.error_cause() {
                Some(c) => format!("{c}: {e}"),
                None => e,
            };
            return Err(combine_start_error(e, resources.close().err()));
        }
    }
    Ok(())
}

/// Start(StartStateInitialize) gate from lifecycle_start.go::Start: retained instances
/// (lifecycle_retry.go::retryRetainedInbounds) are retried before anything new attaches;
/// if any still holds resources the initialize fails and they stay registered.
pub fn initialize_after_retry(retained: &mut crate::lifecycle::RetryRegistry) -> Result<(), String> {
    retained.retry()?;
    if !retained.is_empty() {
        return Err("stale eBPF resources are still attached".into());
    }
    Ok(())
}

/// udp_nat.go idleUDPNATService start/Close: starts at most once, never after Close.
#[derive(Debug, Default)]
pub struct StartOnce {
    started: bool,
    closed: bool,
}

impl StartOnce {
    /// Returns true only on the call that actually starts.
    pub fn start(&mut self) -> bool {
        if self.started || self.closed {
            return false;
        }
        self.started = true;
        true
    }
    pub fn close(&mut self) {
        self.closed = true;
    }
    pub fn started(&self) -> bool {
        self.started
    }
}

#[cfg(test)]
mod tests;

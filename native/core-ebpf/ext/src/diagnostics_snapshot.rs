//! The running listener's [`EbpfDiagnosticsProvider`]: sing-box e04d310
//! `protocol/ebpf/diagnostics_snapshot.go::Diagnostics` (`diagnosticsLocked`) behind
//! `diagnostics_api.go::{EBPFDiagnostics, EBPFKernelRuntime}`, registered in the slot
//! `GET /ebpf` reads ([`crate::diagnostics::providers`], H8).
//!
//! The listener hands its spec in once and a [`RuntimeView`] closure that reads what its running
//! data planes report; this file turns them into the snapshot. The derivations themselves
//! (state, current issue, attachment roles, the 500ms cache, the kernel-runtime gate) are
//! `core_ebpf_config::runtime_diagnostics` and tested there.
//!
//! Behaviour list (diagnostics_snapshot.go unless named; each has a test below):
//! - S1 the instance id is drawn once per listener (`rand.Text()`, 26 base32 characters) and kept
//!   for every later snapshot (:54-56).
//! - S2 the snapshot carries schema version 40, the tag, `observed_at`, which paths are enabled and
//!   `fakeip_icmp_reply` (:59-68).
//! - S3 `local.data_plane` is set only when the local path is enabled (:69-70), `shared.data_plane`
//!   only when the shared path is (:101-103).
//! - S4 attachments are sorted by interface name (:166-168).
//! - S5 waiting roles/interfaces (:534-577): local socket_assign with no local attachment waits on
//!   the default interface (`"default"` when unknown); the shared path with no shared attachment
//!   waits on each active configured interface still unattached, or `"configured interface"`
//!   when none is configured; roles and interfaces are each listed once.
//! - S6 active shared interfaces drop the default interface unless
//!   `allow_default_upstream_interface` (interface_topology.go:34-41).
//! - S7 bypass rule sets with no recorded failure are consistent and not pending, and the policy
//!   epoch converges when both scopes are consistent, not pending and at their expected version
//!   (:282-322).
//! - S8 `state` and then `recovery.current_issue` are derived last (:449-450).
//! - S9 the API answer is cached for 500ms (diagnostics_api.go:17-28).
//! - S10 the kernel runtime goes through the single-slot gate with its 5s cache
//!   (diagnostics_api.go:64-101); decision (not upstream): while the listener hands no kernel
//!   owners in, the scan answers `status: unknown` with [`OWNERS_NOT_WIRED`] rather than an empty
//!   `pass`, so a client never reads "nothing loaded" as healthy.
//! - S11 the listener registers its provider once it started and unregisters it on close
//!   (lifecycle: H8 of diagnostics.rs; upstream walks the inbound manager instead).
//!
//! - S12 a bypass rule-set scope reports `consistent = !inconsistent`, `pending = needsRetry`, its
//!   confirmed/expected versions, its retry count and the version of each running backend
//!   (:283-310).
//! - S13 the listener's view (:125, :152-156, :283-310, :558/:565): the TC data plane's
//!   attachments then the shared data plane's; the local scope reports `TC` when local is
//!   socket_assign and the TC backend runs, the shared scope `packet_rewrite` when the shared
//!   rewrite backend runs and `TC` when shared is socket_assign and the TC backend runs; the
//!   default interface is the interface monitor's (empty while it does not run); rule sets never
//!   started read as Go's zero state.
//!
//! - S14 the TC status (:123-150) from the TC data plane's `TCDiagnostics`
//!   (`core_ebpf_tc::tc_diagnostics`): lookup modes and fallback, attachment mode, the network
//!   info (delivery interface and index, namespace, routing mark / table / priority / slot), the
//!   attachment and retired counts, `requires_rebuild`, `backend_mode = "socket_assign"` and
//!   `health_status` — `needs_reconcile` when a rebuild is required, else `waiting_for_interface`
//!   with no attachment, else `attached`; all left empty without a TC data plane.
//!
//! - S15 the `tc.` selections, the TC health-check / reconcile times with the `degraded` /
//!   `recovering` / `needs_reconcile` adjustments, the recovery block, the network generation and
//!   the sweep counters (:127, :205-281): `crate::diagnostics_tc_extra` X1–X8, read from the
//!   interface loop's history and generation and the janitor's counters.
//!
//! Not wired yet (decision, review §135: wire what decides `state` for the data planes this build
//! can start — TC attachments, the monitored default interface, the rule-set scopes, the TC status
//! — and leave the rest at its zero value until their owners exist): the other selections,
//! self-bypass, cgroup/UDP state (the cgroup and shared rewrite start stages refuse in this build,
//! so no running listener has them), the cgroup recovery-queue overflows (:252-256), counters
//! other than the recovery ones and their samples, the last error (:71-121, :170-204, :323-447).

use std::sync::{Arc, Mutex};
use std::time::Instant;

use core_ebpf_config::config::DataPlaneKind;
use core_ebpf_config::inbound::InboundSpec;
use core_ebpf_config::runtime_diagnostics::{
    attachment_has_interface, attachment_has_role, finish_diagnostics, CancelToken, DiagnosticsApiCache,
    EbpfAttachmentDiagnostics, EbpfBypassRuleSetDiagnostics, EbpfDiagnosticsProvider, EbpfKernelRuntimeDiagnostics,
    EbpfPolicyEpochDiagnostics, EbpfRuntimeDiagnostics, KernelRuntimeGate, Timestamp, EBPF_DIAGNOSTICS_SCHEMA_VERSION,
};

use core_ebpf_config::bypass_rule_set::{BypassRuleSetScopes, ScopeState};
use core_ebpf_config::runtime_diagnostics::EbpfBypassRuleSetBackendState;
use core_ebpf_config::runtime_diagnostics::EbpfTcStatus;
use core_ebpf_tc::interfaces::{SharedDataPlaneOps as _, TcDataPlaneOps as _};
use core_ebpf_tc::tc_diagnostics::TcDiagnostics;

use crate::diagnostics::ProviderSlot;
use crate::interfaces::{InboundWorkers, SharedInterfaces};

/// S10: the kernel-runtime error while no owner is handed in.
pub const OWNERS_NOT_WIRED: &str = "kernel runtime owners not wired";

/// What the listener's spec fixes for its whole life (`Inbound` fields diagnosticsLocked reads).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnapshotSpec {
    pub tag: String,
    pub local: DataPlaneKind,
    pub shared: DataPlaneKind,
    pub fakeip_icmp_reply: bool,
    /// `sharedOptions.Interface`
    pub shared_interfaces: Vec<String>,
    /// `sharedOptions.AllowDefaultUpstreamInterface`
    pub allow_default_upstream_interface: bool,
}

impl SnapshotSpec {
    pub fn from_inbound(tag: &str, spec: &InboundSpec) -> Self {
        SnapshotSpec {
            tag: tag.to_string(),
            local: spec.data_planes.local,
            shared: spec.data_planes.shared,
            fakeip_icmp_reply: spec.fakeip_icmp_reply,
            shared_interfaces: spec.shared_options.interface.clone(),
            allow_default_upstream_interface: spec.shared_allow_default_upstream_interface,
        }
    }
    fn local_enabled(&self) -> bool {
        self.local != DataPlaneKind::Disabled
    }
    fn shared_enabled(&self) -> bool {
        self.shared != DataPlaneKind::Disabled
    }
}

/// What the running data planes report at snapshot time.
#[derive(Debug, Clone)]
pub struct RuntimeView {
    pub attachments: Vec<EbpfAttachmentDiagnostics>,
    /// `monitoredDefaultInterfaceName()`; empty when unknown.
    pub default_interface: String,
    pub local_bypass_rule_set: EbpfBypassRuleSetDiagnostics,
    pub shared_bypass_rule_set: EbpfBypassRuleSetDiagnostics,
    /// `tcDataPlane.TCDiagnostics()`; `None` without a TC data plane (S14).
    pub tc: Option<TcDiagnostics>,
    /// The loop history, generation and sweep counters (diagnostics_tc_extra.rs X3–X7).
    pub tc_extra: crate::diagnostics_tc_extra::TcExtraView,
}

impl Default for RuntimeView {
    /// S7: no recorded rule-set failure (`!inconsistent`, `!needsRetry`, versions 0).
    fn default() -> Self {
        let clean = EbpfBypassRuleSetDiagnostics { consistent: true, ..Default::default() };
        RuntimeView {
            attachments: Vec::new(),
            default_interface: String::new(),
            local_bypass_rule_set: clean.clone(),
            shared_bypass_rule_set: clean,
            tc: None,
            tc_extra: Default::default(),
        }
    }
}

/// interface_topology.go::activeSharedInterfaces (S6).
pub fn active_shared_interfaces(configured: &[String], default_interface: &str, allow_default: bool) -> Vec<String> {
    if allow_default {
        return configured.to_vec();
    }
    configured.iter().filter(|i| *i != default_interface).cloned().collect()
}

/// diagnostics_snapshot.go::waitingAttachmentDiagnostics (S5).
pub fn waiting_attachments(
    spec: &SnapshotSpec,
    attachments: &[EbpfAttachmentDiagnostics],
    default_interface: &str,
) -> (Vec<String>, Vec<String>) {
    let mut roles: Vec<String> = Vec::new();
    let mut interfaces: Vec<String> = Vec::new();
    let mut add = |role: &str, interface: &str| {
        if !roles.iter().any(|r| r == role) {
            roles.push(role.to_string());
        }
        if !interface.is_empty() && !interfaces.iter().any(|i| i == interface) {
            interfaces.push(interface.to_string());
        }
    };
    if spec.local == DataPlaneKind::SocketAssign && !attachment_has_role(attachments, "local") {
        add("local", if default_interface.is_empty() { "default" } else { default_interface });
    }
    if spec.shared_enabled() && !attachment_has_role(attachments, "shared") {
        let configured =
            active_shared_interfaces(&spec.shared_interfaces, default_interface, spec.allow_default_upstream_interface);
        if configured.is_empty() {
            add("shared", "configured interface");
        } else {
            for interface in &configured {
                if !attachment_has_interface(attachments, interface, "shared") {
                    add("shared", interface);
                }
            }
        }
    }
    (roles, interfaces)
}

/// S14: diagnostics_snapshot.go:127-150, the TC status of a running TC data plane.
pub fn tc_status(tc: &TcDiagnostics) -> EbpfTcStatus {
    let n = &tc.network_info;
    let health_status = if tc.requires_rebuild {
        "needs_reconcile"
    } else if tc.attachment_count == 0 {
        "waiting_for_interface"
    } else {
        "attached"
    };
    EbpfTcStatus {
        listener_lookup_mode: tc.listener_lookup_mode.clone(),
        udp_listener_lookup_mode: tc.udp_listener_lookup_mode.clone(),
        udp_listener_lookup_fallback: tc.udp_listener_lookup_fallback.clone(),
        attachment_mode: tc.attachment_mode.clone(),
        delivery_interface: n.delivery_interface.clone(),
        network_namespace: n.namespace.clone(),
        delivery_interface_index: i64::from(n.delivery_interface_index),
        routing_mark: n.routing_mark,
        routing_table: n.routing_table,
        routing_priority: n.routing_priority,
        routing_slot: n.routing_slot,
        attachment_count: tc.attachment_count as i64,
        retired_attachment_count: tc.retired_attachment_count as i64,
        retired_delivery_count: tc.retired_delivery_count as i64,
        requires_rebuild: tc.requires_rebuild,
        backend_mode: "socket_assign".to_string(),
        health_status: health_status.to_string(),
        ..Default::default()
    }
}

/// diagnosticsLocked for what is wired (S2–S8, S14).
pub fn build_snapshot(spec: &SnapshotSpec, instance_id: &str, mut view: RuntimeView) -> EbpfRuntimeDiagnostics {
    let mut d = EbpfRuntimeDiagnostics {
        instance_id: instance_id.to_string(),
        schema_version: EBPF_DIAGNOSTICS_SCHEMA_VERSION,
        observed_at: Timestamp::now(),
        tag: spec.tag.clone(),
        fakeip_icmp_reply: spec.fakeip_icmp_reply,
        ..Default::default()
    };
    d.local.enabled = spec.local_enabled();
    d.shared.enabled = spec.shared_enabled();
    if d.local.enabled {
        d.local.data_plane = spec.local.as_str().to_string();
    }
    if d.shared.enabled {
        d.shared.data_plane = spec.shared.as_str().to_string();
    }
    view.attachments.sort_by(|a, b| a.interface_name.cmp(&b.interface_name));
    let (roles, interfaces) = waiting_attachments(spec, &view.attachments, &view.default_interface);
    d.waiting_roles = roles;
    d.waiting_interfaces = interfaces;
    d.attachments = view.attachments;
    if let Some(tc) = &view.tc {
        d.tc = tc_status(tc);
    }
    // diagnostics_tc_extra.rs X1-X8 (:127, :205-281)
    crate::diagnostics_tc_extra::apply(&mut d, view.tc.as_ref(), &view.tc_extra);
    let (l, s) = (view.local_bypass_rule_set, view.shared_bypass_rule_set);
    d.policy.epoch = EbpfPolicyEpochDiagnostics {
        local_confirmed: l.policy_version,
        local_expected: l.expected_policy_version,
        shared_confirmed: s.policy_version,
        shared_expected: s.expected_policy_version,
        converged: l.consistent
            && s.consistent
            && !l.pending
            && !s.pending
            && l.policy_version == l.expected_policy_version
            && s.policy_version == s.expected_policy_version,
    };
    d.local.bypass_rule_set = l;
    d.shared.bypass_rule_set = s;
    finish_diagnostics(&mut d);
    d
}

/// Go `crypto/rand.Text`: 26 characters of the standard base32 alphabet (S1).
pub fn rand_text() -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bytes = [0u8; 26];
    let mut filled = 0;
    while filled < bytes.len() {
        // SAFETY: the pointer and length stay inside `bytes`.
        let n = unsafe { libc::getrandom(bytes[filled..].as_mut_ptr().cast(), bytes.len() - filled, 0) };
        if n > 0 {
            filled += n as usize;
        } else if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            break;
        }
    }
    bytes.iter().map(|b| ALPHABET[(*b & 31) as usize] as char).collect()
}

type ViewFn = Box<dyn Fn() -> RuntimeView + Send + Sync>;

/// The listener's provider (`Inbound` as adapter.EBPFDiagnosticsProvider).
pub struct ListenerDiagnostics {
    spec: SnapshotSpec,
    view: ViewFn,
    instance_id: Mutex<String>,
    cache: DiagnosticsApiCache,
    kernel: KernelRuntimeGate,
}

impl ListenerDiagnostics {
    pub fn new(spec: SnapshotSpec, view: impl Fn() -> RuntimeView + Send + Sync + 'static) -> Self {
        ListenerDiagnostics {
            spec,
            view: Box::new(view),
            instance_id: Mutex::new(String::new()),
            cache: DiagnosticsApiCache::default(),
            kernel: KernelRuntimeGate::default(),
        }
    }

    /// diagnostics_snapshot.go::Diagnostics (uncached).
    pub fn diagnostics(&self) -> EbpfRuntimeDiagnostics {
        let id = {
            let mut id = self.instance_id.lock().unwrap();
            if id.is_empty() {
                *id = rand_text();
            }
            id.clone()
        };
        build_snapshot(&self.spec, &id, (self.view)())
    }
}

impl EbpfDiagnosticsProvider for ListenerDiagnostics {
    fn ebpf_diagnostics(&self) -> EbpfRuntimeDiagnostics {
        self.cache.get(Instant::now(), || self.diagnostics())
    }
    fn ebpf_kernel_runtime(&self, ctx: &CancelToken) -> EbpfKernelRuntimeDiagnostics {
        self.kernel.get(ctx, |_| EbpfKernelRuntimeDiagnostics::unknown(Timestamp::now(), OWNERS_NOT_WIRED))
    }
}

/// S11: what the listener calls once `start` succeeded, with the view of its running parts.
pub fn register_listener(
    slot: &ProviderSlot,
    instance: u64,
    spec: SnapshotSpec,
    view: impl Fn() -> RuntimeView + Send + Sync + 'static,
) {
    slot.register(instance, Arc::new(ListenerDiagnostics::new(spec, view)));
}

/// S12: diagnostics_snapshot.go:283-310 `scopedBypassRuleSetDiagnostics` of one scope; `backends`
/// names the running backends the scope reports a version for (absent from the record: version 0,
/// not known, as Go's zero `backendVersion`).
pub fn bypass_rule_set_diagnostics(scope: &ScopeState, backends: &[&str]) -> EbpfBypassRuleSetDiagnostics {
    EbpfBypassRuleSetDiagnostics {
        consistent: !scope.policy.inconsistent,
        pending: scope.needs_retry,
        policy_version: scope.policy.policy_version,
        expected_policy_version: scope.policy.expected_version,
        retry_count: scope.retry_count,
        backend_state: backends
            .iter()
            .map(|name| {
                let v = scope.policy.backends.get(*name).cloned().unwrap_or_default();
                (name.to_string(), EbpfBypassRuleSetBackendState { version: v.version, known: v.known })
            })
            .collect(),
    }
}

/// What [`ListenerRuntime::view`] read, before it becomes a [`RuntimeView`] (S13).
#[derive(Default)]
pub struct RuntimeParts {
    /// `tcDataPlane.AttachmentDiagnostics()` (None: no data plane or closed)
    pub tc_attachments: Option<Vec<EbpfAttachmentDiagnostics>>,
    /// `sharedDataPlane.AttachmentDiagnostics()`
    pub shared_attachments: Option<Vec<EbpfAttachmentDiagnostics>>,
    /// `runtime.tcBackend() != nil`
    pub tc_backend: bool,
    /// `runtime.sharedRewrite.sharedBackendInstance() != nil`
    pub shared_rewrite_backend: bool,
    /// `monitoredDefaultInterfaceName()`
    pub default_interface: String,
    /// `tcDataPlane.TCDiagnostics()` (None: no TC data plane)
    pub tc: Option<TcDiagnostics>,
    /// `localBypassRules` / `sharedBypassRules` (None: never started, Go's zero state)
    pub scopes: Option<BypassRuleSetScopes>,
    /// diagnostics_tc_extra.rs X3–X7
    pub tc_extra: crate::diagnostics_tc_extra::TcExtraView,
}

/// S13: diagnostics_snapshot.go:125, 152-156 (attachments of the TC and shared data planes, TC
/// first), :283-310 (rule-set scopes and the backends they report) and :558/:565 (the monitored
/// default interface). The cgroup backend is not in this build (its start stage refuses), so no
/// `cgroup` backend state and no cgroup attachment are reported.
pub fn runtime_view(parts: RuntimeParts, local_socket_assign: bool, shared_socket_assign: bool) -> RuntimeView {
    let mut attachments = parts.tc_attachments.unwrap_or_default();
    attachments.extend(parts.shared_attachments.unwrap_or_default());
    let scopes = parts.scopes.unwrap_or_default();
    let mut local_backends = Vec::new();
    if local_socket_assign && parts.tc_backend {
        local_backends.push("TC");
    }
    let mut shared_backends = Vec::new();
    if parts.shared_rewrite_backend {
        shared_backends.push("packet_rewrite");
    }
    if shared_socket_assign && parts.tc_backend {
        shared_backends.push("TC");
    }
    RuntimeView {
        attachments,
        default_interface: parts.default_interface,
        local_bypass_rule_set: bypass_rule_set_diagnostics(&scopes.local, &local_backends),
        shared_bypass_rule_set: bypass_rule_set_diagnostics(&scopes.shared, &shared_backends),
        tc: parts.tc,
        tc_extra: parts.tc_extra,
    }
}

/// The running listener's parts the snapshot reads (S13). Each lock is taken alone and released
/// before the next, so a snapshot never holds two of them.
#[derive(Clone)]
pub struct ListenerRuntime {
    pub interfaces: Option<SharedInterfaces>,
    pub workers: Arc<Mutex<InboundWorkers>>,
    pub local_socket_assign: bool,
    pub shared_socket_assign: bool,
    /// The janitor's sweep counters (`StartState::sweep_diagnostics`, X6).
    pub sweep: Option<Arc<core_ebpf_tc::sweep_diagnostics::TcSweepDiagnostics>>,
}

impl ListenerRuntime {
    pub fn view(&self) -> RuntimeView {
        let mut parts = RuntimeParts::default();
        if let Some(interfaces) = &self.interfaces {
            let i = interfaces.lock().unwrap_or_else(|e| e.into_inner());
            parts.tc_attachments = i.tc.as_ref().and_then(|p| p.attachment_diagnostics());
            parts.tc = i.tc.as_ref().map(|p| p.tc_diagnostics());
            parts.shared_attachments = i.shared.as_ref().and_then(|p| p.attachment_diagnostics());
            parts.tc_backend = i.tc_backend.get().is_some();
            parts.shared_rewrite_backend = i.shared.as_ref().is_some_and(|p| !p.state().0);
            // X3-X5: `i.diagnostics` and `runtime.networkGeneration` (:33, :205-220)
            parts.tc_extra.history = Some(i.state.history.clone());
            parts.tc_extra.network_generation = i.state.generation.current();
        }
        parts.tc_extra.sweep = self.sweep.clone();
        let bypass = {
            let w = self.workers.lock().unwrap_or_else(|e| e.into_inner());
            parts.default_interface =
                w.monitor.as_ref().map(|m| m.monitored_default_interface_name()).unwrap_or_default();
            w.bypass.clone()
        };
        parts.scopes = bypass.map(|b| b.lock().0.clone());
        runtime_view(parts, self.local_socket_assign, self.shared_socket_assign)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ebpf_config::runtime_diagnostics::{STATE_NEEDS_ATTENTION, STATE_NORMAL, STATE_WAITING_FOR_INTERFACE};

    fn spec(local: DataPlaneKind, shared: DataPlaneKind) -> SnapshotSpec {
        SnapshotSpec { tag: "kite-ebpf".into(), local, shared, ..Default::default() }
    }
    fn att(name: &str, role: &str) -> EbpfAttachmentDiagnostics {
        EbpfAttachmentDiagnostics { interface_name: name.into(), role: role.into(), ..Default::default() }
    }

    /// S1 — diagnostics_snapshot.go:54-56
    #[test]
    fn s1_instance_id_is_drawn_once() {
        let p = ListenerDiagnostics::new(spec(DataPlaneKind::Cgroup, DataPlaneKind::Disabled), RuntimeView::default);
        let a = p.diagnostics().instance_id;
        let b = p.diagnostics().instance_id;
        assert_eq!(a, b);
        assert_eq!(a.len(), 26);
        assert!(a.bytes().all(|c| c.is_ascii_uppercase() || (b'2'..=b'7').contains(&c)));
        assert_ne!(rand_text(), rand_text());
    }

    /// S2 — diagnostics_snapshot.go:59-68
    #[test]
    fn s2_header_fields() {
        let mut s = spec(DataPlaneKind::SocketAssign, DataPlaneKind::PacketRewrite);
        s.fakeip_icmp_reply = true;
        let d = build_snapshot(&s, "ID", RuntimeView::default());
        assert_eq!(d.schema_version, 40);
        assert_eq!((d.tag.as_str(), d.instance_id.as_str()), ("kite-ebpf", "ID"));
        assert!(d.local.enabled && d.shared.enabled && d.fakeip_icmp_reply);
        assert!(d.observed_at.unix_millis().is_some());
    }

    /// S3 — diagnostics_snapshot.go:69-70, 101-103
    #[test]
    fn s3_data_plane_names_only_for_enabled_paths() {
        let d = build_snapshot(&spec(DataPlaneKind::Cgroup, DataPlaneKind::Disabled), "", RuntimeView::default());
        assert_eq!((d.local.data_plane.as_str(), d.shared.data_plane.as_str()), ("cgroup", ""));
        assert!(!d.shared.enabled);
        let d =
            build_snapshot(&spec(DataPlaneKind::Disabled, DataPlaneKind::PacketRewrite), "", RuntimeView::default());
        assert_eq!((d.local.data_plane.as_str(), d.shared.data_plane.as_str()), ("", "packet_rewrite"));
    }

    /// S4 — diagnostics_snapshot.go:166-168
    #[test]
    fn s4_attachments_sorted_by_interface() {
        let view =
            RuntimeView { attachments: vec![att("wlan0", "shared"), att("eth0", "local")], ..Default::default() };
        let d = build_snapshot(&spec(DataPlaneKind::SocketAssign, DataPlaneKind::PacketRewrite), "", view);
        let names: Vec<_> = d.attachments.iter().map(|a| a.interface_name.as_str()).collect();
        assert_eq!(names, ["eth0", "wlan0"]);
    }

    /// S5 — diagnostics_snapshot.go:534-577
    #[test]
    fn s5_waiting_roles_and_interfaces() {
        let mut s = spec(DataPlaneKind::SocketAssign, DataPlaneKind::PacketRewrite);
        assert_eq!(
            waiting_attachments(&s, &[], ""),
            (
                vec!["local".to_string(), "shared".to_string()],
                vec!["default".to_string(), "configured interface".to_string()]
            )
        );
        s.shared_interfaces = vec!["wlan0".into(), "rndis0".into(), "wlan0".into()];
        let (roles, ifaces) = waiting_attachments(&s, &[att("wlan0", "local")], "eth0");
        assert_eq!(roles, ["shared"]);
        assert_eq!(ifaces, ["wlan0", "rndis0"]);
        // `local+shared` satisfies both roles; cgroup local never waits.
        let (roles, _) = waiting_attachments(&s, &[att("wlan0", "local+shared")], "eth0");
        assert!(roles.is_empty());
        let (roles, _) = waiting_attachments(&spec(DataPlaneKind::Cgroup, DataPlaneKind::Disabled), &[], "");
        assert!(roles.is_empty());
    }

    /// S6 — interface_topology.go:34-41
    #[test]
    fn s6_active_shared_interfaces() {
        let c = vec!["wlan0".to_string(), "eth0".to_string()];
        assert_eq!(active_shared_interfaces(&c, "eth0", false), ["wlan0"]);
        assert_eq!(active_shared_interfaces(&c, "eth0", true), ["wlan0", "eth0"]);
        let mut s = spec(DataPlaneKind::Disabled, DataPlaneKind::PacketRewrite);
        s.shared_interfaces = vec!["eth0".into()];
        assert_eq!(waiting_attachments(&s, &[], "eth0").1, ["configured interface"]);
    }

    /// S7 — diagnostics_snapshot.go:282-322
    #[test]
    fn s7_clean_rule_sets_converge() {
        let d = build_snapshot(&spec(DataPlaneKind::Cgroup, DataPlaneKind::Disabled), "", RuntimeView::default());
        assert!(d.local.bypass_rule_set.consistent && d.shared.bypass_rule_set.consistent);
        assert!(d.policy.epoch.converged);
        let mut view = RuntimeView::default();
        view.local_bypass_rule_set.expected_policy_version = 2;
        view.local_bypass_rule_set.policy_version = 1;
        let d = build_snapshot(&spec(DataPlaneKind::Cgroup, DataPlaneKind::Disabled), "", view);
        assert!(!d.policy.epoch.converged);
        assert_eq!((d.policy.epoch.local_confirmed, d.policy.epoch.local_expected), (1, 2));
    }

    /// S8 — diagnostics_snapshot.go:449-450
    #[test]
    fn s8_state_and_issue_are_derived() {
        let d = build_snapshot(&spec(DataPlaneKind::Cgroup, DataPlaneKind::Disabled), "", RuntimeView::default());
        assert_eq!(d.state, STATE_NEEDS_ATTENTION);
        assert_eq!(d.recovery.current_issue, "data_plane_unavailable");
        let d = build_snapshot(&spec(DataPlaneKind::SocketAssign, DataPlaneKind::Disabled), "", RuntimeView::default());
        assert_eq!(d.state, STATE_WAITING_FOR_INTERFACE);
        let view = RuntimeView { attachments: vec![att("eth0", "local")], ..Default::default() };
        let d = build_snapshot(&spec(DataPlaneKind::SocketAssign, DataPlaneKind::Disabled), "", view);
        assert_eq!((d.state.as_str(), d.recovery.current_issue.as_str()), (STATE_NORMAL, ""));
    }

    /// S9 — diagnostics_api.go:17-28
    #[test]
    fn s9_api_answer_is_cached() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let p = ListenerDiagnostics::new(spec(DataPlaneKind::Cgroup, DataPlaneKind::Disabled), move || {
            c.fetch_add(1, Ordering::SeqCst);
            RuntimeView::default()
        });
        let a = p.ebpf_diagnostics();
        let b = p.ebpf_diagnostics();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(a, b);
    }

    /// S10 — diagnostics_api.go:64-101 (decision: unknown while no owner is wired)
    #[test]
    fn s10_kernel_runtime_is_unknown_until_owners_are_wired() {
        let p = ListenerDiagnostics::new(spec(DataPlaneKind::Cgroup, DataPlaneKind::Disabled), RuntimeView::default);
        let k = p.ebpf_kernel_runtime(&CancelToken::default());
        assert_eq!((k.map_occupancy.status.as_str(), k.map_occupancy.error.as_str()), ("unknown", OWNERS_NOT_WIRED));
        let ctx = CancelToken::default();
        ctx.cancel("context canceled");
        let p = ListenerDiagnostics::new(spec(DataPlaneKind::Cgroup, DataPlaneKind::Disabled), RuntimeView::default);
        assert_eq!(p.ebpf_kernel_runtime(&ctx).map_occupancy.error, "context canceled");
    }

    fn scope(inconsistent: bool, needs_retry: bool) -> ScopeState {
        let mut s = ScopeState { needs_retry, retry_count: 3, ..Default::default() };
        s.policy.inconsistent = inconsistent;
        s.policy.policy_version = 4;
        s.policy.expected_version = 5;
        s.policy.backends.insert("TC".into(), core_ebpf_config::ruleset::BackendVersion { version: 4, known: true });
        s
    }

    /// S12 — diagnostics_snapshot.go:283-310
    #[test]
    fn s12_bypass_rule_set_scope() {
        let d = bypass_rule_set_diagnostics(&scope(true, true), &["TC", "cgroup"]);
        assert!(!d.consistent && d.pending);
        assert_eq!((d.policy_version, d.expected_policy_version, d.retry_count), (4, 5, 3));
        assert_eq!(d.backend_state["TC"], EbpfBypassRuleSetBackendState { version: 4, known: true });
        assert_eq!(d.backend_state["cgroup"], EbpfBypassRuleSetBackendState { version: 0, known: false });
        let d = bypass_rule_set_diagnostics(&scope(false, false), &[]);
        assert!(d.consistent && !d.pending && d.backend_state.is_empty());
    }

    /// S13 — diagnostics_snapshot.go:125, 152-156, 283-310, 558/565
    #[test]
    fn s13_listener_view() {
        let mut scopes = BypassRuleSetScopes::default();
        scopes.local = scope(false, false);
        scopes.shared = scope(false, true);
        let parts = RuntimeParts {
            tc_attachments: Some(vec![att("wlan0", "local")]),
            shared_attachments: Some(vec![att("eth0", "shared")]),
            tc_backend: true,
            shared_rewrite_backend: true,
            default_interface: "wlan0".into(),
            tc: Some(TcDiagnostics { attachment_count: 1, ..Default::default() }),
            scopes: Some(scopes),
            tc_extra: Default::default(),
        };
        let v = runtime_view(parts, true, false);
        assert_eq!(v.tc.as_ref().map(|t| t.attachment_count), Some(1));
        let names: Vec<_> = v.attachments.iter().map(|a| a.interface_name.as_str()).collect();
        assert_eq!(names, ["wlan0", "eth0"]);
        assert_eq!(v.default_interface, "wlan0");
        assert_eq!(v.local_bypass_rule_set.backend_state.keys().collect::<Vec<_>>(), ["TC"]);
        assert_eq!(v.shared_bypass_rule_set.backend_state.keys().collect::<Vec<_>>(), ["packet_rewrite"]);
        assert!(v.shared_bypass_rule_set.pending);
        // a running socket_assign listener with its attachment reads normal, then recovering
        // while the shared scope retries
        let d = build_snapshot(&spec(DataPlaneKind::SocketAssign, DataPlaneKind::Disabled), "", v);
        assert_eq!(d.state, core_ebpf_config::runtime_diagnostics::STATE_RECOVERING);
        // nothing running: no attachment, no backend, rule sets at Go's zero state
        let v = runtime_view(RuntimeParts::default(), true, true);
        assert!(v.attachments.is_empty() && v.default_interface.is_empty());
        assert!(v.local_bypass_rule_set.consistent && v.local_bypass_rule_set.backend_state.is_empty());
        let d = build_snapshot(&spec(DataPlaneKind::SocketAssign, DataPlaneKind::Disabled), "", v);
        assert_eq!(
            (d.state.as_str(), d.waiting_interfaces.as_slice()),
            (STATE_WAITING_FOR_INTERFACE, &["default".to_string()][..])
        );
        // the listener's own reader over no started parts
        let r = ListenerRuntime {
            interfaces: None,
            workers: Arc::new(Mutex::new(InboundWorkers::default())),
            local_socket_assign: true,
            shared_socket_assign: false,
            sweep: None,
        };
        assert_eq!(r.view().attachments.len(), 0);
    }

    /// S11 — the listener's register/unregister around its life (H8)
    #[test]
    fn s11_registered_listener_answers_get_ebpf() {
        let slot = ProviderSlot::new();
        register_listener(&slot, 7, spec(DataPlaneKind::Cgroup, DataPlaneKind::Disabled), RuntimeView::default);
        let p = slot.provider().expect("registered");
        assert_eq!(p.ebpf_diagnostics().tag, "kite-ebpf");
        slot.unregister(7);
        assert!(slot.provider().is_none());
    }
    /// S14 — diagnostics_snapshot.go:123-150
    #[test]
    fn s14_tc_status() {
        use core_ebpf_tc::tc_diagnostics::TcNetworkInfo;
        let tc = TcDiagnostics {
            network_info: TcNetworkInfo {
                namespace: "/proc/9/fd/4".into(),
                delivery_interface: "ckd0".into(),
                delivery_interface_index: 42,
                routing_mark: 0x2023,
                routing_table: 2022,
                routing_priority: 9000,
                routing_slot: 2,
            },
            listener_lookup_mode: "sockmap".into(),
            udp_listener_lookup_mode: "sk_lookup".into(),
            udp_listener_lookup_fallback: "f".into(),
            attachment_mode: "clsact".into(),
            attachment_count: 2,
            retired_attachment_count: 1,
            retired_delivery_count: 3,
            priority: 7,
            ..Default::default()
        };
        let t = tc_status(&tc);
        assert_eq!(
            (
                t.listener_lookup_mode.as_str(),
                t.udp_listener_lookup_mode.as_str(),
                t.udp_listener_lookup_fallback.as_str()
            ),
            ("sockmap", "sk_lookup", "f")
        );
        assert_eq!((t.attachment_mode.as_str(), t.backend_mode.as_str()), ("clsact", "socket_assign"));
        assert_eq!(
            (t.delivery_interface.as_str(), t.network_namespace.as_str(), t.delivery_interface_index),
            ("ckd0", "/proc/9/fd/4", 42)
        );
        assert_eq!((t.routing_mark, t.routing_table, t.routing_priority, t.routing_slot), (0x2023, 2022, 9000, 2));
        assert_eq!((t.attachment_count, t.retired_attachment_count, t.retired_delivery_count), (2, 1, 3));
        assert_eq!((t.requires_rebuild, t.health_status.as_str()), (false, "attached"));
        // the times, generation and sweep counters are left to diagnostics_tc_extra (X3-X6)
        assert!(t.last_health_check_at.is_none() && t.last_reconcile_at.is_none() && t.network_generation == 0);
        let t = tc_status(&TcDiagnostics { attachment_count: 0, ..tc.clone() });
        assert_eq!(t.health_status, "waiting_for_interface");
        let t = tc_status(&TcDiagnostics { requires_rebuild: true, attachment_count: 0, ..tc.clone() });
        assert_eq!((t.requires_rebuild, t.health_status.as_str()), (true, "needs_reconcile"));

        // in the snapshot: empty without a TC data plane; a required rebuild is the current issue
        let s = spec(DataPlaneKind::SocketAssign, DataPlaneKind::Disabled);
        let d = build_snapshot(&s, "", RuntimeView::default());
        assert_eq!(d.tc, EbpfTcStatus::default());
        let view = RuntimeView {
            attachments: vec![att("eth0", "local")],
            tc: Some(TcDiagnostics { requires_rebuild: true, ..tc.clone() }),
            ..Default::default()
        };
        let d = build_snapshot(&s, "", view);
        assert_eq!((d.tc.health_status.as_str(), d.tc.attachment_count), ("needs_reconcile", 2));
        assert_eq!(d.recovery.current_issue, "tc_attachment_degraded");
        let view = RuntimeView { attachments: vec![att("eth0", "local")], tc: Some(tc), ..Default::default() };
        let d = build_snapshot(&s, "", view);
        assert_eq!((d.state.as_str(), d.tc.health_status.as_str()), (STATE_NORMAL, "attached"));
    }
}

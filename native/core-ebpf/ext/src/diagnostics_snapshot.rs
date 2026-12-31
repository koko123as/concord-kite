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
//! Not wired yet (the view the listener passes is empty until the executor exposes them):
//! selections, self-bypass, cgroup/UDP state, TC status, attachments, counters and their samples,
//! recovery, and the bypass rule-set worker state (:71-447). Until then a cgroup local path reads
//! `needs_attention` and a socket_assign/shared path `waiting_for_interface`, as upstream would
//! with those backends absent.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use core_ebpf_config::config::DataPlaneKind;
use core_ebpf_config::inbound::InboundSpec;
use core_ebpf_config::runtime_diagnostics::{
    attachment_has_interface, attachment_has_role, finish_diagnostics, CancelToken, DiagnosticsApiCache,
    EbpfAttachmentDiagnostics, EbpfBypassRuleSetDiagnostics, EbpfDiagnosticsProvider, EbpfKernelRuntimeDiagnostics,
    EbpfPolicyEpochDiagnostics, EbpfRuntimeDiagnostics, KernelRuntimeGate, Timestamp, EBPF_DIAGNOSTICS_SCHEMA_VERSION,
};

use crate::diagnostics::ProviderSlot;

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

/// diagnosticsLocked for what is wired (S2–S8).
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

/// S11: what the listener calls once `start` succeeded.
pub fn register_listener(slot: &ProviderSlot, instance: u64, spec: SnapshotSpec) {
    slot.register(instance, Arc::new(ListenerDiagnostics::new(spec, RuntimeView::default)));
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

    /// S11 — the listener's register/unregister around its life (H8)
    #[test]
    fn s11_registered_listener_answers_get_ebpf() {
        let slot = ProviderSlot::new();
        register_listener(&slot, 7, spec(DataPlaneKind::Cgroup, DataPlaneKind::Disabled));
        let p = slot.provider().expect("registered");
        assert_eq!(p.ebpf_diagnostics().tag, "kite-ebpf");
        slot.unregister(7);
        assert!(slot.provider().is_none());
    }
}

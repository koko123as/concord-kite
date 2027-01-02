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
//! - F6 (kite, docs/ebpf-config.md §5 Q8; no upstream counterpart, NetProxy dfa0788 and sing-ebpf
//!   57b271b have no fake6) with `local.fake6` on socket_assign, concord6's egress attachment is
//!   listed after the TC and shared data planes' entries with its own role `fake6`
//!   (`crate::fake6::fake6_attachment_diagnostics`); it does not count as a `local` attachment
//!   for S5 / the state, and it is absent while the resource has no filter on concord6.
//!
//! - S14 the TC status (:123-150) from the TC data plane's `TCDiagnostics`
//!   (`core_ebpf_tc::tc_diagnostics`): lookup modes and fallback, attachment mode, the network
//!   info (delivery interface and index, namespace, routing mark / table / priority / slot), the
//!   attachment and retired counts, `requires_rebuild`, `backend_mode = "socket_assign"` and
//!   `health_status` — `needs_reconcile` when a rebuild is required, else `waiting_for_interface`
//!   with no attachment, else `attached`; all left empty without a TC data plane.
//!
//! B1d remainder (NAT and self-bypass statistics, sing-box e04d310):
//! - N1 `udp.nat` is the sum of the local UDP NAT's diagnostics and the shared packet-rewrite
//!   NAT's (`addUDPNATDiagnostics`, diagnostics_snapshot.go:328, :332; diagnostics_model.go:68-92);
//!   the local NAT is the TC path's with the cgroup path's added (`crate::tc_udp::TcUdpStats`,
//!   N13), the shared packet-rewrite NAT's through N14 once its UDP path started.
//! - N2 the NAT's diagnostics are the service's counters (`udpNATService.diagnostics`,
//!   udp_nat.go:504-530; field mapping ported and tested in core_ebpf_udp_nat::service) and they
//!   reach the response JSON under `udp.nat` (adapter/ebpf.go:156, :311-335).
//! - N3 a listener with no UDP NAT (nil service) reports zero (udp_nat.go:505-507), and the
//!   cgroup-only admission failures stay zero and out of the JSON (`omitempty`,
//!   adapter/ebpf.go:329-334) unless a cgroup backend is published (diagnostics_snapshot.go:340,
//!   :368-373; filled by N11).
//! - N4 `udp.session_count` is the client table's count (diagnostics_snapshot.go:325): the TC and
//!   cgroup paths' tables added (`crate::tc_udp::TcUdpStats`, N12).
//! - N5 `udp.reply_sockets` is the reply-socket pool's snapshot (diagnostics_snapshot.go:376,
//!   udp_reply_socket_pool.go:97).
//! - N6 the self-bypass block is filled only when the local path is enabled and a self-bypass
//!   registry runs (diagnostics_snapshot.go:70-72): decision/producer/visibility/cleanup/
//!   attachment/reclaim backends, fallback reason and attempts, reclaim counters, storage
//!   failures and cookie fallbacks (:73-95; `StorageWriteFails` → `storage_failures`).
//! - N7 `reclaim_last_at` is set only when the registry recorded a reclaim (non-zero unix
//!   nanoseconds), `time.Unix(0, ns)` (diagnostics_snapshot.go:96-99).
//! - N8 the registry's backend selections are added under `selections` with the `self.` prefix
//!   (`appendBackendSelections`, diagnostics_snapshot.go:74, :472-484).
//! - S15 the `tc.` selections, the TC health-check / reconcile times with the `degraded` /
//!   `recovering` / `needs_reconcile` adjustments, the recovery block, the network generation and
//!   the sweep counters (:127, :205-281): `crate::diagnostics_tc_extra` X1–X8, read from the
//!   interface loop's history and generation and the janitor's counters.
//! - N9 the listener's cgroup recovery queue overflow count and, once there was one, its time
//!   (diagnostics_snapshot.go:252-256).
//! - N10 with a cgroup backend and a running recovery scheduler, its reclaim block and cgroup
//!   counters (:334-363; `core_ebpf_config::udp_recovery` UR22).
//! - N11 with a published cgroup backend, the six admission-failure fields of `udp.nat` from its
//!   per-CPU stats (`UDPReleaseStat`, :364-374; UR23), set after the NAT sums.
//! - N14 with a started shared packet-rewrite UDP path, its client table's count is added to
//!   `udp.session_count` and its NAT's diagnostics to `udp.nat` (diagnostics_snapshot.go:329-333;
//!   `crate::shared_udp` SU-E7), before the snapshot is built.
//! - LC8 (R26 ②c, sing-box 8fcc403 diagnostics_snapshot.go:326-327, :331): `udp.receive` lists
//!   the batch readers of the cgroup listeners (`cgroup/udp4`, `cgroup/udp6`), then the TC
//!   listeners (`socket_assign/…`), then the shared packet-rewrite listeners (`packet_rewrite/…`),
//!   each set read under its own lock (`core_ebpf_tc::tc_listeners` LC7); a listener reading one
//!   datagram at a time, or none started, lists nothing.
//!
//! Wired (review §135, then B1d, diag-extra, the cgroup UDP and shared UDP batches, batch 46):
//! the TC and shared packet-rewrite attachments, the monitored default interface, the rule-set scopes, the TC
//! status (S14), the `tc.` selections, TC times, recovery block, network generation and sweep
//! counters (S15), the local UDP NAT / reply-socket / self-bypass statistics (N1-N8), the cgroup
//! recovery overflow, reclaim block and admission failures (N9-N11), the cgroup UDP table and NAT
//! (N12-N13), the shared packet-rewrite UDP table and NAT (N14) and the cgroup backend's own
//! `Diagnostics()`:
//! - C1 with a running cgroup backend (not closed) its snapshot (`core_ebpf_tc::cgroup_diagnostics`
//!   CD1–CD6) sets `local.cgroup_attach_mode` and the `udp` cleanup / userspace cleanup / storage
//!   / time modes, state, recovery mode, map pressure, network generation, release observer,
//!   fallback reason and program (diagnostics_snapshot.go:102-118); a closed or absent backend
//!   sets none of them, so a cgroup listener without an attached backend still reads
//!   `needs_attention` (`deriveDiagnosticsState`).
//! - C2 a local cgroup listener with a running backend lists the cgroup path as a `local`
//!   attachment with mechanism `cgroup` (:157-165).
//! - C3 the local bypass rule-set scope reports a `cgroup` backend state while a cgroup backend is
//!   published (:294-296).
//! - SH1 (M5, c1 r27) with a running shared packet-rewrite backend its selections (the four policy
//!   batch entries, `core_ebpf_tc::selection_registry` SR7) are added under `shared_rewrite.`
//!   (:383-384); none without one (Go's nil).
//! - C4 (M5, c1 r27) the cgroup backend's selections (`core_ebpf_tc::cgroup_diagnostics` CD7–CD9)
//!   are added under `cgroup.` before the closed check (:103); a closed or absent backend has none.
//!
//! The cgroup counter sample (diagnostics_snapshot.go:333-375, recordCounterSample :491-507):
//! - CS1 with a published cgroup backend one `cgroup` sample is appended after the admission
//!   counters: available with no error when every `UDPReleaseStat` read succeeded; otherwise
//!   unavailable, its error the failed reads joined one per line (`errors.Join`), so the counters
//!   read as unknown, not zero (`available_counters`). Without a backend there is no sample.
//! - CS2 the sample's instance id is kept across snapshots of the same listener while the owner
//!   is the same (`diagnosticsCounterSources`), and redrawn when the owner changes.
//! - CS3 the owner is the published backend's stat reader (one per published backend).
//!
//! The other counter sources (`shared_rewrite`, `fakeip_icmp`, `tc`, `process`, :379-446) are
//! `crate::diagnostics_counters` CR1–CR5, read by [`read_counters`] (CR6 below) from the running
//! shared backend, TC backend and process tracker.
//! - CR6 [`read_counters`]: no owner, no source; the shared backend's four counters and the TC
//!   backend's `Stats()` are read with their owners; ICMP echo reply is not loaded here, so no
//!   `fakeip_icmp`.
//!
//! The last error (R27 A, sing-box e04d310 diagnostics_snapshot.go:170-206):
//! - LE1 `recovery.last_error` / `last_error_at` are the newest record of the listener's limiters
//!   in Go's order (interface loop ×7, policy, TCP, UDP ×4) then the shared rewrite's, a later one
//!   winning only when strictly newer; nothing recorded leaves both unset
//!   (`core_ebpf_config::warning_limiter::{newest_warning, newer_warning, apply_last_error}`).
//! - LE2 the shared rewrite's limiters count only while it is owned (`runtime.sharedRewrite`,
//!   `crate::shared_rewrite_prod` SW1/SW2).
//! - LE3 the cgroup TCP / UDP paths warn through the same `tcpWarnings` / `udpWarnings` as the TC
//!   paths (inbound_connection.go:78, :128-152; tc_connection.go:216, :325, :368), one
//!   [`TcConnWarnings`] per listener.
//!
//! Kernel-runtime owners: all wired (diagnostics_api.go:81-93). K1 snapshots which owners run
//! and each reports its own resources: the TC data plane (K4), the cgroup backend (K5), the
//! shared packet-rewrite backend (K6), the self-bypass (K7) and the process tracker (K8); K3 runs
//! the scan (`core_ebpf_tc::runtime_resources`) inside the S10 gate. K2's unwired list is kept
//! only as a defence (today only a present cgroup backend whose owner could not be taken lands
//! there, answered `status: unknown` naming it), and a provider registered without owners still
//! answers [`OWNERS_NOT_WIRED`].

use std::sync::{Arc, Mutex};
use std::time::Instant;

use core_ebpf_config::config::DataPlaneKind;
use core_ebpf_config::inbound::InboundSpec;
use core_ebpf_config::runtime_diagnostics::{
    attachment_has_interface, attachment_has_role, finish_diagnostics, CancelToken, CounterSampleRecorder,
    DiagnosticsApiCache, EbpfAttachmentDiagnostics, EbpfBypassRuleSetDiagnostics, EbpfDiagnosticsProvider,
    EbpfKernelRuntimeDiagnostics, EbpfPolicyEpochDiagnostics, EbpfRuntimeDiagnostics, KernelRuntimeGate, SampleOwner,
    Timestamp, EBPF_DIAGNOSTICS_SCHEMA_VERSION,
};

use core_ebpf_config::bypass_rule_set::{BypassRuleSetScopes, ScopeState};
use core_ebpf_config::runtime_diagnostics::EbpfTcStatus;
use core_ebpf_config::runtime_diagnostics::{
    EbpfBackendSelection, EbpfBypassRuleSetBackendState, EbpfSelfBypassDiagnostics, EbpfSelfBypassFallbackAttempt,
};
use core_ebpf_selfbypass::selection::FallbackAttempt;
use core_ebpf_selfbypass::self_bypass::{SelfBypass, SelfBypassDiagnostics};
use core_ebpf_tc::tc_diagnostics::TcDiagnostics;
use std::collections::BTreeMap;

use crate::diagnostics::ProviderSlot;
use crate::interfaces::{InboundWorkers, SharedInterfaces};
use crate::tc_udp::{TcUdpStats, UdpStatsView};
use core_ebpf_config::udp_recovery::{
    apply_cgroup_admission_stats, apply_cgroup_recovery_diagnostics, CgroupRecoveryOverflow, UdpRecoveryDiagnostics,
};
use core_ebpf_config::warning_limiter::{
    apply_last_error, newer_warning, newest_warning, RecordedWarning, WarningLimiter,
};
use core_ebpf_tc::cgroup_diagnostics::CgroupDiagnostics;
use core_ebpf_tc::interfaces::InterfaceWarnings;
use core_ebpf_tc::runtime_resources::{
    inspect_runtime_resources_context, kernel_runtime_for_api, KernelRuntimeOwner, RuntimeKernel, RuntimeResources,
};
use core_ebpf_tc::runtime_resources_prod::ProdRuntimeKernel;
use core_ebpf_tc::tc_conn::TcConnWarnings;
use core_ebpf_tc::tc_start::TcRuntime;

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
    /// The local UDP path's statistics (N1–N5).
    pub udp: UdpStatsView,
    /// `runtime.selfBypass.Diagnostics()` (None: no registry runs) (N6–N8).
    pub self_bypass: Option<SelfBypassDiagnostics>,
    /// The loop history, generation and sweep counters (diagnostics_tc_extra.rs X3–X7).
    pub tc_extra: crate::diagnostics_tc_extra::TcExtraView,
    /// N9: `i.cgroupRecoveryQueueOverflows` / `i.cgroupRecoveryQueueOverflowAt`.
    pub cgroup_overflow: Arc<CgroupRecoveryOverflow>,
    /// N10: `i.cgroupRecovery().Diagnostics()` with a cgroup backend (None otherwise).
    pub cgroup_recovery: Option<UdpRecoveryDiagnostics>,
    /// N11: `backend.UDPReleaseStat` of the published cgroup backend (None without one).
    pub cgroup_stats: Option<crate::cgroup_udp::UdpStatReader>,
    /// K5 (review §153): counters.go:22-23, :49 `sharedReconcileFailures`.
    pub shared_reconcile_failures: u64,
    /// C1: `runtime.cgroupBackend.Diagnostics()` (None: no backend, Go's nil receiver, closed).
    pub cgroup: Option<CgroupDiagnostics>,
    /// CR1–CR5: the other counter sources (`crate::diagnostics_counters`, :379-446).
    pub counters: crate::diagnostics_counters::CounterReads,
    /// SH1: `sharedRewriteBackend.Selections()` (None: no running shared packet-rewrite backend,
    /// Go's nil) (:383-384; `core_ebpf_tc::selection_registry` SR7).
    pub shared_rewrite_selections: Option<core_ebpf_selfbypass::selection::BackendSelections>,
    /// LE1: the newest warning-limiter record (diagnostics_snapshot.go:171-203).
    pub last_error: RecordedWarning,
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
            udp: UdpStatsView::default(),
            self_bypass: None,
            tc_extra: Default::default(),
            cgroup_overflow: Arc::default(),
            cgroup_recovery: None,
            cgroup_stats: None,
            shared_reconcile_failures: 0,
            cgroup: None,
            counters: Default::default(),
            shared_rewrite_selections: None,
            last_error: None,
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

/// C1–C3: diagnostics_snapshot.go:102-118, :157-165 with the cgroup backend's snapshot
/// (`core_ebpf_tc::cgroup_diagnostics`); nothing from a closed or absent backend.
pub fn apply_cgroup_diagnostics(
    d: &mut EbpfRuntimeDiagnostics,
    spec: &SnapshotSpec,
    cgroup: Option<&CgroupDiagnostics>,
    attachments: &mut Vec<EbpfAttachmentDiagnostics>,
) {
    // C4: diagnostics_snapshot.go:102-103, before `if !cgroup.Closed`
    if let Some(c) = cgroup {
        append_backend_selections(&mut d.selections, "cgroup.", &c.selections);
    }
    let Some(c) = cgroup.filter(|c| !c.closed) else { return };
    d.local.cgroup_attach_mode = c.attach_mode.clone();
    d.udp.cleanup_mode = c.udp.cleanup_mode.clone();
    d.udp.userspace_cleanup_mode = c.udp.userspace_cleanup_mode.clone();
    d.udp.storage_mode = c.udp_storage.clone();
    d.udp.time_mode = c.udp_time.clone();
    d.udp.state = c.udp.state.clone();
    d.udp.recovery_mode = c.udp.recovery_mode.clone();
    d.udp.map_pressure = c.udp.map_pressure.clone();
    d.udp.network_generation = c.udp.network_generation;
    d.udp.release_observer = c.udp.release_observer;
    d.udp.release_fallback_reason = c.udp.release_fallback_reason.clone();
    d.udp.release_program = c.udp.release_program.clone();
    // C2: `i.localCgroupEnabled()` (:157-165)
    if spec.local == DataPlaneKind::Cgroup {
        attachments.push(EbpfAttachmentDiagnostics {
            interface_name: c.path.clone(),
            role: "local".into(),
            mechanism: "cgroup".into(),
            ..Default::default()
        });
    }
}

/// diagnosticsLocked for what is wired (S2–S8, S14).
pub fn build_snapshot(spec: &SnapshotSpec, instance_id: &str, view: RuntimeView) -> EbpfRuntimeDiagnostics {
    build_snapshot_sampled(spec, instance_id, view, &mut CounterSampleRecorder::default())
}

/// CS3: the owner identity of the cgroup counter source (diagnostics_snapshot.go:375 passes
/// `backend`): the published backend's stat reader, one allocation per published backend
/// (`crate::cgroup_udp::publish_prod_cgroup_udp_backend`), so a new backend draws a new instance id.
/// Held as a [`SampleOwner`] like every other source (S2): a reader published after the recorded
/// one was dropped never takes its address.
pub fn cgroup_sample_owner(read: &crate::cgroup_udp::UdpStatReader) -> SampleOwner {
    SampleOwner::of(&read.0)
}

/// diagnosticsLocked with the inbound's `diagnosticsCounterSources` (`samples`, kept across
/// snapshots like the Go field, diagnostics_snapshot.go:491-507).
pub fn build_snapshot_sampled(
    spec: &SnapshotSpec,
    instance_id: &str,
    mut view: RuntimeView,
    samples: &mut CounterSampleRecorder,
) -> EbpfRuntimeDiagnostics {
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
        if let Some(self_bypass) = &view.self_bypass {
            append_backend_selections(&mut d.selections, "self.", &self_bypass.selections);
            d.self_bypass = self_bypass_diagnostics(self_bypass);
        }
    }
    // C1-C3: :102-118 and :157-165
    apply_cgroup_diagnostics(&mut d, spec, view.cgroup.as_ref(), &mut view.attachments);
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
    // SH1: diagnostics_snapshot.go:383-384
    if let Some(states) = &view.shared_rewrite_selections {
        append_backend_selections(&mut d.selections, "shared_rewrite.", states);
    }
    // K5: diagnostics_snapshot.go:378 `i.counters.snapshot()` (counters.go:49)
    d.counters.shared_reconcile_failures = view.shared_reconcile_failures;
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
    // N1-N5 (diagnostics_snapshot.go:326, :328, :376); the shared rewrite NAT (:332) is already
    // in `view.udp` (N14, `ListenerRuntime::view`)
    d.udp.session_count = view.udp.session_count;
    d.udp.nat.add(&view.udp.nat);
    d.udp.reply_sockets = view.udp.reply_sockets;
    // LC8: diagnostics_snapshot.go:326-327, :331 (8fcc403)
    d.udp.receive = view.udp.receive.clone();
    // N9: diagnostics_snapshot.go:252-256; N10: :334-363 (the scheduler's part)
    view.cgroup_overflow.apply(&mut d.recovery);
    if let Some(state) = &view.cgroup_recovery {
        apply_cgroup_recovery_diagnostics(&mut d.recovery, state);
    }
    // LE1: diagnostics_snapshot.go:171-206
    apply_last_error(&mut d.recovery, view.last_error.take());
    // N11: :364-374; CS1-CS3: the sample error goes to `recordCounterSample` (:375)
    if let Some(read) = &view.cgroup_stats {
        let sample_error = apply_cgroup_admission_stats(&mut d.udp.nat, |stat| (read.0)(stat));
        samples.record(&mut d, "cgroup", &cgroup_sample_owner(read), sample_error.as_deref(), rand_text);
    }
    // CR1-CR5: :379-446, after `i.counters.snapshot()` (:378, K5 above)
    crate::diagnostics_counters::apply_counter_reads(&mut d, &view.counters, samples, rand_text);
    finish_diagnostics(&mut d);
    d
}

fn fallback_attempt(a: &FallbackAttempt) -> EbpfSelfBypassFallbackAttempt {
    EbpfSelfBypassFallbackAttempt {
        candidate: a.candidate.clone(),
        stage: a.stage.clone(),
        reason: a.reason.clone(),
        detail: a.detail.clone(),
    }
}

/// diagnostics_snapshot.go:73-99 (N6, N7).
pub fn self_bypass_diagnostics(s: &SelfBypassDiagnostics) -> EbpfSelfBypassDiagnostics {
    const NS: i64 = 1_000_000_000;
    EbpfSelfBypassDiagnostics {
        decision: s.decision_backend.clone(),
        producer: s.producer_backend.clone(),
        visibility: s.visibility_backend.clone(),
        cleanup: s.cleanup_backend.clone(),
        attachment: s.attachment_backend.clone(),
        reclaim: s.reclaim_backend.clone(),
        fallback_reason: s.fallback_reason.clone(),
        // diagnostics_snapshot.go:82: always made (non-nil) once a registry reports, so `[]`, not `null`.
        fallback_attempts: Some(s.fallback_attempts.iter().map(fallback_attempt).collect()),
        reclaim_attempts: s.reclaim_attempts,
        reclaimed_sockets: s.reclaimed_sockets,
        reclaim_failures: s.reclaim_failures,
        storage_failures: s.storage_write_failures,
        cookie_fallbacks: s.cookie_fallbacks,
        reclaim_last_at: (s.reclaim_last_at != 0)
            .then(|| Timestamp::from_unix(s.reclaim_last_at.div_euclid(NS), s.reclaim_last_at.rem_euclid(NS) as u32)),
    }
}

/// appendBackendSelections (N8, diagnostics_snapshot.go:472-484).
pub fn append_backend_selections(
    target: &mut BTreeMap<String, EbpfBackendSelection>,
    prefix: &str,
    states: &core_ebpf_selfbypass::selection::BackendSelections,
) {
    for (name, state) in states {
        // one conversion for every prefix (review §167, decision ①): tc/dataplane_prod.rs
        target.insert(format!("{prefix}{name}"), core_ebpf_tc::dataplane_prod::ebpf_backend_selection(state));
    }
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
type OwnersFn = Box<dyn Fn() -> KernelOwners + Send + Sync>;

/// K1: the kernel-runtime owners the lifecycle snapshot found (diagnostics_api.go:81-93): the
/// ones that report their resources, and the kinds present whose resources are not read yet.
#[derive(Default)]
pub struct KernelOwners {
    pub wired: Vec<Arc<dyn KernelRuntimeOwner>>,
    pub unwired: Vec<&'static str>,
}

/// K2: `inspectKernelRuntimeOwners`' resources (kernel_runtime_adapter.go:18-25): each wired
/// owner's, plus — decision (not upstream) — one owner error naming the present kinds this build
/// does not read yet, so the answer is `status: unknown` with what was read instead of a `pass`
/// that leaves their maps out (runtime_resources.go:202-204, :226-228).
pub fn kernel_owner_resources(owners: &KernelOwners) -> Vec<RuntimeResources> {
    let mut resources: Vec<RuntimeResources> = owners.wired.iter().map(|o| o.runtime_resources()).collect();
    if !owners.unwired.is_empty() {
        let mut missing = RuntimeResources::default();
        missing.errors.push(format!("{OWNERS_NOT_WIRED}: {}", owners.unwired.join(", ")));
        resources.push(missing);
    }
    resources
}

/// K4: an owner's resources as read when the owners were snapshotted.
struct OwnerSnapshot(RuntimeResources);

impl KernelRuntimeOwner for OwnerSnapshot {
    fn runtime_resources(&self) -> RuntimeResources {
        self.0.clone()
    }
}

/// K4: the TC data plane as a kernel-runtime owner (diagnostics_api.go:84 `i.tcDataPlaneInstance()`,
/// sing-ebpf runtime/api.go:55-72 `tcDataPlane.RuntimeResources`). Decision (参考
/// `core_ebpf_tc::owner_resources` module docs; 理由: the plane has no lock of its own here, the
/// interface lock is its `d.access`): its resources are read now, under the interface lock the
/// caller holds, and the map scans run after that lock is released (K3).
pub fn tc_owner(tc: &dyn TcRuntime) -> Arc<dyn KernelRuntimeOwner> {
    Arc::new(OwnerSnapshot(tc.runtime_resources()))
}

/// K6: the shared packet-rewrite data plane's backend as a kernel-runtime owner
/// (diagnostics_api.go:90-92 `shared.sharedBackendInstance()`), snapshotted like [`tc_owner`]
/// (the plane lives under the interface lock; the backend's own lock is taken inside).
pub fn shared_owner(shared: &dyn core_ebpf_tc::shared_rewrite::SharedPlaneRuntime) -> Arc<dyn KernelRuntimeOwner> {
    Arc::new(OwnerSnapshot(core_ebpf_tc::shared_rewrite::SharedKernelRuntime::runtime_resources(shared)))
}

/// K3: diagnostics_api.go:72-94 inside the gate: `observedAt` is read first, then the owners are
/// snapshotted and inspected over `kernel` (`kernelRuntimeForAPI`).
pub fn inspect_kernel_owners<K: RuntimeKernel>(
    ctx: &CancelToken,
    kernel: &K,
    owners: impl FnOnce() -> KernelOwners,
) -> EbpfKernelRuntimeDiagnostics {
    let observed_at = Timestamp::now();
    let resources = kernel_owner_resources(&owners());
    kernel_runtime_for_api(observed_at, inspect_runtime_resources_context(ctx, kernel, resources))
}

/// The listener's provider (`Inbound` as adapter.EBPFDiagnosticsProvider).
pub struct ListenerDiagnostics {
    spec: SnapshotSpec,
    view: ViewFn,
    instance_id: Mutex<String>,
    /// `i.diagnosticsCounterSources` (diagnostics_snapshot.go:491-507).
    samples: Mutex<CounterSampleRecorder>,
    cache: DiagnosticsApiCache,
    kernel: KernelRuntimeGate,
    /// K1 (None: the provider was registered without owners, S10)
    owners: Option<OwnersFn>,
}

impl ListenerDiagnostics {
    pub fn new(spec: SnapshotSpec, view: impl Fn() -> RuntimeView + Send + Sync + 'static) -> Self {
        ListenerDiagnostics {
            spec,
            view: Box::new(view),
            instance_id: Mutex::new(String::new()),
            samples: Mutex::new(CounterSampleRecorder::default()),
            cache: DiagnosticsApiCache::default(),
            kernel: KernelRuntimeGate::default(),
            owners: None,
        }
    }

    /// K1: the listener's lifecycle snapshot of its kernel-runtime owners.
    pub fn with_kernel_owners(mut self, owners: impl Fn() -> KernelOwners + Send + Sync + 'static) -> Self {
        self.owners = Some(Box::new(owners));
        self
    }

    /// diagnostics_snapshot.go::Diagnostics (uncached).
    ///
    /// r13 ③: both locks are taken over when a panic poisoned them (`into_inner`): the instance id
    /// is set once and never half-written, and the counter-sample recorder only keeps one entry per
    /// source, replaced whole, so a snapshot that panicked leaves nothing to protect. Before, one
    /// panic inside `build_snapshot_sampled` (which runs with the recorder locked) made every later
    /// GET /ebpf panic on `unwrap`. Reference: sing-box e04d310 diagnostics_snapshot.go:44-56 and
    /// :491-507 guard these with Go mutexes, which a panic does not poison; NetProxy dfa0788 has no
    /// counterpart (see `DiagnosticsApiCache` in core-ebpf-config for the cache half).
    pub fn diagnostics(&self) -> EbpfRuntimeDiagnostics {
        let id = {
            let mut id = self.instance_id.lock().unwrap_or_else(|e| e.into_inner());
            if id.is_empty() {
                *id = rand_text();
            }
            id.clone()
        };
        let view = (self.view)();
        build_snapshot_sampled(&self.spec, &id, view, &mut self.samples.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

impl EbpfDiagnosticsProvider for ListenerDiagnostics {
    fn ebpf_diagnostics(&self) -> EbpfRuntimeDiagnostics {
        self.cache.get(Instant::now(), || self.diagnostics())
    }
    fn ebpf_kernel_runtime(&self, ctx: &CancelToken) -> EbpfKernelRuntimeDiagnostics {
        self.kernel.get(ctx, |ctx| match &self.owners {
            Some(owners) => inspect_kernel_owners(ctx, &ProdRuntimeKernel, owners),
            None => EbpfKernelRuntimeDiagnostics::unknown(Timestamp::now(), OWNERS_NOT_WIRED),
        })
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

/// S11 with K1: what the running listener registers, its kernel owners included.
pub fn register_listener_with_kernel_owners(
    slot: &ProviderSlot,
    instance: u64,
    spec: SnapshotSpec,
    view: impl Fn() -> RuntimeView + Send + Sync + 'static,
    owners: impl Fn() -> KernelOwners + Send + Sync + 'static,
) {
    slot.register(instance, Arc::new(ListenerDiagnostics::new(spec, view).with_kernel_owners(owners)));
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
    /// N1–N5
    pub udp: UdpStatsView,
    /// N6–N8
    pub self_bypass: Option<SelfBypassDiagnostics>,
    /// diagnostics_tc_extra.rs X3–X7
    pub tc_extra: crate::diagnostics_tc_extra::TcExtraView,
    /// N9
    pub cgroup_overflow: Arc<CgroupRecoveryOverflow>,
    /// N10
    pub cgroup_recovery: Option<UdpRecoveryDiagnostics>,
    /// N11
    pub cgroup_stats: Option<crate::cgroup_udp::UdpStatReader>,
    /// K5: `i.counters.sharedReconcileFailures.Load()`
    pub shared_reconcile_failures: u64,
    /// C1: the cgroup backend's snapshot (None without a backend)
    pub cgroup: Option<CgroupDiagnostics>,
    /// C3: `runtime.cgroupBackend != nil` (:294-296)
    pub cgroup_backend: bool,
    /// CR1–CR5
    pub counters: crate::diagnostics_counters::CounterReads,
    /// LE1
    pub last_error: RecordedWarning,
    /// F6: concord6's entry with role `fake6` (None: no fake6 egress attachment)
    pub fake6_attachment: Option<EbpfAttachmentDiagnostics>,
}

/// S13: diagnostics_snapshot.go:125, 152-156 (attachments of the TC and shared data planes, TC
/// first), :283-310 (rule-set scopes and the backends they report) and :558/:565 (the monitored
/// default interface); the local scope also reports `cgroup` while a cgroup backend is published
/// (:294-296, C3).
pub fn runtime_view(parts: RuntimeParts, local_socket_assign: bool, shared_socket_assign: bool) -> RuntimeView {
    let mut attachments = parts.tc_attachments.unwrap_or_default();
    attachments.extend(parts.shared_attachments.unwrap_or_default());
    // F6 (kite Q8): concord6 after the upstream planes' entries (S4 sorts them all by name)
    attachments.extend(parts.fake6_attachment);
    let scopes = parts.scopes.unwrap_or_default();
    let mut local_backends = Vec::new();
    if local_socket_assign && parts.tc_backend {
        local_backends.push("TC");
    }
    // C3: diagnostics_snapshot.go:294-296
    if parts.cgroup_backend {
        local_backends.push("cgroup");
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
        udp: parts.udp,
        self_bypass: parts.self_bypass,
        tc_extra: parts.tc_extra,
        cgroup_overflow: parts.cgroup_overflow,
        cgroup_recovery: parts.cgroup_recovery,
        cgroup_stats: parts.cgroup_stats,
        shared_reconcile_failures: parts.shared_reconcile_failures,
        cgroup: parts.cgroup,
        counters: parts.counters,
        // SH1: selection.go:134-146 over the running shared packet-rewrite backend
        shared_rewrite_selections: core_ebpf_tc::selection_registry::shared_rewrite_selections(
            parts.shared_rewrite_backend,
            core_ebpf_tc::selection_registry::PolicyBatchModes::current(),
        ),
        last_error: parts.last_error,
    }
}

/// CR1–CR4: diagnostics_snapshot.go:379-446 over the listener's running owners: the shared
/// packet-rewrite backend (`sharedBackendInstance()`), the TC backend (`tcBackend()`) and the
/// process tracker, each identified by its allocation.
pub fn read_counters(
    tc: Option<&Arc<core_ebpf_tc::backend::TcBackend>>,
    shared: Option<&Arc<dyn core_ebpf_tc::shared_backend_ops::SharedFlowBackend>>,
    tracker: Option<&Arc<core_ebpf_selfbypass::process_tracker::ProcessTracker>>,
) -> crate::diagnostics_counters::CounterReads {
    use crate::diagnostics_counters as dc;
    let shared_icmp = shared.map(|b| dc::FlowBackendIcmp(&**b));
    dc::CounterReads {
        shared_rewrite: shared.map(|b| dc::read_shared_rewrite(dc::owner_of(b), &dc::FlowBackendCounters(&**b))),
        fakeip_icmp: dc::read_fakeip_icmp(
            // CR2: the TC backend's own responder (tc_icmp_echo_reply.go:19-26, 77-91)
            tc.and_then(|b| dc::icmp_source(dc::owner_of(b), &**b)),
            // CR2: the shared backend's responder through the listener's handle (tc SI9)
            shared.zip(shared_icmp.as_ref()).and_then(|(b, s)| dc::icmp_source(dc::owner_of(b), s)),
        ),
        tc: tc.map(|b| dc::read_tc(dc::owner_of(b), b.stats().map_err(|e| e.to_string()))),
        process: tracker.map(|t| dc::read_process(dc::owner_of(t), t.stats().map_err(|e| e.to_string()))),
    }
}

/// LC8: the listener sets `udp.receive` reads (diagnostics_snapshot.go:326-327, :331 at 8fcc403):
/// `i.listeners` (here the cgroup set), `i.tcListeners`, `shared.listeners`.
///
/// Generic over the listener (M-204-1, review §204): the product sets hold `ProdListener`, the
/// unprivileged LC8 test a fake `UdpReadDiagnosticsSource`, so ext's tests need no test-only
/// `ProdListener` constructor (ext is tested as a non-member path dependency, which cargo will not
/// test with dev-dependencies, so a dev-dependency `test-listener` feature on tc is not possible).
pub struct UdpReceiveListeners<L = core_ebpf_tc::tc_listeners::ProdListener> {
    pub cgroup: Option<Arc<Mutex<core_ebpf_tc::tc_listeners::InternalListenerSet<L>>>>,
    pub socket_assign: Option<Arc<Mutex<core_ebpf_tc::tc_listeners::InternalListenerSet<L>>>>,
    pub packet_rewrite: Option<Arc<Mutex<core_ebpf_tc::tc_listeners::InternalListenerSet<L>>>>,
}

// Hand-written: the listener itself need not be Clone / Default (ProdListener is neither).
impl<L> Clone for UdpReceiveListeners<L> {
    fn clone(&self) -> Self {
        Self {
            cgroup: self.cgroup.clone(),
            socket_assign: self.socket_assign.clone(),
            packet_rewrite: self.packet_rewrite.clone(),
        }
    }
}

impl<L> Default for UdpReceiveListeners<L> {
    fn default() -> Self {
        Self { cgroup: None, socket_assign: None, packet_rewrite: None }
    }
}

impl<L: core_ebpf_tc::tc_listeners::UdpReadDiagnosticsSource> UdpReceiveListeners<L> {
    /// LC8: `cgroup`, `socket_assign`, then `packet_rewrite`; each set's lock taken alone.
    pub fn read(&self) -> Vec<core_ebpf_config::runtime_diagnostics::EbpfUdpReceiveDiagnostics> {
        let mut receive = Vec::new();
        for (prefix, set) in
            [("cgroup", &self.cgroup), ("socket_assign", &self.socket_assign), ("packet_rewrite", &self.packet_rewrite)]
        {
            let Some(set) = set else { continue };
            receive.extend(set.lock().unwrap_or_else(|e| e.into_inner()).udp_read_diagnostics(prefix));
        }
        receive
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
    /// N1–N5: the started UDP path (empty until it starts).
    pub udp: TcUdpStats,
    /// N6–N8: `i.selfBypass`
    pub self_bypass: Option<Arc<SelfBypass>>,
    /// The janitor's sweep counters (`StartState::sweep_diagnostics`, X6).
    pub sweep: Option<Arc<core_ebpf_tc::sweep_diagnostics::TcSweepDiagnostics>>,
    /// N9: the listener's recovery queue overflow counters.
    pub cgroup_overflow: Arc<CgroupRecoveryOverflow>,
    /// N11: the published cgroup backend's stat reader (`CgroupUdpState::stats`).
    pub cgroup_stats: Option<crate::cgroup_udp::UdpStatReader>,
    /// N14: the started shared packet-rewrite UDP path (empty until it starts).
    pub shared_udp: crate::shared_udp::SharedUdpStats,
    /// C1: the cgroup backend's `Diagnostics()` (None: not a cgroup listener).
    pub cgroup: Option<crate::cgroup_dataplane::CgroupDiagnosticsReader>,
    /// CR4: `i.processTracker` (None: the listener keeps no slot).
    pub process_tracker: Option<crate::tc_dataplane::SharedTracker>,
    /// LE1: the listener's and the shared rewrite's warning limiters.
    pub warnings: ListenerWarnings,
    /// LC8: the listener sets whose batch readers `udp.receive` lists.
    pub receive: UdpReceiveListeners,
    /// F6: the listener's `local.fake6` concord6 entry (None: no fake6 resource).
    pub fake6: Option<crate::fake6::Fake6DiagnosticsReader>,
}

/// LE2: reads the running shared packet-rewrite's newest warning (`runtime.sharedRewrite`,
/// `crate::shared_rewrite_prod` SW2).
pub type SharedWarningReader = Arc<dyn Fn() -> RecordedWarning + Send + Sync>;

/// LE1: the warning limiters `Recovery.LastError` is picked from (diagnostics_snapshot.go:171-203):
/// the interface loop's (read from the interface state), `policyWarnings`, `tcpWarnings`,
/// `udpWarnings` and the running shared rewrite's.
#[derive(Clone, Default)]
pub struct ListenerWarnings {
    /// `i.policyWarnings` (the rule sets' worker and the interface loop share it)
    pub policy: Arc<WarningLimiter>,
    /// `i.tcpWarnings`, `i.udpWarnings`
    pub conn: Arc<TcConnWarnings>,
    /// LE2 (None: the listener has no shared rewrite owner)
    pub shared: Option<SharedWarningReader>,
}

impl ListenerWarnings {
    /// LE1: diagnostics_snapshot.go:172-203 in Go's order — `interfaceWarnings.{inventory,
    /// defaultInterface, topology, infrastructure, hostPolicy, reconcile, fakeIPICMPRoute}`,
    /// `policyWarnings`, `tcpWarnings`, `udpWarnings.{packetInfo, originalDestination, cleanup,
    /// replySocketCapacity}`, then the shared rewrite's; a later record wins only when strictly
    /// newer. `interface` is None without an interface state (its limiters never recorded).
    pub fn newest(&self, interface: Option<&InterfaceWarnings>) -> RecordedWarning {
        let mut limiters: Vec<&WarningLimiter> = Vec::new();
        if let Some(i) = interface {
            limiters.extend([
                &i.inventory,
                &i.default_interface,
                &i.topology,
                &i.infrastructure,
                &i.host_policy,
                &i.reconcile,
                &i.fakeip_icmp_route,
            ]);
        }
        limiters.push(&self.policy);
        limiters.extend(self.conn.limiters());
        newer_warning(newest_warning(limiters), self.shared.as_ref().and_then(|read| read()))
    }
}

impl ListenerRuntime {
    pub fn view(&self) -> RuntimeView {
        let mut parts = RuntimeParts {
            cgroup_overflow: self.cgroup_overflow.clone(),
            cgroup_stats: self.cgroup_stats.clone(),
            ..Default::default()
        };
        let mut cgroup_recovery = None;
        let mut interface_warnings = None;
        let (mut tc_backend, mut shared_flow) = (None, None);
        if let Some(interfaces) = &self.interfaces {
            let i = interfaces.lock().unwrap_or_else(|e| e.into_inner());
            // N10: `runtime.cgroupBackend != nil` (diagnostics_snapshot.go:334)
            cgroup_recovery = i.cgroup.as_ref().map(|_| i.cgroup_recovery.clone());
            parts.cgroup_backend = i.cgroup.is_some();
            parts.tc_attachments = i.tc.as_ref().and_then(|p| p.attachment_diagnostics());
            parts.tc = i.tc.as_ref().map(|p| p.tc_diagnostics());
            parts.shared_attachments = i.shared.as_ref().and_then(|p| p.attachment_diagnostics());
            parts.tc_backend = i.tc_backend.get().is_some();
            parts.shared_rewrite_backend = i.shared.as_ref().is_some_and(|p| !p.state().0);
            // CR1-CR3: the owners, read after this lock is released
            tc_backend = i.tc_backend.get();
            shared_flow = i
                .shared
                .as_ref()
                .filter(|p| !p.state().0)
                .and_then(|p| core_ebpf_tc::shared_rewrite::SharedKernelRuntime::flow_backend(p.as_ref()));
            // X3-X5: `i.diagnostics` and `runtime.networkGeneration` (:33, :205-220)
            parts.tc_extra.history = Some(i.state.history.clone());
            parts.tc_extra.network_generation = i.state.generation.current();
            // K5: counters.go:49 (the counter is the listener's, kept across starts like Go's)
            parts.shared_reconcile_failures = i.shared_reconcile_failures.load(std::sync::atomic::Ordering::Relaxed);
            // LE1: the limiters carry their own locks (read after this lock is released)
            interface_warnings = Some(i.state.warnings.clone());
        }
        parts.tc_extra.sweep = self.sweep.clone();
        let bypass = {
            let w = self.workers.lock().unwrap_or_else(|e| e.into_inner());
            parts.default_interface =
                w.monitor.as_ref().map(|m| m.monitored_default_interface_name()).unwrap_or_default();
            w.bypass.clone()
        };
        parts.scopes = bypass.map(|b| b.lock().0.clone());
        parts.udp = self.udp.read();
        // LC8: each listener set's own lock, taken alone
        parts.udp.receive = self.receive.read();
        // N14: diagnostics_snapshot.go:329-333
        self.shared_udp.add_to(&mut parts.udp.session_count, &mut parts.udp.nat);
        parts.self_bypass = self.self_bypass.as_ref().map(|r| r.diagnostics());
        // the slot's own lock, taken after the interfaces lock was released
        parts.cgroup_recovery = cgroup_recovery.and_then(|slot| slot.diagnostics());
        // C1: the backend's own lock, taken alone
        parts.cgroup = self.cgroup.as_ref().and_then(|r| (r.0)());
        // CR1-CR4: each owner's own lock, taken alone
        let tracker =
            self.process_tracker.as_ref().and_then(|slot| slot.lock().unwrap_or_else(|e| e.into_inner()).clone());
        parts.counters = read_counters(tc_backend.as_ref(), shared_flow.as_ref(), tracker.as_ref());
        // F6: the fake6 resource's own lock, taken alone
        parts.fake6_attachment = self.fake6.as_ref().and_then(|read| read());
        // LE1/LE2: the shared owner's lock taken alone, last
        parts.last_error = self.warnings.newest(interface_warnings.as_deref());
        runtime_view(parts, self.local_socket_assign, self.shared_socket_assign)
    }
}

impl ListenerRuntime {
    /// K1: diagnostics_api.go:81-93 — under the listener's locks, which owners run: the cgroup
    /// backend (`cgroupBackendInstance`), the TC data plane (`tcDataPlaneInstance`), the
    /// self-bypass, the process tracker (when it is a `kernelRuntimeOwner`) and the shared
    /// packet-rewrite backend (`sharedBackendInstance`). Each reports its own resources: the cgroup
    /// backend (K5), the TC data plane (K4), the self-bypass (K7), the process tracker (K8) and
    /// the shared backend (K6); K2's unwired list is a defence only (a cgroup backend whose owner
    /// could not be taken).
    pub fn kernel_owners(&self) -> KernelOwners {
        let mut owners = KernelOwners::default();
        if let Some(interfaces) = &self.interfaces {
            let i = interfaces.lock().unwrap_or_else(|e| e.into_inner());
            // K5: the cgroup backend reports its own resources (`i.cgroupBackendInstance()`): the
            // owner is taken here, its resources are read later by the scan under its own lock
            if i.cgroup.is_some() {
                match self.cgroup.as_ref().and_then(|r| (r.1)()) {
                    Some(owner) => owners.wired.push(owner),
                    None => owners.unwired.push("cgroup"),
                }
            }
            // K4: the TC data plane reports its own resources (`i.tcDataPlaneInstance()`)
            if let Some(tc) = &i.tc {
                owners.wired.push(tc_owner(tc.as_ref()));
            }
        }
        // K7: diagnostics_api.go:85 `i.selfBypass`: the owner is taken here, its resources are
        // read by the scan under its own lock (runtime_resources.go:134-145)
        if let Some(self_bypass) = &self.self_bypass {
            owners.wired.push(self_bypass.clone());
        }
        let tracker =
            self.process_tracker.as_ref().and_then(|slot| slot.lock().unwrap_or_else(|e| e.into_inner()).clone());
        if let Some(tracker) = tracker {
            // K8: diagnostics_api.go:87-89 `i.processTracker.(kernelRuntimeOwner)`: the tracker is
            // taken under its slot lock, its resources read by the scan under its own lock
            // (runtime_resources.go:146-162, `core_ebpf_tc::tracker_resources` PT1-PT6)
            owners.wired.push(tracker);
        }
        if let Some(interfaces) = &self.interfaces {
            let i = interfaces.lock().unwrap_or_else(|e| e.into_inner());
            // K6: diagnostics_api.go:90-92 `shared.sharedBackendInstance()`: a published plane's
            // backend resources (none without a backend, Go's nil owner), read under the
            // interface lock like the TC plane's (K4) and scanned after it is released
            if let Some(p) = &i.shared {
                owners.wired.push(shared_owner(p.as_ref()));
            }
        }
        owners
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

    fn running_cgroup() -> CgroupDiagnostics {
        CgroupDiagnostics {
            closed: false,
            path: "/sys/fs/cgroup/kite".into(),
            attach_mode: "link_create".into(),
            udp_time: "coarse".into(),
            udp_storage: "socket_storage".into(),
            udp: core_ebpf_tc::cgroup_diagnostics::UdpStateDiagnostics {
                state: "release_notification".into(),
                cleanup_mode: "socket_release".into(),
                userspace_cleanup_mode: "ringbuf".into(),
                recovery_mode: "reverse_index".into(),
                network_generation: 5,
                release_observer: true,
                release_program: "sb_ebpf_rel_notify".into(),
                ..Default::default()
            },
            selections: Default::default(),
        }
    }

    /// SH1 — diagnostics_snapshot.go:383-384 with selection.go:134-146: a running shared
    /// packet-rewrite backend adds its four policy entries under `shared_rewrite.`; none otherwise.
    #[test]
    fn sh1_shared_rewrite_selections_are_prefixed() {
        let s = spec(DataPlaneKind::Disabled, DataPlaneKind::PacketRewrite);
        let running = RuntimeParts { shared_rewrite_backend: true, ..Default::default() };
        let d = build_snapshot(&s, "", runtime_view(running, false, false));
        assert_eq!(
            d.selections.keys().collect::<Vec<_>>(),
            [
                "shared_rewrite.policy_cidr_delete_batch",
                "shared_rewrite.policy_cidr_update_batch",
                "shared_rewrite.policy_mac_update_batch",
                "shared_rewrite.policy_uid_update_batch"
            ]
        );
        assert_eq!(d.selections["shared_rewrite.policy_cidr_update_batch"].requested, "batch");
        let d = build_snapshot(&s, "", runtime_view(RuntimeParts::default(), false, false));
        assert!(d.selections.is_empty());
    }

    /// C4 — diagnostics_snapshot.go:102-103, :472-484: the cgroup backend's selections under
    /// `cgroup.`, whatever the local data plane; none from a closed backend (Go's nil selections).
    #[test]
    fn c4_cgroup_selections_are_prefixed() {
        let mut running = running_cgroup();
        let mut attachment =
            core_ebpf_selfbypass::selection::BackendSelection { requested: "bpf_link".into(), ..Default::default() };
        attachment.reject_text("bpf_link", "attach", "bpf_link_unavailable", Some("EINVAL"));
        attachment.activate("prog_attach_multi", "attach");
        running.selections.insert("cgroup_attachment".into(), attachment);
        running.selections.insert(
            "recovery_consume".into(),
            core_ebpf_selfbypass::selection::selected_backend("lookup_and_delete", "lookup_only", "operation", true),
        );
        for local in [DataPlaneKind::Cgroup, DataPlaneKind::SocketAssign] {
            let view = RuntimeView { cgroup: Some(running.clone()), ..Default::default() };
            let d = build_snapshot(&spec(local, DataPlaneKind::Disabled), "", view);
            assert_eq!(
                d.selections.keys().collect::<Vec<_>>(),
                ["cgroup.cgroup_attachment", "cgroup.recovery_consume"]
            );
            let a = &d.selections["cgroup.cgroup_attachment"];
            assert_eq!((a.selected.as_str(), a.verified), ("prog_attach_multi", true));
            assert_eq!(a.fallback_attempts[0].detail, "EINVAL");
            assert_eq!(d.selections["cgroup.recovery_consume"].selected, "lookup_only");
        }
        let closed = CgroupDiagnostics { closed: true, selections: Default::default(), ..running };
        let s = spec(DataPlaneKind::Cgroup, DataPlaneKind::Disabled);
        let d = build_snapshot(&s, "", RuntimeView { cgroup: Some(closed), ..Default::default() });
        assert!(d.selections.is_empty());
    }

    /// C1, C2 — diagnostics_snapshot.go:102-118, :157-165: a running cgroup backend makes a local
    /// cgroup listener normal; a closed one leaves it needing attention with nothing applied.
    #[test]
    fn c1_c2_cgroup_backend_diagnostics() {
        let s = spec(DataPlaneKind::Cgroup, DataPlaneKind::Disabled);
        let view = RuntimeView { cgroup: Some(running_cgroup()), ..Default::default() };
        let d = build_snapshot(&s, "", view);
        assert_eq!((d.state.as_str(), d.recovery.current_issue.as_str()), (STATE_NORMAL, ""));
        assert_eq!(d.local.cgroup_attach_mode, "link_create");
        assert_eq!((d.udp.state.as_str(), d.udp.cleanup_mode.as_str()), ("release_notification", "socket_release"));
        assert_eq!((d.udp.userspace_cleanup_mode.as_str(), d.udp.storage_mode.as_str()), ("ringbuf", "socket_storage"));
        assert_eq!((d.udp.time_mode.as_str(), d.udp.recovery_mode.as_str()), ("coarse", "reverse_index"));
        assert_eq!((d.udp.network_generation, d.udp.release_observer), (5, true));
        assert_eq!(d.udp.release_program, "sb_ebpf_rel_notify");
        assert_eq!(d.attachments.len(), 1);
        let a = &d.attachments[0];
        assert_eq!(
            (a.interface_name.as_str(), a.role.as_str(), a.mechanism.as_str()),
            ("/sys/fs/cgroup/kite", "local", "cgroup")
        );
        // closed: nothing applied
        let closed = CgroupDiagnostics { closed: true, ..running_cgroup() };
        let d = build_snapshot(&s, "", RuntimeView { cgroup: Some(closed), ..Default::default() });
        assert_eq!((d.state.as_str(), d.local.cgroup_attach_mode.as_str()), (STATE_NEEDS_ATTENTION, ""));
        assert!(d.attachments.is_empty() && d.udp.state.is_empty());
        // a socket_assign listener takes the UDP fields but lists no cgroup attachment (:157)
        let view = RuntimeView { cgroup: Some(running_cgroup()), ..Default::default() };
        let d = build_snapshot(&spec(DataPlaneKind::SocketAssign, DataPlaneKind::Disabled), "", view);
        assert!(d.attachments.is_empty());
        assert_eq!(d.udp.state, "release_notification");
    }

    /// C3 — diagnostics_snapshot.go:294-296
    #[test]
    fn c3_local_scope_reports_the_cgroup_backend() {
        let parts = RuntimeParts { cgroup_backend: true, ..Default::default() };
        let v = runtime_view(parts, false, false);
        assert_eq!(v.local_bypass_rule_set.backend_state.keys().collect::<Vec<_>>(), ["cgroup"]);
        let v = runtime_view(RuntimeParts::default(), false, false);
        assert!(v.local_bypass_rule_set.backend_state.is_empty());
    }

    /// S9 — diagnostics_api.go:17-28
    /// LE1 — diagnostics_test.go:643-652 TestDiagnosticsLastErrorPicksTheMostRecentAcrossCategories
    /// (diagnostics_snapshot.go:171-206): an older topology warning loses to a newer policy one,
    /// and the pick reaches `recovery.last_error` / `last_error_at`.
    #[test]
    fn le1_last_error_picks_the_most_recent_across_categories() {
        let (interface, warnings) = (InterfaceWarnings::default(), ListenerWarnings::default());
        let now = Instant::now();
        interface.topology.record(now - std::time::Duration::from_secs(60), "older: topology issue");
        warnings.policy.record(now, "newer: policy issue");
        let view = RuntimeView { last_error: warnings.newest(Some(&interface)), ..Default::default() };
        let d = build_snapshot(&spec(DataPlaneKind::SocketAssign, DataPlaneKind::Disabled), "", view);
        assert!(d.recovery.last_error.contains("newer: policy issue"), "{:?}", d.recovery.last_error);
        assert!(d.recovery.last_error_at.is_some());
        // the UDP limiters are walked too (reply socket capacity last of the listener's own)
        warnings.conn.reply_socket_capacity.record(now + std::time::Duration::from_secs(1), "capacity");
        assert_eq!(warnings.newest(Some(&interface)).unwrap().0, "capacity");
    }

    /// LE2 — diagnostics_test.go:655-665 TestDiagnosticsLastErrorIncludesSharedRewriteWarnings: a
    /// newer shared packet-rewrite warning is the last error, exactly.
    #[test]
    fn le2_last_error_includes_shared_rewrite_warnings() {
        let now = Instant::now();
        let mut warnings = ListenerWarnings::default();
        warnings.policy.record(now - std::time::Duration::from_secs(60), "older: policy issue");
        let shared_udp = Arc::new(WarningLimiter::default());
        shared_udp.record(now, "newer: shared UDP issue");
        let read = shared_udp.clone();
        warnings.shared = Some(Arc::new(move || read.recorded()));
        let view = RuntimeView { last_error: warnings.newest(None), ..Default::default() };
        let d = build_snapshot(&spec(DataPlaneKind::SocketAssign, DataPlaneKind::PacketRewrite), "", view);
        assert_eq!(d.recovery.last_error, "newer: shared UDP issue");
        // an older shared record does not replace the listener's newer one
        warnings.policy.record(now + std::time::Duration::from_secs(1), "newest: policy");
        assert_eq!(warnings.newest(None).unwrap().0, "newest: policy");
    }

    /// LE1 — diagnostics_snapshot.go:204: nothing recorded leaves LastError empty and LastErrorAt
    /// unset (Go's nil), so the text render prints no "Last error" line.
    #[test]
    fn le1_no_record_no_last_error() {
        let warnings = ListenerWarnings::default();
        assert_eq!(warnings.newest(Some(&InterfaceWarnings::default())), None);
        let d = build_snapshot(&spec(DataPlaneKind::SocketAssign, DataPlaneKind::Disabled), "", RuntimeView::default());
        assert_eq!((d.recovery.last_error.as_str(), d.recovery.last_error_at.is_none()), ("", true));
    }

    /// K2/K3 — diagnostics_api.go:64-101, kernel_runtime_adapter.go:18-25: with no owner present
    /// the scan is an empty `pass` (Go's answer with every owner nil), and it never touches the
    /// kernel (no map to open or count).
    #[test]
    fn k3_no_owner_present_is_an_empty_pass() {
        let d = inspect_kernel_owners(&CancelToken::default(), &ProdRuntimeKernel, KernelOwners::default);
        assert_eq!((d.map_occupancy.status.as_str(), d.map_occupancy.error.as_str()), ("pass", ""));
        assert!(d.programs.is_empty() && d.map_occupancy.maps.is_empty() && d.programs_error.is_empty());
    }

    /// K2 — decision: present owners whose resources are not read make the answer `unknown`, the
    /// error naming them, while the wired owners' programs are still listed.
    #[test]
    fn k2_unwired_owners_are_unknown_and_wired_ones_listed() {
        struct Owner;
        impl KernelRuntimeOwner for Owner {
            fn runtime_resources(&self) -> RuntimeResources {
                let mut r = RuntimeResources::default();
                r.add_program(Ok(Some(core_ebpf_tc::runtime_resources::RuntimeProgram {
                    id: 5,
                    name: "sb_tc_ingress".into(),
                    program_type: 3,
                    map_ids: vec![],
                })));
                r
            }
        }
        let owners = || KernelOwners { wired: vec![Arc::new(Owner)], unwired: vec!["cgroup", "self_bypass"] };
        let d = inspect_kernel_owners(&CancelToken::default(), &ProdRuntimeKernel, owners);
        assert_eq!(d.map_occupancy.status, "unknown");
        assert_eq!(d.map_occupancy.error, format!("{OWNERS_NOT_WIRED}: cgroup, self_bypass"));
        assert_eq!(d.programs_error, d.map_occupancy.error);
        assert_eq!((d.programs[0].id, d.programs[0].type_.as_str()), (5, "SchedCLS"));
    }

    /// K4 — diagnostics_api.go:84 `i.tcDataPlaneInstance()`, sing-ebpf runtime/api.go:55-72: the
    /// TC data plane is a wired owner whose programs and maps reach the scan; its resources are
    /// read when the owner is taken (decision, see `tc_owner`).
    #[test]
    fn k4_tc_data_plane_is_a_wired_owner() {
        use core_ebpf_tc::interfaces::TcDataPlaneOps;
        use core_ebpf_tc::runtime_resources::RuntimeProgram;
        use core_ebpf_tc::TcError;
        use std::net::IpAddr;
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Plane(Arc<AtomicUsize>);
        impl TcDataPlaneOps for Plane {
            fn is_closed(&self) -> bool {
                false
            }
            fn health_check(&mut self, _: &str, _: &[String], _: &[IpAddr]) -> Result<bool, TcError> {
                Ok(true)
            }
            fn repair_infrastructure(&mut self) -> Result<bool, TcError> {
                Ok(false)
            }
            fn attachment_state_changed(&mut self, _: &str, _: &[String]) -> Result<bool, TcError> {
                Ok(false)
            }
            fn attachment_diagnostics(&self) -> Option<Vec<EbpfAttachmentDiagnostics>> {
                None
            }
            fn reconcile(&mut self, _: &str, _: &[String], _: &[IpAddr]) -> Result<(), TcError> {
                Ok(())
            }
            fn update_host_addresses(&mut self, _: &[IpAddr]) -> Result<(), TcError> {
                Ok(())
            }
            fn set_network_generation(&mut self, _: u32) -> Result<(), TcError> {
                Ok(())
            }
        }
        impl TcRuntime for Plane {
            fn backend(&self) -> Option<Arc<core_ebpf_tc::backend::TcBackend>> {
                None
            }
            fn close(&mut self) -> Result<(), TcError> {
                Ok(())
            }
            fn as_ops(&mut self) -> &mut dyn TcDataPlaneOps {
                self
            }
            fn runtime_resources(&self) -> RuntimeResources {
                self.0.fetch_add(1, Ordering::SeqCst);
                let mut r = RuntimeResources::default();
                r.add_program(Ok(Some(RuntimeProgram {
                    id: 9,
                    name: "sb_tc_ingress".into(),
                    program_type: 3,
                    map_ids: vec![],
                })));
                r
            }
        }
        let reads = Arc::new(AtomicUsize::new(0));
        let owner = tc_owner(&Plane(reads.clone()));
        assert_eq!(reads.load(Ordering::SeqCst), 1, "read when the owner is taken");
        let owners = move || KernelOwners { wired: vec![owner.clone()], unwired: vec![] };
        let d = inspect_kernel_owners(&CancelToken::default(), &ProdRuntimeKernel, owners);
        assert_eq!((d.map_occupancy.status.as_str(), d.map_occupancy.error.as_str()), ("pass", ""));
        assert_eq!((d.programs[0].id, d.programs[0].type_.as_str()), (9, "SchedCLS"));
        assert_eq!(reads.load(Ordering::SeqCst), 1, "the scan reads the snapshot, not the plane");
    }

    /// K5 — diagnostics_api.go:83 `i.cgroupBackendInstance()`: with the listener's cgroup backend
    /// published, the current backend is a wired owner (its resources read by the scan, under
    /// its own lock); without a backend to read it stays listed as unwired.
    #[test]
    fn k5_cgroup_backend_is_a_wired_owner() {
        use core_ebpf_config::cgroup_network::CgroupNetworkBackend;
        use core_ebpf_tc::runtime_resources::RuntimeProgram;
        struct Backend;
        impl CgroupNetworkBackend for Backend {
            fn update_host_addresses(&self, _: &[std::net::IpAddr]) -> Result<(), String> {
                Ok(())
            }
            fn reset_network_state(&self) -> Result<(), String> {
                Ok(())
            }
        }
        struct Owner;
        impl KernelRuntimeOwner for Owner {
            fn runtime_resources(&self) -> RuntimeResources {
                let mut r = RuntimeResources::default();
                r.add_program(Ok(Some(RuntimeProgram {
                    id: 11,
                    name: "sb_cg_connect4".into(),
                    program_type: 18,
                    map_ids: vec![],
                })));
                r
            }
        }
        let runtime = |owner: Option<Arc<dyn KernelRuntimeOwner>>| {
            let interfaces: SharedInterfaces = Arc::new(Mutex::new(crate::interfaces::Interfaces {
                state: core_ebpf_tc::interfaces::TcInterfaceState::new(false, Vec::new(), false, false),
                tc: None,
                shared: None,
                maintenance: None,
                tc_backend: Default::default(),
                shared_reconcile_failures: Default::default(),
                udp_resets: Default::default(),
                cgroup: Some(Arc::new(Backend)),
                cgroup_recovery: Default::default(),
                fakeip_icmp_route: Default::default(),
            }));
            let reader =
                crate::cgroup_dataplane::CgroupDiagnosticsReader(Arc::new(|| None), Arc::new(move || owner.clone()));
            ListenerRuntime {
                interfaces: Some(interfaces),
                workers: Arc::new(Mutex::new(InboundWorkers::default())),
                fake6: None,
                local_socket_assign: false,
                shared_socket_assign: false,
                udp: TcUdpStats::default(),
                self_bypass: None,
                sweep: None,
                cgroup_overflow: Arc::default(),
                cgroup_stats: None,
                shared_udp: Default::default(),
                cgroup: Some(reader),
                process_tracker: None,
                warnings: Default::default(),
                receive: Default::default(),
            }
        };
        let r = runtime(Some(Arc::new(Owner)));
        let owners = r.kernel_owners();
        assert_eq!((owners.wired.len(), owners.unwired.len()), (1, 0));
        let d = inspect_kernel_owners(&CancelToken::default(), &ProdRuntimeKernel, move || r.kernel_owners());
        assert_eq!((d.map_occupancy.status.as_str(), d.programs[0].id), ("pass", 11));
        let owners = runtime(None).kernel_owners();
        assert_eq!((owners.wired.len(), owners.unwired), (0, vec!["cgroup"]));
    }

    /// K6 — diagnostics_api.go:90-92 `shared.sharedBackendInstance()`; runtime_resources.go:111-122:
    /// a published shared plane is a wired owner reporting its backend's resources (nothing
    /// without a backend, Go's nil owner) and is no longer listed as unwired.
    #[test]
    fn k6_shared_plane_is_a_wired_owner() {
        use core_ebpf_tc::runtime_resources::RuntimeProgram;
        use std::net::IpAddr;
        struct Plane(Option<RuntimeResources>);
        impl core_ebpf_tc::interfaces::SharedDataPlaneOps for Plane {
            fn health_check(&mut self, _: &[String], _: &[IpAddr]) -> Result<bool, core_ebpf_tc::TcError> {
                Ok(true)
            }
            fn reconcile(&mut self, _: &[String], _: &[IpAddr]) -> Result<(), core_ebpf_tc::TcError> {
                Ok(())
            }
            fn attachment_diagnostics(&self) -> Option<Vec<EbpfAttachmentDiagnostics>> {
                None
            }
            fn state(&self) -> (bool, bool) {
                (self.0.is_none(), false)
            }
        }
        impl core_ebpf_tc::shared_rewrite::SharedKernelRuntime for Plane {
            fn reconcile(&mut self, _: &[String], _: &[IpAddr]) -> Result<(), core_ebpf_tc::TcError> {
                Ok(())
            }
            fn close(&mut self) -> Result<(), core_ebpf_tc::TcError> {
                Ok(())
            }
            fn is_closed(&self) -> bool {
                false
            }
            fn enabled(&self) -> bool {
                true
            }
            fn has_backend(&self) -> bool {
                self.0.is_some()
            }
            fn runtime_resources(&self) -> RuntimeResources {
                self.0.clone().unwrap_or_default()
            }
        }
        let runtime = |plane: Plane| {
            let interfaces: SharedInterfaces = Arc::new(Mutex::new(crate::interfaces::Interfaces {
                state: core_ebpf_tc::interfaces::TcInterfaceState::new(false, Vec::new(), false, false),
                tc: None,
                shared: Some(Box::new(plane)),
                maintenance: None,
                tc_backend: Default::default(),
                shared_reconcile_failures: Default::default(),
                udp_resets: Default::default(),
                cgroup: None,
                cgroup_recovery: Default::default(),
                fakeip_icmp_route: Default::default(),
            }));
            ListenerRuntime {
                interfaces: Some(interfaces),
                workers: Arc::new(Mutex::new(InboundWorkers::default())),
                fake6: None,
                local_socket_assign: false,
                shared_socket_assign: false,
                udp: TcUdpStats::default(),
                self_bypass: None,
                sweep: None,
                cgroup_overflow: Arc::default(),
                cgroup_stats: None,
                shared_udp: Default::default(),
                cgroup: None,
                process_tracker: None,
                warnings: Default::default(),
                receive: Default::default(),
            }
        };
        let mut backend = RuntimeResources::default();
        backend.add_program(Ok(Some(RuntimeProgram {
            id: 21,
            name: "sb_share_in".into(),
            program_type: 3,
            map_ids: vec![],
        })));
        let r = runtime(Plane(Some(backend)));
        let owners = r.kernel_owners();
        assert_eq!((owners.wired.len(), owners.unwired.len()), (1, 0));
        let d = inspect_kernel_owners(&CancelToken::default(), &ProdRuntimeKernel, move || r.kernel_owners());
        assert_eq!((d.map_occupancy.status.as_str(), d.programs[0].id), ("pass", 21));
        // a plane without a backend: an owner reporting nothing, not an unwired one
        let owners = runtime(Plane(None)).kernel_owners();
        assert_eq!((owners.wired.len(), owners.unwired.len()), (1, 0));
        assert_eq!(owners.wired[0].runtime_resources(), RuntimeResources::default());
    }

    /// K7 — diagnostics_api.go:85 `i.selfBypass`; runtime_resources.go:134-145: a listener's
    /// self-bypass is a wired owner (its own `RuntimeResources`, nothing while it holds no kernel
    /// object) and is no longer listed as unwired.
    #[test]
    fn k7_self_bypass_is_a_wired_owner() {
        let self_bypass = SelfBypass::with_kernel(
            Box::new(core_ebpf_selfbypass::memory::MemoryKernel::default()),
            Box::new(core_ebpf_selfbypass::procfs::SoCookie),
            Box::new(core_ebpf_selfbypass::procfs::ProcSelfFd),
        );
        let r = ListenerRuntime {
            interfaces: None,
            workers: Arc::new(Mutex::new(InboundWorkers::default())),
            fake6: None,
            local_socket_assign: false,
            shared_socket_assign: false,
            udp: TcUdpStats::default(),
            self_bypass: Some(Arc::new(self_bypass)),
            sweep: None,
            cgroup_overflow: Arc::default(),
            cgroup_stats: None,
            shared_udp: Default::default(),
            cgroup: None,
            process_tracker: None,
            warnings: Default::default(),
            receive: Default::default(),
        };
        let owners = r.kernel_owners();
        assert_eq!((owners.wired.len(), owners.unwired.len()), (1, 0));
        assert_eq!(owners.wired[0].runtime_resources(), RuntimeResources::default());
        let d = inspect_kernel_owners(&CancelToken::default(), &ProdRuntimeKernel, move || r.kernel_owners());
        assert_eq!((d.map_occupancy.status.as_str(), d.programs.len()), ("pass", 0));
        assert!(d.programs_error.is_empty(), "{}", d.programs_error);
    }

    /// F6 (kite Q8, docs/ebpf-config.md §5; no upstream counterpart): the fake6 resource's concord6
    /// entry is read through the listener's reader and listed after the planes' entries, sorted
    /// with them (S4); it does not satisfy the waiting `local` role (S5), and nothing is listed
    /// while the reader has no entry.
    #[test]
    fn f6_concord6_listed_with_the_fake6_role() {
        let entry = Arc::new(Mutex::new(Some(att("concord6", "fake6"))));
        let read = entry.clone();
        let reader: crate::fake6::Fake6DiagnosticsReader =
            Arc::new(move || read.lock().unwrap_or_else(|e| e.into_inner()).clone());
        let r = ListenerRuntime {
            interfaces: None,
            workers: Arc::new(Mutex::new(InboundWorkers::default())),
            fake6: Some(reader),
            local_socket_assign: true,
            shared_socket_assign: false,
            udp: TcUdpStats::default(),
            self_bypass: None,
            sweep: None,
            cgroup_overflow: Arc::default(),
            cgroup_stats: None,
            shared_udp: Default::default(),
            cgroup: None,
            process_tracker: None,
            warnings: Default::default(),
            receive: Default::default(),
        };
        let v = r.view();
        let roles: Vec<_> = v.attachments.iter().map(|a| (a.interface_name.as_str(), a.role.as_str())).collect();
        assert_eq!(roles, [("concord6", "fake6")]);
        let s = spec(DataPlaneKind::SocketAssign, DataPlaneKind::Disabled);
        let d = build_snapshot(&s, "", v);
        assert_eq!(d.attachments.len(), 1);
        assert_eq!(d.waiting_roles, ["local"], "concord6 is not the uplink's local attachment");
        // after the uplinks' entries, then sorted by name with them
        let parts = RuntimeParts {
            tc_attachments: Some(vec![att("wlan0", "local")]),
            shared_attachments: Some(vec![att("ap0", "shared")]),
            fake6_attachment: Some(att("concord6", "fake6")),
            ..Default::default()
        };
        let v = runtime_view(parts, true, false);
        let names: Vec<_> = v.attachments.iter().map(|a| a.interface_name.as_str()).collect();
        assert_eq!(names, ["wlan0", "ap0", "concord6"]);
        let d = build_snapshot(&s, "", v);
        let names: Vec<_> = d.attachments.iter().map(|a| a.interface_name.as_str()).collect();
        assert_eq!(names, ["ap0", "concord6", "wlan0"]);
        // no entry (closed resource, or no filter on concord6): nothing listed
        *entry.lock().unwrap() = None;
        assert!(r.view().attachments.is_empty());
    }

    /// K1 — diagnostics_api.go:81-93 over a listener with nothing running: no owner.
    #[test]
    fn k1_listener_without_running_parts_has_no_owners() {
        let r = ListenerRuntime {
            interfaces: None,
            workers: Arc::new(Mutex::new(InboundWorkers::default())),
            fake6: None,
            local_socket_assign: false,
            shared_socket_assign: false,
            udp: TcUdpStats::default(),
            self_bypass: None,
            sweep: None,
            cgroup_overflow: Arc::default(),
            cgroup_stats: None,
            shared_udp: Default::default(),
            cgroup: None,
            process_tracker: Some(Default::default()),
            warnings: Default::default(),
            receive: Default::default(),
        };
        let owners = r.kernel_owners();
        assert!(owners.wired.is_empty() && owners.unwired.is_empty());
        // registered with owners, the provider answers through the gate with the scan
        let p = ListenerDiagnostics::new(spec(DataPlaneKind::Cgroup, DataPlaneKind::Disabled), RuntimeView::default)
            .with_kernel_owners(move || r.kernel_owners());
        assert_eq!(p.ebpf_kernel_runtime(&CancelToken::default()).map_occupancy.status, "pass");
    }

    /// K8 — diagnostics_api.go:87-89 (`i.processTracker.(kernelRuntimeOwner)`), sing-ebpf
    /// runtime_resources.go:146-162: a published process tracker is a wired owner (no longer
    /// listed as unwired) whose resources the scan reads; an empty slot adds no owner.
    #[test]
    fn k8_process_tracker_is_a_wired_owner() {
        let runtime = |tracker: Option<Arc<core_ebpf_selfbypass::process_tracker::ProcessTracker>>| ListenerRuntime {
            interfaces: None,
            workers: Arc::new(Mutex::new(InboundWorkers::default())),
            fake6: None,
            local_socket_assign: false,
            shared_socket_assign: false,
            udp: TcUdpStats::default(),
            self_bypass: None,
            sweep: None,
            cgroup_overflow: Arc::default(),
            cgroup_stats: None,
            shared_udp: Default::default(),
            cgroup: None,
            process_tracker: Some(Arc::new(Mutex::new(tracker))),
            warnings: Default::default(),
            receive: Default::default(),
        };
        let r = runtime(Some(Arc::default()));
        let owners = r.kernel_owners();
        assert_eq!((owners.wired.len(), owners.unwired.len()), (1, 0));
        // an in-memory tracker holds no kernel object: an owner reporting nothing (PT3)
        assert_eq!(owners.wired[0].runtime_resources(), RuntimeResources::default());
        let d = inspect_kernel_owners(&CancelToken::default(), &ProdRuntimeKernel, move || r.kernel_owners());
        assert_eq!((d.map_occupancy.status.as_str(), d.map_occupancy.error.as_str()), ("pass", ""));
        let owners = runtime(None).kernel_owners();
        assert!(owners.wired.is_empty() && owners.unwired.is_empty());
    }

    /// r13 ③ (sing-box e04d310 diagnostics_api.go:17-28, :66-67; diagnostics_snapshot.go:44-56,
    /// :491-507 — Go mutexes are not poisoned): a snapshot or a kernel scan that panics fails only
    /// its own request; later GET /ebpf and deep requests answer, poisoned locks included.
    #[test]
    fn r13_a_panicking_snapshot_does_not_break_later_requests() {
        use std::panic::{catch_unwind, AssertUnwindSafe};
        use std::sync::atomic::{AtomicBool, Ordering};
        let fail = Arc::new(AtomicBool::new(true));
        let f = fail.clone();
        let p = ListenerDiagnostics::new(spec(DataPlaneKind::Cgroup, DataPlaneKind::Disabled), move || {
            if f.swap(false, Ordering::SeqCst) {
                panic!("view bug");
            }
            RuntimeView::default()
        })
        .with_kernel_owners(|| panic!("owners bug"));
        assert!(catch_unwind(AssertUnwindSafe(|| p.ebpf_diagnostics())).is_err());
        assert_eq!(p.ebpf_diagnostics().tag, "kite-ebpf");
        // locks a panic poisoned while held are taken over
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let _id = p.instance_id.lock().unwrap();
            let _samples = p.samples.lock().unwrap();
            panic!("poison");
        }));
        assert!(p.instance_id.is_poisoned() && p.samples.is_poisoned());
        let id = p.diagnostics().instance_id;
        assert_eq!(id.len(), 26);
        // the kernel gate is freed by the panicking scan: the next deep request scans again
        // (and panics again here) instead of waiting for its context and answering unknown
        assert!(catch_unwind(AssertUnwindSafe(|| p.ebpf_kernel_runtime(&CancelToken::default()))).is_err());
        let ctx = CancelToken::default();
        let timer = {
            let ctx = ctx.clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(2));
                ctx.cancel(core_ebpf_config::runtime_diagnostics::CONTEXT_DEADLINE_EXCEEDED);
            })
        };
        let again = catch_unwind(AssertUnwindSafe(|| p.ebpf_kernel_runtime(&ctx)));
        timer.join().unwrap();
        assert!(again.is_err(), "the second request reached the scan: the slot was freed");
    }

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
            ..Default::default()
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
            fake6: None,
            local_socket_assign: true,
            shared_socket_assign: false,
            udp: TcUdpStats::default(),
            self_bypass: None,
            sweep: None,
            cgroup_overflow: Arc::default(),
            cgroup_stats: None,
            shared_udp: Default::default(),
            cgroup: None,
            process_tracker: None,
            warnings: Default::default(),
            receive: Default::default(),
        };
        let v = r.view();
        assert_eq!(v.attachments.len(), 0);
        assert_eq!((v.udp, v.self_bypass), (UdpStatsView::default(), None));
    }

    /// N14 — diagnostics_snapshot.go:329-333: the started shared UDP path's table count and NAT
    /// diagnostics are added to the listener's UDP readings
    #[test]
    fn n14_shared_udp_adds_to_the_view() {
        let shared = crate::shared_udp::SharedUdpStats::default();
        let nat: Arc<crate::shared_udp::SharedUdpNat> = Arc::new(core_ebpf_udp_nat::service::UdpNatService::new_idle(
            |_s: core_ebpf_udp_nat::service::NewSession<()>| {},
            |_: &core_ebpf_config::udp::UdpSessionKey, _, _, _: &()| None,
            std::time::Duration::from_secs(60),
        ));
        let table: Arc<crate::shared_udp::SharedTable> = Arc::default();
        let key = core_ebpf_config::udp::UdpSessionKey {
            source: "10.0.0.2:5353".parse().unwrap(),
            scope: core_ebpf_config::udp::UdpSessionScope::SharedRewrite,
            socket_cookie: 0,
            interface_index: 7,
        };
        let _state = table.load_or_create(&key);
        shared.set(&nat, &table);
        let r = ListenerRuntime {
            interfaces: None,
            workers: Arc::new(Mutex::new(InboundWorkers::default())),
            fake6: None,
            local_socket_assign: false,
            shared_socket_assign: false,
            udp: TcUdpStats::default(),
            self_bypass: None,
            sweep: None,
            cgroup_overflow: Arc::default(),
            cgroup_stats: None,
            shared_udp: shared,
            cgroup: None,
            process_tracker: None,
            warnings: Default::default(),
            receive: Default::default(),
        };
        let v = r.view();
        assert_eq!(v.udp.session_count, 1);
        assert_eq!(v.udp.nat, nat.diagnostics());
        assert!(v.udp.nat.queue_byte_capacity > 0);
    }

    /// A UDP listener for LC8: `Some` counters once its batch reader is published, `None` while it
    /// reads one datagram at a time (`ProdListener::udp_read_diagnostics`, LB7).
    struct FakeUdpListener(Option<core_ebpf_tc::udp_oob_batch::OobPacketBatchReadDiagnostics>);

    impl core_ebpf_tc::tc_listeners::UdpReadDiagnosticsSource for FakeUdpListener {
        fn udp_read_diagnostics(&self) -> Option<core_ebpf_tc::udp_oob_batch::OobPacketBatchReadDiagnostics> {
            self.0
        }
    }

    fn udp_listener(published: bool) -> FakeUdpListener {
        FakeUdpListener(published.then(Default::default))
    }

    /// LC8 — sing-box 8fcc403 diagnostics_snapshot.go:326-327, :331: `udp.receive` lists the
    /// cgroup set's batch readers, then the TC set's, then the shared packet-rewrite set's; a set
    /// that is absent or whose listener reads one datagram at a time lists nothing.
    #[test]
    fn lc8_udp_receive_order_and_prefixes() {
        use core_ebpf_tc::tc_listeners::InternalListenerSet;
        let set = |l: Option<FakeUdpListener>| {
            let mut s = InternalListenerSet::default();
            s.udp4 = l;
            Arc::new(Mutex::new(s))
        };
        assert!(UdpReceiveListeners::<FakeUdpListener>::default().read().is_empty());
        let listeners = UdpReceiveListeners {
            cgroup: Some(set(Some(udp_listener(true)))),
            socket_assign: Some(set(Some(udp_listener(false)))),
            packet_rewrite: Some(set(Some(udp_listener(true)))),
        };
        let names: Vec<String> = listeners.read().into_iter().map(|e| e.listener).collect();
        assert_eq!(names, ["cgroup/udp4", "packet_rewrite/udp4"]);
        // the snapshot carries what the sets read (ListenerRuntime::view, :791, and build_snapshot, :439)
        let listeners =
            UdpReceiveListeners { socket_assign: Some(set(Some(udp_listener(true)))), ..Default::default() };
        let mut v = RuntimeView::default();
        v.udp.receive = listeners.read();
        assert_eq!(v.udp.receive.len(), 1);
        assert_eq!(v.udp.receive[0].listener, "socket_assign/udp4");
        // product sets with no started UDP listener list nothing
        let r = ListenerRuntime {
            interfaces: None,
            workers: Arc::new(Mutex::new(InboundWorkers::default())),
            fake6: None,
            local_socket_assign: true,
            shared_socket_assign: false,
            udp: TcUdpStats::default(),
            self_bypass: None,
            sweep: None,
            cgroup_overflow: Arc::default(),
            cgroup_stats: None,
            shared_udp: Default::default(),
            cgroup: None,
            process_tracker: None,
            warnings: Default::default(),
            receive: UdpReceiveListeners {
                socket_assign: Some(Arc::new(Mutex::new(InternalListenerSet::default()))),
                ..Default::default()
            },
        };
        assert!(r.view().udp.receive.is_empty());
        let d = build_snapshot(&spec(DataPlaneKind::SocketAssign, DataPlaneKind::Disabled), "", v);
        assert_eq!(d.udp.receive.len(), 1);
        let json = serde_json::to_value(&d).unwrap();
        assert_eq!(json["udp"]["receive"][0]["listener"], "socket_assign/udp4");
    }

    fn nat(write_packets: u64) -> core_ebpf_config::runtime_diagnostics::EbpfUdpNatDiagnostics {
        core_ebpf_config::runtime_diagnostics::EbpfUdpNatDiagnostics {
            active_sessions: 2,
            created_sessions: 5,
            queue_byte_capacity: 1 << 20,
            write_packets,
            send_busy_drops: 1,
            socket_release_events: 3,
            ..Default::default()
        }
    }

    /// N1, N2, N4, N5 — diagnostics_snapshot.go:326, :328, :376; adapter/ebpf.go:156, :311-335:
    /// the local NAT, the session count and the reply sockets land under `udp` in the snapshot
    /// and in its JSON.
    #[test]
    fn n1_n2_udp_nat_reaches_get_ebpf() {
        let mut view = RuntimeView::default();
        view.udp.session_count = 4;
        view.udp.nat = nat(9);
        view.udp.reply_sockets.count = 2;
        view.udp.reply_sockets.peak = 3;
        let d = build_snapshot(&spec(DataPlaneKind::SocketAssign, DataPlaneKind::Disabled), "", view);
        assert_eq!(d.udp.nat, nat(9));
        assert_eq!((d.udp.session_count, d.udp.reply_sockets.count, d.udp.reply_sockets.peak), (4, 2, 3));
        let json = serde_json::to_value(&d).unwrap();
        assert_eq!(json["udp"]["nat"]["write_packets"], 9);
        assert_eq!(json["udp"]["nat"]["active_sessions"], 2);
        assert_eq!(json["udp"]["nat"]["send_busy_drops"], 1);
        assert_eq!(json["udp"]["nat"]["socket_release_events"], 3);
        assert_eq!(json["udp"]["session_count"], 4);
        assert_eq!(json["udp"]["reply_sockets"]["peak"], 3);
    }

    /// N9, N10 — diagnostics_snapshot.go:252-256, :334-363: the listener's overflow count and
    /// time always; the scheduler's counters only with a cgroup backend and a running scheduler.
    #[test]
    fn n9_n10_cgroup_recovery_diagnostics() {
        let d = build_snapshot(&spec(DataPlaneKind::Cgroup, DataPlaneKind::Disabled), "", RuntimeView::default());
        assert_eq!((d.recovery.cgroup_queue_overflows, d.recovery.cgroup_reclaim.is_none()), (0, true));
        assert!(d.recovery.cgroup_queue_overflow_at.is_none());
        let overflow = Arc::new(CgroupRecoveryOverflow::default());
        overflow.record(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(9));
        let view = RuntimeView {
            cgroup_overflow: overflow,
            cgroup_recovery: Some(UdpRecoveryDiagnostics {
                sweeps: 2,
                reclaim_backend: "cgroup_release".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let d = build_snapshot(&spec(DataPlaneKind::Cgroup, DataPlaneKind::Disabled), "", view);
        assert_eq!(d.recovery.cgroup_queue_overflows, 1);
        assert!(d.recovery.cgroup_queue_overflow_at.is_some());
        assert_eq!(d.recovery.cgroup_sweeps, 2);
        assert_eq!(d.recovery.cgroup_reclaim.unwrap().backend, "cgroup_release");
        // the listener's reader: no backend, no scheduler read
        let interfaces: SharedInterfaces = Arc::new(Mutex::new(crate::interfaces::Interfaces {
            state: core_ebpf_tc::interfaces::TcInterfaceState::new(false, Vec::new(), false, false),
            tc: None,
            shared: None,
            maintenance: None,
            tc_backend: Default::default(),
            shared_reconcile_failures: Default::default(),
            udp_resets: Default::default(),
            cgroup: None,
            cgroup_recovery: Default::default(),
            fakeip_icmp_route: Default::default(),
        }));
        let r = ListenerRuntime {
            interfaces: Some(interfaces),
            workers: Arc::new(Mutex::new(InboundWorkers::default())),
            fake6: None,
            local_socket_assign: false,
            shared_socket_assign: false,
            udp: TcUdpStats::default(),
            self_bypass: None,
            sweep: None,
            cgroup_overflow: Arc::default(),
            cgroup_stats: None,
            shared_udp: Default::default(),
            cgroup: None,
            process_tracker: None,
            warnings: Default::default(),
            receive: Default::default(),
        };
        assert!(r.view().cgroup_recovery.is_none());
    }

    /// N11 — diagnostics_snapshot.go:364-374: the published backend's stats replace the NAT sums'
    /// admission fields; a failed stat reads 0.
    #[test]
    fn n11_cgroup_admission_stats() {
        let read = crate::cgroup_udp::UdpStatReader(Arc::new(|stat| {
            if stat == 4 {
                Err("EOPNOTSUPP".into())
            } else {
                Ok(u64::from(stat))
            }
        }));
        let mut view = RuntimeView { cgroup_stats: Some(read), ..Default::default() };
        view.udp.nat.udp_peer_admission_failures = 100;
        let d = build_snapshot(&spec(DataPlaneKind::Cgroup, DataPlaneKind::Disabled), "", view);
        let n = &d.udp.nat;
        assert_eq!(
            (
                n.redirect_admission_failures,
                n.udp_token_admission_failures,
                n.udp_token_reverse_failures,
                n.udp_peer_admission_failures,
                n.tcp_peer_admission_failures,
                n.udp_recovery_admission_failures
            ),
            (3, 3, 0, 5, 6, 7)
        );
    }

    fn stat_reader(fail: &'static [u32]) -> crate::cgroup_udp::UdpStatReader {
        crate::cgroup_udp::UdpStatReader(Arc::new(move |stat| {
            if fail.contains(&stat) {
                Err(format!("stat {stat}: EOPNOTSUPP"))
            } else {
                Ok(1)
            }
        }))
    }

    /// CS1 — diagnostics_snapshot.go:333-375 (readStat :360-367 joins the errors,
    /// recordCounterSample :375, :491-507): one `cgroup` sample per snapshot with a published
    /// backend; failed reads make it unavailable with the joined error, and no backend, no sample.
    #[test]
    fn cs1_cgroup_counter_sample_carries_the_stat_errors() {
        let cgroup = spec(DataPlaneKind::Cgroup, DataPlaneKind::Disabled);
        let ok =
            build_snapshot(&cgroup, "", RuntimeView { cgroup_stats: Some(stat_reader(&[])), ..Default::default() });
        assert_eq!(ok.counter_samples.len(), 1);
        let sample = &ok.counter_samples[0];
        assert_eq!((sample.source.as_str(), sample.available, sample.error.as_str()), ("cgroup", true, ""));
        assert_eq!(sample.instance_id.len(), 26);
        assert!(ok.available_counters().is_some());

        let failed =
            build_snapshot(&cgroup, "", RuntimeView { cgroup_stats: Some(stat_reader(&[2, 5])), ..Default::default() });
        let sample = &failed.counter_samples[0];
        assert!(!sample.available);
        assert_eq!(sample.error, "stat 2: EOPNOTSUPP\nstat 5: EOPNOTSUPP");
        assert_eq!(failed.counter_source_available("cgroup"), Some(false));
        assert!(failed.available_counters().is_none(), "unknown, not zero");
        assert_eq!(failed.udp.nat.redirect_admission_failures, 1, "a failed read still counts 0");

        let none = build_snapshot(&cgroup, "", RuntimeView::default());
        assert!(none.counter_samples.is_empty());
    }

    /// CS2, CS3 — diagnostics_snapshot.go:491-507 (`diagnosticsCounterSources`): the same owner
    /// keeps its instance id across snapshots of one listener; a newly published backend (a new
    /// stat reader) draws a new one.
    #[test]
    fn cs2_cs3_cgroup_sample_instance_follows_the_backend() {
        let cgroup = spec(DataPlaneKind::Cgroup, DataPlaneKind::Disabled);
        let first = stat_reader(&[]);
        let view_first = first.clone();
        let p = ListenerDiagnostics::new(cgroup.clone(), move || RuntimeView {
            cgroup_stats: Some(view_first.clone()),
            ..Default::default()
        });
        let a = p.diagnostics().counter_samples[0].instance_id.clone();
        let b = p.diagnostics().counter_samples[0].instance_id.clone();
        assert_eq!(a, b);

        let mut samples = CounterSampleRecorder::default();
        let second = stat_reader(&[]);
        assert_ne!(cgroup_sample_owner(&first), cgroup_sample_owner(&second));
        let view =
            |r: &crate::cgroup_udp::UdpStatReader| RuntimeView { cgroup_stats: Some(r.clone()), ..Default::default() };
        let x = build_snapshot_sampled(&cgroup, "", view(&first), &mut samples).counter_samples[0].instance_id.clone();
        let y = build_snapshot_sampled(&cgroup, "", view(&first), &mut samples).counter_samples[0].instance_id.clone();
        let z = build_snapshot_sampled(&cgroup, "", view(&second), &mut samples).counter_samples[0].instance_id.clone();
        assert_eq!(x, y);
        assert_ne!(y, z);
    }

    /// S2 (review §198), CS3 — diagnostics_snapshot.go:486-507: when the shared/cgroup backend is
    /// closed and prepared again, the old stat reader is dropped before the new one is published;
    /// the recorded owner keeps the old allocation, so the new reader never takes its address and
    /// draws a new instance id, while the same reader keeps its id.
    #[test]
    fn s2_cs3_republished_cgroup_reader_draws_a_new_instance_id() {
        let cgroup = spec(DataPlaneKind::Cgroup, DataPlaneKind::Disabled);
        let mut samples = CounterSampleRecorder::default();
        let mut id = |r: &crate::cgroup_udp::UdpStatReader| {
            let view = RuntimeView { cgroup_stats: Some(r.clone()), ..Default::default() };
            build_snapshot_sampled(&cgroup, "", view, &mut samples).counter_samples[0].instance_id.clone()
        };
        let old = stat_reader(&[]);
        let old_address = Arc::as_ptr(&old.0) as *const () as usize;
        let first = id(&old);
        assert_eq!(id(&old.clone()), first);
        drop(old);
        let new = stat_reader(&[]);
        assert_ne!(Arc::as_ptr(&new.0) as *const () as usize, old_address);
        let second = id(&new);
        assert_ne!(second, first);
        assert_eq!(id(&new), second);
    }

    /// CR6 — diagnostics_snapshot.go:379-446: the owners the listener hands in become the counter
    /// reads, each with its allocation as the owner.
    #[test]
    fn cr6_read_counters_from_the_running_owners() {
        let none = read_counters(None, None, None);
        assert!(none.shared_rewrite.is_none() && none.fakeip_icmp.is_none());
        assert!(none.tc.is_none() && none.process.is_none());

        struct Flows;
        impl core_ebpf_tc::shared_backend_ops::SharedFlowBackend for Flows {
            fn lookup_flow(
                &self,
                _: u8,
                _: std::net::SocketAddr,
                _: std::net::SocketAddr,
            ) -> Result<(std::net::SocketAddr, Vec<u8>, core_ebpf_tc::shared_network::FlowHandle), core_ebpf_tc::TcError>
            {
                Err(core_ebpf_tc::TcError::kernel("unused"))
            }
            fn release_flow(&self, _: &core_ebpf_tc::shared_network::FlowHandle) {}
            fn token_reservation_failures(&self) -> Result<u64, core_ebpf_tc::TcError> {
                Ok(4)
            }
            fn shared_stat(&self, index: u32) -> Result<u64, core_ebpf_tc::TcError> {
                Ok(u64::from(index) * 10)
            }
        }
        let flows: Arc<dyn core_ebpf_tc::shared_backend_ops::SharedFlowBackend> = Arc::new(Flows);
        let reads = read_counters(None, Some(&flows), None);
        let shared = reads.shared_rewrite.clone().unwrap();
        assert_eq!(shared.owner, crate::diagnostics_counters::owner_of(&flows));
        assert_eq!(shared.value.token_reservation_failures, Some(4));
        assert!(reads.fakeip_icmp.is_none(), "no responder: ICMPEchoReplyEnabled is false");
        let d = build_snapshot(
            &spec(DataPlaneKind::Disabled, DataPlaneKind::PacketRewrite),
            "",
            RuntimeView { counters: reads, ..Default::default() },
        );
        assert_eq!(d.counters.token_reservation_failures, 4);
        assert_eq!(d.counters.rewrite_failures, u64::from(core_ebpf_tc::shared_flow_sweep::STAT_REWRITE_FAILURE) * 10);
        assert_eq!(
            d.counters.shared_egress_fragment_passes,
            u64::from(core_ebpf_tc::shared_flow_sweep::STAT_EGRESS_FRAGMENT_PASS) * 10
        );
        assert_eq!(d.counter_samples.len(), 1);
        assert_eq!(d.counter_samples[0].source, "shared_rewrite");
        assert!(d.counter_samples[0].available, "all four shared_stats read");
    }

    /// K5 (review §153) — counters.go:22-23, :49; interface_reconcile.go:147;
    /// diagnostics_snapshot.go:378: the failed shared reconcile passes the interface loop counted
    /// are the snapshot's `shared_reconcile_failures`; no listener reads 0.
    #[test]
    fn k5_shared_reconcile_failures_are_counted_in_the_snapshot() {
        use std::sync::atomic::Ordering;
        let d =
            build_snapshot(&spec(DataPlaneKind::Disabled, DataPlaneKind::PacketRewrite), "", RuntimeView::default());
        assert_eq!(d.counters.shared_reconcile_failures, 0);
        let interfaces: SharedInterfaces = Arc::new(Mutex::new(crate::interfaces::Interfaces {
            state: core_ebpf_tc::interfaces::TcInterfaceState::new(false, Vec::new(), false, true),
            tc: None,
            shared: None,
            maintenance: None,
            tc_backend: Default::default(),
            shared_reconcile_failures: Default::default(),
            udp_resets: Default::default(),
            cgroup: None,
            cgroup_recovery: Default::default(),
            fakeip_icmp_route: Default::default(),
        }));
        interfaces.lock().unwrap().shared_reconcile_failures.fetch_add(2, Ordering::Relaxed);
        let r = ListenerRuntime {
            interfaces: Some(interfaces),
            workers: Arc::new(Mutex::new(InboundWorkers::default())),
            fake6: None,
            local_socket_assign: false,
            shared_socket_assign: false,
            udp: TcUdpStats::default(),
            self_bypass: None,
            sweep: None,
            cgroup_overflow: Arc::default(),
            cgroup_stats: None,
            shared_udp: Default::default(),
            cgroup: None,
            process_tracker: None,
            warnings: Default::default(),
            receive: Default::default(),
        };
        let view = r.view();
        assert_eq!(view.shared_reconcile_failures, 2);
        let d = build_snapshot(&spec(DataPlaneKind::Disabled, DataPlaneKind::PacketRewrite), "", view);
        assert_eq!(d.counters.shared_reconcile_failures, 2);
    }

    /// N3 — udp_nat.go:505-507, adapter/ebpf.go:329-334: no NAT reads zero, and the cgroup-only
    /// admission failures (no cgroup backend in this build) are left out of the JSON.
    #[test]
    fn n3_no_nat_is_zero_and_cgroup_admissions_are_omitted() {
        let d = build_snapshot(&spec(DataPlaneKind::SocketAssign, DataPlaneKind::Disabled), "", RuntimeView::default());
        assert_eq!(d.udp.nat, Default::default());
        let json = serde_json::to_value(&d).unwrap();
        let nat = json["udp"]["nat"].as_object().unwrap();
        assert_eq!(nat["created_sessions"], 0);
        for omitted in [
            "redirect_admission_failures",
            "udp_token_admission_failures",
            "udp_token_reverse_failures",
            "udp_peer_admission_failures",
            "tcp_peer_admission_failures",
            "udp_recovery_admission_failures",
        ] {
            assert!(!nat.contains_key(omitted), "{omitted}");
        }
    }

    fn self_bypass(reclaim_last_at: i64) -> SelfBypassDiagnostics {
        let attempt = FallbackAttempt {
            candidate: "cgroup_storage".into(),
            stage: "attach".into(),
            reason: "unsupported".into(),
            detail: "EINVAL".into(),
        };
        let mut selections = core_ebpf_selfbypass::selection::BackendSelections::new();
        selections.insert(
            "decision".into(),
            core_ebpf_selfbypass::selection::BackendSelection {
                requested: "userspace_control".into(),
                probed: "unknown".into(),
                verified: true,
                selected: "cookie_hash".into(),
                stage: "map_ready".into(),
                fallback_reason: "r".into(),
                fallback_attempts: vec![attempt.clone()],
            },
        );
        SelfBypassDiagnostics {
            selections,
            mode: "cgroup".into(),
            decision_backend: "d".into(),
            producer_backend: "p".into(),
            visibility_backend: "v".into(),
            cleanup_backend: "c".into(),
            reclaim_backend: "r".into(),
            attachment_backend: "a".into(),
            fallback_reason: "f".into(),
            reclaim_attempts: 1,
            reclaimed_sockets: 2,
            reclaim_failures: 3,
            reclaim_last_at,
            storage_write_failures: 4,
            cookie_fallbacks: 5,
            fallback_attempts: vec![attempt],
        }
    }

    /// N6, N7 — diagnostics_snapshot.go:69-99: the self-bypass block from the registry's
    /// diagnostics, `StorageWriteFails` as `storage_failures`, `reclaim_last_at` only when set.
    #[test]
    fn n6_n7_self_bypass_block() {
        let view = RuntimeView { self_bypass: Some(self_bypass(1_700_000_000_123_000_000)), ..Default::default() };
        let d = build_snapshot(&spec(DataPlaneKind::SocketAssign, DataPlaneKind::Disabled), "", view);
        let b = &d.self_bypass;
        assert_eq!(
            [&b.decision, &b.producer, &b.visibility, &b.cleanup, &b.reclaim, &b.attachment, &b.fallback_reason]
                .map(|s| s.as_str()),
            ["d", "p", "v", "c", "r", "a", "f"]
        );
        assert_eq!(
            (b.reclaim_attempts, b.reclaimed_sockets, b.reclaim_failures, b.storage_failures, b.cookie_fallbacks),
            (1, 2, 3, 4, 5)
        );
        let attempts = b.fallback_attempts.as_ref().expect("registry present: made slice (:82)");
        assert_eq!(attempts.len(), 1);
        assert_eq!((attempts[0].candidate.as_str(), attempts[0].detail.as_str()), ("cgroup_storage", "EINVAL"));
        assert_eq!(b.reclaim_last_at, Some(Timestamp("2023-11-14T22:13:20.123Z".into())));
        let none = self_bypass_diagnostics(&self_bypass(0));
        assert_eq!(none.reclaim_last_at, None);
        // the local path disabled: no self-bypass block, no `self.` selections (:69-72)
        let view = RuntimeView { self_bypass: Some(self_bypass(0)), ..Default::default() };
        let d = build_snapshot(&spec(DataPlaneKind::Disabled, DataPlaneKind::PacketRewrite), "", view);
        assert_eq!(d.self_bypass, EbpfSelfBypassDiagnostics::default());
        assert!(d.selections.is_empty());
        // no registry: nothing either
        let d = build_snapshot(&spec(DataPlaneKind::SocketAssign, DataPlaneKind::Disabled), "", RuntimeView::default());
        assert_eq!(d.self_bypass, EbpfSelfBypassDiagnostics::default());
    }

    /// D1 (verify r19) — diagnostics_snapshot.go:70-72 / :82 + diagnostics_model.go:94-100 +
    /// adapter/ebpf.go:139: no registry or the local path disabled marshals
    /// `"fallback_attempts": null` (nil slice); a registry with no attempts marshals `[]` (made).
    #[test]
    fn d1_self_bypass_fallback_attempts_null_vs_empty() {
        let attempts =
            |d: &EbpfRuntimeDiagnostics| serde_json::to_value(&d.self_bypass).unwrap()["fallback_attempts"].clone();
        let d = build_snapshot(&spec(DataPlaneKind::SocketAssign, DataPlaneKind::Disabled), "", RuntimeView::default());
        assert_eq!(attempts(&d), serde_json::Value::Null);
        let view = RuntimeView { self_bypass: Some(self_bypass(0)), ..Default::default() };
        let d = build_snapshot(&spec(DataPlaneKind::Disabled, DataPlaneKind::PacketRewrite), "", view);
        assert_eq!(attempts(&d), serde_json::Value::Null);
        let mut empty = self_bypass(0);
        empty.fallback_attempts.clear();
        let view = RuntimeView { self_bypass: Some(empty), ..Default::default() };
        let d = build_snapshot(&spec(DataPlaneKind::SocketAssign, DataPlaneKind::Disabled), "", view);
        assert_eq!(attempts(&d), serde_json::json!([]));
    }

    /// N8 — diagnostics_snapshot.go:74, :472-484: the registry's selections under `self.`.
    #[test]
    fn n8_self_bypass_selections_are_prefixed() {
        let view = RuntimeView { self_bypass: Some(self_bypass(0)), ..Default::default() };
        let d = build_snapshot(&spec(DataPlaneKind::Cgroup, DataPlaneKind::Disabled), "", view);
        assert_eq!(d.selections.keys().collect::<Vec<_>>(), ["self.decision"]);
        let s = &d.selections["self.decision"];
        assert_eq!(
            (s.requested.as_str(), s.probed.as_str(), s.verified, s.selected.as_str(), s.stage.as_str()),
            ("userspace_control", "unknown", true, "cookie_hash", "map_ready")
        );
        assert_eq!((s.fallback_reason.as_str(), s.fallback_attempts.len()), ("r", 1));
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

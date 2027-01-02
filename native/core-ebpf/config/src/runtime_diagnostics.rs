//! Runtime diagnostics of a running `kite-ebpf` listener (`GET /ebpf`, docs/ebpf-config.md §11).
//!
//! Ported from reF1nd/sing-box @ 8fcc403:
//! - `adapter/ebpf.go` (EBPFRuntimeDiagnostics and every nested type, EBPFKernelRuntimeDiagnostics,
//!   EBPFDiagnosticsSchemaVersion)
//! - `protocol/ebpf/diagnostics_state.go` (state names, the 500ms API cache TTL)
//! - `protocol/ebpf/diagnostics_snapshot.go::{deriveCurrentIssue, deriveDiagnosticsState,
//!   attachmentHasRole, attachmentHasInterface, recordCounterSample}`
//! - `protocol/ebpf/diagnostics_api.go::{EBPFDiagnostics, EBPFKernelRuntime}` (request-driven cache,
//!   single-slot kernel-runtime gate with a 5s cache that a cancelled request never poisons)
//! - `daemon/started_service_ebpf.go::GetEBPFDiagnostics` (response assembly)
//!
//! JSON keys are sing-box's snake_case (diagnostics are not configuration, no kebab conversion).
//! Unknown is never shown as zero: values upstream represents with a nil pointer are `Option`
//! (`null`), counters carry their `counter_samples` validity and are only read through
//! [`EbpfRuntimeDiagnostics::available_counters`], and the kernel-runtime types (no JSON tags
//! upstream, so PascalCase there) use snake_case here like the rest of the document.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// adapter/ebpf.go::EBPFDiagnosticsSchemaVersion
pub const EBPF_DIAGNOSTICS_SCHEMA_VERSION: u32 = 40;

/// diagnostics_state.go::ebpfDiagnosticsAPICacheTTL
pub const EBPF_DIAGNOSTICS_API_CACHE_TTL: Duration = Duration::from_millis(500);

/// diagnostics_api.go: the kernel-runtime scan cache.
pub const EBPF_KERNEL_RUNTIME_CACHE_TTL: Duration = Duration::from_secs(5);

/// daemon/started_service_ebpf.go: GetEBPFDiagnostics' request timeout.
pub const EBPF_DIAGNOSTICS_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

/// diagnostics_state.go state names.
pub const STATE_NORMAL: &str = "normal";
pub const STATE_WAITING_FOR_INTERFACE: &str = "waiting_for_interface";
pub const STATE_RECOVERING: &str = "recovering";
pub const STATE_NEEDS_ATTENTION: &str = "needs_attention";

// ---------------------------------------------------------------------------------------------
// Timestamps
// ---------------------------------------------------------------------------------------------

/// A Go `time.Time` as JSON: RFC 3339 with nanoseconds, trailing zeros trimmed (`RFC3339Nano`), UTC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Timestamp(pub String);

impl Default for Timestamp {
    /// Go's zero time.
    fn default() -> Self {
        Timestamp("0001-01-01T00:00:00Z".into())
    }
}

impl Timestamp {
    pub fn now() -> Self {
        Self::from_system_time(SystemTime::now())
    }

    pub fn from_system_time(t: SystemTime) -> Self {
        let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
        Self::from_unix(d.as_secs() as i64, d.subsec_nanos())
    }

    pub fn from_unix(secs: i64, nanos: u32) -> Self {
        let days = secs.div_euclid(86_400);
        let rem = secs.rem_euclid(86_400);
        let (y, m, d) = civil_from_days(days);
        let mut s = format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}", rem / 3600, (rem % 3600) / 60, rem % 60);
        if nanos != 0 {
            let frac = format!("{nanos:09}");
            s.push('.');
            s.push_str(frac.trim_end_matches('0'));
        }
        s.push('Z');
        Timestamp(s)
    }

    /// Milliseconds since the epoch (the daemon's protobuf `observedAt`), None if unparseable.
    pub fn unix_millis(&self) -> Option<i64> {
        let s = self.0.strip_suffix('Z')?;
        let (date, time) = s.split_once('T')?;
        let mut dp = date.split('-').map(|p| p.parse::<i64>());
        let (y, m, d) = (dp.next()?.ok()?, dp.next()?.ok()?, dp.next()?.ok()?);
        let (hms, frac) = time.split_once('.').unwrap_or((time, ""));
        let mut tp = hms.split(':').map(|p| p.parse::<i64>());
        let (hh, mm, ss) = (tp.next()?.ok()?, tp.next()?.ok()?, tp.next()?.ok()?);
        let ms = format!("{frac:0<3}")[..3].parse::<i64>().ok()?;
        let days = days_from_civil(y, m as u32, d as u32);
        Some(((days * 86_400 + hh * 3600 + mm * 60 + ss) * 1000) + ms)
    }
}

/// Howard Hinnant's civil_from_days.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

// ---------------------------------------------------------------------------------------------
// adapter/ebpf.go
// ---------------------------------------------------------------------------------------------

/// adapter/ebpf.go::EBPFSelfBypassFallbackAttempt
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfSelfBypassFallbackAttempt {
    pub candidate: String,
    pub stage: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// adapter/ebpf.go::EBPFBackendSelection
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfBackendSelection {
    pub requested: String,
    pub probed: String,
    pub verified: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub selected: String,
    pub stage: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fallback_reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_attempts: Vec<EbpfSelfBypassFallbackAttempt>,
}

/// adapter/ebpf.go::EBPFCounterSample — a failed read is an unavailable observation, not zero.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfCounterSample {
    pub instance_id: String,
    pub source: String,
    pub available: bool,
    pub observed_at: Timestamp,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

/// adapter/ebpf.go::EBPFAttachmentDiagnostics
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfAttachmentDiagnostics {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub selections: BTreeMap<String, EbpfBackendSelection>,
    pub interface_name: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub interface_index: i64,
    pub role: String,
    pub framing: String,
    pub mechanism: String,
    pub icmp_echo_reply: bool,
    pub slot: i64,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}
fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// adapter/ebpf.go::EBPFBypassRuleSetBackendState
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfBypassRuleSetBackendState {
    pub version: u64,
    pub known: bool,
}

/// adapter/ebpf.go::EBPFBypassRuleSetDiagnostics
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfBypassRuleSetDiagnostics {
    pub consistent: bool,
    pub pending: bool,
    pub policy_version: u64,
    pub expected_policy_version: u64,
    pub retry_count: u64,
    pub backend_state: BTreeMap<String, EbpfBypassRuleSetBackendState>,
}

/// adapter/ebpf.go::EBPFPathDiagnostics
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfPathDiagnostics {
    pub enabled: bool,
    pub data_plane: String,
    pub cgroup_attach_mode: String,
    pub bypass_rule_set: EbpfBypassRuleSetDiagnostics,
}

/// adapter/ebpf.go::EBPFSelfBypassDiagnostics
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfSelfBypassDiagnostics {
    pub decision: String,
    pub producer: String,
    pub visibility: String,
    pub cleanup: String,
    pub reclaim: String,
    pub attachment: String,
    pub fallback_reason: String,
    pub reclaim_attempts: u64,
    pub reclaimed_sockets: u64,
    pub reclaim_failures: u64,
    pub reclaim_last_at: Option<Timestamp>,
    pub storage_failures: u64,
    pub cookie_fallbacks: u64,
    /// `null` vs `[]` is kept apart on purpose (verify r19 D1). Upstream
    /// `protocol/ebpf/diagnostics_model.go:94-100` makes `EBPFDiagnostics` the zero-valued
    /// `adapter.EBPFRuntimeDiagnostics`, so with no self-bypass registry or the local path
    /// disabled (`diagnostics_snapshot.go:70-72` skipped) the slice stays nil and
    /// `adapter/ebpf.go:139` (`json:"fallback_attempts"`, no omitempty) marshals `null`; with a
    /// registry `diagnostics_snapshot.go:82` always `make`s it, so an empty list marshals `[]`.
    /// `None` is the nil slice, `Some(vec![])` the made one.
    pub fallback_attempts: Option<Vec<EbpfSelfBypassFallbackAttempt>>,
}

/// adapter/ebpf.go::EBPFUDPReceiveDiagnostics
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfUdpReceiveDiagnostics {
    pub listener: String,
    pub gro_enabled: bool,
    pub batch_size: i64,
    pub read_buffer: i64,
    pub kernel_drops: u64,
    pub read_batches: u64,
    pub full_batches: u64,
    pub max_batch: u64,
    pub partial_batches: u64,
    pub received_messages: u64,
    pub datagrams: u64,
    pub gro_packets: u64,
    pub gro_segments: u64,
    pub truncated: u64,
}

/// adapter/ebpf.go::EBPFUDPNATDiagnostics
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfUdpNatDiagnostics {
    pub active_sessions: i64,
    pub created_sessions: u64,
    pub capacity_evictions: u64,
    pub queue_drops: u64,
    pub queue_depth: i64,
    pub queue_capacity: i64,
    pub queue_bytes: i64,
    pub queue_byte_capacity: i64,
    pub write_calls: u64,
    pub write_batches: u64,
    pub write_packets: u64,
    pub send_busy_drops: u64,
    pub send_too_large_drops: u64,
    pub reply_rejected_drops: u64,
    pub socket_release_events: u64,
    pub socket_release_matched: u64,
    pub pending_release_capacity_rejected: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub redirect_admission_failures: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub udp_token_admission_failures: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub udp_token_reverse_failures: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub udp_peer_admission_failures: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub tcp_peer_admission_failures: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub udp_recovery_admission_failures: u64,
}

impl EbpfUdpNatDiagnostics {
    /// diagnostics_state.go::addUDPNATDiagnostics
    pub fn add(&mut self, o: &EbpfUdpNatDiagnostics) {
        self.active_sessions += o.active_sessions;
        self.created_sessions += o.created_sessions;
        self.capacity_evictions += o.capacity_evictions;
        self.queue_drops += o.queue_drops;
        self.queue_depth += o.queue_depth;
        self.queue_capacity += o.queue_capacity;
        self.queue_bytes += o.queue_bytes;
        self.queue_byte_capacity += o.queue_byte_capacity;
        self.write_calls += o.write_calls;
        self.write_batches += o.write_batches;
        self.write_packets += o.write_packets;
        self.send_busy_drops += o.send_busy_drops;
        self.send_too_large_drops += o.send_too_large_drops;
        self.reply_rejected_drops += o.reply_rejected_drops;
        self.socket_release_events += o.socket_release_events;
        self.socket_release_matched += o.socket_release_matched;
        self.pending_release_capacity_rejected += o.pending_release_capacity_rejected;
        self.redirect_admission_failures += o.redirect_admission_failures;
        self.udp_token_admission_failures += o.udp_token_admission_failures;
        self.udp_token_reverse_failures += o.udp_token_reverse_failures;
        self.udp_peer_admission_failures += o.udp_peer_admission_failures;
        self.tcp_peer_admission_failures += o.tcp_peer_admission_failures;
        self.udp_recovery_admission_failures += o.udp_recovery_admission_failures;
    }
}

/// adapter/ebpf.go::EBPFUDPReplySocketDiagnostics
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfUdpReplySocketDiagnostics {
    pub count: i64,
    pub peak: i64,
    pub evicted: i64,
    pub capacity_rejected: i64,
}

/// adapter/ebpf.go::EBPFUDPStatus
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfUdpStatus {
    pub cleanup_mode: String,
    pub userspace_cleanup_mode: String,
    pub storage_mode: String,
    pub time_mode: String,
    pub state: String,
    pub recovery_mode: String,
    pub map_pressure: String,
    pub network_generation: u32,
    pub release_observer: bool,
    pub release_fallback_reason: String,
    pub release_program: String,
    pub session_count: i64,
    pub receive: Vec<EbpfUdpReceiveDiagnostics>,
    pub nat: EbpfUdpNatDiagnostics,
    pub reply_sockets: EbpfUdpReplySocketDiagnostics,
}

/// adapter/ebpf.go::EBPFTCReturnStatus
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfTcReturnStatus {
    pub entries: u64,
    pub sampled_peak: u64,
    pub capacity: u64,
    pub scanned: u64,
    pub removed: u64,
    pub usage_known: bool,
}

impl EbpfTcReturnStatus {
    /// (entries, capacity) only when the usage was actually read.
    pub fn usage(&self) -> Option<(u64, u64)> {
        self.usage_known.then_some((self.entries, self.capacity))
    }
}

/// adapter/ebpf.go::EBPFTCAssignmentStatus
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfTcAssignmentStatus {
    pub sampled_peak: u64,
    pub usage_known: bool,
    pub failure_map: String,
    pub scanned: u64,
    pub removed: u64,
    pub missing: u64,
    pub superseded: u64,
    pub in_flight: u64,
    pub complete: bool,
    pub entries: u64,
    pub capacity: u64,
    pub pressure: bool,
    pub runs: u64,
    pub partial: u64,
    pub failure: String,
    pub last_at: Option<Timestamp>,
    pub partial_at: Option<Timestamp>,
}

impl EbpfTcAssignmentStatus {
    pub fn usage(&self) -> Option<(u64, u64)> {
        self.usage_known.then_some((self.entries, self.capacity))
    }
}

/// adapter/ebpf.go::EBPFTCStatus
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfTcStatus {
    pub backend_mode: String,
    pub listener_lookup_mode: String,
    pub udp_listener_lookup_mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub udp_listener_lookup_fallback: String,
    pub attachment_mode: String,
    pub delivery_interface: String,
    pub network_namespace: String,
    pub delivery_interface_index: i64,
    pub routing_mark: u32,
    pub routing_table: i64,
    pub routing_priority: i64,
    pub routing_slot: i64,
    pub attachment_count: i64,
    pub retired_attachment_count: i64,
    pub retired_delivery_count: i64,
    pub requires_rebuild: bool,
    pub health_status: String,
    pub last_health_check_at: Option<Timestamp>,
    pub last_reconcile_at: Option<Timestamp>,
    pub network_generation: u64,
    pub returns: EbpfTcReturnStatus,
    pub assignment: EbpfTcAssignmentStatus,
}

/// adapter/ebpf.go::EBPFCgroupReclaimDiagnostics
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfCgroupReclaimDiagnostics {
    pub scans: u64,
    pub scanned_entries: u64,
    pub candidate_duplicates: u64,
    pub reclaimed_sockets: u64,
    pub skipped_scans: u64,
    pub last_skip_reason: String,
    pub failures: u64,
    pub pressure: bool,
    pub pressure_activations: u64,
    pub namespace_checks: u64,
    pub socket_dumps: u64,
    pub dump_cookies: u64,
    pub namespace_time_ns: u64,
    pub dump_time_ns: u64,
    pub backend: String,
    pub fallback_reason: String,
    pub reconcile_interval_ns: i64,
    pub destroy_events: u64,
    pub destroy_reclaimed: u64,
    pub destroy_loss_incidents: u64,
    pub destroy_queue_overflows: u64,
    pub destroy_reader_failures: u64,
}

/// adapter/ebpf.go::EBPFRecoveryStatus
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfRecoveryStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_reclaim: Option<EbpfCgroupReclaimDiagnostics>,
    pub cgroup_ringbuf_drops_known: bool,
    pub cgroup_deadline_overflows: u64,
    pub cgroup_reader_failures: u64,
    pub cgroup_sweeps: u64,
    pub cgroup_partial_sweeps: u64,
    pub cgroup_sweep_failures: u64,
    pub cgroup_ringbuf_drops: u64,
    pub cgroup_queue_overflows: u64,
    pub cgroup_queue_overflow_at: Option<Timestamp>,
    pub last_error: String,
    pub current_issue: String,
    pub last_error_at: Option<Timestamp>,
    pub last_recovery_at: Option<Timestamp>,
    pub pending: bool,
    pub unrecoverable: bool,
    pub next_retry_at: Option<Timestamp>,
}

impl EbpfRecoveryStatus {
    /// Ring-buffer drops only when the kernel counter was readable.
    pub fn cgroup_ringbuf_drops(&self) -> Option<u64> {
        self.cgroup_ringbuf_drops_known.then_some(self.cgroup_ringbuf_drops)
    }
}

/// adapter/ebpf.go::EBPFPolicyEpochDiagnostics
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfPolicyEpochDiagnostics {
    pub local_confirmed: u64,
    pub local_expected: u64,
    pub shared_confirmed: u64,
    pub shared_expected: u64,
    pub converged: bool,
}

/// adapter/ebpf.go::EBPFPolicyStatus
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfPolicyStatus {
    pub epoch: EbpfPolicyEpochDiagnostics,
}

/// adapter/ebpf.go::EBPFCounters
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfCounters {
    pub assignment_lookup_failures: u64,
    pub assignment_lookup_missing: u64,
    pub assignment_lookup_stale: u64,
    pub tc_socket_lookup_failures: u64,
    pub tc_sk_assign_failures: u64,
    pub tc_assignment_update_failures: u64,
    pub tc_return_update_failures: u64,
    pub tc_return_conflicts: u64,
    pub tc_return_lookup_failures: u64,
    pub tc_return_flow_missing: u64,
    pub tc_return_generation_mismatch: u64,
    pub tc_return_fragment_missing: u64,
    pub tc_return_fragment_expired: u64,
    pub process_owner_update_failures: u64,
    pub process_metadata_update_failures: u64,
    pub tc_local_fragment_passes: u64,
    pub tc_shared_fragment_passes: u64,
    pub token_reservation_failures: u64,
    pub rewrite_failures: u64,
    pub shared_ingress_fragment_passes: u64,
    pub shared_egress_fragment_passes: u64,
    pub shared_reconcile_failures: u64,
    pub recovery_attempts: u64,
    pub recovery_successes: u64,
    pub recovery_failures: u64,
    pub fakeip_icmp_replies: u64,
    pub fakeip_icmp_pass_through: u64,
    pub fakeip_icmp_rewrite_failure_drops: u64,
}

/// adapter/ebpf.go::EBPFRuntimeDiagnostics (field order is upstream's, so the JSON order matches).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfRuntimeDiagnostics {
    pub selections: BTreeMap<String, EbpfBackendSelection>,
    pub instance_id: String,
    pub counter_samples: Vec<EbpfCounterSample>,
    pub schema_version: u32,
    pub observed_at: Timestamp,
    pub tag: String,
    pub state: String,
    pub fakeip_icmp_reply: bool,
    pub waiting_roles: Vec<String>,
    pub waiting_interfaces: Vec<String>,
    pub attachments: Vec<EbpfAttachmentDiagnostics>,
    pub counters: EbpfCounters,
    pub local: EbpfPathDiagnostics,
    pub shared: EbpfPathDiagnostics,
    pub self_bypass: EbpfSelfBypassDiagnostics,
    pub tc: EbpfTcStatus,
    pub udp: EbpfUdpStatus,
    pub recovery: EbpfRecoveryStatus,
    pub policy: EbpfPolicyStatus,
}

impl EbpfRuntimeDiagnostics {
    /// The counters, only when every counter source of this snapshot was read; None means unknown
    /// (never "zero activity").
    pub fn available_counters(&self) -> Option<&EbpfCounters> {
        self.counter_samples.iter().all(|s| s.available).then_some(&self.counters)
    }

    /// Validity of one counter source: None when the snapshot has no sample for it.
    pub fn counter_source_available(&self, source: &str) -> Option<bool> {
        self.counter_samples.iter().find(|s| s.source == source).map(|s| s.available)
    }
}

/// adapter/ebpf.go::EBPFProgramDiagnostics
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfProgramDiagnostics {
    pub id: u32,
    pub name: String,
    #[serde(rename = "type")]
    pub type_: String,
    pub map_count: i64,
    pub map_ids: Vec<u32>,
}

/// adapter/ebpf.go::EBPFMapSemantics
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfMapSemantics {
    pub purpose: String,
    pub lifecycle: String,
    pub observable: bool,
    pub observation: String,
    pub warning_percent: u32,
    pub critical_percent: u32,
}

/// adapter/ebpf.go::EBPFMapEntryCount
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfMapEntryCount {
    pub kind: String,
    pub entries: u32,
}

/// adapter/ebpf.go::EBPFMapDiagnostics
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfMapDiagnostics {
    pub metadata: EbpfMapSemantics,
    pub id: u32,
    pub name: String,
    pub category: String,
    #[serde(rename = "type")]
    pub type_: String,
    pub max_entries: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub flags: u32,
    /// Meaningful only when `supported` (map occupancy could be counted, Q5).
    pub entries: u32,
    pub supported: bool,
    pub error: String,
    pub pressure: String,
    pub occupancy_mode: String,
    pub eviction_mode: String,
    pub admission_critical: bool,
    pub allocation_mode: String,
    pub occupancy_reason: String,
    pub observation_fallback: String,
    pub entry_breakdown: Vec<EbpfMapEntryCount>,
}

/// adapter/ebpf.go::EBPFMapOccupancyDiagnostics
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfMapOccupancyDiagnostics {
    pub status: String,
    pub maps: Vec<EbpfMapDiagnostics>,
    pub error: String,
}

/// adapter/ebpf.go::EBPFKernelRuntimeDiagnostics
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfKernelRuntimeDiagnostics {
    pub observed_at: Timestamp,
    pub programs: Vec<EbpfProgramDiagnostics>,
    pub programs_error: String,
    pub map_occupancy: EbpfMapOccupancyDiagnostics,
}

impl EbpfKernelRuntimeDiagnostics {
    /// diagnostics_api.go: what a cancelled or timed-out request answers.
    pub fn unknown(observed_at: Timestamp, error: impl Into<String>) -> Self {
        EbpfKernelRuntimeDiagnostics {
            observed_at,
            map_occupancy: EbpfMapOccupancyDiagnostics {
                status: "unknown".into(),
                error: error.into(),
                ..Default::default()
            },
            ..Default::default()
        }
    }
}

// ---------------------------------------------------------------------------------------------
// diagnostics_snapshot.go
// ---------------------------------------------------------------------------------------------

/// diagnostics_snapshot.go::attachmentHasRole
pub fn attachment_has_role(attachments: &[EbpfAttachmentDiagnostics], role: &str) -> bool {
    attachments.iter().any(|a| a.role == role || a.role == "local+shared")
}

/// diagnostics_snapshot.go::attachmentHasInterface
pub fn attachment_has_interface(attachments: &[EbpfAttachmentDiagnostics], interface_name: &str, role: &str) -> bool {
    attachments.iter().any(|a| a.interface_name == interface_name && (a.role == role || a.role == "local+shared"))
}

/// diagnostics_snapshot.go::deriveDiagnosticsState
pub fn derive_diagnostics_state(d: &EbpfRuntimeDiagnostics) -> &'static str {
    // Ahead of waiting_for_interface: an operator has to act regardless of lingering attachments.
    if d.recovery.unrecoverable || !d.local.bypass_rule_set.consistent || !d.shared.bypass_rule_set.consistent {
        return STATE_NEEDS_ATTENTION;
    }
    if d.local.enabled && d.local.data_plane == "cgroup" && d.local.cgroup_attach_mode.is_empty() {
        return STATE_NEEDS_ATTENTION;
    }
    if d.local.enabled && d.local.data_plane != "cgroup" && !attachment_has_role(&d.attachments, "local") {
        return STATE_WAITING_FOR_INTERFACE;
    }
    if d.shared.enabled && !attachment_has_role(&d.attachments, "shared") {
        return STATE_WAITING_FOR_INTERFACE;
    }
    if d.recovery.pending || d.local.bypass_rule_set.pending || d.shared.bypass_rule_set.pending {
        return STATE_RECOVERING;
    }
    STATE_NORMAL
}

/// diagnostics_snapshot.go::deriveCurrentIssue (evaluated after `state` is set).
pub fn derive_current_issue(d: &EbpfRuntimeDiagnostics) -> &'static str {
    if d.recovery.unrecoverable {
        "backend_rebuild_required"
    } else if !d.local.bypass_rule_set.consistent || !d.shared.bypass_rule_set.consistent {
        "policy_inconsistent"
    } else if d.state == STATE_NEEDS_ATTENTION {
        "data_plane_unavailable"
    } else if d.tc.requires_rebuild || d.tc.health_status == "degraded" {
        "tc_attachment_degraded"
    } else if d.recovery.pending {
        "recovery_pending"
    } else if d.local.bypass_rule_set.pending || d.shared.bypass_rule_set.pending || !d.policy.epoch.converged {
        "policy_pending"
    } else if d.udp.state == "recovery_degraded" {
        "udp_recovery_degraded"
    } else if !d.tc.assignment.failure.is_empty() {
        "tc_maintenance_failed"
    } else if d.tc.assignment.pressure || d.udp.state == "map_pressure" {
        "map_pressure"
    } else {
        ""
    }
}

/// Fill `state` then `recovery.current_issue`, in upstream order (diagnosticsLocked's tail).
pub fn finish_diagnostics(d: &mut EbpfRuntimeDiagnostics) {
    d.schema_version = EBPF_DIAGNOSTICS_SCHEMA_VERSION;
    d.state = derive_diagnostics_state(d).to_string();
    d.recovery.current_issue = derive_current_issue(d).to_string();
}

/// One part of a [`SampleOwner`]'s identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OwnerKey {
    /// No owner in this slot of a pair.
    Absent,
    /// An opaque id (a source without an allocation of its own, such as a test double).
    Id(u64),
    /// The address of an `Arc` allocation that the owner keeps from being freed.
    Allocation(usize),
}

/// S2 (review §198): the identity of a counter source's owner for [`CounterSampleRecorder`] —
/// Go's `counterSourceIdentity.owner` (diagnostics_snapshot.go:486-489, "comparable runtime-owner
/// pointers, or a tuple of those pointers"), compared with `!=` at :497.
///
/// Go's map holds the owner, so the collector never frees it and its address is never handed to
/// a later backend while it is recorded. An address alone gives no such guarantee in Rust: once
/// the last `Arc` of a replaced backend is dropped, the allocator may place the next backend at
/// the same address and the recorder would keep the old instance id although the counters
/// restarted from 0. So [`SampleOwner::of`] keeps a `Weak` of the allocation: the backend itself
/// is still dropped (and closed) as usual, but its allocation is not freed, so no other `Arc` can
/// take its address while this identity is held.
///
/// The `Weak` is kept type-erased in an `Arc<dyn Any>`: the owners include unsized backends
/// (`Arc<dyn SharedFlowBackend>`, the cgroup stat reader's `Arc<dyn Fn ..>`), whose `Weak<T>`
/// cannot be coerced to `Weak<dyn Any>`, so it needs one box; an `Arc` box keeps `Clone` (every
/// snapshot clones owners into the recorder and into pairs) a reference-count increment. A clone
/// or a pair shares the same `Weak`, so it keeps the allocation on its own once the owner it was
/// made from is dropped.
#[derive(Clone, Default)]
pub struct SampleOwner {
    keys: Vec<OwnerKey>,
    _keep: Vec<Arc<dyn std::any::Any + Send + Sync>>,
}

impl SampleOwner {
    /// The owner identified by `arc`'s allocation (Go's pointer).
    pub fn of<T: ?Sized + Send + Sync + 'static>(arc: &Arc<T>) -> Self {
        let weak = Arc::downgrade(arc);
        let address = std::sync::Weak::as_ptr(&weak) as *const () as usize;
        SampleOwner { keys: vec![OwnerKey::Allocation(address)], _keep: vec![Arc::new(weak)] }
    }

    /// An owner identified by an opaque id (sources without an allocation, test doubles).
    pub fn id(id: u64) -> Self {
        SampleOwner { keys: vec![OwnerKey::Id(id)], _keep: Vec::new() }
    }

    /// Go's tuple of owners (`fakeip_icmp`, diagnostics_snapshot.go:412-417): equal only when
    /// both slots are, `None` being its own value.
    pub fn pair(first: Option<&SampleOwner>, second: Option<&SampleOwner>) -> Self {
        let mut owner = SampleOwner::default();
        for part in [first, second] {
            match part {
                Some(p) => {
                    owner.keys.extend_from_slice(&p.keys);
                    owner._keep.extend(p._keep.iter().cloned());
                }
                None => owner.keys.push(OwnerKey::Absent),
            }
        }
        owner
    }
}

impl From<u64> for SampleOwner {
    fn from(id: u64) -> Self {
        SampleOwner::id(id)
    }
}

impl PartialEq for SampleOwner {
    fn eq(&self, other: &Self) -> bool {
        self.keys == other.keys
    }
}

impl Eq for SampleOwner {}

impl std::fmt::Debug for SampleOwner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SampleOwner").field(&self.keys).finish()
    }
}

/// diagnostics_snapshot.go::recordCounterSample (:491-507) — counter sources keep a random
/// instance id per owner, so a replaced source (after interface reconciliation reset its maps) is
/// told apart. The recorded [`SampleOwner`] keeps its allocation, so a replaced backend is never
/// mistaken for the one recorded (S2).
#[derive(Debug, Default)]
pub struct CounterSampleRecorder {
    sources: BTreeMap<String, (SampleOwner, String)>,
}

impl CounterSampleRecorder {
    /// `owner` is the source's identity ([`SampleOwner::of`] the backend).
    pub fn record(
        &mut self,
        d: &mut EbpfRuntimeDiagnostics,
        source: &str,
        owner: &SampleOwner,
        err: Option<&str>,
        new_instance_id: impl FnOnce() -> String,
    ) {
        let entry = self.sources.entry(source.to_string()).or_insert_with(|| (owner.clone(), String::new()));
        if entry.0 != *owner || entry.1.is_empty() {
            *entry = (owner.clone(), new_instance_id());
        }
        d.counter_samples.push(EbpfCounterSample {
            instance_id: entry.1.clone(),
            source: source.to_string(),
            available: err.is_none(),
            observed_at: Timestamp::now(),
            error: err.unwrap_or_default().to_string(),
        });
    }
}

// ---------------------------------------------------------------------------------------------
// diagnostics_api.go
// ---------------------------------------------------------------------------------------------

/// diagnostics_api.go::EBPFDiagnostics — the request-driven 500ms cache. The returned value is an
/// independent copy (diagnosticsForAPI's clones are Rust's `Clone`).
///
/// r13 ③ decision: the cache lock is held only to read and to store, never across `compute`,
/// and a poisoned lock is taken over (`into_inner`). Reference: sing-box e04d310
/// diagnostics_api.go:17-28 holds `diagnosticsAPIAccess` with `defer Unlock()` across
/// `i.Diagnostics()`; a Go mutex is not poisoned by a panic and net/http recovers the handler's
/// panic, so a panicking snapshot fails that one request. NetProxy dfa0788 has no snapshot cache
/// (no counterpart); its API releases what a request holds with `defer` (httpapi/server.go:343
/// `defer group.Done()`, :352-353 `defer func() { <-s.writeSlots }()`). Reason: with `lock().unwrap()`
/// across `compute`, one panic in the snapshot poisoned the mutex and every later GET /ebpf
/// panicked on `unwrap`. Outside the lock, two requests in the same stale window may both compute
/// (upstream computes once); the later store only replaces an older value, so a slow compute never
/// overwrites a fresher one.
#[derive(Debug, Default)]
pub struct DiagnosticsApiCache {
    cached: Mutex<Option<(Instant, EbpfRuntimeDiagnostics)>>,
}

impl DiagnosticsApiCache {
    pub fn get(&self, now: Instant, compute: impl FnOnce() -> EbpfRuntimeDiagnostics) -> EbpfRuntimeDiagnostics {
        if let Some((at, value)) = lock_or_recover(&self.cached).as_ref() {
            if now.saturating_duration_since(*at) < EBPF_DIAGNOSTICS_API_CACHE_TTL {
                return value.clone();
            }
        }
        let value = compute();
        let mut cached = lock_or_recover(&self.cached);
        if cached.as_ref().is_none_or(|(at, _)| *at <= now) {
            *cached = Some((now, value.clone()));
        }
        value
    }
}

/// r13 ③: a mutex a panic poisoned is taken over: every value guarded here is replaced whole, so
/// there is no half-written state to protect (Go's `sync.Mutex` has no poisoning).
fn lock_or_recover<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A request context: cancelled with a reason (Go `ctx.Err()` text), waking waiters.
#[derive(Debug, Clone, Default)]
pub struct CancelToken(Arc<(Mutex<Option<String>>, Condvar)>);

impl CancelToken {
    pub fn cancel(&self, reason: impl Into<String>) {
        let (m, c) = &*self.0;
        let mut r = lock_or_recover(m);
        if r.is_none() {
            *r = Some(reason.into());
        }
        c.notify_all();
    }
    pub fn err(&self) -> Option<String> {
        lock_or_recover(&self.0 .0).clone()
    }
}

/// Go's `context.Canceled` text.
pub const CONTEXT_CANCELED: &str = "context canceled";
/// Go's `context.DeadlineExceeded` text.
pub const CONTEXT_DEADLINE_EXCEEDED: &str = "context deadline exceeded";

/// diagnostics_api.go::EBPFKernelRuntime — one scan at a time (a single-slot gate), 5s cache, and
/// a request cancelled while waiting or scanning answers `status=unknown` without touching the
/// cache other callers read.
#[derive(Debug, Default)]
pub struct KernelRuntimeGate {
    busy: Mutex<bool>,
    freed: Condvar,
    cached: Mutex<Option<(Instant, EbpfKernelRuntimeDiagnostics)>>,
}

impl KernelRuntimeGate {
    pub fn get(
        &self,
        ctx: &CancelToken,
        inspect: impl FnOnce(&CancelToken) -> EbpfKernelRuntimeDiagnostics,
    ) -> EbpfKernelRuntimeDiagnostics {
        // select { gate <- struct{}{} | <-ctx.Done() }
        let _slot = {
            let mut busy = lock_or_recover(&self.busy);
            while *busy {
                if let Some(e) = ctx.err() {
                    return EbpfKernelRuntimeDiagnostics::unknown(Timestamp::now(), e);
                }
                busy = self.freed.wait_timeout(busy, Duration::from_millis(5)).unwrap_or_else(|e| e.into_inner()).0;
            }
            if let Some(e) = ctx.err() {
                return EbpfKernelRuntimeDiagnostics::unknown(Timestamp::now(), e);
            }
            *busy = true;
            GateSlot(self)
        };
        self.scan(ctx, inspect)
    }

    fn scan(
        &self,
        ctx: &CancelToken,
        inspect: impl FnOnce(&CancelToken) -> EbpfKernelRuntimeDiagnostics,
    ) -> EbpfKernelRuntimeDiagnostics {
        let now = Instant::now();
        if let Some((at, value)) = lock_or_recover(&self.cached).as_ref() {
            if now.saturating_duration_since(*at) < EBPF_KERNEL_RUNTIME_CACHE_TTL {
                return value.clone();
            }
        }
        let diagnostics = inspect(ctx);
        // A caller cancelling a scan must not poison the cache for other callers.
        if ctx.err().is_none() {
            *lock_or_recover(&self.cached) = Some((Instant::now(), diagnostics.clone()));
        }
        diagnostics
    }
}

/// r13 ③: the gate's slot, freed when the scan returns or unwinds (Go's
/// `defer func() { <-i.kernelRuntimeAPIGate }()`, diagnostics_api.go:66-67). Before, a panicking
/// `inspect` left `busy` true and every later deep request waited until its own context ended and
/// answered `status=unknown`.
struct GateSlot<'a>(&'a KernelRuntimeGate);

impl Drop for GateSlot<'_> {
    fn drop(&mut self) {
        *lock_or_recover(&self.0.busy) = false;
        self.0.freed.notify_one();
    }
}

/// adapter/ebpf.go::EBPFDiagnosticsProvider, as the listener implements it.
pub trait EbpfDiagnosticsProvider: Send + Sync {
    fn ebpf_diagnostics(&self) -> EbpfRuntimeDiagnostics;
    fn ebpf_kernel_runtime(&self, ctx: &CancelToken) -> EbpfKernelRuntimeDiagnostics;
}

/// One listener's entry of the `GET /ebpf` answer: the runtime diagnostics, plus the kernel
/// runtime when `deep` (daemon `EBPFInboundDiagnostics`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfInboundDiagnostics {
    #[serde(flatten)]
    pub runtime: EbpfRuntimeDiagnostics,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_runtime: Option<EbpfKernelRuntimeDiagnostics>,
}

/// started_service_ebpf.go::GetEBPFDiagnostics for the single `kite-ebpf` listener. None means no
/// eBPF listener is running (the diagnostics hook then answers no inbounds). The caller applies the 2s request
/// timeout by cancelling `ctx`.
pub fn get_ebpf_diagnostics(
    provider: Option<&dyn EbpfDiagnosticsProvider>,
    deep: bool,
    ctx: &CancelToken,
) -> Option<EbpfInboundDiagnostics> {
    let provider = provider?;
    let runtime = provider.ebpf_diagnostics();
    let kernel_runtime = deep.then(|| provider.ebpf_kernel_runtime(ctx));
    Some(EbpfInboundDiagnostics { runtime, kernel_runtime })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn healthy_local_tc() -> EbpfRuntimeDiagnostics {
        let mut d = EbpfRuntimeDiagnostics::default();
        d.local.enabled = true;
        d.local.data_plane = "socket_assign".into();
        d.local.bypass_rule_set.consistent = true;
        d.shared.bypass_rule_set.consistent = true;
        d.policy.epoch.converged = true;
        d.attachments.push(EbpfAttachmentDiagnostics {
            interface_name: "wlan0".into(),
            role: "local".into(),
            mechanism: "tcx".into(),
            ..Default::default()
        });
        d
    }

    // diagnostics_test.go::TestDiagnosticsReportsNormalWithAHealthyAttachment
    #[test]
    fn reports_normal_with_a_healthy_attachment() {
        let mut d = healthy_local_tc();
        finish_diagnostics(&mut d);
        assert_eq!(d.state, STATE_NORMAL);
        assert_eq!(d.recovery.current_issue, "");
        assert_eq!(d.schema_version, 40);
    }

    // diagnostics_test.go::TestDiagnosticsReportsWaitingForInterfaceWhenNothingIsAttachedYet
    #[test]
    fn reports_waiting_for_interface_when_nothing_is_attached_yet() {
        let mut d = healthy_local_tc();
        d.attachments.clear();
        assert_eq!(derive_diagnostics_state(&d), STATE_WAITING_FOR_INTERFACE);
    }

    // diagnostics_test.go::TestDiagnosticsReportsWaitingSharedInterface
    #[test]
    fn reports_waiting_shared_interface() {
        let mut d = healthy_local_tc();
        d.shared.enabled = true;
        d.shared.data_plane = "socket_assign".into();
        assert_eq!(derive_diagnostics_state(&d), STATE_WAITING_FOR_INTERFACE);
        d.attachments[0].role = "local+shared".into();
        assert_eq!(derive_diagnostics_state(&d), STATE_NORMAL);
        assert!(attachment_has_interface(&d.attachments, "wlan0", "shared"));
        assert!(!attachment_has_interface(&d.attachments, "wlan2", "shared"));
    }

    // diagnostics_test.go::TestDiagnosticsDoesNotReportCgroupAsWaitingForInterface
    #[test]
    fn does_not_report_cgroup_as_waiting_for_interface() {
        let mut d = healthy_local_tc();
        d.attachments.clear();
        d.local.data_plane = "cgroup".into();
        d.local.cgroup_attach_mode = "multi".into();
        assert_eq!(derive_diagnostics_state(&d), STATE_NORMAL);
        d.local.cgroup_attach_mode.clear();
        assert_eq!(derive_diagnostics_state(&d), STATE_NEEDS_ATTENTION);
    }

    // diagnostics_test.go::TestDiagnosticsReportsRecoveringWhileAGeneralFailureIsOutstanding
    #[test]
    fn reports_recovering_while_a_failure_is_outstanding() {
        let mut d = healthy_local_tc();
        d.recovery.pending = true;
        finish_diagnostics(&mut d);
        assert_eq!(d.state, STATE_RECOVERING);
        assert_eq!(d.recovery.current_issue, "recovery_pending");
    }

    // diagnostics_test.go::TestDiagnosticsReportsNeedsAttentionWhenUnrecoverable
    #[test]
    fn reports_needs_attention_when_unrecoverable() {
        let mut d = healthy_local_tc();
        d.recovery.unrecoverable = true;
        d.recovery.pending = true;
        finish_diagnostics(&mut d);
        assert_eq!(d.state, STATE_NEEDS_ATTENTION);
        assert_eq!(d.recovery.current_issue, "backend_rebuild_required");
    }

    // diagnostics_test.go::TestDiagnosticsReportsNeedsAttentionWhenBypassRuleSetIsInconsistent
    #[test]
    fn reports_needs_attention_when_bypass_rule_set_is_inconsistent() {
        let mut d = healthy_local_tc();
        d.shared.bypass_rule_set.consistent = false;
        finish_diagnostics(&mut d);
        assert_eq!(d.state, STATE_NEEDS_ATTENTION);
        assert_eq!(d.recovery.current_issue, "policy_inconsistent");
    }

    // diagnostics_test.go::TestCurrentIssueDoesNotReuseHistoricalWarning — derived from current
    // fields only, in upstream priority order.
    #[test]
    fn current_issue_priority_order() {
        let mut d = healthy_local_tc();
        d.recovery.last_error = "old warning".into();
        assert_eq!(derive_current_issue(&d), "");
        d.tc.assignment.pressure = true;
        assert_eq!(derive_current_issue(&d), "map_pressure");
        d.tc.assignment.failure = "scan".into();
        assert_eq!(derive_current_issue(&d), "tc_maintenance_failed");
        d.udp.state = "recovery_degraded".into();
        assert_eq!(derive_current_issue(&d), "udp_recovery_degraded");
        d.policy.epoch.converged = false;
        assert_eq!(derive_current_issue(&d), "policy_pending");
        d.tc.health_status = "degraded".into();
        assert_eq!(derive_current_issue(&d), "tc_attachment_degraded");
        d.state = STATE_NEEDS_ATTENTION.into();
        assert_eq!(derive_current_issue(&d), "data_plane_unavailable");
    }

    // diagnostics_test.go::TestCounterSampleValidityAndInstanceIdentity
    #[test]
    fn counter_sample_validity_and_instance_identity() {
        let mut rec = CounterSampleRecorder::default();
        let mut d = EbpfRuntimeDiagnostics::default();
        let mut n = 0;
        let mut id = || {
            n += 1;
            format!("id{n}")
        };
        rec.record(&mut d, "tc", &1u64.into(), None, &mut id);
        rec.record(&mut d, "tc", &1u64.into(), Some("map closed"), &mut id);
        rec.record(&mut d, "tc", &2u64.into(), None, &mut id);
        assert_eq!(d.counter_samples[0].instance_id, d.counter_samples[1].instance_id);
        assert_ne!(d.counter_samples[1].instance_id, d.counter_samples[2].instance_id);
        assert!(!d.counter_samples[1].available);
        assert_eq!(d.counter_samples[1].error, "map closed");
        assert!(d.available_counters().is_none(), "an unavailable sample makes the counters unknown");
        assert_eq!(d.counter_source_available("tc"), Some(true));
        assert_eq!(d.counter_source_available("cgroup"), None);
    }

    /// S2 (review §198) — diagnostics_snapshot.go:486-507: the owner is held like Go's map holds
    /// it, so after the recorded backend is dropped a new backend never takes its address, and it
    /// draws a new instance id; the same backend keeps its id.
    #[test]
    fn s2_replaced_backend_never_reuses_the_recorded_owner() {
        let mut rec = CounterSampleRecorder::default();
        let mut d = EbpfRuntimeDiagnostics::default();
        let mut n = 0;
        let mut id = || {
            n += 1;
            format!("id{n}")
        };
        let first = Arc::new([7u64; 4]);
        let first_address = Arc::as_ptr(&first) as usize;
        rec.record(&mut d, "tc", &SampleOwner::of(&first), None, &mut id);
        rec.record(&mut d, "tc", &SampleOwner::of(&first.clone()), None, &mut id);
        assert_eq!(d.counter_samples[0].instance_id, d.counter_samples[1].instance_id, "same backend");
        drop(first);
        // The allocator would hand the freed block to the next same-sized allocation; the
        // recorded owner keeps it, so none of the replacements can take the old address.
        let replacements: Vec<_> = (0..64).map(|_| Arc::new([0u64; 4])).collect();
        assert!(replacements.iter().all(|r| Arc::as_ptr(r) as usize != first_address));
        rec.record(&mut d, "tc", &SampleOwner::of(&replacements[0]), None, &mut id);
        assert_ne!(d.counter_samples[1].instance_id, d.counter_samples[2].instance_id, "a new backend");
        rec.record(&mut d, "tc", &SampleOwner::of(&replacements[0]), None, &mut id);
        assert_eq!(d.counter_samples[2].instance_id, d.counter_samples[3].instance_id);
    }

    /// S2 — the owner holds only the allocation: the backend itself is dropped as usual.
    #[test]
    fn s2_sample_owner_does_not_keep_the_backend_alive() {
        struct Closes(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Closes {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let backend = Arc::new(Closes(closed.clone()));
        let owner = SampleOwner::of(&backend);
        assert_eq!(owner, SampleOwner::of(&backend));
        drop(backend);
        assert!(closed.load(std::sync::atomic::Ordering::SeqCst), "dropped although the owner is held");
        assert_ne!(owner, SampleOwner::id(0));
    }

    /// S2 — diagnostics_snapshot.go:486-507 (the map keeps the recorded owner, so its address is
    /// never reused): a clone of an owner, and a pair built from it, keep the allocation after the
    /// owner they were made from and the backend are dropped, and still equal the recorded identity.
    #[test]
    fn s2_cloned_and_paired_owners_keep_the_allocation() {
        type Reader = Arc<dyn Fn(u32) -> u64 + Send + Sync>;
        let seed = 1u64;
        let backend: Reader = Arc::new(move |stat: u32| u64::from(stat) + seed);
        let address = Arc::as_ptr(&backend) as *const () as usize;
        let owner = SampleOwner::of(&backend);
        let kept = owner.clone();
        let pair = SampleOwner::pair(Some(&owner), None);
        assert_eq!(kept, owner);
        assert_eq!(pair, SampleOwner::pair(Some(&SampleOwner::of(&backend)), None));
        drop(owner);
        drop(backend);
        // Same-sized replacements (the closures capture one u64 like the dropped one).
        let replace = || -> Vec<Reader> {
            (0..64u64).map(|n| Arc::new(move |stat: u32| u64::from(stat) + n) as Reader).collect()
        };
        let replacements = replace();
        assert!(replacements.iter().all(|r| Arc::as_ptr(r) as *const () as usize != address));
        assert!(replacements.iter().all(|r| SampleOwner::of(r) != kept));
        assert!(replacements.iter().all(|r| SampleOwner::pair(Some(&SampleOwner::of(r)), None) != pair));
        drop(replacements);
        drop(kept);
        // The pair alone still holds the allocation.
        let replacements = replace();
        assert!(replacements.iter().all(|r| Arc::as_ptr(r) as *const () as usize != address));
        assert!(replacements.iter().all(|r| SampleOwner::pair(Some(&SampleOwner::of(r)), None) != pair));
    }

    /// S2 — diagnostics_snapshot.go:412-417: a pair is equal only slot by slot.
    #[test]
    fn s2_sample_owner_pair_compares_each_slot() {
        let (a, b) = (SampleOwner::id(1), SampleOwner::id(2));
        assert_eq!(SampleOwner::pair(Some(&a), Some(&b)), SampleOwner::pair(Some(&a), Some(&b)));
        assert_ne!(SampleOwner::pair(Some(&a), Some(&b)), SampleOwner::pair(Some(&b), Some(&a)));
        assert_ne!(SampleOwner::pair(Some(&a), None), SampleOwner::pair(None, Some(&a)));
        assert_ne!(SampleOwner::pair(Some(&a), None), a);
    }

    // diagnostics_test.go::TestClosedTCCountersAreUnavailable (as data: unavailable is not zero)
    #[test]
    fn closed_counters_are_unavailable_not_zero() {
        let mut d = EbpfRuntimeDiagnostics::default();
        d.counter_samples.push(EbpfCounterSample { source: "tc".into(), available: false, ..Default::default() });
        assert!(d.available_counters().is_none());
        d.counter_samples[0].available = true;
        assert_eq!(d.available_counters(), Some(&EbpfCounters::default()));
        let r = EbpfTcReturnStatus { entries: 0, capacity: 0, usage_known: false, ..Default::default() };
        assert_eq!(r.usage(), None);
    }

    // diagnostics_test.go::TestEBPFDiagnosticsUsesShortRequestDrivenCache
    #[test]
    fn uses_short_request_driven_cache() {
        let cache = DiagnosticsApiCache::default();
        let calls = AtomicUsize::new(0);
        let compute = || {
            calls.fetch_add(1, Ordering::SeqCst);
            EbpfRuntimeDiagnostics { tag: "kite-ebpf".into(), ..Default::default() }
        };
        let t0 = Instant::now();
        cache.get(t0, compute);
        cache.get(t0 + Duration::from_millis(499), compute);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        cache.get(t0 + Duration::from_millis(500), compute);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    /// verify r19 D1 — adapter/ebpf.go:139 (`json:"fallback_attempts"`, no omitempty),
    /// diagnostics_model.go:94-100 (zero-valued diagnostics: nil slice) and
    /// diagnostics_snapshot.go:82 (made slice once a registry reports): `None` is `null`,
    /// `Some(vec![])` is `[]`, and both survive a round trip.
    #[test]
    fn self_bypass_fallback_attempts_null_is_not_empty() {
        let nil = EbpfSelfBypassDiagnostics::default();
        let made = EbpfSelfBypassDiagnostics { fallback_attempts: Some(Vec::new()), ..Default::default() };
        let nil_json = serde_json::to_value(&nil).unwrap();
        let made_json = serde_json::to_value(&made).unwrap();
        assert_eq!(nil_json["fallback_attempts"], serde_json::Value::Null);
        assert_eq!(made_json["fallback_attempts"], serde_json::json!([]));
        assert_eq!(serde_json::from_value::<EbpfSelfBypassDiagnostics>(nil_json).unwrap(), nil);
        assert_eq!(serde_json::from_value::<EbpfSelfBypassDiagnostics>(made_json).unwrap(), made);
        let runtime = serde_json::to_value(EbpfRuntimeDiagnostics::default()).unwrap();
        assert_eq!(runtime["self_bypass"]["fallback_attempts"], serde_json::Value::Null);
    }

    // diagnostics_test.go::TestBackendSelectionSnapshotIsolation
    #[test]
    fn backend_selection_snapshot_isolation() {
        let cache = DiagnosticsApiCache::default();
        let mut d = EbpfRuntimeDiagnostics::default();
        d.selections.insert(
            "local.self_bypass".into(),
            EbpfBackendSelection {
                fallback_attempts: vec![EbpfSelfBypassFallbackAttempt { candidate: "a".into(), ..Default::default() }],
                ..Default::default()
            },
        );
        let t0 = Instant::now();
        let mut first = cache.get(t0, || d.clone());
        first.selections.get_mut("local.self_bypass").unwrap().fallback_attempts[0].candidate = "mutated".into();
        let second = cache.get(t0, || unreachable!());
        assert_eq!(second.selections["local.self_bypass"].fallback_attempts[0].candidate, "a");
    }

    // diagnostics_test.go::TestKernelRuntimeCancellationWhileAnotherRequestRuns
    #[test]
    fn kernel_runtime_cancellation_while_another_request_runs() {
        let gate = Arc::new(KernelRuntimeGate::default());
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let g = gate.clone();
        let first = std::thread::spawn(move || {
            g.get(&CancelToken::default(), |_| {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                EbpfKernelRuntimeDiagnostics {
                    map_occupancy: EbpfMapOccupancyDiagnostics { status: "complete".into(), ..Default::default() },
                    ..Default::default()
                }
            })
        });
        entered_rx.recv().unwrap();
        let ctx = CancelToken::default();
        ctx.cancel(CONTEXT_CANCELED);
        let cancelled = gate.get(&ctx, |_| unreachable!("a cancelled request must not scan"));
        assert_eq!(cancelled.map_occupancy.status, "unknown");
        assert_eq!(cancelled.map_occupancy.error, CONTEXT_CANCELED);
        release_tx.send(()).unwrap();
        assert_eq!(first.join().unwrap().map_occupancy.status, "complete");
        // the completed scan is cached for 5s
        let cached = gate.get(&CancelToken::default(), |_| unreachable!("cached"));
        assert_eq!(cached.map_occupancy.status, "complete");
    }

    #[test]
    fn kernel_runtime_cancelled_scan_does_not_poison_cache() {
        let gate = KernelRuntimeGate::default();
        let ctx = CancelToken::default();
        let r = gate.get(&ctx, |c| {
            c.cancel(CONTEXT_DEADLINE_EXCEEDED);
            EbpfKernelRuntimeDiagnostics::unknown(Timestamp::default(), CONTEXT_DEADLINE_EXCEEDED)
        });
        assert_eq!(r.map_occupancy.status, "unknown");
        let fresh = gate.get(&CancelToken::default(), |_| EbpfKernelRuntimeDiagnostics {
            programs_error: "fresh".into(),
            ..Default::default()
        });
        assert_eq!(fresh.programs_error, "fresh");
    }

    /// r13 ③ (diagnostics_api.go:17-28; NetProxy dfa0788 httpapi/server.go:343, :352-353 defer):
    /// the cache lock is not held while computing, a panicking compute fails only its own call,
    /// and a poisoned lock is taken over.
    #[test]
    fn r13_cache_computes_outside_the_lock_and_survives_a_panic() {
        let cache = DiagnosticsApiCache::default();
        let t0 = Instant::now();
        let held = cache.get(t0, || {
            assert!(cache.cached.try_lock().is_ok(), "compute must run with the cache unlocked");
            EbpfRuntimeDiagnostics { tag: "a".into(), ..Default::default() }
        });
        assert_eq!(held.tag, "a");
        let t1 = t0 + Duration::from_secs(1);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            cache.get(t1, || panic!("snapshot bug"));
        }));
        assert!(panicked.is_err());
        let next = cache.get(t1, || EbpfRuntimeDiagnostics { tag: "b".into(), ..Default::default() });
        assert_eq!(next.tag, "b", "a panic must not break later requests");
        // a lock poisoned by a panic while held is taken over
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = cache.cached.lock().unwrap();
            panic!("poison");
        }));
        assert!(cache.cached.is_poisoned());
        assert_eq!(cache.get(t1, || unreachable!("still cached")).tag, "b");
        let t2 = t1 + Duration::from_secs(1);
        assert_eq!(cache.get(t2, || EbpfRuntimeDiagnostics { tag: "c".into(), ..Default::default() }).tag, "c");
    }

    /// r13 ③: a compute that started earlier and finishes later does not replace a fresher value.
    #[test]
    fn r13_slow_compute_does_not_overwrite_a_fresher_value() {
        let cache = DiagnosticsApiCache::default();
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_millis(10);
        let slow = cache.get(t0, || {
            cache.get(t1, || EbpfRuntimeDiagnostics { tag: "fresh".into(), ..Default::default() });
            EbpfRuntimeDiagnostics { tag: "slow".into(), ..Default::default() }
        });
        assert_eq!(slow.tag, "slow");
        assert_eq!(cache.get(t1, || unreachable!()).tag, "fresh");
    }

    /// r13 ③ (diagnostics_api.go:66-67 `defer func() { <-i.kernelRuntimeAPIGate }()`): a panicking
    /// scan frees the gate, so the next deep request scans instead of waiting and answering
    /// `unknown`.
    #[test]
    fn r13_kernel_gate_is_freed_when_the_scan_panics() {
        let gate = KernelRuntimeGate::default();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            gate.get(&CancelToken::default(), |_| panic!("inspect bug"));
        }));
        assert!(panicked.is_err());
        assert!(!*gate.busy.lock().unwrap_or_else(|e| e.into_inner()));
        let next = gate.get(&CancelToken::default(), |_| EbpfKernelRuntimeDiagnostics {
            programs_error: "scanned".into(),
            ..Default::default()
        });
        assert_eq!(next.programs_error, "scanned");
    }

    // diagnostics_test.go::TestDiagnosticsWriteJSONRoundTrips + schema field names
    #[test]
    fn json_round_trips_with_upstream_keys() {
        let mut d = healthy_local_tc();
        d.recovery.last_recovery_at = Some(Timestamp::from_unix(1_767_000_000, 120_000_000));
        d.udp.nat.redirect_admission_failures = 3;
        finish_diagnostics(&mut d);
        let s = serde_json::to_string(&d).unwrap();
        for key in [
            "\"schema_version\":40",
            "\"instance_id\"",
            "\"counter_samples\"",
            "\"waiting_roles\"",
            "\"fakeip_icmp_reply\"",
            "\"self_bypass\"",
            "\"last_recovery_at\":\"2025-12-29T09:20:00.12Z\"",
            "\"next_retry_at\":null",
            "\"redirect_admission_failures\":3",
        ] {
            assert!(s.contains(key), "missing {key} in {s}");
        }
        assert!(!s.contains("udp_token_admission_failures"), "omitempty counters stay omitted at zero");
        assert!(!s.contains("cgroup_reclaim"), "nil cgroup_reclaim is omitted");
        let back: EbpfRuntimeDiagnostics = serde_json::from_str(&s).unwrap();
        assert_eq!(back, d);
    }

    #[test]
    fn get_ebpf_diagnostics_shape() {
        struct P;
        impl EbpfDiagnosticsProvider for P {
            fn ebpf_diagnostics(&self) -> EbpfRuntimeDiagnostics {
                EbpfRuntimeDiagnostics { tag: "kite-ebpf".into(), schema_version: 40, ..Default::default() }
            }
            fn ebpf_kernel_runtime(&self, _: &CancelToken) -> EbpfKernelRuntimeDiagnostics {
                EbpfKernelRuntimeDiagnostics { programs_error: "x".into(), ..Default::default() }
            }
        }
        let ctx = CancelToken::default();
        assert!(get_ebpf_diagnostics(None, true, &ctx).is_none(), "no listener: 404");
        let shallow = get_ebpf_diagnostics(Some(&P), false, &ctx).unwrap();
        let v = serde_json::to_value(&shallow).unwrap();
        assert_eq!(v["tag"], "kite-ebpf");
        assert!(v.get("kernel_runtime").is_none());
        let deep = serde_json::to_value(get_ebpf_diagnostics(Some(&P), true, &ctx).unwrap()).unwrap();
        assert_eq!(deep["kernel_runtime"]["programs_error"], "x");
        assert_eq!(deep["kernel_runtime"]["map_occupancy"]["maps"], serde_json::json!([]));
    }

    #[test]
    fn timestamps() {
        assert_eq!(Timestamp::from_unix(0, 0).0, "1970-01-01T00:00:00Z");
        assert_eq!(Timestamp::from_unix(951_782_400, 5).0, "2000-02-29T00:00:00.000000005Z");
        assert_eq!(Timestamp::from_unix(1_767_000_000, 120_000_000).unix_millis(), Some(1_767_000_000_120));
        assert_eq!(Timestamp::default().0, "0001-01-01T00:00:00Z");
    }

    #[test]
    fn udp_nat_add_sums_every_field() {
        let one = EbpfUdpNatDiagnostics {
            active_sessions: 1,
            queue_bytes: 2,
            udp_recovery_admission_failures: 3,
            ..Default::default()
        };
        let mut sum = one.clone();
        sum.add(&one);
        assert_eq!((sum.active_sessions, sum.queue_bytes, sum.udp_recovery_admission_failures), (2, 4, 6));
    }
}

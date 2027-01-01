//! A3 CD: the cgroup backend's diagnostics snapshot (sing-ebpf c897f17
//! `internal/core/cgroup_runtime.go:41-195` `UDPStateDiagnostics`, `CgroupDiagnostics`,
//! `Diagnostics`, `udpStateDiagnosticsLocked`, `udpRecoveryConsumeModeString`), what the listener's
//! `GET /ebpf` reads for a local cgroup data plane (sing-box 8fcc403
//! `protocol/ebpf/diagnostics_snapshot.go:102-118`, :157-165).
//!
//! Behaviour list (each has a test in `cgroup_diagnostics_tests.rs`):
//! - CD1 no backend (`b == nil`) is closed with attach mode, UDP time and UDP storage `disabled`
//!   (:70-72).
//! - CD2 a closed backend (no runtime) is closed, keeps its path, reads `disabled` for the three
//!   modes and its UDP state is the disabled one (:75-81, :153-158).
//! - CD3 the attach mode is the mode of the attached slots: `disabled` with none, the one mode when
//!   they agree, `mixed` otherwise; a slot with no mode or not attached is skipped (:89-98).
//! - CD4 with UDP enabled the time is `coarse` when the coarse clock is supported else `precise`,
//!   the storage `socket_storage` with socket storage else `lru`; without UDP both stay
//!   `disabled` (:99-107).
//! - CD5 the UDP state (:151-184): without UDP `disabled` everywhere with recovery mode
//!   `disabled`; with UDP the cleanup mode (`cgroupUDPCleanupModeLocked`, :470-482, as
//!   `crate::cgroup_udp_reclaim` RC1 computes it) and the userspace one
//!   (`cgroupUDPUserspaceCleanupModeLocked`, :197-202), socket release support, the release observer (only
//!   with a reader), the fallback reason (`socket_release_unsupported` when release is
//!   unsupported and none is recorded), the release program (`sb_ebpf_rel`, `sb_ebpf_rel_notify`
//!   with the observer), the network generation and the state (`socket_release`,
//!   `release_notification` in ringbuf mode, `timeout_fallback` without socket release).
//! - CD6 the recovery consume mode names the probed `BPF_MAP_LOOKUP_AND_DELETE_ELEM` support:
//!   `lookup_and_delete`, `lookup_only`, `unknown` (:186-195).
//!
//! - CD7 the backend selections (`result.Selections`, :82-84, :108-136; M5, c1 r27): a closed
//!   backend has none; a running one replays its registry — the probe seeds `udp_storage`
//!   (`sk_storage`), `udp_time` (`coarse`) and `udp_release` (`ringbuf`) at stage `probe` with the
//!   initial probe results (cgroup_backend.go:268-273; `udp_release` re-probed by
//!   cgroup_maps.go:117-122), then every recorded rejection in order (load: maps, program, release
//!   reader; attach: `cgroup_attachment`) — see [`cgroup_registry`].
//! - CD8 with UDP and a loaded program, `udp_storage` / `udp_time` / `udp_release` are activated
//!   with the storage / time / userspace cleanup mode at `object_load`; `udp_release` takes the
//!   UDP release fallback reason when one is set (:108-122).
//! - CD9 the four policy batch entries, `recovery_batch` (the recovery sweep's batch lookup
//!   support), `cgroup_attachment` requested `bpf_link` and activated with the attach mode at
//!   `attach` (unselected and unverified while `disabled`, its rejections kept), and
//!   `recovery_consume` = `selectedBackend("lookup_and_delete", consume mode, "operation",
//!   mode != unknown && UDP)` (:124-136).
//!
//! `map_pressure` stays empty as upstream never sets it here.

use core_ebpf_maps::SupportMode;
use core_ebpf_selfbypass::selection::{selected_backend, BackendSelections};

use crate::cgroup_attach::CgroupAttachState;
use crate::cgroup_program::CgroupLoadState;
use crate::selection_registry::{
    append_policy_selections_with, batch_selection, probe_status, reject_backend, PolicyBatchModes,
};

/// `cgroupUDPCleanupDisabled`
pub const DISABLED: &str = "disabled";
/// `cgroupUDPState*`
pub const STATE_FULL: &str = "full";
pub const STATE_SOCKET_RELEASE: &str = "socket_release";
pub const STATE_RELEASE_NOTIFICATION: &str = "release_notification";
pub const STATE_TIMEOUT_FALLBACK: &str = "timeout_fallback";

/// cgroup_runtime.go:43-55 `UDPStateDiagnostics`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UdpStateDiagnostics {
    pub state: String,
    pub cleanup_mode: String,
    pub userspace_cleanup_mode: String,
    pub recovery_mode: String,
    pub recovery_consume_mode: String,
    pub socket_release: bool,
    pub network_generation: u32,
    pub map_pressure: String,
    pub release_observer: bool,
    pub release_fallback_reason: String,
    pub release_program: String,
}

/// cgroup_runtime.go:59-67 `CgroupDiagnostics`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CgroupDiagnostics {
    /// `Selections` (CD7–CD9); empty for a closed backend (Go's nil).
    pub selections: BackendSelections,
    pub closed: bool,
    pub path: String,
    pub attach_mode: String,
    pub udp_time: String,
    pub udp_storage: String,
    pub udp: UdpStateDiagnostics,
}

/// What the snapshot reads from a running runtime.
pub struct CgroupRuntimeView<'a> {
    pub load: &'a CgroupLoadState,
    pub attach: &'a CgroupAttachState,
    /// `runtime.udp_release_reader != nil`
    pub reader: bool,
    /// `b.udpRecoveryConsumeMode`
    pub consume: SupportMode,
    /// `cgroupUDPCleanupModeLocked(b.runtime)` (`crate::cgroup_udp_reclaim` RC1)
    pub cleanup_mode: &'static str,
    /// `loaded`: any `b.runtime.programs[slot] != nil` (:85-88)
    pub loaded: bool,
    /// `b.recovery.scratch.lookupSupport` (:126)
    pub recovery_batch: SupportMode,
    /// the process-wide policy batch supports (`appendPolicySelections`, :125)
    pub policy: PolicyBatchModes,
}

/// CD1: cgroup_runtime.go:70-72 (`b == nil`).
pub fn no_backend_diagnostics() -> CgroupDiagnostics {
    CgroupDiagnostics {
        closed: true,
        attach_mode: DISABLED.into(),
        udp_time: DISABLED.into(),
        udp_storage: DISABLED.into(),
        ..Default::default()
    }
}

/// CD6: cgroup_runtime.go:186-195 `udpRecoveryConsumeModeString`.
pub fn recovery_consume_mode(mode: SupportMode) -> &'static str {
    match mode {
        SupportMode::Supported => "lookup_and_delete",
        SupportMode::Unsupported => "lookup_only",
        SupportMode::Unknown => "unknown",
    }
}

/// CD3: cgroup_runtime.go:89-98.
pub fn attach_mode(attach: &CgroupAttachState) -> String {
    let mut result = DISABLED.to_string();
    for (mode, attached) in attach.modes.iter().zip(attach.attached.iter()) {
        if mode.is_empty() || !attached {
            continue;
        }
        if result == DISABLED {
            result = (*mode).to_string();
        } else if result != *mode {
            result = "mixed".into();
        }
    }
    result
}

/// CD5: cgroup_runtime.go:151-184 `udpStateDiagnosticsLocked`; `runtime` None is `b.runtime == nil`.
pub fn udp_state_diagnostics(
    runtime: Option<(&CgroupLoadState, bool, &'static str)>,
    network_generation: u32,
    consume: SupportMode,
) -> UdpStateDiagnostics {
    let mut result = UdpStateDiagnostics {
        state: STATE_FULL.into(),
        recovery_mode: "reverse_index".into(),
        recovery_consume_mode: recovery_consume_mode(consume).into(),
        ..Default::default()
    };
    let (load, reader, cleanup_mode) = match runtime {
        Some((load, reader, cleanup_mode)) if load.enable_udp => (load, reader, cleanup_mode),
        _ => {
            result.state = DISABLED.into();
            result.cleanup_mode = DISABLED.into();
            result.userspace_cleanup_mode = DISABLED.into();
            result.recovery_mode = DISABLED.into();
            return result;
        }
    };
    result.cleanup_mode = cleanup_mode.into();
    result.userspace_cleanup_mode = crate::cgroup_udp_prod::userspace_cleanup_mode(Some(load), reader).into();
    result.socket_release = load.socket_release_supported;
    result.release_observer = load.udp_release_observer && reader;
    result.release_fallback_reason = load.udp_release_fallback_reason.clone();
    if !load.socket_release_supported && result.release_fallback_reason.is_empty() {
        result.release_fallback_reason = "socket_release_unsupported".into();
    }
    if load.socket_release_supported {
        result.release_program = if result.release_observer { "sb_ebpf_rel_notify" } else { "sb_ebpf_rel" }.into();
    }
    result.network_generation = network_generation;
    result.state = if result.socket_release {
        if result.userspace_cleanup_mode == crate::cgroup_udp_prod::CLEANUP_RINGBUF {
            STATE_RELEASE_NOTIFICATION
        } else {
            STATE_SOCKET_RELEASE
        }
    } else {
        STATE_TIMEOUT_FALLBACK
    }
    .into();
    result
}

/// CD7: the runtime's registry (`b.runtime.selections.Snapshot()`, :82-84): the probe seeds of
/// cgroup_backend.go:268-273 (with cgroup_maps.go:117-122's `udp_release` re-probe) and then the
/// recorded rejections in order (`rejectSelection`, selection.go:186-193; cgroup_backend.go:294,
/// cgroup_maps.go:140, :174, cgroup_program.go:83, :94, cgroup_runtime.go:458, then
/// cgroup_attachment.go:544).
pub fn cgroup_registry(load: &CgroupLoadState, attach: &CgroupAttachState) -> BackendSelections {
    let mut states = BackendSelections::new();
    let udp_release_probed = load.udp_release_probed.unwrap_or(load.socket_release_supported);
    for (name, requested, probed) in [
        ("udp_storage", "sk_storage", load.sk_storage_probed),
        ("udp_time", "coarse", load.coarse_time_probed),
        ("udp_release", "ringbuf", udp_release_probed),
    ] {
        let seed = core_ebpf_selfbypass::selection::BackendSelection {
            requested: requested.into(),
            probed: probe_status(probed).into(),
            stage: "probe".into(),
            ..Default::default()
        };
        states.insert(name.into(), seed);
    }
    for r in load.rejections.iter().chain(attach.rejections.iter()) {
        reject_backend(&mut states, r.name, r.candidate, r.stage, r.reason, Some(&r.error));
    }
    states
}

/// CD8, CD9: cgroup_runtime.go:108-136 on the registry, after the modes were derived.
fn finish_selections(result: &mut CgroupDiagnostics, r: &CgroupRuntimeView<'_>) {
    let selections = &mut result.selections;
    if r.load.enable_udp {
        for (name, backend) in [
            ("udp_storage", result.udp_storage.as_str()),
            ("udp_time", result.udp_time.as_str()),
            ("udp_release", result.udp.userspace_cleanup_mode.as_str()),
        ] {
            let selection = selections.entry(name.into()).or_default();
            if r.loaded {
                selection.activate(backend, "object_load");
            }
            if name == "udp_release" && !result.udp.release_fallback_reason.is_empty() {
                selection.fallback_reason = result.udp.release_fallback_reason.clone();
            }
        }
    }
    append_policy_selections_with(selections, r.policy);
    selections.insert("recovery_batch".into(), batch_selection(r.recovery_batch));
    let attachment = selections.entry("cgroup_attachment".into()).or_default();
    attachment.requested = "bpf_link".into();
    if result.attach_mode != DISABLED {
        attachment.activate(&result.attach_mode, "attach");
    } else {
        attachment.selected.clear();
        attachment.verified = false;
    }
    let consume = result.udp.recovery_consume_mode.as_str();
    selections.insert(
        "recovery_consume".into(),
        selected_backend("lookup_and_delete", consume, "operation", consume != "unknown" && r.load.enable_udp),
    );
}

/// CD2–CD9: cgroup_runtime.go:69-138 `Diagnostics`.
pub fn cgroup_diagnostics(
    path: &str,
    runtime: Option<CgroupRuntimeView<'_>>,
    network_generation: u32,
) -> CgroupDiagnostics {
    let consume = runtime.as_ref().map_or(SupportMode::Unknown, |r| r.consume);
    let mut result = CgroupDiagnostics {
        closed: runtime.is_none(),
        path: path.to_string(),
        attach_mode: DISABLED.into(),
        udp_time: DISABLED.into(),
        udp_storage: DISABLED.into(),
        udp: udp_state_diagnostics(
            runtime.as_ref().map(|r| (r.load, r.reader, r.cleanup_mode)),
            network_generation,
            consume,
        ),
        selections: BackendSelections::new(),
    };
    let Some(r) = runtime else { return result };
    result.selections = cgroup_registry(r.load, r.attach);
    result.attach_mode = attach_mode(r.attach);
    if r.load.enable_udp {
        result.udp_time = if r.load.coarse_time_supported { "coarse" } else { "precise" }.into();
        result.udp_storage = if r.load.sk_storage { "socket_storage" } else { "lru" }.into();
    }
    finish_selections(&mut result, &r);
    result
}

/// The production backend's snapshot under `b.access`; `reader` is whether the release reader is
/// still there (`crate::cgroup_udp_prod::ProdCgroupUdp` holds it once taken).
impl crate::cgroup_lifecycle::CgroupBackend<crate::cgroup_runtime_prod::ProdCgroupRuntime> {
    pub fn diagnostics(&self, path: &str, reader: bool) -> CgroupDiagnostics {
        self.with_state(|s| {
            let runtime = s.network.runtime.as_ref().map(|rt| CgroupRuntimeView {
                load: &rt.load,
                attach: &rt.attach,
                reader,
                consume: rt.socket.udp_recovery_consume.mode(),
                cleanup_mode: rt.udp_cleanup_mode(),
                loaded: rt.programs.iter().any(Option::is_some),
                recovery_batch: rt.socket.recovery.lookup_mode(),
                policy: PolicyBatchModes::current(),
            });
            cgroup_diagnostics(path, runtime, s.network.network_generation)
        })
    }
}

#[cfg(test)]
#[path = "cgroup_diagnostics_tests.rs"]
mod tests;

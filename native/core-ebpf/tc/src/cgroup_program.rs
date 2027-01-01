//! A3 P: the cgroup backend's program load (sing-ebpf 57b271b `internal/core/cgroup_program.go`
//! `LoadPrograms` / `loadCgroupObjectPrograms` / `validateCgroupProgramSet` /
//! `disableUDPReleaseObserver` / `coarseTimeUnavailable` / `updateCgroupControl`, and
//! `cgroup_abi.go::cgroupIPv4Redirect`).
//!
//! The kernel effects (writing `cgroup_control`, loading one of the 16 cgroup objects, the
//! self-bypass switch, closing the release reader) are behind [`CgroupProgramOps`]; this module
//! decides what is written, which object and programs each attempt loads, and the fallback order.
//! Which object a feature set names and which sections / kernel names the enabled slots get is
//! `core-ebpf-loader::plan::{cgroup_object_variant, cgroup_programs}`.
//!
//! Behaviour list (each has a test in `cgroup_program_tests.rs`):
//! - P1 a closed backend answers EBADF, one that requires a rebuild answers that error
//!   (cgroup_program.go:20-27, map.go:430-435).
//! - P2 programs already loaded: `load eBPF cgroup programs: operation already in progress`
//!   (EALREADY through eBPFOperationError, :28-32).
//! - P3 listener port 0: `missing eBPF redirect listener port`, nothing written (:33-35).
//! - P4 the control is written with the port before any load; a failed write clears the port and
//!   answers `update cgroup control map: …` (:36-40).
//! - P5 the control value (:288-330): policy-vector cgroup flags + `UDP_RELEASE_NOTIFY` while the
//!   release observer is on, the network generation, the UDP timeout, the IPv4 redirect prefix /
//!   host mask in host order (cgroup_abi.go:97-103), the port, the self-bypass TGID, at most
//!   `MAX_BYPASS_MARKS` mark rules with their full count, the first 8 bytes of the IPv6 redirect.
//! - P6 the attempt loads the variant `findCgroupObjectVariant(direct_tgid, bypass_marks,
//!   sk_storage, coarse_time)` with the enabled slots in slot order (:53-74, :129-181).
//! - P7 a failed load while either getpeername hook is on turns both off and starts over (:75-81).
//! - P8 a failed load with coarse time on whose error is ErrNotSupported / EINVAL / ENOSYS /
//!   ENOTSUP / EOPNOTSUPP rejects `udp_time` (coarse, object_load, coarse_object_load_failed),
//!   turns coarse time off and loads again once (:82-91, :196-200); other errors keep it.
//! - P9 a still-failing load with the release observer on rejects `udp_release` (ringbuf,
//!   object_load, release_notification_program_load_failed), records that fallback reason,
//!   closes the release reader, turns the observer off, rewrites the control without
//!   `UDP_RELEASE_NOTIFY` and starts over; a failure there is `E.Errors(err, disableErr)`
//!   (:93-100, :183-194).
//! - P10 otherwise with direct TGID on: direct TGID off, TGID 0, the self-bypass falls back to
//!   the cookie path (`activate cookie-based self-bypass fallback: …` joined to the load error on
//!   failure), the control is rewritten while a port is set, and it starts over (:101-115).
//! - P11 the last failure clears the port and answers `load eBPF cgroup programs[: verifier
//!   rejected program: …]: …` with the eBPFOperationError reason classes (:41-45,
//!   loader.go:250-256, bpf_runtime.go:37-59).
//! - P12 with UDP, a program set whose socket-release program disagrees with the probe is closed
//!   and refused: `inconsistent UDP cleanup program set: socket_release_program=…,
//!   socket_release_probe=…`; without UDP nothing is checked (:118-126, :202-217).
//! - P13 success stores the programs by slot and, with direct TGID still on, verifies the direct
//!   cgroup self-bypass (:46-50).

use core_ebpf_abi::{
    abi::{cgroup_flag, CgroupControl},
    policy_vector::PolicyVector,
    MarkMatch, MAX_BYPASS_MARKS,
};
use core_ebpf_loader::plan::{cgroup_object_variant, cgroup_programs, CgroupProgramInputs, CgroupSlot};
use core_ebpf_loader::ProgramSelection;
use std::net::{Ipv4Addr, Ipv6Addr};

use core_ebpf_runtime_core::cleanup::{join_errors, SingError};

use crate::error::{ebpf_operation_error, ebpf_operation_reason, KernelError, TcError, TcErrorKind};

/// `cgroupProgramCount`.
pub const CGROUP_PROGRAM_COUNT: usize = 9;

/// The slot index (`cgroupProgram*`).
pub fn slot_index(slot: CgroupSlot) -> usize {
    CgroupSlot::ALL.iter().position(|s| *s == slot).expect("every slot is in ALL")
}

/// cgroup_abi.go:97-103 `cgroupIPv4Redirect`: the prefix with its host bits cleared and the host
/// mask, both host order; `(0, 0)` without a prefix.
pub fn cgroup_ipv4_redirect(prefix: Option<(Ipv4Addr, u8)>) -> (u32, u32) {
    match prefix {
        None => (0, 0),
        Some((addr, bits)) => {
            let host_mask = if bits == 0 { u32::MAX } else { (1u32 << (32 - u32::from(bits).min(32))).wrapping_sub(1) };
            (u32::from(addr) & !host_mask, host_mask)
        }
    }
}

/// A failed object load: the kernel error, whether it is cilium's `ErrNotSupported`, and the
/// verifier log when the verifier rejected a program (`*CiliumEBPF.VerifierError`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadFailure {
    pub error: KernelError,
    pub not_supported: bool,
    pub verifier: Option<String>,
}

impl LoadFailure {
    pub fn errno(errno: i32) -> Self {
        LoadFailure { error: KernelError::errno(errno), not_supported: false, verifier: None }
    }
    pub fn other(message: impl Into<String>) -> Self {
        LoadFailure { error: KernelError::other(message), not_supported: false, verifier: None }
    }
}

/// cgroup_program.go:196-200 `coarseTimeUnavailable` (P8). `unix.ENOTSUP` is EOPNOTSUPP on Linux.
pub fn coarse_time_unavailable(f: &LoadFailure) -> bool {
    f.not_supported || matches!(f.error.errno, Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP))
}

/// One `rejectSelection(name, candidate, stage, reason, err)` (selection.go:186-193).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CgroupRejection {
    pub name: &'static str,
    pub candidate: &'static str,
    pub stage: &'static str,
    pub reason: &'static str,
    pub error: String,
}

/// The `CgroupBackend` / `cgroupRuntime` fields the load and the control write read and change.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CgroupLoadState {
    /// `b.runtime == nil`
    pub closed: bool,
    /// `b.health.rebuildRequired`
    pub rebuild_required: Option<String>,
    /// `redirectIPv4` (masked), None when not valid
    pub redirect_ipv4: Option<(Ipv4Addr, u8)>,
    /// `redirectIPv6` (masked)
    pub redirect_ipv6: Option<Ipv6Addr>,
    pub enable_ipv6: bool,
    pub enable_tcp: bool,
    pub enable_udp: bool,
    pub uid_policy: bool,
    pub uid_default_bypass: bool,
    pub bypass_ipv4_policy: bool,
    pub bypass_ipv6_policy: bool,
    pub bypass_port_policy: bool,
    /// `len(b.hostIPv4) > 0`, `len(b.hostIPv6) > 0`
    pub host_ipv4: bool,
    pub host_ipv6: bool,
    pub force_ipv4: bool,
    pub force_ipv6: bool,
    /// `b.bypassMarks`
    pub bypass_marks: Vec<MarkMatch>,
    pub network_generation: u32,
    pub udp_timeout_seconds: u32,
    pub listener_port: u16,
    pub self_bypass_tgid: u32,
    pub direct_tgid: bool,
    pub sk_storage: bool,
    pub coarse_time_supported: bool,
    /// the initial probes of `sk_storage` / `coarse_time_supported` (cgroup_backend.go:270-271
    /// `Probed`): the two fields above are stepped down later, the registry keeps what was probed
    pub sk_storage_probed: bool,
    pub coarse_time_probed: bool,
    pub socket_release_supported: bool,
    pub udp_release_observer: bool,
    pub udp_release_fallback_reason: String,
    /// `selections["udp_release"].Probed` as `prepareCgroupMaps` rewrites it (cgroup_maps.go:118-122);
    /// `None` until the maps are prepared.
    pub udp_release_probed: Option<bool>,
    pub getpeername4_supported: bool,
    pub getpeername6_supported: bool,
    /// `b.runtime.slot.Index()`
    pub instance_slot: u8,
    /// `b.runtime.selections` rejections, in order
    pub rejections: Vec<CgroupRejection>,
}

impl CgroupLoadState {
    /// cgroup_program.go:288-330 `updateCgroupControl`'s value (P5).
    pub fn control(&self, listener_port: u16) -> CgroupControl {
        let mut flags = PolicyVector {
            enable_tcp: self.enable_tcp,
            enable_udp: self.enable_udp,
            enable_ipv4: self.redirect_ipv4.is_some(),
            enable_local_ipv6: self.enable_ipv6,
            uid_policy: self.uid_policy,
            uid_default_bypass: self.uid_default_bypass,
            bypass_ipv4: self.bypass_ipv4_policy,
            bypass_ipv6: self.bypass_ipv6_policy,
            host_ipv4: self.host_ipv4,
            host_ipv6: self.enable_ipv6 && self.host_ipv6,
            local_bypass_port: self.bypass_port_policy,
            force_intercept_ipv4: self.force_ipv4,
            force_intercept_ipv6: self.force_ipv6,
            bypass_mark: !self.bypass_marks.is_empty(),
            ..Default::default()
        }
        .cgroup_flags();
        if self.udp_release_observer {
            flags |= cgroup_flag::UDP_RELEASE_NOTIFY;
        }
        let (redirect_ipv4_prefix, redirect_ipv4_host_mask) = cgroup_ipv4_redirect(self.redirect_ipv4);
        let mut control = CgroupControl {
            flags,
            network_generation: self.network_generation,
            udp_timeout_seconds: self.udp_timeout_seconds,
            redirect_ipv4_prefix,
            redirect_ipv4_host_mask,
            listener_port,
            self_bypass_tgid: self.self_bypass_tgid,
            bypass_mark_count: self.bypass_marks.len() as u32,
            ..Default::default()
        };
        for (slot, rule) in control.bypass_marks.iter_mut().zip(self.bypass_marks.iter().take(MAX_BYPASS_MARKS)) {
            *slot = *rule;
        }
        if let Some(v6) = self.redirect_ipv6 {
            control.redirect_ipv6_prefix.copy_from_slice(&v6.octets()[..8]);
        }
        control
    }

    /// The selection inputs of the current state (`cgroupProgramEnabled` / `cgroupProgramSection`).
    pub fn program_inputs(&self) -> CgroupProgramInputs {
        CgroupProgramInputs {
            enable_ipv4: self.redirect_ipv4.is_some(),
            enable_ipv6: self.enable_ipv6,
            enable_tcp: self.enable_tcp,
            enable_udp: self.enable_udp,
            socket_release_supported: self.socket_release_supported,
            udp_release_observer: self.udp_release_observer,
            getpeername4_supported: self.getpeername4_supported,
            getpeername6_supported: self.getpeername6_supported,
            instance_slot: self.instance_slot,
        }
    }

    /// `cgroupLoadSpec` → `findCgroupObjectVariant` (P6).
    pub fn object_variant(&self) -> String {
        cgroup_object_variant(
            self.direct_tgid,
            !self.bypass_marks.is_empty(),
            self.sk_storage,
            self.coarse_time_supported,
        )
    }

    fn reject(&mut self, name: &'static str, candidate: &'static str, reason: &'static str, error: &str) {
        self.rejections.push(CgroupRejection {
            name,
            candidate,
            stage: "object_load",
            reason,
            error: error.to_owned(),
        });
    }
}

/// The kernel side of the load.
pub trait CgroupProgramOps {
    type Program;
    /// `updateMap(control_map_fd, 0, control)`.
    fn update_control(&mut self, control: &CgroupControl) -> Result<(), KernelError>;
    /// `loadObjectPrograms(withCgroupNetnsFilter(variant), maps, selections)`: the programs in
    /// selection order.
    fn load(
        &mut self,
        variant: &str,
        selections: &[(CgroupSlot, ProgramSelection)],
    ) -> Result<Vec<Self::Program>, LoadFailure>;
    /// `b.runtime.udp_release_reader.Close()` (when one is open).
    fn close_release_reader(&mut self) -> Result<(), String>;
    /// `b.selfBypass.fallbackDirectCgroup()`.
    ///
    /// Without a self-bypass (`b.selfBypass == nil`, cgroup_program.go:104) this is `Ok(())`.
    fn fallback_direct_cgroup(&mut self) -> Result<(), String>;
    /// `b.selfBypass.verifyDirectCgroup()`.
    fn verify_direct_cgroup(&mut self);
    /// `closePrograms`.
    fn close_programs(&mut self, programs: Vec<Self::Program>);
}

fn load_error(operation: &str, f: &LoadFailure) -> TcError {
    let operation = match &f.verifier {
        Some(v) => format!("{operation}: verifier rejected program: {v}"),
        None => operation.to_owned(),
    };
    // bpf_runtime.go:38-49: for the reason classes the cause is the bare errno found anywhere in
    // the chain (`errors.As`), not the wrapping text
    match f.error.errno.filter(|e| ebpf_operation_reason(*e).is_some()) {
        Some(errno) => ebpf_operation_error(&operation, &KernelError::errno(errno)),
        None => ebpf_operation_error(&operation, &f.error),
    }
}

/// cgroup_program.go:183-194 `disableUDPReleaseObserver` (P9): `E.Errors(closeErr, updateErr)`
/// (sing multi.go:24-38), kept as a [`SingError`] so the caller's `E.Errors` expands it.
fn disable_udp_release_observer<O: CgroupProgramOps>(
    state: &mut CgroupLoadState,
    ops: &mut O,
) -> Result<(), SingError> {
    if !state.udp_release_observer {
        return Ok(());
    }
    let close = ops.close_release_reader().err();
    state.udp_release_observer = false;
    let control = state.control(state.listener_port);
    let update = ops.update_control(&control).err().map(|e| e.message);
    join_errors([close, update]).map_or(Ok(()), Err)
}

/// cgroup_program.go:202-217 `validateCgroupProgramSet` (P12).
pub fn validate_cgroup_program_set(state: &CgroupLoadState, socket_release_loaded: bool) -> Result<(), String> {
    if !state.enable_udp {
        return Ok(());
    }
    if socket_release_loaded != state.socket_release_supported {
        return Err(format!(
            "inconsistent UDP cleanup program set: socket_release_program={socket_release_loaded}, socket_release_probe={}",
            state.socket_release_supported
        ));
    }
    Ok(())
}

/// The load error before the final wrapping: the failure (for its verifier log and errno) and the
/// text, which is the failure's own unless a fallback step failed too (`E.Errors`).
struct ObjectError {
    failure: LoadFailure,
    joined: Option<String>,
}

/// cgroup_program.go:53-127 `loadCgroupObjectPrograms` (P6–P10, P12).
fn load_cgroup_object_programs<O: CgroupProgramOps>(
    state: &mut CgroupLoadState,
    ops: &mut O,
) -> Result<Vec<Option<O::Program>>, ObjectError> {
    loop {
        let selections = cgroup_programs(&state.program_inputs());
        let mut result = ops.load(&state.object_variant(), &selections);
        if result.is_err() && (state.getpeername4_supported || state.getpeername6_supported) {
            // :75-81 the getpeername hooks are optional
            state.getpeername4_supported = false;
            state.getpeername6_supported = false;
            continue;
        }
        if let Err(f) = &result {
            if state.coarse_time_supported && coarse_time_unavailable(f) {
                let msg = f.error.message.clone();
                state.reject("udp_time", "coarse", "coarse_object_load_failed", &msg);
                state.coarse_time_supported = false;
                result = ops.load(&state.object_variant(), &selections);
            }
        }
        let failure = match result {
            Ok(loaded) => {
                let mut programs: Vec<Option<O::Program>> = (0..CGROUP_PROGRAM_COUNT).map(|_| None).collect();
                for ((slot, _), program) in selections.iter().zip(loaded) {
                    programs[slot_index(*slot)] = Some(program);
                }
                let has_release = programs[slot_index(CgroupSlot::SocketRelease)].is_some();
                if let Err(e) = validate_cgroup_program_set(state, has_release) {
                    ops.close_programs(programs.into_iter().flatten().collect());
                    return Err(ObjectError { failure: LoadFailure::other(e), joined: None });
                }
                return Ok(programs);
            }
            Err(f) => f,
        };
        if state.udp_release_observer {
            let msg = failure.error.message.clone();
            state.reject("udp_release", "ringbuf", "release_notification_program_load_failed", &msg);
            state.udp_release_fallback_reason = "release_notification_program_load_failed".into();
            if let Err(disable) = disable_udp_release_observer(state, ops) {
                // :97 E.Errors(err, disableErr)
                let joined = join_errors([Some(SingError::new(failure.error.message.clone())), Some(disable)]);
                return Err(ObjectError { failure, joined: joined.map(String::from) });
            }
            continue;
        }
        if state.direct_tgid {
            state.direct_tgid = false;
            state.self_bypass_tgid = 0;
            if let Err(e) = ops.fallback_direct_cgroup() {
                // :106 E.Errors(err, E.Cause(fallbackErr, "activate cookie-based self-bypass fallback"))
                let fallback = format!("activate cookie-based self-bypass fallback: {e}");
                let joined = join_errors([Some(failure.error.message.clone()), Some(fallback)]);
                return Err(ObjectError { failure, joined: joined.map(String::from) });
            }
            if state.listener_port != 0 {
                let control = state.control(state.listener_port);
                if let Err(e) = ops.update_control(&control) {
                    // :111 E.Errors(err, updateErr)
                    let joined = join_errors([Some(failure.error.message.clone()), Some(e.message)]);
                    return Err(ObjectError { failure, joined: joined.map(String::from) });
                }
            }
            continue;
        }
        return Err(ObjectError { failure, joined: None });
    }
}

/// cgroup_program.go:15-51 `LoadPrograms` (P1–P4, P11, P13). `loaded` is whether the runtime
/// already holds a program. On success the programs by slot (`b.runtime.programs`).
pub fn load_programs<O: CgroupProgramOps>(
    state: &mut CgroupLoadState,
    ops: &mut O,
    loaded: bool,
    listener_port: u16,
) -> Result<Vec<Option<O::Program>>, TcError> {
    if state.closed {
        return Err(TcError::closed());
    }
    if let Some(e) = &state.rebuild_required {
        return Err(TcError::new(TcErrorKind::RebuildRequired, e.clone()));
    }
    if loaded {
        return Err(ebpf_operation_error("load eBPF cgroup programs", &KernelError::errno(libc::EALREADY)));
    }
    if listener_port == 0 {
        return Err(TcError::invalid("missing eBPF redirect listener port"));
    }
    state.listener_port = listener_port;
    let control = state.control(listener_port);
    if let Err(e) = ops.update_control(&control) {
        state.listener_port = 0;
        return Err(TcError::kernel(format!("update cgroup control map: {}", e.message)).with_errno(e.errno));
    }
    match load_cgroup_object_programs(state, ops) {
        Ok(programs) => {
            if state.direct_tgid {
                ops.verify_direct_cgroup();
            }
            Ok(programs)
        }
        Err(ObjectError { failure, joined }) => {
            state.listener_port = 0;
            let failure = match joined {
                Some(text) => {
                    LoadFailure { error: KernelError { errno: failure.error.errno, message: text }, ..failure }
                }
                None => failure,
            };
            Err(load_error("load eBPF cgroup programs", &failure))
        }
    }
}

#[cfg(test)]
#[path = "cgroup_program_tests.rs"]
mod tests;

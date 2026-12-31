//! A3 T: the cgroup backend's attach and detach (sing-ebpf 57b271b
//! `internal/core/cgroup_attachment.go::{Attach, cgroupLinkUnavailable, detachProgramsLocked,
//! cgroupProgramLinkCloseComplete, legacyCgroupProgramLink.Close}`,
//! `cgroup_getpeername.go::{cgroupGetpeernameSlot, getpeernameUnavailable}`,
//! `cgroup_maps.go::{socketReleaseUnavailable, socketReleaseAttachUnavailable}`,
//! `loader.go` attach modes).
//!
//! The syscalls (`BPF_LINK_CREATE`, the legacy `BPF_PROG_ATTACH` with its netd placeholder
//! replacement, `BPF_PROG_DETACH`, closing a link) are behind [`CgroupAttachOps`]; the slots are
//! `core-ebpf-loader::plan::CgroupSlot` order. The privileged half runs on CI (`KITE_EBPF_PRIV=1`).
//!
//! Behaviour list (each has a test in `cgroup_attach_tests.rs`):
//! - T1 a closed backend answers EBADF, one that requires a rebuild answers that error
//!   (cgroup_attachment.go:512-519).
//! - T2 the socket-release program is attached first, then the others in slot order; empty
//!   slots are skipped (:520-534).
//! - T3 `BPF_LINK_CREATE` first: success keeps the link and records `link_create` (:535-542).
//! - T4 a link error that is ErrNotSupported / EINVAL / ENOSYS / ENOTSUP / EOPNOTSUPP / EPERM /
//!   EACCES / ENOTSUPP(524) rejects `cgroup_attachment` (bpf_link, attach, bpf_link_unavailable)
//!   and falls back to the legacy attach (netd placeholder replacement allowed), recording its
//!   mode and displaced owner (:543-550, :571-577); any other link error is not retried.
//! - T5 a getpeername slot whose attach fails with EINVAL / ENOTSUP / EOPNOTSUPP / 524 / EPERM /
//!   EACCES / ENOSYS / ErrNotSupported is skipped and stays unattached (:551-554,
//!   cgroup_getpeername.go:34-41, cgroup_maps.go:306-313).
//! - T6 any other failure detaches what was attached and answers `attach eBPF cgroup programs:
//!   <kernel program name>: …` through eBPFOperationError (:555-558).
//! - T7 with UDP and socket release probed, a release program left unattached detaches everything
//!   and answers `attach eBPF cgroup UDP cleanup` with EINVAL (:561-565).
//! - T8 detach walks the slots backwards over the attached ones: a link is closed and forgotten
//!   whatever the close answered (its error joined); a displaced netd owner is restored (kept for
//!   a retry when that fails); otherwise a raw detach. ENOENT / ESRCH count as detached; other
//!   errors keep the slot attached and are joined (:578-617).
//! - T9 a link close is complete without error, for a non-retryable link, or when a retryable
//!   (legacy) link reports closed (:41-50); a legacy close keeps its cgroup fd when the detach
//!   fails with anything but ENOENT / ESRCH and drops it otherwise (:135-155).

use core_ebpf_loader::plan::CgroupSlot;
use core_ebpf_runtime_core::cleanup::{join_errors, SingError};

use crate::cgroup_program::{slot_index, CgroupRejection, CGROUP_PROGRAM_COUNT};
use crate::error::{ebpf_operation_error, KernelError, TcError, TcErrorKind};

/// map.go `linuxErrnoNotSupported`.
const ENOTSUPP: i32 = 524;

/// loader.go:134-140 attach modes.
pub mod mode {
    pub const LINK_CREATE: &str = "link_create";
    pub const LEGACY_MULTI: &str = "legacy_multi";
    pub const LEGACY_EXCLUSIVE: &str = "legacy_exclusive";
    pub const NETD_REPLACE: &str = "legacy_netd_replace";
}

/// A failed attach syscall: the kernel error and whether it is cilium's `ErrNotSupported`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachFailure {
    pub error: KernelError,
    pub not_supported: bool,
}

impl AttachFailure {
    pub fn errno(errno: i32) -> Self {
        AttachFailure { error: KernelError::errno(errno), not_supported: false }
    }
}

fn errno_in(f: &AttachFailure, set: &[i32]) -> bool {
    f.error.errno.is_some_and(|e| set.contains(&e))
}

/// cgroup_attachment.go:571-577 `cgroupLinkUnavailable` (T4).
pub fn cgroup_link_unavailable(f: &AttachFailure) -> bool {
    f.not_supported || errno_in(f, &[libc::EINVAL, libc::ENOSYS, libc::EOPNOTSUPP, libc::EPERM, libc::EACCES, ENOTSUPP])
}

/// cgroup_getpeername.go:38-41 `getpeernameUnavailable` (T5).
pub fn getpeername_unavailable(f: &AttachFailure) -> bool {
    f.not_supported || errno_in(f, &[libc::EINVAL, libc::EOPNOTSUPP, ENOTSUPP, libc::EPERM, libc::EACCES, libc::ENOSYS])
}

/// A legacy attachment: its mode and whether it displaced netd's placeholder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LegacyAttachment {
    pub mode: &'static str,
    pub displaced: bool,
}

/// The kernel side of attach / detach, by slot.
pub trait CgroupAttachOps {
    /// `attachRawLink(cgroupFD, program, attachType)`; the link is kept by the ops.
    fn link_create(&mut self, slot: CgroupSlot) -> Result<(), AttachFailure>;
    /// `attachProgramRawWithMode(cgroupFD, program, attachType, true)`.
    fn legacy_attach(&mut self, slot: CgroupSlot) -> Result<LegacyAttachment, AttachFailure>;
    /// `links[slot].Close()`; the link is gone afterwards either way.
    fn close_link(&mut self, slot: CgroupSlot) -> Result<(), String>;
    /// `restoreDisplacedCgroupOwner`.
    fn restore_displaced(&mut self, slot: CgroupSlot) -> Result<(), KernelError>;
    /// `rawDetachProgram`.
    fn raw_detach(&mut self, slot: CgroupSlot) -> Result<(), KernelError>;
}

/// The `cgroupRuntime` attachment fields.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CgroupAttachState {
    pub closed: bool,
    pub rebuild_required: Option<String>,
    /// `programs[slot] != nil`
    pub programs: [bool; CGROUP_PROGRAM_COUNT],
    /// `links[slot] != nil`
    pub links: [bool; CGROUP_PROGRAM_COUNT],
    pub attached: [bool; CGROUP_PROGRAM_COUNT],
    pub modes: [&'static str; CGROUP_PROGRAM_COUNT],
    pub displaced: [bool; CGROUP_PROGRAM_COUNT],
    pub enable_udp: bool,
    pub socket_release_supported: bool,
    pub rejections: Vec<CgroupRejection>,
}

fn is_getpeername(slot: CgroupSlot) -> bool {
    matches!(slot, CgroupSlot::Getpeername4 | CgroupSlot::Getpeername6)
}

fn detach_ok(e: &KernelError) -> bool {
    matches!(e.errno, Some(libc::ENOENT | libc::ESRCH))
}

/// cgroup_attachment.go:578-617 `detachProgramsLocked` (T8). The errors are folded as
/// `detachErr = E.Errors(detachErr, err)` (:596, :614), which with Expand is one `E.Errors` over
/// all of them: `(a | b)`, duplicates dropped (sing multi.go:24-38).
pub fn detach_programs<O: CgroupAttachOps>(state: &mut CgroupAttachState, ops: &mut O) -> Result<(), SingError> {
    let mut errors: Vec<String> = Vec::new();
    for slot in CgroupSlot::ALL.iter().rev().copied() {
        let i = slot_index(slot);
        if !state.attached[i] {
            continue;
        }
        if state.links[i] {
            let r = ops.close_link(slot);
            state.links[i] = false;
            state.attached[i] = false;
            state.modes[i] = "";
            if let Err(e) = r {
                errors.push(e);
            }
            continue;
        }
        let r = if state.displaced[i] {
            let r = ops.restore_displaced(slot);
            if r.is_ok() {
                state.displaced[i] = false;
            }
            r
        } else {
            ops.raw_detach(slot)
        };
        match r {
            Ok(()) => {}
            Err(e) if detach_ok(&e) => {}
            Err(e) => {
                errors.push(e.message);
                continue;
            }
        }
        state.attached[i] = false;
        state.modes[i] = "";
    }
    join_errors(errors.into_iter().map(Some)).map_or(Ok(()), Err)
}

/// cgroup_attachment.go:511-569 `Attach` (T1–T7).
pub fn attach<O: CgroupAttachOps>(state: &mut CgroupAttachState, ops: &mut O) -> Result<(), TcError> {
    if state.closed {
        return Err(TcError::closed());
    }
    if let Some(e) = &state.rebuild_required {
        return Err(TcError::new(TcErrorKind::RebuildRequired, e.clone()));
    }
    let release = slot_index(CgroupSlot::SocketRelease);
    let mut order = Vec::with_capacity(CGROUP_PROGRAM_COUNT);
    if state.programs[release] {
        order.push(CgroupSlot::SocketRelease);
    }
    order.extend(CgroupSlot::ALL.iter().copied().filter(|s| *s != CgroupSlot::SocketRelease));
    for slot in order {
        let i = slot_index(slot);
        if !state.programs[i] {
            continue;
        }
        let mut result = ops.link_create(slot);
        match &result {
            Ok(()) => {
                state.links[i] = true;
                state.modes[i] = mode::LINK_CREATE;
            }
            Err(f) if cgroup_link_unavailable(f) => {
                state.rejections.push(CgroupRejection {
                    name: "cgroup_attachment",
                    candidate: "bpf_link",
                    stage: "attach",
                    reason: "bpf_link_unavailable",
                    error: f.error.message.clone(),
                });
                result = ops.legacy_attach(slot).map(|a| {
                    state.modes[i] = a.mode;
                    state.displaced[i] = a.displaced;
                });
            }
            Err(_) => {}
        }
        if let Err(f) = result {
            if is_getpeername(slot) && getpeername_unavailable(&f) {
                continue;
            }
            let _ = detach_programs(state, ops);
            return Err(ebpf_operation_error(
                &format!("attach eBPF cgroup programs: {}", slot.kernel_program_name()),
                &f.error,
            ));
        }
        state.attached[i] = true;
    }
    if state.enable_udp && state.socket_release_supported && !state.attached[release] {
        let _ = detach_programs(state, ops);
        return Err(ebpf_operation_error("attach eBPF cgroup UDP cleanup", &KernelError::errno(libc::EINVAL)));
    }
    Ok(())
}

/// cgroup_attachment.go:41-50 `cgroupProgramLinkCloseComplete` (T9): `retryable_closed` is
/// `Some(IsClosed())` for a retryable (legacy) link, None otherwise.
pub fn link_close_complete(close_failed: bool, retryable_closed: Option<bool>) -> bool {
    !close_failed || retryable_closed.unwrap_or(true)
}

/// cgroup_attachment.go:135-155 `legacyCgroupProgramLink.Close` (T9): `fd_open` is whether the
/// link still owns its cgroup fd; answers the error and whether it still does.
pub fn legacy_link_close(
    fd_open: bool,
    detach: impl FnOnce() -> Result<(), KernelError>,
    close_fd: impl FnOnce() -> Result<(), String>,
) -> (Result<(), String>, bool) {
    if !fd_open {
        return (Ok(()), false);
    }
    if let Err(e) = detach() {
        if !detach_ok(&e) {
            return (Err(e.message), true);
        }
    }
    (close_fd(), false)
}

#[cfg(test)]
#[path = "cgroup_attach_tests.rs"]
mod tests;

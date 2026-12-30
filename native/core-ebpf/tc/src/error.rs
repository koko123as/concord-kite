//! The TC runtime's error: a kind the callers branch on and the upstream message text.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcErrorKind {
    /// `errBackendClosed` (EBADF): the backend's maps and programs are gone.
    Closed,
    /// `backendHealth.rebuildRequired`: a rollback failed; only a rebuild recovers.
    RebuildRequired,
    /// The configuration or an argument is invalid (deterministic).
    Invalid,
    /// The LPM trie gate refused the write (deterministic for this kernel).
    LpmRefused,
    /// `ErrPolicyCapacity`: the policy does not fit the map it goes to.
    Capacity,
    /// `ErrImmutablePolicy`: a part of the policy fixed at load time changed.
    Immutable,
    /// A kernel operation (map update, netlink) failed.
    Kernel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcError {
    pub kind: TcErrorKind,
    pub message: String,
}

impl TcError {
    pub fn new(kind: TcErrorKind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into() }
    }

    pub fn closed() -> Self {
        // map.go::errBackendClosed is syscall.EBADF
        Self::new(TcErrorKind::Closed, "bad file descriptor")
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(TcErrorKind::Invalid, message)
    }

    pub fn kernel(message: impl Into<String>) -> Self {
        Self::new(TcErrorKind::Kernel, message)
    }

    /// sing `E.Cause(err, msg...)`: the kind stays.
    pub fn cause(self, context: impl fmt::Display) -> Self {
        Self { message: format!("{context}: {}", self.message), ..self }
    }
}

impl fmt::Display for TcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for TcError {}

/// sing `E.Errors(...)`: `None` when every part is `None`, the single error as is, several joined
/// as `(a | b)` (unique by text). The kind is the first error's, except that a rebuild-required
/// part wins: a caller must see that the backend is no longer usable.
pub fn join(parts: impl IntoIterator<Item = Option<TcError>>) -> Option<TcError> {
    let mut errs: Vec<TcError> = Vec::new();
    for e in parts.into_iter().flatten() {
        if !errs.iter().any(|x| x.message == e.message) {
            errs.push(e);
        }
    }
    match errs.len() {
        0 => None,
        1 => errs.pop(),
        _ => {
            let kind = if errs.iter().any(|e| e.kind == TcErrorKind::RebuildRequired) {
                TcErrorKind::RebuildRequired
            } else {
                errs[0].kind
            };
            let text: Vec<&str> = errs.iter().map(|e| e.message.as_str()).collect();
            Some(TcError::new(kind, format!("({})", text.join(" | "))))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_keeps_single_and_marks_rebuild() {
        assert_eq!(join([None, None]), None);
        let a = TcError::kernel("a");
        assert_eq!(join([Some(a.clone()), None]), Some(a.clone()));
        let r = TcError::new(TcErrorKind::RebuildRequired, "r");
        let j = join([Some(a.clone()), Some(a), Some(r)]).unwrap();
        assert_eq!(j.message, "(a | r)");
        assert_eq!(j.kind, TcErrorKind::RebuildRequired);
    }
}

/// A failed kernel call: the errno when there is one, and its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelError {
    pub errno: Option<i32>,
    pub message: String,
}

impl KernelError {
    pub fn errno(errno: i32) -> Self {
        Self { errno: Some(errno), message: std::io::Error::from_raw_os_error(errno).to_string() }
    }

    pub fn other(message: impl Into<String>) -> Self {
        Self { errno: None, message: message.into() }
    }
}

/// map.go::linuxErrnoNotSupported (ENOTSUPP, returned directly by some Android kernels)
const LINUX_ERRNO_NOT_SUPPORTED: i32 = 524;

/// bpf_runtime.go::eBPFOperationError: the errno classes the user can act on get their reason in
/// front; anything else is `operation: err`.
pub fn ebpf_operation_error(operation: &str, err: &KernelError) -> TcError {
    let reason = match err.errno {
        Some(libc::EBUSY) => Some("another eBPF data plane is already active on this attach point"),
        Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP | LINUX_ERRNO_NOT_SUPPORTED) => {
            Some("eBPF data plane is not supported by this kernel")
        }
        Some(libc::EPERM | libc::EACCES) => Some("eBPF data plane is not permitted on this device"),
        Some(libc::E2BIG) => Some("eBPF data plane exceeds this kernel's eBPF limits"),
        _ => None,
    };
    match reason {
        Some(r) => TcError::kernel(format!("{r}: {operation}: {}", err.message)),
        None => TcError::kernel(format!("{operation}: {}", err.message)),
    }
}

#[cfg(test)]
mod operation_tests {
    use super::*;

    #[test]
    fn operation_error_classes() {
        let e = ebpf_operation_error(
            "update TC eBPF control",
            &KernelError { errno: Some(libc::EPERM), message: "operation not permitted".into() },
        );
        assert_eq!(
            e.message,
            "eBPF data plane is not permitted on this device: update TC eBPF control: operation not permitted"
        );
        let e = ebpf_operation_error("update TC eBPF control", &KernelError::other("x"));
        assert_eq!(e.message, "update TC eBPF control: x");
        assert!(ebpf_operation_error("op", &KernelError { errno: Some(524), message: "m".into() })
            .message
            .starts_with("eBPF data plane is not supported"));
    }
}

/// A TC error as a policy error: the sing-ebpf class (capacity, unsupported = the LPM gate,
/// immutable) is kept for the message's reader; a rebuild-required or closed backend is
/// unrecoverable. The pinned core retries every other class (e04d310 inbound_policy.go:155).
pub fn policy_error(e: &TcError) -> core_ebpf_config::ruleset_retry::PolicyError {
    use core_ebpf_config::ruleset_retry::{PolicyError, PolicyErrorKind};
    let kind = match e.kind {
        TcErrorKind::Capacity => PolicyErrorKind::Capacity,
        TcErrorKind::Immutable => PolicyErrorKind::Immutable,
        TcErrorKind::LpmRefused => PolicyErrorKind::Unsupported,
        _ => PolicyErrorKind::Other,
    };
    let mut p = PolicyError::new(kind, e.message.clone());
    p.unrecoverable = matches!(e.kind, TcErrorKind::RebuildRequired | TcErrorKind::Closed);
    p
}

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

#[derive(Debug, Clone)]
pub struct TcError {
    pub kind: TcErrorKind,
    pub message: String,
    /// The members when this is a sing `multiError` built by [`join`] (empty for a single error).
    /// [`join`] expands them again, like `E.Errors` expands any `MultiError` it is given.
    parts: Vec<TcError>,
    /// The errnos in this error's own chain (`errors.Is(err, errno)` upstream): set by
    /// [`ebpf_operation_error`], kept by [`TcError::cause`]; a joined error's are its parts'.
    errnos: Vec<i32>,
    /// `errors.As(err, *bpfPermissionError)` (bpf_permission.go:133-136): already explained.
    bpf_permission_explained: bool,
}

/// Equality is the kind, the text and the members, as before the errno was carried: the errno and
/// the explanation marker only answer `errors.Is` / `errors.As`, they are not part of the value
/// callers compare.
impl PartialEq for TcError {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind && self.message == other.message && self.parts == other.parts
    }
}

impl Eq for TcError {}

impl TcError {
    pub fn new(kind: TcErrorKind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into(), parts: Vec::new(), errnos: Vec::new(), bpf_permission_explained: false }
    }

    /// This error with `errno` in its chain (`E.Cause(errno, ...)` keeps it for `errors.Is`).
    pub fn with_errno(mut self, errno: Option<i32>) -> Self {
        if let Some(e) = errno {
            if !self.errnos.contains(&e) {
                self.errnos.push(e);
            }
        }
        self
    }

    /// `errors.Is(err, errno)`: the errno anywhere in the chain, a joined error's members included
    /// (sing `multiError.Is`, multi.go:53-57).
    pub fn is_errno(&self, errno: i32) -> bool {
        self.errnos.contains(&errno) || self.parts.iter().any(|p| p.is_errno(errno))
    }

    /// `errors.As(err, *bpfPermissionError)`: explained already, here or in a member.
    pub fn is_bpf_permission_explained(&self) -> bool {
        self.bpf_permission_explained || self.parts.iter().any(TcError::is_bpf_permission_explained)
    }

    /// Every errno in the chain, members included (what a cause around this error keeps).
    fn all_errnos(&self) -> Vec<i32> {
        let mut v = self.errnos.clone();
        for p in &self.parts {
            for e in p.all_errnos() {
                if !v.contains(&e) {
                    v.push(e);
                }
            }
        }
        v
    }

    /// `&bpfPermissionError{cause, err}` (bpf_permission.go:107-123): `message` is its `Error()`;
    /// the kind and the errnos of `self` stay reachable (`Unwrap`).
    pub(crate) fn bpf_permission_explained(&self, message: String) -> Self {
        Self { kind: self.kind, message, parts: Vec::new(), errnos: self.all_errnos(), bpf_permission_explained: true }
    }

    /// The members of a joined error (`multiError.Unwrap() []error`); empty for a single error.
    pub fn parts(&self) -> &[TcError] {
        &self.parts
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

    /// map.go:442-460 `policyUpdateError(update, rollback)` with a failed rollback
    /// (`policyRollbackError`): the text is `errors.Join(update, rollback)` (one per line), and the
    /// two are its members (`Unwrap() []error`, map.go:451-453), so a later [`join`] expands them into
    /// separate ` | ` members like sing `E.Errors` (sing common/exceptions/multi.go:23-49) — HA7-1.
    pub fn rollback(update: TcError, rollback: TcError) -> Self {
        let message = format!("{}\n{}", update.message, rollback.message);
        // a joined error's errnos and permission note are its parts' (`is_errno`, `join`)
        Self {
            kind: update.kind,
            message,
            parts: vec![update, rollback],
            errnos: Vec::new(),
            bpf_permission_explained: false,
        }
    }

    /// sing `E.Cause(err, msg...)`: the kind stays. The result is a `causeError`, whose `Unwrap`
    /// returns one error, so a later [`join`] keeps it whole instead of expanding a multi-error
    /// inside it (sing common/exceptions/cause.go:3-14, multi.go:39-47).
    pub fn cause(self, context: impl fmt::Display) -> Self {
        Self {
            errnos: self.all_errnos(),
            bpf_permission_explained: self.is_bpf_permission_explained(),
            ..Self::new(self.kind, format!("{context}: {}", self.message))
        }
    }
}

impl fmt::Display for TcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for TcError {}

/// sing `E.Errors(...)` (sing common/exceptions/multi.go:23-51): `None` when every part is `None`;
/// a joined part is expanded into its members first (`ExpandAll`, recursively), so
/// `join(a, join(b, c))` is `(a | b | c)` and not `(a | (b | c))`; then members are de-duplicated
/// by text keeping the first; one error is returned as is, several joined as `(a | b)`. The kind is
/// the first member's, except that a rebuild-required part (a member, or a joined part marked so)
/// wins: a caller must see that the backend is no longer usable.
pub fn join(parts: impl IntoIterator<Item = Option<TcError>>) -> Option<TcError> {
    fn expand(e: TcError, rebuild: &mut bool, out: &mut Vec<TcError>) {
        *rebuild |= e.kind == TcErrorKind::RebuildRequired;
        if e.parts.is_empty() {
            out.push(e);
        } else {
            for p in e.parts {
                expand(p, rebuild, out);
            }
        }
    }
    let mut rebuild = false;
    let mut flat: Vec<TcError> = Vec::new();
    for e in parts.into_iter().flatten() {
        expand(e, &mut rebuild, &mut flat);
    }
    let mut errs: Vec<TcError> = Vec::new();
    for e in flat {
        if !errs.iter().any(|x| x.message == e.message) {
            errs.push(e);
        }
    }
    match errs.len() {
        0 => None,
        1 => errs.pop(),
        _ => {
            let kind = if rebuild { TcErrorKind::RebuildRequired } else { errs[0].kind };
            let text: Vec<&str> = errs.iter().map(|e| e.message.as_str()).collect();
            let message = format!("({})", text.join(" | "));
            Some(TcError { kind, message, parts: errs, errnos: Vec::new(), bpf_permission_explained: false })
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

    // sing common/exceptions/multi.go:23-51 (Errors -> ExpandAll -> Expand): a multi-error argument
    // is flattened into its members, recursively, before the de-duplication by text.
    #[test]
    fn join_expands_nested_multi_errors() {
        let (a, b, c) = (TcError::kernel("a"), TcError::kernel("b"), TcError::kernel("c"));
        let bc = join([Some(b.clone()), Some(c.clone())]).unwrap();
        let j = join([Some(a.clone()), Some(bc.clone())]).unwrap();
        assert_eq!(j.message, "(a | b | c)");
        assert_eq!(j.parts(), &[a.clone(), b.clone(), c.clone()]);
        // deeper nesting and duplicates across levels (UniqBy after ExpandAll keeps the first)
        let abc = join([Some(join([Some(a.clone()), Some(bc)]).unwrap()), Some(c.clone()), Some(a.clone())]);
        assert_eq!(abc.unwrap().message, "(a | b | c)");
        // members repeated next to their multi-error are de-duplicated by text (UniqBy, multi.go:30):
        // the same two-member error again; two equal errors leave one, returned as is (multi.go:31-34)
        let ab = join([Some(a.clone()), Some(b.clone())]).unwrap();
        let same = join([Some(ab), Some(a.clone()), Some(b.clone())]).unwrap();
        assert_eq!(same.message, "(a | b)");
        assert_eq!(join([Some(a.clone()), Some(a.clone())]), Some(a.clone()));
    }

    // sing common/exceptions/cause.go:3-14: E.Cause wraps into a causeError whose Unwrap returns
    // one error, so Expand (multi.go:39-47) does not open it.
    #[test]
    fn join_keeps_a_caused_multi_error_whole() {
        let bc = join([Some(TcError::kernel("b")), Some(TcError::kernel("c"))]).unwrap();
        let caused = bc.cause("ctx");
        assert!(caused.parts().is_empty());
        let j = join([Some(TcError::kernel("a")), Some(caused)]).unwrap();
        assert_eq!(j.message, "(a | ctx: (b | c))");
        assert_eq!(j.parts().len(), 2);
    }

    // The kind survives the expansion: a nested rebuild-required marker still wins, and so does a
    // joined part that a caller marked rebuild-required (control.rs::invalidate).
    #[test]
    fn join_expansion_keeps_rebuild_kind() {
        let r = TcError::new(TcErrorKind::RebuildRequired, "r");
        let inner = join([Some(TcError::invalid("x")), Some(r)]).unwrap();
        let j = join([Some(TcError::kernel("a")), Some(inner)]).unwrap();
        assert_eq!((j.message.as_str(), j.kind), ("(a | x | r)", TcErrorKind::RebuildRequired));
        let mut marked = join([Some(TcError::kernel("b")), Some(TcError::kernel("c"))]).unwrap();
        marked.kind = TcErrorKind::RebuildRequired;
        let j = join([Some(TcError::kernel("a")), Some(marked)]).unwrap();
        assert_eq!(j.kind, TcErrorKind::RebuildRequired);
        let plain = join([Some(TcError::invalid("p")), Some(TcError::kernel("q"))]).unwrap();
        assert_eq!(join([Some(plain), None]).unwrap().kind, TcErrorKind::Invalid);
    }
}

/// A failed kernel call: the errno when there is one, and its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelError {
    pub errno: Option<i32>,
    pub message: String,
}

impl KernelError {
    /// The message is Go `syscall.Errno.Error()` (syscall_unix.go:110-118 over the linux/arm64
    /// table zerrors_linux_arm64.go:1633-1765), the text `E.Cause(errno, ...)` carries in
    /// bpf_runtime.go::eBPFOperationError — not Rust's "Operation not supported (os error 95)".
    pub fn errno(errno: i32) -> Self {
        Self { errno: Some(errno), message: core_ebpf_probe::go_errno::go_errno_text(errno as i64) }
    }

    /// A failed cilium `Map.Update` / `Map.Put` (map.go:1072-1074 `"update: %w"` over syscalls.go:
    /// 172-194 wrapMapError), as eBPFOperationError sees it: an errno class it names is the bare
    /// errno (bpf_runtime.go:38-49, errors.As unwraps cilium's wrapper), anything else is cilium's
    /// text, e.g. `update: key does not exist` (probe `bpf::map_update_error_text`).
    pub fn cilium_map_update(errno: i32) -> Self {
        if ebpf_operation_reason(errno).is_some() {
            return Self::errno(errno);
        }
        Self { errno: Some(errno), message: core_ebpf_probe::bpf::map_update_error_text(errno) }
    }

    pub fn other(message: impl Into<String>) -> Self {
        Self { errno: None, message: message.into() }
    }
}

/// map.go::linuxErrnoNotSupported (ENOTSUPP, returned directly by some Android kernels)
const LINUX_ERRNO_NOT_SUPPORTED: i32 = 524;

/// bpf_runtime.go:40-48: the reason eBPFOperationError puts in front of an errno class the user can
/// act on. For these the cause is the bare `syscall.Errno` (`E.Cause(errno, ...)`), whatever
/// library error wrapped it.
pub fn ebpf_operation_reason(errno: i32) -> Option<&'static str> {
    match errno {
        libc::EBUSY => Some("another eBPF data plane is already active on this attach point"),
        libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP | LINUX_ERRNO_NOT_SUPPORTED => {
            Some("eBPF data plane is not supported by this kernel")
        }
        libc::EPERM | libc::EACCES => Some("eBPF data plane is not permitted on this device"),
        libc::E2BIG => Some("eBPF data plane exceeds this kernel's eBPF limits"),
        _ => None,
    }
}

/// bpf_runtime.go::eBPFOperationError: the errno classes the user can act on get their reason in
/// front; anything else is `operation: err`.
pub fn ebpf_operation_error(operation: &str, err: &KernelError) -> TcError {
    let e = match err.errno.and_then(ebpf_operation_reason) {
        Some(r) => TcError::kernel(format!("{r}: {operation}: {}", err.message)),
        None => TcError::kernel(format!("{operation}: {}", err.message)),
    };
    // E.Cause(errno, ...) / E.Cause(err, ...): errors.Is still sees the errno
    e.with_errno(err.errno)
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

    // B6: KernelError::errno text is Go syscall.Errno.Error() (syscall_unix.go:110-118) over
    // zerrors_linux_arm64.go:1633-1765, as tc/src/sys.rs:38/42 produce it for a map update.
    #[test]
    fn kernel_error_errno_is_go_text() {
        let cases = [
            (libc::EOPNOTSUPP, "operation not supported"), // zerrors_linux_arm64.go:1726
            (libc::EPERM, "operation not permitted"),      // zerrors_linux_arm64.go:1634
            (libc::EAGAIN, "resource temporarily unavailable"), // zerrors_linux_arm64.go:1644
            (libc::ENOMEM, "cannot allocate memory"),      // zerrors_linux_arm64.go:1645 (musl: "Out of memory")
            (libc::EBUSY, "device or resource busy"),      // zerrors_linux_arm64.go:1649 (musl: "Resource busy")
            (libc::EINVAL, "invalid argument"),            // zerrors_linux_arm64.go:1655
            (524, "errno 524"),                            // syscall_unix.go:117, out of the table
        ];
        for (e, text) in cases {
            assert_eq!(KernelError::errno(e), KernelError { errno: Some(e), message: text.into() }, "{e}");
        }
        // assignment_store::errno_text shares the table: 41/58 are empty there (syscall_unix.go:113)
        use crate::assignment_store::errno_text;
        use core_ebpf_maps::Errno;
        assert_eq!(errno_text(Errno(libc::ENOENT)), "no such file or directory"); // :1635
        assert_eq!(errno_text(Errno(41)), "errno 41");
        assert_eq!(errno_text(Errno(524)), "errno 524");
        // bpf_runtime.go:44 `E.Cause(errno, "eBPF data plane is not supported by this kernel: ", operation)`
        let e = ebpf_operation_error("update TC eBPF control", &KernelError::errno(libc::EOPNOTSUPP));
        assert_eq!(
            e.message,
            "eBPF data plane is not supported by this kernel: update TC eBPF control: operation not supported"
        );
        // N-E4: tc.go:688-690 bypassPolicyMap.Put (cilium) vs :693-695 raw updateMap
        let put = |e| ebpf_operation_error("update TC eBPF bypass mark policy", &KernelError::cilium_map_update(e));
        assert_eq!(
            put(libc::ENOENT).message,
            "update TC eBPF bypass mark policy: update: key does not exist" // syscalls.go:177-179
        );
        assert_eq!(put(libc::ENOMEM).message, "update TC eBPF bypass mark policy: update: cannot allocate memory");
        assert_eq!(
            put(524).message,
            "eBPF data plane is not supported by this kernel: update TC eBPF bypass mark policy: errno 524"
        );
        assert_eq!(
            put(libc::E2BIG).message,
            "eBPF data plane exceeds this kernel's eBPF limits: update TC eBPF bypass mark policy: argument list too long"
        );
        // bpf_runtime.go:42 EBUSY
        let e = ebpf_operation_error("update TC eBPF control", &KernelError::errno(libc::EBUSY));
        assert_eq!(
            e.message,
            "another eBPF data plane is already active on this attach point: update TC eBPF control: device or resource busy"
        );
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

//! `explainBPFPermissionError(err, memlockErr)` on `prepareTC`'s object-load error (sing-ebpf
//! @57b271b `internal/core/tc.go:370`), over the self-bypass crate's port of
//! `internal/core/bpf_permission.go` ([`core_ebpf_selfbypass::bpf_permission`]).
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | E1 | an EPERM in the load's final error (also inside a join or a cause) is explained by the process state: non-initial user namespace, then neither CAP_BPF nor CAP_SYS_ADMIN (root / not root wording), then a pre-5.11 kernel with a finite RLIMIT_MEMLOCK; the text is `cause: err` with cilium's MEMLOCK hint removed | bpf_permission.go:129-162, 117-119; tc.go:370 |
//! | E2 | not EPERM, or EPERM without an identified cause: the error is returned unchanged | bpf_permission.go:130-132, 167 |
//! | E3 | an already explained error is returned as is (no second explanation) | bpf_permission.go:133-136 |
//! | E4 | unidentified EPERM on a memlock-accounting kernel with a memlock error: `E.Errors(err, E.Cause(memlockErr, "remove memlock limit"))` | bpf_permission.go:163-165 |
//! | E5 | the errno survives `ebpf_operation_error`, `cause` and `join` (`errors.Is`), and the explained error keeps it | bpf_permission.go:121-123; sing exceptions cause.go / multi.go |

use std::io;

use core_ebpf_selfbypass::bpf_permission::{
    explain_bpf_permission_error_with, read_bpf_permission_state, BpfPermissionError, BpfPermissionState,
};
use core_ebpf_selfbypass::cgroup_attach::ErrnoMessage;

use crate::error::join;
use crate::TcError;

/// E1–E5 with the process state passed in (upstream replaces `readBPFPermissionState` in tests).
pub fn explain_tc_bpf_permission_error_with(
    err: TcError,
    memlock_err: Option<&io::Error>,
    state: impl FnOnce() -> BpfPermissionState,
) -> TcError {
    // E2 / E3
    if !err.is_errno(libc::EPERM) || err.is_bpf_permission_explained() {
        return err;
    }
    let io = io::Error::new(
        io::ErrorKind::PermissionDenied,
        ErrnoMessage { code: libc::EPERM, message: err.message.clone() },
    );
    let out = explain_bpf_permission_error_with(io, memlock_err, state);
    // E1
    if out.get_ref().is_some_and(|e| e.is::<BpfPermissionError>()) {
        return err.bpf_permission_explained(out.to_string());
    }
    // E4: the self-bypass port answers this case with the joined text; the TC error joins
    // properly so its members stay reachable.
    match memlock_err {
        Some(m) if out.to_string() != err.message => {
            let memlock = TcError::kernel(m.to_string()).with_errno(m.raw_os_error()).cause("remove memlock limit");
            join([Some(err), Some(memlock)]).expect("the error is present")
        }
        _ => err,
    }
}

/// tc.go:370 `explainBPFPermissionError(err, memlockErr)` with this process's state.
pub fn explain_tc_bpf_permission_error(err: TcError, memlock_err: Option<&io::Error>) -> TcError {
    explain_tc_bpf_permission_error_with(err, memlock_err, read_bpf_permission_state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{ebpf_operation_error, KernelError};
    use core_ebpf_selfbypass::bpf_permission::CILIUM_MEMLOCK_HINT;

    /// bpf_permission_test.go:14-16 ciliumMapCreateEPERM, as the loader words a map-create EPERM.
    fn map_create_eperm() -> TcError {
        ebpf_operation_error(
            "create eBPF maps",
            &KernelError {
                errno: Some(libc::EPERM),
                message: format!("map create: operation not permitted{CILIUM_MEMLOCK_HINT}"),
            },
        )
    }

    /// bpf_permission_test.go:24-35
    fn privileged_modern() -> BpfPermissionState {
        BpfPermissionState {
            uid: 0,
            caps_known: true,
            cap_bpf: true,
            cap_sys_admin: true,
            cap_sys_resource: true,
            release: "6.1.75-android14-11".into(),
            memlock_known: true,
            memlock_limit: u64::MAX,
            ..Default::default()
        }
    }

    /// bpf_permission_test.go:37-58 requireExplained
    fn require_explained(e: &TcError, fragments: &[&str]) {
        assert!(e.is_errno(libc::EPERM), "explained error lost EPERM: {e}");
        assert!(e.is_bpf_permission_explained(), "not explained: {e}");
        assert!(!e.message.contains("MEMLOCK may be too low"), "kept the cilium hint: {e}");
        assert!(e.message.contains("map create"), "lost the original operation: {e}");
        for f in fragments {
            assert!(e.message.contains(f), "{e} does not contain {f}");
        }
    }

    fn explain(e: TcError, m: Option<&io::Error>, s: BpfPermissionState) -> TcError {
        explain_tc_bpf_permission_error_with(e, m, move || s)
    }

    /// E1: bpf_permission_test.go:60-69 TestExplainBPFPermissionMissingCapabilities
    #[test]
    fn e1_missing_capabilities() {
        let s = BpfPermissionState { uid: 2000, cap_bpf: false, cap_sys_admin: false, ..privileged_modern() };
        let e = explain(map_create_eperm(), None, s);
        require_explained(&e, &["uid 2000", "neither CAP_BPF nor CAP_SYS_ADMIN", "run it as root"]);
        assert!(e.message.starts_with("eBPF object creation was denied: "));
        assert_eq!(e.kind, crate::error::TcErrorKind::Kernel);
    }

    /// E1: bpf_permission_test.go:71-82 TestExplainBPFPermissionRootWithoutCapabilities
    #[test]
    fn e1_root_without_capabilities() {
        let s = BpfPermissionState { cap_bpf: false, cap_sys_admin: false, ..privileged_modern() };
        let e = explain(map_create_eperm(), None, s);
        require_explained(&e, &["runs as root without CAP_BPF and CAP_SYS_ADMIN", "dropped"]);
        assert!(!e.message.contains("run it as root"));
    }

    /// E1: bpf_permission_test.go:84-89 TestExplainBPFPermissionUserNamespace
    #[test]
    fn e1_user_namespace() {
        let s = BpfPermissionState { user_namespace: true, ..privileged_modern() };
        require_explained(&explain(map_create_eperm(), None, s), &["user namespace"]);
    }

    /// E1: bpf_permission_test.go:91-100 TestExplainBPFPermissionMemlockOnOldKernel
    #[test]
    fn e1_memlock_on_old_kernel() {
        let s = BpfPermissionState {
            release: "5.10.198-android12-9-g1234".into(),
            memlock_accounting: true,
            memlock_limit: 64 << 10,
            cap_sys_resource: false,
            ..privileged_modern()
        };
        let m = io::Error::new(io::ErrorKind::PermissionDenied, "setrlimit: operation not permitted");
        let e = explain(map_create_eperm(), Some(&m), s);
        require_explained(
            &e,
            &["Linux 5.10.198", "RLIMIT_MEMLOCK", "uid 0", "64 KiB", "setrlimit", "CAP_SYS_RESOURCE"],
        );
    }

    /// E2: bpf_permission_test.go:102-113 TestExplainBPFPermissionLeavesUnidentifiedCauses
    #[test]
    fn e2_leaves_unidentified_causes() {
        let original = map_create_eperm();
        let e = explain(original.clone(), None, privileged_modern());
        assert_eq!(e, original);
        assert!(!e.is_bpf_permission_explained());
        let einval = ebpf_operation_error("create eBPF maps", &KernelError::errno(libc::EINVAL));
        let s = BpfPermissionState { user_namespace: true, ..privileged_modern() };
        assert_eq!(explain(einval.clone(), None, s.clone()), einval, "not EPERM");
        let plain = TcError::kernel("operation not permitted");
        assert_eq!(explain(plain.clone(), None, s), plain, "no errno: errors.Is is false");
    }

    /// E3: bpf_permission_test.go:115-124 TestExplainBPFPermissionIsIdempotent
    #[test]
    fn e3_is_idempotent() {
        let s = BpfPermissionState { cap_bpf: false, cap_sys_admin: false, ..privileged_modern() };
        let once = explain(map_create_eperm(), None, s.clone());
        let twice = explain(once.clone(), None, s.clone());
        assert_eq!(twice, once);
        // errors.As also sees through a cause around it
        let caused = once.clone().cause("context");
        assert_eq!(explain(caused.clone(), None, s), caused);
    }

    /// E4: bpf_permission.go:163-165
    #[test]
    fn e4_unidentified_with_memlock_error_on_old_kernel() {
        let s = BpfPermissionState {
            release: "5.10.198".into(),
            memlock_accounting: true,
            memlock_limit: u64::MAX,
            ..privileged_modern()
        };
        let m = io::Error::from_raw_os_error(libc::EPERM);
        let original = map_create_eperm();
        let e = explain(original.clone(), Some(&m), s.clone());
        assert_eq!(e.parts().len(), 2);
        assert_eq!(e.parts()[0], original);
        assert!(e.parts()[1].message.starts_with("remove memlock limit: "), "{e}");
        assert!(e.is_errno(libc::EPERM));
        // a modern kernel: the memlock error is not added
        let modern = BpfPermissionState { memlock_accounting: false, ..s };
        assert_eq!(explain(original.clone(), Some(&m), modern), original);
    }

    /// E5: the errno through ebpf_operation_error, cause and join; equality ignores it.
    #[test]
    fn e5_errno_survives_wrapping() {
        let e = map_create_eperm();
        assert!(e.is_errno(libc::EPERM));
        assert_eq!(e, TcError::kernel(e.message.clone()), "equality is kind + text");
        assert!(e.clone().cause("load").is_errno(libc::EPERM));
        let joined = join([Some(TcError::kernel("close failed")), Some(e.clone())]).unwrap();
        assert!(joined.is_errno(libc::EPERM));
        assert!(joined.clone().cause("ctx").is_errno(libc::EPERM));
        let s = BpfPermissionState { user_namespace: true, ..privileged_modern() };
        let x = explain(joined, None, s);
        assert!(x.is_bpf_permission_explained() && x.is_errno(libc::EPERM));
        assert!(x.message.contains("close failed") && x.message.contains("user namespace"));
    }
}

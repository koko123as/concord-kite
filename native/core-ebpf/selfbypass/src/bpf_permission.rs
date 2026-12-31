//! Why the kernel answered a BPF object creation with EPERM, and raising RLIMIT_MEMLOCK.
//!
//! Ported from reF1nd/sing-ebpf @ c897f17c110c:
//! - `internal/core/bpf_permission.go::{bpfPermissionState, readBPFPermissionState,
//!   effectiveCapability, runsInNonInitialUserNamespace, isInitialUIDMap,
//!   kernelChargesBPFToMemlock, bpfPermissionError, explainBPFPermissionError,
//!   formatMemlockLimit}`
//! - `internal/core/bpf_runtime.go::raiseMemlockLimit`
//! - `internal/core/kernel_compat.go::leadingVersionNumber`
//! - `internal/core/kernel_probe.go::kernelProbeRelease`
//!
//! The raw `bpf(2)` layer words a failed map creation as cilium does (`sys::map_create_error_text`),
//! "MEMLOCK may be too low" hint included, so the explanation strips it like upstream.

use std::fmt;
use std::io;

/// linux/capability.h
const CAP_SYS_ADMIN: u32 = 21;
const CAP_SYS_RESOURCE: u32 = 24;
const CAP_BPF: u32 = 39;

/// bpf_permission.go::bpfPermissionState
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BpfPermissionState {
    pub uid: u32,
    /// Not the initial user namespace: capabilities there do not satisfy BPF checks.
    pub user_namespace: bool,
    pub caps_known: bool,
    pub cap_bpf: bool,
    pub cap_sys_admin: bool,
    pub cap_sys_resource: bool,
    pub release: String,
    /// Kernels before 5.11 charge BPF memory to RLIMIT_MEMLOCK.
    pub memlock_accounting: bool,
    pub memlock_known: bool,
    /// `u64::MAX` is RLIM_INFINITY.
    pub memlock_limit: u64,
}

/// kernel_compat.go::leadingVersionNumber
pub fn leading_version_number(value: &str) -> Option<u64> {
    let end = value.bytes().take_while(u8::is_ascii_digit).count();
    if end == 0 {
        return None;
    }
    value[..end].parse().ok()
}

/// bpf_permission.go::kernelChargesBPFToMemlock
pub fn kernel_charges_bpf_to_memlock(release: &str) -> bool {
    let mut parts = release.splitn(3, '.');
    let (Some(major), Some(minor)) = (parts.next(), parts.next()) else {
        return false;
    };
    match (leading_version_number(major), leading_version_number(minor)) {
        (Some(major), Some(minor)) => major < 5 || major == 5 && minor < 11,
        _ => false,
    }
}

/// bpf_permission.go::isInitialUIDMap
pub fn is_initial_uid_map(content: &str) -> bool {
    let lines: Vec<&str> = content.trim().split('\n').collect();
    if lines.len() != 1 {
        return false;
    }
    let fields: Vec<&str> = lines[0].split_whitespace().collect();
    fields == ["0", "0", "4294967295"]
}

/// bpf_permission.go::formatMemlockLimit
pub fn format_memlock_limit(limit: u64) -> String {
    if limit >= 1 << 20 && limit % (1 << 20) == 0 {
        return format!("{} MiB", limit >> 20);
    }
    if limit >= 1 << 10 && limit % (1 << 10) == 0 {
        return format!("{} KiB", limit >> 10);
    }
    format!("{limit} bytes")
}

/// kernel_probe.go::kernelProbeRelease
pub fn kernel_release() -> String {
    // SAFETY: uname fills a zeroed struct.
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut uts) } != 0 {
        return "unknown".to_string();
    }
    let bytes: Vec<u8> = uts.release.iter().take_while(|c| **c != 0).map(|c| *c as u8).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// _LINUX_CAPABILITY_VERSION_3
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

/// bpf_permission.go::readBPFPermissionState
pub fn read_bpf_permission_state() -> BpfPermissionState {
    let mut state = BpfPermissionState { uid: unsafe { libc::getuid() }, ..Default::default() };
    state.user_namespace =
        std::fs::read_to_string("/proc/self/uid_map").map(|c| !is_initial_uid_map(&c)).unwrap_or(false);
    let mut header = CapHeader { version: LINUX_CAPABILITY_VERSION_3, pid: 0 };
    let mut data = [CapData::default(); 2];
    // SAFETY: capget with a v3 header writes two CapData entries.
    if unsafe { libc::syscall(libc::SYS_capget, &mut header as *mut CapHeader, data.as_mut_ptr()) } == 0 {
        let effective = |cap: u32| data[(cap / 32) as usize].effective & (1 << (cap % 32)) != 0;
        state.caps_known = true;
        state.cap_bpf = effective(CAP_BPF);
        state.cap_sys_admin = effective(CAP_SYS_ADMIN);
        state.cap_sys_resource = effective(CAP_SYS_RESOURCE);
    }
    state.release = kernel_release();
    state.memlock_accounting = kernel_charges_bpf_to_memlock(&state.release);
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) } == 0 {
        state.memlock_known = true;
        state.memlock_limit = limit.rlim_cur as u64;
    }
    state
}

/// bpf_permission.go::bpfPermissionError — the diagnosed cause in front of the original error,
/// which stays reachable (`errno_of`, `source`).
#[derive(Debug)]
pub struct BpfPermissionError {
    pub cause: String,
    pub err: io::Error,
}

/// bpf_permission.go:115 ciliumMemlockHint: cilium appends it to every EPERM from map creation
/// and program loading, whatever the actual cause.
pub const CILIUM_MEMLOCK_HINT: &str = " (MEMLOCK may be too low, consider rlimit.RemoveMemlock)";

impl fmt::Display for BpfPermissionError {
    /// bpf_permission.go:117-119
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.cause, self.err.to_string().replace(CILIUM_MEMLOCK_HINT, ""))
    }
}

impl std::error::Error for BpfPermissionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.err)
    }
}

/// EPERM, directly or below a [`BpfPermissionError`] / [`crate::cgroup_attach::ErrnoMessage`].
fn is_eperm(err: &io::Error) -> bool {
    // `errors.Is(err, unix.EPERM)`: through an explanation, a cause and a joined error
    crate::error::errno(err) == Some(libc::EPERM)
}

fn is_explained(err: &io::Error) -> bool {
    err.get_ref().is_some_and(|e| e.is::<BpfPermissionError>())
}

/// bpf_permission.go::explainBPFPermissionError with the state passed in (upstream replaces
/// `readBPFPermissionState` in tests). Errors other than EPERM, and EPERM without an
/// identifiable cause, are returned unchanged.
pub fn explain_bpf_permission_error_with(
    err: io::Error,
    memlock_err: Option<&io::Error>,
    state: impl FnOnce() -> BpfPermissionState,
) -> io::Error {
    if !is_eperm(&err) || is_explained(&err) {
        return err;
    }
    let state = state();
    let explained = |cause: String, err: io::Error| {
        io::Error::new(io::ErrorKind::PermissionDenied, BpfPermissionError { cause, err })
    };
    if state.user_namespace {
        return explained(
            "eBPF object creation was denied: the process runs in a non-initial user namespace \
             (for example an unprivileged container), where capabilities do not grant BPF access"
                .to_string(),
            err,
        );
    }
    if state.caps_known && !state.cap_bpf && !state.cap_sys_admin {
        let cause = if state.uid == 0 {
            "eBPF object creation was denied: the process runs as root without CAP_BPF and \
             CAP_SYS_ADMIN; whatever launched it dropped them from its capability set"
                .to_string()
        } else {
            format!(
                "eBPF object creation was denied: the process (uid {}) has neither CAP_BPF nor CAP_SYS_ADMIN; run it as root",
                state.uid
            )
        };
        return explained(cause, err);
    }
    if state.memlock_accounting && state.memlock_known && state.memlock_limit != u64::MAX {
        let mut cause = format!(
            "eBPF object creation was denied: Linux {} charges eBPF memory to RLIMIT_MEMLOCK, a budget shared by every \
             process of uid {}, and the limit is {}; it could not be raised to unlimited",
            state.release,
            state.uid,
            format_memlock_limit(state.memlock_limit)
        );
        if let Some(memlock_err) = memlock_err {
            cause.push_str(&format!(" ({memlock_err})"));
        }
        if state.caps_known && !state.cap_sys_resource {
            cause.push_str(" because the process lacks CAP_SYS_RESOURCE");
        }
        return explained(cause, err);
    }
    if let (Some(memlock_err), true) = (memlock_err, state.memlock_accounting) {
        // E.Errors(err, E.Cause(memlockErr, "remove memlock limit")) through crate::error::join
        // (sing multi.go:24-38): a nested multi-error is expanded and a repeated text dropped, so
        // explaining the result again adds nothing; both errnos stay reachable.
        let memlock = match crate::error::errno(memlock_err) {
            Some(code) => io::Error::new(
                memlock_err.kind(),
                crate::cgroup_attach::ErrnoMessage { code, message: memlock_err.to_string() },
            ),
            None => io::Error::new(memlock_err.kind(), memlock_err.to_string()),
        };
        let cause = crate::error::cause(memlock, "remove memlock limit");
        return crate::error::join([Some(err), Some(cause)]).expect("two errors");
    }
    err
}

/// bpf_permission.go::explainBPFPermissionError
pub fn explain_bpf_permission_error(err: io::Error, memlock_err: Option<&io::Error>) -> io::Error {
    explain_bpf_permission_error_with(err, memlock_err, read_bpf_permission_state)
}

/// bpf_runtime.go::raiseMemlockLimit
pub fn raise_memlock_limit() -> Result<(), io::Error> {
    let unlimited = libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY };
    if unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &unlimited) } == 0 {
        return Ok(());
    }
    let unlimited_err = io::Error::last_os_error();
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) } != 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(unlimited_err.kind(), format!("({unlimited_err} | read memlock limit: {e})")));
    }
    if limit.rlim_cur < limit.rlim_max {
        limit.rlim_cur = limit.rlim_max;
        if unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) } != 0 {
            let e = io::Error::last_os_error();
            return Err(io::Error::new(
                unlimited_err.kind(),
                format!("({unlimited_err} | raise soft memlock limit: {e})"),
            ));
        }
    }
    Err(unlimited_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// bpf_permission_test.go:14-16 ciliumMapCreateEPERM
    const CILIUM_MAP_CREATE_EPERM: &str =
        "creating map: map create: operation not permitted (MEMLOCK may be too low, consider rlimit.RemoveMemlock)";

    fn eperm() -> io::Error {
        crate::cgroup_attach::ErrnoMessage { code: libc::EPERM, message: CILIUM_MAP_CREATE_EPERM.into() }.into_io()
    }

    impl crate::cgroup_attach::ErrnoMessage {
        fn into_io(self) -> io::Error {
            io::Error::new(io::ErrorKind::PermissionDenied, self)
        }
    }

    /// bpf_permission_test.go::privilegedModernState
    fn privileged_modern_state() -> BpfPermissionState {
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

    /// bpf_permission_test.go::requireExplained
    fn require_explained(err: &io::Error, fragments: &[&str]) {
        assert!(is_eperm(err), "explained error lost EPERM: {err}");
        assert!(is_explained(err), "error was not explained: {err}");
        let message = err.to_string();
        // bpf_permission_test.go:48-50
        assert!(
            !message.contains("MEMLOCK may be too low"),
            "explained error kept the generic cilium hint: {message:?}"
        );
        assert!(message.contains("map create"), "explained error lost the original operation: {message:?}");
        for fragment in fragments {
            assert!(message.contains(fragment), "error {message:?} does not contain {fragment:?}");
        }
    }

    // bpf_permission_test.go::TestExplainBPFPermissionMissingCapabilities
    #[test]
    fn explain_missing_capabilities() {
        let state = BpfPermissionState { uid: 2000, cap_bpf: false, cap_sys_admin: false, ..privileged_modern_state() };
        let err = explain_bpf_permission_error_with(eperm(), None, || state);
        require_explained(&err, &["uid 2000", "neither CAP_BPF nor CAP_SYS_ADMIN", "run it as root"]);
    }

    // bpf_permission_test.go::TestExplainBPFPermissionRootWithoutCapabilities
    #[test]
    fn explain_root_without_capabilities() {
        let state = BpfPermissionState { cap_bpf: false, cap_sys_admin: false, ..privileged_modern_state() };
        let err = explain_bpf_permission_error_with(eperm(), None, || state);
        require_explained(&err, &["runs as root without CAP_BPF and CAP_SYS_ADMIN", "dropped"]);
        assert!(!err.to_string().contains("run it as root"), "root process was told to run as root: {err}");
    }

    // bpf_permission_test.go::TestExplainBPFPermissionUserNamespace
    #[test]
    fn explain_user_namespace() {
        let state = BpfPermissionState { user_namespace: true, ..privileged_modern_state() };
        require_explained(&explain_bpf_permission_error_with(eperm(), None, || state), &["user namespace"]);
    }

    // bpf_permission_test.go::TestExplainBPFPermissionMemlockOnOldKernel
    #[test]
    fn explain_memlock_on_old_kernel() {
        let state = BpfPermissionState {
            release: "5.10.198-android12-9-g1234".into(),
            memlock_accounting: true,
            memlock_limit: 64 << 10,
            cap_sys_resource: false,
            ..privileged_modern_state()
        };
        let memlock_err = io::Error::other("setrlimit: operation not permitted");
        let err = explain_bpf_permission_error_with(eperm(), Some(&memlock_err), || state);
        require_explained(
            &err,
            &["Linux 5.10.198", "RLIMIT_MEMLOCK", "uid 0", "64 KiB", "setrlimit", "CAP_SYS_RESOURCE"],
        );
    }

    // bpf_permission_test.go::TestExplainBPFPermissionLeavesUnidentifiedCauses
    #[test]
    fn explain_leaves_unidentified_causes() {
        let err = explain_bpf_permission_error_with(eperm(), None, privileged_modern_state);
        assert!(!is_explained(&err));
        assert_eq!(err.to_string(), CILIUM_MAP_CREATE_EPERM);
        let err = explain_bpf_permission_error_with(io::Error::from_raw_os_error(libc::EINVAL), None, || {
            panic!("state read for a non-EPERM error")
        });
        assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
    }

    // bpf_permission_test.go::TestExplainBPFPermissionIsIdempotent
    #[test]
    fn explain_is_idempotent() {
        let state = BpfPermissionState { cap_bpf: false, cap_sys_admin: false, ..privileged_modern_state() };
        let once = explain_bpf_permission_error_with(eperm(), None, || state.clone());
        let text = once.to_string();
        let twice = explain_bpf_permission_error_with(once, None, || state);
        assert_eq!(twice.to_string(), text, "second explanation wrapped again");
    }

    #[test]
    fn explain_appends_memlock_error_on_accounting_kernel_without_cause() {
        let state = BpfPermissionState {
            release: "5.4.254-qgki".into(),
            memlock_accounting: true,
            memlock_known: false,
            ..privileged_modern_state()
        };
        let memlock_err = io::Error::other("setrlimit: operation not permitted");
        let err = explain_bpf_permission_error_with(eperm(), Some(&memlock_err), || state);
        assert_eq!(
            err.to_string(),
            "(creating map: map create: operation not permitted (MEMLOCK may be too low, consider rlimit.RemoveMemlock) \
             | remove memlock limit: setrlimit: operation not permitted)"
        );
        assert!(is_eperm(&err));
    }

    // bpf_permission.go:121-123 `E.Errors(err, E.Cause(memlockErr, ...))`, sing multi.go:24-38:
    // explaining the joined error again expands it and drops the repeated texts.
    #[test]
    fn explain_memlock_join_is_idempotent() {
        let state = BpfPermissionState {
            release: "5.4.254-qgki".into(),
            memlock_accounting: true,
            memlock_known: false,
            ..privileged_modern_state()
        };
        let memlock_err = io::Error::from_raw_os_error(libc::EPERM);
        let once = explain_bpf_permission_error_with(eperm(), Some(&memlock_err), || state.clone());
        let text = once.to_string();
        assert!(text.ends_with(&format!(" | remove memlock limit: {memlock_err})")), "{text}");
        let twice = explain_bpf_permission_error_with(once, Some(&memlock_err), || state);
        assert_eq!(twice.to_string(), text, "joined twice");
        assert!(is_eperm(&twice));
    }

    // bpf_permission_test.go::TestKernelChargesBPFToMemlock
    #[test]
    fn kernel_charges_bpf_to_memlock_releases() {
        for (release, want) in [
            ("4.14.186-perf+", true),
            ("4.19.157-android11", true),
            ("5.4.254-qgki", true),
            ("5.10.198-android12-9-g1234", true),
            ("5.11.0", false),
            ("5.15.148-android14-11", false),
            ("6.1.75-android14-11", false),
            ("6.18.44-fc-v64", false),
            ("unknown", false),
            ("", false),
        ] {
            assert_eq!(kernel_charges_bpf_to_memlock(release), want, "{release:?}");
        }
    }

    // bpf_permission_test.go::TestIsInitialUIDMap
    #[test]
    fn initial_uid_map() {
        for (content, want) in [
            ("         0          0 4294967295\n", true),
            ("         0     100000      65536\n", false),
            ("         0          0 4294967295\n      1000 1000 1\n", false),
            ("", false),
        ] {
            assert_eq!(is_initial_uid_map(content), want, "{content:?}");
        }
    }

    // bpf_permission_test.go::TestFormatMemlockLimit
    #[test]
    fn memlock_limit_format() {
        assert_eq!(format_memlock_limit(64 << 10), "64 KiB");
        assert_eq!(format_memlock_limit(8 << 20), "8 MiB");
        assert_eq!(format_memlock_limit(1000), "1000 bytes");
    }

    #[test]
    fn reads_this_process_state() {
        let state = read_bpf_permission_state();
        assert!(!state.release.is_empty());
    }
}

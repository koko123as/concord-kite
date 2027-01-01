//! Attaching a loaded program to a cgroup: `BPF_LINK_CREATE` first, the legacy
//! `BPF_PROG_ATTACH` when links are unavailable, with the policy that keeps shared hooks in
//! multi-program mode.
//!
//! Ported from reF1nd/sing-ebpf @ c897f17c110c:
//! - `internal/core/cgroup_attachment.go::{cgroupProgramLinkMechanism,
//!   cgroupProgramLinkCloseComplete, attachCgroupProgram, attachCgroupProgramShared,
//!   attachCgroupProgramWithPolicy, legacyCgroupProgramLink.{Close,IsClosed},
//!   cgroupLinkUnavailable}`
//! - `internal/core/loader.go::{attachProgramRaw, attachProgramRawMultiOnly,
//!   attachProgramRawWithMode (without the netd pass-through replacement, which only the
//!   interception backend uses), cgroupMultiAttachUnavailable, ErrCgroupHookOccupied,
//!   cgroupHookOccupiedError.Error}`
//! - `internal/core/map.go::linuxErrnoNotSupported`
//!
//! The `bpf(2)` calls sit behind [`CgroupOps`] so the decision logic is tested with fakes.

use std::io;
use std::sync::Arc;

use crate::kernel::{AttachPolicy, AttachType, CgroupLink};

/// map.go::linuxErrnoNotSupported (kernel-internal ENOTSUPP that leaks to userspace).
pub const ENOTSUPP: i32 = 524;

/// BPF_F_ALLOW_MULTI
pub const BPF_F_ALLOW_MULTI: u32 = 1 << 1;

/// loader.go::ErrCgroupHookOccupied
pub const ERR_CGROUP_HOOK_OCCUPIED: &str = "refusing to replace existing cgroup program owner";

impl AttachType {
    /// cilium `AttachType.String` (the name upstream errors print).
    pub fn cilium_name(self) -> &'static str {
        match self {
            AttachType::InetSockCreate => "CGroupInetSockCreate",
            AttachType::InetSockRelease => "CgroupInetSockRelease",
            AttachType::Inet4Connect => "CGroupInet4Connect",
            AttachType::Inet6Connect => "CGroupInet6Connect",
            AttachType::Udp4Sendmsg => "CGroupUDP4Sendmsg",
            AttachType::Udp6Sendmsg => "CGroupUDP6Sendmsg",
        }
    }

    /// Kernel `enum bpf_attach_type` value.
    pub fn kernel_value(self) -> u32 {
        match self {
            AttachType::InetSockCreate => 2,   // BPF_CGROUP_INET_SOCK_CREATE
            AttachType::Inet4Connect => 10,    // BPF_CGROUP_INET4_CONNECT
            AttachType::Inet6Connect => 11,    // BPF_CGROUP_INET6_CONNECT
            AttachType::Udp4Sendmsg => 14,     // BPF_CGROUP_UDP4_SENDMSG
            AttachType::Udp6Sendmsg => 15,     // BPF_CGROUP_UDP6_SENDMSG
            AttachType::InetSockRelease => 34, // BPF_CGROUP_INET_SOCK_RELEASE
        }
    }
}

fn errno_in(err: &io::Error, set: &[i32]) -> bool {
    errno_of(err).is_some_and(|e| set.contains(&e))
}

/// cgroup_attachment.go::cgroupLinkUnavailable
pub fn cgroup_link_unavailable(err: &io::Error) -> bool {
    errno_in(err, &[libc::EINVAL, libc::ENOSYS, libc::ENOTSUP, libc::EOPNOTSUPP, libc::EPERM, libc::EACCES, ENOTSUPP])
}

/// loader.go::cgroupMultiAttachUnavailable
pub fn cgroup_multi_attach_unavailable(err: &io::Error) -> bool {
    errno_in(err, &[libc::EINVAL, libc::EPERM, libc::ENOTSUP, libc::EOPNOTSUPP, ENOTSUPP])
}

/// A raw descriptor the ops hand out (cgroup directory, link). Closing is done through
/// [`CgroupOps::close_fd`] so fakes can observe it.
pub type Fd = i32;

/// The `bpf(2)` / file operations the attach logic needs (cilium `link.AttachRawLink`,
/// `link.RawAttachProgram`, `link.RawDetachProgram`, `link.QueryPrograms`, `os.Open`).
pub trait CgroupOps: Send + Sync {
    fn open_cgroup(&self, path: &str) -> io::Result<Fd>;
    /// `BPF_LINK_CREATE`; returns the link FD.
    fn link_create(&self, target: Fd, program: Fd, attach: AttachType) -> io::Result<Fd>;
    /// `BPF_PROG_ATTACH` with `flags`.
    fn prog_attach(&self, target: Fd, program: Fd, attach: AttachType, flags: u32) -> io::Result<()>;
    /// `BPF_PROG_DETACH`.
    fn prog_detach(&self, target: Fd, program: Fd, attach: AttachType) -> io::Result<()>;
    /// `BPF_PROG_QUERY`: attached program IDs.
    fn prog_query(&self, target: Fd, attach: AttachType) -> io::Result<Vec<u32>>;
    /// loader.go::describeCgroupProgram (`id=N name=…` or `id=N`).
    fn describe_program(&self, id: u32) -> String;
    fn close_fd(&self, fd: Fd) -> io::Result<()>;
}

/// loader.go::cgroupHookOccupiedError.Error
pub fn cgroup_hook_occupied_error(attach: AttachType, owners: &[String], detail: Option<&str>) -> String {
    let mut message = format!("{ERR_CGROUP_HOOK_OCCUPIED} on {}", attach.cilium_name());
    if !owners.is_empty() {
        message.push_str(&format!(" ({})", owners.join(", ")));
    }
    if let Some(detail) = detail {
        message.push_str(": ");
        message.push_str(detail);
    }
    message
}

/// cilium `*link.RawLink` on a cgroup: closing the link FD detaches.
pub struct RawCgroupLink {
    ops: Arc<dyn CgroupOps>,
    link: Option<Fd>,
    program: Option<Fd>,
}

impl CgroupLink for RawCgroupLink {
    fn close(&mut self) -> io::Result<()> {
        let mut result = Ok(());
        if let Some(fd) = self.link.take() {
            result = self.ops.close_fd(fd);
        }
        if let Some(fd) = self.program.take() {
            let _ = self.ops.close_fd(fd);
        }
        result
    }
    fn mechanism(&self) -> &'static str {
        "bpf_link"
    }
    fn program_fd(&self) -> i32 {
        self.program.unwrap_or(-1)
    }
}

/// cgroup_attachment.go::legacyCgroupProgramLink — keeps the cgroup open, and after a failed
/// detach keeps it for the retry.
pub struct LegacyCgroupLink {
    ops: Arc<dyn CgroupOps>,
    fallback_err: String,
    cgroup: Option<Fd>,
    program: Option<Fd>,
    attach: AttachType,
}

impl CgroupLink for LegacyCgroupLink {
    /// legacyCgroupProgramLink.Close — ENOENT / ESRCH mean already detached.
    fn close(&mut self) -> io::Result<()> {
        let Some(cgroup) = self.cgroup else {
            return Ok(());
        };
        if let Some(program) = self.program {
            if let Err(e) = self.ops.prog_detach(cgroup, program, self.attach) {
                if !matches!(e.raw_os_error(), Some(libc::ENOENT) | Some(libc::ESRCH)) {
                    return Err(e);
                }
            }
        }
        let close = self.ops.close_fd(cgroup);
        self.cgroup = None;
        if let Some(program) = self.program.take() {
            let _ = self.ops.close_fd(program);
        }
        close
    }
    fn is_closed(&self) -> bool {
        self.cgroup.is_none()
    }
    fn mechanism(&self) -> &'static str {
        "legacy_attach"
    }
    fn legacy_fallback_error(&self) -> Option<String> {
        Some(self.fallback_err.clone())
    }
    fn program_fd(&self) -> i32 {
        self.program.unwrap_or(-1)
    }
}

/// loader.go::attachProgramRawMultiOnly / attachProgramRaw (`attachProgramRawWithMode` with
/// `replacePassThrough = false`).
fn attach_program_raw(
    ops: &dyn CgroupOps,
    target: Fd,
    program: Fd,
    attach: AttachType,
    policy: AttachPolicy,
) -> io::Result<()> {
    let multi = ops.prog_attach(target, program, attach, BPF_F_ALLOW_MULTI);
    let multi_err = match multi {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };
    if policy == AttachPolicy::Shared || !cgroup_multi_attach_unavailable(&multi_err) {
        return Err(multi_err);
    }
    // An unflagged attach replaces the current exclusive owner, so it is attempted only on a hook
    // known to be empty (or one that cannot be queried, the historical fallback).
    if let Ok(owners) = ops.prog_query(target, attach) {
        if !owners.is_empty() {
            let owners: Vec<String> = owners.iter().map(|id| ops.describe_program(*id)).collect();
            return Err(io::Error::other(cgroup_hook_occupied_error(attach, &owners, None)));
        }
    }
    ops.prog_attach(target, program, attach, 0)
}

/// cgroup_attachment.go::attachCgroupProgramWithPolicy. `program` is the loaded program FD; it is
/// owned by the returned link, or closed on failure.
pub fn attach_cgroup_program(
    ops: Arc<dyn CgroupOps>,
    path: &str,
    program: Fd,
    attach: AttachType,
    policy: AttachPolicy,
) -> io::Result<Box<dyn CgroupLink>> {
    let cgroup = match ops.open_cgroup(path) {
        Ok(fd) => fd,
        Err(e) => {
            let _ = ops.close_fd(program);
            return Err(e);
        }
    };
    let link_err = match ops.link_create(cgroup, program, attach) {
        Ok(link) => {
            let _ = ops.close_fd(cgroup);
            return Ok(Box::new(RawCgroupLink { ops, link: Some(link), program: Some(program) }));
        }
        Err(e) => e,
    };
    if !cgroup_link_unavailable(&link_err) {
        let _ = ops.close_fd(cgroup);
        let _ = ops.close_fd(program);
        return Err(link_err);
    }
    if let Err(e) = attach_program_raw(ops.as_ref(), cgroup, program, attach, policy) {
        let _ = ops.close_fd(cgroup);
        let _ = ops.close_fd(program);
        return Err(join_link_and_attach_errors(link_err, e));
    }
    Ok(Box::new(LegacyCgroupLink {
        ops,
        fallback_err: link_err.to_string(),
        cgroup: Some(cgroup),
        program: Some(program),
        attach,
    }))
}

/// cgroup_attachment.go `E.Errors(linkErr, err)` through [`crate::error::join`] (sing
/// multi.go:24-38): a nested multi-error expanded, a repeated text dropped (one error is itself),
/// else `(a | b)`. The attach error's errno and kind stay reachable as before.
fn join_link_and_attach_errors(link_err: io::Error, attach_err: io::Error) -> io::Error {
    let (kind, code) = (attach_err.kind(), attach_err.raw_os_error());
    let joined = crate::error::join([Some(link_err), Some(attach_err)]).unwrap_or_else(|| io::Error::from(kind));
    match code {
        Some(code) => io::Error::new(kind, ErrnoMessage { code, message: joined.to_string() }),
        None => io::Error::new(kind, joined.to_string()),
    }
}

/// An error message that still answers which errno caused it ([`errno_of`]).
#[derive(Debug)]
pub struct ErrnoMessage {
    pub code: i32,
    pub message: String,
}

impl std::fmt::Display for ErrnoMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ErrnoMessage {}

/// The errno of an error, also through an [`ErrnoMessage`] wrapper.
pub fn errno_of(err: &io::Error) -> Option<i32> {
    err.raw_os_error().or_else(|| err.get_ref().and_then(|e| e.downcast_ref::<ErrnoMessage>()).map(|e| e.code))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Fake {
        link_err: Option<i32>,
        /// errno per attach flag value; absent = success.
        attach_err: Vec<(u32, i32)>,
        detach_errs: Mutex<Vec<i32>>,
        owners: Vec<u32>,
        log: Mutex<Vec<String>>,
        next_fd: Mutex<i32>,
    }

    impl Fake {
        fn log(&self) -> Vec<String> {
            self.log.lock().unwrap().clone()
        }
        fn push(&self, s: String) {
            self.log.lock().unwrap().push(s);
        }
    }

    impl CgroupOps for Fake {
        fn open_cgroup(&self, _path: &str) -> io::Result<Fd> {
            let mut n = self.next_fd.lock().unwrap();
            *n += 1;
            Ok(100 + *n)
        }
        fn link_create(&self, _t: Fd, _p: Fd, _a: AttachType) -> io::Result<Fd> {
            self.push("link".into());
            match self.link_err {
                Some(e) => Err(io::Error::from_raw_os_error(e)),
                None => Ok(200),
            }
        }
        fn prog_attach(&self, _t: Fd, _p: Fd, _a: AttachType, flags: u32) -> io::Result<()> {
            self.push(format!("attach {flags}"));
            match self.attach_err.iter().find(|(f, _)| *f == flags) {
                Some((_, e)) => Err(io::Error::from_raw_os_error(*e)),
                None => Ok(()),
            }
        }
        fn prog_detach(&self, _t: Fd, _p: Fd, _a: AttachType) -> io::Result<()> {
            self.push("detach".into());
            match self.detach_errs.lock().unwrap().pop() {
                Some(e) => Err(io::Error::from_raw_os_error(e)),
                None => Ok(()),
            }
        }
        fn prog_query(&self, _t: Fd, _a: AttachType) -> io::Result<Vec<u32>> {
            Ok(self.owners.clone())
        }
        fn describe_program(&self, id: u32) -> String {
            format!("id={id} name=connect4_inet4_connect_4_19_v")
        }
        fn close_fd(&self, fd: Fd) -> io::Result<()> {
            self.push(format!("close {fd}"));
            Ok(())
        }
    }

    fn attach(fake: &Arc<Fake>, policy: AttachPolicy) -> io::Result<Box<dyn CgroupLink>> {
        attach_cgroup_program(fake.clone(), "/sys/fs/cgroup", 7, AttachType::Inet4Connect, policy)
    }

    fn attaches(fake: &Fake) -> Vec<String> {
        fake.log().into_iter().filter(|l| l.starts_with("attach")).collect()
    }

    // cgroup_attachment_test.go::TestCgroupProgramLinkMechanism
    #[test]
    fn cgroup_program_link_mechanism() {
        let fake = Arc::new(Fake::default());
        assert_eq!(attach(&fake, AttachPolicy::Shared).unwrap().mechanism(), "bpf_link");
        let fake = Arc::new(Fake { link_err: Some(libc::EINVAL), ..Default::default() });
        let link = attach(&fake, AttachPolicy::Shared).unwrap();
        assert_eq!(link.mechanism(), "legacy_attach");
        assert_eq!(link.legacy_fallback_error().unwrap(), io::Error::from_raw_os_error(libc::EINVAL).to_string());
    }

    // cgroup_attachment_test.go::TestLegacyCgroupProgramLinkRetainsTargetAfterDetachFailure
    #[test]
    fn legacy_link_retains_target_after_detach_failure() {
        let fake = Arc::new(Fake { link_err: Some(libc::EINVAL), ..Default::default() });
        let mut link = attach(&fake, AttachPolicy::AllowExclusive).unwrap();
        fake.detach_errs.lock().unwrap().push(libc::EBUSY);
        let err = link.close().unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EBUSY));
        assert!(!link.is_closed(), "legacy cgroup target was discarded after a failed detach");
        assert!(!fake.log().iter().any(|l| l == "close 101"), "cgroup closed after a failed detach");
        link.close().unwrap();
        assert!(link.is_closed());
        assert!(fake.log().iter().any(|l| l == "close 101"));
        // Idempotent.
        link.close().unwrap();
    }

    #[test]
    fn legacy_detach_enoent_counts_as_detached() {
        let fake = Arc::new(Fake { link_err: Some(libc::EINVAL), ..Default::default() });
        let mut link = attach(&fake, AttachPolicy::AllowExclusive).unwrap();
        fake.detach_errs.lock().unwrap().push(libc::ENOENT);
        link.close().unwrap();
        assert!(link.is_closed());
    }

    // cgroup_attachment_test.go::TestSharedCgroupAttachNeverUsesExclusiveFallback
    #[test]
    fn shared_attach_never_uses_exclusive_fallback() {
        let fake = Arc::new(Fake {
            link_err: Some(libc::EPERM),
            attach_err: vec![(BPF_F_ALLOW_MULTI, libc::EPERM)],
            ..Default::default()
        });
        let err = match attach(&fake, AttachPolicy::Shared) {
            Ok(_) => panic!("shared cgroup attach succeeded through an exclusive attachment"),
            Err(e) => e,
        };
        assert_eq!(errno_of(&err), Some(libc::EPERM), "{err}");
        assert_eq!(attaches(&fake), vec![format!("attach {BPF_F_ALLOW_MULTI}")]);
        assert!(fake.log().iter().any(|l| l == "close 7"), "program not closed on failure");
    }

    // cgroup_attachment.go `E.Errors(linkErr, err)`, sing multi.go:24-38: two texts are
    // `(a | b)` with the attach errno; the same text twice is that one error.
    #[test]
    fn link_and_attach_errors_join_like_sing() {
        let fake = Arc::new(Fake {
            link_err: Some(libc::EINVAL),
            attach_err: vec![(BPF_F_ALLOW_MULTI, libc::EPERM)],
            ..Default::default()
        });
        let err = attach(&fake, AttachPolicy::Shared).err().expect("both attaches fail");
        let (einval, eperm) = (io::Error::from_raw_os_error(libc::EINVAL), io::Error::from_raw_os_error(libc::EPERM));
        assert_eq!(err.to_string(), format!("({einval} | {eperm})"));
        assert_eq!(errno_of(&err), Some(libc::EPERM));
        let same = Arc::new(Fake {
            link_err: Some(libc::EPERM),
            attach_err: vec![(BPF_F_ALLOW_MULTI, libc::EPERM)],
            ..Default::default()
        });
        let err = attach(&same, AttachPolicy::Shared).err().expect("both attaches fail");
        assert_eq!(err.to_string(), eperm.to_string(), "a repeated text is dropped");
        assert_eq!(errno_of(&err), Some(libc::EPERM));
    }

    // cgroup_attachment_test.go::TestSharedCgroupAttachUsesLegacyMulti
    #[test]
    fn shared_attach_uses_legacy_multi() {
        let fake = Arc::new(Fake { link_err: Some(libc::EINVAL), ..Default::default() });
        let mut link = attach(&fake, AttachPolicy::Shared).unwrap();
        assert_eq!(link.mechanism(), "legacy_attach");
        link.close().unwrap();
        assert_eq!(attaches(&fake), vec![format!("attach {BPF_F_ALLOW_MULTI}")]);
    }

    // cgroup_attachment_test.go::TestExclusiveCgroupAttachKeepsLegacyFallbackOnEmptyHook
    #[test]
    fn exclusive_attach_keeps_legacy_fallback_on_empty_hook() {
        let fake = Arc::new(Fake {
            link_err: Some(libc::EINVAL),
            attach_err: vec![(BPF_F_ALLOW_MULTI, libc::EINVAL)],
            ..Default::default()
        });
        let mut link = attach(&fake, AttachPolicy::AllowExclusive).unwrap();
        link.close().unwrap();
        assert_eq!(attaches(&fake), vec![format!("attach {BPF_F_ALLOW_MULTI}"), "attach 0".to_string()]);
    }

    // loader.go::attachProgramRawWithMode: an occupied hook is never replaced without
    // replacePassThrough.
    #[test]
    fn exclusive_attach_refuses_occupied_hook() {
        let fake = Arc::new(Fake {
            link_err: Some(libc::EINVAL),
            attach_err: vec![(BPF_F_ALLOW_MULTI, libc::EPERM)],
            owners: vec![33],
            ..Default::default()
        });
        let err = match attach(&fake, AttachPolicy::AllowExclusive) {
            Ok(_) => panic!("occupied hook was replaced"),
            Err(e) => e,
        };
        assert_eq!(
            err.to_string(),
            format!(
                "({} | refusing to replace existing cgroup program owner on CGroupInet4Connect (id=33 name=connect4_inet4_connect_4_19_v))",
                io::Error::from_raw_os_error(libc::EINVAL)
            )
        );
        assert_eq!(attaches(&fake), vec![format!("attach {BPF_F_ALLOW_MULTI}")]);
    }

    #[test]
    fn link_errors_other_than_unavailable_are_returned() {
        let fake = Arc::new(Fake { link_err: Some(libc::EBADF), ..Default::default() });
        let err = match attach(&fake, AttachPolicy::AllowExclusive) {
            Ok(_) => panic!("attach succeeded"),
            Err(e) => e,
        };
        assert_eq!(err.raw_os_error(), Some(libc::EBADF));
        assert!(attaches(&fake).is_empty());
    }

    #[test]
    fn unavailable_errno_sets() {
        for e in [libc::EINVAL, libc::ENOSYS, libc::EOPNOTSUPP, libc::EPERM, libc::EACCES, ENOTSUPP] {
            assert!(cgroup_link_unavailable(&io::Error::from_raw_os_error(e)), "{e}");
        }
        assert!(!cgroup_link_unavailable(&io::Error::from_raw_os_error(libc::EBADF)));
        assert!(!cgroup_multi_attach_unavailable(&io::Error::from_raw_os_error(libc::EACCES)));
        assert!(!cgroup_multi_attach_unavailable(&io::Error::from_raw_os_error(libc::ENOSYS)));
    }
}

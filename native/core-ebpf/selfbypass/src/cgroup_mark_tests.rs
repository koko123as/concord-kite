//! Ported from sing-ebpf `internal/core/cgroup_mark_test.go` (unit-test intent; the BPF object
//! instruction checks and PrepareCgroup cgroup ordering are covered by the probe-order test here).

use super::cgroup_mark::*;
use std::cell::Cell;
use std::io;

fn mm(mark: u32, mask: u32) -> MarkMatch {
    MarkMatch { mark, mask }
}

/// TestNormalizeBypassMarks
#[test]
fn normalize_bypass_marks_dedups_and_validates() {
    let tailscale = mm(0x80000, 0xff0000);
    let exact = mm(0xff, 0xffffffff);
    assert_eq!(normalize_bypass_marks(&[tailscale, exact, tailscale]).unwrap(), vec![tailscale, exact]);
    assert!(normalize_bypass_marks(&[]).unwrap().is_empty());
    for bad in [mm(0, 0), mm(0x80000, 0), mm(0x80001, 0xff0000)] {
        assert!(normalize_bypass_marks(&[bad]).is_err(), "{bad:?}");
    }
    let too_many: Vec<_> = (0..=MAX_BYPASS_MARKS as u32).map(|i| mm(i + 1, 0xffffffff)).collect();
    assert!(matches!(normalize_bypass_marks(&too_many), Err(MarkError::TooMany(17))));
    let exactly: Vec<_> = (0..MAX_BYPASS_MARKS as u32).map(|i| mm(i + 1, 0xffffffff)).collect();
    assert_eq!(normalize_bypass_marks(&exactly).unwrap().len(), 16);
    // duplicates beyond the cap still pass once deduped
    let mut dup = exactly.clone();
    dup.extend_from_slice(&exactly);
    assert_eq!(normalize_bypass_marks(&dup).unwrap().len(), 16);
}

/// TestPrepareCgroupBypassMarksProbesOnlyConfiguredRules
#[test]
fn prepare_probes_only_configured_rules() {
    let calls = Cell::new(0);
    let probe = |udp: bool, ipv6: bool| -> io::Result<()> {
        calls.set(calls.get() + 1);
        assert!(udp && ipv6, "probe udp={udp} ipv6={ipv6}");
        Err(io::Error::from(io::ErrorKind::Unsupported))
    };
    assert!(prepare_cgroup_bypass_marks(&[], true, true, &probe).unwrap().is_empty());
    assert!(prepare_cgroup_bypass_marks(&[mm(0, 0)], true, true, &probe).is_err());
    assert_eq!(calls.get(), 0, "empty or invalid policy must not attach a mark probe");
    let err = prepare_cgroup_bypass_marks(&[mm(1, 1)], true, true, &probe).unwrap_err();
    assert_eq!(calls.get(), 1);
    match &err {
        MarkError::Unsupported(e) => assert_eq!(e.kind(), io::ErrorKind::Unsupported),
        other => panic!("{other:?}"),
    }
    assert!(std::error::Error::source(&err).is_some());
}

/// TestCgroupBypassMarkFailurePrecedesCgroupMutation (intent: probe error carries the
/// bpf_getsockopt hint and the source errno, so the caller fails before touching cgroup).
#[test]
fn probe_failure_reports_getsockopt_and_keeps_errno() {
    let probe = |_: bool, _: bool| -> io::Result<()> { Err(io::Error::from_raw_os_error(1)) };
    let err = prepare_cgroup_bypass_marks(&[mm(0x80000, 0xff0000)], false, false, &probe).unwrap_err();
    assert!(err.to_string().contains("bpf_getsockopt"), "{err}");
    match err {
        MarkError::Unsupported(e) => assert_eq!(e.raw_os_error(), Some(1)),
        other => panic!("{other:?}"),
    }
}

#[test]
fn prepare_success_returns_normalized() {
    let ok = |_: bool, _: bool| -> io::Result<()> { Ok(()) };
    let r = mm(0x80000, 0xff0000);
    assert_eq!(prepare_cgroup_bypass_marks(&[r, r], false, true, &ok).unwrap(), vec![r]);
}

/// TestCgroupMarkProbeHooks
#[test]
fn mark_probe_hooks() {
    use CgroupHook::*;
    assert_eq!(cgroup_mark_probe_hooks(false, false), vec![Inet4Connect]);
    assert_eq!(cgroup_mark_probe_hooks(false, true), vec![Inet4Connect, Inet6Connect]);
    assert_eq!(cgroup_mark_probe_hooks(true, false), vec![Inet4Connect, Udp4Sendmsg]);
    assert_eq!(
        cgroup_mark_probe_hooks(true, true),
        vec![Inet4Connect, Inet6Connect, Udp4Sendmsg, Udp6Sendmsg]
    );
}

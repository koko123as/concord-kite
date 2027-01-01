//! Privileged cgroup mark test on the real kernel, from sing-ebpf c897f17c110c
//! `internal/core/cgroup_mark_integration_test.go`; see [`crate::priv_test_support`] for how to
//! run it. `KITE_EBPF_TEST_CGROUP_MARK=required|unsupported` pins the expected probe outcome
//! (upstream `SING_EBPF_TEST_CGROUP_MARK`).
//!
//! Upstream's second half calls `PrepareCgroup` (the cgroup interception backend, B1c, not in
//! this crate): with bypass marks it must fail with `ErrNotSupported` before touching the
//! configured cgroup, without marks it must reach the path check (`ENOENT`). Here the same
//! ordering is asserted on [`prepare_cgroup_bypass_marks`], the step `PrepareCgroup` runs
//! first: with marks the real probe's `Unsupported` comes back, without marks the probe is
//! never consulted. The `PrepareCgroup` half moves to B1c with its backend.

use super::*;
use crate::priv_test_support::require_ebpf_integration;
use crate::real::SysMarkProbe;
use std::cell::Cell;

// cgroup_mark_integration_test.go::TestCgroupBypassMarkCapabilityIntegration
#[test]
#[ignore = "root, CAP_BPF, cgroup v2; KITE_EBPF_PRIV=1 --test-threads=1"]
fn cgroup_bypass_mark_capability() {
    if !require_ebpf_integration("verify cgroup SO_MARK operation and hook availability") {
        return;
    }
    for udp in [false, true] {
        let name = if udp { "tcp_udp" } else { "tcp" };
        let result = SysMarkProbe.probe(udp, true);
        let not_supported = |e: &io::Error| e.kind() == io::ErrorKind::Unsupported;
        match std::env::var("KITE_EBPF_TEST_CGROUP_MARK").as_deref() {
            Ok("required") => {
                if let Err(e) = &result {
                    panic!("{name}: {e}");
                }
            }
            Ok("unsupported") => {
                assert!(
                    result.as_ref().is_err_and(not_supported),
                    "{name}: unsupported guest: probe returned {result:?}"
                );
            }
            _ => {
                if let Err(e) = &result {
                    assert!(not_supported(e), "{name}: {e}");
                }
            }
        }
        if result.is_ok() {
            continue;
        }
        // Mark bypass must fail before accessing the configured cgroup.
        let marks = [MarkMatch { mark: 1, mask: 1 }];
        match prepare_cgroup_bypass_marks(&marks, udp, true, &SysMarkProbe) {
            Err(MarkError::Unsupported(e)) => assert!(not_supported(&e), "{name}: {e}"),
            other => panic!("{name}: mark preparation = {other:?}"),
        }
        // Without marks the ordinary backend never needs SO_MARK.
        let probed = Cell::new(false);
        let probe = |_: bool, _: bool| -> io::Result<()> {
            probed.set(true);
            Err(io::Error::new(io::ErrorKind::Unsupported, "probed"))
        };
        let unmarked = prepare_cgroup_bypass_marks(&[], udp, true, &probe);
        assert!(
            matches!(unmarked, Ok(ref v) if v.is_empty()) && !probed.get(),
            "{name}: unmarked backend must not require SO_MARK"
        );
    }
}

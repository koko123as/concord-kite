//! cgroup fwmark bypass policy preparation.
//!
//! Ported from sing-ebpf `internal/core/cgroup_mark.go` (`prepareCgroupBypassMarks`),
//! `cgroup_abi.go` (`MarkMatch`, `MaxBypassMarks`/`MaxCgroupBypassMarks`) and
//! `cgroup_mark_probe.go` (`cgroupMarkProbeHooks`). The kernel capability check
//! (`probeCgroupMarkSupport`: bpf_getsockopt(SO_MARK) on connect/sendmsg hooks) sits behind
//! [`MarkProbe`] so tests use fakes.

use std::collections::HashSet;
use std::fmt;
use std::io;

/// sing-ebpf `cgroup_abi.go::MaxBypassMarks`.
pub const MAX_BYPASS_MARKS: usize = 16;
/// sing-ebpf `cgroup_abi.go::MaxCgroupBypassMarks` (== `MaxBypassMarks`).
pub const MAX_CGROUP_BYPASS_MARKS: usize = MAX_BYPASS_MARKS;

/// sing-ebpf `cgroup_abi.go::MarkMatch`: bypass when `(SO_MARK & mask) == mark`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MarkMatch {
    pub mark: u32,
    pub mask: u32,
}

/// cgroup attach points the mark probe must cover (cilium `AttachCGroup*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CgroupHook {
    Inet4Connect,
    Inet6Connect,
    Udp4Sendmsg,
    Udp6Sendmsg,
}

/// sing-ebpf `cgroup_mark_probe.go::cgroupMarkProbeHooks`.
pub fn cgroup_mark_probe_hooks(enable_udp: bool, enable_ipv6: bool) -> Vec<CgroupHook> {
    let mut hooks = vec![CgroupHook::Inet4Connect];
    if enable_ipv6 {
        hooks.push(CgroupHook::Inet6Connect);
    }
    if enable_udp {
        hooks.push(CgroupHook::Udp4Sendmsg);
        if enable_ipv6 {
            hooks.push(CgroupHook::Udp6Sendmsg);
        }
    }
    hooks
}

/// Kernel check: can cgroup connect/sendmsg programs read the socket mark via
/// bpf_getsockopt(SO_MARK)? Stand-in for sing-ebpf `probeCgroupMarkSupport` /
/// the `probeCgroupGetsockopt` test seam.
pub trait MarkProbe {
    fn probe(&self, enable_udp: bool, enable_ipv6: bool) -> io::Result<()>;
}

impl<F: Fn(bool, bool) -> io::Result<()>> MarkProbe for F {
    fn probe(&self, enable_udp: bool, enable_ipv6: bool) -> io::Result<()> {
        self(enable_udp, enable_ipv6)
    }
}

#[derive(Debug)]
pub enum MarkError {
    ZeroMask,
    MarkOutsideMask,
    TooMany(usize),
    /// Probe failed; source error preserved (Go `E.Cause`, `errors.Is` still works).
    Unsupported(io::Error),
}

impl fmt::Display for MarkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MarkError::ZeroMask => f.write_str("invalid eBPF bypass mark: mask must be non-zero"),
            MarkError::MarkOutsideMask => {
                f.write_str("invalid eBPF bypass mark: mark has bits outside mask")
            }
            MarkError::TooMany(n) => write!(
                f,
                "eBPF bypass mark policy exceeds maximum entries: {n} > {MAX_BYPASS_MARKS}"
            ),
            MarkError::Unsupported(e) => write!(
                f,
                "cgroup bypass mark requires bpf_getsockopt(SO_MARK) on the selected connect/sendmsg hooks (Linux 5.12+ or a backport): {e}"
            ),
        }
    }
}

impl std::error::Error for MarkError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            MarkError::Unsupported(e) => Some(e),
            _ => None,
        }
    }
}

/// sing-ebpf `cgroup_mark.go::normalizeBypassMarks`.
///
/// Pure-function copy of the port already in `core-ebpf-config`
/// (`config.rs::normalize_bypass_marks`), kept local so this crate stays dependency-free.
/// Order-preserving dedup; rejects zero masks and marks with bits outside the mask.
pub fn normalize_bypass_marks(rules: &[MarkMatch]) -> Result<Vec<MarkMatch>, MarkError> {
    let mut normalized = Vec::with_capacity(rules.len());
    let mut seen = HashSet::with_capacity(rules.len());
    for rule in rules {
        if rule.mask == 0 {
            return Err(MarkError::ZeroMask);
        }
        if rule.mark & !rule.mask != 0 {
            return Err(MarkError::MarkOutsideMask);
        }
        if seen.insert(*rule) {
            normalized.push(*rule);
        }
    }
    if normalized.len() > MAX_CGROUP_BYPASS_MARKS {
        return Err(MarkError::TooMany(normalized.len()));
    }
    Ok(normalized)
}

/// sing-ebpf `cgroup_mark.go::prepareCgroupBypassMarks`.
///
/// Normalizes first; the kernel probe only runs for a valid, non-empty policy, and must be
/// called before any cgroup is touched (callers rely on this ordering).
pub fn prepare_cgroup_bypass_marks(
    rules: &[MarkMatch],
    enable_udp: bool,
    enable_ipv6: bool,
    probe: &dyn MarkProbe,
) -> Result<Vec<MarkMatch>, MarkError> {
    let normalized = normalize_bypass_marks(rules)?;
    if normalized.is_empty() {
        return Ok(normalized);
    }
    probe.probe(enable_udp, enable_ipv6).map_err(MarkError::Unsupported)?;
    Ok(normalized)
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
#[path = "cgroup_mark_integration_tests.rs"]
mod integration_tests;

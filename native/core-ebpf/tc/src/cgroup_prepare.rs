//! A3 R: `PrepareCgroup`'s checks before it opens the cgroup (sing-ebpf 57b271b
//! `internal/core/cgroup_backend.go:152-220`, `cgroup_policy_runtime.go::validateCgroupMapCapacity`,
//! `cgroup_netns.go::prepareCgroupNetnsFilter`, `redirect_address.go::cgroupUDPTimeoutSeconds`).
//!
//! The kernel probes (netns cookie helper, `SO_NETNS_COOKIE`, the bypass-mark probe, the LPM gate,
//! `/proc/self/mountinfo`) are behind [`CgroupPrepareProbes`]; this module keeps the order and the
//! texts. What comes after (open, slot, file lock, stale detach, feature probes, maps) is the
//! attachment / map part.
//!
//! Behaviour list (each has a test in `cgroup_prepare_tests.rs`):
//! - R1 every map capacity must be 1..=MaxConfigurableMapCapacity: `invalid eBPF <name> map
//!   capacity: <v>` (cgroup_policy_runtime.go:12-25). Go walks a map literal, so which bad entry is
//!   named is random there; decision: fixed order tcp_redirect, udp_redirect, udp_peer, udp_flow,
//!   socket_bypass (NetProxy writes no capacity, so only the defaults are reached; deterministic
//!   text keeps the diagnostics stable).
//! - R2 the netns filter is resolved before anything is opened (:160-165): off → cookie 0; on →
//!   the helper probe (`cgroup netns filter requires bpf_get_netns_cookie for socket-address
//!   programs (Linux 5.7+ or a backport): …`), then the listener's cookie when non-zero, else
//!   `SO_NETNS_COOKIE` (`cgroup netns filter requires SO_NETNS_COOKIE: …`), and a zero cookie is
//!   refused (cgroup_netns.go:38-56).
//! - R3 the bypass marks are prepared next (:166-169, `prepareCgroupBypassMarks`).
//! - R4 the IPv4 redirect is masked, must be IPv4 (`invalid IPv4 eBPF redirect address: …`) and
//!   pass ValidateRedirectPrefix (:170-178).
//! - R5 the IPv6 redirect is masked, must be IPv6 and not 4-in-6 (`invalid IPv6 eBPF redirect
//!   address: …`) and pass ValidateRedirectPrefix (:179-187).
//! - R6 `missing eBPF redirect address` (neither), `missing IPv6 eBPF redirect address` (IPv6 on
//!   without one), `eBPF cgroup backend has no enabled address family` (no IPv4, IPv6 off)
//!   (:188-196).
//! - R7 with UDP the timeout must be ≥ 5s (`invalid local cgroup UDP timeout: <Go duration>`),
//!   rounded up to whole seconds, at most u32 (`local cgroup UDP timeout is too large: …`);
//!   without UDP it is 0 and not checked (:197-203, redirect_address.go:16, :67-79).
//! - R8 the UID policy size passes the LPM gate under scope `UID` (:204-207).
//! - R9 an empty path is the detected cgroup2 root (:208-213).

/// The bypass mark rule the checks take (re-exported for the listener).
pub use core_ebpf_abi::MarkMatch;
use core_ebpf_config::duration::format_duration;
use core_ebpf_config::prefix::Prefix;
use core_ebpf_config::redirect::validate_redirect_prefix;
use std::net::IpAddr;

use crate::error::TcError;

/// cgroup_abi.go:31 `MaxConfigurableMapCapacity`.
pub const MAX_CONFIGURABLE_MAP_CAPACITY: u32 = 1 << 20;
/// redirect_address.go:16 `minEBPFUDPTimeout`, nanoseconds.
pub const MIN_EBPF_UDP_TIMEOUT_NS: i64 = 5_000_000_000;

/// cgroup_abi.go:105-111 `CgroupMapCapacity`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CgroupCapacity {
    pub tcp_redirect: u32,
    pub udp_redirect: u32,
    pub udp_peer: u32,
    pub udp_flow: u32,
    pub socket_bypass: u32,
}

/// The `CgroupConfig` fields the checks read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CgroupPrepareConfig {
    pub path: String,
    pub redirect_ipv4: Option<Prefix>,
    pub redirect_ipv6: Option<Prefix>,
    pub enable_ipv6: bool,
    pub enable_udp: bool,
    /// nanoseconds (`time.Duration`)
    pub udp_timeout_ns: i64,
    pub capacity: CgroupCapacity,
    pub filter_netns: bool,
    /// the listener's netns cookie (0 when unknown)
    pub netns_cookie: u64,
    pub bypass_marks: Vec<MarkMatch>,
    /// `len(policy.uidEntries)`
    pub uid_entries: usize,
}

/// What the checks hand on to the rest of `PrepareCgroup`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CgroupPrepared {
    pub path: String,
    pub netns_cookie: u64,
    pub bypass_marks: Vec<MarkMatch>,
    pub redirect_ipv4: Option<Prefix>,
    pub redirect_ipv6: Option<Prefix>,
    pub udp_timeout_seconds: u32,
}

/// The kernel and file probes the checks need.
pub trait CgroupPrepareProbes {
    /// `probeCgroupNetnsCookie`
    fn probe_netns_cookie_helper(&self) -> Result<(), String>;
    /// `readCgroupNetnsCookie` (`SO_NETNS_COOKIE`)
    fn read_netns_cookie(&self) -> Result<u64, String>;
    /// `prepareCgroupBypassMarks(rules, enableUDP, enableIPv6)`
    fn prepare_bypass_marks(
        &self,
        rules: &[MarkMatch],
        enable_udp: bool,
        enable_ipv6: bool,
    ) -> Result<Vec<MarkMatch>, String>;
    /// `checkLPMTriePolicyCompatibility(scope, entries)`
    fn check_lpm(&self, scope: &str, entries: usize) -> Result<(), String>;
    /// `DetectCgroup2Root()`
    fn detect_cgroup2_root(&self) -> Result<String, String>;
}

/// cgroup_policy_runtime.go:12-25 (R1).
pub fn validate_cgroup_map_capacity(c: &CgroupCapacity) -> Result<(), String> {
    for (name, value) in [
        ("tcp_redirect", c.tcp_redirect),
        ("udp_redirect", c.udp_redirect),
        ("udp_peer", c.udp_peer),
        ("udp_flow", c.udp_flow),
        ("socket_bypass", c.socket_bypass),
    ] {
        if value == 0 || value > MAX_CONFIGURABLE_MAP_CAPACITY {
            return Err(format!("invalid eBPF {name} map capacity: {value}"));
        }
    }
    Ok(())
}

/// cgroup_netns.go:38-56 (R2).
pub fn prepare_cgroup_netns_filter(
    enabled: bool,
    listener_cookie: u64,
    probes: &dyn CgroupPrepareProbes,
) -> Result<u64, String> {
    if !enabled {
        return Ok(0);
    }
    probes.probe_netns_cookie_helper().map_err(|e| {
        format!("cgroup netns filter requires bpf_get_netns_cookie for socket-address programs (Linux 5.7+ or a backport): {e}")
    })?;
    if listener_cookie != 0 {
        return Ok(listener_cookie);
    }
    let cookie =
        probes.read_netns_cookie().map_err(|e| format!("cgroup netns filter requires SO_NETNS_COOKIE: {e}"))?;
    if cookie == 0 {
        return Err("cgroup netns filter received a zero network namespace cookie".into());
    }
    Ok(cookie)
}

/// redirect_address.go:67-79 `cgroupUDPTimeoutSeconds` (R7).
pub fn cgroup_udp_timeout_seconds(timeout_ns: i64) -> Result<u32, String> {
    if timeout_ns < MIN_EBPF_UDP_TIMEOUT_NS {
        return Err(format!("invalid local cgroup UDP timeout: {}", format_duration(timeout_ns)));
    }
    let mut seconds = (timeout_ns / 1_000_000_000) as u64;
    if timeout_ns % 1_000_000_000 != 0 {
        seconds += 1;
    }
    if seconds > u64::from(u32::MAX) {
        return Err(format!("local cgroup UDP timeout is too large: {}", format_duration(timeout_ns)));
    }
    Ok(seconds as u32)
}

/// cgroup_backend.go:152-213 (R1–R9), in upstream order.
pub fn prepare_cgroup_checks(
    config: &CgroupPrepareConfig,
    probes: &dyn CgroupPrepareProbes,
) -> Result<CgroupPrepared, TcError> {
    validate_cgroup_map_capacity(&config.capacity).map_err(TcError::invalid)?;
    let netns_cookie =
        prepare_cgroup_netns_filter(config.filter_netns, config.netns_cookie, probes).map_err(TcError::kernel)?;
    let bypass_marks = probes
        .prepare_bypass_marks(&config.bypass_marks, config.enable_udp, config.enable_ipv6)
        .map_err(TcError::invalid)?;
    let redirect_ipv4 = match config.redirect_ipv4 {
        None => None,
        Some(p) => {
            let p = p.masked();
            if !p.is_4() {
                return Err(TcError::invalid(format!("invalid IPv4 eBPF redirect address: {p}")));
            }
            validate_redirect_prefix(&p).map_err(|e| TcError::invalid(e.to_string()))?;
            Some(p)
        }
    };
    let redirect_ipv6 = match config.redirect_ipv6 {
        None => None,
        Some(p) => {
            let p = p.masked();
            if !matches!(p.addr(), IpAddr::V6(_)) || p.is_4in6() {
                return Err(TcError::invalid(format!("invalid IPv6 eBPF redirect address: {p}")));
            }
            validate_redirect_prefix(&p).map_err(|e| TcError::invalid(e.to_string()))?;
            Some(p)
        }
    };
    if redirect_ipv4.is_none() && redirect_ipv6.is_none() {
        return Err(TcError::invalid("missing eBPF redirect address"));
    }
    if config.enable_ipv6 && redirect_ipv6.is_none() {
        return Err(TcError::invalid("missing IPv6 eBPF redirect address"));
    }
    if redirect_ipv4.is_none() && !config.enable_ipv6 {
        return Err(TcError::invalid("eBPF cgroup backend has no enabled address family"));
    }
    let udp_timeout_seconds = if config.enable_udp {
        cgroup_udp_timeout_seconds(config.udp_timeout_ns).map_err(TcError::invalid)?
    } else {
        0
    };
    probes.check_lpm("UID", config.uid_entries).map_err(TcError::invalid)?;
    let path = if config.path.is_empty() {
        probes.detect_cgroup2_root().map_err(TcError::kernel)?
    } else {
        config.path.clone()
    };
    Ok(CgroupPrepared { path, netns_cookie, bypass_marks, redirect_ipv4, redirect_ipv6, udp_timeout_seconds })
}

#[cfg(test)]
#[path = "cgroup_prepare_tests.rs"]
mod tests;

//! The standalone ICMP echo-reply backend's plan: sing-ebpf @57b271b
//! `internal/core/icmp_echo_reply_backend.go` (`ICMPEchoReplyBackend`, `PrepareICMPEchoReply`,
//! `loadICMPEchoReplyResources`, `echoReplyPolicy`), the object `native/icmp_echo_reply.bpf.c`
//! (here `ebpf-progs/src/bin/icmp_echo_reply.rs`). This module holds what the prepare decides
//! before and around the kernel calls: which destinations are answered, the maps and programs
//! the load asks for, the control flags, the refusal without a prefix, and which program serves
//! which filter role. The kernel side (load, populate, control write, stats, close) builds on it.
//!
//! Behaviour list (one test each below):
//! - IE1 `echoReplyPolicy` (icmp_echo_reply_backend.go:266-285): per scope and family the
//!   prefixes selected by `CIDRDecision.EchoReply`, or every force-intercept prefix of that
//!   family when none is selected; every other policy field is dropped.
//! - IE2 the refusal (:108-111): after IE1, no prefix in any of the four sets is
//!   `ICMP echo reply requires a configured force-intercept prefix`, before anything loads.
//! - IE3 the map overrides (:72-84, policy_runtime.go:148-151): `icmp_echo_reply_control` →
//!   `sb_icmp_ctl` array of 1, `icmp_echo_reply_stats` → `sb_icmp_stat` per-CPU array of 3
//!   (`icmpEchoReplyStatCount`), `icmp_local_force4/6` → `sb_icmp_lforce4/6` and
//!   `icmp_shared_force4/6` → `sb_icmp_sforce4/6` LPM tries of one entry per prefix (at least
//!   one), no prealloc, configured-policy metadata; the control and stats maps' metadata is the
//!   zero value (`mapMetadataFromOverrides`, :96).
//! - IE4 the program selections (:85-90, program_name.go:57-63) in the index order the backend
//!   reads them by (:34-40): local ethernet, local raw IP, shared ethernet, shared raw IP.
//! - IE5 the control (:112-128): `Enabled` always, `IPv4` / `LocalIPv6` / `SharedIPv6` from the
//!   caller's three switches; the force-intercept family flags are never set here.
//! - IE6 the callers' switches: TC (tc.go:480-483) passes `EnableIPv4`, `EnableLocalIPv6`,
//!   `EnableSharedIPv6` and the whole policy; the shared packet rewrite
//!   (shared_network_backend.go:236-240) passes a valid IPv4 / IPv6 redirect address as the IPv4
//!   and shared-IPv6 switches, never local IPv6, and only the shared force / echo-reply sets.
//! - IE7 `LocalReplyProgram(FD)` / `SharedReplyProgram(FD)` (:154-219): ethernet and raw-IP
//!   framing pick their program; any other framing has none (`-1`).
//! - IE8 the stats (:221-255): a category is the sum over CPUs of its per-CPU counters.

use std::collections::BTreeMap;

use core_ebpf_abi::icmp;
use core_ebpf_config::policy::{CompiledPolicy, DualStackCidrPrefixes};
use core_ebpf_config::Prefix;
use core_ebpf_loader::plan::{add_force_map_overrides, MapMetadata, TcMapOverride};
use core_ebpf_loader::rewrite::{BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_PERCPU_ARRAY};
use core_ebpf_loader::{MapOverride, Plan, ProgramSelection};

use crate::TcError;

/// IE2: icmp_echo_reply_backend.go:110.
pub const ICMP_ECHO_REPLY_NO_PREFIX: &str = "ICMP echo reply requires a configured force-intercept prefix";
/// icmp_echo_reply_backend.go:114 `E.Cause(err, "load icmp_echo_reply eBPF resources")`.
pub const ICMP_ECHO_REPLY_LOAD: &str = "load icmp_echo_reply eBPF resources";
/// icmp_echo_reply_backend.go:134 `E.Cause(err, "populate icmp_echo_reply eBPF control")`.
pub const ICMP_ECHO_REPLY_CONTROL: &str = "populate icmp_echo_reply eBPF control";
/// icmp_echo_reply_backend.go:118 `populateCompiledPolicyMaps` scope.
pub const ICMP_ECHO_REPLY_SCOPE: &str = "ICMP echo reply";

/// IE4: icmp_echo_reply_backend.go:34-40 program indices.
pub const PROGRAM_LOCAL_ETHERNET: usize = 0;
pub const PROGRAM_LOCAL_RAW_IP: usize = 1;
pub const PROGRAM_SHARED_ETHERNET: usize = 2;
pub const PROGRAM_SHARED_RAW_IP: usize = 3;
pub const PROGRAM_COUNT: usize = 4;

/// IE4: icmp_echo_reply_backend.go:85-90 (section, kernel name), in program index order.
pub const ICMP_ECHO_REPLY_PROGRAMS: [(&str, &str); PROGRAM_COUNT] = [
    ("classifier/icmp_echo_reply_local_reply_ethernet", "sb_icmp_lcl_e"),
    ("classifier/icmp_echo_reply_local_reply_raw_ip", "sb_icmp_lcl_r"),
    ("classifier/icmp_echo_reply_shared_reply_ethernet", "sb_icmp_shr_e"),
    ("classifier/icmp_echo_reply_shared_reply_raw_ip", "sb_icmp_shr_r"),
];

/// IE3: the object's map names the backend reads (icmp_echo_reply_backend.go:117-120, 130, 244).
pub const CONTROL_MAP: &str = "icmp_echo_reply_control";
pub const STATS_MAP: &str = "icmp_echo_reply_stats";
pub const LOCAL_FORCE4: &str = "icmp_local_force4";
pub const LOCAL_FORCE6: &str = "icmp_local_force6";
pub const SHARED_FORCE4: &str = "icmp_shared_force4";
pub const SHARED_FORCE6: &str = "icmp_shared_force6";

/// IE1: icmp_echo_reply_backend.go:266-285 `echoReplyPolicy`.
pub fn echo_reply_policy(p: &CompiledPolicy) -> CompiledPolicy {
    fn answered(force: &[Prefix], echo_reply: &[Prefix]) -> Vec<Prefix> {
        if echo_reply.is_empty() {
            force.to_vec()
        } else {
            echo_reply.to_vec()
        }
    }
    CompiledPolicy {
        local_force: DualStackCidrPrefixes {
            ipv4: answered(&p.local_force.ipv4, &p.local_echo_reply.ipv4),
            ipv6: answered(&p.local_force.ipv6, &p.local_echo_reply.ipv6),
        },
        shared_force: DualStackCidrPrefixes {
            ipv4: answered(&p.shared_force.ipv4, &p.shared_echo_reply.ipv4),
            ipv6: answered(&p.shared_force.ipv6, &p.shared_echo_reply.ipv6),
        },
        ..CompiledPolicy::default()
    }
}

/// IE1 + IE2: icmp_echo_reply_backend.go:107-111: the answered sets, or the refusal.
pub fn answered_policy(p: &CompiledPolicy) -> Result<CompiledPolicy, TcError> {
    let answered = echo_reply_policy(p);
    let count = answered.local_force.ipv4.len()
        + answered.local_force.ipv6.len()
        + answered.shared_force.ipv4.len()
        + answered.shared_force.ipv6.len();
    if count == 0 {
        return Err(TcError::invalid(ICMP_ECHO_REPLY_NO_PREFIX));
    }
    Ok(answered)
}

fn ov(name: &str, map_type: u32, max_entries: u32) -> TcMapOverride {
    TcMapOverride {
        spec: MapOverride { name: name.into(), map_type, max_entries, flags: 0, key_size: 0, value_size: 0 },
        metadata: MapMetadata::UNKNOWN,
    }
}

/// IE3: icmp_echo_reply_backend.go:72-84 `mapOverrides` over the answered policy (IE1).
pub fn icmp_map_overrides(answered: &CompiledPolicy) -> BTreeMap<String, TcMapOverride> {
    let mut m = BTreeMap::new();
    m.insert(CONTROL_MAP.to_owned(), ov("sb_icmp_ctl", BPF_MAP_TYPE_ARRAY, 1));
    m.insert(STATS_MAP.to_owned(), ov("sb_icmp_stat", BPF_MAP_TYPE_PERCPU_ARRAY, icmp::STAT_COUNT));
    add_force_map_overrides(
        &mut m,
        "icmp_local",
        "sb_icmp_lforce",
        answered.local_force.ipv4.len(),
        answered.local_force.ipv6.len(),
    );
    add_force_map_overrides(
        &mut m,
        "icmp_shared",
        "sb_icmp_sforce",
        answered.shared_force.ipv4.len(),
        answered.shared_force.ipv6.len(),
    );
    m
}

/// `mapMetadataFromOverrides(mapOverrides)` (icmp_echo_reply_backend.go:96).
pub fn icmp_map_metadata(answered: &CompiledPolicy) -> BTreeMap<String, MapMetadata> {
    icmp_map_overrides(answered).into_iter().map(|(k, o)| (k, o.metadata)).collect()
}

/// IE3 + IE4: the one load's plan (`loadObjectMaps` then `loadObjectPrograms` over the same
/// overrides, :81-93).
pub fn icmp_plan(answered: &CompiledPolicy) -> Plan {
    Plan {
        maps: icmp_map_overrides(answered).into_iter().map(|(k, o)| (k, o.spec)).collect(),
        programs: ICMP_ECHO_REPLY_PROGRAMS
            .iter()
            .map(|(section, kernel)| ProgramSelection { section: (*section).into(), kernel_name: (*kernel).into() })
            .collect(),
        tc_netns_cookie: 0,
        cgroup_netns_cookie: 0,
    }
}

/// IE5: icmp_echo_reply_backend.go:121-128.
pub fn icmp_control(ipv4: bool, local_ipv6: bool, shared_ipv6: bool) -> icmp::IcmpEchoReplyControl {
    let mut flags = 0;
    if ipv4 {
        flags |= icmp::FLAG_IPV4;
    }
    if local_ipv6 {
        flags |= icmp::FLAG_LOCAL_IPV6;
    }
    if shared_ipv6 {
        flags |= icmp::FLAG_SHARED_IPV6;
    }
    icmp::IcmpEchoReplyControl { flags: flags | icmp::FLAG_ENABLED }
}

/// IE6: the three switches and the policy `PrepareICMPEchoReply` is called with.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct IcmpPrepareInputs {
    pub ipv4: bool,
    pub local_ipv6: bool,
    pub shared_ipv6: bool,
    pub policy: CompiledPolicy,
}

impl IcmpPrepareInputs {
    /// tc.go:480-483.
    pub fn for_tc(
        enable_ipv4: bool,
        enable_local_ipv6: bool,
        enable_shared_ipv6: bool,
        policy: &CompiledPolicy,
    ) -> Self {
        Self {
            ipv4: enable_ipv4,
            local_ipv6: enable_local_ipv6,
            shared_ipv6: enable_shared_ipv6,
            policy: policy.clone(),
        }
    }

    /// shared_network_backend.go:236-240: `redirectIPv4.IsValid(), false, redirectIPv6.IsValid()`
    /// and `CompiledPolicy{sharedForce, sharedEchoReply}`.
    pub fn for_shared(redirect_ipv4_valid: bool, redirect_ipv6_valid: bool, policy: &CompiledPolicy) -> Self {
        Self {
            ipv4: redirect_ipv4_valid,
            local_ipv6: false,
            shared_ipv6: redirect_ipv6_valid,
            policy: CompiledPolicy {
                shared_force: policy.shared_force.clone(),
                shared_echo_reply: policy.shared_echo_reply.clone(),
                ..CompiledPolicy::default()
            },
        }
    }
}

/// A classifier's link framing (`TCLinkFraming`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkFraming {
    Ethernet,
    RawIp,
    /// Any other value (`default:` of the switches).
    Other,
}

/// IE7: icmp_echo_reply_backend.go:176-185 / :198-207, the program index of a framing.
pub fn local_reply_program(framing: LinkFraming) -> Option<usize> {
    match framing {
        LinkFraming::Ethernet => Some(PROGRAM_LOCAL_ETHERNET),
        LinkFraming::RawIp => Some(PROGRAM_LOCAL_RAW_IP),
        LinkFraming::Other => None,
    }
}

/// IE7: icmp_echo_reply_backend.go:198-219.
pub fn shared_reply_program(framing: LinkFraming) -> Option<usize> {
    match framing {
        LinkFraming::Ethernet => Some(PROGRAM_SHARED_ETHERNET),
        LinkFraming::RawIp => Some(PROGRAM_SHARED_RAW_IP),
        LinkFraming::Other => None,
    }
}

/// IE8: icmp_echo_reply_backend.go:250-254, the sum of one category's per-CPU counters.
pub fn stat_total(per_cpu: &[u64]) -> u64 {
    per_cpu.iter().fold(0u64, |total, v| total.wrapping_add(*v))
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ebpf_loader::plan::MapCategory;
    use core_ebpf_loader::rewrite::{BPF_F_NO_PREALLOC, BPF_MAP_TYPE_LPM_TRIE};

    fn pfx(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    fn dual(v4: &[&str], v6: &[&str]) -> DualStackCidrPrefixes {
        DualStackCidrPrefixes { ipv4: v4.iter().map(|s| pfx(s)).collect(), ipv6: v6.iter().map(|s| pfx(s)).collect() }
    }

    /// IE1 — icmp_echo_reply_backend.go:266-285: an echo-reply selection wins per scope and
    /// family; an empty one falls back to that family's force-intercept prefixes; the rest of the
    /// policy is not carried.
    #[test]
    fn ie1_echo_reply_policy_per_scope_and_family() {
        let p = CompiledPolicy {
            local_force: dual(&["198.18.0.0/15", "10.0.0.0/8"], &["fc00::/7"]),
            local_echo_reply: dual(&["198.18.0.0/15"], &[]),
            shared_force: dual(&[], &["2001:db8::/32"]),
            shared_echo_reply: dual(&[], &["2001:db8:1::/48"]),
            include_source: dual(&["192.168.0.0/16"], &[]),
            uid_default_bypass: true,
            ..CompiledPolicy::default()
        };
        let a = echo_reply_policy(&p);
        assert_eq!(a.local_force, dual(&["198.18.0.0/15"], &["fc00::/7"]));
        assert_eq!(a.shared_force, dual(&[], &["2001:db8:1::/48"]));
        assert_eq!(a.local_echo_reply, DualStackCidrPrefixes::default());
        assert_eq!(a.shared_echo_reply, DualStackCidrPrefixes::default());
        assert_eq!(a.include_source, DualStackCidrPrefixes::default());
        assert!(!a.uid_default_bypass);
    }

    /// IE2 — icmp_echo_reply_backend.go:107-111 (TestPrepareTCRefusesICMPEchoReplyWithoutAPrefix,
    /// tc_icmp_echo_reply_test.go:68-89, the refusal itself; its fd count is the kernel side's):
    /// nothing answered is refused with the upstream text; one prefix anywhere is enough.
    #[test]
    fn ie2_refuses_without_a_prefix() {
        let e = answered_policy(&CompiledPolicy::default()).unwrap_err();
        assert_eq!(e.to_string(), ICMP_ECHO_REPLY_NO_PREFIX);
        let only_echo = CompiledPolicy { local_echo_reply: dual(&["198.18.0.0/15"], &[]), ..CompiledPolicy::default() };
        assert!(answered_policy(&only_echo).is_ok(), "an echo-reply selection counts on its own (IE1)");
        for p in [
            CompiledPolicy { local_force: dual(&["198.18.0.0/15"], &[]), ..CompiledPolicy::default() },
            CompiledPolicy { local_force: dual(&[], &["fc00::/7"]), ..CompiledPolicy::default() },
            CompiledPolicy { shared_force: dual(&["198.18.0.0/15"], &[]), ..CompiledPolicy::default() },
            CompiledPolicy { shared_force: dual(&[], &["fc00::/7"]), ..CompiledPolicy::default() },
        ] {
            assert!(answered_policy(&p).is_ok());
        }
    }

    /// IE3 — icmp_echo_reply_backend.go:72-84, 96; policy_runtime.go:148-151.
    #[test]
    fn ie3_map_overrides() {
        let a = CompiledPolicy {
            local_force: dual(&["198.18.0.0/15", "10.0.0.0/8"], &[]),
            shared_force: dual(&[], &["fc00::/7", "2001:db8::/32", "2001:db9::/32"]),
            ..CompiledPolicy::default()
        };
        let m = icmp_map_overrides(&a);
        let got: Vec<(&str, &str, u32, u32, u32)> = m
            .iter()
            .map(|(k, o)| (k.as_str(), o.spec.name.as_str(), o.spec.map_type, o.spec.max_entries, o.spec.flags))
            .collect();
        let lpm = BPF_MAP_TYPE_LPM_TRIE;
        let np = BPF_F_NO_PREALLOC;
        assert_eq!(
            got,
            vec![
                (CONTROL_MAP, "sb_icmp_ctl", BPF_MAP_TYPE_ARRAY, 1, 0),
                (STATS_MAP, "sb_icmp_stat", BPF_MAP_TYPE_PERCPU_ARRAY, 3, 0),
                (LOCAL_FORCE4, "sb_icmp_lforce4", lpm, 2, np),
                (LOCAL_FORCE6, "sb_icmp_lforce6", lpm, 1, np),
                (SHARED_FORCE4, "sb_icmp_sforce4", lpm, 1, np),
                (SHARED_FORCE6, "sb_icmp_sforce6", lpm, 3, np),
            ]
        );
        let md = icmp_map_metadata(&a);
        assert_eq!(md[CONTROL_MAP], MapMetadata::UNKNOWN);
        assert_eq!(md[STATS_MAP], MapMetadata::UNKNOWN);
        for k in [LOCAL_FORCE4, LOCAL_FORCE6, SHARED_FORCE4, SHARED_FORCE6] {
            assert_eq!(md[k].category, MapCategory::ConfiguredPolicy);
        }
        // the same names and kernel names as the ABI table (abi/src/tables.rs)
        assert_eq!(icmp::STAT_COUNT, 3);
    }

    /// IE4 — icmp_echo_reply_backend.go:34-40, 85-90; program_name.go:57-63.
    #[test]
    fn ie4_program_selections_in_index_order() {
        let plan = icmp_plan(&CompiledPolicy { local_force: dual(&["198.18.0.0/15"], &[]), ..Default::default() });
        let got: Vec<(String, String)> =
            plan.programs.iter().map(|p| (p.section.clone(), p.kernel_name.clone())).collect();
        assert_eq!(
            got,
            vec![
                ("classifier/icmp_echo_reply_local_reply_ethernet".into(), "sb_icmp_lcl_e".into()),
                ("classifier/icmp_echo_reply_local_reply_raw_ip".into(), "sb_icmp_lcl_r".into()),
                ("classifier/icmp_echo_reply_shared_reply_ethernet".into(), "sb_icmp_shr_e".into()),
                ("classifier/icmp_echo_reply_shared_reply_raw_ip".into(), "sb_icmp_shr_r".into()),
            ]
        );
        assert_eq!(
            (PROGRAM_LOCAL_ETHERNET, PROGRAM_LOCAL_RAW_IP, PROGRAM_SHARED_ETHERNET, PROGRAM_SHARED_RAW_IP),
            (0, 1, 2, 3)
        );
        assert_eq!(plan.maps.len(), 6);
        assert_eq!((plan.tc_netns_cookie, plan.cgroup_netns_cookie), (0, 0));
    }

    /// IE5 — icmp_echo_reply_backend.go:121-128.
    #[test]
    fn ie5_control_flags() {
        assert_eq!(icmp_control(false, false, false).flags, icmp::FLAG_ENABLED);
        assert_eq!(icmp_control(true, false, false).flags, icmp::FLAG_ENABLED | icmp::FLAG_IPV4);
        assert_eq!(icmp_control(false, true, false).flags, icmp::FLAG_ENABLED | icmp::FLAG_LOCAL_IPV6);
        assert_eq!(icmp_control(false, false, true).flags, icmp::FLAG_ENABLED | icmp::FLAG_SHARED_IPV6);
        let all = icmp_control(true, true, true).flags;
        assert_eq!(all, 0b1111);
        assert_eq!(all & (icmp::FLAG_FORCE_INTERCEPT_IPV4 | icmp::FLAG_FORCE_INTERCEPT_IPV6), 0);
    }

    /// IE6 — tc.go:480-483; shared_network_backend.go:236-240.
    #[test]
    fn ie6_caller_switches() {
        let p = CompiledPolicy {
            local_force: dual(&["198.18.0.0/15"], &[]),
            shared_force: dual(&["100.64.0.0/10"], &["fc00::/7"]),
            shared_echo_reply: dual(&["100.64.0.0/16"], &[]),
            local_echo_reply: dual(&["198.18.0.0/16"], &[]),
            ..CompiledPolicy::default()
        };
        let tc = IcmpPrepareInputs::for_tc(true, false, true, &p);
        assert_eq!((tc.ipv4, tc.local_ipv6, tc.shared_ipv6), (true, false, true));
        assert_eq!(tc.policy, p);
        let shared = IcmpPrepareInputs::for_shared(false, true, &p);
        assert_eq!((shared.ipv4, shared.local_ipv6, shared.shared_ipv6), (false, false, true));
        assert_eq!(shared.policy.shared_force, p.shared_force);
        assert_eq!(shared.policy.shared_echo_reply, p.shared_echo_reply);
        assert_eq!(shared.policy.local_force, DualStackCidrPrefixes::default());
        assert_eq!(shared.policy.local_echo_reply, DualStackCidrPrefixes::default());
        let a = echo_reply_policy(&shared.policy);
        assert!(a.local_force.ipv4.is_empty(), "the shared responder answers no local destination");
        assert_eq!(a.shared_force, dual(&["100.64.0.0/16"], &["fc00::/7"]));
    }

    /// IE7 — icmp_echo_reply_backend.go:154-219.
    #[test]
    fn ie7_program_by_framing() {
        assert_eq!(local_reply_program(LinkFraming::Ethernet), Some(PROGRAM_LOCAL_ETHERNET));
        assert_eq!(local_reply_program(LinkFraming::RawIp), Some(PROGRAM_LOCAL_RAW_IP));
        assert_eq!(local_reply_program(LinkFraming::Other), None);
        assert_eq!(shared_reply_program(LinkFraming::Ethernet), Some(PROGRAM_SHARED_ETHERNET));
        assert_eq!(shared_reply_program(LinkFraming::RawIp), Some(PROGRAM_SHARED_RAW_IP));
        assert_eq!(shared_reply_program(LinkFraming::Other), None);
    }

    /// IE8 — icmp_echo_reply_backend.go:250-254 (TestICMPEchoReplyStatsZeroWhenDisabled's zero is
    /// the empty / all-zero sum; the per-CPU reads are the kernel side's).
    #[test]
    fn ie8_stat_total_sums_per_cpu() {
        assert_eq!(stat_total(&[]), 0);
        assert_eq!(stat_total(&[0, 0, 0, 0]), 0);
        assert_eq!(stat_total(&[1, 2, 3]), 6);
    }
}

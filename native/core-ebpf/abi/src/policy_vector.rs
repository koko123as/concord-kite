//! sing-ebpf c897f17c110c `internal/core/policy_vector.go`: the data-plane-independent policy
//! description and its encoding into each backend's control flags (`tc_control.flags`,
//! `sb_ebpf_cgroup_control.flags`, `shared_control.flags`). Each backend encodes the same
//! vector into its own control ABI because the hook contexts and map sets differ.

use crate::abi::cgroup_flag;
use crate::shared_network::flag as shared;
use crate::tc::flag as tc;

/// `policy_vector.go::policyVector`
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyVector {
    pub enable_tcp: bool,
    pub enable_udp: bool,
    pub enable_ipv4: bool,
    pub enable_local_ipv6: bool,
    pub enable_shared_ipv6: bool,
    pub uid_policy: bool,
    pub uid_default_bypass: bool,
    pub shared_default_bypass: bool,
    pub local_bypass_port: bool,
    pub shared_bypass_port: bool,
    pub bypass_ipv4: bool,
    pub bypass_ipv6: bool,
    pub shared_bypass_ipv4: bool,
    pub shared_bypass_ipv6: bool,
    pub host_ipv4: bool,
    pub host_ipv6: bool,
    pub include_source: bool,
    pub exclude_source: bool,
    pub include_source_mac: bool,
    pub exclude_source_mac: bool,
    pub bypass_flow_cache: bool,
    pub force_intercept_ipv4: bool,
    pub force_intercept_ipv6: bool,
    pub bypass_mark: bool,
}

/// OR of the flags whose condition holds.
fn bits(pairs: &[(bool, u32)]) -> u32 {
    pairs.iter().filter(|(on, _)| *on).fold(0, |acc, (_, bit)| acc | bit)
}

impl PolicyVector {
    /// `policyVector.tcFlags` (`BypassFlowCache` and `BypassMark` have no TC bit here; the
    /// bypass-mark bit is set by `prepareTC` from the normalized marks).
    pub fn tc_flags(&self) -> u32 {
        bits(&[
            (self.enable_ipv4, tc::IPV4),
            (self.enable_local_ipv6, tc::LOCAL_IPV6),
            (self.enable_shared_ipv6, tc::SHARED_IPV6),
            (self.enable_tcp, tc::TCP),
            (self.enable_udp, tc::UDP),
            (self.uid_policy, tc::UID_POLICY),
            (self.uid_default_bypass, tc::UID_DEFAULT_BYPASS),
            (self.shared_default_bypass, tc::SHARED_DEFAULT_BYPASS),
            (self.bypass_ipv4, tc::BYPASS_IPV4),
            (self.bypass_ipv6, tc::BYPASS_IPV6),
            (self.force_intercept_ipv4, tc::FORCE_INTERCEPT_IPV4),
            (self.force_intercept_ipv6, tc::FORCE_INTERCEPT_IPV6),
            (self.include_source, tc::INCLUDE_SOURCE),
            (self.exclude_source, tc::EXCLUDE_SOURCE),
            (self.include_source_mac, tc::INCLUDE_SOURCE_MAC),
            (self.exclude_source_mac, tc::EXCLUDE_SOURCE_MAC),
            (self.host_ipv4, tc::HOST_IPV4),
            (self.host_ipv6, tc::HOST_IPV6),
            (self.local_bypass_port, tc::LOCAL_BYPASS_PORT),
            (self.shared_bypass_port, tc::SHARED_BYPASS_PORT),
            (self.shared_bypass_ipv4, tc::SHARED_BYPASS_IPV4),
            (self.shared_bypass_ipv6, tc::SHARED_BYPASS_IPV6),
        ])
    }

    /// `policyVector.cgroupFlags` (`EnableUDP` also sets the UDP flow bit).
    pub fn cgroup_flags(&self) -> u32 {
        bits(&[
            (self.enable_tcp, cgroup_flag::TCP),
            (self.enable_udp, cgroup_flag::UDP),
            (self.enable_ipv4, cgroup_flag::IPV4),
            (self.enable_local_ipv6, cgroup_flag::IPV6),
            (self.uid_policy, cgroup_flag::UID_POLICY),
            (self.uid_default_bypass, cgroup_flag::UID_DEFAULT_BYPASS),
            (self.bypass_ipv4, cgroup_flag::BYPASS_IPV4),
            (self.bypass_ipv6, cgroup_flag::BYPASS_IPV6),
            (self.host_ipv4, cgroup_flag::HOST_IPV4),
            (self.host_ipv6, cgroup_flag::HOST_IPV6),
            (self.force_intercept_ipv4, cgroup_flag::FORCE_INTERCEPT_IPV4),
            (self.force_intercept_ipv6, cgroup_flag::FORCE_INTERCEPT_IPV6),
            (self.local_bypass_port, cgroup_flag::BYPASS_PORT),
            (self.enable_udp, cgroup_flag::UDP_FLOW),
            (self.bypass_mark, cgroup_flag::BYPASS_MARK),
        ])
    }

    /// `policyVector.sharedFlags` (`sharedPacketRewriteFlag*`).
    pub fn shared_flags(&self) -> u32 {
        bits(&[
            (self.enable_ipv4, shared::IPV4),
            (self.enable_shared_ipv6, shared::IPV6),
            (self.enable_tcp, shared::TCP),
            (self.enable_udp, shared::UDP),
            (self.host_ipv4, shared::HOST_IPV4),
            (self.host_ipv6, shared::HOST_IPV6),
            (self.bypass_ipv4, shared::BYPASS_IPV4),
            (self.bypass_ipv6, shared::BYPASS_IPV6),
            (self.include_source, shared::INCLUDE_SOURCE),
            (self.exclude_source, shared::EXCLUDE_SOURCE),
            (self.include_source_mac, shared::INCLUDE_SOURCE_MAC),
            (self.exclude_source_mac, shared::EXCLUDE_SOURCE_MAC),
            (self.shared_default_bypass, shared::DEFAULT_BYPASS),
            (self.bypass_flow_cache, shared::BYPASS_FLOW_CACHE),
            (self.force_intercept_ipv4, shared::FORCE_INTERCEPT_IPV4),
            (self.force_intercept_ipv6, shared::FORCE_INTERCEPT_IPV6),
        ])
    }
}

/// `policy_update.go::tcDynamicPolicyFlags`: the TC control bits a runtime policy update
/// rewrites (destination bypass / force CIDRs, source include / exclude, ports); every other
/// bit keeps the value `prepareTC` gave it.
pub const TC_DYNAMIC_POLICY_FLAGS: u32 = tc::BYPASS_IPV4
    | tc::BYPASS_IPV6
    | tc::FORCE_INTERCEPT_IPV4
    | tc::FORCE_INTERCEPT_IPV6
    | tc::INCLUDE_SOURCE
    | tc::EXCLUDE_SOURCE
    | tc::INCLUDE_SOURCE_MAC
    | tc::EXCLUDE_SOURCE_MAC
    | tc::LOCAL_BYPASS_PORT
    | tc::SHARED_BYPASS_PORT
    | tc::SHARED_BYPASS_IPV4
    | tc::SHARED_BYPASS_IPV6;

#[cfg(test)]
mod tests {
    use super::*;

    // policy_vector_test.go::TestPolicyVectorEncodesEachDataPlane
    #[test]
    fn policy_vector_encodes_each_data_plane() {
        let vector = PolicyVector {
            enable_tcp: true,
            enable_udp: true,
            enable_ipv4: true,
            enable_local_ipv6: true,
            enable_shared_ipv6: true,
            uid_policy: true,
            uid_default_bypass: true,
            shared_default_bypass: true,
            local_bypass_port: true,
            shared_bypass_port: true,
            bypass_ipv4: true,
            bypass_ipv6: true,
            shared_bypass_ipv4: false,
            shared_bypass_ipv6: false,
            host_ipv4: true,
            host_ipv6: true,
            include_source: true,
            exclude_source: true,
            include_source_mac: true,
            exclude_source_mac: true,
            bypass_flow_cache: true,
            force_intercept_ipv4: true,
            force_intercept_ipv6: true,
            bypass_mark: true,
        };

        let tcf = vector.tc_flags();
        for bit in [
            tc::IPV4,
            tc::LOCAL_IPV6,
            tc::SHARED_IPV6,
            tc::TCP,
            tc::UDP,
            tc::LOCAL_BYPASS_PORT,
            tc::SHARED_BYPASS_PORT,
            1 << 4,
            1 << 5,
            1 << 7,
            1 << 8,
            1 << 9,
            1 << 10,
            1 << 11,
            1 << 12,
            1 << 13,
            1 << 14,
            1 << 15,
            1 << 16,
            1 << 17,
        ] {
            assert_ne!(tcf & bit, 0, "TC vector omitted flag {bit:#x}: {tcf:#x}");
        }

        let cg = vector.cgroup_flags();
        for bit in [
            cgroup_flag::TCP,
            cgroup_flag::UDP,
            cgroup_flag::IPV4,
            cgroup_flag::IPV6,
            cgroup_flag::UID_POLICY,
            cgroup_flag::UID_DEFAULT_BYPASS,
            cgroup_flag::BYPASS_IPV4,
            cgroup_flag::BYPASS_IPV6,
            cgroup_flag::HOST_IPV4,
            cgroup_flag::HOST_IPV6,
            cgroup_flag::FORCE_INTERCEPT_IPV4,
            cgroup_flag::FORCE_INTERCEPT_IPV6,
            cgroup_flag::BYPASS_PORT,
            cgroup_flag::UDP_FLOW,
            cgroup_flag::BYPASS_MARK,
        ] {
            assert_ne!(cg & bit, 0, "cgroup vector omitted flag {bit:#x}: {cg:#x}");
        }

        let sh = vector.shared_flags();
        for bit in [
            shared::IPV4,
            shared::IPV6,
            shared::TCP,
            shared::UDP,
            shared::HOST_IPV4,
            shared::HOST_IPV6,
            shared::BYPASS_IPV4,
            shared::BYPASS_IPV6,
            shared::INCLUDE_SOURCE,
            shared::EXCLUDE_SOURCE,
            shared::INCLUDE_SOURCE_MAC,
            shared::EXCLUDE_SOURCE_MAC,
            shared::DEFAULT_BYPASS,
            shared::BYPASS_FLOW_CACHE,
            shared::FORCE_INTERCEPT_IPV4,
            shared::FORCE_INTERCEPT_IPV6,
        ] {
            assert_ne!(sh & bit, 0, "shared vector omitted flag {bit:#x}: {sh:#x}");
        }
    }

    /// Each field sets only its own bits (the upstream switch is one `if` per field), and the
    /// zero vector encodes to zero.
    #[test]
    fn each_field_maps_to_its_own_bits() {
        assert_eq!(PolicyVector::default().tc_flags(), 0);
        assert_eq!(PolicyVector::default().cgroup_flags(), 0);
        assert_eq!(PolicyVector::default().shared_flags(), 0);
        let v = PolicyVector { shared_bypass_ipv4: true, shared_bypass_ipv6: true, ..Default::default() };
        assert_eq!(v.tc_flags(), tc::SHARED_BYPASS_IPV4 | tc::SHARED_BYPASS_IPV6);
        assert_eq!(v.cgroup_flags() | v.shared_flags(), 0);
        let v = PolicyVector { enable_udp: true, ..Default::default() };
        assert_eq!(v.cgroup_flags(), cgroup_flag::UDP | cgroup_flag::UDP_FLOW);
        let v = PolicyVector { bypass_mark: true, bypass_flow_cache: true, ..Default::default() };
        assert_eq!(v.tc_flags(), 0);
        assert_eq!(v.cgroup_flags(), cgroup_flag::BYPASS_MARK);
        assert_eq!(v.shared_flags(), shared::BYPASS_FLOW_CACHE);
    }

    #[test]
    fn dynamic_flags_match_upstream_mask() {
        let want = (1 << 8)
            | (1 << 9)
            | (1 << 10)
            | (1 << 11)
            | (1 << 12)
            | (1 << 13)
            | (1 << 14)
            | (1 << 15)
            | (1 << 20)
            | (1 << 21)
            | (1 << 22)
            | (1 << 23);
        assert_eq!(TC_DYNAMIC_POLICY_FLAGS, want);
    }
}

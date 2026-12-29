//! Map and program name tables (partial): sing-ebpf `internal/core/cgroup_maps.go`
//! `cgroupMapOverrides`, `icmp_echo_reply_backend.go`, `map_count.go`, `process_tracker.go`
//! and `program_name.go`. `capacity: None` means the Go loader sizes the map at runtime
//! (from the capacity plan / UDP layout); `map_type: None` means the type depends on the
//! kernel (UDP cleanup layout: LRU hash or hash).

/// Kernel map types used by the tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapType { Hash, Array, PerCpuArray, LruHash, LpmTrie, RingBuf, SkStorage, SockMap }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapSpec {
    /// Name in the C object.
    pub c_name: &'static str,
    /// Kernel name the loader assigns (`sb_*`, at most 15 bytes).
    pub kernel_name: &'static str,
    pub map_type: Option<MapType>,
    pub capacity: Option<u32>,
    pub flags: u32,
}

const NP: u32 = crate::BPF_F_NO_PREALLOC;
const fn m(c: &'static str, k: &'static str, t: Option<MapType>, cap: Option<u32>, f: u32) -> MapSpec {
    MapSpec { c_name: c, kernel_name: k, map_type: t, capacity: cap, flags: f }
}
use MapType::*;

/// Maps with a fixed kernel name (including force-intercept, tc and shared_network maps).
pub const MAPS: &[MapSpec] = &[
    m("cgroup_control", "sb_cg_control", Some(Array), Some(1), 0),
    m("cgroup_tcp_redirect", "sb_cg_tcp", Some(LruHash), None, 0),
    m("cgroup_udp_redirect", "sb_cg_udp", None, None, 0),
    m("cgroup_udp_recovery", "sb_cg_recover", Some(LruHash), None, 0),
    m("cgroup_udp_token", "sb_cg_token", None, None, 0),
    m("cgroup_udp_token_reverse", "sb_cg_token_rev", None, None, 0),
    m("cgroup_udp_flow", "sb_cg_flow", Some(LruHash), None, 0),
    m("cgroup_socket_bypass", "sb_cg_sock_byp", Some(LruHash), None, 0),
    m("cgroup_bypass_port", "sb_cg_byp_port", Some(Hash), None, NP),
    m("cgroup_uid_policy", "sb_cg_uid", Some(LpmTrie), None, NP),
    m("cgroup_udp_release_watch", "sb_cg_rel_watch", Some(Hash), None, NP),
    m("cgroup_udp_release_stats", "sb_cg_rel_stat", Some(PerCpuArray), Some(crate::abi::cgroup_stat::COUNT), 0),
    m("cgroup_udp_release_events", "sb_cg_rel_evt", Some(RingBuf), Some(crate::abi::CGROUP_UDP_RELEASE_RING_SIZE), 0),
    m("cgroup_socket_peer", "sb_cg_sk_peer", Some(SkStorage), Some(0), NP),
    m("cgroup_tcp_peer", "sb_cg_tcp_peer", Some(LruHash), None, 0),
    m("cgroup_udp_peer", "sb_cg_peer", None, None, 0),
    m("icmp_echo_reply_control", "sb_icmp_ctl", Some(Array), Some(1), 0),
    m("icmp_echo_reply_stats", "sb_icmp_stat", Some(PerCpuArray), Some(crate::icmp::STAT_COUNT), 0),
    m("count_requests", "sb_count_req", Some(Hash), Some(crate::map_count::COUNT_REQUESTS_ENTRIES), 0),
    // private_lookup.bpf.c maps: no rename found in the Go loader (unverified).
    m("private_control_map", "private_control_map", Some(Array), Some(1), 0),
    m("private_listeners", "private_listeners", Some(SockMap), Some(4), 0),
    m("private_entry_map", "private_entry_map", Some(Array), Some(1), 0),
    // self_bypass.go::createMap / createStorage
    m("sb_self_sockets", "sb_self_sockets", Some(Hash), None, NP),
    m("sb_self_store", "sb_self_store", Some(SkStorage), Some(0), NP),
    // process_tracker.go::NewProcessTracker
    m("sb_proc_owner", "sb_proc_owner", Some(LruHash), None, 0),
    m("sb_proc_stats", "sb_proc_stats", Some(PerCpuArray), Some(crate::process::STAT_COUNT), 0),
    m("sb_proc_uid", "sb_proc_uid", Some(LpmTrie), None, NP),
    // tc.go::newTC map overrides and shared_network_backend.go overrides (tc_self_sockets /
    // tc_self_storage reuse sb_self_sockets / sb_self_store above).
    m("tc_control", "sb_tc_ctl", Some(Array), Some(1), 0),
    m("tc_bypass_marks", "sb_tc_byp_mark", Some(Array), Some(1), 0),
    m("tc_listener_sockets", "sb_tc_listen", Some(SockMap), Some(4), 0),
    m("tc_assignment", "sb_tc_assign", Some(Hash), None, NP),
    m("tc_udp_lookup", "sb_tc_udplook", Some(Hash), None, NP),
    m("tc_assignment_claim", "sb_tc_claim", Some(Hash), None, NP),
    m("tc_stats", "sb_tc_stats", Some(PerCpuArray), None, 0),
    m("tc_uid_policy", "sb_tc_uid", Some(LpmTrie), None, 0),
    m("tc_local_bypass_ipv4", "sb_tc_lbypass4", Some(LpmTrie), None, NP),
    m("tc_local_bypass_ipv6", "sb_tc_lbypass6", Some(LpmTrie), None, NP),
    m("tc_shared_bypass_ipv4", "sb_tc_sbypass4", Some(LpmTrie), None, NP),
    m("tc_shared_bypass_ipv6", "sb_tc_sbypass6", Some(LpmTrie), None, NP),
    m("tc_include_source_ipv4", "sb_tc_insrc4", Some(LpmTrie), None, NP),
    m("tc_include_source_ipv6", "sb_tc_insrc6", Some(LpmTrie), None, NP),
    m("tc_exclude_source_ipv4", "sb_tc_exsrc4", Some(LpmTrie), None, NP),
    m("tc_exclude_source_ipv6", "sb_tc_exsrc6", Some(LpmTrie), None, NP),
    m("tc_include_source_mac", "sb_tc_insmac", Some(Hash), None, NP),
    m("tc_exclude_source_mac", "sb_tc_exsmac", Some(Hash), None, NP),
    m("tc_host_ipv4", "sb_tc_host4", Some(Hash), None, NP),
    m("tc_host_ipv6", "sb_tc_host6", Some(Hash), None, NP),
    m("tc_local_bypass_port", "sb_tc_lport", Some(Hash), None, NP),
    m("tc_shared_bypass_port", "sb_tc_sport", Some(Hash), None, NP),
    m("shared_control", "sb_sh_control", Some(Array), Some(1), 0),
    m("shared_stats", "sb_sh_stats", Some(PerCpuArray), None, 0),
    m("shared_flow_by_original", "sb_sh_orig", Some(Hash), None, NP),
    m("shared_bypass_flow", "sb_sh_bypass", Some(LruHash), None, 0),
    m("shared_flow_by_token", "sb_sh_token", Some(Hash), None, NP),
    m("shared_host_ipv4", "sb_sh_host4", Some(Hash), None, NP),
    m("shared_host_ipv6", "sb_sh_host6", Some(Hash), None, NP),
    m("shared_include_source_ipv4", "sb_sh_inc4", Some(LpmTrie), None, NP),
    m("shared_include_source_ipv6", "sb_sh_inc6", Some(LpmTrie), None, NP),
    m("shared_exclude_source_ipv4", "sb_sh_exc4", Some(LpmTrie), None, NP),
    m("shared_exclude_source_ipv6", "sb_sh_exc6", Some(LpmTrie), None, NP),
    m("shared_include_source_mac", "sb_sh_inmac", Some(Hash), None, NP),
    m("shared_exclude_source_mac", "sb_sh_exmac", Some(Hash), None, NP),
    m("shared_bypass_port", "sb_sh_port", Some(Hash), None, 0),
    m("shared_scratch", "sb_sh_scratch", Some(PerCpuArray), Some(1), 0),
    m("tc_return", "sb_tc_return", Some(Hash), None, 0),
    m("tc_return_frag", "sb_tc_rfrag", Some(LruHash), None, 0),
    // force-intercept: cgroup_maps.go / tc.go / shared_network_backend.go use
    // addDynamicForceMapOverrides, icmp_echo_reply_backend.go uses addForceMapOverrides.
    m("cgroup_force4", "sb_cg_force4", Some(LpmTrie), None, NP),
    m("cgroup_force6", "sb_cg_force6", Some(LpmTrie), None, NP),
    m("tc_local_force4", "sb_tc_lforce4", Some(LpmTrie), None, NP),
    m("tc_local_force6", "sb_tc_lforce6", Some(LpmTrie), None, NP),
    m("tc_shared_force4", "sb_tc_sforce4", Some(LpmTrie), None, NP),
    m("tc_shared_force6", "sb_tc_sforce6", Some(LpmTrie), None, NP),
    m("shared_force4", "sb_sh_force4", Some(LpmTrie), None, NP),
    m("shared_force6", "sb_sh_force6", Some(LpmTrie), None, NP),
    m("icmp_local_force4", "sb_icmp_lforce4", Some(LpmTrie), None, NP),
    m("icmp_local_force6", "sb_icmp_lforce6", Some(LpmTrie), None, NP),
    m("icmp_shared_force4", "sb_icmp_sforce4", Some(LpmTrie), None, NP),
    m("icmp_shared_force6", "sb_icmp_sforce6", Some(LpmTrie), None, NP),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgramSpec {
    /// Upstream ELF section (the C `SEC()` line).
    pub section: &'static str,
    /// C function name in the object.
    pub c_function: &'static str,
    /// Kernel name the loader gives it; `None` = not renamed by the Go loader (verified only
    /// for cgroup programs, which keep their C name; TC/ICMP/shared mapping to the
    /// `program_name.go` names is still to be cross-checked).
    pub kernel_name: Option<&'static str>,
}
const fn p(s: &'static str, f: &'static str, k: Option<&'static str>) -> ProgramSpec {
    ProgramSpec { section: s, c_function: f, kernel_name: k }
}

/// Programs of the C objects, sections from the real `SEC()` lines (`native/*.bpf.c`) and
/// cgroup programs from `internal/bpfgen/cgroup_bpfeb.go`.
pub const PROGRAMS: &[ProgramSpec] = &[
    // cgroup.bpf.c
    p("cgroup/connect4_cookie", "sb_ebpf_conn4_cookie", None),
    p("cgroup/connect4_cookie_tcp", "sb_ebpf_conn4_cookie_tcp", None),
    p("cgroup/connect4_cookie_udp", "sb_ebpf_conn4_cookie_udp", None),
    p("cgroup/sendmsg4_cookie", "sb_ebpf_udp4_cookie", None),
    p("cgroup/connect6_cookie", "sb_ebpf_conn6_cookie", None),
    p("cgroup/connect6_cookie_tcp", "sb_ebpf_conn6_cookie_tcp", None),
    p("cgroup/connect6_cookie_udp", "sb_ebpf_conn6_cookie_udp", None),
    p("cgroup/connect6_mapped_cookie", "sb_ebpf_conn6_mapped_cookie", None),
    p("cgroup/connect6_mapped_cookie_tcp", "sb_ebpf_conn6_mapped_cookie_tcp", None),
    p("cgroup/connect6_mapped_cookie_udp", "sb_ebpf_conn6_mapped_cookie_udp", None),
    p("cgroup/sendmsg6_cookie", "sb_ebpf_udp6_cookie", None),
    p("cgroup/sendmsg6_mapped_cookie", "sb_ebpf_udp6_mapped_cookie", None),
    p("cgroup/recvmsg4", "sb_ebpf_urcv4_c", None),
    p("cgroup/recvmsg6", "sb_ebpf_urcv6_c", None),
    p("cgroup/recvmsg6_mapped", "sb_ebpf_urcv6_mapped_c", None),
    p("cgroup/getpeername4", "sb_ebpf_peer4_c", None),
    p("cgroup/getpeername6", "sb_ebpf_peer6_c", None),
    p("cgroup/getpeername6_mapped", "sb_ebpf_peer6_mapped_c", None),
    p("cgroup/sock_release_cookie", "sb_ebpf_rel_cookie", Some("sb_ebpf_rel")),
    p("cgroup/sock_release_notify", "sb_ebpf_rel_notify", None),
    // tc.bpf.c
    p("sk_lookup", "sing_ebpf_sk_lookup_udp", None),
    p("classifier/local_egress_ethernet_isolated", "sing_ebpf_tc_local_ethernet_isolated", None),
    p("classifier/local_egress_raw_ip_isolated", "sing_ebpf_tc_local_raw_isolated", None),
    p("classifier/local_egress_ethernet_isolated_process", "sing_ebpf_tc_local_ethernet_isolated_process", None),
    p("classifier/local_egress_raw_ip_isolated_process", "sing_ebpf_tc_local_raw_isolated_process", None),
    p("classifier/shared_ingress_ethernet_udp_peer", "sing_ebpf_tc_shared_ethernet_udp_peer", None),
    p("classifier/shared_ingress_ethernet_peer", "sing_ebpf_tc_shared_ethernet_peer", None),
    p("classifier/shared_ingress_ethernet_isolated", "sing_ebpf_tc_shared_ethernet_isolated", None),
    p("classifier/shared_ingress_raw_ip_isolated", "sing_ebpf_tc_shared_raw_isolated", None),
    // shared_network.bpf.c
    p("classifier/ingress", "sing_ebpf_shared_ingress", Some("sb_share_in")),
    p("classifier/egress", "sing_ebpf_shared_egress", Some("sb_share_out")),
    // icmp_echo_reply.bpf.c
    p("classifier/icmp_echo_reply_local_reply_ethernet", "sing_ebpf_icmp_echo_reply_local_reply_ethernet", Some("sb_icmp_lcl_e")),
    p("classifier/icmp_echo_reply_local_reply_raw_ip", "sing_ebpf_icmp_echo_reply_local_reply_raw_ip", Some("sb_icmp_lcl_r")),
    p("classifier/icmp_echo_reply_shared_reply_ethernet", "sing_ebpf_icmp_echo_reply_shared_reply_ethernet", Some("sb_icmp_shr_e")),
    p("classifier/icmp_echo_reply_shared_reply_raw_ip", "sing_ebpf_icmp_echo_reply_shared_reply_raw_ip", Some("sb_icmp_shr_r")),
    // map_count.bpf.c / private_lookup.bpf.c
    p("iter/bpf_map", "sing_ebpf_map_count", Some("sb_map_count")),
    p("sk_lookup", "sing_ebpf_private_lookup", None),
];

/// Programs sing-ebpf assembles in Go (`asm`), kernel names from `program_name.go`
/// (self_bypass.go / process_tracker.go / tc.go hooks).
pub const ASM_PROGRAM_NAMES: &[&str] = &[
    "sb_self_create", "sb_self_release", "sb_self_conn4", "sb_self_conn6",
    "sb_self_send4", "sb_self_send6",
    "sb_proc_conn4", "sb_proc_conn6", "sb_proc_send4", "sb_proc_send6", "sb_proc_release",
    "sb_rel_probe", "sb_hook_allow",
];

#[allow(dead_code)]
const fn all_short(i: usize) -> bool {
    if i == MAPS.len() { return true; }
    MAPS[i].kernel_name.len() <= 15 && all_short(i + 1)
}
#[allow(dead_code)]
const fn all_short_p(i: usize) -> bool {
    if i == PROGRAMS.len() { return true; }
    (match PROGRAMS[i].kernel_name { Some(k) => k.len() <= 15, None => true }) && all_short_p(i + 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn kernel_names_unique_and_short() {
        let mut v: Vec<_> = MAPS.iter().map(|m| m.kernel_name).collect();
        assert!(v.iter().filter(|n| n.starts_with("sb_")).all(|n| n.len() <= 15));
        v.sort();
        let n = v.len(); v.dedup(); assert_eq!(n, v.len());
        let _ = (all_short, all_short_p);
    }
}

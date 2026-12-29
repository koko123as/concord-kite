//! Map and program name tables: sing-ebpf `internal/core/cgroup_maps.go`
//! `cgroupMapOverrides`, `icmp_echo_reply_backend.go`, `map_count.go`, `process_tracker.go`
//! and `program_name.go`. `capacity: None` means the Go loader sizes the map at runtime
//! (from the capacity plan / UDP layout); `map_type: None` means the type depends on the
//! kernel (UDP cleanup layout: LRU hash or hash).

/// Kernel map types used by the tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapType {
    Hash,
    Array,
    PerCpuArray,
    LruHash,
    LpmTrie,
    RingBuf,
    SkStorage,
    SockMap,
}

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
    m("cgroup_bypass_ipv4", "sb_cg_bypass4", Some(LpmTrie), None, NP),
    m("cgroup_bypass_ipv6", "sb_cg_bypass6", Some(LpmTrie), None, NP),
    m("cgroup_host_ipv4", "sb_cg_host4", Some(Hash), None, NP),
    m("cgroup_host_ipv6", "sb_cg_host6", Some(Hash), None, NP),
    m("cgroup_udp_release_watch", "sb_cg_rel_watch", Some(Hash), None, NP),
    m("cgroup_udp_release_stats", "sb_cg_rel_stat", Some(PerCpuArray), Some(crate::abi::cgroup_stat::COUNT), 0),
    m("cgroup_udp_release_events", "sb_cg_rel_evt", Some(RingBuf), Some(crate::abi::CGROUP_UDP_RELEASE_RING_SIZE), 0),
    // SB_EBPF_USE_SK_STORAGE variants only (cgroup_maps.go: key 4, value 20).
    m("cgroup_socket_peer_storage", "sb_cg_sk_peer", Some(SkStorage), Some(0), NP),
    m("cgroup_tcp_peer", "sb_cg_tcp_peer", Some(LruHash), None, 0),
    m("cgroup_udp_peer", "sb_cg_peer", None, None, 0),
    m("icmp_echo_reply_control", "sb_icmp_ctl", Some(Array), Some(1), 0),
    m("icmp_echo_reply_stats", "sb_icmp_stat", Some(PerCpuArray), Some(crate::icmp::STAT_COUNT), 0),
    m("count_requests", "sb_count_req", Some(Hash), Some(crate::map_count::COUNT_REQUESTS_ENTRIES), 0),
    // private_lookup.bpf.c maps, renamed by tc.go::LoadPrivateLookup. The control map and the
    // listener sockmap are replaced by tc_control / tc_listener_sockets (MapReplacements), so
    // only sb_private_gate is created by that object.
    m("private_control_map", "sb_private_ctl", Some(Array), Some(1), 0),
    m("private_listeners", "sb_private_sock", Some(SockMap), Some(4), 0),
    m("private_entry_map", "sb_private_gate", Some(Array), Some(1), 0),
    // tc.go::newTC tc_self_sockets / tc_self_storage (tc_storage.bpf.c only, key 4, value 4);
    // self_bypass.go::createMap / createStorage create the same kernel maps, which replace
    // these at load time.
    m("tc_self_sockets", "sb_self_sockets", Some(Hash), None, NP),
    m("tc_self_storage", "sb_self_store", Some(SkStorage), Some(0), NP),
    // process_tracker.go::NewProcessTracker
    m("sb_proc_owner", "sb_proc_owner", Some(LruHash), None, 0),
    m("sb_proc_stats", "sb_proc_stats", Some(PerCpuArray), Some(crate::process::STAT_COUNT), 0),
    m("sb_proc_uid", "sb_proc_uid", Some(LpmTrie), None, NP),
    // tc.go::newTC map overrides and shared_network_backend.go overrides.
    m("tc_control", "sb_tc_ctl", Some(Array), Some(1), 0),
    m("tc_bypass_marks", "sb_tc_byp_mark", Some(Array), Some(1), 0),
    m("tc_listener_sockets", "sb_tc_listen", Some(SockMap), Some(4), 0),
    m("tc_assignment", "sb_tc_assign", Some(Hash), None, NP),
    m("tc_udp_lookup", "sb_tc_udplook", Some(Hash), None, NP),
    m("tc_assignment_claim", "sb_tc_claim", Some(Hash), None, NP),
    m("tc_stats", "sb_tc_stats", Some(PerCpuArray), None, 0),
    m("tc_uid_policy", "sb_tc_uid", Some(LpmTrie), None, NP),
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
    // shared_network_backend.go::createSharedBypassMap: declared as hash, created as LPM trie.
    m("shared_bypass_ipv4", "sb_sh_bypass4", Some(LpmTrie), None, NP),
    m("shared_bypass_ipv6", "sb_sh_bypass6", Some(LpmTrie), None, NP),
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
    /// Kernel name the Go loader gives it (`programSelection.kernelProgramName`, from
    /// `program_name.go`, `tc.go`, `shared_network_backend.go`, `icmp_echo_reply_backend.go`).
    /// Several sections share one name because the loader picks exactly one of them.
    /// Cgroup programs get `_<slot hex>` appended for instance slots other than 0
    /// (`cgroup_attachment.go::cgroupKernelProgramName`).
    pub kernel_name: &'static str,
}
const fn p(s: &'static str, f: &'static str, k: &'static str) -> ProgramSpec {
    ProgramSpec { section: s, c_function: f, kernel_name: k }
}

/// Programs of the C objects, sections from the real `SEC()` lines (`native/*.bpf.c`,
/// `native/tc_isolation.h`), kernel names from `cgroup_backend.go::cgroupProgramDefinitions` +
/// `cgroup_program.go::cgroupProgramSection` (cgroup), `tc.go::loadTCResources`,
/// `tc.go::useDirectTCPListenersLocked`, `tc.go::LoadPrivateLookup`, the netkit loader in
/// `tc.go` (`sb_nk_*`), `tc_redirect.go` / `tc_transport_integration.go` (peer variants share
/// the shared-ethernet name), `shared_network_backend.go` and `icmp_echo_reply_backend.go`.
pub const PROGRAMS: &[ProgramSpec] = &[
    // cgroup.bpf.c (all 16 object variants)
    p("cgroup/connect4_cookie", "sb_ebpf_conn4_cookie", "sb_ebpf_conn4"),
    p("cgroup/connect4_cookie_tcp", "sb_ebpf_conn4_cookie_tcp", "sb_ebpf_conn4"),
    p("cgroup/connect4_cookie_udp", "sb_ebpf_conn4_cookie_udp", "sb_ebpf_conn4"),
    p("cgroup/sendmsg4_cookie", "sb_ebpf_udp4_cookie", "sb_ebpf_udp4"),
    p("cgroup/connect6_cookie", "sb_ebpf_conn6_cookie", "sb_ebpf_conn6"),
    p("cgroup/connect6_cookie_tcp", "sb_ebpf_conn6_cookie_tcp", "sb_ebpf_conn6"),
    p("cgroup/connect6_cookie_udp", "sb_ebpf_conn6_cookie_udp", "sb_ebpf_conn6"),
    p("cgroup/connect6_mapped_cookie", "sb_ebpf_conn6_mapped_cookie", "sb_ebpf_conn6"),
    p("cgroup/connect6_mapped_cookie_tcp", "sb_ebpf_conn6_mapped_cookie_tcp", "sb_ebpf_conn6"),
    p("cgroup/connect6_mapped_cookie_udp", "sb_ebpf_conn6_mapped_cookie_udp", "sb_ebpf_conn6"),
    p("cgroup/sendmsg6_cookie", "sb_ebpf_udp6_cookie", "sb_ebpf_udp6"),
    p("cgroup/sendmsg6_mapped_cookie", "sb_ebpf_udp6_mapped_cookie", "sb_ebpf_udp6"),
    p("cgroup/recvmsg4", "sb_ebpf_urcv4_c", "sb_ebpf_urcv4"),
    p("cgroup/recvmsg6", "sb_ebpf_urcv6_c", "sb_ebpf_urcv6"),
    p("cgroup/recvmsg6_mapped", "sb_ebpf_urcv6_mapped_c", "sb_ebpf_urcv6"),
    p("cgroup/getpeername4", "sb_ebpf_peer4_c", "sb_ebpf_peer4"),
    p("cgroup/getpeername6", "sb_ebpf_peer6_c", "sb_ebpf_peer6"),
    p("cgroup/getpeername6_mapped", "sb_ebpf_peer6_mapped_c", "sb_ebpf_peer6"),
    // Both release programs load as `sb_ebpf_rel`; `sb_ebpf_rel_notify` is only the
    // diagnostic label `cgroup_runtime.go::udpStateDiagnosticsLocked` reports for the notify
    // variant, never a kernel name (it would not fit the 15-byte limit).
    p("cgroup/sock_release_cookie", "sb_ebpf_rel_cookie", "sb_ebpf_rel"),
    p("cgroup/sock_release_notify", "sb_ebpf_rel_notify", "sb_ebpf_rel"),
    // tc.bpf.c / tc_storage.bpf.c (+ tc_isolation.h)
    p("sk_lookup", "sing_ebpf_sk_lookup_udp", "sb_udp_lookup"),
    p("classifier/local_egress_ethernet_isolated", "sing_ebpf_tc_local_ethernet_isolated", "sb_tc_local_l2"),
    p("classifier/local_egress_raw_ip_isolated", "sing_ebpf_tc_local_raw_isolated", "sb_tc_local_l3"),
    p(
        "classifier/local_egress_ethernet_isolated_process",
        "sing_ebpf_tc_local_ethernet_isolated_process",
        "sb_tc_local_l2",
    ),
    p("classifier/local_egress_raw_ip_isolated_process", "sing_ebpf_tc_local_raw_isolated_process", "sb_tc_local_l3"),
    // Only in tc.bpf.c (not tc_storage.bpf.c): integration-harness trial.
    p("classifier/shared_ingress_ethernet_udp_peer", "sing_ebpf_tc_shared_ethernet_udp_peer", "sb_tc_share_l2"),
    p("classifier/shared_ingress_ethernet_peer", "sing_ebpf_tc_shared_ethernet_peer", "sb_tc_share_l2"),
    p("classifier/shared_ingress_ethernet_isolated", "sing_ebpf_tc_shared_ethernet_isolated", "sb_tc_share_l2"),
    p("classifier/shared_ingress_raw_ip_isolated", "sing_ebpf_tc_shared_raw_isolated", "sb_tc_share_l3"),
    p("classifier/isolated_delivery", "sing_ebpf_tc_isolated_delivery", "sb_tc_deliver"),
    p("classifier/isolated_delivery_legacy", "sing_ebpf_tc_isolated_delivery_legacy", "sb_tc_deliver"),
    p("classifier/isolated_delivery_udp", "sing_ebpf_tc_isolated_delivery_udp", "sb_tc_deliver"),
    p("classifier/isolated_delivery_direct", "sing_ebpf_tc_isolated_delivery_direct", "sb_tc_deliver"),
    p("classifier/isolated_delivery_udp_direct", "sing_ebpf_tc_isolated_delivery_udp_direct", "sb_tc_deliver"),
    p("classifier/isolated_delivery_sk_lookup", "sing_ebpf_tc_isolated_delivery_sk_lookup", "sb_tc_sklup"),
    p("classifier/isolated_delivery_sk_lookup_udp", "sing_ebpf_tc_isolated_delivery_sk_lookup_udp", "sb_tc_sklup"),
    p("classifier/isolated_netkit_delivery", "sing_ebpf_netkit_delivery", "sb_nk_deliver"),
    // tc path uses `sb_tc_return`; the netkit loader loads the same section as `sb_nk_return`.
    p("classifier/isolated_return", "sing_ebpf_tc_isolated_return", "sb_tc_return"),
    p("classifier/netkit_reserved_return", "sing_ebpf_netkit_reserved_return", "sb_nk_return"),
    // shared_network.bpf.c
    p("classifier/ingress", "sing_ebpf_shared_ingress", "sb_share_in"),
    p("classifier/egress", "sing_ebpf_shared_egress", "sb_share_out"),
    // icmp_echo_reply.bpf.c
    p(
        "classifier/icmp_echo_reply_local_reply_ethernet",
        "sing_ebpf_icmp_echo_reply_local_reply_ethernet",
        "sb_icmp_lcl_e",
    ),
    p("classifier/icmp_echo_reply_local_reply_raw_ip", "sing_ebpf_icmp_echo_reply_local_reply_raw_ip", "sb_icmp_lcl_r"),
    p(
        "classifier/icmp_echo_reply_shared_reply_ethernet",
        "sing_ebpf_icmp_echo_reply_shared_reply_ethernet",
        "sb_icmp_shr_e",
    ),
    p(
        "classifier/icmp_echo_reply_shared_reply_raw_ip",
        "sing_ebpf_icmp_echo_reply_shared_reply_raw_ip",
        "sb_icmp_shr_r",
    ),
    // map_count.bpf.c / private_lookup.bpf.c
    p("iter/bpf_map", "sing_ebpf_map_count", "sb_map_count"),
    p("sk_lookup", "sing_ebpf_private_lookup", "sb_private_lkup"),
];

/// Programs sing-ebpf assembles in Go (`asm`), kernel names from `program_name.go`
/// (self_bypass.go / process_tracker.go / tc.go hooks).
pub const ASM_PROGRAM_NAMES: &[&str] = &[
    "sb_self_create",
    "sb_self_release",
    "sb_self_conn4",
    "sb_self_conn6",
    "sb_self_send4",
    "sb_self_send6",
    "sb_proc_conn4",
    "sb_proc_conn6",
    "sb_proc_send4",
    "sb_proc_send6",
    "sb_proc_release",
    "sb_rel_probe",
    "sb_hook_allow",
];

const _: () = assert!(all_short(0));
const _: () = assert!(all_short_p(0));
const fn all_short(i: usize) -> bool {
    if i == MAPS.len() {
        return true;
    }
    MAPS[i].kernel_name.len() <= 15 && all_short(i + 1)
}
const fn all_short_p(i: usize) -> bool {
    if i == PROGRAMS.len() {
        return true;
    }
    PROGRAMS[i].kernel_name.len() <= 15 && all_short_p(i + 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn kernel_names_unique_and_short() {
        let mut v: Vec<_> = MAPS.iter().map(|m| m.kernel_name).collect();
        assert!(v.iter().filter(|n| n.starts_with("sb_")).all(|n| n.len() <= 15));
        v.sort();
        let n = v.len();
        v.dedup();
        assert_eq!(n, v.len());
    }
}

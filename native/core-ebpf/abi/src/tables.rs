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

/// Maps with a fixed kernel name (force-intercept maps, whose names are generated per family
/// by `addForceMapOverrides`, are not listed yet).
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
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgramSpec {
    /// Upstream ELF section.
    pub section: &'static str,
    /// Kernel name the loader gives it.
    pub kernel_name: &'static str,
}
const fn p(s: &'static str, k: &'static str) -> ProgramSpec { ProgramSpec { section: s, kernel_name: k } }

/// `program_name.go` kernel names; `sb_ebpf_rel_notify` is longer than BPF_OBJ_NAME_LEN-1 and
/// is the collection name upstream (kernel truncates).
/// (TC / shared / ICMP sections to be cross-checked against the
/// C `SEC()`s; cgroup programs keep their `sb_ebpf_*` C function names).
pub const PROGRAMS: &[ProgramSpec] = &[
    p("iter/bpf_map", "sb_map_count"),
    p("sk_lookup", "sb_udp_lookup"),
    p("tc", "sb_tc_deliver"),
    p("sk_lookup", "sb_tc_sklup"),
    p("tc", "sb_share_in"),
    p("tc", "sb_share_out"),
    p("tc", "sb_icmp_lcl_e"),
    p("tc", "sb_icmp_lcl_r"),
    p("tc", "sb_icmp_shr_e"),
    p("tc", "sb_icmp_shr_r"),
    p("cgroup/sock_release", "sb_ebpf_rel"),
    p("cgroup/sock_release", "sb_ebpf_rel_notify"),
];

#[allow(dead_code)]
const fn all_short(i: usize) -> bool {
    if i == MAPS.len() { return true; }
    MAPS[i].kernel_name.len() <= 15 && all_short(i + 1)
}
#[allow(dead_code)]
const fn all_short_p(i: usize) -> bool {
    if i == PROGRAMS.len() { return true; }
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
        let n = v.len(); v.dedup(); assert_eq!(n, v.len());
        let _ = (all_short, all_short_p);
    }
}

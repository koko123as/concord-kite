use std::collections::HashSet;

use core_ebpf_abi::tables::MAPS;

use super::*;
use crate::{
    elf::Elf,
    rewrite::{rewrite, validate_kernel_object_name},
};

const CGROUP: &[u8] = include_bytes!("../../tests/fixtures/cgroup.o");
const CGROUP_STORAGE: &[u8] = include_bytes!("../../tests/fixtures/cgroup_storage.o");
const TC: &[u8] = include_bytes!("../../tests/fixtures/tc.o");
const PRIVATE_LOOKUP: &[u8] = include_bytes!("../../tests/fixtures/private_lookup.o");

fn full_inputs() -> CgroupMapInputs {
    CgroupMapInputs {
        enable_tcp: true,
        enable_udp: true,
        socket_release_supported: true,
        ringbuf_supported: true,
        shared_self_bypass: true,
        ..Default::default()
    }
}

fn programs_all() -> CgroupProgramInputs {
    CgroupProgramInputs {
        enable_ipv4: true,
        enable_ipv6: true,
        enable_tcp: true,
        enable_udp: true,
        socket_release_supported: true,
        udp_release_observer: true,
        getpeername4_supported: true,
        getpeername6_supported: true,
        instance_slot: 0,
    }
}

/// cgroup_maps_test.go::TestCgroupUDPMapConfigurationKeepsFlowCacheWithoutSocketRelease
#[test]
fn udp_layout_keeps_flow_cache_without_socket_release() {
    let capacity = CgroupMapCapacity::DEFAULT;
    for release in [false, true] {
        let layout = cgroup_udp_layout(true, release, capacity);
        assert_eq!(layout.flow_capacity, capacity.udp_flow, "socket_release={release}");
    }
    assert_eq!(cgroup_udp_layout(false, false, capacity).flow_capacity, 1);
}

/// cgroupUDPMapConfiguration: without socket release the cleanup and peer maps are LRU.
#[test]
fn udp_layout_without_release_is_lru() {
    let l = cgroup_udp_layout(true, false, CgroupMapCapacity::COMPACT);
    assert_eq!((l.cleanup_type, l.cleanup_flags), (BPF_MAP_TYPE_LRU_HASH, 0));
    assert_eq!((l.peer_type, l.peer_flags, l.peer_capacity), (BPF_MAP_TYPE_LRU_HASH, 0, COMPACT_UDP_PEER_MAP_CAPACITY));
    let l = cgroup_udp_layout(true, true, CgroupMapCapacity::COMPACT);
    assert_eq!((l.cleanup_type, l.cleanup_flags), (BPF_MAP_TYPE_HASH, BPF_F_NO_PREALLOC));
}

/// cgroup_object_matrix_test.go::TestCgroupObjectVariantMatrixIsCompleteAndUnique (the names;
/// the objects themselves are checked by abi_tables::full_build_matches_tables).
#[test]
fn object_variant_matrix_is_complete_and_unique() {
    let mut names = HashSet::new();
    for i in 0..16u8 {
        let n = cgroup_object_variant(i & 1 != 0, i & 2 != 0, i & 4 != 0, i & 8 != 0);
        assert_eq!(n.contains("storage"), i & 4 != 0, "{n}");
        assert!(names.insert(n));
    }
    assert_eq!(names.len(), 16);
    assert!(names.contains("cgroup"));
    assert!(names.contains("cgroup_tgid_mark_storage_coarse"));
    assert!(names.contains("cgroup_mark_storage_coarse"));
}

/// cgroup_attachment_test.go::TestCgroupKernelProgramNamesIdentifyTheirSlot (length part) and
/// cgroup_maps_test.go::TestKernelObjectNameLimit.
#[test]
fn kernel_program_names_fit_every_slot() {
    for s in CgroupSlot::ALL {
        for slot in 0..16u8 {
            let name = cgroup_kernel_program_name(s.kernel_program_name(), slot);
            assert!(validate_kernel_object_name(&name).is_ok(), "{name}");
        }
    }
    assert_eq!(cgroup_kernel_program_name("sb_ebpf_conn4", 0), "sb_ebpf_conn4");
    assert_eq!(cgroup_kernel_program_name("sb_ebpf_conn4", 10), "sb_ebpf_conn4_a");
    assert!(validate_kernel_object_name("sb_cg_byp_port").is_ok());
    assert!(validate_kernel_object_name("123456789012345").is_ok());
    assert!(validate_kernel_object_name("1234567890123456").is_err());
}

fn assert_in_tables(maps: &BTreeMap<String, MapOverride>) {
    for (c, o) in maps {
        let t = MAPS.iter().find(|t| t.c_name == c).unwrap_or_else(|| panic!("{c} not in tables::MAPS"));
        assert_eq!(t.kernel_name, o.name, "{c}");
        validate_kernel_object_name(&o.name).unwrap();
    }
}

#[test]
fn planned_maps_match_the_abi_tables() {
    let mut storage = full_inputs();
    storage.sk_storage = true;
    for inputs in [full_inputs(), storage, CgroupMapInputs::default()] {
        assert_in_tables(&cgroup_maps(CgroupMapCapacity::DEFAULT, &inputs));
    }
    let tc = TcMapInputs {
        assignment_capacity: TC_ASSIGNMENT_CAPACITY,
        enable_local: true,
        enable_udp: true,
        self_bypass_storage: true,
        ..Default::default()
    };
    assert_in_tables(&tc_maps(&tc, false, true, true));
    assert_in_tables(&private_lookup().maps);
}

#[test]
fn cgroup_maps_follow_the_capacity_plan() {
    let c = CgroupMapCapacity::COMPACT;
    let m = cgroup_maps(c, &CgroupMapInputs { uid_entries: 7, local_port_entries: 5000, ..full_inputs() });
    assert_eq!(m["cgroup_tcp_redirect"].max_entries, c.tcp_redirect);
    assert_eq!(m["cgroup_udp_redirect"].max_entries, c.udp_redirect);
    assert_eq!(m["cgroup_udp_recovery"].max_entries, c.udp_redirect.min(UDP_RECOVERY_MAP_CAPACITY));
    assert_eq!(m["cgroup_udp_flow"].max_entries, c.udp_flow);
    assert_eq!(m["cgroup_udp_peer"].max_entries, c.udp_peer);
    assert_eq!(m["cgroup_uid_policy"].max_entries, 7);
    assert_eq!(m["cgroup_bypass_port"].max_entries, 5000);
    // shared self-bypass owner replaces the object map
    assert_eq!(
        (m["cgroup_socket_bypass"].map_type, m["cgroup_socket_bypass"].max_entries),
        (BPF_MAP_TYPE_HASH, 1)
    );
    assert_eq!(m["cgroup_udp_release_events"].map_type, BPF_MAP_TYPE_RINGBUF);
    assert_eq!(m["cgroup_udp_release_watch"].max_entries, c.udp_redirect);
    // concord: constant empty pre-match set -> upstream floor
    assert_eq!(m["cgroup_force4"].max_entries, MAX_DESTINATION_CIDR_POLICY_ENTRIES);
    assert!(!m.contains_key("cgroup_socket_peer_storage"));

    let m = cgroup_maps(c, &CgroupMapInputs::default());
    assert_eq!(m["cgroup_tcp_redirect"].max_entries, 1);
    assert_eq!(m["cgroup_udp_redirect"].max_entries, 1);
    assert_eq!(m["cgroup_uid_policy"].max_entries, 1);
    assert_eq!(m["cgroup_socket_bypass"].max_entries, c.socket_bypass);
    assert_eq!(m["cgroup_udp_release_watch"].max_entries, 1);
    assert_eq!(m["cgroup_udp_release_events"].map_type, BPF_MAP_TYPE_ARRAY);

    let m = cgroup_maps(c, &CgroupMapInputs { ringbuf_failed: true, ..full_inputs() });
    assert_eq!(m["cgroup_udp_release_events"].map_type, BPF_MAP_TYPE_ARRAY);
    assert_eq!(m["cgroup_udp_release_watch"].max_entries, 1);

    let m = cgroup_maps(c, &CgroupMapInputs { sk_storage: true, ..full_inputs() });
    let s = &m["cgroup_socket_peer_storage"];
    assert_eq!((s.map_type, s.key_size, s.value_size), (BPF_MAP_TYPE_SK_STORAGE, 4, 20));
    assert!(!m.contains_key("cgroup_udp_peer") && !m.contains_key("cgroup_tcp_peer"));
}

#[test]
fn cgroup_program_sections() {
    let all = programs_all();
    let secs: Vec<_> = cgroup_programs(&all).into_iter().map(|(_, p)| p.section).collect();
    assert_eq!(
        secs,
        [
            "cgroup/connect4_cookie",
            "cgroup/sendmsg4_cookie",
            "cgroup/recvmsg4",
            "cgroup/connect6_cookie",
            "cgroup/sendmsg6_cookie",
            "cgroup/recvmsg6",
            "cgroup/sock_release_notify",
            "cgroup/getpeername4",
            "cgroup/getpeername6",
        ]
    );
    // TCP only, IPv4 only: IPv6 hooks use the mapped variants, no UDP / release programs
    let tcp4 = CgroupProgramInputs {
        enable_ipv6: false,
        enable_udp: false,
        getpeername4_supported: false,
        getpeername6_supported: false,
        instance_slot: 3,
        ..all
    };
    let p = cgroup_programs(&tcp4);
    let secs: Vec<_> = p.iter().map(|(_, p)| p.section.as_str()).collect();
    assert_eq!(secs, ["cgroup/connect4_cookie_tcp", "cgroup/connect6_mapped_cookie_tcp"]);
    assert_eq!(p[0].1.kernel_name, "sb_ebpf_conn4_3");
    // UDP only without the observer
    let udp = CgroupProgramInputs { enable_tcp: false, udp_release_observer: false, ..all };
    let secs: Vec<_> = cgroup_programs(&udp).into_iter().map(|(_, p)| p.section).collect();
    assert!(secs.contains(&"cgroup/connect4_cookie_udp".to_owned()));
    assert!(secs.contains(&"cgroup/sock_release_cookie".to_owned()));
}

/// The plans fit the built objects: every planned map and selected section exists, and the
/// rewritten image still parses.
#[test]
fn plans_rewrite_the_fixtures() {
    for (obj, sk) in [(CGROUP, false), (CGROUP_STORAGE, true)] {
        for (tcp, udp) in [(true, true), (true, false), (false, true)] {
            let maps = CgroupMapInputs { enable_tcp: tcp, enable_udp: udp, sk_storage: sk, ..full_inputs() };
            let progs = CgroupProgramInputs { enable_tcp: tcp, enable_udp: udp, ..programs_all() };
            let plan = cgroup_plan(CgroupMapCapacity::DEFAULT, &maps, &progs, 0);
            let out = rewrite(obj, &plan).unwrap_or_else(|e| panic!("sk={sk} tcp={tcp} udp={udp}: {e}"));
            Elf::parse(&out).unwrap();
        }
    }
    let tc = TcMapInputs { assignment_capacity: COMPACT_TC_ASSIGNMENT_CAPACITY, enable_local: true, ..Default::default() };
    let plan = Plan { maps: tc_maps(&tc, false, false, true), ..Default::default() };
    Elf::parse(&rewrite(TC, &plan).unwrap()).unwrap();
    Elf::parse(&rewrite(PRIVATE_LOOKUP, &private_lookup()).unwrap()).unwrap();
}

#[test]
fn tc_maps_follow_load_attempts() {
    let i = TcMapInputs {
        assignment_capacity: TC_ASSIGNMENT_CAPACITY,
        enable_local: true,
        enable_udp: false,
        shared_self_bypass: true,
        self_bypass_storage: true,
        include_source_mac: 2000,
        ..Default::default()
    };
    let m = tc_maps(&i, false, true, true);
    assert_eq!(m["tc_self_sockets"].max_entries, 1);
    assert!(m.contains_key("tc_self_storage") && m.contains_key("tc_listener_sockets"));
    assert_eq!(m["tc_return_frag"].max_entries, 1024);
    assert_eq!(m["tc_include_source_mac"].max_entries, 2000);
    assert_eq!(m["tc_exclude_source_mac"].max_entries, 2000);
    assert_eq!(m["tc_stats"].max_entries, TC_STAT_COUNT);
    let m = tc_maps(&i, true, false, true);
    assert!(!m.contains_key("tc_self_storage") && !m.contains_key("tc_listener_sockets"));
    let m = tc_maps(&TcMapInputs { enable_udp: true, ..i }, true, true, true);
    assert!(m.contains_key("tc_listener_sockets"));
    assert!(!tc_maps(&i, false, true, false).contains_key("tc_listener_sockets"));
    assert_eq!(source_mac_map_capacity(0), MAX_SHARED_SOURCE_MAC_POLICY_ENTRIES);
}

#[test]
fn private_lookup_replacements_are_planned() {
    let p = private_lookup();
    for (obj, _tc) in PRIVATE_LOOKUP_REPLACEMENTS {
        assert!(p.maps.contains_key(obj));
    }
    assert_eq!(p.programs[0].kernel_name, "sb_private_lkup");
}

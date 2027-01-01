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
    assert_eq!((m["cgroup_socket_bypass"].map_type, m["cgroup_socket_bypass"].max_entries), (BPF_MAP_TYPE_HASH, 1));
    assert_eq!(m["cgroup_udp_release_events"].map_type, BPF_MAP_TYPE_RINGBUF);
    assert_eq!(m["cgroup_udp_release_watch"].max_entries, c.udp_redirect);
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

/// verify-6 B7 (sing-ebpf @57b271b): cgroup_maps.go:80 `cgroup_bypass_port` is
/// `max(len, 1)` (no TCPolicyPortCapacity floor), Hash, NO_PREALLOC; :109 + policy_runtime.go:148-151
/// `addForceMapOverrides`: `cgroup_force4/6` LPM `max(len, 1)`, NO_PREALLOC (no 65536 floor).
#[test]
fn cgroup_policy_maps_are_sized_as_pinned() {
    let c = CgroupMapCapacity::COMPACT;
    let np = BPF_F_NO_PREALLOC;
    let spec = |m: &BTreeMap<String, MapOverride>, k: &str| {
        let o = &m[k];
        (o.name.clone(), o.map_type, o.max_entries, o.flags)
    };
    let m = cgroup_maps(c, &CgroupMapInputs::default());
    assert_eq!(spec(&m, "cgroup_bypass_port"), ("sb_cg_byp_port".into(), BPF_MAP_TYPE_HASH, 1, np));
    assert_eq!(spec(&m, "cgroup_force4"), ("sb_cg_force4".into(), BPF_MAP_TYPE_LPM_TRIE, 1, np));
    assert_eq!(spec(&m, "cgroup_force6"), ("sb_cg_force6".into(), BPF_MAP_TYPE_LPM_TRIE, 1, np));
    let m = cgroup_maps(
        c,
        &CgroupMapInputs { local_port_entries: 3, force_ipv4: 2, force_ipv6: 70000, ..CgroupMapInputs::default() },
    );
    assert_eq!(spec(&m, "cgroup_bypass_port").2, 3);
    assert_eq!(spec(&m, "cgroup_force4").2, 2);
    assert_eq!(spec(&m, "cgroup_force6").2, 70000);
}

/// verify-6 B7 (sing-ebpf @57b271b): Go `uint32(n)` wraps modulo 2^32 (not saturated), as on
/// the TC side (T10). cgroup_maps.go:67-70 `uidCapacity := uint32(uidEntries)`, 0 -> 1;
/// :80 `max(uint32(localPortEntries), 1)`; policy_runtime.go:149-150 `max(uint32(len(prefixes)), 1)`.
#[cfg(target_pointer_width = "64")]
#[test]
fn cgroup_policy_sizes_wrap_like_go_uint32() {
    let c = CgroupMapCapacity::COMPACT;
    let m = cgroup_maps(
        c,
        &CgroupMapInputs {
            uid_entries: 1 << 32,
            local_port_entries: (1 << 32) + 5,
            force_ipv4: 1 << 32,
            force_ipv6: (1 << 33) + 7,
            ..CgroupMapInputs::default()
        },
    );
    assert_eq!(m["cgroup_uid_policy"].max_entries, 1); // wraps to 0 -> 1
    assert_eq!(m["cgroup_bypass_port"].max_entries, 5);
    assert_eq!(m["cgroup_force4"].max_entries, 1); // wraps to 0 -> max(0, 1)
    assert_eq!(m["cgroup_force6"].max_entries, 7);
    let m = cgroup_maps(c, &CgroupMapInputs { uid_entries: (1 << 32) - 1, ..CgroupMapInputs::default() });
    assert_eq!(m["cgroup_uid_policy"].max_entries, u32::MAX);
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
    let tc =
        TcMapInputs { assignment_capacity: COMPACT_TC_ASSIGNMENT_CAPACITY, enable_local: true, ..Default::default() };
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
    // tc.go:314 (@57b271b): each MAC map is sized by its own list (exclude is empty here).
    assert_eq!(m["tc_exclude_source_mac"].max_entries, 1);
    assert_eq!(m["tc_stats"].max_entries, TC_STAT_COUNT);
    let m = tc_maps(&i, true, false, true);
    assert!(!m.contains_key("tc_self_storage") && !m.contains_key("tc_listener_sockets"));
    let m = tc_maps(&TcMapInputs { enable_udp: true, ..i }, true, true, true);
    assert!(m.contains_key("tc_listener_sockets"));
    assert!(!tc_maps(&i, false, true, false).contains_key("tc_listener_sockets"));
}

#[test]
fn private_lookup_replacements_are_planned() {
    let p = private_lookup();
    for (obj, _tc) in PRIVATE_LOOKUP_REPLACEMENTS {
        assert!(p.maps.contains_key(obj));
    }
    assert_eq!(p.programs[0].kernel_name, "sb_private_lkup");
}

// ---- tc.go::prepareTC mapOverrides, sing-ebpf @57b271b (tc.go:296-354, 500-508) ----
//
// | # | behaviour | upstream | test |
// |---|-----------|----------|------|
// | T1 | fixed maps: names, types, capacities, flags (MAC hashes without NO_PREALLOC) | tc.go:297-318 | `tc_overrides_fixed_shapes` |
// | T2 | policy-sized maps take max(len, 1) each, independently | tc.go:304, 309-312, 317-318 | `tc_overrides_policy_sizes` |
// | T3 | sourceMACMapCapacity: 0 -> 1, else len | policy_runtime.go:335-340 | `tc_overrides_policy_sizes` |
// | T4 | force maps `<prefix>_force4/6`: LPM, max(len,1), NO_PREALLOC, configured policy | tc.go:320-321, policy_runtime.go:148-151, loader.go:276 | `tc_overrides_force_maps` |
// | T5 | metadata: configured-policy list, critical runtime assignment trio, unset = unknown/none | tc.go:322-329, loader.go:295-310, map_occupancy.go:129-137 | `tc_overrides_metadata` |
// | T6 | local only: tc_self_sockets (16384, or 1 when the shared self map replaces it), self-bypass metadata | tc.go:330-340, map_occupancy.go:123 | `tc_overrides_self_maps` |
// | T7 | storage only with local + SelfBypassStorage: sk_storage key 4 value 4, runtime metadata | tc.go:341-348 | `tc_overrides_self_maps` |
// | T8 | tc_return = assignment capacity (critical runtime), tc_return_frag = min(cap, 1024) LRU (runtime cache) | tc.go:351-354 | `tc_overrides_return_maps` |
// | T9 | load attempt deletions: listener sockmap without SOCKMAP or legacy TCP without UDP; storage unless loaded | tc.go:500-508 | `tc_maps_follow_load_attempts` |
// | T10 | Go `uint32(len)` wraps (kept, not saturated) | tc.go:304 | `tc_overrides_policy_sizes` |

fn tc_base() -> TcMapInputs {
    TcMapInputs { assignment_capacity: TC_ASSIGNMENT_CAPACITY, ..Default::default() }
}

#[test]
fn tc_overrides_fixed_shapes() {
    let m = tc_map_overrides(&tc_base());
    let np = BPF_F_NO_PREALLOC;
    let a = TC_ASSIGNMENT_CAPACITY;
    let want: &[(&str, &str, u32, u32, u32)] = &[
        ("tc_control", "sb_tc_ctl", BPF_MAP_TYPE_ARRAY, 1, 0),
        ("tc_bypass_marks", "sb_tc_byp_mark", BPF_MAP_TYPE_ARRAY, 1, 0),
        ("tc_listener_sockets", "sb_tc_listen", BPF_MAP_TYPE_SOCKMAP, 4, 0),
        ("tc_assignment", "sb_tc_assign", BPF_MAP_TYPE_HASH, a, np),
        ("tc_udp_lookup", "sb_tc_udplook", BPF_MAP_TYPE_HASH, a, np),
        ("tc_assignment_claim", "sb_tc_claim", BPF_MAP_TYPE_HASH, a, np),
        ("tc_stats", "sb_tc_stats", BPF_MAP_TYPE_PERCPU_ARRAY, 11, 0),
        ("tc_uid_policy", "sb_tc_uid", BPF_MAP_TYPE_LPM_TRIE, 1, np),
        ("tc_local_bypass_ipv4", "sb_tc_lbypass4", BPF_MAP_TYPE_LPM_TRIE, 65536, np),
        ("tc_local_bypass_ipv6", "sb_tc_lbypass6", BPF_MAP_TYPE_LPM_TRIE, 65536, np),
        ("tc_shared_bypass_ipv4", "sb_tc_sbypass4", BPF_MAP_TYPE_LPM_TRIE, 65536, np),
        ("tc_shared_bypass_ipv6", "sb_tc_sbypass6", BPF_MAP_TYPE_LPM_TRIE, 65536, np),
        ("tc_include_source_ipv4", "sb_tc_insrc4", BPF_MAP_TYPE_LPM_TRIE, 1, np),
        ("tc_include_source_ipv6", "sb_tc_insrc6", BPF_MAP_TYPE_LPM_TRIE, 1, np),
        ("tc_exclude_source_ipv4", "sb_tc_exsrc4", BPF_MAP_TYPE_LPM_TRIE, 1, np),
        ("tc_exclude_source_ipv6", "sb_tc_exsrc6", BPF_MAP_TYPE_LPM_TRIE, 1, np),
        ("tc_include_source_mac", "sb_tc_insmac", BPF_MAP_TYPE_HASH, 1, 0),
        ("tc_exclude_source_mac", "sb_tc_exsmac", BPF_MAP_TYPE_HASH, 1, 0),
        ("tc_host_ipv4", "sb_tc_host4", BPF_MAP_TYPE_HASH, 4096, np),
        ("tc_host_ipv6", "sb_tc_host6", BPF_MAP_TYPE_HASH, 4096, np),
        ("tc_local_bypass_port", "sb_tc_lport", BPF_MAP_TYPE_HASH, 1, np),
        ("tc_shared_bypass_port", "sb_tc_sport", BPF_MAP_TYPE_HASH, 1, np),
        ("tc_local_force4", "sb_tc_lforce4", BPF_MAP_TYPE_LPM_TRIE, 1, np),
        ("tc_local_force6", "sb_tc_lforce6", BPF_MAP_TYPE_LPM_TRIE, 1, np),
        ("tc_shared_force4", "sb_tc_sforce4", BPF_MAP_TYPE_LPM_TRIE, 1, np),
        ("tc_shared_force6", "sb_tc_sforce6", BPF_MAP_TYPE_LPM_TRIE, 1, np),
        ("tc_return", "sb_tc_return", BPF_MAP_TYPE_HASH, a, 0),
        ("tc_return_frag", "sb_tc_rfrag", BPF_MAP_TYPE_LRU_HASH, 1024, 0),
    ];
    assert_eq!(m.len(), want.len(), "{:?}", m.keys().collect::<Vec<_>>());
    for &(c, k, t, cap, f) in want {
        let o = &m[c].spec;
        assert_eq!(
            (o.name.as_str(), o.map_type, o.max_entries, o.flags, o.key_size, o.value_size),
            (k, t, cap, f, 0, 0),
            "{c}"
        );
    }
}

#[test]
fn tc_overrides_policy_sizes() {
    let i = TcMapInputs {
        uid_entries: 7,
        include_source_ipv4: 2,
        include_source_ipv6: 3,
        exclude_source_ipv4: 4,
        exclude_source_ipv6: 5,
        include_source_mac: 6,
        exclude_source_mac: 0,
        local_bypass_ports: 5000,
        shared_bypass_ports: 9,
        ..tc_base()
    };
    let m = tc_map_overrides(&i);
    let cap = |c: &str| m[c].spec.max_entries;
    assert_eq!(cap("tc_uid_policy"), 7);
    assert_eq!(
        [
            cap("tc_include_source_ipv4"),
            cap("tc_include_source_ipv6"),
            cap("tc_exclude_source_ipv4"),
            cap("tc_exclude_source_ipv6")
        ],
        [2, 3, 4, 5]
    );
    assert_eq!((cap("tc_include_source_mac"), cap("tc_exclude_source_mac")), (6, 1));
    assert_eq!((cap("tc_local_bypass_port"), cap("tc_shared_bypass_port")), (5000, 9));
    assert_eq!(source_mac_map_capacity(0), 1);
    assert_eq!(source_mac_map_capacity(1), 1);
    assert_eq!(source_mac_map_capacity(2000), 2000);
    #[cfg(target_pointer_width = "64")]
    {
        // T10: uint32(len) wraps: 2^32 -> 0 -> max(0, 1) = 1; 2^32 + 5 -> 5.
        let w =
            tc_map_overrides(&TcMapInputs { uid_entries: 1 << 32, include_source_ipv4: (1 << 32) + 5, ..tc_base() });
        assert_eq!(w["tc_uid_policy"].spec.max_entries, 1);
        assert_eq!(w["tc_include_source_ipv4"].spec.max_entries, 5);
        assert_eq!(source_mac_map_capacity(1 << 32), 0);
    }
}

#[test]
fn tc_overrides_force_maps() {
    let m = tc_map_overrides(&TcMapInputs {
        local_force_ipv4: 3,
        local_force_ipv6: 0,
        shared_force_ipv4: 0,
        shared_force_ipv6: 70000,
        ..tc_base()
    });
    let cap = |c: &str| m[c].spec.max_entries;
    assert_eq!(
        [cap("tc_local_force4"), cap("tc_local_force6"), cap("tc_shared_force4"), cap("tc_shared_force6")],
        [3, 1, 1, 70000]
    );
    for c in ["tc_local_force4", "tc_local_force6", "tc_shared_force4", "tc_shared_force6"] {
        assert_eq!(m[c].metadata, MapMetadata::CONFIGURED_POLICY, "{c}");
        assert_eq!((m[c].spec.map_type, m[c].spec.flags), (BPF_MAP_TYPE_LPM_TRIE, BPF_F_NO_PREALLOC));
    }
}

#[test]
fn tc_overrides_metadata() {
    let md = tc_map_metadata(&tc_base());
    for c in [
        "tc_bypass_marks",
        "tc_uid_policy",
        "tc_local_bypass_ipv4",
        "tc_local_bypass_ipv6",
        "tc_shared_bypass_ipv4",
        "tc_shared_bypass_ipv6",
        "tc_include_source_ipv4",
        "tc_include_source_ipv6",
        "tc_exclude_source_ipv4",
        "tc_exclude_source_ipv6",
        "tc_include_source_mac",
        "tc_exclude_source_mac",
        "tc_host_ipv4",
        "tc_host_ipv6",
        "tc_local_bypass_port",
        "tc_shared_bypass_port",
    ] {
        assert_eq!(md[c], MapMetadata::CONFIGURED_POLICY, "{c}");
    }
    for c in ["tc_assignment", "tc_assignment_claim", "tc_udp_lookup", "tc_return"] {
        assert_eq!(md[c], MapMetadata::CRITICAL_RUNTIME, "{c}");
    }
    for c in ["tc_control", "tc_listener_sockets", "tc_stats"] {
        assert_eq!(md[c], MapMetadata::UNKNOWN, "{c}");
        assert_eq!((md[c].category.as_str(), md[c].eviction.as_str()), ("unknown", "none"));
    }
    assert_eq!(md["tc_return_frag"], MapMetadata::RUNTIME_CACHE);
    assert_eq!(md["tc_return_frag"].eviction.as_str(), "lru_safe_cache");
    assert_eq!(MapMetadata::CONFIGURED_POLICY.category.as_str(), "configured_policy");
}

#[test]
fn tc_overrides_self_maps() {
    // not local: neither self map, even with storage asked for
    let m = tc_map_overrides(&TcMapInputs { self_bypass_storage: true, shared_self_bypass: true, ..tc_base() });
    assert!(!m.contains_key("tc_self_sockets") && !m.contains_key("tc_self_storage"));
    let m = tc_map_overrides(&TcMapInputs { enable_local: true, ..tc_base() });
    assert_eq!(
        m["tc_self_sockets"].spec,
        ov("sb_self_sockets", BPF_MAP_TYPE_HASH, SELF_BYPASS_SOCKET_CAPACITY, BPF_F_NO_PREALLOC)
    );
    assert_eq!(m["tc_self_sockets"].metadata, MapMetadata::SELF_BYPASS);
    assert!(m["tc_self_sockets"].metadata.socket_metadata && m["tc_self_sockets"].metadata.admission_critical);
    assert!(!m.contains_key("tc_self_storage"));
    let m = tc_map_overrides(&TcMapInputs {
        enable_local: true,
        shared_self_bypass: true,
        self_bypass_storage: true,
        ..tc_base()
    });
    assert_eq!(m["tc_self_sockets"].spec.max_entries, 1);
    let s = &m["tc_self_storage"];
    assert_eq!(
        (s.spec.name.as_str(), s.spec.map_type, s.spec.max_entries, s.spec.flags, s.spec.key_size, s.spec.value_size),
        ("sb_self_store", BPF_MAP_TYPE_SK_STORAGE, 0, BPF_F_NO_PREALLOC, 4, 4)
    );
    assert_eq!(s.metadata, MapMetadata::RUNTIME);
}

#[test]
fn tc_overrides_return_maps() {
    for (a, frag) in [(TC_ASSIGNMENT_CAPACITY, 1024), (COMPACT_TC_ASSIGNMENT_CAPACITY, 1024), (512, 512), (1024, 1024)]
    {
        let m = tc_map_overrides(&TcMapInputs { assignment_capacity: a, ..Default::default() });
        assert_eq!(m["tc_return"].spec.max_entries, a);
        assert_eq!(m["tc_return_frag"].spec.max_entries, frag);
        for c in ["tc_assignment", "tc_udp_lookup", "tc_assignment_claim"] {
            assert_eq!(m[c].spec.max_entries, a, "{c}");
        }
    }
}

/// R28 c1 CM1 — cgroup_maps.go:71-152 (sing-ebpf @57b271b), loader.go:276-301: the cgroup runtime's
/// metadata per C map name, keyed as Go's overrides (the aya `cgroup_udp_release_events`
/// placeholder has none).
#[test]
fn cgroup_overrides_metadata() {
    let c = CgroupMapCapacity::DEFAULT;
    for inputs in [
        full_inputs(),
        CgroupMapInputs { ringbuf_failed: true, ..full_inputs() },
        CgroupMapInputs { sk_storage: true, ..full_inputs() },
        CgroupMapInputs { shared_self_bypass: false, ringbuf_supported: false, ..full_inputs() },
    ] {
        let md = cgroup_map_metadata(&inputs);
        let mut planned: Vec<String> = cgroup_maps(c, &inputs).into_keys().collect();
        if !cgroup_release_observer(&inputs) {
            planned.retain(|n| n != "cgroup_udp_release_events");
        }
        assert_eq!(md.keys().cloned().collect::<Vec<_>>(), planned, "{inputs:?}");
    }
    let md = cgroup_map_metadata(&full_inputs());
    for n in [
        "cgroup_bypass_port",
        "cgroup_uid_policy",
        "cgroup_bypass_ipv4",
        "cgroup_bypass_ipv6",
        "cgroup_host_ipv4",
        "cgroup_host_ipv6",
        "cgroup_force4",
        "cgroup_force6",
    ] {
        assert_eq!(md[n], MapMetadata::CONFIGURED_POLICY, "{n}");
    }
    for n in ["cgroup_udp_redirect", "cgroup_udp_token", "cgroup_udp_token_reverse", "cgroup_udp_peer"] {
        assert_eq!(md[n], MapMetadata::CRITICAL_RUNTIME, "{n}");
    }
    for n in ["cgroup_tcp_redirect", "cgroup_udp_recovery", "cgroup_udp_flow", "cgroup_tcp_peer"] {
        assert_eq!(md[n], MapMetadata::RUNTIME_CACHE, "{n}");
    }
    for n in ["cgroup_control", "cgroup_udp_release_stats", "cgroup_udp_release_events"] {
        assert_eq!(md[n], MapMetadata::UNKNOWN, "{n}");
    }
    assert_eq!(md["cgroup_udp_release_watch"], MapMetadata::RUNTIME);
    // :110-116 the shared owner's map; without it :79 critical runtime
    assert_eq!(md["cgroup_socket_bypass"], MapMetadata::SELF_BYPASS);
    let own = cgroup_map_metadata(&CgroupMapInputs { shared_self_bypass: false, ..full_inputs() });
    assert_eq!(own["cgroup_socket_bypass"], MapMetadata::CRITICAL_RUNTIME);
    // :94-100 storage variant
    let st = cgroup_map_metadata(&CgroupMapInputs { sk_storage: true, ..full_inputs() });
    assert_eq!(st["cgroup_socket_peer_storage"], MapMetadata::RUNTIME);
    assert!(!st.contains_key("cgroup_tcp_peer") && !st.contains_key("cgroup_udp_peer"));
}

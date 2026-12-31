//! Rewrites applied to objects built from `ebpf-progs` (fixtures, `bpfel-unknown-none`,
//! release), checked by parsing the result with aya-obj the way the loader will.

use std::collections::HashSet;

use aya_obj::{generated::bpf_insn, Object};
use core_ebpf_asm::probes::{cgroup_netns_guard, tc_netns_guard, TC_NETNS_GUARDED_SECTIONS};
use core_ebpf_loader::{
    elf::Elf,
    rewrite::{self, *},
    Error,
};

const TC: &[u8] = include_bytes!("fixtures/tc.o");
const CGROUP: &[u8] = include_bytes!("fixtures/cgroup.o");
const CGROUP_STORAGE: &[u8] = include_bytes!("fixtures/cgroup_storage.o");
const SHARED: &[u8] = include_bytes!("fixtures/shared_network.o");

fn parse(b: &[u8]) -> Object {
    Object::parse(b).expect("aya-obj parses the rewritten object")
}

fn ov(name: &str, map_type: u32, max_entries: u32, flags: u32) -> MapOverride {
    MapOverride { name: name.into(), map_type, max_entries, flags, key_size: 0, value_size: 0 }
}

fn sel(section: &str, kernel_name: &str) -> ProgramSelection {
    ProgramSelection { section: section.into(), kernel_name: kernel_name.into() }
}

/// cgroup_backend.go::cgroupProgramDefinitions, one section per hook (the `_cookie` variants).
fn cgroup_selection() -> Vec<ProgramSelection> {
    [
        ("cgroup/connect4_cookie", "sb_ebpf_conn4"),
        ("cgroup/sendmsg4_cookie", "sb_ebpf_udp4"),
        ("cgroup/recvmsg4", "sb_ebpf_urcv4"),
        ("cgroup/connect6_cookie", "sb_ebpf_conn6"),
        ("cgroup/sendmsg6_cookie", "sb_ebpf_udp6"),
        ("cgroup/recvmsg6", "sb_ebpf_urcv6"),
        ("cgroup/sock_release_cookie", "sb_ebpf_rel"),
        ("cgroup/getpeername4", "sb_ebpf_peer4"),
        ("cgroup/getpeername6", "sb_ebpf_peer6"),
    ]
    .into_iter()
    .map(|(s, k)| sel(s, k))
    .collect()
}

fn function<'a>(o: &'a Object, name: &str) -> &'a aya_obj::Function {
    let p = o.programs.get(name).unwrap_or_else(|| panic!("program {name}"));
    o.functions.get(&(p.section_index, p.address)).expect("program function")
}

fn insn_bytes(i: &bpf_insn) -> [u8; 8] {
    // SAFETY: bpf_insn is the 8-byte kernel instruction.
    unsafe { std::mem::transmute_copy(i) }
}

fn fake_fds(o: &mut Object) -> Vec<(String, i32)> {
    let mut names: Vec<String> = o.maps.keys().cloned().collect();
    names.sort();
    let fds: Vec<(String, i32)> = names.into_iter().enumerate().map(|(i, n)| (n, 100 + i as i32)).collect();
    let maps: Vec<(String, i32, aya_obj::Map)> =
        fds.iter().map(|(n, fd)| (n.clone(), *fd, o.maps[n].clone())).collect();
    let text: HashSet<usize> = HashSet::new();
    o.relocate_maps(maps.iter().map(|(n, fd, m)| (n.as_str(), *fd, m)), &text).expect("map relocations resolve");
    fds
}

/// Every VAR of the `maps` / `.maps` DATASECs names a symbol of its section: aya fixes DATASEC
/// offsets up by symbol name at load time (`SymbolOffsetNotFound` otherwise).
fn assert_datasec_vars_match_symbols(image: &[u8]) {
    use core_ebpf_loader::btf::{Btf, KIND_DATASEC};
    let elf = Elf::parse(image).unwrap();
    let btf = Btf::parse(&elf.sections[elf.section_index(".BTF").unwrap()].data).unwrap();
    let syms = elf.symbols().unwrap();
    for sec in ["maps", ".maps"] {
        let (Some(ds), Some(idx)) = (btf.find(KIND_DATASEC, sec), elf.section_index(sec)) else { continue };
        let names: HashSet<String> =
            syms.iter().filter(|y| y.shndx as usize == idx).map(|y| elf.sym_name(y).unwrap().to_owned()).collect();
        for (var, _, _) in btf.get(ds).unwrap().secinfos() {
            let n = btf.name(var).unwrap();
            assert!(names.contains(n), "{sec} DATASEC VAR {n} has no symbol in {sec}");
        }
    }
}

#[test]
fn empty_plan_keeps_the_object() {
    for obj in [CGROUP, CGROUP_STORAGE] {
        // aya cannot parse the suffixed cgroup sections until a plan selects programs
        assert!(Object::parse(obj).is_err());
        let (a, b) = (Elf::parse(obj).unwrap(), Elf::parse(&rewrite::rewrite(obj, &Plan::default()).unwrap()).unwrap());
        assert_eq!(a.sections.len(), b.sections.len());
        for (x, y) in a.sections.iter().zip(&b.sections) {
            assert_eq!((&x.name, &x.data, x.hdr.flags), (&y.name, &y.data, y.hdr.flags));
        }
    }
    for obj in [TC, SHARED] {
        let out = rewrite::rewrite(obj, &Plan::default()).unwrap();
        let (a, b) = (parse(obj), parse(&out));
        let mut pa: Vec<_> = a.programs.keys().collect();
        let mut pb: Vec<_> = b.programs.keys().collect();
        pa.sort();
        pb.sort();
        assert_eq!(pa, pb);
        for (n, m) in &a.maps {
            let r = &b.maps[n];
            assert_eq!(
                (m.map_type(), m.key_size(), m.value_size(), m.max_entries(), m.map_flags()),
                (r.map_type(), r.key_size(), r.value_size(), r.max_entries(), r.map_flags()),
                "{n}"
            );
        }
        for (k, f) in &a.functions {
            assert_eq!(f.instructions.len(), b.functions[k].instructions.len());
        }
    }
}

#[test]
fn kernel_program_names() {
    // tc.go::loadTCResources picks one variant per kernel name.
    let plan = Plan {
        programs: vec![
            sel("classifier/local_egress_ethernet_isolated", "sb_tc_local_l2"),
            sel("classifier/local_egress_raw_ip_isolated", "sb_tc_local_l3"),
            sel("classifier/isolated_delivery", "sb_tc_deliver"),
            sel("sk_lookup", "sb_udp_lookup"),
        ],
        ..Default::default()
    };
    let o = parse(&rewrite::rewrite(TC, &plan).unwrap());
    for k in ["sb_tc_local_l2", "sb_tc_local_l3", "sb_tc_deliver", "sb_udp_lookup"] {
        assert!(o.programs.contains_key(k), "{k}");
    }
    for old in
        ["sing_ebpf_tc_local_ethernet_isolated", "sing_ebpf_tc_local_raw_isolated", "sing_ebpf_tc_isolated_delivery"]
    {
        assert!(!o.programs.contains_key(old), "{old} still present");
    }
    // unselected programs are dropped, as loadObjectProgramsWithOptions deletes them
    assert_eq!(o.programs.len(), 4);
    assert!(!o.programs.contains_key("sing_ebpf_tc_local_ethernet_isolated_process"));
    assert_eq!(function(&o, "sb_tc_local_l2").name, "sb_tc_local_l2");
}

#[test]
fn program_selection_errors() {
    let missing = Plan { programs: vec![sel("classifier/nope", "sb_x")], ..Default::default() };
    assert!(matches!(rewrite::rewrite(TC, &missing), Err(Error::Plan(m)) if m.contains("missing program section")));
    let twice = Plan {
        programs: vec![
            sel("classifier/local_egress_ethernet_isolated", "sb_tc_local_l2"),
            sel("classifier/local_egress_ethernet_isolated_process", "sb_tc_local_l2"),
        ],
        ..Default::default()
    };
    assert!(rewrite::rewrite(TC, &twice).is_err());
    let long = Plan { programs: vec![sel("sk_lookup", "sb_name_way_too_long")], ..Default::default() };
    assert!(rewrite::rewrite(TC, &long).is_err());
    let clash = Plan {
        programs: vec![sel("classifier/local_egress_ethernet_isolated", "sing_ebpf_sk_lookup_udp")],
        ..Default::default()
    };
    assert!(rewrite::rewrite(TC, &clash).is_err());
}

#[test]
fn classic_map_overrides() {
    // tc.go::newTC: sized policy maps, kernel names.
    let mut plan = Plan::default();
    plan.maps.insert("tc_uid_policy".into(), ov("sb_tc_uid", BPF_MAP_TYPE_LPM_TRIE, 4096, BPF_F_NO_PREALLOC));
    plan.maps.insert("tc_assignment".into(), ov("sb_tc_assign", BPF_MAP_TYPE_HASH, 65536, BPF_F_NO_PREALLOC));
    plan.maps.insert("tc_control".into(), ov("sb_tc_ctl", BPF_MAP_TYPE_ARRAY, 1, 0));
    let before = parse(TC);
    let out = rewrite::rewrite(TC, &plan).unwrap();
    assert_datasec_vars_match_symbols(&out);
    let mut o = parse(&out);
    let uid = &o.maps["sb_tc_uid"];
    assert_eq!((uid.map_type(), uid.max_entries(), uid.map_flags()), (BPF_MAP_TYPE_LPM_TRIE, 4096, BPF_F_NO_PREALLOC));
    assert_eq!(uid.key_size(), before.maps["tc_uid_policy"].key_size());
    assert_eq!(o.maps["sb_tc_assign"].max_entries(), 65536);
    assert!(!o.maps.contains_key("tc_uid_policy"));
    // every program still relocates against the renamed maps
    fake_fds(&mut o);
}

#[test]
fn shared_source_hash_becomes_lpm() {
    // shared_network_backend.go: the source CIDR policies and (createSharedBypassMap) the
    // destination bypass maps are declared as hashes and created as LPM tries.
    let before = parse(SHARED);
    let mut plan = Plan::default();
    for (c, k) in [
        ("shared_include_source_ipv4", "sb_sh_inc4"),
        ("shared_include_source_ipv6", "sb_sh_inc6"),
        ("shared_exclude_source_ipv4", "sb_sh_exc4"),
        ("shared_exclude_source_ipv6", "sb_sh_exc6"),
        ("shared_bypass_ipv4", "sb_sh_bypass4"),
        ("shared_bypass_ipv6", "sb_sh_bypass6"),
    ] {
        assert_eq!(before.maps[c].map_type(), BPF_MAP_TYPE_HASH, "{c} declared as hash");
        plan.maps.insert(c.into(), ov(k, BPF_MAP_TYPE_LPM_TRIE, 1024, BPF_F_NO_PREALLOC));
    }
    let mut o = parse(&rewrite::rewrite(SHARED, &plan).unwrap());
    for k in ["sb_sh_inc4", "sb_sh_inc6", "sb_sh_exc4", "sb_sh_exc6", "sb_sh_bypass4", "sb_sh_bypass6"] {
        let m = &o.maps[k];
        assert_eq!(
            (m.map_type(), m.max_entries(), m.map_flags()),
            (BPF_MAP_TYPE_LPM_TRIE, 1024, BPF_F_NO_PREALLOC),
            "{k}"
        );
    }
    fake_fds(&mut o);
}

#[test]
fn map_override_errors() {
    let one = |c: &str, o: MapOverride| {
        let mut p = Plan::default();
        p.maps.insert(c.into(), o);
        rewrite::rewrite(TC, &p)
    };
    assert!(
        matches!(one("no_such_map", ov("sb_x", 1, 1, 0)), Err(Error::Plan(m)) if m.contains("missing map no_such_map"))
    );
    assert!(one("tc_control", ov("", 2, 1, 0)).is_err());
    assert!(one("tc_control", ov("sb_sixteen_chars", 2, 1, 0)).is_err());
    assert!(one("tc_control", ov("sb_tc_ctl", 0, 1, 0)).is_err());
    assert!(one("tc_control", ov("sb_tc_ctl", 2, 0, 0)).is_err());
    assert!(rewrite::validate_kernel_object_name("sb_fifteen_char").is_ok());
}

#[test]
fn btf_sk_storage_override() {
    // cgroup_maps.go: cgroup_socket_peer_storage -> sb_cg_sk_peer, SK_STORAGE, no-prealloc,
    // key 4, value 20.
    let mut plan = Plan::default();
    plan.maps.insert(
        "cgroup_socket_peer_storage".into(),
        MapOverride {
            name: "sb_cg_sk_peer".into(),
            map_type: BPF_MAP_TYPE_SK_STORAGE,
            max_entries: 0,
            flags: BPF_F_NO_PREALLOC,
            key_size: 4,
            value_size: 20,
        },
    );
    plan.programs = cgroup_selection();
    let mut o = parse(&rewrite::rewrite(CGROUP_STORAGE, &plan).unwrap());
    let m = &o.maps["sb_cg_sk_peer"];
    assert!(matches!(m, aya_obj::Map::Btf(_)));
    assert_eq!(
        (m.map_type(), m.key_size(), m.value_size(), m.max_entries(), m.map_flags()),
        (BPF_MAP_TYPE_SK_STORAGE, 4, 20, 0, BPF_F_NO_PREALLOC)
    );
    fake_fds(&mut o);
}

#[test]
fn classic_map_to_sk_storage_moves_into_btf_maps() {
    // A classic definition overridden to SK_STORAGE gets a .maps BTF definition, which is
    // what gives the kernel the key/value BTF it requires.
    let mut plan = Plan::default();
    plan.maps.insert(
        "cgroup_udp_peer".into(),
        MapOverride {
            name: "sb_cg_sk_peer".into(),
            map_type: BPF_MAP_TYPE_SK_STORAGE,
            max_entries: 0,
            flags: BPF_F_NO_PREALLOC,
            key_size: 4,
            value_size: 20,
        },
    );
    plan.maps.insert("cgroup_control".into(), ov("sb_cg_control", BPF_MAP_TYPE_ARRAY, 1, 0));
    plan.programs = cgroup_selection();
    let out = rewrite::rewrite(CGROUP, &plan).unwrap();
    assert_datasec_vars_match_symbols(&out);
    let mut o = parse(&out);
    let m = &o.maps["sb_cg_sk_peer"];
    assert!(matches!(m, aya_obj::Map::Btf(_)), "moved into .maps");
    assert_eq!(
        (m.map_type(), m.key_size(), m.value_size(), m.max_entries(), m.map_flags()),
        (BPF_MAP_TYPE_SK_STORAGE, 4, 20, 0, BPF_F_NO_PREALLOC)
    );
    assert!(!o.maps.contains_key("cgroup_udp_peer"));
    let fds = fake_fds(&mut o);
    let fd = fds.iter().find(|(n, _)| n == "sb_cg_sk_peer").unwrap().1;
    // the programs that used cgroup_udp_peer now load the storage map
    let used = o.functions.values().flat_map(|f| f.instructions.iter()).any(|i| i.code == 0x18 && i.imm == fd);
    assert!(used, "relocated loads reference the SK_STORAGE map");
    // the result is itself a valid input
    parse(&rewrite::rewrite(&out, &Plan::default()).unwrap());
}

fn guard_len(cookie: u64) -> usize {
    tc_netns_guard(cookie).to_bytes().unwrap().len() / 8
}

#[test]
fn tc_netns_guard_prepended_to_local_egress_only() {
    let cookie = 0x1122_3344_5566_7788;
    let plan = Plan { tc_netns_cookie: cookie, ..Default::default() };
    let before = parse(TC);
    let out = rewrite::rewrite(TC, &plan).unwrap();
    let mut after = parse(&out);
    let guard = tc_netns_guard(cookie).to_bytes().unwrap();
    let n = guard_len(cookie);
    let elf = Elf::parse(TC).unwrap();
    for (name, p) in &before.programs {
        let sec = &elf.sections[p.section_index].name;
        let a = function(&before, name);
        let b = function(&after, name);
        if TC_NETNS_GUARDED_SECTIONS.contains(&sec.as_str()) {
            assert_eq!(b.instructions.len(), a.instructions.len() + n, "{sec}");
            let head: Vec<u8> = b.instructions[..n].iter().flat_map(insn_bytes).collect();
            assert_eq!(head, guard, "{sec} starts with the guard");
            for (x, y) in a.instructions.iter().zip(&b.instructions[n..]) {
                assert_eq!(insn_bytes(x), insn_bytes(y), "{sec} body unchanged");
            }
            // func#0's first func_info and line_info stay at instruction 0
            assert_eq!(b.func_info.func_info.first().map(|r| r.insn_off), Some(0), "{sec}");
            assert_eq!(b.line_info.line_info.first().map(|r| r.insn_off), Some(0), "{sec}");
            assert_eq!(b.func_info.num_info, a.func_info.num_info);
            assert_eq!(b.line_info.num_info, a.line_info.num_info);
            for (x, y) in a.line_info.line_info.iter().zip(&b.line_info.line_info).skip(1) {
                assert_eq!(y.insn_off, x.insn_off + n as u32, "{sec} line_info moved");
                assert_eq!(y.line_col, x.line_col);
            }
            for (x, y) in a.func_info.func_info.iter().zip(&b.func_info.func_info).skip(1) {
                assert_eq!(y.insn_off, x.insn_off + n as u32, "{sec} func_info moved");
            }
        } else {
            assert_eq!(b.instructions.len(), a.instructions.len(), "{sec} untouched");
        }
    }
    // relocations moved with the code: relocated map loads sit where they sat, plus the guard
    let fds = fake_fds(&mut after);
    let mut b2 = parse(TC);
    let fds2 = fake_fds(&mut b2);
    assert_eq!(fds, fds2);
    for s in TC_NETNS_GUARDED_SECTIONS {
        let name = before.programs.iter().find(|(_, p)| elf.sections[p.section_index].name == s).unwrap().0;
        let x = &function(&b2, name).instructions;
        let y = &function(&after, name).instructions[n..];
        for (i, (a, b)) in x.iter().zip(y).enumerate() {
            assert_eq!(insn_bytes(a), insn_bytes(b), "{s} insn {i} after relocation");
        }
    }
}

#[test]
fn guard_combines_with_renames_and_overrides() {
    let mut plan = Plan {
        tc_netns_cookie: 7,
        programs: vec![sel("classifier/local_egress_raw_ip_isolated_process", "sb_tc_local_l3")],
        ..Default::default()
    };
    plan.maps.insert("tc_uid_policy".into(), ov("sb_tc_uid", BPF_MAP_TYPE_LPM_TRIE, 16, BPF_F_NO_PREALLOC));
    let mut o = parse(&rewrite::rewrite(TC, &plan).unwrap());
    let f = function(&o, "sb_tc_local_l3");
    assert_eq!(f.instructions[0].code, 0xbf, "mov r6, r1 first");
    fake_fds(&mut o);
}

#[test]
fn cgroup_selection_canonical_sections_and_netns_guard() {
    let base = Plan { programs: cgroup_selection(), ..Default::default() };
    let guarded = Plan { cgroup_netns_cookie: 99, ..base.clone() };
    let before = parse(&rewrite::rewrite(CGROUP, &base).unwrap());
    let out = rewrite::rewrite(CGROUP, &guarded).unwrap();
    let after = parse(&out);
    assert_eq!(after.programs.len(), 9);
    let n = cgroup_netns_guard(99).to_bytes().unwrap().len() / 8;
    let elf = Elf::parse(&out).unwrap();
    for (name, p) in &after.programs {
        let sec = &elf.sections[p.section_index].name;
        assert_eq!(aya_section_name(sec), Some(sec.as_str()), "{name} in canonical {sec}");
        let (a, b) = (function(&before, name), function(&after, name));
        let extra = if sec == "cgroup/sock_release" { 0 } else { n };
        assert_eq!(a.instructions.len() + extra, b.instructions.len(), "{sec}");
        // .BTF.ext records followed the renamed section
        assert!(b.func_info.num_info > 0 && b.line_info.num_info > 0, "{sec} kept func/line info");
        assert_eq!(b.func_info.func_info[0].insn_off, 0);
    }
    assert_eq!(aya_section_name("cgroup/connect6_mapped_cookie_udp"), Some("cgroup/connect6"));
    assert_eq!(aya_section_name("cgroup/connect46"), None);
    assert_eq!(aya_section_name("classifier/ingress"), None);
}

/// The IPv4-only selection (`cgroup_program.go::cgroupProgramSection` with IPv6 off picks the
/// `_mapped` sections, cgroup_program.go:37-68): `recvmsg6_mapped` and `getpeername6_mapped`
/// take the canonical names their unselected native siblings had; the siblings are hidden (as
/// `loadObjectPrograms` leaves unselected programs unloaded, loader.go:397-418) and the
/// .BTF.ext records follow each rename. Two selected programs on one canonical name still fail.
#[test]
fn mapped_selection_hides_the_unselected_sibling() {
    let programs: Vec<ProgramSelection> = [
        ("cgroup/connect4_cookie", "sb_ebpf_conn4"),
        ("cgroup/connect6_mapped_cookie", "sb_ebpf_conn6"),
        ("cgroup/recvmsg6_mapped", "sb_ebpf_urcv6"),
        ("cgroup/getpeername6_mapped", "sb_ebpf_peer6"),
    ]
    .into_iter()
    .map(|(s, k)| sel(s, k))
    .collect();
    let out = rewrite::rewrite(CGROUP, &Plan { programs, ..Default::default() }).expect("mapped selection");
    let o = parse(&out);
    assert_eq!(o.programs.len(), 4);
    let elf = Elf::parse(&out).unwrap();
    for (name, sec) in [("sb_ebpf_urcv6", "cgroup/recvmsg6"), ("sb_ebpf_peer6", "cgroup/getpeername6")] {
        let p = o.programs.get(name).unwrap_or_else(|| panic!("program {name}"));
        assert_eq!(elf.sections[p.section_index].name, sec);
        assert_eq!(elf.sections.iter().filter(|s| s.name == sec).count(), 1, "{sec} once");
        let f = function(&o, name);
        assert!(f.func_info.num_info > 0 && f.line_info.num_info > 0, "{sec} kept func/line info");
        assert_eq!(f.func_info.func_info[0].insn_off, 0);
    }
    assert!(elf.sections.iter().any(|s| s.name.starts_with(".kite.unselected.")));
    assert_eq!(hidden_section_name(7), ".kite.unselected.7");
    assert!(!o.programs.contains_key("sb_ebpf_urcv6_c"));

    let both = Plan {
        programs: vec![sel("cgroup/recvmsg6", "sb_ebpf_urcv6"), sel("cgroup/recvmsg6_mapped", "sb_ebpf_urcv6m")],
        ..Default::default()
    };
    assert!(
        matches!(rewrite::rewrite(CGROUP, &both), Err(Error::Plan(m)) if m.contains("two selected programs map to section cgroup/recvmsg6"))
    );
}

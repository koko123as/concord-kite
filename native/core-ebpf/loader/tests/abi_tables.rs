//! Every program section, function and map of the built objects is in the ABI tables
//! (`core-ebpf-abi::tables`), so the loader's rename / override plans can name them.
//!
//! The committed fixtures are checked always; `KITE_EBPF_OBJ_DIR=<dir of *.o>` checks a full
//! build instead (all 16 cgroup variants, tc_storage, private_lookup, icmp_echo_reply):
//! `cargo test -p core-ebpf-loader --test abi_tables -- --ignored`.

use std::path::PathBuf;

use core_ebpf_abi::tables::{MAPS, PROGRAMS};
use core_ebpf_loader::elf::{Elf, STT_FUNC};

const SHF_EXECINSTR: u64 = 4;

#[derive(Debug, Default)]
struct Inventory {
    programs: Vec<(String, String)>,
    maps: Vec<String>,
}

fn inventory(bytes: &[u8]) -> Inventory {
    let elf = Elf::parse(bytes).unwrap();
    let syms = elf.symbols().unwrap();
    let mut inv = Inventory::default();
    for (i, s) in elf.sections.iter().enumerate() {
        let is_prog = s.hdr.flags & SHF_EXECINSTR != 0 && !s.data.is_empty() && s.name != ".text";
        let is_map = s.name == "maps" || s.name == ".maps";
        for sym in syms.iter().filter(|y| y.shndx as usize == i && y.info >> 4 == 1) {
            let name = elf.sym_name(sym).unwrap().to_owned();
            if is_prog && sym.kind() == STT_FUNC {
                inv.programs.push((s.name.clone(), name));
            } else if is_map {
                inv.maps.push(name);
            }
        }
    }
    inv
}

fn check(name: &str, bytes: &[u8]) -> Vec<String> {
    let inv = inventory(bytes);
    let mut problems = Vec::new();
    if inv.programs.is_empty() {
        problems.push(format!("{name}: no programs"));
    }
    for (sec, func) in &inv.programs {
        if !PROGRAMS.iter().any(|p| p.section == sec && p.c_function == func) {
            problems.push(format!("{name}: program {sec} / {func} not in tables::PROGRAMS"));
        }
    }
    for m in &inv.maps {
        if !MAPS.iter().any(|t| t.c_name == m) {
            problems.push(format!("{name}: map {m} not in tables::MAPS"));
        }
    }
    problems
}

#[test]
fn fixtures_match_tables() {
    let mut problems = Vec::new();
    for (n, b) in [
        ("tc.o", &include_bytes!("fixtures/tc.o")[..]),
        ("cgroup.o", &include_bytes!("fixtures/cgroup.o")[..]),
        ("cgroup_storage.o", &include_bytes!("fixtures/cgroup_storage.o")[..]),
        ("shared_network.o", &include_bytes!("fixtures/shared_network.o")[..]),
    ] {
        problems.extend(check(n, b));
    }
    assert!(problems.is_empty(), "{problems:#?}");
}

/// The 16 `native/cgroup_*.bpf.c` variants (and the other objects) of a full build.
#[test]
#[ignore]
fn full_build_matches_tables() {
    let dir = PathBuf::from(std::env::var("KITE_EBPF_OBJ_DIR").expect("KITE_EBPF_OBJ_DIR"));
    let mut variants = 0;
    let mut problems = Vec::new();
    let mut entries: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).collect();
    entries.sort();
    for p in entries.iter().filter(|p| p.extension().is_some_and(|e| e == "o")) {
        let n = p.file_name().unwrap().to_string_lossy().into_owned();
        let b = std::fs::read(p).unwrap();
        let inv = inventory(&b);
        if n.starts_with("cgroup") {
            variants += 1;
            // every variant carries the same 20 programs (cgroup.bpf.c has no #ifdef'd SEC)
            assert_eq!(inv.programs.len(), 20, "{n}: {:?}", inv.programs);
            let storage = n.contains("storage");
            assert_eq!(inv.maps.iter().any(|m| m == "cgroup_socket_peer_storage"), storage, "{n}");
            assert_eq!(inv.maps.iter().any(|m| m == "cgroup_udp_peer"), !storage, "{n}");
        }
        eprintln!("{n}: {} programs, {} maps", inv.programs.len(), inv.maps.len());
        problems.extend(check(&n, &b));
    }
    assert_eq!(variants, 16, "cgroup variants in {}", dir.display());
    assert!(problems.is_empty(), "{problems:#?}");
}

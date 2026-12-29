//! Privileged load tests: the rewritten fixtures pass the running kernel's verifier through
//! aya, and `sb_map_count` assembles from this kernel's BTF and loads.
//!
//! `#[ignore]` and gated on `KITE_EBPF_PRIV=1` (CAP_BPF / root), run by the release.yml sudo
//! job: `KITE_EBPF_PRIV=1 cargo test -p core-ebpf-loader --test privileged -- --ignored --test-threads=1`.

use std::os::fd::RawFd;

use aya::{programs::Program, EbpfLoader};
use core_ebpf_abi::tables::{MapType, MAPS};
use core_ebpf_asm::map_count::{map_count_instructions, PROGRAM_NAME, REQUEST_MAP_ENTRIES, REQUEST_MAP_NAME};
use core_ebpf_loader::{
    elf::Elf,
    kernel_btf::KernelBtf,
    rewrite::{self, *},
    Error,
};

const TC: &[u8] = include_bytes!("fixtures/tc.o");
const CGROUP: &[u8] = include_bytes!("fixtures/cgroup.o");
const CGROUP_STORAGE: &[u8] = include_bytes!("fixtures/cgroup_storage.o");
const SHARED: &[u8] = include_bytes!("fixtures/shared_network.o");

fn privileged() -> bool {
    if std::env::var("KITE_EBPF_PRIV").as_deref() == Ok("1") {
        return true;
    }
    eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs CAP_BPF)");
    false
}

fn kind(t: MapType) -> u32 {
    match t {
        MapType::Hash => BPF_MAP_TYPE_HASH,
        MapType::Array => BPF_MAP_TYPE_ARRAY,
        MapType::PerCpuArray => BPF_MAP_TYPE_PERCPU_ARRAY,
        MapType::LruHash => BPF_MAP_TYPE_LRU_HASH,
        MapType::LpmTrie => BPF_MAP_TYPE_LPM_TRIE,
        MapType::RingBuf => BPF_MAP_TYPE_RINGBUF,
        MapType::SkStorage => BPF_MAP_TYPE_SK_STORAGE,
        MapType::SockMap => BPF_MAP_TYPE_SOCKMAP,
    }
}

/// Overrides for every map of the object from `tables::MAPS`, sized small (the runtime sizes
/// them from the capacity plan); maps whose type depends on the kernel get an LRU hash.
fn table_plan(obj: &[u8]) -> Plan {
    let elf = Elf::parse(obj).unwrap();
    let mut plan = Plan::default();
    for s in elf.symbols().unwrap() {
        let sec = &elf.sections[s.shndx as usize % elf.sections.len()].name;
        if s.shndx == 0 || (sec != "maps" && sec != ".maps") || s.info >> 4 != 1 {
            continue;
        }
        let c = elf.sym_name(&s).unwrap();
        let t = MAPS.iter().find(|m| m.c_name == c).unwrap_or_else(|| panic!("{c} not in tables::MAPS"));
        let map_type = kind(t.map_type.unwrap_or(MapType::LruHash));
        let (max_entries, key_size) = match map_type {
            BPF_MAP_TYPE_SK_STORAGE => (0, 4),
            _ => (t.capacity.unwrap_or(64), 0),
        };
        plan.maps.insert(
            c.to_owned(),
            MapOverride { name: t.kernel_name.into(), map_type, max_entries, flags: t.flags, key_size, value_size: 0 },
        );
    }
    plan
}

fn sel(section: &str, kernel_name: &str) -> ProgramSelection {
    ProgramSelection { section: section.into(), kernel_name: kernel_name.into() }
}

/// Loads every program of the rewritten object; returns the kernel names that loaded, or the
/// first rejection.
fn try_load_all(obj: &[u8], plan: &Plan) -> Result<Vec<String>, String> {
    let bytes = rewrite::rewrite(obj, plan).expect("rewrite");
    let mut ebpf = EbpfLoader::new().load(&bytes).expect("maps created");
    let mut loaded = Vec::new();
    for (name, p) in ebpf.programs_mut() {
        let r = match p {
            Program::SchedClassifier(p) => p.load(),
            Program::CgroupSockAddr(p) => p.load(),
            Program::CgroupSock(p) => p.load(),
            Program::SkLookup(p) => p.load(),
            _ => panic!("unexpected program type for {name}"),
        };
        r.map_err(|e| format!("{name} rejected: {e:?}"))?;
        loaded.push(name.to_owned());
    }
    Ok(loaded)
}

fn load_all(obj: &[u8], plan: &Plan) -> Vec<String> {
    try_load_all(obj, plan).unwrap_or_else(|e| panic!("{e}"))
}

#[test]
#[ignore]
fn tc_object_loads_with_names_overrides_and_netns_guard() {
    if !privileged() {
        return;
    }
    let mut plan = table_plan(TC);
    plan.tc_netns_cookie = 0x5eed_0000_0000_0001;
    plan.programs = vec![
        sel("classifier/local_egress_ethernet_isolated", "sb_tc_local_l2"),
        sel("classifier/local_egress_raw_ip_isolated", "sb_tc_local_l3"),
        sel("classifier/shared_ingress_ethernet_isolated", "sb_tc_share_l2"),
        sel("classifier/shared_ingress_raw_ip_isolated", "sb_tc_share_l3"),
        sel("classifier/isolated_delivery", "sb_tc_deliver"),
        sel("classifier/isolated_return", "sb_tc_return"),
        sel("sk_lookup", "sb_udp_lookup"),
    ];
    // tc_netns.go::prepareTCNetnsFilter needs bpf_get_netns_cookie in SCHED_CLS, which older
    // kernels (6.12 here) do not offer; the guard is then off, as upstream without filtering.
    let loaded = match try_load_all(TC, &plan) {
        Err(e) if e.contains("cannot use helper bpf_get_netns_cookie") => {
            eprintln!("kernel without bpf_get_netns_cookie for tc: loading without the netns guard");
            plan.tc_netns_cookie = 0;
            load_all(TC, &plan)
        }
        r => r.unwrap_or_else(|e| panic!("{e}")),
    };
    for k in ["sb_tc_local_l2", "sb_tc_local_l3", "sb_tc_deliver", "sb_udp_lookup"] {
        assert!(loaded.iter().any(|n| n == k), "{k} in {loaded:?}");
    }
}

#[test]
#[ignore]
fn cgroup_objects_load_with_netns_guard() {
    if !privileged() {
        return;
    }
    for obj in [CGROUP, CGROUP_STORAGE] {
        let mut plan = table_plan(obj);
        plan.cgroup_netns_cookie = 42;
        // cgroup_backend.go::cgroupProgramDefinitions, the `_cookie` sections
        plan.programs = [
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
        .collect();
        let loaded = load_all(obj, &plan);
        assert_eq!(loaded.len(), 9);
    }
}

#[test]
#[ignore]
fn classic_map_converted_to_sk_storage_creates() {
    if !privileged() {
        return;
    }
    let mut plan = table_plan(CGROUP);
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
    plan.programs = vec![sel("cgroup/sendmsg4_cookie", "sb_ebpf_udp4")];
    let bytes = rewrite::rewrite(CGROUP, &plan).unwrap();
    let ebpf = EbpfLoader::new().load(&bytes).expect("SK_STORAGE created from the synthesized BTF");
    assert!(ebpf.map("sb_cg_sk_peer").is_some());
}

#[test]
#[ignore]
fn shared_network_loads_with_lpm_sources() {
    if !privileged() {
        return;
    }
    let plan = table_plan(SHARED);
    assert_eq!(plan.maps["shared_include_source_ipv4"].map_type, BPF_MAP_TYPE_LPM_TRIE);
    assert_eq!(load_all(SHARED, &plan).len(), 2);
}

// ---- raw bpf(2) for the hand-assembled iterator program ----

const BPF_MAP_CREATE: i64 = 0;
const BPF_PROG_LOAD: i64 = 5;
const BPF_PROG_TYPE_TRACING: u32 = 26;
const BPF_TRACE_ITER: u32 = 28;

fn bpf(cmd: i64, attr: &mut [u8; 144]) -> std::io::Result<RawFd> {
    // SAFETY: attr is a zeroed bpf_attr-sized buffer; the kernel reads at most its size.
    let r = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr.as_mut_ptr(), attr.len() as u32) };
    if r < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(r as RawFd)
    }
}

fn put(a: &mut [u8], off: usize, v: &[u8]) {
    a[off..off + v.len()].copy_from_slice(v);
}

#[test]
#[ignore]
fn map_count_assembles_from_kernel_btf_and_loads() {
    if !privileged() {
        return;
    }
    let k = match KernelBtf::load() {
        Ok(k) => k,
        Err(e) => return eprintln!("no kernel BTF: {e}"),
    };
    let (layout, ids) = match (k.map_count_layout(), k.map_count_ids()) {
        (Ok(l), Ok(i)) => (l, i),
        (l, i) => {
            // pre-6.6: map_count.go leaves bounded enumeration in place
            assert!(matches!(l.err().or(i.err()), Some(Error::Btf(_))));
            return eprintln!("kernel without bpf_map.elem_count / bpf_map_sum_elem_count");
        }
    };
    let mut a = [0u8; 144];
    put(&mut a, 0, &BPF_MAP_TYPE_HASH.to_le_bytes());
    put(&mut a, 4, &4u32.to_le_bytes());
    put(&mut a, 8, &4u32.to_le_bytes());
    put(&mut a, 12, &REQUEST_MAP_ENTRIES.to_le_bytes());
    put(&mut a, 28, REQUEST_MAP_NAME.as_bytes());
    let map_fd = bpf(BPF_MAP_CREATE, &mut a).expect("sb_count_req");
    let insns = map_count_instructions(layout, map_fd, ids.kfunc as i32).to_bytes().unwrap();
    let license = b"GPL\0";
    let mut log = vec![0u8; 1 << 20];
    let mut a = [0u8; 144];
    put(&mut a, 0, &BPF_PROG_TYPE_TRACING.to_le_bytes());
    put(&mut a, 4, &((insns.len() / 8) as u32).to_le_bytes());
    put(&mut a, 8, &(insns.as_ptr() as u64).to_le_bytes());
    put(&mut a, 16, &(license.as_ptr() as u64).to_le_bytes());
    put(&mut a, 24, &1u32.to_le_bytes());
    put(&mut a, 28, &(log.len() as u32).to_le_bytes());
    put(&mut a, 32, &(log.as_mut_ptr() as u64).to_le_bytes());
    put(&mut a, 48, PROGRAM_NAME.as_bytes());
    put(&mut a, 68, &BPF_TRACE_ITER.to_le_bytes());
    put(&mut a, 108, &ids.iter_target.to_le_bytes());
    let r = bpf(BPF_PROG_LOAD, &mut a);
    let end = log.iter().position(|&c| c == 0).unwrap_or(0);
    let prog = r.unwrap_or_else(|e| panic!("sb_map_count rejected: {e}\n{}", String::from_utf8_lossy(&log[..end])));
    // SAFETY: both fds were returned by bpf(2) above and are owned here.
    unsafe {
        libc::close(prog);
        libc::close(map_fd);
    }
}

// ---- capacity plans and map replacement (plan.rs / load.rs) ----

const PRIVATE_LOOKUP: &[u8] = include_bytes!("fixtures/private_lookup.o");

fn load_programs(ebpf: &mut aya::Ebpf) -> Vec<String> {
    let mut loaded = Vec::new();
    for (name, p) in ebpf.programs_mut() {
        let r = match p {
            Program::SchedClassifier(p) => p.load(),
            Program::CgroupSockAddr(p) => p.load(),
            Program::CgroupSock(p) => p.load(),
            Program::SkLookup(p) => p.load(),
            _ => panic!("unexpected program type for {name}"),
        };
        r.unwrap_or_else(|e| panic!("{name} rejected: {e:?}"));
        loaded.push(name.to_owned());
    }
    loaded
}

/// A private bpffs mount for the replacement pins, unmounted on drop.
struct BpfFs(std::path::PathBuf);

impl BpfFs {
    fn mount() -> Self {
        let dir = std::env::temp_dir().join(format!("kite-bpffs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let c = std::ffi::CString::new(dir.to_str().unwrap()).unwrap();
        // SAFETY: valid NUL-terminated strings; no data argument.
        let r = unsafe { libc::mount(c"bpf".as_ptr(), c.as_ptr(), c"bpf".as_ptr(), 0, std::ptr::null()) };
        assert_eq!(r, 0, "mount bpffs: {}", std::io::Error::last_os_error());
        BpfFs(dir)
    }
}

impl Drop for BpfFs {
    fn drop(&mut self) {
        let c = std::ffi::CString::new(self.0.to_str().unwrap()).unwrap();
        // SAFETY: path from mount() above.
        unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH) };
        let _ = std::fs::remove_dir(&self.0);
    }
}

fn map_id(m: &aya::maps::Map) -> u32 {
    use aya::maps::Map;
    let d = match m {
        Map::Array(d) | Map::SockMap(d) => d,
        _ => panic!("unexpected map kind"),
    };
    d.info().unwrap().id()
}

fn tc_plan() -> Plan {
    use core_ebpf_loader::plan::*;
    let i = TcMapInputs {
        assignment_capacity: COMPACT_TC_ASSIGNMENT_CAPACITY,
        enable_local: true,
        enable_udp: true,
        ..Default::default()
    };
    Plan {
        maps: tc_maps(&i, false, false, true),
        programs: vec![
            sel("classifier/local_egress_ethernet_isolated", "sb_tc_local_l2"),
            sel("classifier/local_egress_raw_ip_isolated", "sb_tc_local_l3"),
            sel("classifier/isolated_delivery", "sb_tc_deliver"),
            sel("sk_lookup", "sb_udp_lookup"),
        ],
        ..Default::default()
    }
}

#[test]
#[ignore]
fn capacity_plans_load() {
    use core_ebpf_loader::plan::*;
    if !privileged() {
        return;
    }
    let none = std::path::Path::new("/nonexistent");
    for (obj, sk) in [(CGROUP, false), (CGROUP_STORAGE, true)] {
        for capacity in [CgroupMapCapacity::DEFAULT, CgroupMapCapacity::COMPACT] {
            let maps = CgroupMapInputs {
                enable_tcp: true,
                enable_udp: true,
                socket_release_supported: true,
                ringbuf_supported: true,
                sk_storage: sk,
                ..Default::default()
            };
            let progs = CgroupProgramInputs {
                enable_ipv4: true,
                enable_ipv6: true,
                enable_tcp: true,
                enable_udp: true,
                socket_release_supported: true,
                udp_release_observer: cgroup_release_observer(&maps),
                getpeername4_supported: true,
                getpeername6_supported: true,
                instance_slot: 0,
            };
            let plan = cgroup_plan(capacity, &maps, &progs, 7);
            let mut ebpf = core_ebpf_loader::load(obj, &plan, &[], none).unwrap_or_else(|e| panic!("sk={sk}: {e}"));
            assert_eq!(load_programs(&mut ebpf).len(), 9, "sk={sk}");
            let tcp = ebpf.map("sb_cg_tcp").expect("sb_cg_tcp");
            let aya::maps::Map::LruHashMap(d) = tcp else { panic!("sb_cg_tcp is not an LRU hash") };
            assert_eq!(d.info().unwrap().max_entries(), capacity.tcp_redirect);
        }
    }
    let mut ebpf = core_ebpf_loader::load(TC, &tc_plan(), &[], none).expect("tc plan loads");
    assert_eq!(load_programs(&mut ebpf).len(), 4);
}

/// tc.go::LoadPrivateLookup: private_lookup.bpf.c runs on the TC backend's control and listener maps.
#[test]
#[ignore]
fn private_lookup_reuses_tc_control() {
    use core_ebpf_loader::{plan, Replacement};
    if !privileged() {
        return;
    }
    let fs = BpfFs::mount();
    let tc = core_ebpf_loader::load(TC, &tc_plan(), &[], &fs.0).expect("tc loads");
    let control = tc.map("sb_tc_ctl").expect("sb_tc_ctl");
    let listeners = tc.map("sb_tc_listen").expect("sb_tc_listen");
    let replacements = [
        Replacement { object_map: "private_control_map", map: control },
        Replacement { object_map: "private_listeners", map: listeners },
    ];
    let mut private = core_ebpf_loader::load(PRIVATE_LOOKUP, &plan::private_lookup(), &replacements, &fs.0)
        .unwrap_or_else(|e| panic!("private_lookup: {e}"));
    assert_eq!(load_programs(&mut private), ["sb_private_lkup"]);
    assert_eq!(map_id(private.map("sb_private_ctl").unwrap()), map_id(control), "tc_control reused");
    assert_eq!(map_id(private.map("sb_private_sock").unwrap()), map_id(listeners), "tc_listener_sockets reused");
    // the gate is the object's own
    assert!(private.map("sb_private_gate").is_some());
    // no pin left behind
    assert_eq!(std::fs::read_dir(&fs.0).unwrap().count(), 0);
}

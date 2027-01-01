//! N3 (docs/next-gaps/06 N3): embeds the TC objects (`BPFGen.LoadTC` / `LoadTCStorage` /
//! `LoadPrivateLookup`) when `CORE_EBPF_TC_OBJ_DIR` names a directory holding `tc.o`,
//! `tc_storage.o` and `private_lookup.o` (built from ../ebpf-progs by CI, as the root crate takes
//! `CORE_EBPF_BPF_OBJ`). Without it `built_in_tc_objects()` is `None` and a production TC start
//! fails at PrepareTC (`TC_OBJECTS_UNAVAILABLE`); no nightly or bpf-linker is needed here.
use std::{env, fs, path::PathBuf};

include!("build_gen.rs");

fn main() {
    println!("cargo:rerun-if-env-changed=CORE_EBPF_TC_OBJ_DIR");
    println!("cargo:rerun-if-changed=build_gen.rs");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let dir = env::var_os("CORE_EBPF_TC_OBJ_DIR").filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(dir) = &dir {
        for file in TC_OBJECT_FILES {
            let src = dir.join(file);
            println!("cargo:rerun-if-changed={}", src.display());
            if let Err(e) = fs::copy(&src, out.join(file)) {
                panic!("TC eBPF object {} ({e})", src.display());
            }
        }
    }
    fs::write(out.join("tc_objects.rs"), tc_objects_source(dir.is_some())).unwrap();
    // B6 BL7: the shared packet-rewrite object is optional in the directory
    let shared = dir.as_ref().map(|d| d.join(SHARED_NETWORK_OBJECT_FILE)).filter(|p| p.is_file());
    if let Some(src) = &shared {
        println!("cargo:rerun-if-changed={}", src.display());
        if let Err(e) = fs::copy(src, out.join(SHARED_NETWORK_OBJECT_FILE)) {
            panic!("shared-network eBPF object {} ({e})", src.display());
        }
    }
    fs::write(out.join("shared_network_object.rs"), shared_network_object_source(shared.is_some())).unwrap();
    // icmp-reply: the ICMP echo-reply object is optional in the directory (without it
    // `fakeip_icmp: reply` is refused, prepare_prod N2)
    let icmp = dir.as_ref().map(|d| d.join(ICMP_ECHO_REPLY_OBJECT_FILE)).filter(|p| p.is_file());
    if let Some(src) = &icmp {
        println!("cargo:rerun-if-changed={}", src.display());
        if let Err(e) = fs::copy(src, out.join(ICMP_ECHO_REPLY_OBJECT_FILE)) {
            panic!("ICMP echo-reply eBPF object {} ({e})", src.display());
        }
    }
    fs::write(out.join("icmp_echo_reply_object.rs"), icmp_echo_reply_object_source(icmp.is_some())).unwrap();
    // A3 CO: the cgroup variants, embedded only when the directory holds all of them (a build
    // without them answers `None` and PrepareCgroup fails with `missing eBPF object <variant>`)
    let cgroup = dir.as_ref().is_some_and(|d| CGROUP_OBJECT_FILES.iter().all(|f| d.join(f).is_file()));
    if let Some(dir) = dir.as_ref().filter(|_| cgroup) {
        for file in CGROUP_OBJECT_FILES {
            let src = dir.join(file);
            println!("cargo:rerun-if-changed={}", src.display());
            if let Err(e) = fs::copy(&src, out.join(file)) {
                panic!("cgroup eBPF object {} ({e})", src.display());
            }
        }
    }
    fs::write(out.join("cgroup_objects.rs"), cgroup_objects_source(cgroup)).unwrap();
}

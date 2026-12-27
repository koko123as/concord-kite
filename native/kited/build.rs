//! Embeds the eBPF object built by `build.sh` (cargo +nightly ... --target bpfel-unknown-none).
use std::{env, fs, path::PathBuf};

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let obj = env::var_os("KITED_BPF_OBJ")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest.join("ebpf/target/bpfel-unknown-none/release/kited-progs"));
    println!("cargo:rerun-if-env-changed=KITED_BPF_OBJ");
    println!("cargo:rerun-if-changed={}", obj.display());
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("kited.bpf.o");
    if let Err(e) = fs::copy(&obj, &out) {
        panic!("eBPF object {} not found ({e}); build it first: ./build.sh (or set KITED_BPF_OBJ)", obj.display());
    }
}

//! `cargo xtask build-kited` (was native/kited/build.sh): builds kited-ebpf, first the eBPF object
//! (nightly + bpf-linker, -Z build-std=core, bpfel-unknown-none), then the static binary that
//! embeds it. Needs rustup with stable + nightly (rust-src), the target
//! aarch64-unknown-linux-musl, bpf-linker.
//! Environment (as before): TARGET (default aarch64-unknown-linux-musl), BPF_TARGET_DIR (default
//! native/kited/ebpf/target), CARGO_TARGET_DIR for the binary.
//! Output: native/kited/target/$TARGET/release/kited-ebpf (or under $CARGO_TARGET_DIR).
use crate::{cmd, repo, run};
use std::path::PathBuf;

pub fn build(args: &[String]) {
    if !args.is_empty() {
        crate::die("usage: cargo xtask build-kited   (TARGET, BPF_TARGET_DIR, CARGO_TARGET_DIR from the environment)");
    }
    let kited = repo().join("native/kited");
    let env = |k: &str| std::env::var(k).ok().filter(|s| !s.is_empty());
    let target = env("TARGET").unwrap_or_else(|| "aarch64-unknown-linux-musl".into());
    let bpf_dir = env("BPF_TARGET_DIR").map(|d| kited.join(d)).unwrap_or_else(|| kited.join("ebpf/target"));
    // aya-ebpf picks helper/register bindings for the *device* arch
    run(cmd("cargo")
        .args(["+nightly", "build", "--release", "-Z", "build-std=core", "--target", "bpfel-unknown-none"])
        .current_dir(kited.join("ebpf"))
        .env("CARGO_TARGET_DIR", &bpf_dir)
        .env("AYA_BPF_TARGET_ARCH", "aarch64"));
    let obj = bpf_dir.join("bpfel-unknown-none/release/kited-progs");
    // (informational, as before: the section list, errors ignored)
    let _ = cmd("llvm-objdump").arg("-h").arg(&obj).output();
    run(cmd("cargo")
        .args(["+stable", "build", "--release", "--target", &target])
        .current_dir(&kited)
        .env("AYA_BPF_TARGET_ARCH", "aarch64")
        .env("KITED_BPF_OBJ", &obj));
    let out = env("CARGO_TARGET_DIR").map(|d| kited.join(d)).unwrap_or_else(|| kited.join("target"));
    let bin: PathBuf = out.join(&target).join("release/kited-ebpf");
    match std::fs::metadata(&bin) {
        Ok(m) => println!("{} {} bytes", bin.display(), m.len()),
        Err(e) => crate::die(format!("{}: {e}", bin.display())),
    }
}

//! Builds the eBPF programs (ebpf/, own workspace) with nightly + bpf-linker for
//! bpfel-unknown-none and copies the object into OUT_DIR for `include_bytes_aligned!` (what
//! the removed `cargo xtask build-kited` did for kited), and generates the default bypass list / DNS upstreams
//! from the module's single settings definition (files/scripts/settings.def: @list RESERVED4, the
//! DNS_UPSTREAMS default).
//!
//! CORE_EBPF_BPF_OBJ=<object> skips the eBPF build (CI builds the object once, checks it and
//! passes it here). AYA_BPF_TARGET_ARCH defaults to the crate's own target arch: aya-ebpf picks
//! the helper/register bindings for the arch the programs will run on.
use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    gen_defaults(&manifest);
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    println!("cargo:rerun-if-env-changed=CORE_EBPF_BPF_OBJ");
    println!("cargo:rerun-if-env-changed=AYA_BPF_TARGET_ARCH");
    let obj = match env::var_os("CORE_EBPF_BPF_OBJ").filter(|v| !v.is_empty()) {
        Some(o) => PathBuf::from(o),
        None => build_bpf(&manifest, &out),
    };
    println!("cargo:rerun-if-changed={}", obj.display());
    if let Err(e) = fs::copy(&obj, out.join("core-ebpf.bpf.o")) {
        panic!("eBPF object {} ({e})", obj.display());
    }
}

/// cargo +nightly build --release -Z build-std=core --target bpfel-unknown-none in ebpf/
fn build_bpf(manifest: &std::path::Path, out: &std::path::Path) -> PathBuf {
    let dir = manifest.join("ebpf");
    for p in ["src", "Cargo.toml", "Cargo.lock", "../common/src", "../common/Cargo.toml"] {
        println!("cargo:rerun-if-changed={}", dir.join(p).display());
    }
    let arch = env::var("AYA_BPF_TARGET_ARCH")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| env::var("CARGO_CFG_TARGET_ARCH").unwrap());
    let target_dir = out.join("bpf");
    let mut c = Command::new("cargo");
    c.args(["+nightly", "build", "--release", "-Z", "build-std=core", "--target", "bpfel-unknown-none"])
        .current_dir(&dir)
        .env("CARGO_TARGET_DIR", &target_dir)
        .env("AYA_BPF_TARGET_ARCH", arch);
    // the outer build's toolchain and flags must not leak into the nightly BPF build
    for (k, _) in env::vars_os() {
        let k = k.to_string_lossy().into_owned();
        if k == "RUSTUP_TOOLCHAIN"
            || k == "RUSTC"
            || k == "RUSTDOC"
            || k == "RUSTC_WRAPPER"
            || k == "RUSTC_WORKSPACE_WRAPPER"
            || k == "RUSTFLAGS"
            || k == "CARGO_ENCODED_RUSTFLAGS"
            || k == "CARGO_BUILD_TARGET"
            || k == "CARGO_MAKEFLAGS"
            || k.starts_with("CARGO_TARGET_")
            || k.starts_with("CARGO_CFG_")
            || k.starts_with("CARGO_FEATURE_")
            || k.starts_with("CARGO_PKG_")
            || k.starts_with("CARGO_MANIFEST_")
        {
            c.env_remove(&k);
        }
    }
    c.env("CARGO_TARGET_DIR", &target_dir);
    let st = c.status().unwrap_or_else(|e| panic!("running cargo +nightly for the eBPF programs: {e}"));
    assert!(
        st.success(),
        "building the eBPF programs failed ({st}); needs rustup nightly with rust-src and bpf-linker on PATH, \
         or CORE_EBPF_BPF_OBJ=<prebuilt object>"
    );
    target_dir.join("bpfel-unknown-none/release/core-ebpf-progs")
}

/// `pub const DEFAULT_BYPASS` / `DEFAULT_DNS_UPSTREAMS` from files/scripts/settings.def
fn gen_defaults(manifest: &std::path::Path) {
    let def = env::var_os("CORE_EBPF_SETTINGS_DEF")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest.join("../../files/scripts/settings.def"));
    println!("cargo:rerun-if-env-changed=CORE_EBPF_SETTINGS_DEF");
    println!("cargo:rerun-if-changed={}", def.display());
    let text = fs::read_to_string(&def).unwrap_or_else(|e| panic!("settings definition {} ({e})", def.display()));
    let mut reserved4 = None;
    let mut dns = None;
    for line in text.lines() {
        let mut w = line.split_whitespace();
        if w.next() == Some("@list") && w.next() == Some("RESERVED4") {
            reserved4 = Some(w.map(str::to_string).collect::<Vec<_>>());
        } else if line.starts_with("DNS_UPSTREAMS |") {
            let v = line.splitn(4, " | ").nth(3).unwrap_or("").trim().trim_matches('"');
            dns = Some(v.split_whitespace().map(str::to_string).collect::<Vec<_>>());
        }
    }
    let reserved4 = reserved4.expect("settings.def: no @list RESERVED4");
    let dns = dns.expect("settings.def: no DNS_UPSTREAMS");
    assert!(!reserved4.is_empty() && !dns.is_empty(), "settings.def: empty RESERVED4 / DNS_UPSTREAMS");
    let list = |v: &[String]| v.iter().map(|s| format!("{s:?}")).collect::<Vec<_>>().join(", ");
    let code = format!(
        "/// Reserved / private ranges never sent to the proxy (settings.def @list RESERVED4).\n\
         pub const DEFAULT_BYPASS: &[&str] = &[{}];\n\
         /// Default DNS upstreams (settings.def DNS_UPSTREAMS); the module passes its own list.\n\
         pub const DEFAULT_DNS_UPSTREAMS: &[&str] = &[{}];\n",
        list(&reserved4),
        list(&dns)
    );
    fs::write(PathBuf::from(env::var("OUT_DIR").unwrap()).join("defaults.rs"), code).unwrap();
}

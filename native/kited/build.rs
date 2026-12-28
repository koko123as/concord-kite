//! Embeds the eBPF object built by `cargo xtask build-kited` (cargo +nightly ... --target bpfel-unknown-none) and
//! generates the default bypass list / DNS upstreams from the module's single settings
//! definition (files/scripts/settings.def: @list RESERVED4, the DNS_UPSTREAMS default).
use std::{env, fs, path::PathBuf};

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let obj = env::var_os("KITED_BPF_OBJ")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest.join("ebpf/target/bpfel-unknown-none/release/kited-progs"));
    println!("cargo:rerun-if-env-changed=KITED_BPF_OBJ");
    println!("cargo:rerun-if-changed={}", obj.display());
    gen_defaults(&manifest);
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("kited.bpf.o");
    if let Err(e) = fs::copy(&obj, &out) {
        panic!(
            "eBPF object {} not found ({e}); build it first: cargo xtask build-kited (or set KITED_BPF_OBJ)",
            obj.display()
        );
    }
}

/// `pub const DEFAULT_BYPASS` / `DEFAULT_DNS_UPSTREAMS` from files/scripts/settings.def
fn gen_defaults(manifest: &std::path::Path) {
    let def = env::var_os("KITED_SETTINGS_DEF")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest.join("../../files/scripts/settings.def"));
    println!("cargo:rerun-if-env-changed=KITED_SETTINGS_DEF");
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

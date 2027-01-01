//! `cargo xtask <command>`: build and CI tasks for the repository (developer machines and CI only,
//! nothing here ships in the module). Run from the repository root (the alias in
//! .cargo/config.toml points at xtask/Cargo.toml relative to the current directory).
//!
//!   build-panel [--no-install]   panel/ (npm ci, npm run build) -> files/run/ui
//!   fetch-bins                   tools/bins.lock -> files/bin (OUT=dir to put them elsewhere)
//!   build-core [--prepare]       the concord core from source: tools/core.lock + native/core-patches
//!                                (static aarch64 musl, files/bin/concord)
//!   stackcheck OBJECT [PROG...]  reads of unwritten stack bytes in an eBPF object (the data plane's
//!                                programs, native/core-ebpf/ebpf-progs; tools/bpf-objects-check.sh)
//!
//! Each replaces a shell script of the same job with the same behaviour (download addresses,
//! checks, output paths, arguments, messages): tools/build-panel.sh, tools/fetch-bins.sh,
//! native/kited/tools/stackcheck.py. build-kited (was native/kited/build.sh) went with kited: the
//! eBPF data plane is native/core-ebpf, whose programs (ebpf-progs/) CI builds and hands to
//! core-ebpf-tc as CORE_EBPF_TC_OBJ_DIR.
mod bins;
mod core;
mod panel;
#[allow(dead_code)]
#[path = "../../native/concordd/src/sha256.rs"]
mod sha256;
mod stackcheck;

use std::path::PathBuf;
use std::process::{exit, Command};

const USAGE: &str = "usage: cargo xtask <command>
  build-panel [--no-install]   build panel/ into files/run/ui (npm ci unless --no-install, npm run build)
  fetch-bins                   download the pinned binaries of tools/bins.lock into files/bin (OUT=dir)
  build-core [--prepare]       build the concord core from tools/core.lock + native/core-patches into files/bin
                               (CORE_SRC_DIR, TARGET, OUT, CORE_FEATURES, CORE_JOBS; --prepare: source only)
  stackcheck OBJECT [PROG...]  check an eBPF object's programs for reads of unwritten stack bytes";

/// The repository root (xtask/ is one level below it).
pub fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().expect("xtask has a parent directory").to_path_buf()
}

/// A command without the variables `cargo run` sets for xtask itself, so a nested cargo (or npm
/// running one) sees the environment the old scripts saw.
pub fn cmd(prog: &str) -> Command {
    let mut c = Command::new(prog);
    for (k, _) in std::env::vars_os() {
        let k = k.to_string_lossy();
        if k == "CARGO"
            || k == "RUSTUP_TOOLCHAIN"
            || k.starts_with("CARGO_PKG_")
            || matches!(
                &*k,
                "CARGO_MANIFEST_DIR"
                    | "CARGO_MANIFEST_PATH"
                    | "CARGO_CRATE_NAME"
                    | "CARGO_BIN_NAME"
                    | "CARGO_PRIMARY_PACKAGE"
            )
        {
            c.env_remove(&*k);
        }
    }
    c
}

/// Runs a command; a failure ends xtask with its exit code (like `set -e`).
pub fn run(c: &mut Command) {
    match c.status() {
        Ok(s) if s.success() => {}
        Ok(s) => {
            eprintln!("xtask: {:?} failed ({s})", c.get_program());
            exit(s.code().unwrap_or(1));
        }
        Err(e) => {
            eprintln!("xtask: cannot run {:?}: {e}", c.get_program());
            exit(127);
        }
    }
}

pub fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("{msg}");
    exit(1)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rest = &args[args.len().min(1)..];
    match args.first().map(String::as_str) {
        Some("build-panel") => panel::build(rest),
        Some("fetch-bins") => bins::fetch(rest),
        Some("build-core") => core::build(rest),
        Some("stackcheck") => exit(stackcheck::main(rest)),
        Some("-h" | "--help" | "help") => println!("{USAGE}"),
        _ => {
            eprintln!("{USAGE}");
            exit(2)
        }
    }
}

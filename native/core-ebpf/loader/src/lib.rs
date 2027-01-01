//! User-space half of loading the kite-ebpf objects (reF1nd/sing-ebpf `c897f17c110c`
//! `internal/core`), pure Rust:
//!
//! * [`rewrite`] – what the Go loader does to a parsed `CollectionSpec` before loading
//!   (kernel program names, map overrides, SK_STORAGE BTF, netns guards), done to the ELF
//!   image aya will parse;
//! * [`kernel_btf`] – the running kernel's BTF (`/sys/kernel/btf/vmlinux`): the struct offsets
//!   and kfunc / iterator ids `core-ebpf-asm::map_count` is assembled from (what cilium/ebpf's
//!   CO-RE and kfunc resolution give `map_count.go::readKernelMapCounts`);
//! * [`plan`] – the capacity plans of the Go backends as [`Plan`]s;
//! * [`load`] – the rewritten object into aya, with map replacements;
//! * [`elf`], [`btf`], [`btf_ext`] – the object formats underneath.

pub mod btf;
pub mod btf_ext;
pub mod elf;
pub mod kernel_btf;
pub mod load;
pub mod plan;
pub mod rewrite;

pub use load::{load, LoadError, Replacement};
pub use rewrite::{rewrite, MapOverride, Plan, ProgramSelection};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Malformed or unsupported object file.
    Elf(&'static str),
    /// Malformed BTF, or a BTF lookup that failed.
    Btf(String),
    /// The plan does not fit the object (`loader.go` errors).
    Plan(String),
    /// Reading kernel BTF failed.
    Io(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Elf(m) => write!(f, "eBPF object: {m}"),
            Error::Btf(m) => write!(f, "BTF: {m}"),
            Error::Plan(m) => f.write_str(m),
            Error::Io(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for Error {}

//! Raw `bpf(2)`: the map, program, BTF and cgroup-attach commands self-bypass and the
//! process tracker issue, without a loader library.
//!
//! These are the operations sing-ebpf performs through cilium/ebpf (`CiliumEBPF.NewMap`,
//! `Map.{Update,Lookup,Delete,NextKey}`, `CiliumEBPF.NewProgram`, `link.AttachRawLink`,
//! `link.RawAttachProgram`, `link.RawDetachProgram`, `link.QueryPrograms`,
//! `CiliumEBPF.NewProgramFromID` + `Program.Info`, `btf.NewHandle`), encoded as the kernel's
//! `union bpf_attr` (include/uapi/linux/bpf.h). Program names are truncated to the kernel's
//! 15 bytes the way cilium does; a verifier rejection is retried once with a log, like
//! cilium's `VerifierError`.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use core_ebpf_asm::insn::Program;

use crate::cgroup_attach::{CgroupOps, Fd};
use crate::kernel::AttachType;

/// `enum bpf_cmd`
mod cmd {
    pub const MAP_CREATE: i32 = 0;
    pub const MAP_LOOKUP_ELEM: i32 = 1;
    pub const MAP_UPDATE_ELEM: i32 = 2;
    pub const MAP_DELETE_ELEM: i32 = 3;
    pub const MAP_GET_NEXT_KEY: i32 = 4;
    pub const PROG_LOAD: i32 = 5;
    pub const PROG_ATTACH: i32 = 8;
    pub const PROG_DETACH: i32 = 9;
    pub const PROG_GET_FD_BY_ID: i32 = 13;
    pub const OBJ_GET_INFO_BY_FD: i32 = 15;
    pub const PROG_QUERY: i32 = 16;
    pub const BTF_LOAD: i32 = 18;
    pub const LINK_CREATE: i32 = 28;
}

/// `enum bpf_map_type`
pub mod map_type {
    pub const HASH: u32 = 1;
    pub const ARRAY: u32 = 2;
    pub const PERCPU_ARRAY: u32 = 6;
    pub const LRU_HASH: u32 = 9;
    pub const LPM_TRIE: u32 = 11;
    pub const SK_STORAGE: u32 = 24;
}

/// `enum bpf_prog_type`
pub mod prog_type {
    pub const CGROUP_SOCK: u32 = 9;
    pub const CGROUP_SOCK_ADDR: u32 = 18;
}

/// `BPF_F_NO_PREALLOC` (self_bypass.go::bpfFlagNoPrealloc)
pub const BPF_F_NO_PREALLOC: u32 = 1;
/// `BPF_ANY`
pub const BPF_ANY: u64 = 0;
/// `BPF_OBJ_NAME_LEN`
const OBJ_NAME_LEN: usize = 16;

/// A zeroed `union bpf_attr` large enough for every command used here.
struct Attr([u8; 128]);

impl Attr {
    fn new() -> Attr {
        Attr([0; 128])
    }
    fn u32(&mut self, off: usize, v: u32) -> &mut Self {
        self.0[off..off + 4].copy_from_slice(&v.to_ne_bytes());
        self
    }
    fn u64(&mut self, off: usize, v: u64) -> &mut Self {
        self.0[off..off + 8].copy_from_slice(&v.to_ne_bytes());
        self
    }
    fn name(&mut self, off: usize, name: &str) -> &mut Self {
        let bytes = name.as_bytes();
        let n = bytes.len().min(OBJ_NAME_LEN - 1);
        self.0[off..off + n].copy_from_slice(&bytes[..n]);
        self
    }
    fn get_u32(&self, off: usize) -> u32 {
        u32::from_ne_bytes(self.0[off..off + 4].try_into().unwrap())
    }
}

fn bpf(command: i32, attr: &mut Attr, size: usize) -> io::Result<i64> {
    // SAFETY: attr is a valid, zero-padded bpf_attr of at least `size` bytes.
    let r = unsafe { libc::syscall(libc::SYS_bpf, command, attr.0.as_mut_ptr(), size as u32) };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

/// cilium's wrapper over a bpf(2) errno, with Go's `Errno.Error()` text (not Rust's
/// "Operation not permitted (os error 1)"): link/link_other.go:60 `create link: %w`,
/// link/program.go:65 `attach program: %w`. The errno stays reachable through
/// [`crate::cgroup_attach::errno_of`] (`errors.Is` upstream). An error without an errno is kept.
pub(crate) fn cilium_errno(e: io::Error, what: &str) -> io::Error {
    match e.raw_os_error() {
        Some(code) => io::Error::new(
            e.kind(),
            crate::cgroup_attach::ErrnoMessage {
                code,
                message: format!("{what}: {}", core_ebpf_probe::go_errno::go_errno_text(i64::from(code))),
            },
        ),
        None => e,
    }
}

fn bpf_fd(command: i32, attr: &mut Attr, size: usize) -> io::Result<OwnedFd> {
    let fd = bpf(command, attr, size)? as RawFd;
    // SAFETY: the kernel returned a new descriptor we own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// What `BPF_MAP_CREATE` needs (cilium `MapSpec` subset).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MapSpec {
    pub name: &'static str,
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub flags: u32,
    /// `(btf_fd, key_type_id, value_type_id)`
    pub btf: Option<(RawFd, u32, u32)>,
}

/// cilium internal/sys/syscall.go:13 `ENOTSUPP = unix.Errno(524)`.
const ENOTSUPP: i32 = core_ebpf_probe::bpf::ENOTSUPP;

/// cilium `MapType.String()` (types_string.go:61-73) for the map types created here.
fn map_type_name(map_type: u32) -> String {
    match map_type {
        0 => "UnspecifiedMap".into(),
        map_type::HASH => "Hash".into(),
        map_type::ARRAY => "Array".into(),
        map_type::PERCPU_ARRAY => "PerCPUArray".into(),
        map_type::LRU_HASH => "LRUHash".into(),
        map_type::LPM_TRIE => "LPMTrie".into(),
        map_type::SK_STORAGE => "SkStorage".into(),
        other => format!("MapType({other})"),
    }
}

/// cilium `MapType.mustHaveNoPrealloc` (types.go:180-189) for the types created here.
fn must_have_no_prealloc(map_type: u32) -> bool {
    matches!(map_type, map_type::SK_STORAGE | map_type::LPM_TRIE)
}

/// cilium `MapType.mustHaveZeroMaxEntries` (types.go:192-199) for the types created here.
fn must_have_zero_max_entries(map_type: u32) -> bool {
    map_type == map_type::SK_STORAGE
}

/// The text of a failed `BPF_MAP_CREATE` as sing-ebpf sees it from `CiliumEBPF.NewMap`:
/// map.go:383 `"creating map: %w"` over :665-733 handleMapCreateError on Linux, the errno worded
/// as cilium's `wrappedErrno` (internal/sys/syscall.go:200-205). EPERM gets the memlock hint
/// (:678-680), EINVAL the spec hints (:682-695). Not reproduced (推断: never reached here):
/// ErrTokenCapabilities (:673-675, only with a BPF token, which needs a non-initial user
/// namespace with a delegating bpffs, internal/sys/token.go:131-150), the nested-map /
/// mutability / mmapable / inner-map / ringbuf branches (no such specs here), and the
/// no-prealloc feature probe (:718-722, passes on every kernel with LPM tries, Linux >= 4.6).
pub fn map_create_error_text(spec: &MapSpec, e: i32) -> String {
    let err = core_ebpf_probe::bpf::bpf_errno_text(e);
    let text = if e == libc::EPERM {
        format!("map create: {err} (MEMLOCK may be too low, consider rlimit.RemoveMemlock)")
    } else if e == libc::EINVAL && spec.max_entries == 0 && !must_have_zero_max_entries(spec.map_type) {
        format!("map create: {err} (MaxEntries may be incorrectly set to zero)")
    } else if e == libc::EINVAL && spec.map_type == 0 {
        "map create: cannot use type UnspecifiedMap".into()
    } else if e == libc::EINVAL && spec.flags & BPF_F_NO_PREALLOC != 0 && !must_have_no_prealloc(spec.map_type) {
        format!(
            "map create: {err} (BPF_F_NO_PREALLOC flag may be incompatible with map type {})",
            map_type_name(spec.map_type)
        )
    } else if e == libc::EINVAL && spec.flags & BPF_F_NO_PREALLOC == 0 && must_have_no_prealloc(spec.map_type) {
        format!(
            "map create: {err} (BPF_F_NO_PREALLOC flag may need to be set for map type {})",
            map_type_name(spec.map_type)
        )
    } else {
        format!("map create: {err}")
    };
    format!("creating map: {text}")
}

/// A BPF map descriptor.
#[derive(Debug)]
pub struct MapFd(OwnedFd);

impl MapFd {
    /// `BPF_MAP_CREATE`
    pub fn create(spec: &MapSpec) -> io::Result<MapFd> {
        let mut attr = Attr::new();
        attr.u32(0, spec.map_type)
            .u32(4, spec.key_size)
            .u32(8, spec.value_size)
            .u32(12, spec.max_entries)
            .u32(16, spec.flags)
            .name(28, spec.name);
        if let Some((btf_fd, key, value)) = spec.btf {
            attr.u32(48, btf_fd as u32).u32(52, key).u32(56, value);
        }
        let mut result = bpf_fd(cmd::MAP_CREATE, &mut attr, 72);
        // map.go:646-651: some map types reject BTF k/v on older kernels; drop it and retry.
        if let Err(e) = &result {
            if spec.btf.is_some() && matches!(e.raw_os_error(), Some(ENOTSUPP | libc::EINVAL)) {
                attr.u32(48, 0).u32(52, 0).u32(56, 0);
                result = bpf_fd(cmd::MAP_CREATE, &mut attr, 72);
            }
        }
        result.map(MapFd).map_err(|e| {
            let code = e.raw_os_error().unwrap_or(libc::EINVAL);
            io::Error::new(
                e.kind(),
                crate::cgroup_attach::ErrnoMessage { code, message: map_create_error_text(spec, code) },
            )
        })
    }

    pub fn fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }

    fn elem(&self, command: i32, key: *const u8, value: *mut u8, flags: u64) -> io::Result<()> {
        let mut attr = Attr::new();
        attr.u32(0, self.fd() as u32).u64(8, key as u64).u64(16, value as u64).u64(24, flags);
        bpf(command, &mut attr, 32).map(drop)
    }

    /// `BPF_MAP_UPDATE_ELEM`
    pub fn update(&self, key: &[u8], value: &[u8], flags: u64) -> io::Result<()> {
        self.elem(cmd::MAP_UPDATE_ELEM, key.as_ptr(), value.as_ptr() as *mut u8, flags)
    }

    /// `BPF_MAP_LOOKUP_ELEM`; `Ok(false)` for a missing key.
    pub fn lookup(&self, key: &[u8], value: &mut [u8]) -> io::Result<bool> {
        match self.elem(cmd::MAP_LOOKUP_ELEM, key.as_ptr(), value.as_mut_ptr(), 0) {
            Ok(()) => Ok(true),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// `BPF_MAP_DELETE_ELEM` (ENOENT is returned as an error with that errno).
    pub fn delete(&self, key: &[u8]) -> io::Result<()> {
        self.elem(cmd::MAP_DELETE_ELEM, key.as_ptr(), std::ptr::null_mut(), 0)
    }

    /// `BPF_MAP_GET_NEXT_KEY`; `Ok(false)` at the end.
    pub fn next_key(&self, key: Option<&[u8]>, next: &mut [u8]) -> io::Result<bool> {
        let key = key.map_or(std::ptr::null(), <[u8]>::as_ptr);
        match self.elem(cmd::MAP_GET_NEXT_KEY, key, next.as_mut_ptr(), 0) {
            Ok(()) => Ok(true),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

/// A loaded program descriptor.
#[derive(Debug)]
pub struct ProgFd(OwnedFd);

impl ProgFd {
    pub fn fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
    pub fn into_raw(self) -> RawFd {
        std::os::fd::IntoRawFd::into_raw_fd(self.0)
    }
}

/// `BPF_PROG_LOAD` of a hand-assembled program, as the little-endian (bpfel) image
/// [`Program::to_bytes`] gives. A rejection is retried with a verifier log, which is appended to
/// the error (cilium `VerifierError`).
pub fn load_program(
    name: &str,
    program_type: u32,
    attach: Option<AttachType>,
    program: &Program,
) -> io::Result<ProgFd> {
    let code = program.to_bytes().map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let license = b"GPL\0";
    let attempt = |log: Option<&mut Vec<u8>>| {
        let mut attr = Attr::new();
        attr.u32(0, program_type)
            .u32(4, (code.len() / 8) as u32)
            .u64(8, code.as_ptr() as u64)
            .u64(16, license.as_ptr() as u64)
            .name(48, name)
            .u32(68, attach.map_or(0, AttachType::kernel_value));
        if let Some(log) = log {
            attr.u32(24, 1).u32(28, log.len() as u32).u64(32, log.as_mut_ptr() as u64);
        }
        bpf_fd(cmd::PROG_LOAD, &mut attr, 72).map(ProgFd)
    };
    match attempt(None) {
        Ok(fd) => Ok(fd),
        Err(first) => {
            let mut log = vec![0u8; 1 << 16];
            match attempt(Some(&mut log)) {
                Ok(fd) => Ok(fd),
                Err(_) => {
                    let end = log.iter().position(|b| *b == 0).unwrap_or(log.len());
                    let text = String::from_utf8_lossy(&log[..end]).trim().replace('\n', "; ");
                    if text.is_empty() {
                        Err(first)
                    } else {
                        Err(crate::cgroup_attach::ErrnoMessage {
                            code: first.raw_os_error().unwrap_or(libc::EINVAL),
                            message: format!("load program: {first}: {text}"),
                        }
                        .into())
                    }
                }
            }
        }
    }
}

impl From<crate::cgroup_attach::ErrnoMessage> for io::Error {
    fn from(e: crate::cgroup_attach::ErrnoMessage) -> io::Error {
        io::Error::other(e)
    }
}

/// The key / value BTF of the self-bypass SK_STORAGE map: `int` (signed, 32 bits) and `__u32`
/// (self_bypass.go::selfBypassStorageKeyType / selfBypassStorageValueType), type ids 1 and 2,
/// encoded by the shared BTF writer (`core_ebpf_loader::btf`, little-endian only: bpfel).
pub fn storage_btf_blob() -> Vec<u8> {
    let mut btf = core_ebpf_loader::btf::Btf::default();
    let key = btf.int_type("int", 4, true);
    let value = btf.int_type("__u32", 4, false);
    debug_assert_eq!((key, value), (1, 2));
    btf.to_bytes()
}

/// `BPF_OBJ_GET_INFO_BY_FD` on a map: its kernel id (`struct bpf_map_info.id`, offset 4; cilium
/// `MapInfo.ID()`). R29 c3b-M1: the process tracker records the shared metadata map's id at
/// attach so a later scan can tell the map it was given from whatever reuses the fd number.
pub fn map_id_by_fd(fd: RawFd) -> io::Result<u32> {
    let mut info = [0u8; 80];
    let mut attr = Attr::new();
    attr.u32(0, fd as u32).u32(4, info.len() as u32).u64(8, info.as_mut_ptr() as u64);
    bpf(cmd::OBJ_GET_INFO_BY_FD, &mut attr, 16)?;
    Ok(u32::from_ne_bytes(info[4..8].try_into().unwrap()))
}

/// `BPF_BTF_LOAD`
pub fn load_btf(blob: &[u8]) -> io::Result<OwnedFd> {
    let mut attr = Attr::new();
    attr.u64(0, blob.as_ptr() as u64).u32(16, blob.len() as u32);
    bpf_fd(cmd::BTF_LOAD, &mut attr, 32)
}

/// The real [`CgroupOps`].
#[derive(Clone, Copy, Debug, Default)]
pub struct SysCgroupOps;

impl CgroupOps for SysCgroupOps {
    fn open_cgroup(&self, path: &str) -> io::Result<Fd> {
        let file = std::fs::File::open(path)?;
        Ok(std::os::fd::IntoRawFd::into_raw_fd(file))
    }

    fn link_create(&self, target: Fd, program: Fd, attach: AttachType) -> io::Result<Fd> {
        let mut attr = Attr::new();
        attr.u32(0, program as u32).u32(4, target as u32).u32(8, attach.kernel_value());
        bpf(cmd::LINK_CREATE, &mut attr, 48).map(|fd| fd as Fd).map_err(|e| cilium_errno(e, "create link"))
    }

    fn prog_attach(&self, target: Fd, program: Fd, attach: AttachType, flags: u32) -> io::Result<()> {
        let mut attr = Attr::new();
        attr.u32(0, target as u32).u32(4, program as u32).u32(8, attach.kernel_value()).u32(12, flags);
        bpf(cmd::PROG_ATTACH, &mut attr, 20).map(drop).map_err(|e| cilium_errno(e, "attach program"))
    }

    fn prog_detach(&self, target: Fd, program: Fd, attach: AttachType) -> io::Result<()> {
        let mut attr = Attr::new();
        attr.u32(0, target as u32).u32(4, program as u32).u32(8, attach.kernel_value());
        bpf(cmd::PROG_DETACH, &mut attr, 20).map(drop)
    }

    fn prog_query(&self, target: Fd, attach: AttachType) -> io::Result<Vec<u32>> {
        let mut ids = vec![0u32; 64];
        let mut attr = Attr::new();
        attr.u32(0, target as u32)
            .u32(4, attach.kernel_value())
            .u64(16, ids.as_mut_ptr() as u64)
            .u32(24, ids.len() as u32);
        bpf(cmd::PROG_QUERY, &mut attr, 32)?;
        let count = attr.get_u32(24) as usize;
        ids.truncate(count.min(64));
        Ok(ids)
    }

    /// loader.go::describeCgroupProgram
    fn describe_program(&self, id: u32) -> String {
        let mut attr = Attr::new();
        attr.u32(0, id);
        let Ok(fd) = bpf_fd(cmd::PROG_GET_FD_BY_ID, &mut attr, 16) else {
            return format!("id={id}");
        };
        let mut info = [0u8; 80];
        let mut attr = Attr::new();
        attr.u32(0, fd.as_raw_fd() as u32).u32(4, info.len() as u32).u64(8, info.as_mut_ptr() as u64);
        if bpf(cmd::OBJ_GET_INFO_BY_FD, &mut attr, 16).is_err() {
            return format!("id={id}");
        }
        let name = &info[64..80];
        let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
        if end == 0 {
            return format!("id={id}");
        }
        format!("id={id} name={}", String::from_utf8_lossy(&name[..end]))
    }

    fn close_fd(&self, fd: Fd) -> io::Result<()> {
        // SAFETY: the caller hands over a descriptor it owns.
        if unsafe { libc::close(fd) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ebpf_asm::insn::exit;

    fn privileged() -> bool {
        std::env::var("KITE_EBPF_PRIV").as_deref() == Ok("1")
    }

    fn spec(map_type: u32, max_entries: u32, flags: u32) -> MapSpec {
        MapSpec { name: "t", map_type, key_size: 8, value_size: 4, max_entries, flags, btf: None }
    }

    // fix/cgroup-mark-fallback (device: "attach cgroup SO_MARK probe: Operation not permitted
    // (os error 1)"): the SO_MARK probe's attach errors carry cilium's wrappers with Go's errno
    // text, as sing-ebpf internal/core/cgroup_mark_probe.go:74-76 reports them through
    // cgroup_attachment.go:99-119 (cilium link/link_other.go:60 `create link: %w`,
    // link/program.go:65 `attach program: %w`, sing exceptions/multi.go:15 `(a | b)`).
    #[test]
    fn cgroup_attach_errors_have_cilium_wrappers_and_go_errno_text() {
        use crate::cgroup_attach::errno_of;
        let link = cilium_errno(io::Error::from_raw_os_error(libc::EPERM), "create link");
        assert_eq!(link.to_string(), "create link: operation not permitted");
        assert_eq!(errno_of(&link), Some(libc::EPERM));
        assert!(crate::cgroup_attach::cgroup_link_unavailable(&link));
        let attach = cilium_errno(io::Error::from_raw_os_error(libc::EPERM), "attach program");
        assert_eq!(attach.to_string(), "attach program: operation not permitted");
        assert!(crate::cgroup_attach::cgroup_multi_attach_unavailable(&attach));
        let joined = crate::error::join([Some(link), Some(attach)]).unwrap();
        assert_eq!(
            joined.to_string(),
            "(create link: operation not permitted | attach program: operation not permitted)"
        );
        let probe = crate::error::cause(joined, "attach cgroup SO_MARK probe");
        assert_eq!(
            probe.to_string(),
            "attach cgroup SO_MARK probe: (create link: operation not permitted | attach program: operation not permitted)"
        );
        assert!(!probe.to_string().contains("os error"));
        // an error without an errno is kept as it is
        assert_eq!(cilium_errno(io::Error::other("x"), "create link").to_string(), "x");
    }

    // cilium map.go:383 "creating map: %w" + :678-680 EPERM memlock hint; the self-bypass socket
    // map spec is sing-ebpf self_bypass.go:334-341.
    #[test]
    fn map_create_eperm_has_creating_map_prefix_and_memlock_hint() {
        assert_eq!(
            map_create_error_text(&spec(map_type::HASH, 64, BPF_F_NO_PREALLOC), libc::EPERM),
            "creating map: map create: operation not permitted (MEMLOCK may be too low, consider rlimit.RemoveMemlock)"
        );
    }

    // cilium map.go:689-691 (Hash does not have to be no-prealloc, types.go:180-189).
    #[test]
    fn map_create_einval_no_prealloc_incompatible_hint() {
        assert_eq!(
            map_create_error_text(&spec(map_type::HASH, 64, BPF_F_NO_PREALLOC), libc::EINVAL),
            "creating map: map create: invalid argument (BPF_F_NO_PREALLOC flag may be incompatible with map type Hash)"
        );
    }

    // cilium map.go:683-685 (Hash must not have zero max entries, types.go:192-199).
    #[test]
    fn map_create_einval_zero_max_entries_hint() {
        assert_eq!(
            map_create_error_text(&spec(map_type::HASH, 0, 0), libc::EINVAL),
            "creating map: map create: invalid argument (MaxEntries may be incorrectly set to zero)"
        );
    }

    // cilium map.go:733 with types.go:180-199: the sk_storage spec (sing-ebpf
    // self_bypass.go:360-371, zero entries, no-prealloc) takes no EINVAL hint.
    #[test]
    fn map_create_einval_sk_storage_plain() {
        assert_eq!(
            map_create_error_text(&spec(map_type::SK_STORAGE, 0, BPF_F_NO_PREALLOC), libc::EINVAL),
            "creating map: map create: invalid argument"
        );
    }

    // cilium map.go:692-694 (LPMTrie must be no-prealloc, types.go:184-185).
    #[test]
    fn map_create_einval_lpm_needs_no_prealloc_hint() {
        assert_eq!(
            map_create_error_text(&spec(map_type::LPM_TRIE, 16, 0), libc::EINVAL),
            "creating map: map create: invalid argument (BPF_F_NO_PREALLOC flag may need to be set for map type LPMTrie)"
        );
    }

    // cilium map.go:686-688.
    #[test]
    fn map_create_einval_unspecified_type() {
        assert_eq!(
            map_create_error_text(&spec(0, 16, 0), libc::EINVAL),
            "creating map: map create: cannot use type UnspecifiedMap"
        );
    }

    // cilium internal/sys/syscall.go:200-205 wrappedErrno + map.go:733.
    #[test]
    fn map_create_enotsupp_and_other_errno_plain() {
        assert_eq!(
            map_create_error_text(&spec(map_type::LRU_HASH, 16, 0), ENOTSUPP),
            "creating map: map create: operation not supported"
        );
        assert_eq!(
            map_create_error_text(&spec(map_type::PERCPU_ARRAY, 16, 0), libc::ENOMEM),
            "creating map: map create: cannot allocate memory"
        );
    }

    // sing-ebpf bpf_permission.go:121-123 / errors.Is: the errno survives the cilium wording
    // and the EPERM explanation.
    #[test]
    fn map_create_error_keeps_errno() {
        let worded = || {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                crate::cgroup_attach::ErrnoMessage {
                    code: libc::EPERM,
                    message: map_create_error_text(&spec(map_type::HASH, 64, BPF_F_NO_PREALLOC), libc::EPERM),
                },
            )
        };
        assert_eq!(crate::error::errno(&worded()), Some(libc::EPERM));
        let explained = io::Error::new(
            io::ErrorKind::PermissionDenied,
            crate::bpf_permission::BpfPermissionError { cause: "denied".into(), err: worded() },
        );
        assert_eq!(crate::error::errno(&explained), Some(libc::EPERM));
        // bpf_permission.go:117-119
        assert_eq!(explained.to_string(), "denied: creating map: map create: operation not permitted");
    }

    // cilium map.go:383 + :683-685 against the real kernel (htab rejects zero max entries).
    #[test]
    #[ignore = "needs CAP_BPF; KITE_EBPF_PRIV=1"]
    fn privileged_map_create_error_text() {
        if !privileged() {
            return;
        }
        let _ = crate::bpf_permission::raise_memlock_limit();
        let err = MapFd::create(&spec(map_type::HASH, 0, 0)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "creating map: map create: invalid argument (MaxEntries may be incorrectly set to zero)"
        );
        assert_eq!(crate::cgroup_attach::errno_of(&err), Some(libc::EINVAL));
    }

    #[test]
    fn btf_blob_layout() {
        let blob = storage_btf_blob();
        assert_eq!(&blob[0..2], &0xeb9fu16.to_le_bytes());
        assert_eq!(blob.len(), 24 + 32 + 11);
        assert_eq!(&blob[24 + 32..], b"\0int\0__u32\0");
        // the bytes the hand-written encoder produced: header, then INT "int" (signed, 32 bits)
        // and INT "__u32" (32 bits)
        let mut want = vec![0x9f, 0xeb, 1, 0];
        for w in [24u32, 0, 32, 32, 11, 1, 1 << 24, 4, (1 << 24) | 32, 5, 1 << 24, 4, 32] {
            want.extend_from_slice(&w.to_le_bytes());
        }
        want.extend_from_slice(b"\0int\0__u32\0");
        assert_eq!(blob, want);
    }

    #[test]
    fn attr_name_truncates_to_fifteen_bytes() {
        let mut attr = Attr::new();
        attr.name(0, "sb_self_sockets_extra");
        assert_eq!(&attr.0[..16], b"sb_self_sockets\0");
    }

    #[test]
    #[ignore = "needs CAP_BPF; KITE_EBPF_PRIV=1"]
    fn privileged_map_roundtrip_and_program_load() {
        if !privileged() {
            return;
        }
        let _ = crate::bpf_permission::raise_memlock_limit();
        let map = MapFd::create(&MapSpec {
            name: "sb_self_sockets",
            map_type: map_type::HASH,
            key_size: 8,
            value_size: 4,
            max_entries: 16,
            flags: BPF_F_NO_PREALLOC,
            btf: None,
        })
        .unwrap();
        map.update(&7u64.to_ne_bytes(), &1u32.to_ne_bytes(), BPF_ANY).unwrap();
        let mut value = [0u8; 4];
        assert!(map.lookup(&7u64.to_ne_bytes(), &mut value).unwrap());
        assert_eq!(u32::from_ne_bytes(value), 1);
        let mut next = [0u8; 8];
        assert!(map.next_key(None, &mut next).unwrap());
        map.delete(&7u64.to_ne_bytes()).unwrap();
        assert!(!map.lookup(&7u64.to_ne_bytes(), &mut value).unwrap());

        let btf = load_btf(&storage_btf_blob()).unwrap();
        MapFd::create(&MapSpec {
            name: "sb_self_store",
            map_type: map_type::SK_STORAGE,
            key_size: 4,
            value_size: 4,
            max_entries: 0,
            flags: BPF_F_NO_PREALLOC,
            btf: Some((btf.as_raw_fd(), 1, 2)),
        })
        .unwrap();

        let prog = core_ebpf_asm::self_bypass::create_instructions(map.fd(), std::process::id(), None);
        load_program("sb_self_create", prog_type::CGROUP_SOCK, Some(AttachType::InetSockCreate), &prog).unwrap();
        let bad: Program = [exit()].into_iter().collect(); // R0 not initialised: the verifier rejects it with a log.
        let err = load_program("sb_bad", prog_type::CGROUP_SOCK, Some(AttachType::InetSockCreate), &bad).unwrap_err();
        assert!(err.to_string().contains("R0"), "{err}");
    }
}

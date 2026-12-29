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

use crate::asm::{marshal, ByteOrder, Insn};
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
        bpf_fd(cmd::MAP_CREATE, &mut attr, 72).map(MapFd)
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

/// `BPF_PROG_LOAD` of hand-assembled instructions. A rejection is retried with a verifier log,
/// which is appended to the error (cilium `VerifierError`).
pub fn load_program(name: &str, program_type: u32, attach: Option<AttachType>, insns: &[Insn]) -> io::Result<ProgFd> {
    let code = marshal(insns, if cfg!(target_endian = "big") { ByteOrder::Big } else { ByteOrder::Little })
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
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

/// `struct btf_header` + type and string sections for `int` (signed, 32 bits) and `__u32`
/// (self_bypass.go::selfBypassStorageKeyType / selfBypassStorageValueType). Type ids 1 and 2.
pub fn storage_btf_blob() -> Vec<u8> {
    const BTF_KIND_INT: u32 = 1;
    const BTF_INT_SIGNED: u32 = 1;
    let strings = b"\0int\0__u32\0";
    let mut types = Vec::new();
    for (name_off, encoding) in [(1u32, BTF_INT_SIGNED), (5u32, 0)] {
        types.extend_from_slice(&name_off.to_ne_bytes());
        types.extend_from_slice(&(BTF_KIND_INT << 24).to_ne_bytes());
        types.extend_from_slice(&4u32.to_ne_bytes()); // size
        types.extend_from_slice(&((encoding << 24) | 32).to_ne_bytes()); // offset 0, 32 bits
    }
    let mut blob = Vec::new();
    blob.extend_from_slice(&0xeb9fu16.to_ne_bytes());
    blob.push(1); // version
    blob.push(0); // flags
    blob.extend_from_slice(&24u32.to_ne_bytes()); // hdr_len
    blob.extend_from_slice(&0u32.to_ne_bytes()); // type_off
    blob.extend_from_slice(&(types.len() as u32).to_ne_bytes());
    blob.extend_from_slice(&(types.len() as u32).to_ne_bytes()); // str_off
    blob.extend_from_slice(&(strings.len() as u32).to_ne_bytes());
    blob.extend_from_slice(&types);
    blob.extend_from_slice(strings);
    blob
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
        bpf(cmd::LINK_CREATE, &mut attr, 48).map(|fd| fd as Fd)
    }

    fn prog_attach(&self, target: Fd, program: Fd, attach: AttachType, flags: u32) -> io::Result<()> {
        let mut attr = Attr::new();
        attr.u32(0, target as u32).u32(4, program as u32).u32(8, attach.kernel_value()).u32(12, flags);
        bpf(cmd::PROG_ATTACH, &mut attr, 20).map(drop)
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
    use crate::asm::{self, R0};

    fn privileged() -> bool {
        std::env::var("KITE_EBPF_PRIV").as_deref() == Ok("1")
    }

    #[test]
    fn btf_blob_layout() {
        let blob = storage_btf_blob();
        assert_eq!(&blob[0..2], &0xeb9fu16.to_ne_bytes());
        assert_eq!(blob.len(), 24 + 32 + 11);
        assert_eq!(&blob[24 + 32..], b"\0int\0__u32\0");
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

        let prog = crate::programs::self_bypass_create_instructions(map.fd(), std::process::id(), -1);
        load_program("sb_self_create", prog_type::CGROUP_SOCK, Some(AttachType::InetSockCreate), &prog).unwrap();
        let bad = [asm::ret()]; // R0 not initialised: the verifier rejects it with a log.
        let err = load_program("sb_bad", prog_type::CGROUP_SOCK, Some(AttachType::InetSockCreate), &bad).unwrap_err();
        assert!(err.to_string().contains("R0"), "{err}");
        let _ = R0;
    }
}

//! Kernel capability checks that need no eBPF object: raw `bpf(2)` calls that create (and at once
//! close) the kinds of objects the data plane and the planned cgroup socket plane use. `probe`
//! runs them, so they also work where the object is not embedded (concordd, `concordd ebpf
//! probe`): a tc classifier, the direct tables' LPM tries inside an ARRAY_OF_MAPS (v4 and v6, one
//! update + delete each), BTF, cgroup v2 and the cgroup socket hooks (load, and attach / detach on
//! a throw-away child cgroup).
//!
//! Each check answers `Ok(detail)` or `Err(detail)`; nothing here is left behind (fds are closed,
//! the child cgroup is removed).
use std::ffi::CString;
use std::fs;
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use core_ebpf_common::DIRECT_FLAGS;

// bpf(2) commands
const BPF_MAP_CREATE: i64 = 0;
const BPF_MAP_UPDATE_ELEM: i64 = 2;
const BPF_MAP_DELETE_ELEM: i64 = 3;
const BPF_PROG_LOAD: i64 = 5;
const BPF_PROG_ATTACH: i64 = 8;
const BPF_PROG_DETACH: i64 = 9;
const BPF_BTF_LOAD: i64 = 18;

// map / program / attach types (uapi/linux/bpf.h)
const BPF_MAP_TYPE_ARRAY_OF_MAPS: u32 = 12;
const BPF_MAP_TYPE_LPM_TRIE: u32 = 11;
const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;
const BPF_CGROUP_INET4_CONNECT: u32 = 10;
const BPF_CGROUP_INET6_CONNECT: u32 = 11;
const BPF_CGROUP_UDP4_SENDMSG: u32 = 14;
const BPF_CGROUP_UDP6_SENDMSG: u32 = 15;
/// BPF_PROG_ATTACH attach_flags: next to other programs on the same hook (as the cgroup plane)
const BPF_F_ALLOW_MULTI: u32 = 1 << 1;

/// The size of the `bpf_attr` buffer passed to the kernel (larger than every field used; the
/// kernel accepts a bigger attr when the tail is zero).
const ATTR: usize = 128;

/// One eBPF instruction, as the kernel reads it (code, dst/src registers, offset, immediate).
pub(crate) fn insn(code: u8, regs: u8, off: i16, imm: i32) -> [u8; 8] {
    let o = off.to_le_bytes();
    let i = imm.to_le_bytes();
    [code, regs, o[0], o[1], i[0], i[1], i[2], i[3]]
}

/// `r0 = ret; exit`: the smallest program every program type accepts.
pub(crate) fn ret_prog(ret: i32) -> Vec<u8> {
    let mut v = Vec::with_capacity(16);
    v.extend_from_slice(&insn(0xb7, 0, 0, ret)); // BPF_ALU64 | BPF_MOV | BPF_K, r0
    v.extend_from_slice(&insn(0x95, 0, 0, 0)); // BPF_JMP | BPF_EXIT
    v
}

/// A minimal BTF blob (header, one 32-bit `int`, the string table) for BPF_BTF_LOAD.
pub(crate) fn tiny_btf() -> Vec<u8> {
    let strs = b"\0int\0";
    let mut types = Vec::new();
    types.extend_from_slice(&1u32.to_le_bytes()); // name_off -> "int"
    types.extend_from_slice(&(1u32 << 24).to_le_bytes()); // info: kind 1 (INT), vlen 0
    types.extend_from_slice(&4u32.to_le_bytes()); // size
    types.extend_from_slice(&32u32.to_le_bytes()); // encoding 0, offset 0, bits 32
    let mut b = Vec::new();
    b.extend_from_slice(&0xeb9fu16.to_le_bytes()); // magic
    b.push(1); // version
    b.push(0); // flags
    b.extend_from_slice(&24u32.to_le_bytes()); // hdr_len
    b.extend_from_slice(&0u32.to_le_bytes()); // type_off
    b.extend_from_slice(&(types.len() as u32).to_le_bytes()); // type_len
    b.extend_from_slice(&(types.len() as u32).to_le_bytes()); // str_off
    b.extend_from_slice(&(strs.len() as u32).to_le_bytes()); // str_len
    b.extend_from_slice(&types);
    b.extend_from_slice(strs);
    b
}

/// The cgroup v2 mount point in /proc/self/mounts text (Android: /sys/fs/cgroup, older releases
/// /dev/cg2_bpf), the first one listed.
pub(crate) fn cgroup2_mount(mounts: &str) -> Option<PathBuf> {
    mounts.lines().find_map(|l| {
        let mut f = l.split_whitespace();
        let (_, dir, kind) = (f.next()?, f.next()?, f.next()?);
        (kind == "cgroup2").then(|| PathBuf::from(dir.replace("\\040", " ")))
    })
}

/// What an errno says about a capability, in the words the diagnosis shows.
pub(crate) fn errno_text(e: i32) -> String {
    let why = match e {
        libc::EPERM => "权限不足（需要 root / CAP_BPF / CAP_NET_ADMIN，或被 SELinux 拒绝）",
        libc::EACCES => "被内核校验器或安全策略拒绝",
        libc::EINVAL | libc::E2BIG => "内核不认识这个类型或参数（内核太旧或没有开对应配置）",
        libc::EOPNOTSUPP | 524 => "内核不支持（ENOTSUPP / EOPNOTSUPP）",
        libc::ENOSYS => "内核没有 bpf() 系统调用（CONFIG_BPF_SYSCALL 未开启）",
        libc::ENOMEM => "内存不足或 memlock 限制",
        libc::EBUSY => "资源被占用",
        _ => "",
    };
    let raw = std::io::Error::from_raw_os_error(e);
    if why.is_empty() {
        format!("{raw}")
    } else {
        format!("{why}；{raw}")
    }
}

struct Attr([u8; ATTR]);

impl Attr {
    fn new() -> Attr {
        Attr([0; ATTR])
    }
    fn u32(&mut self, off: usize, v: u32) -> &mut Self {
        self.0[off..off + 4].copy_from_slice(&v.to_ne_bytes());
        self
    }
    fn u64(&mut self, off: usize, v: u64) -> &mut Self {
        self.0[off..off + 8].copy_from_slice(&v.to_ne_bytes());
        self
    }
    fn bytes(&mut self, off: usize, v: &[u8]) -> &mut Self {
        self.0[off..off + v.len()].copy_from_slice(v);
        self
    }
}

/// bpf(cmd, attr): the returned value (an fd for the create / load commands) or the errno.
fn bpf(cmd: i64, a: &Attr) -> Result<i64, i32> {
    let r = unsafe { libc::syscall(libc::SYS_bpf, cmd, a.0.as_ptr(), ATTR as u32) };
    if r < 0 {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO))
    } else {
        Ok(r)
    }
}

fn bpf_fd(cmd: i64, a: &Attr) -> Result<OwnedFd, i32> {
    bpf(cmd, a).map(|fd| unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

fn raw(fd: &OwnedFd) -> u32 {
    use std::os::fd::AsRawFd;
    fd.as_raw_fd() as u32
}

fn map_create(kind: u32, key: u32, value: u32, max: u32, flags: u32, inner: Option<&OwnedFd>) -> Result<OwnedFd, i32> {
    let mut a = Attr::new();
    a.u32(0, kind).u32(4, key).u32(8, value).u32(12, max).u32(16, flags);
    if let Some(i) = inner {
        a.u32(20, raw(i));
    }
    bpf_fd(BPF_MAP_CREATE, &a)
}

/// Load `insns` as `kind` (expected attach type `attach`); the verifier log is not requested.
fn prog_load(kind: u32, attach: u32, insns: &[u8], name: &str) -> Result<OwnedFd, i32> {
    let lic = CString::new("GPL").unwrap_or_default();
    let mut n = [0u8; 16];
    for (d, s) in n.iter_mut().zip(name.bytes().take(15)) {
        *d = s;
    }
    let mut a = Attr::new();
    a.u32(0, kind)
        .u32(4, (insns.len() / 8) as u32)
        .u64(8, insns.as_ptr() as u64)
        .u64(16, lic.as_ptr() as u64)
        .bytes(48, &n)
        .u32(68, attach);
    bpf_fd(BPF_PROG_LOAD, &a)
}

/// A tc classifier (BPF_PROG_TYPE_SCHED_CLS, what every steering program is) is accepted.
pub fn tc_prog() -> Result<String, String> {
    match prog_load(BPF_PROG_TYPE_SCHED_CLS, 0, &ret_prog(0), "kited_probe") {
        Ok(_) => Ok("tc 分类器程序（sched_cls）可以加载".into()),
        Err(e) => Err(format!("tc 分类器程序加载失败：{}", errno_text(e))),
    }
}

/// An LPM trie the way the direct tables are made (BPF_F_NO_PREALLOC, u32 prefix + address key,
/// u8 value), inside a 1-slot ARRAY_OF_MAPS, with one update and delete. `v6`: 16-byte address.
pub fn lpm(v6: bool) -> Result<String, String> {
    let alen: usize = if v6 { 16 } else { 4 };
    let what = if v6 { "IPv6" } else { "IPv4" };
    let trie = map_create(BPF_MAP_TYPE_LPM_TRIE, 4 + alen as u32, 1, 16, DIRECT_FLAGS, None)
        .map_err(|e| format!("{what} LPM trie 创建失败：{}", errno_text(e)))?;
    let mut key = vec![0u8; 4 + alen];
    key[..4].copy_from_slice(&(if v6 { 32u32 } else { 8u32 }).to_ne_bytes());
    key[4] = if v6 { 0x20 } else { 10 };
    if v6 {
        key[5] = 0x01;
        key[6] = 0x0d;
        key[7] = 0xb8;
    }
    let val = [1u8];
    let mut a = Attr::new();
    a.u32(0, raw(&trie)).u64(8, key.as_ptr() as u64).u64(16, val.as_ptr() as u64).u64(24, 0);
    bpf(BPF_MAP_UPDATE_ELEM, &a).map_err(|e| format!("{what} LPM trie 写入失败：{}", errno_text(e)))?;
    let mut a = Attr::new();
    a.u32(0, raw(&trie)).u64(8, key.as_ptr() as u64);
    bpf(BPF_MAP_DELETE_ELEM, &a).map_err(|e| format!("{what} LPM trie 删除失败：{}", errno_text(e)))?;
    map_create(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 1, 0, Some(&trie))
        .map_err(|e| format!("{what} LPM trie 可用，但不能放进 ARRAY_OF_MAPS：{}", errno_text(e)))?;
    Ok(format!("{what} LPM trie（BPF_F_NO_PREALLOC）可以创建、写入，并能放进 ARRAY_OF_MAPS"))
}

/// Kernel BTF (/sys/kernel/btf/vmlinux) and BPF_BTF_LOAD. Ok when BTF can be loaded; the detail
/// says whether the kernel's own BTF is there (CO-RE; not needed by this data plane).
pub fn btf() -> Result<String, String> {
    let vmlinux = Path::new("/sys/kernel/btf/vmlinux").exists();
    let b = tiny_btf();
    let mut a = Attr::new();
    a.u64(0, b.as_ptr() as u64).u32(16, b.len() as u32);
    let kv = if vmlinux {
        "有内核 BTF（/sys/kernel/btf/vmlinux）"
    } else {
        "没有内核 BTF（/sys/kernel/btf/vmlinux）"
    };
    match bpf_fd(BPF_BTF_LOAD, &a) {
        Ok(_) => Ok(format!("可以加载 BTF；{kv}")),
        Err(e) => Err(format!("不能加载 BTF：{}；{kv}", errno_text(e))),
    }
}

/// cgroup v2 is mounted: its mount point.
pub fn cgroup2() -> Result<PathBuf, String> {
    let m = fs::read_to_string("/proc/self/mounts").map_err(|e| format!("读不到 /proc/self/mounts：{e}"))?;
    cgroup2_mount(&m).ok_or_else(|| "没有挂载 cgroup v2（/proc/self/mounts 里没有 cgroup2）".to_string())
}

/// The cgroup socket hooks (BPF_PROG_TYPE_CGROUP_SOCK_ADDR connect4 / connect6 / sendmsg4 /
/// sendmsg6: the four hooks of the cgroup plane, core_ebpf_common::CGROUP_PROGS) load; with
/// `attach_test` they are also attached (BPF_F_ALLOW_MULTI, as the plane) to and detached from a throw-away child cgroup under the cgroup the plane would use (removed again).
/// The directory is the cgroup plane's own choice, `cgroup::resolve(path)` (`ebpf.cgroup-path`,
/// else the cgroup2 mount from mountinfo with /sys/fs/cgroup preferred, cgroup2 f_type and the
/// plane's minimum kernel checked), so the probe tests where `local-plane: cgroup` attaches.
pub fn cgroup_sock(attach_test: bool, path: Option<&std::path::Path>) -> Result<String, String> {
    let root = crate::cgroup::resolve(path).map_err(|e| match cgroup2() {
        // not mounted at all: the plain Chinese reason
        Err(m) => m,
        Ok(m) => format!("cgroup 套接字平面不可用：{e}（cgroup v2 挂在 {}）", m.display()),
    })?;
    let mut progs = Vec::new();
    for (kind, at, name) in [
        (BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET4_CONNECT, "connect4"),
        (BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET6_CONNECT, "connect6"),
        (BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UDP4_SENDMSG, "sendmsg4"),
        (BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UDP6_SENDMSG, "sendmsg6"),
    ] {
        let fd = prog_load(kind, at, &ret_prog(1), &format!("kited_p_{name}"))
            .map_err(|e| format!("cgroup 钩子 {name} 程序加载失败：{}", errno_text(e)))?;
        progs.push((fd, at, name));
    }
    if !attach_test {
        return Ok(format!(
            "cgroup v2 在 {}；connect4/connect6/sendmsg4/sendmsg6 程序可以加载（未试挂载）",
            root.display()
        ));
    }
    let dir = root.join(format!("concord_probe_{}", std::process::id()));
    fs::create_dir(&dir).map_err(|e| format!("cgroup v2 在 {}，但不能建临时子 cgroup：{e}", root.display()))?;
    let res = (|| -> Result<(), String> {
        let c = CString::new(dir.as_os_str().as_encoded_bytes()).map_err(|e| e.to_string())?;
        let cfd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        if cfd < 0 {
            return Err(format!("打不开临时子 cgroup：{}", std::io::Error::last_os_error()));
        }
        let cfd = unsafe { OwnedFd::from_raw_fd(cfd) };
        for (fd, at, name) in &progs {
            let mut a = Attr::new();
            a.u32(0, raw(&cfd)).u32(4, raw(fd)).u32(8, *at).u32(12, BPF_F_ALLOW_MULTI);
            bpf(BPF_PROG_ATTACH, &a).map_err(|e| format!("cgroup 钩子 {name} 挂载失败：{}", errno_text(e)))?;
            let _ = bpf(BPF_PROG_DETACH, &a);
        }
        Ok(())
    })();
    let _ = fs::remove_dir(&dir);
    res.map(|()| {
        format!("cgroup v2 在 {}；connect4/connect6/sendmsg4/sendmsg6 可以加载并挂到 cgroup（已在临时子 cgroup 试挂载并撤销）", root.display())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instructions_and_programs() {
        // mov64 r0, 1 = b7 00 0000 01000000; exit = 95 00 0000 00000000
        assert_eq!(insn(0xb7, 0, 0, 1), [0xb7, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(insn(0x95, 0, 0, 0), [0x95, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(insn(0xb7, 0x10, -1, -2), [0xb7, 0x10, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff]);
        let p = ret_prog(0);
        assert_eq!(p.len(), 16);
        assert_eq!(&p[8..9], &[0x95]);
    }

    #[test]
    fn btf_blob_layout() {
        let b = tiny_btf();
        assert_eq!(&b[..4], &[0x9f, 0xeb, 1, 0], "magic 0xeb9f little endian, version 1");
        let u = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        assert_eq!(u(4), 24, "hdr_len");
        let (type_off, type_len, str_off, str_len) = (u(8), u(12), u(16), u(20));
        assert_eq!((type_off, type_len, str_off, str_len), (0, 16, 16, 5));
        assert_eq!(b.len(), 24 + 16 + 5);
        assert_eq!(&b[24 + 16..], b"\0int\0");
        assert_eq!(u(24), 1, "the type's name is \"int\"");
        assert_eq!(u(28) >> 24, 1, "kind INT");
    }

    #[test]
    fn cgroup2_mount_points() {
        let android =
            "tmpfs /dev tmpfs rw 0 0\nnone /dev/cg2_bpf cgroup2 rw,nosuid 0 0\nnone /sys/fs/cgroup cgroup2 rw 0 0\n";
        assert_eq!(cgroup2_mount(android), Some(PathBuf::from("/dev/cg2_bpf")));
        assert_eq!(cgroup2_mount("cgroup /sys/fs/cgroup/cpu cgroup rw 0 0\n"), None);
        assert_eq!(cgroup2_mount("cgroup2 /mnt/my\\040cg cgroup2 rw 0 0\n"), Some(PathBuf::from("/mnt/my cg")));
        assert_eq!(cgroup2_mount(""), None);
    }

    #[test]
    fn errno_words() {
        assert!(errno_text(libc::EPERM).starts_with("权限不足"));
        assert!(errno_text(libc::EINVAL).contains("内核"));
        assert!(errno_text(524).contains("不支持"));
        assert!(!errno_text(libc::ENOENT).is_empty());
    }

    // as an unprivileged user (CI) every check fails with a reason, never panics
    #[test]
    fn checks_answer_without_privileges() {
        for r in [tc_prog(), lpm(false), lpm(true), btf()] {
            match r {
                Ok(d) | Err(d) => assert!(!d.is_empty()),
            }
        }
        match cgroup_sock(false, None) {
            Ok(d) | Err(d) => assert!(!d.is_empty()),
        }
    }
}

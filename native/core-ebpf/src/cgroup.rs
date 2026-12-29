//! Cgroup socket plane (`local-plane: cgroup`, experimental): the cgroup v2 sock_addr hooks
//! (`kited_connect4/6`, `kited_sendmsg4/6`) that decide at connect() / sendmsg() whether a socket
//! of the phone's own apps goes to the core, and where they are attached.
//!
//! What the plane needs and checks before anything is attached (no fallback to the tc plane: a
//! missing capability fails the start with `Error::Unsupported`, as NetProxy's
//! `data_plane: cgroup` does):
//! - Linux 5.7+: the hooks are attached as bpf links, which the kernel releases with the
//!   process, so a crashed core leaves no hook behind (5.3+ is needed anyway for `ctx->sk`);
//! - a cgroup v2 hierarchy: `cgroup-path` when set (absolute, on a cgroup2 file system), else the
//!   cgroup2 mount from /proc/self/mountinfo (`/sys/fs/cgroup` preferred; Android also mounts
//!   it at `/dev/cg2_bpf` on older releases);
//! - the four hooks and the `_c` uplink programs accepted by the verifier.
//!
//! Attached with BPF_F_ALLOW_MULTI so that Android's own programs on the same cgroup keep
//! running; a cgroup holding an exclusive program of the same type refuses us (a conflict).
use std::fs::File;
use std::path::{Path, PathBuf};

use aya::programs::cgroup_sock_addr::CgroupSockAddrLinkId;
use aya::programs::{CgroupAttachMode, CgroupSockAddr, Link as _};
use aya::Ebpf;
use core_ebpf_common::CGROUP_PROGS;

use crate::{log, Fail};

/// statfs f_type of a cgroup v2 file system.
pub const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;
/// Oldest kernel the plane runs on (bpf links for cgroup programs).
pub const MIN_KERNEL: (u32, u32) = (5, 7);

/// An error with its sources, one line.
fn err_chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut msg = e.to_string();
    let mut src = e.source();
    while let Some(s) = src {
        msg.push_str(&format!(": {s}"));
        src = s.source();
    }
    msg
}

/// The hooks attached to one cgroup (dropping them with the `Ebpf` object detaches them too).
#[derive(Debug, Default)]
pub struct Links {
    pub path: Option<PathBuf>,
    ids: Vec<(&'static str, CgroupSockAddrLinkId)>,
}

impl Links {
    pub fn attached(&self) -> bool {
        self.ids.len() == CGROUP_PROGS.len()
    }
}

/// The cgroup2 mount point in a /proc/self/mountinfo text: `/sys/fs/cgroup` when it is one,
/// else the first cgroup2 mount.
pub fn cgroup2_mount(mountinfo: &str) -> Option<PathBuf> {
    let mut found = Vec::new();
    for line in mountinfo.lines() {
        // id parent major:minor root mount-point options [optional...] - fstype source super-options
        let Some((pre, post)) = line.split_once(" - ") else { continue };
        if post.split_whitespace().next() != Some("cgroup2") {
            continue;
        }
        if let Some(mp) = pre.split_whitespace().nth(4) {
            found.push(unescape_mount(mp));
        }
    }
    found.iter().find(|p| p.as_path() == Path::new("/sys/fs/cgroup")).or_else(|| found.first()).cloned()
}

/// mountinfo escapes space, tab, newline and backslash as \ooo.
fn unescape_mount(s: &str) -> PathBuf {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c)) {
            let v = (b[i + 1] - b'0') as u32 * 64 + (b[i + 2] - b'0') as u32 * 8 + (b[i + 3] - b'0') as u32;
            out.push(v as u8);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    PathBuf::from(String::from_utf8_lossy(&out).into_owned())
}

/// Is `(major, minor)` at least `MIN_KERNEL`?
pub fn kernel_ok(major: u32, minor: u32) -> bool {
    (major, minor) >= MIN_KERNEL
}

/// The release string's major.minor (`5.15.123-android13-...` -> (5, 15)).
pub fn parse_release(r: &str) -> Option<(u32, u32)> {
    let mut it = r.split(|c: char| !c.is_ascii_digit());
    let major = it.next()?.parse().ok()?;
    let minor = it.next()?.parse().ok()?;
    Some((major, minor))
}

fn kernel_release() -> Option<String> {
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut u) } != 0 {
        return None;
    }
    let c = unsafe { std::ffi::CStr::from_ptr(u.release.as_ptr()) };
    Some(c.to_string_lossy().into_owned())
}

/// statfs f_type of `p`.
fn fs_type(p: &Path) -> Result<i64, String> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(|_| "path contains NUL".to_string())?;
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c.as_ptr(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    #[allow(clippy::unnecessary_cast)]
    Ok(st.f_type as i64)
}

/// Where the hooks go, checked: `path` (absolute, a cgroup v2 directory) or the cgroup2 mount.
/// Err is the message of `Error::Unsupported` (the plane does not start, no fallback).
pub fn resolve(path: Option<&Path>) -> Result<PathBuf, String> {
    if let Some((maj, min)) = kernel_release().as_deref().and_then(parse_release) {
        if !kernel_ok(maj, min) {
            return Err(format!(
                "ebpf.local-plane cgroup needs Linux {}.{}+ (bpf links for cgroup hooks); this kernel is {maj}.{min}",
                MIN_KERNEL.0, MIN_KERNEL.1
            ));
        }
    }
    let p = match path {
        Some(p) => {
            if !p.is_absolute() {
                return Err(format!("ebpf.cgroup-path {} must be an absolute path", p.display()));
            }
            p.to_path_buf()
        }
        None => {
            let mi = std::fs::read_to_string("/proc/self/mountinfo")
                .map_err(|e| format!("ebpf.local-plane cgroup: reading /proc/self/mountinfo: {e}"))?;
            cgroup2_mount(&mi).ok_or_else(|| {
                "ebpf.local-plane cgroup needs cgroup v2: no cgroup2 file system is mounted".to_string()
            })?
        }
    };
    if !p.is_dir() {
        return Err(format!("ebpf.local-plane cgroup: {} is not a directory", p.display()));
    }
    match fs_type(&p) {
        Ok(t) if t == CGROUP2_SUPER_MAGIC => Ok(p),
        Ok(t) => Err(format!(
            "ebpf.local-plane cgroup needs cgroup v2: {} is not on a cgroup2 file system (f_type {t:#x})",
            p.display()
        )),
        Err(e) => Err(format!("ebpf.local-plane cgroup: statfs {}: {e}", p.display())),
    }
}

/// Load the four hooks (verifier) into `bpf`; per-program results like `steer::load`.
pub fn load_progs(bpf: &mut Ebpf) -> Vec<(&'static str, Result<(), String>)> {
    CGROUP_PROGS
        .iter()
        .map(|&name| {
            let r = (|| -> Result<(), String> {
                let p: &mut CgroupSockAddr = bpf
                    .program_mut(name)
                    .ok_or_else(|| format!("program {name} missing from object"))?
                    .try_into()
                    .map_err(|e| format!("{name}: {e}"))?;
                p.load().map_err(|e| format!("verifier rejected {name}: {}", err_chain(&e)))
            })();
            (name, r)
        })
        .collect()
}

/// Attach the (loaded) hooks to the cgroup at `path`. All or nothing: on an error the hooks
/// attached so far are detached again.
pub fn attach(bpf: &mut Ebpf, path: &Path) -> Result<Links, Fail> {
    let dir = File::open(path)
        .map_err(|e| Fail::Unsupported(format!("ebpf.local-plane cgroup: opening {}: {e}", path.display())))?;
    let mut links = Links { path: Some(path.to_path_buf()), ids: Vec::new() };
    for name in CGROUP_PROGS {
        let r = (|| -> Result<CgroupSockAddrLinkId, Fail> {
            let p: &mut CgroupSockAddr = bpf
                .program_mut(name)
                .ok_or_else(|| Fail::Error(format!("program {name} missing from object")))?
                .try_into()
                .map_err(|e| Fail::Error(format!("{name}: {e}")))?;
            p.attach(&dir, CgroupAttachMode::AllowMultiple).map_err(|e| {
                let m = format!("attaching {name} to {}: {}", path.display(), err_chain(&e));
                match crate::steer::os_err(&e) {
                    // an exclusive program of the same type on this cgroup
                    Some(libc::EEXIST) | Some(libc::EPERM) | Some(libc::EBUSY) => Fail::Conflict(m),
                    Some(libc::EINVAL) | Some(libc::EOPNOTSUPP) => Fail::Unsupported(m),
                    _ => Fail::Error(m),
                }
            })
        })();
        match r {
            Ok(id) => links.ids.push((name, id)),
            Err(e) => {
                detach(bpf, &mut links);
                return Err(e);
            }
        }
    }
    log!("cgroup plane: attached {} to {}", CGROUP_PROGS.join(" / "), path.display());
    Ok(links)
}

/// Detach the hooks in `links` (idempotent).
pub fn detach(bpf: &mut Ebpf, links: &mut Links) {
    let had = !links.ids.is_empty();
    for (name, id) in links.ids.drain(..) {
        if let Some(p) = bpf.program_mut(name) {
            if let Ok(p) = <&mut CgroupSockAddr>::try_from(p) {
                if let Ok(l) = p.take_link(id) {
                    let _ = l.detach();
                }
            }
        }
    }
    if had {
        log!("cgroup plane: detached the hooks from {}", links.path.as_deref().unwrap_or(Path::new("?")).display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup2_mount_from_mountinfo() {
        let mi = "\
25 1 0:22 / /sys rw,nosuid shared:2 - sysfs sysfs rw
30 25 0:26 / /sys/fs/cgroup rw,nosuid,nodev,noexec shared:4 - cgroup2 none rw,nsdelegate
31 25 0:27 / /dev/cg2_bpf rw - cgroup2 none rw
40 25 0:30 / /dev/memcg rw - cgroup none rw,memory
";
        assert_eq!(cgroup2_mount(mi), Some(PathBuf::from("/sys/fs/cgroup")));
        let old =
            "31 25 0:27 / /dev/cg2_bpf rw - cgroup2 none rw\n40 25 0:30 / /dev/memcg rw - cgroup none rw,memory\n";
        assert_eq!(cgroup2_mount(old), Some(PathBuf::from("/dev/cg2_bpf")));
        // cgroup v1 only
        assert_eq!(cgroup2_mount("40 25 0:30 / /dev/memcg rw - cgroup none rw,memory\n"), None);
        assert_eq!(cgroup2_mount(""), None);
        // optional fields before the separator, an escaped space in the mount point
        let odd = "50 1 0:40 / /mnt/my\\040cg rw shared:9 master:3 - cgroup2 cgroup2 rw\n";
        assert_eq!(cgroup2_mount(odd), Some(PathBuf::from("/mnt/my cg")));
    }

    #[test]
    fn kernel_release_and_minimum() {
        assert_eq!(parse_release("5.15.123-android13-8-gabc"), Some((5, 15)));
        assert_eq!(parse_release("6.1.0"), Some((6, 1)));
        assert_eq!(parse_release("4.19.157-perf+"), Some((4, 19)));
        assert_eq!(parse_release("garbage"), None);
        assert!(kernel_ok(5, 7) && kernel_ok(5, 15) && kernel_ok(6, 1));
        assert!(!kernel_ok(5, 4) && !kernel_ok(4, 19));
    }

    #[test]
    fn a_path_that_is_not_cgroup_v2_is_refused() {
        // relative paths are refused before anything is looked at
        let e = resolve(Some(Path::new("sys/fs/cgroup"))).unwrap_err();
        assert!(e.contains("absolute") || e.contains("needs Linux"), "{e}");
        // a plain directory is not a cgroup2 file system (or the kernel is too old for the plane)
        let e = resolve(Some(&std::env::temp_dir())).unwrap_err();
        assert!(e.contains("cgroup v2") || e.contains("needs Linux"), "{e}");
        let e = resolve(Some(Path::new("/nonexistent-concord-cgroup"))).unwrap_err();
        assert!(e.contains("not a directory") || e.contains("needs Linux"), "{e}");
    }

    #[test]
    fn links_are_complete_only_with_every_hook() {
        let l = Links::default();
        assert!(!l.attached());
        assert_eq!(CGROUP_PROGS.len(), 4);
    }
}

//! corebin: the concord core binary the module runs.
//!
//! The core is built from upstream source (`cargo xtask build-core`, tools/core.lock): a static
//! aarch64 ELF with the eBPF data plane (native/core-ebpf) linked in. It runs directly
//! (`bin/concord ARGS`, `Layout::core_cmd`), no longer through lib/ld-musl-aarch64.so.1.
//!
//! Upstream's own release assets are dynamically linked against musl (they need the loader and
//! the libraries in lib/) and carry no eBPF data plane, so they cannot replace it: `inspect`
//! tells them apart for `concordd update core` and the installer.
//!
//! Version tags: a release is `v0.1.1+3`; a build of upstream main is `v0.1.1+3-main.7305c41`
//! (the release it follows, the branch and the commit). `tag_cmp` orders the release parts as
//! numbers and puts a main build after the release it follows; two builds of different commits
//! after the same release cannot be ordered.
use std::cmp::Ordering;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// ELF machine of the phone's cores
pub const EM_AARCH64: u16 = 183;
const PT_INTERP: u32 = 3;
/// A name only the eBPF data plane's code carries (the lo ingress program of native/core-ebpf,
/// the kernel object names are kited's); upstream's core has no such string.
pub const EBPF_MARK: &[u8] = b"kited_lo_ingress";

/// What a core file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Info {
    /// e_machine
    pub machine: u16,
    /// asks for a program interpreter (PT_INTERP): dynamically linked
    pub dynamic: bool,
    /// carries the eBPF data plane (EBPF_MARK)
    pub ebpf: bool,
}

/// ELF64 little endian header + program headers: (machine, has PT_INTERP); None when not such an ELF.
pub fn elf_header(b: &[u8], phdrs: &[u8]) -> Option<(u16, bool)> {
    if b.len() < 64 || &b[..4] != b"\x7fELF" || b[4] != 2 || b[5] != 1 {
        return None;
    }
    let u16_at = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
    let (machine, phentsize, phnum) = (u16_at(18), u16_at(54) as usize, u16_at(56) as usize);
    if phnum > 0 && phentsize < 4 {
        return None;
    }
    let mut interp = false;
    for i in 0..phnum {
        let h = phdrs.get(i * phentsize..i * phentsize + 4)?;
        if u32::from_le_bytes([h[0], h[1], h[2], h[3]]) == PT_INTERP {
            interp = true;
        }
    }
    Some((machine, interp))
}

/// Read a core file's header, program headers and look for the eBPF data plane.
pub fn inspect(path: &Path) -> Result<Info, String> {
    let mut f = File::open(path).map_err(|e| e.to_string())?;
    let mut h = [0u8; 64];
    f.read_exact(&mut h).map_err(|_| "不是 ELF 程序".to_string())?;
    let phoff = u64::from_le_bytes(h[32..40].try_into().unwrap());
    let size = (u16::from_le_bytes([h[54], h[55]]) as usize) * (u16::from_le_bytes([h[56], h[57]]) as usize);
    let mut ph = vec![0u8; size.min(64 * 1024)];
    if &h[..4] == b"\x7fELF" {
        f.seek(SeekFrom::Start(phoff)).map_err(|e| e.to_string())?;
        f.read_exact(&mut ph).map_err(|_| "ELF 程序头不完整".to_string())?;
    }
    let (machine, dynamic) = elf_header(&h, &ph).ok_or("不是 64 位 ELF 程序")?;
    f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    Ok(Info { machine, dynamic, ebpf: contains(f, EBPF_MARK) })
}

/// Whether a stream contains `needle` (read in chunks, a match across two chunks counts).
fn contains(mut r: impl Read, needle: &[u8]) -> bool {
    let mut buf = vec![0u8; 1 << 20];
    let keep = needle.len().saturating_sub(1);
    let mut have = 0;
    loop {
        let n = match r.read(&mut buf[have..]) {
            Ok(0) | Err(_) => return false,
            Ok(n) => n,
        };
        let end = have + n;
        if buf[..end].windows(needle.len()).any(|w| w == needle) {
            return true;
        }
        let from = end.saturating_sub(keep);
        buf.copy_within(from..end, 0);
        have = end - from;
    }
}

/// Why a core file cannot be the module's core (None: it can): a static aarch64 ELF with the eBPF
/// data plane.
pub fn refuse(i: &Info) -> Option<&'static str> {
    if i.machine != EM_AARCH64 {
        Some("不是 aarch64 程序")
    } else if i.dynamic {
        Some("是动态链接的上游发布版（需要 musl 加载器和库，且不带 eBPF 数据面）")
    } else if !i.ebpf {
        Some("不带 eBPF 数据面")
    } else {
        None
    }
}

/// `<release>-<branch>.<commit>` -> (release, Some("<branch>.<commit>")); anything else as is
fn split_build(t: &str) -> (&str, Option<&str>) {
    if let Some(i) = t.rfind('-') {
        let suf = &t[i + 1..];
        if let Some((br, sha)) = suf.split_once('.') {
            let br_ok = br.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
                && br.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
            if br_ok && (7..=40).contains(&sha.len()) && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                return (&t[..i], Some(suf));
            }
        }
    }
    (t, None)
}

/// The digit runs of a tag as numbers (v0.1.1+3 -> 0 1 1 3); one too large for u64 is the largest.
fn nums(s: &str) -> Vec<u64> {
    s.split(|c: char| !c.is_ascii_digit()).filter(|x| !x.is_empty()).map(|x| x.parse().unwrap_or(u64::MAX)).collect()
}

/// Order two core version tags: the release parts as numbers (a missing one is 0), then a build of
/// main after the release it follows. None: two builds of different commits after the same release.
pub fn tag_cmp(a: &str, b: &str) -> Option<Ordering> {
    let ((ar, ab), (br, bb)) = (split_build(a.trim()), split_build(b.trim()));
    let (x, y) = (nums(ar), nums(br));
    for i in 0..x.len().max(y.len()) {
        let o = x.get(i).copied().unwrap_or(0).cmp(&y.get(i).copied().unwrap_or(0));
        if o != Ordering::Equal {
            return Some(o);
        }
    }
    match (ab, bb) {
        (None, None) => Some(Ordering::Equal),
        (Some(_), None) => Some(Ordering::Greater),
        (None, Some(_)) => Some(Ordering::Less),
        (Some(p), Some(q)) if p.eq_ignore_ascii_case(q) => Some(Ordering::Equal),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// a minimal ELF64 LE header with one program header of type `pt`
    fn elf(machine: u16, pt: u32) -> Vec<u8> {
        let mut b = vec![0u8; 64 + 56];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[18..20].copy_from_slice(&machine.to_le_bytes());
        b[32..40].copy_from_slice(&64u64.to_le_bytes());
        b[54..56].copy_from_slice(&56u16.to_le_bytes());
        b[56..58].copy_from_slice(&1u16.to_le_bytes());
        b[64..68].copy_from_slice(&pt.to_le_bytes());
        b
    }

    #[test]
    fn elf_kinds() {
        let s = elf(EM_AARCH64, 1);
        assert_eq!(elf_header(&s[..64], &s[64..]), Some((EM_AARCH64, false)));
        let d = elf(EM_AARCH64, PT_INTERP);
        assert_eq!(elf_header(&d[..64], &d[64..]), Some((EM_AARCH64, true)));
        assert_eq!(elf_header(b"#!/bin/sh\n", &[]), None);
        let dir = std::env::temp_dir().join(format!("corebin-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let f = dir.join("core");
        // the mark straddles the 1 MiB read boundary
        let mut big = s.clone();
        big.resize((1 << 20) - 5, 0);
        big.extend_from_slice(EBPF_MARK);
        std::fs::write(&f, &big).unwrap();
        let i = inspect(&f).unwrap();
        assert_eq!(i, Info { machine: EM_AARCH64, dynamic: false, ebpf: true });
        assert_eq!(refuse(&i), None);
        std::fs::write(&f, &d).unwrap();
        assert!(refuse(&inspect(&f).unwrap()).unwrap().contains("动态链接"));
        std::fs::write(&f, &s).unwrap();
        assert_eq!(refuse(&inspect(&f).unwrap()), Some("不带 eBPF 数据面"));
        let mut x86 = elf(62, 1);
        x86.extend_from_slice(EBPF_MARK);
        std::fs::write(&f, &x86).unwrap();
        assert_eq!(refuse(&inspect(&f).unwrap()), Some("不是 aarch64 程序"));
        std::fs::write(&f, "#!/bin/sh\n").unwrap();
        assert!(inspect(&f).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tags() {
        use Ordering::*;
        assert_eq!(tag_cmp("v0.1.1+3", "v0.1.1+4"), Some(Less));
        assert_eq!(tag_cmp("v0.1.1+3-main.7305c41", "v0.1.1+3"), Some(Greater));
        assert_eq!(tag_cmp("v0.1.1+3", "v0.1.1+3-main.7305c41"), Some(Less));
        assert_eq!(tag_cmp("v0.1.1+3-main.7305c41", "v0.1.1+4"), Some(Less));
        assert_eq!(tag_cmp("v0.1.1+3-main.7305c41", "v0.1.1+3-main.7305c41"), Some(Equal));
        assert_eq!(tag_cmp("v0.1.1+3-main.7305c41", "v0.1.1+3-main.1234abc"), None);
        // the commit's digits are not a version (7305c41 is not 7305 41)
        assert_eq!(tag_cmp("v0.1.1+3-main.9999999", "v0.1.1+3-main.0000001"), None);
        assert_eq!(tag_cmp("v0.1.2-main.0000001", "v0.1.1+3-main.9999999"), Some(Greater));
        // not a build suffix: compared as before
        assert_eq!(tag_cmp("alpha-2", "alpha"), Some(Greater));
        assert_eq!(tag_cmp("v1.0", "v1.0.0"), Some(Equal));
        assert_eq!(tag_cmp("", "v1"), Some(Less));
    }
}

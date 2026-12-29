//! cgroup v2 mount detection and the LPM trie kernel-safety check.
//!
//! Ported from reF1nd/sing-ebpf @ c897f17c110c:
//! - `internal/core/cgroup_mount.go::{DetectProcessCgroup2Path, detectTaskCgroup2Path,
//!   DetectCgroup2Root, detectCgroup2MountFromFile, detectCgroup2MountEntry,
//!   resolveProcessCgroup2Path, unescapeMountInfoPath}`
//! - `internal/core/kernel_compat.go::{checkLPMTriePolicyCompatibility, probeLPMTrieUpdate,
//!   detectLPMTrieKernelSafety, knownUnsafeLPMTrieRelease, lpmTrieFlexibleKeyFix}`
//!
//! The cgroup runtime (B1c) needs the same detection; until a shared crate exists it lives
//! here (REMAINING.md item 5).

use std::path::{Component, Path, PathBuf};

use crate::bpf_permission::leading_version_number;

/// cgroup_mount.go::cgroup2Mount
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cgroup2Mount {
    pub root: String,
    pub path: String,
}

/// cgroup_mount.go::unescapeMountInfoPath
pub fn unescape_mount_info_path(path: &str) -> String {
    path.replace(r"\040", " ").replace(r"\011", "\t").replace(r"\012", "\n").replace(r"\134", r"\")
}

/// cgroup_mount.go::detectCgroup2MountEntry — prefer the mount of the hierarchy root, then the
/// shortest path among mounts of the same root.
pub fn detect_cgroup2_mount_entry(mountinfo: &str) -> Result<Cgroup2Mount, String> {
    let mut best = Cgroup2Mount::default();
    for line in mountinfo.lines() {
        let Some((before, after)) = line.split_once(" - ") else {
            continue;
        };
        let left: Vec<&str> = before.split_whitespace().collect();
        let right: Vec<&str> = after.split_whitespace().collect();
        if left.len() < 5 || right.first() != Some(&"cgroup2") {
            continue;
        }
        let root = unescape_mount_info_path(left[3]);
        let path = unescape_mount_info_path(left[4]);
        if best.path.is_empty() || root == "/" && best.root != "/" || root == best.root && path.len() < best.path.len()
        {
            best = Cgroup2Mount { root, path };
        }
    }
    if best.path.is_empty() {
        return Err("cgroup2 is not mounted".to_string());
    }
    Ok(best)
}

/// Go `filepath.Clean` for absolute or relative slash paths.
fn clean(path: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for c in Path::new(path).components() {
        match c {
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(n) => out.push(n),
            Component::Prefix(_) => {}
        }
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

/// cgroup_mount.go::resolveProcessCgroup2Path
pub fn resolve_process_cgroup2_path(mount: &Cgroup2Mount, process_path: &str) -> Result<String, String> {
    let mut process = clean(process_path);
    let mount_root = clean(&mount.root);
    if mount_root != Path::new("/") {
        match process.strip_prefix(&mount_root) {
            Ok(rest) => process = Path::new("/").join(rest),
            Err(_) => return Err("process cgroup is outside the visible cgroup2 mount".to_string()),
        }
    }
    let relative = process.strip_prefix("/").unwrap_or(&process);
    if relative.as_os_str().is_empty() {
        return Ok(mount.path.clone());
    }
    Ok(clean(&mount.path).join(relative).to_string_lossy().into_owned())
}

/// cgroup_mount.go::detectTaskCgroup2Path with the file contents passed in.
pub fn task_cgroup2_path(mountinfo: &str, task_cgroup: &str) -> Result<String, String> {
    let mount = detect_cgroup2_mount_entry(mountinfo)?;
    for line in task_cgroup.split('\n') {
        let fields: Vec<&str> = line.splitn(3, ':').collect();
        if fields.len() != 3 || fields[0] != "0" {
            continue;
        }
        return resolve_process_cgroup2_path(&mount, fields[2]);
    }
    Err("process is not attached to a cgroup v2 hierarchy".to_string())
}

fn read_mountinfo() -> Result<String, String> {
    std::fs::read_to_string("/proc/self/mountinfo").map_err(|e| format!("open process mount info: {e}"))
}

/// cgroup_mount.go::DetectProcessCgroup2Path
pub fn detect_process_cgroup2_path() -> Result<String, String> {
    let mountinfo = read_mountinfo()?;
    let cgroup = std::fs::read_to_string("/proc/self/cgroup").map_err(|e| format!("read process cgroup: {e}"))?;
    task_cgroup2_path(&mountinfo, &cgroup)
}

/// cgroup_mount.go::DetectCgroup2Root
pub fn detect_cgroup2_root() -> Result<String, String> {
    Ok(detect_cgroup2_mount_entry(&read_mountinfo()?)?.path)
}

/// kernel_compat.go::lpmTrieFlexibleKeyFix
pub const LPM_TRIE_FLEXIBLE_KEY_FIX: &str = "bpf_lpm_trie_key_u8";

/// kernel_compat.go::knownUnsafeLPMTrieRelease (6.6.0 – 6.6.46)
pub fn known_unsafe_lpm_trie_release(release: &str) -> bool {
    let version = release.split('-').next().unwrap_or("");
    let parts: Vec<&str> = version.split('.').collect();
    if parts.len() < 3 {
        return false;
    }
    matches!(
        (leading_version_number(parts[0]), leading_version_number(parts[1]), leading_version_number(parts[2])),
        (Some(6), Some(6), Some(patch)) if patch < 47
    )
}

/// kernel_compat.go::lpmTrieKernelSafety
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LpmTrieKernelSafety {
    pub release: String,
    pub unsafe_release: bool,
}

/// kernel_compat.go::detectLPMTrieKernelSafety with the sources passed in: BTF carrying the fix's
/// type name is the positive signal; without BTF a release in the range fails closed.
pub fn lpm_trie_kernel_safety(
    release: Option<&str>,
    vmlinux_btf: impl FnOnce() -> Option<Vec<u8>>,
) -> LpmTrieKernelSafety {
    let Some(release) = release else {
        return LpmTrieKernelSafety::default();
    };
    let release = release.trim().to_string();
    let mut safety = LpmTrieKernelSafety { release, unsafe_release: false };
    if !known_unsafe_lpm_trie_release(&safety.release) {
        return safety;
    }
    let fixed = vmlinux_btf().is_some_and(|btf| {
        btf.windows(LPM_TRIE_FLEXIBLE_KEY_FIX.len()).any(|w| w == LPM_TRIE_FLEXIBLE_KEY_FIX.as_bytes())
    });
    safety.unsafe_release = !fixed;
    safety
}

/// kernel_compat.go::checkLPMTriePolicyCompatibility with the safety and probe passed in.
pub fn check_lpm_trie_policy_compatibility_with(
    scope: &str,
    entries: usize,
    safety: &LpmTrieKernelSafety,
    probe: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    if entries == 0 {
        return Ok(());
    }
    if safety.unsafe_release {
        return Err(format!(
            "refusing to update {scope} LPM trie on kernel {}: this release may panic under the Linux LPM trie UBSAN defect; \
             update to 6.6.47 or a kernel containing {LPM_TRIE_FLEXIBLE_KEY_FIX}",
            safety.release
        ));
    }
    probe().map_err(|e| format!("probe {scope} LPM trie update: {e}"))
}

/// kernel_compat.go::checkLPMTriePolicyCompatibility (detection and probe run once per process).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn check_lpm_trie_policy_compatibility(scope: &str, entries: usize) -> Result<(), String> {
    use std::sync::OnceLock;
    static SAFETY: OnceLock<LpmTrieKernelSafety> = OnceLock::new();
    static PROBE: OnceLock<Result<(), String>> = OnceLock::new();
    if entries == 0 {
        return Ok(());
    }
    let safety = SAFETY.get_or_init(|| {
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok();
        lpm_trie_kernel_safety(release.as_deref(), || std::fs::read("/sys/kernel/btf/vmlinux").ok())
    });
    check_lpm_trie_policy_compatibility_with(scope, entries, safety, || {
        PROBE.get_or_init(probe_lpm_trie_update).clone()
    })
}

/// kernel_compat.go::probeLPMTrieUpdate
#[cfg(any(target_os = "linux", target_os = "android"))]
fn probe_lpm_trie_update() -> Result<(), String> {
    use crate::sys::{map_type, MapFd, MapSpec, BPF_ANY, BPF_F_NO_PREALLOC};
    let map = MapFd::create(&MapSpec {
        name: "sb_lpm_probe",
        map_type: map_type::LPM_TRIE,
        key_size: 8,
        value_size: 1,
        max_entries: 1,
        flags: BPF_F_NO_PREALLOC,
        btf: None,
    })
    .map_err(|e| e.to_string())?;
    let mut key = [0u8; 8];
    key[..4].copy_from_slice(&32u32.to_ne_bytes());
    key[4..].copy_from_slice(&[192, 0, 2, 1]);
    map.update(&key, &[1], BPF_ANY).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MOUNTINFO: &str = "\
22 1 0:20 / /sys/fs/cgroup rw,nosuid - cgroup2 cgroup2 rw
30 22 0:20 /apps /mnt/apps rw - cgroup2 cgroup2 rw
31 1 0:21 / /dev/cpuctl rw - cgroup cgroup rw,cpu
";

    // cgroup_mount_test.go: the hierarchy root mount wins over a bind of a subtree.
    #[test]
    fn root_mount_preferred() {
        let m = detect_cgroup2_mount_entry(MOUNTINFO).unwrap();
        assert_eq!(m, Cgroup2Mount { root: "/".into(), path: "/sys/fs/cgroup".into() });
        let only_sub =
            "30 22 0:20 /apps /mnt/apps rw - cgroup2 cgroup2 rw\n30 22 0:20 /apps /a rw - cgroup2 cgroup2 rw\n";
        assert_eq!(detect_cgroup2_mount_entry(only_sub).unwrap().path, "/a");
        assert_eq!(
            detect_cgroup2_mount_entry("31 1 0:21 / /dev/cpuctl rw - cgroup cgroup rw\n").unwrap_err(),
            "cgroup2 is not mounted"
        );
    }

    #[test]
    fn escaped_mount_paths() {
        let info = r"22 1 0:20 / /mnt/cgroup\040v2 rw - cgroup2 cgroup2 rw";
        assert_eq!(detect_cgroup2_mount_entry(info).unwrap().path, "/mnt/cgroup v2");
        assert_eq!(unescape_mount_info_path(r"a\134b\011c"), "a\\b\tc");
    }

    #[test]
    fn task_path_resolution() {
        assert_eq!(task_cgroup2_path(MOUNTINFO, "0::/uid_0/pid_1\n").unwrap(), "/sys/fs/cgroup/uid_0/pid_1");
        assert_eq!(task_cgroup2_path(MOUNTINFO, "1:cpu:/x\n0::/\n").unwrap(), "/sys/fs/cgroup");
        assert_eq!(
            task_cgroup2_path(MOUNTINFO, "1:cpu:/x\n").unwrap_err(),
            "process is not attached to a cgroup v2 hierarchy"
        );
        let sub = Cgroup2Mount { root: "/apps".into(), path: "/mnt/apps".into() };
        assert_eq!(resolve_process_cgroup2_path(&sub, "/apps/a/../b").unwrap(), "/mnt/apps/b");
        assert_eq!(resolve_process_cgroup2_path(&sub, "/apps").unwrap(), "/mnt/apps");
        assert_eq!(
            resolve_process_cgroup2_path(&sub, "/other").unwrap_err(),
            "process cgroup is outside the visible cgroup2 mount"
        );
        assert!(resolve_process_cgroup2_path(&sub, "/appsx").is_err());
    }

    // kernel_compat_test.go: affected range is 6.6.0 – 6.6.46.
    #[test]
    fn unsafe_lpm_releases() {
        for (release, want) in [
            ("6.6.0", true),
            ("6.6.46-android15-8", true),
            ("6.6.47", false),
            ("6.1.75-android14-11", false),
            ("6.7.1", false),
            ("6.6", false),
            ("", false),
        ] {
            assert_eq!(known_unsafe_lpm_trie_release(release), want, "{release:?}");
        }
    }

    #[test]
    fn lpm_safety_uses_btf_as_positive_signal() {
        let fixed = lpm_trie_kernel_safety(Some("6.6.30\n"), || Some(b"..bpf_lpm_trie_key_u8..".to_vec()));
        assert!(!fixed.unsafe_release);
        let no_btf = lpm_trie_kernel_safety(Some("6.6.30"), || None);
        assert!(no_btf.unsafe_release);
        assert_eq!(no_btf.release, "6.6.30");
        assert!(!lpm_trie_kernel_safety(Some("6.1.1"), || panic!("BTF read outside the range")).unsafe_release);
        assert_eq!(lpm_trie_kernel_safety(None, || None), LpmTrieKernelSafety::default());
    }

    #[test]
    fn lpm_policy_check() {
        let unsafe_k = LpmTrieKernelSafety { release: "6.6.30".into(), unsafe_release: true };
        assert_eq!(
            check_lpm_trie_policy_compatibility_with("eBPF process UID policy", 3, &unsafe_k, || Ok(())).unwrap_err(),
            "refusing to update eBPF process UID policy LPM trie on kernel 6.6.30: this release may panic under the Linux \
             LPM trie UBSAN defect; update to 6.6.47 or a kernel containing bpf_lpm_trie_key_u8"
        );
        assert!(check_lpm_trie_policy_compatibility_with("x", 0, &unsafe_k, || panic!("probed")).is_ok());
        let safe = LpmTrieKernelSafety::default();
        assert_eq!(
            check_lpm_trie_policy_compatibility_with("x", 1, &safe, || Err("operation not permitted".into()))
                .unwrap_err(),
            "probe x LPM trie update: operation not permitted"
        );
    }
}

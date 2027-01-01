//! cgroup v2 mount detection and the LPM trie kernel-safety check.
//!
//! Ported from reF1nd/sing-ebpf @ c897f17c110c:
//! - `internal/core/cgroup_mount.go::{DetectProcessCgroup2Path, detectTaskCgroup2Path,
//!   DetectCgroup2Root, detectCgroup2MountFromFile, detectCgroup2MountEntry,
//!   resolveProcessCgroup2Path, unescapeMountInfoPath}`
//! - `internal/core/kernel_compat.go` LPM trie gate: re-exported from core-ebpf-probe.
//!
//! The cgroup runtime (B1c) needs the same detection; until a shared crate exists it lives
//! here (REMAINING.md item 5).

use std::path::{Component, Path, PathBuf};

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

// kernel_compat.go::{checkLPMTriePolicyCompatibility, probeLPMTrieUpdate,
// detectLPMTrieKernelSafety, knownUnsafeLPMTrieRelease, lpmTrieFlexibleKeyFix}: the single
// process-wide copy is core-ebpf-probe's (one sync.Once pair shared with the kernel probe and
// every other LPM writer, as upstream).
pub use core_ebpf_probe::kernel_compat::check_lpm_trie_policy_compatibility;
pub use core_ebpf_probe::{known_unsafe_lpm_trie_release, LPM_TRIE_FLEXIBLE_KEY_FIX};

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
    // The LPM trie tests (unsafe_lpm_releases, lpm_safety_uses_btf_as_positive_signal,
    // lpm_policy_check) moved to core-ebpf-probe with the single copy of the check.
}

//! cgroup v2 location, ported from reF1nd/sing-ebpf @ c897f17c110c `internal/core/cgroup_mount.go`
//! (DetectProcessCgroup2Path, detectTaskCgroup2Path, DetectCgroup2Root, detectCgroup2MountEntry,
//! resolveProcessCgroup2Path, unescapeMountInfoPath).

use std::path::{Component, Path, PathBuf};

/// cgroup_mount.go::cgroup2Mount
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cgroup2Mount {
    pub root: String,
    pub path: String,
}

/// cgroup_mount.go::unescapeMountInfoPath
pub fn unescape_mount_info_path(path: &str) -> String {
    path.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")
}

/// cgroup_mount.go::detectCgroup2MountEntry — prefer a mount of the hierarchy root, then the
/// shortest mount point of the same root.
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
        if best.path.is_empty()
            || (root == "/" && best.root != "/")
            || (root == best.root && path.len() < best.path.len())
        {
            best = Cgroup2Mount { root, path };
        }
    }
    if best.path.is_empty() {
        return Err("cgroup2 is not mounted".into());
    }
    Ok(best)
}

/// Go `filepath.Clean` for absolute or relative slash paths.
pub fn clean(path: &str) -> String {
    let absolute = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for c in Path::new(path).components() {
        match c {
            Component::Normal(p) => parts.push(p.to_str().unwrap_or("")),
            Component::ParentDir => {
                if parts.last().is_some_and(|p| *p != "..") {
                    parts.pop();
                } else if !absolute {
                    parts.push("..");
                }
            }
            _ => {}
        }
    }
    let joined = parts.join("/");
    match (absolute, joined.is_empty()) {
        (true, _) => format!("/{joined}"),
        (false, true) => ".".into(),
        (false, false) => joined,
    }
}

/// cgroup_mount.go::resolveProcessCgroup2Path
pub fn resolve_process_cgroup2_path(mount: &Cgroup2Mount, process_path: &str) -> Result<String, String> {
    let mut process_path = clean(process_path);
    let mount_root = clean(&mount.root);
    if mount_root != "/" {
        if process_path != mount_root && !process_path.starts_with(&format!("{mount_root}/")) {
            return Err("process cgroup is outside the visible cgroup2 mount".into());
        }
        process_path = process_path[mount_root.len()..].to_string();
    }
    let relative = process_path.strip_prefix('/').unwrap_or(&process_path);
    if relative.is_empty() {
        return Ok(mount.path.clone());
    }
    Ok(clean(&PathBuf::from(&mount.path).join(relative).to_string_lossy()))
}

/// cgroup_mount.go::detectTaskCgroup2Path with the file contents given.
pub fn task_cgroup2_path(mountinfo: &str, task_cgroup: &str) -> Result<String, String> {
    let mount = detect_cgroup2_mount_entry(mountinfo)?;
    for line in task_cgroup.lines() {
        let fields: Vec<&str> = line.splitn(3, ':').collect();
        if fields.len() != 3 || fields[0] != "0" {
            continue;
        }
        return resolve_process_cgroup2_path(&mount, fields[2]);
    }
    Err("process is not attached to a cgroup v2 hierarchy".into())
}

fn read_mountinfo() -> Result<String, String> {
    std::fs::read_to_string("/proc/self/mountinfo").map_err(|e| format!("open process mount info: {e}"))
}

/// cgroup_mount.go::DetectCgroup2Root
pub fn detect_cgroup2_root() -> Result<String, String> {
    Ok(detect_cgroup2_mount_entry(&read_mountinfo()?)?.path)
}

/// cgroup_mount.go::DetectProcessCgroup2Path
pub fn detect_process_cgroup2_path() -> Result<String, String> {
    let mountinfo = read_mountinfo()?;
    let task = std::fs::read_to_string("/proc/self/cgroup").map_err(|e| format!("read process cgroup: {e}"))?;
    task_cgroup2_path(&mountinfo, &task)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANDROID: &str = "\
24 30 0:22 / /sys rw,relatime shared:3 - sysfs sysfs rw,seclabel
31 24 0:26 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:9 - cgroup2 none rw,seclabel,memory_recursiveprot
40 31 0:26 /apps /dev/cg2_bpf rw,relatime - cgroup2 none rw
41 24 0:27 / /dev/cpuctl rw - cgroup none rw,cpu
";

    #[test]
    fn mount_entry_prefers_the_hierarchy_root() {
        assert_eq!(
            detect_cgroup2_mount_entry(ANDROID).unwrap(),
            Cgroup2Mount { root: "/".into(), path: "/sys/fs/cgroup".into() }
        );
        let two_roots = "1 0 0:1 / /a/long rw - cgroup2 c rw\n2 0 0:1 / /b rw - cgroup2 c rw\n";
        assert_eq!(detect_cgroup2_mount_entry(two_roots).unwrap().path, "/b");
        let escaped = "1 0 0:1 / /mnt/cg\\040two rw - cgroup2 c rw\n";
        assert_eq!(detect_cgroup2_mount_entry(escaped).unwrap().path, "/mnt/cg two");
        assert_eq!(
            detect_cgroup2_mount_entry("41 24 0:27 / /dev/cpuctl rw - cgroup none rw\n").unwrap_err(),
            "cgroup2 is not mounted"
        );
    }

    #[test]
    fn process_path_resolution() {
        assert_eq!(task_cgroup2_path(ANDROID, "1:cpu:/\n0::/uid_0/pid_123\n").unwrap(), "/sys/fs/cgroup/uid_0/pid_123");
        assert_eq!(task_cgroup2_path(ANDROID, "0::/\n").unwrap(), "/sys/fs/cgroup");
        assert_eq!(
            task_cgroup2_path(ANDROID, "1:cpu:/\n").unwrap_err(),
            "process is not attached to a cgroup v2 hierarchy"
        );

        let nested = Cgroup2Mount { root: "/apps".into(), path: "/dev/cg2_bpf".into() };
        assert_eq!(resolve_process_cgroup2_path(&nested, "/apps/x/../y").unwrap(), "/dev/cg2_bpf/y");
        assert_eq!(resolve_process_cgroup2_path(&nested, "/apps").unwrap(), "/dev/cg2_bpf");
        assert_eq!(
            resolve_process_cgroup2_path(&nested, "/appsx/z").unwrap_err(),
            "process cgroup is outside the visible cgroup2 mount"
        );
        assert_eq!(clean("/a//b/./c/.."), "/a/b");
        assert_eq!(clean("/.."), "/");
    }
}

//! The cgroup v2 hierarchy the cgroup backend attaches to (sing-ebpf `internal/core/cgroup_mount.go`,
//! reF1nd 57b271b): the cgroup2 mount from `/proc/self/mountinfo` and the process' own cgroup from
//! `/proc/self/cgroup`, resolved under that mount. Pure text parsing; the file reads are the
//! caller's (`detect_*` take the texts).
//!
//! Behaviours (one test each, in `cgroup_mount_tests.rs`):
//! - M1 a mountinfo line counts only with ` - ` and `cgroup2` as its first field after it, and
//!   at least five fields before it (cgroup_mount.go:76-84).
//! - M2 among cgroup2 mounts a root `/` beats any other root, and with equal roots the shorter
//!   mount path wins; the first one seen otherwise (:85-89).
//! - M3 no cgroup2 mount is `cgroup2 is not mounted` (:94-96).
//! - M4 root and mount path are unescaped (`\040` space, `\011` tab, `\012` newline, `\134`
//!   backslash) in one pass (:85-86, :115-121).
//! - M5 `/proc/self/cgroup`: the first `0::<path>` line (three `:` fields, hierarchy 0) is the
//!   process' cgroup; none is `process is not attached to a cgroup v2 hierarchy` (:31-38).
//! - M6 the process path is cleaned and, under a mount whose root is not `/`, must equal the
//!   root or lie below it (`process cgroup is outside the visible cgroup2 mount`), the root then
//!   cut off (:99-108).
//! - M7 an empty remainder is the mount path itself, otherwise mount path joined with it
//!   (:109-113).
//! - M8 `DetectCgroup2Root` is the chosen mount's path (:44-50).

/// `cgroup2Mount` (cgroup_mount.go:52-55)
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Cgroup2Mount {
    pub root: String,
    pub path: String,
}

/// M4: `unescapeMountInfoPath` (cgroup_mount.go:115-121).
pub fn unescape_mountinfo_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut rest = path;
    while !rest.is_empty() {
        let replaced = [("\\040", " "), ("\\011", "\t"), ("\\012", "\n"), ("\\134", "\\")]
            .iter()
            .find(|(from, _)| rest.starts_with(from));
        match replaced {
            Some((from, to)) => {
                out.push_str(to);
                rest = &rest[from.len()..];
            }
            None => {
                let c = rest.chars().next().unwrap();
                out.push(c);
                rest = &rest[c.len_utf8()..];
            }
        }
    }
    out
}

/// M1-M4: `detectCgroup2MountEntry` (cgroup_mount.go:71-97) over a mountinfo text.
pub fn detect_cgroup2_mount_entry(mountinfo: &str) -> Result<Cgroup2Mount, String> {
    let mut best = Cgroup2Mount::default();
    for line in mountinfo.lines() {
        let Some((before, after)) = line.split_once(" - ") else { continue };
        let left: Vec<&str> = before.split_whitespace().collect();
        let right: Vec<&str> = after.split_whitespace().collect();
        if left.len() < 5 || right.first() != Some(&"cgroup2") {
            continue;
        }
        let root = unescape_mountinfo_path(left[3]);
        let path = unescape_mountinfo_path(left[4]);
        if best.path.is_empty() || root == "/" && best.root != "/" || root == best.root && path.len() < best.path.len()
        {
            best = Cgroup2Mount { root, path };
        }
    }
    if best.path.is_empty() {
        return Err("cgroup2 is not mounted".into());
    }
    Ok(best)
}

/// M8: `DetectCgroup2Root` (cgroup_mount.go:44-50) over a mountinfo text.
pub fn detect_cgroup2_root(mountinfo: &str) -> Result<String, String> {
    detect_cgroup2_mount_entry(mountinfo).map(|m| m.path)
}

/// Go `filepath.Clean` for slash paths (lexical).
pub fn clean_path(path: &str) -> String {
    if path.is_empty() {
        return ".".into();
    }
    let rooted = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|p| *p != "..") {
                    parts.pop();
                } else if !rooted {
                    parts.push("..");
                }
            }
            p => parts.push(p),
        }
    }
    let joined = parts.join("/");
    match (rooted, joined.is_empty()) {
        (true, _) => format!("/{joined}"),
        (false, true) => ".".into(),
        (false, false) => joined,
    }
}

/// M6, M7: `resolveProcessCgroup2Path` (cgroup_mount.go:99-113).
pub fn resolve_process_cgroup2_path(mount: &Cgroup2Mount, process_path: &str) -> Result<String, String> {
    let mut process = clean_path(process_path);
    let root = clean_path(&mount.root);
    if root != "/" {
        if process != root && !process.starts_with(&format!("{root}/")) {
            return Err("process cgroup is outside the visible cgroup2 mount".into());
        }
        process = process[root.len()..].to_string();
    }
    let relative = process.strip_prefix('/').unwrap_or(&process);
    if relative.is_empty() {
        return Ok(mount.path.clone());
    }
    Ok(clean_path(&format!("{}/{relative}", mount.path)))
}

/// M5-M7: `detectTaskCgroup2Path` (cgroup_mount.go:22-39) over the mountinfo and task cgroup texts.
pub fn detect_task_cgroup2_path(mountinfo: &str, task_cgroup: &str) -> Result<String, String> {
    let mount = detect_cgroup2_mount_entry(mountinfo)?;
    for line in task_cgroup.split('\n') {
        let fields: Vec<&str> = line.splitn(3, ':').collect();
        if fields.len() != 3 || fields[0] != "0" {
            continue;
        }
        return resolve_process_cgroup2_path(&mount, fields[2]);
    }
    Err("process is not attached to a cgroup v2 hierarchy".into())
}

#[cfg(test)]
#[path = "cgroup_mount_tests.rs"]
mod tests;

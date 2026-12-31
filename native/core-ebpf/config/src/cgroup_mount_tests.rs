use super::*;

fn line(root: &str, path: &str, fstype: &str) -> String {
    format!("30 1 0:26 {root} {path} rw,nosuid shared:4 - {fstype} {fstype} rw\n")
}

/// M1 — cgroup_mount.go:76-84
#[test]
fn m1_only_cgroup2_lines_with_enough_fields_count() {
    let text = format!(
        "{}{}30 1 0:26 / /short rw - cgroup2 none rw\nbroken line without separator cgroup2\n1 2 3 / - cgroup2 x\n",
        line("/", "/sys/fs/cgroup/unified", "cgroup"),
        line("/", "/a", "tmpfs"),
    );
    assert_eq!(detect_cgroup2_mount_entry(&text).unwrap(), Cgroup2Mount { root: "/".into(), path: "/short".into() });
}

/// M2 — cgroup_mount.go:87-89
#[test]
fn m2_root_slash_then_shorter_path_wins() {
    let text = line("/apps", "/x", "cgroup2")
        + &line("/", "/sys/fs/cgroup", "cgroup2")
        + &line("/", "/dev/cg2_bpf", "cgroup2");
    assert_eq!(detect_cgroup2_root(&text).unwrap(), "/dev/cg2_bpf");
    // a non-root mount never replaces a root one, even when shorter
    let text = line("/", "/sys/fs/cgroup", "cgroup2") + &line("/apps", "/c", "cgroup2");
    assert_eq!(detect_cgroup2_root(&text).unwrap(), "/sys/fs/cgroup");
    // different non-root roots: the first one stays
    let text = line("/a", "/long/path", "cgroup2") + &line("/b", "/s", "cgroup2");
    assert_eq!(detect_cgroup2_mount_entry(&text).unwrap().root, "/a");
}

/// M3 — cgroup_mount.go:94-96
#[test]
fn m3_no_cgroup2_mount() {
    assert_eq!(detect_cgroup2_root(&line("/", "/sys/fs/cgroup", "cgroup")).unwrap_err(), "cgroup2 is not mounted");
    assert_eq!(detect_cgroup2_root("").unwrap_err(), "cgroup2 is not mounted");
}

/// M4 — cgroup_mount.go:115-121
#[test]
fn m4_mountinfo_paths_are_unescaped() {
    assert_eq!(unescape_mountinfo_path(r"/a\040b\011c\012d\134e"), "/a b\tc\nd\\e");
    // one pass: an unescaped backslash does not start a new escape
    assert_eq!(unescape_mountinfo_path(r"\134040"), r"\040");
    let text = line(r"/", r"/mnt/my\040cg", "cgroup2");
    assert_eq!(detect_cgroup2_root(&text).unwrap(), "/mnt/my cg");
}

/// M5 — cgroup_mount.go:31-38
#[test]
fn m5_the_first_hierarchy_zero_line_is_the_process_cgroup() {
    let mi = line("/", "/sys/fs/cgroup", "cgroup2");
    let task = "12:cpu:/v1\n0::/system.slice/concordd.service\n0::/other\n";
    assert_eq!(detect_task_cgroup2_path(&mi, task).unwrap(), "/sys/fs/cgroup/system.slice/concordd.service");
    // a colon inside the path stays (SplitN 3)
    assert_eq!(detect_task_cgroup2_path(&mi, "0::/a:b").unwrap(), "/sys/fs/cgroup/a:b");
    assert_eq!(
        detect_task_cgroup2_path(&mi, "1:name=systemd:/\n").unwrap_err(),
        "process is not attached to a cgroup v2 hierarchy"
    );
    // the mount is looked up first (:23-26)
    assert_eq!(detect_task_cgroup2_path("", "0::/").unwrap_err(), "cgroup2 is not mounted");
}

/// M6 — cgroup_mount.go:99-108
#[test]
fn m6_process_path_must_lie_under_a_non_root_mount() {
    let m = Cgroup2Mount { root: "/apps/".into(), path: "/dev/cg2".into() };
    assert_eq!(resolve_process_cgroup2_path(&m, "/apps/uid_0/pid_1").unwrap(), "/dev/cg2/uid_0/pid_1");
    assert_eq!(resolve_process_cgroup2_path(&m, "/apps//x/../y/").unwrap(), "/dev/cg2/y");
    assert_eq!(
        resolve_process_cgroup2_path(&m, "/appsx/y").unwrap_err(),
        "process cgroup is outside the visible cgroup2 mount"
    );
    assert_eq!(
        resolve_process_cgroup2_path(&m, "/").unwrap_err(),
        "process cgroup is outside the visible cgroup2 mount"
    );
}

/// M7 — cgroup_mount.go:109-113
#[test]
fn m7_empty_remainder_is_the_mount_path() {
    let root = Cgroup2Mount { root: "/".into(), path: "/sys/fs/cgroup".into() };
    assert_eq!(resolve_process_cgroup2_path(&root, "/").unwrap(), "/sys/fs/cgroup");
    let m = Cgroup2Mount { root: "/apps".into(), path: "/dev/cg2".into() };
    assert_eq!(resolve_process_cgroup2_path(&m, "/apps").unwrap(), "/dev/cg2");
    assert_eq!(resolve_process_cgroup2_path(&root, "/../a").unwrap(), "/sys/fs/cgroup/a");
}

/// M8 — cgroup_mount.go:44-50 and Go filepath.Clean on the paths it sees
#[test]
fn m8_root_is_the_mount_path_and_clean_matches_go() {
    assert_eq!(detect_cgroup2_root(&line("/", "/sys/fs/cgroup", "cgroup2")).unwrap(), "/sys/fs/cgroup");
    for (input, want) in [("", "."), ("/", "/"), ("//a//b/", "/a/b"), ("/../..", "/"), ("a/../..", ".."), ("./", ".")] {
        assert_eq!(clean_path(input), want, "{input}");
    }
}

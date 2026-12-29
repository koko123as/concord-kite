//! Android UID selection: sing-box `protocol/ebpf/android_uid.go` and the sing-tun / sing helpers it
//! calls (`tun_rules.go::Options.BuildAndroidRules`, `common/ranges`).
//!
//! The package manager and the list of Android users (`/data/user`) are inputs: the core reads them
//! once at Start (upstream: `NetworkManager.PackageManager()`, `os.ReadDir("/data/user")`); this module
//! only computes. Resolved once, never refreshed (docs/ebpf-config.md §3.2).
use std::collections::HashSet;

use crate::config::{has_android_uid_options, LocalUidPolicy};
use crate::consts::ANDROID_USER_RANGE;
use crate::options::EbpfLocalOptions;
use crate::policy::UidRange;
use crate::{Error, Result};

/// sing-tun `tun_rules.go::userEnd`
pub const USER_END: u32 = 0xFFFF_FFFF - 1;

/// sing-tun `packages.go::PackageManager` (the lookups the eBPF inbound uses).
pub trait PackageManager {
    fn id_by_package(&self, package: &str) -> Option<u32>;
    fn id_by_shared_package(&self, shared_package: &str) -> Option<u32>;
    fn packages_by_id(&self, id: u32) -> Option<Vec<String>>;
}

/// sing-box `protocol/ebpf/android_uid.go::androidUIDOptions`
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct AndroidUidOptions {
    pub include_android_user: Vec<i64>,
    pub include_package: Vec<String>,
    pub exclude_package: Vec<String>,
}

/// sing-box `protocol/ebpf/android_uid.go::newAndroidUIDOptions`
pub fn new_android_uid_options(o: &EbpfLocalOptions) -> Option<AndroidUidOptions> {
    if !has_android_uid_options(o) {
        return None;
    }
    Some(AndroidUidOptions {
        include_android_user: o.include_android_user.0.clone(),
        include_package: o.include_package.0.clone(),
        exclude_package: o.exclude_package.0.clone(),
    })
}

/// Log lines produced while resolving (upstream logger calls), for the caller to emit.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct AndroidUidLog {
    pub warn: Vec<String>,
    pub debug: Vec<String>,
}

/// sing-box `protocol/ebpf/android_uid.go::Inbound.resolveAndroidUIDPolicy`: merges the package /
/// Android-user selection into `policy.include_uid` / `policy.exclude_uid`.
///
/// `android_users`: numeric entries of `/data/user` (`None` when it could not be read).
pub fn resolve_android_uid_policy(
    options: &AndroidUidOptions,
    policy: &mut LocalUidPolicy,
    package_manager: Option<&dyn PackageManager>,
    android_users: Option<&[u32]>,
) -> Result<AndroidUidLog> {
    let mut log = AndroidUidLog::default();
    let pm = match package_manager {
        Some(pm) => pm,
        None if !options.include_package.is_empty() || !options.exclude_package.is_empty() => {
            return Err(Error::new("Android package manager is unavailable"));
        }
        None => &NoPackages,
    };
    let mut warned = HashSet::new();
    inspect_android_packages(pm, "include", &options.include_package, &mut warned, &mut log);
    inspect_android_packages(pm, "exclude", &options.exclude_package, &mut warned, &mut log);
    let mut include = policy.include_uid.clone();
    let mut exclude = policy.exclude_uid.clone();
    build_android_rules(
        pm,
        &options.include_android_user,
        &options.include_package,
        &options.exclude_package,
        android_users,
        &mut include,
        &mut exclude,
        &mut log,
    );
    policy.include_uid = include;
    policy.exclude_uid = exclude;
    Ok(log)
}

struct NoPackages;
impl PackageManager for NoPackages {
    fn id_by_package(&self, _: &str) -> Option<u32> {
        None
    }
    fn id_by_shared_package(&self, _: &str) -> Option<u32> {
        None
    }
    fn packages_by_id(&self, _: u32) -> Option<Vec<String>> {
        None
    }
}

/// sing-box `protocol/ebpf/android_uid.go::Inbound.inspectAndroidPackages`
fn inspect_android_packages(
    pm: &dyn PackageManager,
    mode: &str,
    packages: &[String],
    warned: &mut HashSet<u32>,
    log: &mut AndroidUidLog,
) {
    for name in packages {
        let Some(id) = pm.id_by_shared_package(name).or_else(|| pm.id_by_package(name)) else {
            log.warn.push(format!(
                "{mode}-package not found at startup: {name}; restart concord after the package is installed or its UID changes"
            ));
            continue;
        };
        if warned.contains(&id) {
            continue;
        }
        match pm.packages_by_id(id) {
            Some(shared) if shared.len() >= 2 => {
                warned.insert(id);
                log.warn.push(format!(
                    "Android packages [{}] share UID {id}; eBPF UID policy applies to all of them",
                    shared.join(", ")
                ));
            }
            _ => {}
        }
    }
}

/// sing `common.Uniq`: first occurrence order.
fn uniq<T: Clone + Eq + std::hash::Hash>(v: &[T]) -> Vec<T> {
    let mut seen = HashSet::new();
    v.iter().filter(|x| seen.insert((*x).clone())).cloned().collect()
}

/// sing-tun `tun_rules.go::Options.BuildAndroidRules`
#[allow(clippy::too_many_arguments)]
pub fn build_android_rules(
    pm: &dyn PackageManager,
    include_android_user: &[i64],
    include_package: &[String],
    exclude_package: &[String],
    android_users: Option<&[u32]>,
    include_uid: &mut Vec<UidRange>,
    exclude_uid: &mut Vec<UidRange>,
    log: &mut AndroidUidLog,
) {
    let mut include_user: Vec<u32> = Vec::new();
    if !include_android_user.is_empty() {
        let mut users = uniq(include_android_user);
        users.sort();
        let mut user_exclude = Vec::new();
        for u in users {
            let u = u as u32;
            include_user.push(u);
            user_exclude.push(UidRange {
                start: u.wrapping_mul(ANDROID_USER_RANGE),
                end: (u.wrapping_add(1)).wrapping_mul(ANDROID_USER_RANGE).wrapping_sub(1),
            });
        }
        exclude_uid.extend(ranges_revert(0, USER_END, user_exclude));
    }
    if include_user.is_empty() {
        if let Some(users) = android_users {
            include_user.extend_from_slice(users);
        }
    }
    if include_user.is_empty() {
        include_user.push(0);
    }
    let per_user = |id: u32, out: &mut Vec<UidRange>| {
        for &u in &include_user {
            let uid = id.wrapping_add(u.wrapping_mul(ANDROID_USER_RANGE));
            out.push(UidRange { start: uid, end: uid });
        }
    };
    for name in uniq(include_package) {
        if let Some(id) = pm.id_by_shared_package(&name) {
            per_user(id, include_uid);
            continue;
        }
        if let Some(id) = pm.id_by_package(&name) {
            per_user(id, include_uid);
            continue;
        }
        log.debug.push(format!("package to include not found: {name}"));
    }
    for name in uniq(exclude_package) {
        // upstream adds the shared-user UID and then also tries the package UID (no `continue`)
        if let Some(id) = pm.id_by_shared_package(&name) {
            per_user(id, exclude_uid);
        }
        if let Some(id) = pm.id_by_package(&name) {
            per_user(id, exclude_uid);
            continue;
        }
        log.debug.push(format!("package to exclude not found: {name}"));
    }
}

/// sing `common/ranges/range.go::Merge` (u32; upstream's `End+1` wraps at the top, kept as is).
pub fn ranges_merge(mut ranges: Vec<UidRange>) -> Vec<UidRange> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_by_key(|r| r.start);
    let mut merged = vec![ranges[0]];
    for r in &ranges[1..] {
        let last = merged.last_mut().unwrap();
        if r.start > last.end.wrapping_add(1) {
            merged.push(*r);
        } else if r.end > last.end {
            last.end = r.end;
        }
    }
    merged
}

/// sing `common/ranges/range.go::Revert`: the complement of `ranges` within [start, end].
pub fn ranges_revert(start: u32, end: u32, ranges: Vec<UidRange>) -> Vec<UidRange> {
    if ranges.is_empty() {
        return Vec::new();
    }
    let ranges = ranges_merge(ranges);
    let mut out = Vec::new();
    if ranges[0].start > start {
        out.push(UidRange { start, end: ranges[0].start - 1 });
    }
    let mut range_end = ranges[0].end;
    for r in &ranges[1..] {
        if r.start > range_end.wrapping_add(1) {
            out.push(UidRange { start: range_end + 1, end: r.start - 1 });
        }
        range_end = r.end;
    }
    if end > range_end {
        out.push(UidRange { start: range_end + 1, end });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[derive(Default)]
    struct TestPackageManager {
        id_by_package: HashMap<String, u32>,
        id_by_shared: HashMap<String, u32>,
        packages_by_id: HashMap<u32, Vec<String>>,
    }
    impl PackageManager for TestPackageManager {
        fn id_by_package(&self, p: &str) -> Option<u32> {
            self.id_by_package.get(p).copied()
        }
        fn id_by_shared_package(&self, p: &str) -> Option<u32> {
            self.id_by_shared.get(p).copied()
        }
        fn packages_by_id(&self, id: u32) -> Option<Vec<String>> {
            self.packages_by_id.get(&id).cloned()
        }
    }

    fn in_ranges(uid: u32, r: &[UidRange]) -> bool {
        r.iter().any(|x| uid >= x.start && uid <= x.end)
    }

    // sing-box protocol/ebpf/android_uid_test.go::TestResolveAndroidUIDPolicy
    #[test]
    fn test_resolve_android_uid_policy() {
        let mut pm = TestPackageManager::default();
        for (p, id) in [
            ("com.example.include", 10001),
            ("com.example.shared", 10002),
            ("com.example.peer", 10002),
            ("com.example.exclude", 10003),
        ] {
            pm.id_by_package.insert(p.into(), id);
        }
        pm.packages_by_id.insert(10001, vec!["com.example.include".into()]);
        pm.packages_by_id.insert(10002, vec!["com.example.shared".into(), "com.example.peer".into()]);
        pm.packages_by_id.insert(10003, vec!["com.example.exclude".into()]);
        let opts = AndroidUidOptions {
            include_android_user: vec![0, 10],
            include_package: vec!["com.example.include".into(), "com.example.shared".into()],
            exclude_package: vec!["com.example.exclude".into()],
        };
        let mut policy = LocalUidPolicy {
            include_uid: vec![UidRange { start: 2000, end: 2000 }],
            exclude_uid: vec![UidRange { start: 3000, end: 3000 }],
            ..Default::default()
        };
        let log = resolve_android_uid_policy(&opts, &mut policy, Some(&pm), None).unwrap();
        for uid in [2000, 10001, 10002, 1010001, 1010002] {
            assert!(in_ranges(uid, &policy.include_uid), "include {uid}");
        }
        for uid in [3000, 10003, 1010003, 500000, 1100000] {
            assert!(in_ranges(uid, &policy.exclude_uid), "exclude {uid}");
        }
        for uid in [10001, 1010001] {
            assert!(!in_ranges(uid, &policy.exclude_uid), "{uid}");
        }
        assert_eq!(log.warn.len(), 1);
        assert!(log.warn[0].contains("share UID 10002"));
    }

    // sing-box protocol/ebpf/android_uid_test.go::TestResolveAndroidUIDPolicyRequiresPackageManager
    #[test]
    fn test_resolve_android_uid_policy_requires_package_manager() {
        let opts = AndroidUidOptions { include_package: vec!["com.example.include".into()], ..Default::default() };
        let mut policy = LocalUidPolicy::default();
        assert_eq!(
            resolve_android_uid_policy(&opts, &mut policy, None, None).unwrap_err().0,
            "Android package manager is unavailable"
        );
        // include-android-user alone needs no package manager
        let opts = AndroidUidOptions { include_android_user: vec![0], ..Default::default() };
        resolve_android_uid_policy(&opts, &mut policy, None, None).unwrap();
        assert!(in_ranges(100000, &policy.exclude_uid) && !in_ranges(99999, &policy.exclude_uid));
    }

    #[test]
    fn users_from_data_user_and_missing_package() {
        let pm = TestPackageManager {
            id_by_package: [("a".to_string(), 10050)].into_iter().collect(),
            ..Default::default()
        };
        let opts = AndroidUidOptions { include_package: vec!["a".into(), "gone".into()], ..Default::default() };
        let mut policy = LocalUidPolicy::default();
        let log = resolve_android_uid_policy(&opts, &mut policy, Some(&pm), Some(&[0, 10, 999])).unwrap();
        for uid in [10050, 1010050, 99910050] {
            assert!(in_ranges(uid, &policy.include_uid), "{uid}");
        }
        assert!(log.warn[0].starts_with("include-package not found at startup: gone"));
        assert_eq!(log.debug, ["package to include not found: gone"]);
    }

    // sing common/ranges/range_test.go::TestRevertRanges
    #[test]
    fn test_revert_ranges() {
        let r = |s, e| UidRange { start: s, end: e };
        assert_eq!(ranges_revert(0, 10, vec![r(0, 1)]), vec![r(2, 10)]);
        assert_eq!(ranges_revert(0, 10, vec![r(9, 10)]), vec![r(0, 8)]);
        assert_eq!(ranges_revert(0, 10, vec![r(0, 1), r(9, 10)]), vec![r(2, 8)]);
        assert_eq!(ranges_revert(0, 10, vec![r(2, 3), r(5, 6)]), vec![r(0, 1), r(4, 4), r(7, 10)]);
        assert!(ranges_revert(0, 10, vec![]).is_empty());
    }
}

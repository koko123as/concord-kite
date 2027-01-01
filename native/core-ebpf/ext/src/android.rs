//! The system side of sing-box `protocol/ebpf/android_uid.go::resolveAndroidUIDPolicy`: the
//! package manager (`NetworkManager.PackageManager()`) and the Android users
//! (`os.ReadDir("/data/user")`), read once per start. The computation is
//! `core_ebpf_config::android_uid`.
//!
//! concord runs as a root process without the Android framework, so the packages come from
//! `/data/system/packages.list` (`<package> <uid> <debuggable> <data dir> <seinfo> <gids>`).
//! That file names no shared user, so `id_by_shared_package` finds nothing and a shared user
//! name in `include_package` / `exclude_package` is reported as not found (inferred gap against
//! sing-tun's package manager, which also reads shared users).

use std::collections::BTreeMap;

use core_ebpf_config::android_uid::PackageManager;

pub const PACKAGES_LIST: &str = "/data/system/packages.list";
pub const ANDROID_USER_DIR: &str = "/data/user";

/// `packages.list` by package and by app id.
#[derive(Debug, Default, Clone)]
pub struct PackagesList {
    by_package: BTreeMap<String, u32>,
    by_id: BTreeMap<u32, Vec<String>>,
}

impl PackagesList {
    /// `None` when the file cannot be read (no package manager).
    pub fn read() -> Option<Self> {
        std::fs::read_to_string(PACKAGES_LIST).ok().map(|s| Self::parse(&s))
    }

    pub fn parse(text: &str) -> Self {
        let mut list = PackagesList::default();
        for line in text.lines() {
            let mut fields = line.split_ascii_whitespace();
            let (Some(name), Some(uid)) = (fields.next(), fields.next()) else { continue };
            let Ok(uid) = uid.parse::<u32>() else { continue };
            list.by_package.insert(name.to_string(), uid);
            list.by_id.entry(uid).or_default().push(name.to_string());
        }
        list
    }
}

impl PackageManager for PackagesList {
    fn id_by_package(&self, package: &str) -> Option<u32> {
        self.by_package.get(package).copied()
    }
    fn id_by_shared_package(&self, _shared_package: &str) -> Option<u32> {
        None
    }
    fn packages_by_id(&self, id: u32) -> Option<Vec<String>> {
        self.by_id.get(&id).cloned()
    }
}

/// The numeric entries of `/data/user`; `None` when it cannot be read.
pub fn android_users() -> Option<Vec<u32>> {
    let dir = std::fs::read_dir(ANDROID_USER_DIR).ok()?;
    let mut users: Vec<u32> =
        dir.filter_map(|e| e.ok()).filter_map(|e| e.file_name().to_str().and_then(|n| n.parse().ok())).collect();
    users.sort_unstable();
    Some(users)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packages_list_by_name_and_id() {
        let l = PackagesList::parse(
            "com.a 10100 0 /data/user/0/com.a default:targetSdkVersion=34 3003\n\
             com.b 10100 0 /data/user/0/com.b default 3003\nbroken\ncom.c x 0\n",
        );
        assert_eq!(l.id_by_package("com.a"), Some(10100));
        assert_eq!(l.packages_by_id(10100), Some(vec!["com.a".to_string(), "com.b".to_string()]));
        assert_eq!(l.id_by_package("com.c"), None);
        assert_eq!(l.id_by_shared_package("android.uid.system"), None);
    }
}

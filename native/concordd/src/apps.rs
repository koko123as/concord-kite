//! The `apps` command group (replaces scripts/apps.sh): per-app selection for the eBPF data plane.
//!
//!   APP_MODE=bypass (default): BYPASS_PACKAGES skip the proxy.
//!   APP_MODE=proxy: only PROXY_PACKAGES go through the proxy.
//!
//! The uids of the selected packages (every Android user: main user 0, app clones, work
//! profiles; uid = user * 100000 + appId) go to the kite-ebpf listener's local include-uid /
//! exclude-uid (gen.rs, docs/ebpf-config.md §12.2). The iptables helpers of the old helper chains
//! (app_filter / app_apply_unproxied) went with rules.rs in b3 (concordd runs no iptables).
//!
//!   concordd apps uids            uids of the selected apps, one per line (sorted, unique)
use std::fs;

use crate::settings::Ini;
use crate::util::{local_time, read_text, Paths};

/// The per-app settings, as the shell read them from settings.ini (`${APP_MODE:-bypass}`).
pub struct Sel {
    pub proxy_mode: bool,
    pub mode: String,
    pub bypass: String,
    pub proxy: String,
}

impl Sel {
    pub fn from_ini(ini: &Ini) -> Sel {
        let get = |k: &str| ini.raw(k).map(str::to_string).or_else(|| std::env::var(k).ok()).unwrap_or_default();
        let mut mode = get("APP_MODE");
        if mode.is_empty() {
            mode = "bypass".into();
        }
        Sel { proxy_mode: mode == "proxy", mode, bypass: get("BYPASS_PACKAGES"), proxy: get("PROXY_PACKAGES") }
    }

    /// is per-app selection in effect? (bypass with an empty list = everything proxied = off;
    /// only spaces count as empty, like `tr -d ' '`)
    pub fn selecting(&self) -> bool {
        self.proxy_mode || self.bypass.chars().any(|c| c != ' ')
    }

    /// the package list APP_MODE selects (bypass: apps kept out; proxy: the only apps proxied)
    pub fn packages(&self) -> &str {
        if self.proxy_mode {
            &self.proxy
        } else {
            &self.bypass
        }
    }
}

/// `pkg` is installed for Android user `user`: its directory in /data/user_de/<n> (device
/// encrypted, real names even while the user is locked: a paused work profile, a user not unlocked
/// since boot) or in /data/user/<n> (credential encrypted; its names are scrambled while locked).
pub fn installed(p: &Paths, user: &str, pkg: &str) -> bool {
    p.user_de_dir.join(user).join(pkg).is_dir() || p.user_dir.join(user).join(pkg).is_dir()
}

/// Android users on the device: the numeric names in /data/user, in `ls` order; user 0 alone
/// when there are none.
fn users(p: &Paths) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(&p.user_dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .collect();
    v.sort();
    if v.is_empty() {
        v.push("0".into());
    }
    v
}

/// One entry of BYPASS_PACKAGES / PROXY_PACKAGES: `package` (every Android user, the old form)
/// or `user:package` (that user only, e.g. `0:com.a` main user, `10:com.a` work profile / clone),
/// the form NetProxy stores (docs/config/inbound.md: `用户ID:包名`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    pub user: Option<u32>,
    pub pkg: &'a str,
}

/// the largest Android user id whose uids fit (user * 100000 + 99999 <= i32::MAX)
pub const MAX_USER: u32 = 21473;

/// a package name as Android allows it (letters, digits, `.`, `_`)
pub fn valid_pkg(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
}

impl<'a> Entry<'a> {
    pub fn parse(w: &'a str) -> Option<Entry<'a>> {
        match w.split_once(':') {
            Some((u, pkg)) => {
                if u.is_empty() || !u.bytes().all(|b| b.is_ascii_digit()) || !valid_pkg(pkg) {
                    return None;
                }
                // uid = user * 100000 + appId must fit in a u32 (and stay positive in Android's
                // int): users above MAX_USER would be dropped silently when the uids are resolved
                let user: u32 = u.parse().ok()?;
                (user <= MAX_USER).then_some(Entry { user: Some(user), pkg })
            }
            None => valid_pkg(w).then_some(Entry { user: None, pkg: w }),
        }
    }
}

/// packages.list: package -> its uid fields (appId; one line per package, a shared uid repeats)
fn pkg_lines<'a>(pl: &'a str, pkg: &str) -> Vec<&'a str> {
    pl.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            (w.next() == Some(pkg)).then(|| w.next().unwrap_or(""))
        })
        .collect()
}

/// uids of the listed entries (pkg_uids), in the order of the list and the users; the entries
/// whose package is not installed (for that user) are returned apart. A bare package gets every
/// user that has it (user 0 from packages.list, other users when /data/user/<n>/<pkg> exists);
/// `user:pkg` only that user (user 0 likewise checked in /data/user/0 when that directory
/// exists). Read from packages.list and /data/user every time: nothing is cached, so a
/// reinstall (new appId) or a new clone / work profile is seen at the next start / apply / reload.
///
/// An empty list reads nothing and gives nothing (NetProxy inbound/applications.go:113-115
/// resolvePackageUIDs: no refs, no package service call). A non-empty list whose packages.list
/// cannot be read (missing, a directory: EISDIR, EIO while reading) is an error, not an empty
/// table, and no entry is reported missing (applications.go:122-125 return the list error before
/// the missing pass; :152-164 parsePackageUIDCommandResult; :189-191 scanner.Err). The text is
/// "读取 Android 应用 UID 失败: <packages.list>: <io error>" (concordd reads packages.list instead
/// of `cmd package list packages --user N -U`, so no user number: a source adaptation).
pub fn pkg_uids(p: &Paths, list: &str) -> Result<(Vec<String>, Vec<String>), String> {
    if list.split_whitespace().next().is_none() {
        return Ok((Vec::new(), Vec::new()));
    }
    let pl = match std::fs::read(&p.pkg_list) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(e) => return Err(format!("读取 Android 应用 UID 失败: {}: {e}", p.pkg_list.display())),
    };
    let users = users(p);
    let (mut out, mut missing) = (Vec::new(), Vec::new());
    for w in list.split_whitespace() {
        let Some(e) = Entry::parse(w) else {
            missing.push(w.to_string());
            continue;
        };
        let apps = pkg_lines(&pl, e.pkg);
        if apps.concat().trim().is_empty() {
            missing.push(w.to_string());
            continue;
        }
        let uid_of = |un: u64| -> Option<String> {
            let app = apps[0].parse::<u64>().ok()?;
            Some((un * 100000 + app % 100000).to_string())
        };
        match e.user {
            None => {
                for u in &users {
                    if u == "0" {
                        out.extend(apps.iter().map(|a| a.to_string()));
                    } else if installed(p, u, e.pkg) {
                        if let Ok(un) = u.parse::<u64>() {
                            out.extend(uid_of(un));
                        }
                    }
                }
            }
            Some(un) => {
                let ud = p.user_dir.join(un.to_string());
                let has = installed(p, &un.to_string(), e.pkg) || (un == 0 && !ud.is_dir());
                match (has, un) {
                    (true, 0) => out.extend(apps.iter().map(|a| a.to_string())),
                    (true, _) => out.extend(uid_of(un as u64)),
                    (false, _) => missing.push(w.to_string()),
                }
            }
        }
    }
    Ok((out, missing))
}

/// The contract's resolver: the uids of BYPASS_PACKAGES / PROXY_PACKAGES style entries
/// (`package` or `user:package`, space separated), sorted and unique; entries not installed give
/// nothing (NetProxy inbound/applications.go resolvePackageUIDs: exact uids, missing apart).
pub fn resolve_uids(p: &Paths, entries: &str) -> Vec<u32> {
    // the contract keeps its lenient answer: an unreadable packages.list gives no uids (the
    // generation path, gen.rs eb_spec, is the one that fails on it)
    let got = pkg_uids(p, entries).map(|r| r.0).unwrap_or_default();
    let mut v: Vec<u32> = got.iter().filter_map(|u| u.parse().ok()).collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// `sort -n -u`: by the leading number (none = 0), the first of equal keys kept
pub fn sort_n_u(v: Vec<String>) -> Vec<String> {
    let key = |s: &str| -> i128 {
        let t = s.trim_start();
        let (neg, d) = match t.strip_prefix('-') {
            Some(r) => (true, r),
            None => (false, t),
        };
        let n: String = d.chars().take_while(char::is_ascii_digit).collect();
        let n: i128 = n.parse().unwrap_or(0);
        if neg {
            -n
        } else {
            n
        }
    };
    let mut v: Vec<(i128, String)> = v.into_iter().map(|s| (key(&s), s)).collect();
    v.sort_by_key(|(k, _)| *k);
    v.dedup_by_key(|(k, _)| *k);
    v.into_iter().map(|(_, s)| s).collect()
}

/// The uid list for kited (sorted, unique); `report` logs the packages that are not installed
/// (the call that writes kited's list once per start; the others look it up quietly).
pub fn selected_uids(p: &Paths, sel: &Sel, report: bool) -> Vec<String> {
    let (u, missing) = match pkg_uids(p, sel.packages()) {
        Ok(r) => r,
        Err(e) => {
            if report {
                log_line(p, &e);
            }
            (Vec::new(), Vec::new())
        }
    };
    if report {
        for m in missing {
            log_line(p, &format!("package not found: {m}"));
        }
    }
    sort_n_u(u)
}

/// lib.sh log: one line in service.log (the message itself went to a stderr nobody read)
fn log_line(p: &Paths, msg: &str) {
    use std::io::Write;
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&p.svc) {
        let _ = f.write_all(format!("[{}] {msg}\n", local_time()).as_bytes());
    }
}

const USAGE: &str = "usage: concordd apps uids";

pub fn main(p: &Paths, args: &[String]) -> i32 {
    let sel = Sel::from_ini(&Ini::load(&p.settings_ini()));
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["uids"] => {
            if sel.selecting() {
                for u in selected_uids(p, &sel, false) {
                    println!("{u}");
                }
            }
            0
        }
        _ => {
            eprintln!("{USAGE}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sort_numeric_unique() {
        let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(sort_n_u(v(&["10200", "10123", "1010200", "10123"])), v(&["10123", "10200", "1010200"]));
        assert_eq!(sort_n_u(v(&["010", "10", "x", "9"])), v(&["x", "9", "010"]));
    }

    #[test]
    fn uids_for_every_user() {
        let d = std::env::temp_dir().join(format!("apps-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("user/0")).unwrap();
        fs::create_dir_all(d.join("user/10/com.b")).unwrap();
        fs::create_dir_all(d.join("user/999")).unwrap();
        fs::write(d.join("pl"), "com.a 10123 0 /x default 3003\ncom.b 10200 0 /x default 3003\n").unwrap();
        let mut p = Paths::from_env();
        p.user_dir = d.join("user");
        p.pkg_list = d.join("pl");
        let (u, m) = pkg_uids(&p, "com.b com.gone com.a").unwrap();
        assert_eq!(u, vec!["10200", "1010200", "10123"]);
        assert_eq!(m, vec!["com.gone"]);
        let ini = Ini::parse("APP_MODE=\"bypass\"\nBYPASS_PACKAGES=\"  \"\n");
        assert!(!Sel::from_ini(&ini).selecting());
        let ini = Ini::parse("APP_MODE=\nBYPASS_PACKAGES=\"\tx\"\n");
        let s = Sel::from_ini(&ini);
        assert!(s.selecting() && !s.proxy_mode && s.mode == "bypass");
        assert!(Sel::from_ini(&Ini::parse("APP_MODE=proxy\n")).selecting());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn entries_user_fits_a_uid() {
        assert_eq!(Entry::parse("21473:com.a"), Some(Entry { user: Some(MAX_USER), pkg: "com.a" }));
        assert_eq!(Entry::parse("21474:com.a"), None);
        assert_eq!(Entry::parse("21475:com.a"), None);
        assert_eq!(Entry::parse("42950:com.a"), None);
        assert!(MAX_USER as u64 * 100000 + 99999 <= i32::MAX as u64);
    }

    #[test]
    fn entries_per_user() {
        assert_eq!(Entry::parse("com.a"), Some(Entry { user: None, pkg: "com.a" }));
        assert_eq!(Entry::parse("10:com.a"), Some(Entry { user: Some(10), pkg: "com.a" }));
        for bad in [":com.a", "x:com.a", "10:", "10:com/a", "-1:com.a", "com a", "99999999999:com.a"] {
            assert_eq!(Entry::parse(bad), None, "{bad}");
        }
        let d = std::env::temp_dir().join(format!("apps-user-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("user/0/com.a")).unwrap();
        fs::create_dir_all(d.join("user/10/com.a")).unwrap();
        fs::create_dir_all(d.join("user/10/com.b")).unwrap();
        fs::create_dir_all(d.join("user/999/com.a")).unwrap();
        fs::write(d.join("pl"), "com.a 10123 0 /x default 3003\ncom.b 10200 0 /x default 3003\n").unwrap();
        let mut p = Paths::from_env();
        p.user_dir = d.join("user");
        p.pkg_list = d.join("pl");
        p.user_de_dir = d.join("user_de");
        // a locked user (CE names scrambled): found in /data/user_de (findings-core F4-1)
        fs::create_dir_all(d.join("user/11")).unwrap();
        fs::create_dir_all(d.join("user_de/11/com.a")).unwrap();
        assert_eq!(pkg_uids(&p, "11:com.a").unwrap().0, vec!["1110123"]);
        assert!(installed(&p, "11", "com.a") && !installed(&p, "11", "com.b"));
        fs::remove_dir_all(d.join("user/11")).unwrap();
        fs::remove_dir_all(d.join("user_de")).unwrap();
        // bare = every user (old behaviour, unchanged order)
        assert_eq!(pkg_uids(&p, "com.a").unwrap().0, vec!["10123", "1010123", "99910123"]);
        // user:pkg = that user only; com.b is not installed for user 0 or 999
        let (u, m) = pkg_uids(&p, "10:com.a 999:com.a 10:com.b 0:com.b 999:com.b 0:com.gone x:y").unwrap();
        assert_eq!(u, vec!["1010123", "99910123", "1010200"]);
        assert_eq!(m, vec!["0:com.b", "999:com.b", "0:com.gone", "x:y"]);
        assert_eq!(pkg_uids(&p, "0:com.a").unwrap().0, vec!["10123"]);
        // sorted, unique u32s; bare and per-user forms of the same app merge
        assert_eq!(resolve_uids(&p, "10:com.a com.a 0:com.a"), vec![10123, 1010123, 99910123]);
        assert!(resolve_uids(&p, "").is_empty());
        // reinstall (new appId) is seen at the next call: nothing cached
        fs::write(d.join("pl"), "com.a 10456 0 /x default 3003\n").unwrap();
        assert_eq!(resolve_uids(&p, "10:com.a"), vec![1010456]);
        // no /data/user at all: user 0 from packages.list
        p.user_dir = d.join("nouser");
        assert_eq!(resolve_uids(&p, "0:com.a"), vec![10456]);
        let _ = fs::remove_dir_all(&d);
    }

    /// N1-d2: a non-empty list whose packages.list cannot be read is an error with no missing
    /// entries (NetProxy inbound/applications.go:122-125 list error returned before the missing
    /// pass; :152-164 parsePackageUIDCommandResult; :189-191 scanner.Err); an empty list reads
    /// nothing (:113-115)
    #[test]
    fn unreadable_package_list_is_an_error() {
        let d = std::env::temp_dir().join(format!("apps-pkgerr-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        // packages.list is a directory: open succeeds, read fails (EISDIR)
        fs::create_dir_all(d.join("pl")).unwrap();
        let mut p = Paths::from_env();
        p.user_dir = d.join("user");
        p.pkg_list = d.join("pl");
        let e = pkg_uids(&p, "com.a 10:com.b").unwrap_err();
        assert!(e.starts_with("读取 Android 应用 UID 失败: ") && e.contains("pl"), "{e}");
        // missing file too
        p.pkg_list = d.join("gone");
        assert!(pkg_uids(&p, "com.a").unwrap_err().starts_with("读取 Android 应用 UID 失败: "));
        // empty / blank list: no read, no error
        assert_eq!(pkg_uids(&p, "").unwrap(), (Vec::new(), Vec::new()));
        assert_eq!(pkg_uids(&p, " \t ").unwrap(), (Vec::new(), Vec::new()));
        // the contract resolver stays lenient
        p.pkg_list = d.join("pl");
        assert!(resolve_uids(&p, "com.a").is_empty());
        let _ = fs::remove_dir_all(&d);
    }
}

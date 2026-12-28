//! The `apps` command group (replaces scripts/apps.sh): per-app selection for the eBPF data plane.
//!
//!   APP_MODE=bypass (default): BYPASS_PACKAGES skip the proxy.
//!   APP_MODE=proxy: only PROXY_PACKAGES go through the proxy.
//!
//! The uids of the selected packages (every Android user: main user 0, app clones, work
//! profiles; uid = user * 100000 + appId) go to kited's --uid-file. The two iptables helpers are
//! the per-app parts of the eBPF helper chains that scripts/ebpf-rules.sh builds (DNS hijack,
//! IPv6 fail-fast, fake IPv6, FAIL_MODE=closed guard, the per-app fallback): ebpf-rules.sh runs
//! them as `concordd apps filter|apply-unproxied ...`, and they issue exactly the ip(6)tables
//! commands apps.sh's app_filter / app_apply_unproxied did, in the same order
//! (`tests/dataplane.sh` compares the call sequence with a golden recorded from apps.sh).
//!
//!   concordd apps uids            uids of the selected apps, one per line (sorted, unique)
//!   concordd apps filter CMD TABLE CHAIN
//!   concordd apps apply-unproxied CMD TABLE CHAIN MATCH TARGET...
//!
//! CMD is the iptables command with its options as one word ("iptables -w 64"), MATCH extra match
//! arguments as one word ("" for none), like the shell functions took them.
use std::fs;
use std::process::Command;

use crate::settings::Ini;
use crate::util::{local_time, read_text, Paths};

/// bit that tags the selected apps for one rule in proxy mode (apps.sh SELV)
pub const SELV: &str = "0x8000000";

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

/// uids of the listed packages for every user (pkg_uids), in the order of the list and the users;
/// the packages that are not installed are returned apart.
pub fn pkg_uids(p: &Paths, list: &str) -> (Vec<String>, Vec<String>) {
    let users = users(p);
    let pl = read_text(&p.pkg_list).unwrap_or_default();
    let (mut out, mut missing) = (Vec::new(), Vec::new());
    for pkg in list.split_whitespace() {
        let apps: Vec<&str> = pl
            .lines()
            .filter_map(|l| {
                let mut w = l.split_whitespace();
                (w.next() == Some(pkg)).then(|| w.next().unwrap_or(""))
            })
            .collect();
        if apps.concat().trim().is_empty() {
            missing.push(pkg.to_string());
            continue;
        }
        for u in &users {
            if u == "0" {
                out.extend(apps.iter().map(|a| a.to_string()));
            } else if p.user_dir.join(u).join(pkg).is_dir() {
                if let (Ok(un), Ok(app)) = (u.parse::<u64>(), apps[0].parse::<u64>()) {
                    out.push((un * 100000 + app % 100000).to_string());
                }
            }
        }
    }
    (out, missing)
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
    let (u, missing) = pkg_uids(p, sel.packages());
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

/// run one iptables command: CMD's words, then the arguments; its exit status
fn ipt(cmd: &[&str], args: &[&str]) -> i32 {
    let Some((prog, pre)) = cmd.split_first() else { return 127 };
    let _ = std::io::Write::flush(&mut std::io::stdout());
    Command::new(prog).args(pre).args(args).status().map(|s| s.code().unwrap_or(1)).unwrap_or(127)
}

/// app_filter: apps kept out of the proxy RETURN, the rest falls through to the chain's next
/// rules (bit SELV tags the selected apps for one rule in proxy mode).
pub fn filter(p: &Paths, sel: &Sel, cmd: &str, table: &str, chain: &str) -> i32 {
    let c: Vec<&str> = cmd.split_whitespace().collect();
    let mut rc = 0;
    if sel.proxy_mode {
        for uid in pkg_uids(p, &sel.proxy).0 {
            ipt(
                &c,
                &["-t", table, "-A", chain, "-m", "owner", "--uid-owner", &uid, "-j", "MARK", "--set-xmark", &sv()],
            );
        }
        ipt(&c, &["-t", table, "-A", chain, "-m", "mark", "!", "--mark", &sv(), "-j", "RETURN"]);
        rc = ipt(&c, &["-t", table, "-A", chain, "-j", "MARK", "--set-xmark", &format!("0/{SELV}")]);
    } else {
        for uid in pkg_uids(p, &sel.bypass).0 {
            rc = ipt(&c, &["-t", table, "-A", chain, "-m", "owner", "--uid-owner", &uid, "-j", "RETURN"]);
        }
    }
    rc
}

fn sv() -> String {
    format!("{SELV}/{SELV}")
}

/// app_apply_unproxied: TARGET (e.g. REJECT, or MARK --set-xmark M/M) for the packets of the
/// apps kept out of the proxy, with the extra match arguments in `extra` (one word, split).
pub fn apply_unproxied(p: &Paths, sel: &Sel, cmd: &str, table: &str, chain: &str, extra: &str, target: &[&str]) -> i32 {
    let c: Vec<&str> = cmd.split_whitespace().collect();
    let m: Vec<&str> = extra.split_whitespace().collect();
    let mut rc = 0;
    if sel.proxy_mode {
        for uid in pkg_uids(p, &sel.proxy).0 {
            ipt(
                &c,
                &["-t", table, "-A", chain, "-m", "owner", "--uid-owner", &uid, "-j", "MARK", "--set-xmark", &sv()],
            );
        }
        let mut a: Vec<&str> = vec!["-t", table, "-A", chain];
        a.extend(&m);
        let s = sv();
        a.extend(["-m", "mark", "!", "--mark", &s, "-j"]);
        a.extend(target);
        ipt(&c, &a);
        rc = ipt(&c, &["-t", table, "-A", chain, "-j", "MARK", "--set-xmark", &format!("0/{SELV}")]);
    } else {
        for uid in pkg_uids(p, &sel.bypass).0 {
            let mut a: Vec<&str> = vec!["-t", table, "-A", chain];
            a.extend(&m);
            a.extend(["-m", "owner", "--uid-owner", &uid, "-j"]);
            a.extend(target);
            rc = ipt(&c, &a);
        }
    }
    rc
}

const USAGE: &str =
    "usage: concordd apps uids | filter CMD TABLE CHAIN | apply-unproxied CMD TABLE CHAIN MATCH TARGET...";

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
        ["filter", cmd, table, chain] => filter(p, &sel, cmd, table, chain),
        ["apply-unproxied", cmd, table, chain, extra, target @ ..] if !target.is_empty() => {
            apply_unproxied(p, &sel, cmd, table, chain, extra, target)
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
        let (u, m) = pkg_uids(&p, "com.b com.gone com.a");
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
}

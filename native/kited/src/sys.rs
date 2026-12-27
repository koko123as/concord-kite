//! Small system helpers: state file, sysctls, pid checks, /proc/net listener scan, iface choice.
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::netlink::{Link, Route, Rule, RTN_UNICAST, RT_TABLE_MAIN};
use crate::steer::Attached;

/// Everything `down` needs to undo a run, written atomically to `<run-dir>/state.json`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct State {
    pub version: String,
    pub pid: u32,
    pub started_unix: u64,
    pub proxy_ip: String,
    pub port: u16,
    pub core_mark: u32,
    pub steer_mark: u32,
    pub table: u32,
    pub rule_pref: u32,
    pub tc_prio: u16,
    pub ifaces_mode: String,
    pub tcp: bool,
    pub udp: bool,
    pub skip_dns: bool,
    pub bypass: Vec<String>,
    pub lo_ifindex: u32,
    pub lo_clsact_created: bool,
    pub rule_installed: bool,
    pub route_installed: bool,
    /// sysctl path -> original value, restored by `down`
    pub sysctl_saved: BTreeMap<String, String>,
    pub pin_dir: String,
    pub pinned: bool,
    pub attached: Vec<Attached>,
}

impl State {
    pub fn path(run_dir: &Path) -> PathBuf {
        run_dir.join("state.json")
    }

    pub fn load(run_dir: &Path) -> Option<State> {
        let s = fs::read_to_string(Self::path(run_dir)).ok()?;
        serde_json::from_str(&s).ok()
    }

    pub fn save(&self, run_dir: &Path) -> std::io::Result<()> {
        fs::create_dir_all(run_dir)?;
        let tmp = run_dir.join("state.json.tmp");
        let mut f = fs::File::create(&tmp)?;
        f.write_all(serde_json::to_string_pretty(self).unwrap().as_bytes())?;
        f.sync_all()?;
        fs::rename(tmp, Self::path(run_dir))
    }

    pub fn remove(run_dir: &Path) {
        let _ = fs::remove_file(Self::path(run_dir));
    }
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// True if `pid` is alive and its command line names kited-ebpf (guards against pid reuse).
pub fn pid_is_kited(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    match fs::read(format!("/proc/{pid}/cmdline")) {
        Ok(c) => String::from_utf8_lossy(&c).contains("kited"),
        Err(_) => false,
    }
}

pub fn read_sysctl(path: &str) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

pub fn write_sysctl(path: &str, v: &str) -> std::io::Result<()> {
    fs::write(path, v)
}

pub const SYSCTL_LO_ACCEPT_LOCAL: &str = "/proc/sys/net/ipv4/conf/lo/accept_local";
pub const SYSCTL_LO_RP_FILTER: &str = "/proc/sys/net/ipv4/conf/lo/rp_filter";
pub const SYSCTL_ALL_RP_FILTER: &str = "/proc/sys/net/ipv4/conf/all/rp_filter";
pub const SYSCTL_FWMARK_ACCEPT: &str = "/proc/sys/net/ipv4/tcp_fwmark_accept";

/// Is something listening on `port`? (TCP state 0A = LISTEN; UDP: any bound socket, state 07.)
pub fn listening(port: u16) -> (bool, bool) {
    let hex = format!(":{port:04X}");
    let scan = |files: &[&str], state: &str| {
        files.iter().any(|f| {
            fs::read_to_string(f)
                .map(|s| {
                    s.lines().skip(1).any(|l| {
                        let c: Vec<&str> = l.split_whitespace().collect();
                        c.len() > 3 && c[1].to_ascii_uppercase().ends_with(&hex) && c[3] == state
                    })
                })
                .unwrap_or(false)
        })
    };
    (scan(&["/proc/net/tcp", "/proc/net/tcp6"], "0A"), scan(&["/proc/net/udp", "/proc/net/udp6"], "07"))
}

/// How the uplinks are chosen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IfaceMode {
    /// The interface of Android's default network (or the main-table default route elsewhere).
    Auto,
    List(Vec<String>),
}

impl IfaceMode {
    pub fn parse(s: &str) -> Self {
        if s == "auto" {
            IfaceMode::Auto
        } else {
            IfaceMode::List(s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
        }
    }
    pub fn describe(&self) -> String {
        match self {
            IfaceMode::Auto => "auto".into(),
            IfaceMode::List(v) => v.join(","),
        }
    }
}

/// Interface names never used as uplinks in auto mode: loopback, VPN tunnels, IMS (VoLTE),
/// clat's v4- stacked interfaces, dummies and tethering downstreams.
pub fn auto_excluded(name: &str) -> bool {
    const P: &[&str] = &["lo", "tun", "ims", "v4-", "dummy", "ap", "swlan", "rndis", "ncm", "bt-pan", "p2p", "ifb"];
    P.iter().any(|p| name.starts_with(p))
}

/// One of netd's default-network rules: `from all fwmark 0x0/0xffff iif lo lookup <table>` with no
/// other selector. Per-app default networks (`uidrange`, Android 12+), `oif` rules and rules with
/// an address selector look the same in the fields above but only apply to some traffic.
fn is_default_network_rule(r: &Rule) -> bool {
    r.action == 1
        && r.fwmark == 0
        && r.fwmask == 0xffff
        && r.iif.as_deref() == Some("lo")
        && r.oif.is_none()
        && !r.uidrange
        && !r.addr_selector
}

fn has_default_route(routes: &[Route], table: u32) -> bool {
    routes.iter().any(|r| r.table == table && r.dst_len == 0 && r.rtype == RTN_UNICAST && r.oif.is_some())
}

/// Android's default network: netd's default-network rule (lowest priority first). Like the
/// kernel, which goes on to the next rule when a table has no matching route, the first such rule
/// whose table has an IPv4 default route wins; with none, the first rule. Returns (table, pref).
pub fn android_default_rule(rules: &[Rule], routes: &[Route]) -> Option<(u32, u32)> {
    let mut cand: Vec<&Rule> = rules.iter().filter(|r| is_default_network_rule(r)).collect();
    cand.sort_by_key(|r| r.prio);
    cand.iter().find(|r| has_default_route(routes, r.table)).or(cand.first()).map(|r| (r.table, r.prio))
}

pub fn android_default_table(rules: &[Rule], routes: &[Route]) -> Option<u32> {
    android_default_rule(rules, routes).map(|(t, _)| t)
}

pub fn pick_ifaces(mode: &IfaceMode, links: &[Link], routes: &[Route], rules: &[Rule]) -> Vec<String> {
    let name_of = |idx: u32| links.iter().find(|l| l.index == idx && l.up).map(|l| l.name.clone());
    let mut out: Vec<String> = match mode {
        IfaceMode::List(v) => v.iter().filter(|n| links.iter().any(|l| &l.name == *n && l.up)).cloned().collect(),
        IfaceMode::Auto => {
            let table = android_default_table(rules, routes).unwrap_or(RT_TABLE_MAIN);
            routes
                .iter()
                .filter(|r| r.table == table && r.dst_len == 0 && r.rtype == RTN_UNICAST)
                .filter_map(|r| r.oif.and_then(name_of))
                .filter(|n| !auto_excluded(n))
                .collect()
        }
    };
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(i: u32, n: &str) -> Link {
        Link { index: i, name: n.into(), hwtype: 1, up: true }
    }
    fn rule(prio: u32, table: u32, fwmark: u32, fwmask: u32, iif: Option<&str>) -> Rule {
        Rule { prio, table, fwmark, fwmask, iif: iif.map(String::from), action: 1, ..Default::default() }
    }
    fn dflt(table: u32, oif: u32) -> Route {
        Route { table, dst: None, dst_len: 0, rtype: RTN_UNICAST, oif: Some(oif) }
    }

    #[test]
    fn android_default_network() {
        let links = vec![link(1, "lo"), link(20, "wlan0"), link(30, "rmnet_data2"), link(31, "rmnet_data1")];
        let routes = vec![dflt(1020, 20), dflt(1030, 30), dflt(1031, 31)];
        let mut rules = vec![
            rule(31000, 1020, 0, 0xffff, Some("lo")),
            // explicit network rule for mobile and an IMS-like rule: must be ignored
            rule(16000, 1030, 0x10066, 0x1ffff, Some("lo")),
            rule(17000, 1031, 0x10067, 0x1ffff, None),
        ];
        let m = IfaceMode::Auto;
        assert_eq!(pick_ifaces(&m, &links, &routes, &rules), vec!["wlan0"]);
        // Wi-Fi off: netd points the default rule at the mobile table
        rules[0].table = 1030;
        assert_eq!(pick_ifaces(&m, &links, &routes, &rules), vec!["rmnet_data2"]);
    }

    #[test]
    fn default_network_ignores_per_app_rules_and_tables_without_default() {
        let links = vec![link(1, "lo"), link(20, "wlan0"), link(30, "rmnet_data3")];
        let routes = vec![dflt(1020, 20), dflt(1030, 30)];
        let mut per_app = rule(29000, 1030, 0, 0xffff, Some("lo"));
        per_app.uidrange = true; // Android 12+ per-app default network: only some uids
        let mut oif = rule(11000, 1030, 0, 0xffff, Some("lo"));
        oif.oif = Some("rmnet_data3".into());
        let mut rules = vec![per_app, oif, rule(31000, 1020, 0, 0xffff, Some("lo"))];
        let m = IfaceMode::Auto;
        assert_eq!(pick_ifaces(&m, &links, &routes, &rules), vec!["wlan0"]);
        assert_eq!(android_default_rule(&rules, &routes), Some((1020, 31000)));
        // a default-network rule whose table has no IPv4 default yet: the kernel falls through
        rules.push(rule(30500, 1040, 0, 0xffff, Some("lo")));
        assert_eq!(pick_ifaces(&m, &links, &routes, &rules), vec!["wlan0"]);
        // nothing has a default route: the first rule is still reported
        assert_eq!(android_default_rule(&rules, &[]), Some((1040, 30500)));
    }

    #[test]
    fn plain_linux_main_table_and_exclusions() {
        let links = vec![link(2, "eth0"), link(5, "tun0")];
        let routes = vec![dflt(254, 2), dflt(254, 5), dflt(100, 2)];
        assert_eq!(pick_ifaces(&IfaceMode::Auto, &links, &routes, &[]), vec!["eth0"]);
    }

    #[test]
    fn explicit_list_keeps_present_up_ifaces() {
        let mut links = vec![link(20, "wlan0"), link(30, "rmnet_data0")];
        links[1].up = false;
        let m = IfaceMode::parse("wlan0, rmnet_data0,ccmni0");
        assert_eq!(pick_ifaces(&m, &links, &[], &[]), vec!["wlan0"]);
        assert_eq!(IfaceMode::parse("auto"), IfaceMode::Auto);
    }

    #[test]
    fn state_roundtrip() {
        let dir = std::env::temp_dir().join(format!("kited-test-{}", std::process::id()));
        let mut s = State { pid: 42, table: 2026, ..Default::default() };
        s.sysctl_saved.insert(SYSCTL_LO_ACCEPT_LOCAL.into(), "0".into());
        s.save(&dir).unwrap();
        let l = State::load(&dir).unwrap();
        assert_eq!(l.pid, 42);
        assert_eq!(l.sysctl_saved.get(SYSCTL_LO_ACCEPT_LOCAL).unwrap(), "0");
        State::remove(&dir);
        assert!(State::load(&dir).is_none());
        let _ = fs::remove_dir(&dir);
    }
}

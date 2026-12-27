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

/// Android's default network: the rule `from all fwmark 0x0/0xffff iif lo lookup <table>`
/// that netd's RouteController installs for it (lowest priority wins).
pub fn android_default_table(rules: &[Rule]) -> Option<u32> {
    rules
        .iter()
        .filter(|r| r.action == 1 && r.fwmark == 0 && r.fwmask == 0xffff && r.iif.as_deref() == Some("lo"))
        .min_by_key(|r| r.prio)
        .map(|r| r.table)
}

pub fn pick_ifaces(mode: &IfaceMode, links: &[Link], routes: &[Route], rules: &[Rule]) -> Vec<String> {
    let name_of = |idx: u32| links.iter().find(|l| l.index == idx && l.up).map(|l| l.name.clone());
    let mut out: Vec<String> = match mode {
        IfaceMode::List(v) => v.iter().filter(|n| links.iter().any(|l| &l.name == *n && l.up)).cloned().collect(),
        IfaceMode::Auto => {
            let table = android_default_table(rules).unwrap_or(RT_TABLE_MAIN);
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
    fn dflt(table: u32, oif: u32) -> Route {
        Route { table, dst: None, dst_len: 0, rtype: RTN_UNICAST, oif: Some(oif) }
    }

    #[test]
    fn android_default_network() {
        let links = vec![link(1, "lo"), link(20, "wlan0"), link(30, "rmnet_data2"), link(31, "rmnet_data1")];
        let routes = vec![dflt(1020, 20), dflt(1030, 30), dflt(1031, 31)];
        let mut rules = vec![
            Rule { prio: 31000, table: 1020, fwmark: 0, fwmask: 0xffff, iif: Some("lo".into()), action: 1 },
            // explicit network rule for mobile and an IMS-like rule: must be ignored
            Rule { prio: 16000, table: 1030, fwmark: 0x10066, fwmask: 0x1ffff, iif: Some("lo".into()), action: 1 },
            Rule { prio: 17000, table: 1031, fwmark: 0x10067, fwmask: 0x1ffff, iif: None, action: 1 },
        ];
        let m = IfaceMode::Auto;
        assert_eq!(pick_ifaces(&m, &links, &routes, &rules), vec!["wlan0"]);
        // Wi-Fi off: netd points the default rule at the mobile table
        rules[0].table = 1030;
        assert_eq!(pick_ifaces(&m, &links, &routes, &rules), vec!["rmnet_data2"]);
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

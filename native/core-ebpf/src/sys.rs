//! Small system helpers: state file, sysctls, pid checks, /proc/net listener scan, iface choice.
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::netlink::{Link, Route, Rule, RTN_UNICAST, RT_TABLE_MAIN};
use crate::steer::Attached;

/// An uplink kited wants to steer but has no filter on (shown by `status` as STALE).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Missing {
    pub ifname: String,
    /// unix time of the first failed attach in this episode
    pub since_unix: u64,
    pub error: String,
    /// another filter holds our tc priority there (another transparent proxy): not self-healed
    pub conflict: bool,
}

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
    /// wanted uplinks without a filter right now (attach failed; retried with backoff)
    #[serde(default)]
    pub missing: Vec<Missing>,
    /// false while the lo ingress program is missing (re-attach retried every resync)
    #[serde(default = "yes")]
    pub lo_attached: bool,
    /// Android's default network as kited last saw it (informational: every uplink is steered)
    #[serde(default)]
    pub default_network: String,
    /// Rules added besides the IPv4 `iif lo` one (IPv6, and the iif-less downstream rules), so
    /// `down` removes exactly these.
    #[serde(default)]
    pub extra_rules: Vec<SavedRule>,
    /// `local ::/0 dev lo table <table>` was added (IPv6 feature).
    #[serde(default)]
    pub route6_installed: bool,
    /// Downstream (hotspot / USB tethering) interfaces with kited's ingress filter.
    #[serde(default)]
    pub shared: Vec<Attached>,
    /// Wanted downstream interfaces without a filter (attach failed; retried).
    #[serde(default)]
    pub shared_missing: Vec<Missing>,
    /// Optional features: name -> "off" | "active" | "inactive: why" | "failed: why".
    #[serde(default)]
    pub features: BTreeMap<String, String>,
    /// Downstream interface patterns (HOTSPOT_IFACES) when the hotspot feature is wanted.
    #[serde(default)]
    pub shared_patterns: Vec<String>,
    /// Number of uids in the per-app map (excluding the fixed IPv6 system uids).
    #[serde(default)]
    pub uid_count: usize,
    /// Number of uids excluded from the CN direct networks (`direct-cn-exclude-uid-file`).
    #[serde(default)]
    pub cn_exclude_count: usize,
    /// IPV6_FAKE: the dummy link, its address and the default routes kited added (removed by
    /// `down` / the next run's crash cleanup).
    #[serde(default)]
    pub fake6: Option<Fake6Saved>,
}

/// What kited added for fake IPv6 (see `fake6.rs`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Fake6Saved {
    pub ifname: String,
    /// ifindex when kited last saw the link (0 = not known)
    pub ifindex: u32,
    pub addr: String,
    /// kited created the link (it is deleted on cleanup; otherwise only routes and address go)
    pub link_created: bool,
    /// tables holding kited's `default dev <ifname> src <addr> metric <metric>` route
    pub tables: Vec<u32>,
    pub metric: u32,
    /// the same tables as "TABLE (iface,...)" for status / the panel (r8-fix31; absent before)
    #[serde(default)]
    pub nets: Vec<String>,
}

/// A fwmark rule kited added (see `netlink::RuleSpec`).
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SavedRule {
    pub family: u8,
    pub pref: u32,
    pub mark: u32,
    pub table: u32,
    pub iif_lo: bool,
}

impl SavedRule {
    pub fn spec(&self) -> crate::netlink::RuleSpec {
        crate::netlink::RuleSpec {
            family: self.family,
            pref: self.pref,
            mark: self.mark,
            table: self.table,
            iif_lo: self.iif_lo,
        }
    }
    pub fn from_spec(r: &crate::netlink::RuleSpec) -> Self {
        SavedRule { family: r.family, pref: r.pref, mark: r.mark, table: r.table, iif_lo: r.iif_lo }
    }
}

fn yes() -> bool {
    true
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

/// Something listening on TCP / UDP `port` over IPv6 ([::] or ::1), from /proc/net/tcp6 / udp6.
pub fn listening6(port: u16) -> (bool, bool) {
    let hex = format!(":{port:04X}");
    let scan = |f: &str, state: &str| {
        fs::read_to_string(f)
            .map(|s| {
                s.lines().skip(1).any(|l| {
                    let c: Vec<&str> = l.split_whitespace().collect();
                    c.len() > 3 && c[1].to_ascii_uppercase().ends_with(&hex) && c[3] == state
                })
            })
            .unwrap_or(false)
    };
    (scan("/proc/net/tcp6", "0A"), scan("/proc/net/udp6", "07"))
}

/// Linux 6.6.0 - 6.6.46: LPM trie map operations may trap on kernels built with UBSAN bounds
/// checks / FORTIFY (the 0-length `data[0]` key array; fixed by the flexible-array change that
/// reached 6.6.47). kited keeps its IPv4 bypass LPM (in use since its first release) but adds no
/// new LPM map, and `probe` warns on these kernels. (inferred risk, see sing-ebpf platforms.md)
pub fn lpm_risk(release: &str) -> bool {
    let mut it = release.split(|c: char| !c.is_ascii_digit());
    let (Some(a), Some(b), Some(c)) = (it.next(), it.next(), it.next()) else { return false };
    let (Ok(a), Ok(b), Ok(c)) = (a.parse::<u32>(), b.parse::<u32>(), c.parse::<u32>()) else { return false };
    a == 6 && b == 6 && c <= 46
}

/// Per-app uid list file written by `concordd ebpf`: one uid per line (`#` comments and blanks ignored).
pub fn parse_uids(text: &str) -> Vec<u32> {
    let mut v: Vec<u32> = text
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .filter_map(|l| l.parse().ok())
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// Does `name` match one of the HOTSPOT_IFACES patterns (iptables style: `wlan2` exact, `ap+`
/// prefix)?
pub fn iface_matches(patterns: &[String], name: &str) -> bool {
    patterns.iter().any(|p| match p.strip_suffix('+') {
        Some(pre) => name.starts_with(pre),
        None => name == p,
    })
}

/// Downstream (hotspot / USB tethering) interfaces to take at ingress: up, Ethernet or raw-IP,
/// matching a HOTSPOT_IFACES pattern, and not Android's default network (an interface that is
/// the default network, e.g. a second Wi-Fi used as a station, is an uplink, never a downstream).
pub fn pick_downstream(patterns: &[String], links: &[Link], default_ifaces: &[String]) -> Vec<String> {
    let mut out: Vec<String> = links
        .iter()
        .filter(|l| l.up && uplink_hwtype(l.hwtype) && l.name != "lo" && iface_matches(patterns, &l.name))
        .filter(|l| !default_ifaces.contains(&l.name))
        .map(|l| l.name.clone())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// How the uplinks are chosen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IfaceMode {
    /// Every interface that is up and can carry IP traffic out (Ethernet, raw-IP, PPP, or no
    /// link layer as clat's v4-*), minus loopback/VPN/IMS/tethering downstreams/modem base
    /// devices, whether it is Android's default network or not (Wi-Fi and mobile both up, per-app
    /// default networks, apps bound to a network, vendor dual-channel rules, the lingering old
    /// network after a switch) and before its routes exist. Like the iptables data plane, which
    /// marks in OUTPUT whatever interface a packet leaves on.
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
/// dummies (kited's own fake IPv6 link concord6 included: it is attached explicitly, only while
/// it is kited's), tethering downstreams and the Qualcomm modem base devices (they carry the
/// rmnet_data* traffic MAP-encapsulated, never plain IP). clat's `v4-*` interface (464XLAT on IPv6-only mobile
/// networks) IS an uplink: there the IPv4 default route points at it.
pub fn auto_excluded(name: &str) -> bool {
    const P: &[&str] =
        &["lo", "tun", "ims", "dummy", "ap", "swlan", "rndis", "ncm", "bt-pan", "p2p", "ifb", "rmnet_ipa", "rmnet_mhi"];
    name == crate::fake6::FAKE6_IFNAME || P.iter().any(|p| name.starts_with(p))
}

/// Link types an uplink program can handle: ARPHRD_ETHER (14-byte MAC header) and the ones whose
/// packets start at the IP header: ARPHRD_RAWIP (rmnet), ARPHRD_PPP, ARPHRD_NONE (tun-like: clat's
/// v4-*, MediaTek ccmni). Tunnels with their own encapsulation (sit, ip6tnl, gre...) are skipped.
pub fn uplink_hwtype(t: u16) -> bool {
    matches!(t, 1 | 519 | 512 | 65534)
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

/// Interfaces of the default network (the main table off Android). Informational only: shown by
/// `status` and used to tell the core that the network changed; steering covers every uplink.
pub fn default_ifaces(links: &[Link], routes: &[Route], rules: &[Rule]) -> Vec<String> {
    let table = android_default_table(rules, routes).unwrap_or(RT_TABLE_MAIN);
    let mut out: Vec<String> = routes
        .iter()
        .filter(|r| r.table == table && r.dst_len == 0 && r.rtype == RTN_UNICAST)
        .filter_map(|r| r.oif.and_then(|i| links.iter().find(|l| l.index == i && l.up)).map(|l| l.name.clone()))
        .filter(|n| !auto_excluded(n))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// One line naming the default network and its IPv4 addresses. A change of this line (Wi-Fi AP
/// switch on the same wlan0 included: the address changes) is a network change for the core.
pub fn default_network_signature(
    links: &[Link],
    routes: &[Route],
    rules: &[Rule],
    addrs: &[(u32, std::net::Ipv4Addr)],
) -> String {
    let ifs = default_ifaces(links, routes, rules);
    if ifs.is_empty() {
        return String::new();
    }
    let table = android_default_table(rules, routes).unwrap_or(RT_TABLE_MAIN);
    let mut parts = Vec::new();
    for n in &ifs {
        let idx = links.iter().find(|l| &l.name == n).map(|l| l.index).unwrap_or(0);
        let mut a: Vec<String> = addrs.iter().filter(|(i, _)| *i == idx).map(|(_, a)| a.to_string()).collect();
        a.sort();
        parts.push(format!("{n}#{idx}[{}]", a.join(",")));
    }
    format!("table {table}: {}", parts.join(" "))
}

/// `pick_ifaces` minus the downstream interfaces taken at ingress (auto mode only).
pub fn pick_uplinks(
    mode: &IfaceMode,
    links: &[Link],
    routes: &[Route],
    rules: &[Rule],
    downstream: &[String],
) -> Vec<String> {
    let mut v = pick_ifaces(mode, links, routes, rules);
    if matches!(mode, IfaceMode::Auto) {
        v.retain(|n| !downstream.contains(n));
    }
    v
}

pub fn pick_ifaces(mode: &IfaceMode, links: &[Link], _routes: &[Route], _rules: &[Rule]) -> Vec<String> {
    let mut out: Vec<String> = match mode {
        IfaceMode::List(v) => v.iter().filter(|n| links.iter().any(|l| &l.name == *n && l.up)).cloned().collect(),
        // Every up candidate, not just the default network's interface and not only once it has
        // a default route: whichever network a packet leaves on, its egress already has our
        // filter (the approach of attaching per network and following the default network had a
        // window after every switch and missed non-default networks entirely).
        IfaceMode::Auto => links
            .iter()
            .filter(|l| l.up && uplink_hwtype(l.hwtype) && !auto_excluded(&l.name))
            .map(|l| l.name.clone())
            .collect(),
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
        Route { table, dst_len: 0, rtype: RTN_UNICAST, oif: Some(oif), ..Default::default() }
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
        assert_eq!(default_ifaces(&links, &routes, &rules), vec!["wlan0"]);
        // every up uplink is steered, not only the default network's
        let m = IfaceMode::Auto;
        assert_eq!(pick_ifaces(&m, &links, &routes, &rules), vec!["rmnet_data1", "rmnet_data2", "wlan0"]);
        // Wi-Fi off: netd points the default rule at the mobile table
        rules[0].table = 1030;
        assert_eq!(default_ifaces(&links, &routes, &rules), vec!["rmnet_data2"]);
    }

    #[test]
    fn wifi_and_mobile_both_steered_down_and_odd_ifaces_skipped() {
        let mut links = vec![link(1, "lo"), link(20, "wlan0"), link(30, "rmnet_data3"), link(40, "rmnet_data4")];
        links[2].hwtype = 519;
        links[3].hwtype = 519;
        let mut sit = link(50, "sit0");
        sit.hwtype = 776;
        let mut ipa = link(60, "rmnet_ipa0");
        ipa.hwtype = 519;
        links.extend([sit, ipa, link(70, "dummy0"), link(80, "tun0")]);
        // only wlan0 has a route yet: rmnet_data4 (up, no route) is attached too, ahead of its routes
        let routes = vec![dflt(1020, 20)];
        let rules = vec![rule(31000, 1020, 0, 0xffff, Some("lo"))];
        let m = IfaceMode::Auto;
        assert_eq!(pick_ifaces(&m, &links, &routes, &rules), vec!["rmnet_data3", "rmnet_data4", "wlan0"]);
        links[2].up = false;
        assert_eq!(pick_ifaces(&m, &links, &routes, &rules), vec!["rmnet_data4", "wlan0"]);
        assert_eq!(default_ifaces(&links, &routes, &rules), vec!["wlan0"]);
    }

    #[test]
    fn clat_v4_interface_is_a_rawip_uplink() {
        // IPv6-only mobile network with 464XLAT: the IPv4 default route points at v4-rmnet_data0
        // (a tun device, ARPHRD_NONE), the IPv6 one at rmnet_data0
        let mut v4 = link(31, "v4-rmnet_data0");
        v4.hwtype = 65534;
        let mut rm = link(30, "rmnet_data0");
        rm.hwtype = 519;
        let links = vec![link(1, "lo"), rm, v4];
        let routes = vec![dflt(1030, 31)];
        let rules = vec![rule(31000, 1030, 0, 0xffff, Some("lo"))];
        assert_eq!(pick_ifaces(&IfaceMode::Auto, &links, &routes, &rules), vec!["rmnet_data0", "v4-rmnet_data0"]);
        assert_eq!(default_ifaces(&links, &routes, &rules), vec!["v4-rmnet_data0"]);
        assert_eq!(crate::steer::Kind::from_hwtype(65534), crate::steer::Kind::Rawip);
        assert!(!auto_excluded("v4-rmnet_data0"));
        for n in ["lo", "tun0", "ims0", "dummy0", "ap0", "swlan0", "rndis0", "ncm0", "bt-pan", "p2p0", "concord6"] {
            assert!(auto_excluded(n), "{n}");
        }
    }

    #[test]
    fn default_network_signature_follows_address_changes() {
        let links = vec![link(1, "lo"), link(26, "wlan0"), link(30, "rmnet_data3")];
        let routes = vec![dflt(1026, 26), dflt(1030, 30)];
        let rules = vec![rule(31000, 1026, 0, 0xffff, Some("lo"))];
        let a1 = vec![(26, "10.90.233.43".parse().unwrap()), (30, "10.1.2.3".parse().unwrap())];
        let a2 = vec![(26, "192.168.1.5".parse().unwrap()), (30, "10.1.2.3".parse().unwrap())];
        let s1 = default_network_signature(&links, &routes, &rules, &a1);
        let s2 = default_network_signature(&links, &routes, &rules, &a2);
        assert_eq!(s1, "table 1026: wlan0#26[10.90.233.43]");
        // same wlan0 (same ifindex, same table), another AP: still a network change
        assert_ne!(s1, s2);
        assert_eq!(default_network_signature(&links, &[], &rules, &a1), "");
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
        assert_eq!(default_ifaces(&links, &routes, &rules), vec!["wlan0"]);
        assert_eq!(android_default_rule(&rules, &routes), Some((1020, 31000)));
        // a default-network rule whose table has no IPv4 default yet: the kernel falls through
        rules.push(rule(30500, 1040, 0, 0xffff, Some("lo")));
        assert_eq!(default_ifaces(&links, &routes, &rules), vec!["wlan0"]);
        // nothing has a default route: the first rule is still reported
        assert_eq!(android_default_rule(&rules, &[]), Some((1040, 30500)));
    }

    #[test]
    fn plain_linux_main_table_and_exclusions() {
        let links = vec![link(2, "eth0"), link(5, "tun0")];
        let routes = vec![dflt(254, 2), dflt(254, 5), dflt(100, 2)];
        assert_eq!(pick_ifaces(&IfaceMode::Auto, &links, &routes, &[]), vec!["eth0"]);
        assert_eq!(default_ifaces(&links, &routes, &[]), vec!["eth0"]);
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
    fn downstream_patterns() {
        let pats: Vec<String> = "ap+ swlan+ rndis+ ncm+ bt-pan wlan2".split(' ').map(String::from).collect();
        let mut links = vec![link(1, "lo"), link(20, "wlan0"), link(21, "wlan2"), link(22, "ap0"), link(23, "rndis0")];
        links.push(link(24, "bt-pan"));
        links.push(link(25, "bt-pan2"));
        links[4].up = false;
        let d = pick_downstream(&pats, &links, &["wlan0".to_string()]);
        assert_eq!(d, vec!["ap0", "bt-pan", "wlan2"]);
        // the default network is never a downstream
        assert_eq!(pick_downstream(&pats, &links, &["wlan2".to_string()]), vec!["ap0", "bt-pan"]);
        // wlan2 (not auto-excluded) leaves the uplinks while it is a downstream
        let up = pick_uplinks(&IfaceMode::Auto, &links, &[], &[], &d);
        // (bt-pan2: auto-excluded prefix, never an uplink)
        assert_eq!(up, vec!["wlan0"]);
        // a fixed list is taken as given
        let fixed = IfaceMode::parse("wlan0,wlan2");
        assert_eq!(pick_uplinks(&fixed, &links, &[], &[], &d), vec!["wlan0", "wlan2"]);
        assert!(iface_matches(&pats, "swlan0") && !iface_matches(&pats, "wlan1"));
    }

    #[test]
    fn uid_file_and_lpm_kernels() {
        assert_eq!(parse_uids("10123\n# c\n\n 10050 \n10123\n110123\nx\n"), vec![10050, 10123, 110123]);
        assert!(lpm_risk("6.6.30-android15-8-g1234"));
        assert!(lpm_risk("6.6.46"));
        assert!(!lpm_risk("6.6.47-android15"));
        assert!(!lpm_risk("6.1.99"));
        assert!(!lpm_risk("5.10.209-android12-9"));
        assert!(!lpm_risk("6.12.1"));
    }

    #[test]
    fn state_roundtrip() {
        let dir = std::env::temp_dir().join(format!("kited-test-{}", std::process::id()));
        let mut s = State { pid: 42, table: 2026, ..Default::default() };
        s.sysctl_saved.insert(SYSCTL_LO_ACCEPT_LOCAL.into(), "0".into());
        s.fake6 = Some(Fake6Saved {
            ifname: "concord6".into(),
            ifindex: 77,
            addr: "2001:db8:c0c0::1".into(),
            link_created: true,
            tables: vec![1020, 1030],
            metric: 4096,
            nets: vec!["1020 (wlan0)".into()],
        });
        s.save(&dir).unwrap();
        let l = State::load(&dir).unwrap();
        assert_eq!(l.pid, 42);
        assert_eq!(l.sysctl_saved.get(SYSCTL_LO_ACCEPT_LOCAL).unwrap(), "0");
        assert_eq!(l.fake6, s.fake6);
        // a state file written by r8-fix28 (no fake6 key) still loads
        fs::write(State::path(&dir), r#"{"version":"0.1.0","pid":7,"started_unix":0,"proxy_ip":"127.0.0.1","port":7893,"core_mark":0,"steer_mark":0,"table":2026,"rule_pref":7990,"tc_prio":1,"ifaces_mode":"auto","tcp":true,"udp":true,"skip_dns":true,"bypass":[],"lo_ifindex":1,"lo_clsact_created":false,"rule_installed":true,"route_installed":true,"sysctl_saved":{},"pin_dir":"","pinned":false,"attached":[]}"#).unwrap();
        let old = State::load(&dir).unwrap();
        assert_eq!(old.pid, 7);
        assert!(old.fake6.is_none());
        State::remove(&dir);
        assert!(State::load(&dir).is_none());
        let _ = fs::remove_dir(&dir);
    }
}

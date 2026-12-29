//! The `ebpf:` section of the core's YAML profile, deserialised with serde.
//!
//! Every field has the default of the matching `kited up` flag (kited 0.1.0, r9), so an empty
//! section behaves like `kited up` without options and the module's settings map 1:1 onto it
//! (see docs/ebpf-config.md for the table of settings.ini keys and kited flags).
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use serde::{de, Deserialize, Deserializer, Serialize};

use crate::cidr::{Cidr4, Cidr6};

/// Which uplinks get the egress program.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Ifaces {
    /// every interface that is up and can carry IP, minus the built-in exclusions (loopback,
    /// tun*, ims*, dummy*, ifb*, p2p*, tethering downstreams, rmnet_ipa*/rmnet_mhi*) and
    /// `exclude-ifaces` (kited `--ifaces auto`)
    Auto,
    /// exactly these interfaces (kited `--ifaces wlan0,rmnet_data0`); `exclude-ifaces` still applies
    List(Vec<String>),
}

impl Default for Ifaces {
    fn default() -> Self {
        Ifaces::Auto
    }
}

impl<'de> Deserialize<'de> for Ifaces {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            One(String),
            Many(Vec<String>),
        }
        let words = |v: Vec<String>| -> Vec<String> {
            v.iter()
                .flat_map(|s| s.split(|c: char| c == ',' || c.is_whitespace()))
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        };
        let v = match Raw::deserialize(d)? {
            Raw::One(s) if s.trim().is_empty() || s.trim() == "auto" => return Ok(Ifaces::Auto),
            Raw::One(s) => words(vec![s]),
            Raw::Many(v) => words(v),
        };
        if v.is_empty() || v == ["auto"] {
            Ok(Ifaces::Auto)
        } else {
            Ok(Ifaces::List(v))
        }
    }
}

/// Per-app selection (kited `--uid-mode`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UidMode {
    /// every app is steered
    #[default]
    Off,
    /// the listed uids are never steered
    Bypass,
    /// only the listed uids are steered
    Proxy,
}

/// Which plane takes the phone's own traffic (`local-plane`, settings.ini EBPF_LOCAL_PLANE).
/// Hotspot / USB tethering clients always go through the tc downstream programs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LocalPlane {
    /// per-packet decision at uplink tc egress (the default, kited's data plane)
    #[default]
    Tc,
    /// experimental: cgroup v2 sock_addr hooks decide at connect() / sendmsg() (uid, direct
    /// tables, DNS, marks: the tc plane's rules), the uplink programs only steer the sockets they
    /// chose. Needs Linux 5.7+ and cgroup v2; a missing capability fails the start (no fallback)
    Cgroup,
}

/// The `ebpf:` section. Unknown keys are refused so a typo does not silently fall back to a
/// default.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", default, deny_unknown_fields)]
pub struct Config {
    /// load and attach at all (the core starts the data plane only when true)
    pub enable: bool,
    /// tproxy listener port; `None` = the core's own `tproxy-port` (see `Config::port_or`),
    /// 7893 when that is unset too (kited `--port`)
    pub port: Option<u16>,
    /// IPv4 listener address the lo program assigns to (kited `--proxy-ip`)
    pub proxy_ip: Ipv4Addr,
    /// the core's routing-mark bit(s): packets (or sockets) carrying them are never steered
    /// (kited `--mark`, settings.ini ROUTING_MARK)
    #[serde(deserialize_with = "de_u32")]
    pub mark: u32,
    /// fwmark bit set on steered packets (kited `--steer-mark`, EBPF_STEER_MARK)
    #[serde(deserialize_with = "de_u32")]
    pub steer_mark: u32,
    /// routing table holding `local 0.0.0.0/0 dev lo` (kited `--table`, EBPF_ROUTE_TABLE)
    #[serde(deserialize_with = "de_u32")]
    pub table: u32,
    /// priority of `ip rule fwmark <steer-mark> iif lo lookup <table>` (kited `--rule-pref`, EBPF_RULE_PREF)
    #[serde(deserialize_with = "de_u32")]
    pub rule_pref: u32,
    /// tc filter priority on every hook; refused when another filter uses it (kited `--tc-prio`, EBPF_TC_PRIO)
    pub tc_prio: u16,
    /// uplinks (kited `--ifaces`)
    pub ifaces: Ifaces,
    /// interfaces never attached, as patterns (`name`, or `prefix+`); new, default empty = kited's behaviour
    #[serde(deserialize_with = "de_words")]
    pub exclude_ifaces: Vec<String>,
    /// extra IPv4 destinations left alone (kited `--bypass-cidr`, a list or a comma/space separated string)
    #[serde(deserialize_with = "de_words")]
    pub bypass_cidr: Vec<String>,
    /// CN networks go direct in the data plane: the IPv4 networks of `direct-v4-file` join the
    /// IPv4 direct table (with `bypass-cidr`, the reserved ranges and the DNS upstreams), the IPv6
    /// networks of `direct-v6-file` the IPv6 one. A file that is not set, missing, unreadable or
    /// invalid, or lists too many networks, leaves the CN networks out of both tables (a warning;
    /// the data plane still starts). Taken in place on reload, as are the files' contents.
    pub direct_cn: bool,
    /// one IPv4 network per line, `#` comments and blank lines ignored; a relative path is taken
    /// from the module directory (the parent of the core's working directory `run/`), so
    /// concordd writes `run/kited/cn4.txt`
    pub direct_v4_file: Option<PathBuf>,
    /// the same for IPv6 (`run/kited/cn6.txt`)
    pub direct_v6_file: Option<PathBuf>,
    /// uids excluded from the CN direct networks, one per line (`#` comments): for them a CN
    /// destination is steered like any other, so the core's process rules see the app (concordd
    /// writes `run/kited/cn_exclude_uids.txt`, the apps of process rules before GEOIP,CN,DIRECT).
    /// Relative paths as for `direct-v4-file`. Not set, missing or unreadable: nobody is excluded
    /// (a warning). Re-read when it changes, taken in place on reload.
    pub direct_cn_exclude_uid_file: Option<PathBuf>,
    /// the core's modes (`rule` / `global` / `direct`, as `GET /configs` reports `mode`) in which
    /// `direct-cn` applies; empty (default) = every mode. The core takes the section for the mode
    /// it runs in (`Config::for_core_mode`): in a mode not listed `direct-cn` is off, so a profile
    /// whose rules send CN direct stops doing so in the data plane when the controller switches
    /// the core to `global` (`PATCH /configs`). concordd's strict CN mode writes `rule, direct`.
    #[serde(deserialize_with = "de_words")]
    pub direct_cn_modes: Vec<String>,
    /// add the reserved ranges and default DNS upstreams of settings.def (kited without `--no-default-bypass`);
    /// concordd passes its own RESERVED4 + DNS_UPSTREAMS in `bypass-cidr` with this false
    pub default_bypass: bool,
    /// steer port 53 too (kited `--steer-dns`)
    pub steer_dns: bool,
    /// steer TCP (kited without `--no-tcp`)
    pub tcp: bool,
    /// steer UDP (kited without `--no-udp`)
    pub udp: bool,
    /// start even when nothing listens on the port yet (kited `--allow-no-listener`)
    pub allow_no_listener: bool,
    /// seconds a wanted uplink (or lo) may stay without its filter after the in-process rebuild
    /// before the crate starts the whole data plane again; 0 = keep retrying (kited `--stale-exit`,
    /// which exited with status 9 instead)
    pub stale_exit: u64,
    /// per-app selection (kited `--uid-mode`)
    pub uid_mode: UidMode,
    /// uids for `uid-mode` (every Android user: user*100000+appId)
    pub uids: Vec<u32>,
    /// file with one uid per line, re-read when it changes (kited `--uid-file`); merged with `uids`
    pub uid_file: Option<PathBuf>,
    /// IPv6 too (kited `--v6`, IPV6_TPROXY)
    pub v6: bool,
    /// fake IPv6 source on the dummy link concord6 (kited `--fake6`, IPV6_FAKE + FAKE6); needs `v6`
    pub fake6: Option<Ipv6Addr>,
    /// hotspot / USB tethering downstream patterns (kited `--shared-ifaces`, PROXY_HOTSPOT + HOTSPOT_IFACES)
    #[serde(deserialize_with = "de_words")]
    pub shared_ifaces: Vec<String>,
    /// state directory: state.json, verifier logs (kited `--run-dir`)
    pub run_dir: Option<PathBuf>,
    /// bpffs directory for the pinned stats/config maps (kited `--pin-dir`)
    pub pin_dir: PathBuf,
    /// append the crate's log lines here (kited's stderr, kited.log); `None` = the `log` crate only
    pub log_file: Option<PathBuf>,
    /// append one JSON event per line here (kited `up --json` stdout, kited.events)
    pub events_file: Option<PathBuf>,
    /// the phone's own traffic: `tc` (default) or `cgroup` (experimental, see `LocalPlane`)
    pub local_plane: LocalPlane,
    /// cgroup v2 directory the cgroup plane's hooks are attached to (absolute; only with
    /// `local-plane: cgroup`); `None` = the cgroup2 mount (every process)
    pub cgroup_path: Option<PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            enable: false,
            port: None,
            proxy_ip: Ipv4Addr::LOCALHOST,
            mark: 0x200_0000,
            steer_mark: 0x1000_0000,
            table: 2026,
            rule_pref: 7990,
            tc_prio: 1,
            ifaces: Ifaces::Auto,
            exclude_ifaces: Vec::new(),
            bypass_cidr: Vec::new(),
            direct_cn: false,
            direct_v4_file: None,
            direct_v6_file: None,
            direct_cn_exclude_uid_file: None,
            direct_cn_modes: Vec::new(),
            default_bypass: true,
            steer_dns: false,
            tcp: true,
            udp: true,
            allow_no_listener: false,
            stale_exit: 0,
            uid_mode: UidMode::Off,
            uids: Vec::new(),
            uid_file: None,
            v6: false,
            fake6: None,
            shared_ifaces: Vec::new(),
            run_dir: None,
            pin_dir: "/sys/fs/bpf/kited".into(),
            log_file: None,
            events_file: None,
            local_plane: LocalPlane::Tc,
            cgroup_path: None,
        }
    }
}

/// The default tproxy port (kited `--port`, settings.ini TPROXY_PORT).
pub const DEFAULT_PORT: u16 = 7893;

/// The core's modes, as its controller names them (`direct-cn-modes`).
pub const CORE_MODES: [&str; 3] = ["rule", "global", "direct"];

impl Config {
    /// The port the programs steer to: the section's own `port`, else the core's `tproxy-port`,
    /// else 7893.
    pub fn port_or(&self, core_tproxy_port: Option<u16>) -> u16 {
        self.port.or(core_tproxy_port).unwrap_or(DEFAULT_PORT)
    }

    /// The section as it applies while the core runs in `mode` (`rule` / `global` / `direct`;
    /// `None` = not known yet, the section as written): `direct-cn` off when `direct-cn-modes`
    /// is set and does not list the mode. Everything else, the list files included, is kept, so
    /// going back to a listed mode turns the CN networks on again (a reload takes both in place).
    pub fn for_core_mode(&self, mode: Option<&str>) -> Config {
        let mut c = self.clone();
        if let Some(mode) = mode {
            if c.direct_cn && !c.direct_cn_applies_in(mode) {
                c.direct_cn = false;
            }
        }
        c
    }

    /// Does `direct-cn` apply while the core runs in `mode`?
    pub fn direct_cn_applies_in(&self, mode: &str) -> bool {
        self.direct_cn_modes.is_empty()
            || self.direct_cn_modes.iter().any(|m| m.trim().eq_ignore_ascii_case(mode.trim()))
    }

    /// The state directory (kited's default: /data/adb/kited on Android, /run/kited elsewhere).
    pub fn run_dir(&self) -> PathBuf {
        self.run_dir.clone().unwrap_or_else(|| {
            if std::path::Path::new("/data/adb").is_dir() { "/data/adb/kited" } else { "/run/kited" }.into()
        })
    }

    /// The checks kited's argument parser made, plus the CIDR / pattern syntax.
    pub fn validate(&self) -> Result<(), String> {
        if self.steer_mark == 0 || self.steer_mark & self.mark != 0 {
            return Err("ebpf.steer-mark must be non-zero and not overlap ebpf.mark".into());
        }
        if self.tc_prio == 0 {
            return Err("ebpf.tc-prio must be >= 1".into());
        }
        if self.port == Some(0) {
            return Err("ebpf.port must be 1..65535".into());
        }
        if self.uid_mode != UidMode::Off && self.uids.is_empty() && self.uid_file.is_none() {
            return Err("ebpf.uid-mode needs ebpf.uids or ebpf.uid-file".into());
        }
        if let Some(a) = &self.fake6 {
            crate::fake6::fake_addr_ok(a).map_err(|why| format!("ebpf.fake6 {a}: {why}"))?;
        }
        for c in &self.bypass_cidr {
            crate::cidr::Cidr4::parse(c).map_err(|e| format!("ebpf.bypass-cidr: {e}"))?;
        }
        for m in &self.direct_cn_modes {
            if !CORE_MODES.iter().any(|k| k.eq_ignore_ascii_case(m)) {
                return Err(format!("ebpf.direct-cn-modes: {m:?} is not one of {}", CORE_MODES.join(", ")));
            }
        }
        if let Some(p) = &self.cgroup_path {
            if self.local_plane != LocalPlane::Cgroup {
                return Err("ebpf.cgroup-path needs ebpf.local-plane: cgroup".into());
            }
            if !p.is_absolute() {
                return Err(format!("ebpf.cgroup-path {} must be an absolute path", p.display()));
            }
        }
        Ok(())
    }

    /// Does going from `self` to `new` need the programs loaded again (a full restart of the
    /// data plane), or can the running instance take it in place?
    pub fn needs_restart(&self, new: &Config) -> bool {
        let mut a = self.clone();
        let mut b = new.clone();
        // taken in place: the uid list (map update), the bypass list and the CN networks (a new
        // generation of the direct tables), the per-packet flags (config map), the interface
        // selection (next resync), stale-exit
        for c in [&mut a, &mut b] {
            c.uids.clear();
            c.uid_file = None;
            c.bypass_cidr.clear();
            c.direct_cn = false;
            c.direct_v4_file = None;
            c.direct_v6_file = None;
            c.direct_cn_exclude_uid_file = None;
            c.direct_cn_modes.clear();
            c.default_bypass = true;
            c.steer_dns = false;
            c.tcp = true;
            c.udp = true;
            c.ifaces = Ifaces::Auto;
            c.exclude_ifaces.clear();
            c.shared_ifaces.retain(|_| false);
            c.stale_exit = 0;
            c.allow_no_listener = false;
        }
        // switching a feature on or off changes which programs are attached
        let feat = |c: &Config| (c.uid_mode != UidMode::Off, !c.shared_ifaces.is_empty());
        a != b || feat(self) != feat(new)
    }
}

/// The CN networks for the direct tables (`direct-cn`), read from the two files.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectCn {
    /// sorted, without duplicates
    pub v4: Vec<Cidr4>,
    /// sorted, without duplicates
    pub v6: Vec<Cidr6>,
    /// why they are left out (`direct-cn` on, but a file not set, unreadable or invalid)
    pub warning: Option<String>,
}

impl Config {
    /// The CN networks of `direct-v4-file` / `direct-v6-file` when `direct-cn` is on, relative
    /// paths taken from `base` (see `direct_base`). All or nothing: a problem with either file
    /// leaves both lists empty and says why in `warning`.
    pub fn direct_cn_lists(&self, base: &Path) -> DirectCn {
        if !self.direct_cn {
            return DirectCn::default();
        }
        let read = |key: &str, file: &Option<PathBuf>| -> Result<String, String> {
            let file = file
                .as_deref()
                .filter(|f| !f.as_os_str().is_empty())
                .ok_or_else(|| format!("ebpf.{key} is not set"))?;
            let path = resolve_in(base, file);
            std::fs::read_to_string(&path).map_err(|e| format!("ebpf.{key} {}: {e}", path.display()))
        };
        let lists = (|| -> Result<(Vec<Cidr4>, Vec<Cidr6>), String> {
            let v4 = parse_direct4(&read("direct-v4-file", &self.direct_v4_file)?)
                .map_err(|e| format!("ebpf.direct-v4-file: {e}"))?;
            let v6 = parse_direct6(&read("direct-v6-file", &self.direct_v6_file)?)
                .map_err(|e| format!("ebpf.direct-v6-file: {e}"))?;
            Ok((v4, v6))
        })();
        match lists {
            Ok((v4, v6)) => DirectCn { v4, v6, warning: None },
            Err(w) => DirectCn { warning: Some(w), ..DirectCn::default() },
        }
    }
}

/// Where relative `direct-v4-file` / `direct-v6-file` paths are taken from: the module directory,
/// i.e. the parent of the working directory (concordd runs the core in `<module>/run`).
pub fn direct_base() -> PathBuf {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    cwd.parent().map(Path::to_path_buf).unwrap_or(cwd)
}

/// `path` as is when absolute, else below `base`.
pub fn resolve_in(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

/// The lines of a direct list file: one network per line (an address alone is a host), `#`
/// comments and blank lines skipped. Errors name the line.
fn direct_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines().enumerate().map(|(i, l)| (i + 1, l.trim())).filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
}

/// An IPv4 direct list (`direct-v4-file`): IPv4 only, no /0 (everything would go direct).
pub fn parse_direct4(text: &str) -> Result<Vec<Cidr4>, String> {
    let mut v = Vec::new();
    for (n, l) in direct_lines(text) {
        if l.contains(':') {
            return Err(format!("line {n}: {l:?} is IPv6 (IPv6 networks go in direct-v6-file)"));
        }
        let c = Cidr4::parse(l).map_err(|e| format!("line {n}: {e}"))?;
        if c.len == 0 {
            return Err(format!("line {n}: {l:?} would send every IPv4 destination direct"));
        }
        v.push(c);
    }
    v.sort_by_key(|c| (u32::from(c.addr), c.len));
    v.dedup();
    Ok(v)
}

/// An IPv6 direct list (`direct-v6-file`): IPv6 only, no /0.
pub fn parse_direct6(text: &str) -> Result<Vec<Cidr6>, String> {
    let mut v = Vec::new();
    for (n, l) in direct_lines(text) {
        if !l.contains(':') {
            return Err(format!("line {n}: {l:?} is not IPv6 (IPv4 networks go in direct-v4-file)"));
        }
        let c = Cidr6::parse(l).map_err(|e| format!("line {n}: {e}"))?;
        if c.len == 0 {
            return Err(format!("line {n}: {l:?} would send every IPv6 destination direct"));
        }
        v.push(c);
    }
    v.sort();
    v.dedup();
    Ok(v)
}

/// A u32 written as a YAML integer (also 0x… under YAML 1.2) or as a string `"0x2000000"`.
fn de_u32<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        N(u64),
        S(String),
    }
    match Raw::deserialize(d)? {
        Raw::N(n) => u32::try_from(n).map_err(|_| de::Error::custom(format!("{n} does not fit in 32 bits"))),
        Raw::S(s) => parse_u32(s.trim()).map_err(de::Error::custom),
    }
}

/// A list of words, or one string of words separated by commas / white space.
fn de_words<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        One(String),
        Many(Vec<String>),
    }
    let v = match Raw::deserialize(d)? {
        Raw::One(s) => vec![s],
        Raw::Many(v) => v,
    };
    Ok(v.iter()
        .flat_map(|s| s.split(|c: char| c == ',' || c.is_whitespace()))
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect())
}

/// Decimal or 0x-hex (kited's `parse_u32`).
pub fn parse_u32(s: &str) -> Result<u32, String> {
    let r = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(h, 16)
    } else {
        s.parse()
    };
    r.map_err(|_| format!("bad number {s:?}"))
}

#[cfg(test)]
mod tests {

    #[test]
    fn local_plane_in_the_section() {
        let sec = |y: &str| serde_yaml::from_str::<Config>(y).unwrap();
        assert_eq!(Config::default().local_plane, LocalPlane::Tc);
        assert_eq!(sec("enable: true\n").local_plane, LocalPlane::Tc);
        let c = sec("local-plane: cgroup\n");
        assert_eq!((c.local_plane, c.cgroup_path.clone()), (LocalPlane::Cgroup, None));
        assert!(c.validate().is_ok());
        let c = sec("local-plane: cgroup\ncgroup-path: /sys/fs/cgroup/apps\n");
        assert_eq!(c.cgroup_path.as_deref(), Some(Path::new("/sys/fs/cgroup/apps")));
        assert!(c.validate().is_ok());
        // a relative path, or a path without the cgroup plane, is refused
        assert!(sec("local-plane: cgroup\ncgroup-path: sys/fs/cgroup\n").validate().unwrap_err().contains("absolute"));
        assert!(sec("cgroup-path: /sys/fs/cgroup\n").validate().unwrap_err().contains("local-plane"));
        // unknown planes are refused (no silent fallback)
        assert!(serde_yaml::from_str::<Config>("local-plane: iptables\n").is_err());
        assert!(serde_yaml::from_str::<Config>("local-plane: socket_assign\n").is_err());
        // switching the plane or its cgroup loads the programs again
        let tc = Config::default();
        let cg = Config { local_plane: LocalPlane::Cgroup, ..tc.clone() };
        assert!(tc.needs_restart(&cg) && cg.needs_restart(&tc));
        let cg2 = Config { cgroup_path: Some("/sys/fs/cgroup/x".into()), ..cg.clone() };
        assert!(cg.needs_restart(&cg2));
        assert!(!cg.needs_restart(&Config { steer_dns: true, ..cg.clone() }));
        // and it round-trips through the status JSON / YAML
        let y = serde_yaml::to_string(&cg2).unwrap();
        assert!(y.contains("local-plane: cgroup") && y.contains("cgroup-path: /sys/fs/cgroup/x"), "{y}");
    }

    use super::*;

    fn section(y: &str) -> Config {
        #[derive(Deserialize)]
        struct Profile {
            #[serde(default)]
            ebpf: Config,
        }
        serde_yaml::from_str::<Profile>(y).unwrap().ebpf
    }

    #[test]
    fn empty_section_is_kited_up_without_options() {
        let c = section("mixed-port: 7890\n");
        assert_eq!(c, Config::default());
        assert!(!c.enable);
        assert_eq!(c.port_or(None), 7893);
        assert_eq!(c.port_or(Some(7999)), 7999);
        assert_eq!((c.mark, c.steer_mark, c.table, c.rule_pref, c.tc_prio), (0x200_0000, 0x1000_0000, 2026, 7990, 1));
        assert_eq!(c.ifaces, Ifaces::Auto);
        assert!(c.default_bypass && c.tcp && c.udp && !c.steer_dns && !c.v6);
        assert_eq!(c.pin_dir, PathBuf::from("/sys/fs/bpf/kited"));
        c.validate().unwrap();
    }

    #[test]
    fn concordd_settings_round_trip() {
        let c = section(
            "tproxy-port: 7893\nebpf:\n  enable: true\n  port: 7893\n  mark: 0x2000000\n  steer-mark: \"0x10000000\"\n  \
             table: 2026\n  rule-pref: 7990\n  tc-prio: 1\n  default-bypass: false\n  \
             bypass-cidr: 0.0.0.0/8,10.0.0.0/8 223.5.5.5\n  uid-mode: proxy\n  uids: [10123, 1010123]\n  \
             shared-ifaces: ap+ swlan+ rndis+\n  v6: true\n  fake6: fd00:c0c0::1\n  ifaces: wlan0,rmnet_data0\n  \
             exclude-ifaces: [v4-rmnet_data0]\n  run-dir: /data/adb/concord/run/kited\n",
        );
        assert!(c.enable && c.v6 && !c.default_bypass);
        assert_eq!(c.steer_mark, 0x1000_0000);
        assert_eq!(c.bypass_cidr, ["0.0.0.0/8", "10.0.0.0/8", "223.5.5.5"]);
        assert_eq!(c.uid_mode, UidMode::Proxy);
        assert_eq!(c.uids, [10123, 1010123]);
        assert_eq!(c.shared_ifaces, ["ap+", "swlan+", "rndis+"]);
        assert_eq!(c.ifaces, Ifaces::List(vec!["wlan0".into(), "rmnet_data0".into()]));
        assert_eq!(c.fake6, Some("fd00:c0c0::1".parse().unwrap()));
        c.validate().unwrap();
        // serialises back to the same section (GET /ebpf shows the config it runs with)
        let back: Config = serde_json::from_value(serde_json::to_value(&c).unwrap()).unwrap();
        assert_eq!(back, c);
    }

    #[test]
    fn bad_sections_are_refused() {
        #[derive(Deserialize, Debug)]
        struct P {
            #[allow(dead_code)]
            ebpf: Config,
        }
        assert!(serde_yaml::from_str::<P>("ebpf: {stear-mark: 1}").is_err(), "typo");
        assert!(serde_yaml::from_str::<P>("ebpf: {uid-mode: all}").is_err());
        let overlap = Config { steer_mark: 0x200_0000, ..Config::default() };
        assert!(overlap.validate().is_err());
        assert!(Config { tc_prio: 0, ..Config::default() }.validate().is_err());
        assert!(Config { uid_mode: UidMode::Bypass, ..Config::default() }.validate().is_err());
        assert!(Config { fake6: Some("::1".parse().unwrap()), ..Config::default() }.validate().is_err());
        assert!(Config { bypass_cidr: vec!["300.1.1.1".into()], ..Config::default() }.validate().is_err());
    }

    #[test]
    fn what_a_reload_can_take_in_place() {
        let a = Config { enable: true, ..Config::default() };
        let hot = Config { uids: vec![1], bypass_cidr: vec!["1.1.1.1".into()], steer_dns: true, ..a.clone() };
        assert!(!a.needs_restart(&hot));
        assert!(a.needs_restart(&Config { v6: true, ..a.clone() }));
        assert!(a.needs_restart(&Config { port: Some(7999), ..a.clone() }));
        assert!(a.needs_restart(&Config { uid_mode: UidMode::Proxy, uids: vec![1], ..a.clone() }));
        assert!(a.needs_restart(&Config { shared_ifaces: vec!["ap+".into()], ..a.clone() }));
        let s = Config { shared_ifaces: vec!["ap+".into()], ..a.clone() };
        assert!(!s.needs_restart(&Config { shared_ifaces: vec!["ap+".into(), "rndis+".into()], ..s.clone() }));
    }

    /// A fresh directory under the system temp dir for one test.
    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("core-ebpf-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("run/kited")).unwrap();
        d
    }

    #[test]
    fn direct_fields_in_the_section() {
        let c = section(
            "ebpf:\n  enable: true\n  direct-cn: true\n  direct-v4-file: run/kited/cn4.txt\n  \
             direct-v6-file: run/kited/cn6.txt\n",
        );
        assert!(c.direct_cn);
        assert_eq!(c.direct_v4_file, Some(PathBuf::from("run/kited/cn4.txt")));
        assert_eq!(c.direct_v6_file, Some(PathBuf::from("run/kited/cn6.txt")));
        c.validate().unwrap();
        // off by default, and GET /ebpf shows the fields under the same names
        assert!(!Config::default().direct_cn);
        let v = serde_json::to_value(&c).unwrap();
        assert_eq!(v["direct-cn"], true);
        assert_eq!(v["direct-v4-file"], "run/kited/cn4.txt");
        assert_eq!(v["direct-v6-file"], "run/kited/cn6.txt");
        // the switch and the files are taken in place (a new direct-table generation)
        let a = Config { enable: true, ..Config::default() };
        assert!(!a.needs_restart(&c));
        assert!(!c.needs_restart(&Config { direct_cn: false, direct_v6_file: None, ..c.clone() }));
        #[derive(Deserialize, Debug)]
        struct P {
            #[allow(dead_code)]
            ebpf: Config,
        }
        assert!(serde_yaml::from_str::<P>("ebpf: {direct-cn4: true}").is_err(), "typo");
        // the CN exclude file: parsed, shown under its name, taken in place
        let x = section("ebpf:\n  direct-cn: true\n  direct-cn-exclude-uid-file: run/kited/cn_exclude_uids.txt\n");
        assert_eq!(x.direct_cn_exclude_uid_file, Some(PathBuf::from("run/kited/cn_exclude_uids.txt")));
        assert_eq!(serde_json::to_value(&x).unwrap()["direct-cn-exclude-uid-file"], "run/kited/cn_exclude_uids.txt");
        assert_eq!(Config::default().direct_cn_exclude_uid_file, None);
        assert!(!x.needs_restart(&Config { direct_cn_exclude_uid_file: None, ..x.clone() }));
    }

    #[test]
    fn direct_cn_follows_the_core_mode() {
        // concordd's strict CN mode: CN direct only while the core runs in rule (or direct) mode
        let strict = section(
            "ebpf:\n  enable: true\n  direct-cn: true\n  direct-v4-file: run/kited/cn4.txt\n  \
             direct-v6-file: run/kited/cn6.txt\n  direct-cn-modes: [rule, direct]\n",
        );
        strict.validate().unwrap();
        assert_eq!(strict.direct_cn_modes, vec!["rule".to_string(), "direct".to_string()]);
        assert_eq!(serde_json::to_value(&strict).unwrap()["direct-cn-modes"], serde_json::json!(["rule", "direct"]));
        assert!(strict.for_core_mode(Some("rule")).direct_cn);
        assert!(strict.for_core_mode(Some("direct")).direct_cn);
        assert!(strict.for_core_mode(Some("Rule")).direct_cn, "the controller's case does not matter");
        let global = strict.for_core_mode(Some("global"));
        assert!(!global.direct_cn, "PATCH /configs mode=global turns CN direct off");
        // only the switch: the files stay, so going back to rule turns it on again in place
        assert_eq!(global, Config { direct_cn: false, ..strict.clone() });
        assert!(global.for_core_mode(Some("rule")) == global, "derived from the section, not from itself");
        assert!(strict.for_core_mode(Some("rule")) == strict);
        assert!(!strict.needs_restart(&global) && !global.needs_restart(&strict));
        // mode not known yet: the section as written
        assert!(strict.for_core_mode(None).direct_cn);
        // not set (loose mode, or a hand-written section): every mode
        let loose = Config { direct_cn_modes: Vec::new(), ..strict.clone() };
        for m in CORE_MODES {
            assert!(loose.for_core_mode(Some(m)).direct_cn, "{m}");
        }
        assert!(Config::default().direct_cn_modes.is_empty());
        // a string of words works too; an unknown mode is refused, a change is taken in place
        let s = section("ebpf:\n  direct-cn: true\n  direct-cn-modes: rule\n");
        assert_eq!(s.direct_cn_modes, vec!["rule".to_string()]);
        assert!(!s.for_core_mode(Some("direct")).direct_cn);
        assert!(section("ebpf:\n  direct-cn-modes: rule, globl\n").validate().unwrap_err().contains("globl"));
        assert!(!strict.needs_restart(&Config { direct_cn_modes: vec!["rule".into()], ..strict.clone() }));
        // off stays off whatever the mode
        assert!(!Config::default().for_core_mode(Some("rule")).direct_cn);
    }

    #[test]
    fn direct_list_files_parse_and_validate() {
        let v4 = parse_direct4("# CN IPv4\n\n1.0.8.0/21\n1.0.1.0/24\n 1.0.1.0/24 \n1.0.2.7/23\n36.0.0.1\n").unwrap();
        let s: Vec<String> = v4.iter().map(|c| c.to_string()).collect();
        assert_eq!(
            s,
            ["1.0.1.0/24", "1.0.2.0/23", "1.0.8.0/21", "36.0.0.1/32"],
            "sorted, deduplicated, host bits cleared"
        );
        assert_eq!(parse_direct4("# only comments\n\n").unwrap(), Vec::new());
        let e = parse_direct4("1.0.1.0/24\n240e::/18\n").unwrap_err();
        assert!(e.starts_with("line 2:") && e.contains("IPv6"), "{e}");
        assert!(parse_direct4("1.0.1.0/33\n").unwrap_err().starts_with("line 1:"));
        assert!(parse_direct4("\n\nnot-a-network\n").unwrap_err().starts_with("line 3:"));
        assert!(parse_direct4("0.0.0.0/0\n").unwrap_err().contains("every IPv4"));

        let v6 = parse_direct6("# CN IPv6\n2408:8000::/20\n240e::/18\n240e:1::/18\n2400:3200::1\n").unwrap();
        let s: Vec<String> = v6.iter().map(|c| c.to_string()).collect();
        assert_eq!(s, ["2400:3200::1/128", "2408:8000::/20", "240e::/18"]);
        let e = parse_direct6("240e::/18\n1.0.1.0/24\n").unwrap_err();
        assert!(e.starts_with("line 2:") && e.contains("IPv4"), "{e}");
        assert!(parse_direct6("240e::/129\n").unwrap_err().starts_with("line 1:"));
        assert!(parse_direct6("::/0\n").unwrap_err().contains("every IPv6"));
    }

    #[test]
    fn direct_files_relative_to_the_module_dir() {
        let d = temp("direct-files");
        std::fs::write(d.join("run/kited/cn4.txt"), "# cn4\n1.0.1.0/24\n223.5.5.0/24\n").unwrap();
        std::fs::write(d.join("run/kited/cn6.txt"), "240e::/18\n").unwrap();
        let on = Config {
            direct_cn: true,
            direct_v4_file: Some("run/kited/cn4.txt".into()),
            direct_v6_file: Some(d.join("run/kited/cn6.txt")), // absolute works too
            ..Config::default()
        };
        let cn = on.direct_cn_lists(&d);
        assert_eq!(cn.warning, None);
        assert_eq!(cn.v4.len(), 2);
        assert_eq!(cn.v6, vec![Cidr6::parse("240e::/18").unwrap()]);
        // off: the files are not read at all
        assert_eq!(Config { direct_cn: false, ..on.clone() }.direct_cn_lists(&d), DirectCn::default());
        // the base is the parent of the working directory (the core runs in <module>/run)
        assert_eq!(resolve_in(&d, Path::new("run/kited/cn4.txt")), d.join("run/kited/cn4.txt"));
        assert_eq!(resolve_in(&d, Path::new("/x/cn4.txt")), PathBuf::from("/x/cn4.txt"));
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(direct_base(), cwd.parent().unwrap_or(&cwd));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_bad_direct_file_leaves_both_lists_out() {
        let d = temp("direct-bad");
        std::fs::write(d.join("run/kited/cn4.txt"), "1.0.1.0/24\n").unwrap();
        std::fs::write(d.join("run/kited/cn6.txt"), "240e::/18\n1.0.1.0/24\n").unwrap();
        let on = Config {
            direct_cn: true,
            direct_v4_file: Some("run/kited/cn4.txt".into()),
            direct_v6_file: Some("run/kited/cn6.txt".into()),
            ..Config::default()
        };
        let bad = on.direct_cn_lists(&d);
        assert!(bad.v4.is_empty() && bad.v6.is_empty(), "all or nothing");
        assert!(bad.warning.as_deref().unwrap().contains("direct-v6-file: line 2"), "{bad:?}");
        // a missing file, an unset or empty path: a warning, never an error
        let missing = Config { direct_v6_file: Some("run/kited/nope.txt".into()), ..on.clone() }.direct_cn_lists(&d);
        assert!(missing.v4.is_empty() && missing.warning.as_deref().unwrap().contains("nope.txt"));
        let unset = Config { direct_v4_file: None, ..on.clone() }.direct_cn_lists(&d);
        assert!(unset.warning.as_deref().unwrap().contains("direct-v4-file is not set"));
        let empty = Config { direct_v4_file: Some(PathBuf::new()), ..on.clone() }.direct_cn_lists(&d);
        assert!(empty.warning.is_some() && empty.v6.is_empty());
        // validate() never refuses the section over the files (the data plane must start)
        Config { direct_v4_file: None, direct_v6_file: None, ..on }.validate().unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }
}

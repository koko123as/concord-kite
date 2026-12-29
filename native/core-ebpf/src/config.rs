//! The `ebpf:` section of the core's YAML profile, deserialised with serde.
//!
//! Every field has the default of the matching `kited up` flag (kited 0.1.0, r9), so an empty
//! section behaves like `kited up` without options and the module's settings map 1:1 onto it
//! (see docs/ebpf-config.md for the table of settings.ini keys and kited flags).
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use serde::{de, Deserialize, Deserializer, Serialize};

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
        }
    }
}

/// The default tproxy port (kited `--port`, settings.ini TPROXY_PORT).
pub const DEFAULT_PORT: u16 = 7893;

impl Config {
    /// The port the programs steer to: the section's own `port`, else the core's `tproxy-port`,
    /// else 7893.
    pub fn port_or(&self, core_tproxy_port: Option<u16>) -> u16 {
        self.port.or(core_tproxy_port).unwrap_or(DEFAULT_PORT)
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
        Ok(())
    }

    /// Does going from `self` to `new` need the programs loaded again (a full restart of the
    /// data plane), or can the running instance take it in place?
    pub fn needs_restart(&self, new: &Config) -> bool {
        let mut a = self.clone();
        let mut b = new.clone();
        // taken in place: the uid list (map update), the bypass list (map rewrite), the
        // per-packet flags (config map), the interface selection (next resync), stale-exit
        for c in [&mut a, &mut b] {
            c.uids.clear();
            c.uid_file = None;
            c.bypass_cidr.clear();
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
}

//! concord-core-ebpf: the eBPF data plane of Concord TProxy (concord-kite), formerly the `kited`
//! process, as a library the concord core embeds (`ebpf:` section of its profile).
//!
//! ```no_run
//! use concord_core_ebpf::{Config, Ebpf};
//! let cfg: Config = Config { enable: true, ..Config::default() };
//! let h = Ebpf::start(cfg.clone())?;            // loads, attaches, starts the worker thread
//! h.reload(Config { steer_dns: true, ..cfg })?; // in place, or a full restart when needed
//! let s = h.status();                           // serde-serialisable, for GET /ebpf
//! h.stop()?;                                    // or drop(h): detaches every filter, unpins
//! # Ok::<(), concord_core_ebpf::Error>(())
//! ```
//!
//! Interface documentation: docs/ebpf-config.md in the concord-kite repository.

// kited's command line parser (args.rs) and a few constants stay for the ported unit tests
#![cfg_attr(not(test), allow(dead_code))]

mod api;
mod args;
mod caps;
mod cgroup;
mod cidr;
mod cnx;
mod config;
mod fake6;
mod netlink;
mod probe;
mod runner;
mod sink;
pub mod stackcheck;
mod state;
mod steer;
mod sys;
mod worker;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use core_ebpf_common::{
    Config as BpfConfig, FLAG_SKIP_DNS, FLAG_TCP, FLAG_UDP, F_SHARED, F_UID, F_V6, UID_MODE_BYPASS, UID_MODE_PROXY,
    U_BYPASS, U_SELECT, U_SYS6,
};
use serde_json::json;

use crate::cidr::{Cidr4, Cidr6};
use crate::fake6::{FAKE6_IFNAME, FAKE6_METRIC};
use crate::netlink::{Nl, RuleSpec};
use crate::steer::{Kind, Ready, Steer, Wants};
use crate::sys::{Fake6Saved, IfaceMode, SavedRule, State};

#[allow(unused_imports)]
use crate::args::*;
#[allow(unused_imports)]
use crate::probe::*;
#[allow(unused_imports)]
use crate::runner::*;
#[allow(unused_imports)]
use crate::state::*;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

macro_rules! log {
    ($($t:tt)*) => {{
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        let t = unsafe { libc::time(std::ptr::null_mut()) };
        unsafe { libc::localtime_r(&t, &mut tm) };
        $crate::sink::log_line(&format!("[{:02}:{:02}:{:02}] kited: {}", tm.tm_hour, tm.tm_min, tm.tm_sec, format!($($t)*)));
    }};
}
pub(crate) use log;

/// `log!` for lines that can repeat in a loop (retried errors): the same text is written at most
/// once a minute; the next copy after that says how many were held back.
macro_rules! log_limited {
    ($($t:tt)*) => {{
        let m = format!($($t)*);
        if let Some(line) = $crate::limit_line(m) {
            $crate::log!("{}", line);
        }
    }};
}
pub(crate) use log_limited;

/// How long an identical `log_limited!` line is held back.
const LOG_REPEAT_WINDOW: Duration = Duration::from_secs(60);

/// Rate limiter behind `log_limited!`: Some(line to write) or None (held back).
pub fn limit_line(m: String) -> Option<String> {
    use std::collections::HashMap;
    use std::sync::Mutex;
    static SEEN: Mutex<Option<HashMap<String, (Instant, u32)>>> = Mutex::new(None);
    let now = Instant::now();
    let mut g = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    let map = g.get_or_insert_with(HashMap::new);
    if map.len() > 128 {
        map.retain(|_, (t, _)| now.duration_since(*t) < LOG_REPEAT_WINDOW * 10);
    }
    match map.get_mut(&m) {
        Some((t, held)) if now.duration_since(*t) < LOG_REPEAT_WINDOW => {
            *held += 1;
            None
        }
        Some((t, held)) => {
            let line = if *held > 0 { format!("{m} (+{held} identical lines held back)") } else { m };
            *t = now;
            *held = 0;
            Some(line)
        }
        None => {
            map.insert(m.clone(), (now, 0));
            Some(m)
        }
    }
}

/// One JSON event line on stdout for the supervisor (`up --json`). A closed pipe (supervisor
/// gone) must not kill kited: println! would panic on EPIPE, so write errors are ignored.
fn emit(_json_out: bool, v: serde_json::Value) {
    sink::event(v);
}

/// Process exit codes (stable; `concordd ebpf` keys off them).
pub mod exit {
    pub const OK: i32 = 0;
    pub const ERROR: i32 = 1;
    pub const USAGE: i32 = 2;
    pub const NOT_RUNNING: i32 = 3;
    pub const UNSUPPORTED: i32 = 4;
    pub const ALREADY_RUNNING: i32 = 5;
    pub const PERMISSION: i32 = 6;
    pub const NO_LISTENER: i32 = 7;
    pub const CONFLICT: i32 = 8;
    /// `--stale-exit`: a wanted uplink or lo stayed without its filter that long; the supervisor
    /// restarts kited (a fresh process rebuilds every attachment). Filters still in place are
    /// left attached so working uplinks stay steered during the restart.
    pub const STALE: i32 = 9;
}

#[derive(Debug)]
pub enum Fail {
    Error(String),
    Usage(String),
    Unsupported(String),
    Perm(String),
    Already(String),
    NoListener(String),
    /// Something else already holds a resource we need (a tc priority on a hook).
    Conflict(String),
}

impl Fail {
    fn code(&self) -> i32 {
        match self {
            Fail::Error(_) => exit::ERROR,
            Fail::Usage(_) => exit::USAGE,
            Fail::Unsupported(_) => exit::UNSUPPORTED,
            Fail::Perm(_) => exit::PERMISSION,
            Fail::Already(_) => exit::ALREADY_RUNNING,
            Fail::NoListener(_) => exit::NO_LISTENER,
            Fail::Conflict(_) => exit::CONFLICT,
        }
    }
    fn msg(&self) -> &str {
        match self {
            Fail::Error(m)
            | Fail::Usage(m)
            | Fail::Unsupported(m)
            | Fail::Perm(m)
            | Fail::Already(m)
            | Fail::NoListener(m)
            | Fail::Conflict(m) => m,
        }
    }
}

// ---------------------------------------------------------------- main

pub use api::{Attachment, Ebpf, Error, Event, EventSink, Probe, ProbeCheck, Status};
pub use config::{Config, Ifaces, LocalPlane, UidMode, DEFAULT_PORT};
pub use worker::Handle;

#[cfg(test)]
mod tests {

    // local-plane: cgroup reaches the run options and the program choice; switching it restarts
    #[test]
    fn cgroup_plane_options() {
        let tc = crate::config::Config::default();
        let cg = crate::config::Config { local_plane: crate::config::LocalPlane::Cgroup, ..tc.clone() };
        let o_tc = crate::args::Opts::from_config(&tc, None).unwrap();
        let o_cg = crate::args::Opts::from_config(&cg, None).unwrap();
        assert!(!o_tc.cgroup && !o_tc.wants().cgroup);
        assert!(o_cg.cgroup && o_cg.wants().cgroup && o_cg.cgroup_path.is_none());
        assert!(o_tc.needs_restart(&o_cg) && o_cg.needs_restart(&o_tc));
        let p = crate::config::Config { cgroup_path: Some("/sys/fs/cgroup/a".into()), ..cg.clone() };
        let o_p = crate::args::Opts::from_config(&p, None).unwrap();
        assert!(o_cg.needs_restart(&o_p));
        assert_eq!(o_p.cgroup_path.as_deref(), Some(std::path::Path::new("/sys/fs/cgroup/a")));
        // the config map is the same on both planes (the hooks read the tc plane's flags and marks)
        assert_eq!(o_tc.bpf_config(1), o_cg.bpf_config(1));
        // a bad cgroup-path never reaches the data plane
        let bad = crate::config::Config { cgroup_path: Some("rel".into()), ..cg };
        assert!(crate::args::Opts::from_config(&bad, None).is_err());
    }

    #[test]
    fn cgroup_feature_line() {
        use crate::runner::cgroup_state;
        assert_eq!(cgroup_state(&Ready::Ok, true), "active");
        assert!(cgroup_state(&Ready::Ok, false).starts_with("failed: the cgroup hooks are not attached"));
        assert_eq!(cgroup_state(&Ready::Failed("x rejected".into()), false), "failed: x rejected");
        assert_eq!(cgroup_state(&Ready::Off, false), "off");
    }

    use super::*;
    use core_ebpf_common::DIRECT_MAX;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn defaults_match_concord_kite() {
        let o = parse_args(&args("up")).unwrap();
        assert_eq!((o.port, o.core_mark, o.steer_mark, o.table), (7893, 0x200_0000, 0x1000_0000, 2026));
        // settings.ini: TPROXY_MARK, ROUTING_MARK, tproxy.sh D6V and SELV; Android netd uses the low 21 bits
        for m in [0x100_0000u32, 0x200_0000, 0x400_0000, 0x800_0000, 0x1f_ffff] {
            assert_eq!(o.steer_mark & m, 0, "{m:#x}");
        }
        let c = o.bpf_config(1);
        assert_eq!(c.proxy_port_be, 7893u16.to_be());
        assert_eq!(c.proxy_ip_be.to_ne_bytes(), [127, 0, 0, 1]);
        assert_eq!(c.flags, FLAG_SKIP_DNS | FLAG_TCP | FLAG_UDP);
        // concord's routing-mark 33685504 = 0x2020000 carries the exempt bit
        assert_ne!(33_685_504u32 & c.core_mark_mask, 0);
        let b = o.bypass_all();
        assert!(b.iter().any(|c| c.to_string() == "223.5.5.5/32"));
        assert!(b.iter().any(|c| c.to_string() == "192.168.0.0/16"));
    }

    #[test]
    fn flags() {
        let o = parse_args(&args("up --port 7999 --mark 0x2020000 --ifaces wlan0,rmnet_data0 --bypass-cidr 8.8.8.0/24,1.1.1.1 --bypass-cidr 9.9.9.9 --no-udp --steer-dns --no-default-bypass --daemon")).unwrap();
        assert_eq!(o.port, 7999);
        assert_eq!(o.core_mark, 0x2020000);
        assert_eq!(o.ifaces, IfaceMode::List(vec!["wlan0".into(), "rmnet_data0".into()]));
        assert_eq!(o.bypass_all().len(), 3);
        let c = o.bpf_config(1);
        assert_eq!(c.flags, FLAG_TCP);
        assert!(o.daemon);
    }

    fn cn(v4: &[&str], v6: &[&str]) -> config::DirectCn {
        config::DirectCn {
            v4: v4.iter().map(|s| Cidr4::parse(s).unwrap()).collect(),
            v6: v6.iter().map(|s| Cidr6::parse(s).unwrap()).collect(),
            warning: None,
        }
    }

    #[test]
    fn direct_tables_take_the_cn_networks() {
        let mut o = parse_args(&args("up --no-default-bypass --bypass-cidr 10.0.0.0/8,223.5.5.5")).unwrap();
        assert!(!o.has_cn() && o.direct4() == o.bypass_all() && o.direct6.is_empty());
        assert_eq!(o.set_cn(cn(&["1.0.1.0/24", "10.0.0.0/8"], &["240e::/18"])), None);
        assert!(o.has_cn());
        let d4: Vec<String> = o.direct4().iter().map(|c| c.to_string()).collect();
        assert_eq!(
            d4,
            ["1.0.1.0/24", "10.0.0.0/8", "223.5.5.5/32"],
            "merged with the bypass list, sorted, deduplicated"
        );
        assert_eq!(o.bypass_all().len(), 2, "state.json keeps the bypass list only");
        assert_eq!(o.direct6, vec![Cidr6::parse("240e::/18").unwrap()]);
        assert_eq!(o.cn_summary(), "2 IPv4 / 1 IPv6 CN networks go direct");
    }

    #[test]
    fn direct_tables_tag_cn_networks_apart() {
        use core_ebpf_common::{DIRECT_ALWAYS, DIRECT_CN};
        let mut o = parse_args(&args("up --no-default-bypass --bypass-cidr 10.0.0.0/8,223.5.5.5")).unwrap();
        o.set_cn(cn(&["1.0.1.0/24", "10.1.0.0/16", "223.5.0.0/16"], &["240e::/18"]));
        let t: Vec<String> = o.direct4_tagged().iter().map(|(c, v)| format!("{c}={v}")).collect();
        // 10.1.0.0/16 lies inside the bypass 10.0.0.0/8: left out, the bypass entry answers
        assert_eq!(t, ["1.0.1.0/24=2", "10.0.0.0/8=1", "223.5.0.0/16=2", "223.5.5.5/32=1"]);
        assert!(o.direct6_tagged().iter().all(|(_, v)| *v == DIRECT_CN));
        o.drop_cn();
        assert!(o.direct4_tagged().iter().all(|(_, v)| *v == DIRECT_ALWAYS) && o.direct6_tagged().is_empty());
        // uid map: the selection's bit, the IPv6 system uids, U_CNX for the excluded uids
        let m = state::uid_map(core_ebpf_common::UID_MODE_BYPASS, &[10123], &[10123, 10200, 1000]);
        assert_eq!(m[&10123], core_ebpf_common::U_BYPASS | core_ebpf_common::U_CNX);
        assert_eq!(m[&10200], core_ebpf_common::U_CNX);
        assert_eq!(m[&1000], core_ebpf_common::U_SYS6 | core_ebpf_common::U_CNX);
        assert_eq!(state::uid_map(0, &[], &[]).len(), 3);
    }

    #[test]
    fn cn_exclude_file_from_the_section() {
        let c = config::Config {
            direct_cn_exclude_uid_file: Some(PathBuf::from("/data/adb/concord/run/kited/cn_exclude_uids.txt")),
            ..config::Config::default()
        };
        let o = Opts::from_config(&c, None).unwrap();
        assert_eq!(o.cn_exclude_file, Some(PathBuf::from("/data/adb/concord/run/kited/cn_exclude_uids.txt")));
        // relative: below the module directory, like the CN lists; empty = not set
        let o = Opts::from_config(
            &config::Config { direct_cn_exclude_uid_file: Some(PathBuf::from("run/kited/x.txt")), ..c.clone() },
            None,
        )
        .unwrap();
        assert!(o.cn_exclude_file.unwrap().ends_with("run/kited/x.txt"));
        let o =
            Opts::from_config(&config::Config { direct_cn_exclude_uid_file: Some(PathBuf::new()), ..c }, None).unwrap();
        assert_eq!(o.cn_exclude_file, None);
    }

    #[test]
    fn direct_changes_are_compared_per_family() {
        let mut a = parse_args(&args("up --no-default-bypass --bypass-cidr 10.0.0.0/8")).unwrap();
        a.set_cn(cn(&["1.0.1.0/24"], &["240e::/18"]));
        assert!(!a.direct_changed(&a.clone()));
        // only the IPv6 list
        let mut b = a.clone();
        b.set_cn(cn(&["1.0.1.0/24"], &["240e::/18", "2408:8000::/20"]));
        assert!(a.direct_changed(&b));
        // only the IPv4 CN list
        let mut b = a.clone();
        b.set_cn(cn(&["1.0.2.0/23"], &["240e::/18"]));
        assert!(a.direct_changed(&b));
        // a CN network already in the bypass list changes nothing in the table
        let mut b = a.clone();
        b.set_cn(cn(&["1.0.1.0/24", "10.0.0.0/8"], &["240e::/18"]));
        assert!(!a.direct_changed(&b));
        // the bypass list, and the switch going off
        let mut b = a.clone();
        b.bypass.push(Cidr4::parse("9.9.9.9").unwrap());
        assert!(a.direct_changed(&b));
        let mut off = a.clone();
        off.drop_cn();
        assert!(a.direct_changed(&off) && off.direct6.is_empty() && off.direct4() == off.bypass_all());
        // none of it loads the programs again
        assert!(!a.needs_restart(&b) && !a.needs_restart(&off));
    }

    #[test]
    fn direct_cn_falls_back_to_the_bypass_list() {
        let mut o = parse_args(&args("up --no-default-bypass --bypass-cidr 10.0.0.0/8")).unwrap();
        o.set_cn(cn(&["1.0.1.0/24"], &["240e::/18"]));
        // a file problem: both families left out, the bypass list stays
        let w = o.set_cn(config::DirectCn {
            warning: Some("ebpf.direct-v6-file x: gone".into()),
            ..cn(&["1.0.2.0/23"], &[])
        });
        assert!(w.unwrap().contains("not direct"));
        assert!(!o.has_cn() && o.direct4() == o.bypass_all());
        // over the table limit (1<<17 per family, the bypass list counted): left out, no error
        let many: Vec<Cidr4> =
            (0..=DIRECT_MAX).map(|i| Cidr4 { addr: Ipv4Addr::from(0x0100_0000 + i), len: 32 }).collect();
        let w = o.set_cn(config::DirectCn { v4: many, v6: Vec::new(), warning: None });
        assert!(w.unwrap().contains("exceed"));
        assert!(!o.has_cn() && o.direct4().len() == 1);
        let many6: Vec<Cidr6> =
            (0..=DIRECT_MAX).map(|i| Cidr6 { addr: Ipv6Addr::from(0x2400u128 << 112 | i as u128), len: 128 }).collect();
        assert!(o.set_cn(config::DirectCn { v4: Vec::new(), v6: many6, warning: None }).unwrap().contains("IPv6"));
        assert!(!o.has_cn());
        // exactly at the limit still fits
        let fit: Vec<Cidr4> =
            (0..DIRECT_MAX - 1).map(|i| Cidr4 { addr: Ipv4Addr::from(0x0100_0000 + i), len: 32 }).collect();
        assert_eq!(o.set_cn(config::DirectCn { v4: fit, v6: Vec::new(), warning: None }), None);
        assert_eq!(o.direct4().len(), DIRECT_MAX as usize);
    }

    #[test]
    fn a_missing_direct_file_never_fails_the_options() {
        let d = std::env::temp_dir().join(format!("core-ebpf-{}-from-config", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("cn4.txt"), "1.0.1.0/24\n").unwrap();
        std::fs::write(d.join("cn6.txt"), "240e::/18\n").unwrap();
        let c = config::Config {
            enable: true,
            default_bypass: false,
            bypass_cidr: vec!["10.0.0.0/8".into()],
            direct_cn: true,
            direct_v4_file: Some(d.join("cn4.txt")),
            direct_v6_file: Some(d.join("cn6.txt")),
            ..config::Config::default()
        };
        let o = Opts::from_config(&c, None).unwrap();
        assert_eq!((o.direct_cn4.len(), o.direct6.len(), o.direct4().len()), (1, 1, 2));
        // the file vanished at the next reload: still options, CN out, in place
        let gone = config::Config { direct_v6_file: Some(d.join("missing.txt")), ..c.clone() };
        let n = Opts::from_config(&gone, None).unwrap();
        assert!(!n.has_cn() && n.direct4() == n.bypass_all());
        assert!(o.direct_changed(&n) && !o.needs_restart(&n));
        // switched off: the files are not read
        let off = Opts::from_config(&config::Config { direct_cn: false, ..c }, None).unwrap();
        assert!(!off.has_cn());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn backoff_and_pace() {
        let secs: Vec<u64> = (1..=8).map(|n| backoff(n).as_secs()).collect();
        assert_eq!(secs, vec![1, 2, 4, 8, 16, 30, 30, 30]);
        let t = Instant::now();
        let mut p = Pace::new(t);
        // one network switch: changes, healthy -> no delay for the next events, no retry
        p.after(Outcome { tc_changes: 2, healthy: true }, t);
        assert_eq!((p.streak, p.not_before, p.retry_at), (1, t, None));
        assert_eq!(p.quiet_until, t + OWN_EVENT_QUIET);
        // our own tc echo is ignored inside the quiet window, a link/route event is not
        let tc_only = netlink::Drained { msgs: 2, other: false, up_links: vec![] };
        let link = netlink::Drained { msgs: 1, other: true, up_links: vec![] };
        assert!(!p.wants_events(&tc_only, t));
        assert!(p.wants_events(&link, t));
        assert!(p.wants_events(&tc_only, t + OWN_EVENT_QUIET));
        // failing attaches: retries back off, event-triggered resyncs are damped too
        p.after(Outcome { tc_changes: 1, healthy: false }, t);
        assert_eq!(p.retry_at, Some(t + Duration::from_secs(2)));
        assert_eq!(p.not_before, t + Duration::from_secs(1));
        p.after(Outcome { tc_changes: 1, healthy: false }, t);
        assert_eq!(p.retry_at, Some(t + Duration::from_secs(4)));
        // a quiet healthy resync resets everything
        p.after(Outcome { tc_changes: 0, healthy: true }, t);
        assert_eq!((p.streak, p.retry_at, p.not_before), (0, None, t));
    }

    #[test]
    fn repeated_log_lines_are_held_back() {
        let m = format!("test line {}", std::process::id());
        assert_eq!(limit_line(m.clone()).as_deref(), Some(m.as_str()));
        assert_eq!(limit_line(m.clone()), None);
        assert_eq!(limit_line(m.clone()), None);
        assert!(limit_line(format!("{m} other")).is_some());
    }

    #[test]
    fn stale_exit_flag() {
        assert_eq!(parse_args(&args("up")).unwrap().stale_exit, 0);
        assert_eq!(parse_args(&args("up --stale-exit 30")).unwrap().stale_exit, 30);
        assert!(parse_args(&args("up --stale-exit x")).is_err());
        assert_eq!(exit::STALE, 9);
    }

    #[test]
    fn bad_flags() {
        assert!(parse_args(&args("up --port x")).is_err());
        assert!(parse_args(&args("up --steer-mark 0x2000000")).is_err()); // overlaps core mark
        assert!(parse_args(&args("up --tc-prio 0")).is_err());
        assert!(parse_args(&args("up --bypass-cidr 1.2.3.4/40")).is_err());
        assert!(parse_args(&args("up --bogus")).is_err());
        assert!(parse_args(&args("up down")).is_err());
        // --fake6: a usable fake source only (ULA / documentation prefix)
        for bad in ["::1", "fe80::1", "ff02::1", "2408:8207::5", "x"] {
            assert!(parse_args(&args(&format!("up --v6 --fake6 {bad}"))).is_err(), "{bad}");
        }
        for good in ["fd00:c0c0::1", "2001:db8:c0c0::1"] {
            assert_eq!(
                parse_args(&args(&format!("up --v6 --fake6 {good}"))).unwrap().fake6,
                Some(good.parse().unwrap())
            );
        }
        assert_eq!(parse_u32("0x10").unwrap(), 16);
    }
}

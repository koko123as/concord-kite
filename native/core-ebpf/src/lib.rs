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
mod cidr;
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

use crate::cidr::Cidr4;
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
pub use config::{Config, Ifaces, UidMode, DEFAULT_PORT};
pub use worker::Handle;

#[cfg(test)]
mod tests {
    use super::*;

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

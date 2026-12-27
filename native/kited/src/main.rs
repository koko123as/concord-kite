//! kited: the eBPF data plane of the Concord TProxy module (concord-kite). Sends local IPv4
//! TCP/UDP into the concord core's tproxy listener with tc eBPF (no iptables TPROXY). The module
//! (scripts/ebpf.sh) starts, supervises and stops it. See README.md for the interface contract
//! (commands, flags, JSON, exit codes) and ebpf/src/main.rs for the kernel side.
mod cidr;
mod fake6;
mod netlink;
mod steer;
mod sys;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use kited_common::{
    Config, FLAG_SKIP_DNS, FLAG_TCP, FLAG_UDP, F_SHARED, F_UID, F_V6, UID_MODE_BYPASS, UID_MODE_PROXY, U_BYPASS,
    U_SELECT, U_SYS6,
};
use serde_json::json;

use crate::cidr::Cidr4;
use crate::fake6::{FAKE6_IFNAME, FAKE6_METRIC};
use crate::netlink::{Nl, RuleSpec};
use crate::steer::{Kind, Ready, Steer, Wants};
use crate::sys::{Fake6Saved, IfaceMode, SavedRule, State};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

macro_rules! log {
    ($($t:tt)*) => {{
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        let t = unsafe { libc::time(std::ptr::null_mut()) };
        unsafe { libc::localtime_r(&t, &mut tm) };
        eprintln!("[{:02}:{:02}:{:02}] kited: {}", tm.tm_hour, tm.tm_min, tm.tm_sec, format!($($t)*));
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
fn emit(json_out: bool, v: serde_json::Value) {
    if json_out {
        use std::io::Write;
        let mut o = std::io::stdout().lock();
        let _ = writeln!(o, "{v}");
        let _ = o.flush();
    }
}

/// Process exit codes (stable; scripts/ebpf.sh keys off them).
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

const USAGE: &str = "\
usage: kited-ebpf <command> [options]

commands:
  up       attach steering and stay in the foreground (or --daemon); SIGTERM/SIGINT = clean down
  down     stop a running instance and remove everything kited added (idempotent)
  status   show state and counters (--json for machines)
  probe    check that this kernel/device can run kited (--json)
  version  print the version

common options:
  --run-dir DIR       state/log dir (default /data/adb/kited, or /run/kited off Android)
  --pin-dir DIR       bpffs dir for pinned maps (default /sys/fs/bpf/kited)
  --json              machine-readable output (status, probe; up prints JSON events on stdout)

up options:
  --port N            proxy tproxy port (default 7893)
  --proxy-ip A        proxy listener address (default 127.0.0.1)
  --mark M            core routing-mark bit(s) to exempt (default 0x2000000)
  --steer-mark M      fwmark bit kited uses (default 0x10000000; must not overlap the
                      module's iptables marks 0x1000000/0x4000000/0x8000000)
  --table N           routing table for the local route (default 2026)
  --rule-pref N       ip rule priority (default 7990)
  --ifaces auto|LIST  uplinks (default auto = every up interface with an IPv4 default route in
                      any routing table, v4-* (464XLAT) included; LIST = wlan0,rmnet_data0)
  --bypass-cidr LIST  extra destinations to leave alone (repeatable, comma separated)
  --no-default-bypass do not add the reserved ranges and default DNS upstreams
  --steer-dns         also steer port 53 (default: system DNS untouched)
  --no-tcp / --no-udp leave that protocol alone
  --tc-prio N         tc filter priority (default 1); refused if another filter uses it
  --allow-no-listener start even if nothing listens on --port
  --stale-exit SECS   a wanted uplink (or lo) without its filter for 30 s despite retries gets an
                      in-process rebuild; still missing SECS seconds after that: exit with status 9
                      so the supervisor restarts kited (default 0 = never exit, keep retrying)
  --uid-mode M        per-app selection: off (default) | bypass (uids in --uid-file are never
                      steered) | proxy (only uids in --uid-file are steered)
  --uid-file FILE     one uid per line (every Android user: user*100000+appId); re-read when it
                      changes (checked on every resync and on SIGHUP)
  --v6                IPv6 too (needs the core listening on [::]:PORT; uid 1000/1001/1029 stay
                      direct; 464XLAT translations are left alone)
  --fake6 ADDR        IPV6_FAKE (with --v6): create the dummy link concord6 with ADDR/128 and, in
                      the routing table of every uplink network without real global IPv6, add
                      `default dev concord6 src ADDR metric 4096`; apps' IPv6 sent there is
                      steered at concord6 egress, the rest dies in the dummy (fake6_drop).
                      Removed again on exit / down. Real interfaces are never touched
  --shared-ifaces P   hotspot / USB tethering: take clients' TCP/UDP at the ingress of interfaces
                      matching P (HOTSPOT_IFACES patterns, `ap+` = prefix; space or comma separated)
  --daemon            fork into the background once ready (log to --log)
  --log FILE          daemon log file (default <run-dir>/kited.log)
";

#[derive(Clone, Debug)]
struct Opts {
    cmd: String,
    run_dir: PathBuf,
    pin_dir: PathBuf,
    json: bool,
    port: u16,
    proxy_ip: Ipv4Addr,
    core_mark: u32,
    steer_mark: u32,
    table: u32,
    rule_pref: u32,
    ifaces: IfaceMode,
    bypass: Vec<Cidr4>,
    default_bypass: bool,
    steer_dns: bool,
    tcp: bool,
    udp: bool,
    tc_prio: u16,
    allow_no_listener: bool,
    stale_exit: u64,
    daemon: bool,
    log_file: Option<PathBuf>,
    uid_mode: u32,
    uid_file: Option<PathBuf>,
    v6: bool,
    fake6: Option<Ipv6Addr>,
    shared: Vec<String>,
}

fn parse_u32(s: &str) -> Result<u32, String> {
    let r = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(h, 16)
    } else {
        s.parse()
    };
    r.map_err(|_| format!("bad number {s:?}"))
}

fn parse_args(args: &[String]) -> Result<Opts, String> {
    let default_run = if Path::new("/data/adb").is_dir() { "/data/adb/kited" } else { "/run/kited" };
    let mut o = Opts {
        cmd: String::new(),
        run_dir: default_run.into(),
        pin_dir: "/sys/fs/bpf/kited".into(),
        json: false,
        port: 7893,
        proxy_ip: Ipv4Addr::LOCALHOST,
        core_mark: 0x200_0000,
        steer_mark: 0x1000_0000,
        table: 2026,
        rule_pref: 7990,
        ifaces: IfaceMode::Auto,
        bypass: Vec::new(),
        default_bypass: true,
        steer_dns: false,
        tcp: true,
        udp: true,
        tc_prio: 1,
        allow_no_listener: false,
        stale_exit: 0,
        daemon: false,
        log_file: None,
        uid_mode: 0,
        uid_file: None,
        v6: false,
        fake6: None,
        shared: Vec::new(),
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = |name: &str| it.next().cloned().ok_or_else(|| format!("{name} needs a value"));
        match a.as_str() {
            "-h" | "--help" | "help" => o.cmd = "help".into(),
            "--run-dir" => o.run_dir = val(a)?.into(),
            "--pin-dir" => o.pin_dir = val(a)?.into(),
            "--json" => o.json = true,
            "--port" => o.port = val(a)?.parse().map_err(|_| "bad --port")?,
            "--proxy-ip" => o.proxy_ip = val(a)?.parse().map_err(|_| "bad --proxy-ip")?,
            "--mark" => o.core_mark = parse_u32(&val(a)?)?,
            "--steer-mark" => o.steer_mark = parse_u32(&val(a)?)?,
            "--table" => o.table = parse_u32(&val(a)?)?,
            "--rule-pref" => o.rule_pref = parse_u32(&val(a)?)?,
            "--ifaces" => o.ifaces = IfaceMode::parse(&val(a)?),
            "--bypass-cidr" => o.bypass.extend(cidr::parse_list(&val(a)?)?),
            "--no-default-bypass" => o.default_bypass = false,
            "--steer-dns" => o.steer_dns = true,
            "--no-tcp" => o.tcp = false,
            "--no-udp" => o.udp = false,
            "--tc-prio" => o.tc_prio = val(a)?.parse().map_err(|_| "bad --tc-prio")?,
            "--allow-no-listener" => o.allow_no_listener = true,
            "--stale-exit" => o.stale_exit = val(a)?.parse().map_err(|_| "bad --stale-exit")?,
            "--daemon" => o.daemon = true,
            "--log" => o.log_file = Some(val(a)?.into()),
            "--uid-mode" => {
                o.uid_mode = match val(a)?.as_str() {
                    "off" | "" => 0,
                    "bypass" => UID_MODE_BYPASS,
                    "proxy" => UID_MODE_PROXY,
                    m => return Err(format!("bad --uid-mode {m:?} (off|bypass|proxy)")),
                }
            }
            "--uid-file" => o.uid_file = Some(val(a)?.into()),
            "--v6" => o.v6 = true,
            "--fake6" => o.fake6 = Some(val(a)?.parse().map_err(|_| "bad --fake6")?),
            "--shared-ifaces" => {
                o.shared = val(a)?
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .filter(|x| !x.is_empty())
                    .map(String::from)
                    .collect()
            }
            s if s.starts_with('-') => return Err(format!("unknown option {s}")),
            s if o.cmd.is_empty() => o.cmd = s.to_string(),
            s => return Err(format!("unexpected argument {s}")),
        }
    }
    if o.steer_mark == 0 || o.steer_mark & o.core_mark != 0 {
        return Err("--steer-mark must be non-zero and not overlap --mark".into());
    }
    if o.tc_prio == 0 {
        return Err("--tc-prio must be >= 1".into());
    }
    if matches!(&o.ifaces, IfaceMode::List(v) if v.is_empty()) {
        return Err("--ifaces list is empty".into());
    }
    if o.uid_mode != 0 && o.uid_file.is_none() {
        return Err("--uid-mode needs --uid-file".into());
    }
    Ok(o)
}

impl Opts {
    fn bypass_all(&self) -> Vec<Cidr4> {
        let mut v = Vec::new();
        if self.default_bypass {
            for s in cidr::DEFAULT_BYPASS.iter().chain(cidr::DEFAULT_DNS_UPSTREAMS) {
                v.push(Cidr4::parse(s).expect("built-in CIDR"));
            }
        }
        v.extend(self.bypass.iter().copied());
        v.sort_by_key(|c| (u32::from(c.addr), c.len));
        v.dedup();
        v
    }

    fn bpf_config(&self, lo_ifindex: u32) -> Config {
        let mut flags = 0;
        if !self.steer_dns {
            flags |= FLAG_SKIP_DNS;
        }
        if self.tcp {
            flags |= FLAG_TCP;
        }
        if self.udp {
            flags |= FLAG_UDP;
        }
        Config {
            enabled: 1,
            lo_ifindex,
            core_mark_mask: self.core_mark,
            steer_mark: self.steer_mark,
            proxy_ip_be: u32::from_ne_bytes(self.proxy_ip.octets()),
            proxy_port_be: self.port.to_be(),
            flags,
            // switched on by the runner once each feature is attached and usable
            features: 0,
            uid_mode: self.uid_mode,
            proxy_ip6: words6(Ipv6Addr::LOCALHOST),
            fake6: self.fake6.filter(|_| self.v6).map(words6).unwrap_or([0; 4]),
        }
    }

    fn wants(&self) -> Wants {
        Wants { uid: self.uid_mode != 0, v6: self.v6, shared: !self.shared.is_empty() }
    }
}

/// An IPv6 address as the 4 network-order words the eBPF side compares raw.
fn words6(a: Ipv6Addr) -> [u32; 4] {
    let b = a.octets();
    [0, 1, 2, 3].map(|i| u32::from_ne_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]))
}

/// uid -> U_* bits for KITED_UID: the listed uids (U_BYPASS in bypass mode, U_SELECT in proxy
/// mode) plus the uids whose IPv6 always stays direct (VoLTE/IMS 1000/1001, clatd 1029), as
/// tproxy.sh does.
fn uid_map(mode: u32, uids: &[u32]) -> BTreeMap<u32, u8> {
    let mut m = BTreeMap::new();
    let bit = match mode {
        UID_MODE_BYPASS => U_BYPASS,
        UID_MODE_PROXY => U_SELECT,
        _ => 0,
    };
    if bit != 0 {
        for u in uids {
            m.insert(*u, bit);
        }
    }
    for u in [1000u32, 1001, 1029] {
        *m.entry(u).or_insert(0) |= U_SYS6;
    }
    m
}

fn require_root() -> Result<(), Fail> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(Fail::Perm("must run as root (su)".into()));
    }
    Ok(())
}

fn nl() -> Result<Nl, Fail> {
    Nl::open().map_err(|e| Fail::Error(format!("netlink: {e}")))
}

fn lo_ifindex(n: &mut Nl) -> Result<u32, Fail> {
    let links = n.links().map_err(|e| Fail::Error(format!("listing links: {e}")))?;
    links.iter().find(|l| l.name == "lo").map(|l| l.index).ok_or_else(|| Fail::Error("no lo interface".into()))
}

// ---------------------------------------------------------------- cleanup (down + exit path)

/// Undo everything recorded in `st` plus any kited filter left on any interface. Idempotent.
fn cleanup(st: &State, run_dir: &Path) {
    if let Ok(mut n) = Nl::open() {
        if let Ok(links) = n.links() {
            for l in &links {
                let k = steer::detach_by_name(l.index);
                if k > 0 {
                    log!("removed {k} kited filter(s) from {}", l.name);
                }
            }
        }
        if st.rule_installed || st.table != 0 {
            while n.del_rule(st.rule_pref, st.steer_mark, st.table).is_ok() {
                log!("removed ip rule pref {} fwmark {:#x} table {}", st.rule_pref, st.steer_mark, st.table);
            }
            if n.del_local_route(st.table, st.lo_ifindex).is_ok() {
                log!("removed local default route from table {}", st.table);
            }
        }
        for r in &st.extra_rules {
            while n.del_rule_ex(&r.spec()).is_ok() {
                log!("removed {}", r.spec().describe());
            }
        }
        if st.route6_installed && n.del_local_route6(st.table, st.lo_ifindex).is_ok() {
            log!("removed local ::/0 route from table {}", st.table);
        }
        if let Some(f) = &st.fake6 {
            undo_fake6(&mut n, f);
        }
        // The clsact qdisc on lo stays even when we added it: other programs may have attached
        // filters to it since, and deleting the qdisc would drop theirs too. An empty clsact
        // costs nothing.
    }
    for (path, v) in &st.sysctl_saved {
        match sys::write_sysctl(path, v) {
            Ok(()) => log!("restored {path} = {v}"),
            Err(e) => log!("restoring {path}: {e}"),
        }
    }
    if !st.pin_dir.is_empty() {
        let d = Path::new(&st.pin_dir);
        for m in [kited_common::MAP_STATS, kited_common::MAP_CONFIG] {
            let _ = std::fs::remove_file(d.join(m));
        }
        let _ = std::fs::remove_dir(d);
    }
    State::remove(run_dir);
}

/// Remove what `f` records for fake IPv6 (routes, then the dummy link or the address).
fn undo_fake6(n: &mut Nl, f: &Fake6Saved) {
    let Ok(links) = n.links() else {
        log!("fake IPv6 cleanup: cannot list links");
        return;
    };
    for u in fake6::cleanup_plan(f, &links) {
        let r = match &u {
            fake6::Undo::Route { table, oif, metric } => n.del_route6_dev(*table, *oif, *metric),
            fake6::Undo::Addr { ifindex, addr } => n.del_addr6(*ifindex, *addr),
            fake6::Undo::Link { ifindex } => n.del_link(*ifindex),
        };
        match (r, &u) {
            (Ok(()), fake6::Undo::Link { .. }) => log!("removed fake IPv6 dummy link {}", f.ifname),
            (Ok(()), _) => log!("removed fake IPv6 {u:?}"),
            // already gone (a route netd flushed with its table, the link deleted by someone)
            (Err(e), _) if matches!(e.raw_os_error(), Some(libc::ESRCH) | Some(libc::ENOENT) | Some(libc::ENODEV)) => {}
            (Err(e), _) => log!("fake IPv6 cleanup: {u:?}: {e}"),
        }
    }
}

/// Write one IPv6 sysctl of kited's own dummy link (never of another interface).
fn fake6_sysctl(key: &str, want: &str) {
    let path = format!("/proc/sys/net/ipv6/conf/{FAKE6_IFNAME}/{key}");
    if sys::read_sysctl(&path).is_some_and(|v| v != want) {
        if let Err(e) = sys::write_sysctl(&path, want) {
            log_limited!("setting {path}: {e}");
        }
    }
}

// ---------------------------------------------------------------- up

/// A wanted uplink whose attach failed (kept until it is attached or no longer wanted).
struct MissingRec {
    since_unix: u64,
    error: String,
    conflict: bool,
    /// an error a fresh kited may not hit (stale aya state, a transient kernel error) rather than
    /// a lasting refusal (another filter at our tc priority, unsupported device, permission)
    escalate: bool,
}

/// What one resync found and did.
#[derive(Debug, Default, Clone, Copy)]
struct Outcome {
    /// tc attach/detach operations attempted (they produce tc netlink events of our own)
    tc_changes: usize,
    /// every wanted uplink and lo have their filter
    healthy: bool,
}

struct Runner {
    o: Opts,
    st: State,
    steer: Steer,
    /// last logged uplink decision, so every change (and only a change) reaches the log
    last_choice: String,
    missing: BTreeMap<String, MissingRec>,
    /// since when an escalating problem (lo or an uplink without its filter) persists
    stale_since: Option<Instant>,
    /// default network + its addresses at the last resync (None before the first)
    last_sig: Option<String>,
    /// last reported problem text ("" = healthy), so the log/event fires on changes only
    last_problem: String,
    /// the current stale episode already had its in-process rebuild
    rebuilt: bool,
    /// `F_*` bits currently written to the config map (u32::MAX = write on the next update)
    features: u32,
    /// modification time of --uid-file at the last load (None = load on the next resync)
    uid_mtime: Option<std::time::SystemTime>,
    /// wanted downstream interfaces whose ingress attach failed
    dn_missing: BTreeMap<String, MissingRec>,
    /// the IPv6 rule(s) and `local ::/0` route are in place
    v6_routing: bool,
    /// IPV6_FAKE: ifindex of the dummy link while it is ready (up, fake address on it)
    fake6_idx: Option<u32>,
    /// IPV6_FAKE: why the dummy link is not ready (reported as feature fake6 "failed")
    fake6_err: Option<String>,
    /// the dummy link cannot be created at all (no CONFIG_DUMMY): not retried
    fake6_perm: bool,
}

impl Runner {
    fn new(o: Opts, st: State, steer: Steer) -> Self {
        Runner {
            o,
            st,
            steer,
            last_choice: String::new(),
            missing: BTreeMap::new(),
            stale_since: None,
            last_sig: None,
            last_problem: String::new(),
            rebuilt: false,
            features: u32::MAX,
            uid_mtime: None,
            dn_missing: BTreeMap::new(),
            v6_routing: false,
            fake6_idx: None,
            fake6_err: None,
            fake6_perm: false,
        }
    }

    /// The fwmark rules this run needs besides the IPv4 `iif lo` one: the iif-less rule for
    /// packets arriving on a downstream interface (hotspot), and the IPv6 rules.
    fn extra_rule_specs(&self) -> Vec<RuleSpec> {
        let (pref, mark, table) = (self.o.rule_pref, self.o.steer_mark, self.o.table);
        let c = &self.steer.choice;
        let mut v = Vec::new();
        if c.shared.ok() {
            v.push(RuleSpec { family: libc::AF_INET as u8, pref, mark, table, iif_lo: false });
        }
        if c.v6.ok() {
            v.push(RuleSpec { family: libc::AF_INET6 as u8, pref, mark, table, iif_lo: true });
            if c.shared6.ok() {
                v.push(RuleSpec { family: libc::AF_INET6 as u8, pref, mark, table, iif_lo: false });
            }
        }
        v
    }

    /// Add the extra rules (and, for IPv6, the `local ::/0 dev lo` route); missing ones are added
    /// again on every resync. Sets `v6_routing`.
    fn ensure_extra_routing(&mut self, n: &mut Nl, rules4: &[netlink::Rule], rules6: Option<&[netlink::Rule]>) {
        let mut v6_ok = true;
        for r in self.extra_rule_specs() {
            let is6 = r.family == libc::AF_INET6 as u8;
            let have = if is6 { rules6.map(|rs| r.present_in(rs)) } else { Some(r.present_in(rules4)) };
            if have == Some(true) {
                continue;
            }
            let rec = SavedRule::from_spec(&r);
            if !self.st.extra_rules.contains(&rec) {
                self.st.extra_rules.push(rec);
            }
            match n.add_rule_ex(&r) {
                Ok(()) => log!("{} added", r.describe()),
                Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
                Err(e) => {
                    log_limited!("adding {} failed: {e}", r.describe());
                    if is6 && r.iif_lo {
                        v6_ok = false;
                    }
                }
            }
        }
        if self.steer.choice.v6.ok() {
            let have = n
                .routes6()
                .map(|rs| rs.iter().any(|r| r.table == self.o.table && r.dst_len == 0 && r.rtype == 2))
                .unwrap_or(false);
            if !have {
                self.st.route6_installed = true;
                match n.add_local_route6(self.o.table, self.st.lo_ifindex) {
                    Ok(()) => log!("ip -6 route add local ::/0 dev lo table {}", self.o.table),
                    Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
                    Err(e) => {
                        log_limited!("adding local ::/0 route failed: {e}");
                        v6_ok = false;
                    }
                }
            }
        }
        self.v6_routing = self.steer.choice.v6.ok() && v6_ok;
    }

    /// (Re)load --uid-file into KITED_UID when it changed (or was never loaded).
    fn load_uids(&mut self) {
        let Some(f) = self.o.uid_file.clone() else {
            if self.uid_mtime.is_none() {
                // only the fixed IPv6 system uids
                if let Err(e) = self.steer.set_uids(&uid_map(0, &[])) {
                    log_limited!("writing uid map: {}", e.msg());
                }
                self.uid_mtime = Some(std::time::UNIX_EPOCH);
            }
            return;
        };
        let mtime = std::fs::metadata(&f).and_then(|m| m.modified()).ok();
        if self.uid_mtime.is_some() && mtime == self.uid_mtime {
            return;
        }
        let text = std::fs::read_to_string(&f).unwrap_or_else(|e| {
            log_limited!("reading {}: {e} (no app selected)", f.display());
            String::new()
        });
        let uids = sys::parse_uids(&text);
        match self.steer.set_uids(&uid_map(self.o.uid_mode, &uids)) {
            Ok(()) => {
                log!(
                    "per-app selection ({}): {} uid(s) from {}",
                    if self.o.uid_mode == UID_MODE_PROXY { "only these are proxied" } else { "these go direct" },
                    uids.len(),
                    f.display()
                );
                self.st.uid_count = uids.len();
                self.uid_mtime = Some(mtime.unwrap_or(std::time::UNIX_EPOCH));
            }
            Err(e) => log_limited!("writing uid map: {}", e.msg()),
        }
    }

    /// Work out which optional features are usable right now: their config bits and one state
    /// line per feature (`publish_features` writes the bits and tells the supervisor about every
    /// change with `feature` events: it applies the shell fallback of a feature that is not active).
    fn compute_features(&self) -> (u32, BTreeMap<String, String>) {
        let c = self.steer.choice.clone();
        let mut bits = 0;
        let mut st: BTreeMap<String, String> = BTreeMap::new();
        let ready = |r: &Ready| match r {
            Ready::Off => Some("off".to_string()),
            Ready::Failed(e) => Some(format!("failed: {e}")),
            Ready::Ok => None,
        };
        let uid = ready(&c.uid).unwrap_or_else(|| {
            bits |= F_UID;
            "active".into()
        });
        st.insert("uid".into(), uid);
        let v6 = ready(&c.v6).unwrap_or_else(|| {
            if !self.v6_routing {
                "inactive: ip -6 rule / local ::/0 route could not be added".into()
            } else if !sys::listening6(self.o.port).0 {
                format!("inactive: the core does not listen on [::]:{} (TCP)", self.o.port)
            } else {
                bits |= F_V6;
                "active".into()
            }
        });
        st.insert("v6".into(), v6);
        let shared = ready(&c.shared).unwrap_or_else(|| {
            bits |= F_SHARED;
            "active".into()
        });
        st.insert("shared".into(), shared);
        if self.o.v6 && !self.o.shared.is_empty() {
            let s6 = match &c.shared6 {
                Ready::Ok if bits & F_V6 != 0 => "active".to_string(),
                Ready::Ok => "inactive: IPv6 not active".into(),
                Ready::Failed(e) => format!("failed: {e}"),
                Ready::Off => "inactive: needs the hotspot and IPv6 features".into(),
            };
            st.insert("shared6".into(), s6);
        }
        (bits, st)
    }

    /// Write the feature bits to the config map and emit a `feature` event for every change.
    fn publish_features(&mut self, bits: u32, st: BTreeMap<String, String>) {
        if bits != self.features {
            let mut cfg = self.o.bpf_config(self.st.lo_ifindex);
            cfg.features = bits;
            match self.steer.set_config(cfg) {
                Ok(()) => self.features = bits,
                Err(e) => log_limited!("writing config: {}", e.msg()),
            }
        }
        for (k, v) in &st {
            if self.st.features.get(k) != Some(v) {
                log!("feature {k}: {v}");
                let (state, msg) = v.split_once(": ").unwrap_or((v.as_str(), ""));
                emit(self.o.json, json!({"event": "feature", "name": k, "state": state, "message": msg}));
            }
        }
        self.st.features = st;
    }

    /// IPV6_FAKE: the fake source address when the feature is wanted and kited's IPv6 programs
    /// loaded (without them nothing could steer what goes into the dummy link).
    fn fake6_wanted(&self) -> Option<Ipv6Addr> {
        self.o.fake6.filter(|_| self.o.v6 && self.steer.choice.v6.ok())
    }

    /// IPV6_FAKE: make sure the dummy link exists, is up and carries the fake address. Recorded in
    /// the state before it is created, so a crash in between still gets it removed.
    fn ensure_fake6_link(&mut self, n: &mut Nl) {
        let Some(fake) = self.fake6_wanted() else {
            self.fake6_idx = None;
            return;
        };
        if self.fake6_perm {
            return;
        }
        let links = match n.links() {
            Ok(l) => l,
            Err(e) => {
                log_limited!("fake IPv6: listing links: {e} (retrying)");
                return;
            }
        };
        let mut link = links.iter().find(|l| l.name == FAKE6_IFNAME).cloned();
        if link.is_none() {
            self.st.fake6 = Some(Fake6Saved {
                ifname: FAKE6_IFNAME.into(),
                addr: fake.to_string(),
                link_created: true,
                metric: FAKE6_METRIC,
                ..Default::default()
            });
            self.save();
            match n.add_dummy_link(FAKE6_IFNAME) {
                Ok(()) => log!("fake IPv6: created dummy link {FAKE6_IFNAME}"),
                Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
                Err(e) => {
                    let perm = fake6::permanent_link_error(&e);
                    let hint = if e.raw_os_error() == Some(libc::EOPNOTSUPP) {
                        " (kernel without dummy interface support, CONFIG_DUMMY)"
                    } else {
                        ""
                    };
                    let msg = format!("cannot create the dummy link {FAKE6_IFNAME}: {e}{hint}");
                    log_limited!("fake IPv6 OFF: {msg}{}", if perm { "; not retried" } else { "; retrying" });
                    self.fake6_err = Some(msg);
                    self.fake6_perm = perm;
                    self.fake6_idx = None;
                    self.st.fake6 = None;
                    self.save();
                    return;
                }
            }
            link = n.links().ok().and_then(|l| l.into_iter().find(|l| l.name == FAKE6_IFNAME));
        }
        let Some(l) = link else {
            self.fake6_err = Some(format!("dummy link {FAKE6_IFNAME} not found after creating it"));
            self.fake6_idx = None;
            return;
        };
        // our own link only: IPv6 on, no router advertisements, no DAD
        fake6_sysctl("disable_ipv6", "0");
        fake6_sysctl("accept_ra", "0");
        fake6_sysctl("accept_dad", "0");
        if !l.up {
            if let Err(e) = n.set_link_up(l.index) {
                log_limited!("fake IPv6: setting {FAKE6_IFNAME} up: {e}");
            }
        }
        let has_addr = n.addrs6().map(|a| a.iter().any(|(i, x)| *i == l.index && *x == fake)).unwrap_or(false);
        if !has_addr {
            match n.add_addr6(l.index, fake) {
                Ok(()) => log!("fake IPv6: {fake}/128 on {FAKE6_IFNAME} (nodad)"),
                Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
                Err(e) => {
                    let msg = format!("cannot add {fake}/128 to {FAKE6_IFNAME}: {e}");
                    log_limited!("fake IPv6 OFF: {msg}; retrying");
                    self.fake6_err = Some(msg);
                    self.fake6_idx = None;
                    return;
                }
            }
        }
        self.fake6_err = None;
        self.fake6_idx = Some(l.index);
        let rec = self.st.fake6.get_or_insert_with(Fake6Saved::default);
        rec.ifname = FAKE6_IFNAME.into();
        rec.ifindex = l.index;
        rec.addr = fake.to_string();
        rec.link_created = true;
        rec.metric = FAKE6_METRIC;
    }

    /// IPV6_FAKE: converge the fake default routes to the networks without real IPv6 (none while
    /// kited's IPv6 is not active). Returns the feature state ("fake6"), None when not configured.
    #[allow(clippy::too_many_arguments)]
    fn sync_fake6_routes(
        &mut self,
        n: &mut Nl,
        v6_active: bool,
        links: &[netlink::Link],
        routes4: &[netlink::Route],
        rules4: &[netlink::Rule],
        uplinks: &BTreeSet<String>,
    ) -> Option<String> {
        if self.o.fake6.is_none() || !self.o.v6 {
            return None;
        }
        let Some(fake) = self.fake6_wanted() else {
            return Some("inactive: IPv6 programs not loaded".into());
        };
        let Some(idx) = self.fake6_idx else {
            return Some(match &self.fake6_err {
                Some(e) => format!("failed: {e}"),
                None => "inactive: dummy link not ready".into(),
            });
        };
        let (routes6, addrs6) = match (n.routes6(), n.addrs6()) {
            (Ok(r), Ok(a)) => (r, a),
            (r, a) => {
                let e = r.err().or(a.err()).map(|e| e.to_string()).unwrap_or_default();
                log_limited!("fake IPv6: netlink dump failed ({e}); retrying");
                return self.st.features.get("fake6").cloned();
            }
        };
        let want = if v6_active {
            fake6::wanted_tables(links, routes4, &routes6, &addrs6, rules4, uplinks, Some(idx), &fake, self.o.table)
        } else {
            BTreeSet::new()
        };
        let mut have = fake6::present_tables(&routes6, idx);
        let before = have.clone();
        for t in before.difference(&want) {
            match n.del_route6_dev(*t, idx, FAKE6_METRIC) {
                Ok(()) => {
                    have.remove(t);
                }
                Err(e) if matches!(e.raw_os_error(), Some(libc::ESRCH) | Some(libc::ENOENT)) => {
                    have.remove(t);
                }
                Err(e) => log_limited!("fake IPv6: removing the default route from table {t}: {e}"),
            }
        }
        for t in want.difference(&before) {
            match n.add_route6_dev(*t, idx, fake, FAKE6_METRIC) {
                Ok(()) => {
                    have.insert(*t);
                }
                Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
                    have.insert(*t);
                }
                Err(e) => log_limited!("fake IPv6: adding the default route to table {t}: {e} (retrying)"),
            }
        }
        if have != before
            || self.st.fake6.as_ref().is_some_and(|f| f.tables.iter().copied().collect::<BTreeSet<_>>() != have)
        {
            let names: Vec<String> = have
                .iter()
                .map(|t| {
                    let ifs: BTreeSet<&str> = routes4
                        .iter()
                        .filter(|r| r.table == *t && r.dst_len == 0)
                        .filter_map(|r| {
                            r.oif.and_then(|i| links.iter().find(|l| l.index == i)).map(|l| l.name.as_str())
                        })
                        .collect();
                    format!("{t} ({})", ifs.into_iter().collect::<Vec<_>>().join(","))
                })
                .collect();
            log!(
                "fake IPv6 default route (dev {FAKE6_IFNAME} src {fake}) in: {}",
                if names.is_empty() {
                    "no table (every network has IPv6, or none is up)".into()
                } else {
                    names.join(", ")
                }
            );
        }
        if let Some(f) = self.st.fake6.as_mut() {
            f.tables = have.into_iter().collect();
        }
        Some(if v6_active { "active".into() } else { "inactive: IPv6 not active".into() })
    }

    /// Attach/detach the downstream programs to follow the hotspot / USB tethering interfaces.
    /// Returns the downstream names (taken out of the uplinks) and how many tc changes it made.
    fn sync_downstream(&mut self, links: &[netlink::Link], default_ifaces: &[String]) -> (Vec<String>, usize) {
        if self.steer.choice.dn.is_none() {
            return (Vec::new(), 0);
        }
        let want: BTreeSet<String> = sys::pick_downstream(&self.o.shared, links, default_ifaces).into_iter().collect();
        let have = self.steer.downstream_names();
        let mut changes = 0;
        for gone in have.difference(&want) {
            changes += 1;
            self.steer.detach_downstream(gone);
        }
        for new in want.difference(&have) {
            let Some(l) = links.iter().find(|l| &l.name == new) else { continue };
            changes += 1;
            match self.steer.attach_downstream(&l.name, l.index, Kind::from_hwtype(l.hwtype)) {
                Ok(()) => {
                    self.dn_missing.remove(&l.name);
                }
                Err(e) => {
                    log_limited!(
                        "ERROR attaching hotspot program to {}: {} (its clients are NOT proxied; retrying)",
                        l.name,
                        e.msg()
                    );
                    if !self.dn_missing.contains_key(&l.name) {
                        emit(
                            self.o.json,
                            json!({"event": "shared_error", "ifname": l.name, "code": e.code(), "message": e.msg()}),
                        );
                    }
                    let since_unix = self.dn_missing.get(&l.name).map(|m| m.since_unix).unwrap_or_else(sys::now_unix);
                    self.dn_missing.insert(
                        l.name.clone(),
                        MissingRec {
                            since_unix,
                            error: e.msg().to_string(),
                            conflict: matches!(e, Fail::Conflict(_)),
                            escalate: false,
                        },
                    );
                }
            }
        }
        let attached = self.steer.downstream_names();
        self.dn_missing.retain(|k, _| want.contains(k) && !attached.contains(k));
        if want != have {
            emit(self.o.json, json!({"event": "shared", "ifaces": attached}));
        }
        (want.into_iter().collect(), changes)
    }

    /// In-process rebuild after a problem outlasted the retries: load the programs afresh (new
    /// aya objects, no remembered links), re-pin the maps, attach lo and every uplink again.
    fn rebuild(&mut self) -> Outcome {
        log!("rebuilding: loading the eBPF programs again and re-attaching everything ({})", self.problem());
        let new = match Steer::new(
            self.o.bpf_config(self.st.lo_ifindex),
            &self.o.bypass_all(),
            self.o.tc_prio,
            self.o.wants(),
        ) {
            Ok(s) => s,
            Err(e) => {
                log!("rebuild: loading failed ({}); keeping the current attachments", e.msg());
                return Outcome::default();
            }
        };
        self.steer.detach_all();
        // the old programs and links go with the old object (filters already detached above)
        self.steer = new;
        if self.st.pinned {
            if let Err(e) = self.steer.pin(&self.o.pin_dir) {
                log!("rebuild: pinning maps failed ({e}); 'status' counters may be stale");
            }
        }
        let lo = self.st.lo_ifindex;
        if let Err(e) = steer::ensure_clsact(lo).and_then(|_| self.steer.attach_lo(lo)) {
            log!("rebuild: attaching lo failed ({}); retried on every resync", e.msg());
        }
        self.missing.clear();
        self.dn_missing.clear();
        self.last_choice.clear();
        // the new maps start empty: features (config bits) and uids are written again
        self.features = u32::MAX;
        self.uid_mtime = None;
        let mut out = self.resync();
        out.tc_changes += 1;
        out
    }

    fn save(&mut self) {
        self.st.attached = self.steer.attached();
        self.st.lo_attached = self.steer.lo_ok();
        self.st.missing = self
            .missing
            .iter()
            .map(|(k, m)| sys::Missing {
                ifname: k.clone(),
                since_unix: m.since_unix,
                error: m.error.clone(),
                conflict: m.conflict,
            })
            .collect();
        self.st.shared = self.steer.downstream_attached();
        self.st.shared_missing = self
            .dn_missing
            .iter()
            .map(|(k, m)| sys::Missing {
                ifname: k.clone(),
                since_unix: m.since_unix,
                error: m.error.clone(),
                conflict: m.conflict,
            })
            .collect();
        if let Err(e) = self.st.save(&self.o.run_dir) {
            log_limited!("writing state: {e}");
        }
    }

    /// One line naming what is not steered right now; "" when everything wanted is.
    fn problem(&self) -> String {
        let mut p: Vec<String> = Vec::new();
        if !self.steer.lo_ok() {
            p.push("lo ingress filter missing (steered packets cannot reach the core)".into());
        }
        for (k, m) in &self.missing {
            p.push(format!("{k}: {}{}", if m.conflict { "conflict: " } else { "" }, m.error));
        }
        p.join("; ")
    }

    fn missing_json(&self) -> Vec<serde_json::Value> {
        self.missing
            .iter()
            .map(|(k, m)| json!({"ifname": k, "since_unix": m.since_unix, "conflict": m.conflict, "error": m.error}))
            .collect()
    }

    fn set_sysctl(&mut self, path: &str, want: &str, only_if: Option<&str>) {
        let Some(cur) = sys::read_sysctl(path) else {
            log!("sysctl {path} not readable");
            return;
        };
        if cur == want || only_if.is_some_and(|c| c != cur) {
            return;
        }
        match sys::write_sysctl(path, want) {
            Ok(()) => {
                log!("set {path} = {want} (was {cur})");
                self.st.sysctl_saved.entry(path.to_string()).or_insert(cur);
            }
            Err(e) => log!("setting {path}: {e}"),
        }
    }

    /// Network plumbing the steered packets need (see ebpf/src/main.rs step 4).
    fn setup_routing(&mut self) -> Result<(), Fail> {
        // Locally delivered packets with one of our own addresses as source must pass
        // fib_validate_source (net/ipv4/fib_frontend.c): accept_local on lo, no strict rp_filter.
        self.set_sysctl(sys::SYSCTL_LO_ACCEPT_LOCAL, "1", None);
        self.set_sysctl(sys::SYSCTL_LO_RP_FILTER, "0", None);
        // IN_DEV_RPFILTER takes max(all, lo): strict (1) on "all" would still reject; loose is enough.
        self.set_sysctl(sys::SYSCTL_ALL_RP_FILTER, "2", Some("1"));
        self.save();
        let mut n = nl()?;
        let (pref, mark, table, lo) = (self.o.rule_pref, self.o.steer_mark, self.o.table, self.st.lo_ifindex);
        match n.add_rule(pref, mark, table) {
            Ok(()) => log!("ip rule add pref {pref} fwmark {mark:#x}/{mark:#x} iif lo lookup {table}"),
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => log!("ip rule already present"),
            Err(e) => return Err(Fail::Error(format!("adding ip rule: {e}"))),
        }
        self.st.rule_installed = true;
        self.save();
        match n.add_local_route(table, lo) {
            Ok(()) => log!("ip route add local 0.0.0.0/0 dev lo table {table}"),
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => log!("local route already present"),
            Err(e) => return Err(Fail::Error(format!("adding local route: {e}"))),
        }
        self.st.route_installed = true;
        let rules4 = n.rules4().unwrap_or_default();
        let rules6 = if self.steer.choice.v6.ok() { n.rules6().ok() } else { None };
        self.ensure_extra_routing(&mut n, &rules4, rules6.as_deref());
        self.save();
        Ok(())
    }

    /// Re-read links/addresses/routes/rules and converge attachments to the wanted uplinks.
    fn resync(&mut self) -> Outcome {
        let mut out = Outcome::default();
        let json_out = self.o.json;
        let mut n = match Nl::open() {
            Ok(n) => n,
            Err(e) => {
                log_limited!("resync: netlink: {e} (retrying)");
                return out;
            }
        };
        // fake IPv6: the dummy link first, so the dumps below already see it
        self.ensure_fake6_link(&mut n);
        let (links, routes, rules, addrs) = match (n.links(), n.routes4(), n.rules4(), n.addrs4()) {
            (Ok(l), Ok(rt), Ok(ru), Ok(ad)) => (l, rt, ru, ad),
            (l, rt, ru, ad) => {
                let e = [l.err(), rt.err(), ru.err(), ad.err()].into_iter().flatten().next();
                log_limited!(
                    "resync: netlink dump failed ({}); retrying",
                    e.map(|e| e.to_string()).unwrap_or_default()
                );
                return out;
            }
        };
        let local: BTreeSet<Ipv4Addr> = addrs.iter().map(|(_, a)| *a).collect();
        if let Err(e) = self.steer.set_local(&local) {
            log_limited!("updating local addresses: {}", e.msg());
        }
        if self.steer.choice.v6.ok() {
            match n.addrs6() {
                Ok(a6) => {
                    let local6: BTreeSet<Ipv6Addr> = a6.iter().map(|(_, a)| *a).collect();
                    if let Err(e) = self.steer.set_local6(&local6) {
                        log_limited!("updating local IPv6 addresses: {}", e.msg());
                    }
                }
                Err(e) => log_limited!("resync: listing IPv6 addresses: {e}"),
            }
        }
        self.load_uids();
        // keep our rule/route even if something flushed them
        let rule_ok = RuleSpec::v4_lo(self.o.rule_pref, self.o.steer_mark, self.o.table).present_in(&rules);
        if !rule_ok {
            match n.add_rule(self.o.rule_pref, self.o.steer_mark, self.o.table) {
                Ok(()) => log!("ip rule was missing, re-added"),
                Err(e) => log_limited!("ip rule is missing and re-adding it failed: {e}"),
            }
        }
        let route_ok = routes.iter().any(|r| r.table == self.o.table && r.dst_len == 0 && r.rtype == 2);
        if !route_ok {
            match n.add_local_route(self.o.table, self.st.lo_ifindex) {
                Ok(()) => log!("local route was missing, re-added"),
                Err(e) => log_limited!("local route is missing and re-adding it failed: {e}"),
            }
        }

        if self.st.rule_installed {
            let rules6 = if self.steer.choice.v6.ok() { n.rules6().ok() } else { None };
            self.ensure_extra_routing(&mut n, &rules, rules6.as_deref());
        }

        // The sysctls steered packets need on lo: if something reset them, steered packets fail
        // fib_validate_source and are dropped (no connectivity until kited is restarted).
        if self.st.rule_installed {
            self.recheck_sysctls();
        }

        // an interface re-created under the same name (Wi-Fi HAL, network switch) has a new
        // ifindex and none of our filters: forget the old attachment so it is attached again
        let mut changed = self.steer.forget_stale(&links) > 0;
        // what the kernel really has, not what we remember (someone may have deleted a filter);
        // lo ingress is re-attached here, every resync until it works
        out.tc_changes += self.steer.verify_kernel();

        let dflt = sys::default_ifaces(&links, &routes, &rules);
        let (downstream, dn_changes) = self.sync_downstream(&links, &dflt);
        out.tc_changes += dn_changes;
        let mut want: BTreeSet<String> =
            sys::pick_uplinks(&self.o.ifaces, &links, &routes, &rules, &downstream).into_iter().collect();
        // the uplinks proper (fake IPv6 routes go to their networks' tables)
        let uplinks = want.clone();
        // kited's own dummy link gets the uplink program too (apps' fake-source IPv6 leaves there)
        if self.fake6_idx.is_some_and(|i| links.iter().any(|l| l.index == i && l.name == FAKE6_IFNAME)) {
            want.insert(FAKE6_IFNAME.to_string());
        }
        let sig = sys::default_network_signature(&links, &routes, &rules, &addrs);
        let choice = match &self.o.ifaces {
            IfaceMode::Auto => {
                let ifs: Vec<String> = want
                    .iter()
                    .map(|n| format!("{n}#{}", links.iter().find(|l| &l.name == n).map(|l| l.index).unwrap_or(0)))
                    .collect();
                let dn = match sys::android_default_rule(&rules, &routes) {
                    Some((t, p)) => {
                        format!("rule pref {p} -> table {t} -> {:?}", sys::default_ifaces(&links, &routes, &rules))
                    }
                    None => format!("main table -> {:?}", sys::default_ifaces(&links, &routes, &rules)),
                };
                format!("uplinks (every interface with an IPv4 default route): {ifs:?}; default network: {dn}")
            }
            IfaceMode::List(_) => format!("uplinks (fixed list): {want:?}"),
        };
        if choice != self.last_choice {
            log!("{choice}");
            self.last_choice = choice;
        }
        let have = self.steer.attached_names();
        if want != have {
            changed = true;
            for gone in have.difference(&want) {
                out.tc_changes += 1;
                self.steer.detach_uplink(gone);
            }
            for new in want.difference(&have) {
                let Some(l) = links.iter().find(|l| &l.name == new) else { continue };
                out.tc_changes += 1;
                match self.steer.attach_uplink(&l.name, l.index, Kind::from_hwtype(l.hwtype)) {
                    Ok(()) => {
                        self.missing.remove(&l.name);
                    }
                    Err(e) => {
                        log_limited!("ERROR attaching {}: {} (this uplink is NOT steered; retrying)", l.name, e.msg());
                        let conflict = matches!(e, Fail::Conflict(_));
                        if !self.missing.contains_key(&l.name) {
                            emit(
                                json_out,
                                json!({"event": "attach_error", "ifname": l.name, "code": e.code(), "message": e.msg()}),
                            );
                        }
                        let since_unix = self.missing.get(&l.name).map(|m| m.since_unix).unwrap_or_else(sys::now_unix);
                        self.missing.insert(
                            l.name.clone(),
                            MissingRec {
                                since_unix,
                                error: e.msg().to_string(),
                                conflict,
                                escalate: matches!(e, Fail::Error(_)),
                            },
                        );
                    }
                }
            }
            if want.is_empty() {
                log!("no uplink right now (offline?); waiting for a default route");
            }
        }
        let attached = self.steer.attached_names();
        self.missing.retain(|k, _| want.contains(k) && !attached.contains(k));

        // the default network changed (another network, or the same interface with another
        // address after a Wi-Fi AP switch): the supervisor tells the core to drop its old
        // connections and DNS cache, which still belong to the previous network
        self.st.default_network = sig.clone();
        if let Some(prev) = &self.last_sig {
            if *prev != sig && !sig.is_empty() {
                log!("default network changed: {prev:?} -> {sig:?}");
                emit(json_out, json!({"event": "netchange", "from": prev, "to": sig}));
            }
        }
        self.last_sig = Some(sig);

        let lo_ok = self.steer.lo_ok();
        out.healthy = lo_ok && self.missing.is_empty();
        if !lo_ok || self.missing.values().any(|m| m.escalate) {
            self.stale_since.get_or_insert_with(Instant::now);
        } else {
            self.stale_since = None;
        }
        let (bits, mut feats) = self.compute_features();
        if let Some(f) = self.sync_fake6_routes(&mut n, bits & F_V6 != 0, &links, &routes, &rules, &uplinks) {
            feats.insert("fake6".into(), f);
        }
        self.publish_features(bits, feats);
        let problem = self.problem();
        if problem != self.last_problem {
            if problem.is_empty() {
                log!("every wanted uplink and lo are steered again");
                emit(json_out, json!({"event": "healthy"}));
            } else {
                log!("NOT steered right now: {problem}");
                emit(
                    json_out,
                    json!({
                        "event": "stale",
                        "lo": lo_ok,
                        "missing": self.missing_json(),
                        // for the supervisor's sh: FAIL_MODE=closed blocks exactly these (all when !lo)
                        "missing_ifaces": self.missing.keys().cloned().collect::<Vec<_>>().join(" "),
                        "message": problem,
                    }),
                );
            }
            self.last_problem = problem;
        }
        self.save();
        if changed {
            emit(json_out, json!({"event": "ifaces", "ifaces": self.steer.attached_names()}));
        }
        out
    }

    fn recheck_sysctls(&mut self) {
        for (path, want) in [(sys::SYSCTL_LO_ACCEPT_LOCAL, "1"), (sys::SYSCTL_LO_RP_FILTER, "0")] {
            match sys::read_sysctl(path) {
                Some(cur) if cur != want => {
                    log!("{path} was reset to {cur}; setting {want} again");
                    match sys::write_sysctl(path, want) {
                        Ok(()) => {
                            self.st.sysctl_saved.entry(path.to_string()).or_insert(cur);
                        }
                        Err(e) => log!("setting {path}: {e}"),
                    }
                }
                _ => {}
            }
        }
        if sys::read_sysctl(sys::SYSCTL_ALL_RP_FILTER).as_deref() == Some("1") {
            log!("{} was set to 1 (strict); setting 2 again", sys::SYSCTL_ALL_RP_FILTER);
            match sys::write_sysctl(sys::SYSCTL_ALL_RP_FILTER, "2") {
                Ok(()) => {
                    self.st.sysctl_saved.entry(sys::SYSCTL_ALL_RP_FILTER.to_string()).or_insert("1".into());
                }
                Err(e) => log!("setting {}: {e}", sys::SYSCTL_ALL_RP_FILTER),
            }
        }
    }
}

fn up(o: Opts, ready: &mut dyn FnMut(Result<&State, &Fail>)) -> Result<(), Fail> {
    require_root()?;
    if let Some(old) = State::load(&o.run_dir) {
        if old.pid != std::process::id() && sys::pid_is_kited(old.pid) {
            return Err(Fail::Already(format!("already running (pid {})", old.pid)));
        }
        log!("cleaning up after a previous run that did not exit cleanly (pid {})", old.pid);
        cleanup(&old, &o.run_dir);
    } else {
        // filters (and the fake IPv6 dummy link) left by a run whose state file is gone
        cleanup(&State { fake6: Some(fake6::orphan_record()), ..Default::default() }, &o.run_dir);
    }
    let (tcp_l, udp_l) = sys::listening(o.port);
    if !tcp_l && !o.allow_no_listener {
        return Err(Fail::NoListener(format!(
            "nothing listens on TCP port {} (start the core first, or pass --allow-no-listener)",
            o.port
        )));
    }
    if o.udp && !udp_l {
        log!("WARNING: no UDP socket on port {}; UDP will get ICMP port unreachable", o.port);
    }

    let mut n = nl()?;
    let lo = lo_ifindex(&mut n)?;
    let bypass = o.bypass_all();
    let steer = Steer::new(o.bpf_config(lo), &bypass, o.tc_prio, o.wants())?;
    {
        let c = &steer.choice;
        log!(
            "eBPF programs loaded and verified; attaching {} / {} / {}{}",
            c.egress_eth,
            c.egress_rawip,
            c.lo,
            c.dn.map(|(e, r)| format!(" / {e} / {r}")).unwrap_or_default()
        );
        for (name, r) in [("per-app selection", &c.uid), ("IPv6", &c.v6), ("hotspot/USB tethering", &c.shared)] {
            if let Ready::Failed(e) = r {
                log!("WARNING: {name} is OFF: its eBPF program was rejected ({e}); the rest of the data plane runs");
            }
        }
        if let Ready::Failed(e) = &c.shared6 {
            log!("WARNING: hotspot clients' IPv6 is not taken: program rejected ({e})");
        }
    }
    let st = State {
        version: VERSION.into(),
        pid: std::process::id(),
        started_unix: sys::now_unix(),
        proxy_ip: o.proxy_ip.to_string(),
        port: o.port,
        core_mark: o.core_mark,
        steer_mark: o.steer_mark,
        table: o.table,
        rule_pref: o.rule_pref,
        tc_prio: o.tc_prio,
        ifaces_mode: o.ifaces.describe(),
        tcp: o.tcp,
        udp: o.udp,
        skip_dns: !o.steer_dns,
        bypass: bypass.iter().map(|c| c.to_string()).collect(),
        lo_ifindex: lo,
        pin_dir: o.pin_dir.display().to_string(),
        shared_patterns: o.shared.clone(),
        ..Default::default()
    };
    let mut r = Runner::new(o.clone(), st, steer);
    r.save();

    let res = (|| -> Result<Outcome, Fail> {
        match r.steer.pin(&r.o.pin_dir) {
            Ok(()) => r.st.pinned = true,
            Err(e) => log!("WARNING: pinning maps failed ({e}); 'status' will not show counters"),
        }
        r.setup_routing()?;
        r.st.lo_clsact_created = steer::ensure_clsact(lo)?;
        r.save();
        // lo ingress is required: without it no steered packet reaches the core
        r.steer.attach_lo(lo)?;
        let mut n = nl()?;
        let addrs = n.addrs4().map_err(|e| Fail::Error(format!("listing addresses: {e}")))?;
        // the phone's own addresses first, so replies to apps are never taken for new flows
        let local: BTreeSet<Ipv4Addr> = addrs.iter().map(|(_, a)| *a).collect();
        r.steer.set_local(&local)?;
        // Uplinks are attached by resync, at start as after a network switch: one that fails
        // (another filter at our tc priority, a device in the middle of a switch) is reported
        // (status STALE, "stale" event -> run/last_error) and retried with backoff instead of
        // failing the whole data plane. (`check` refuses up front when another tc program holds
        // our priority on the default network's interface.)
        Ok(r.resync())
    })();
    let first = match res {
        Ok(x) => x,
        Err(e) => {
            r.steer.detach_all();
            let st = r.st.clone();
            drop(r);
            cleanup(&st, &o.run_dir);
            return Err(e);
        }
    };
    log!(
        "up: proxy {}:{} core-mark {:#x} steer-mark {:#x} uplinks {:?}",
        o.proxy_ip,
        o.port,
        o.core_mark,
        o.steer_mark,
        r.steer.attached_names()
    );
    ready(Ok(&r.st));
    emit(
        o.json,
        json!({
            "event": "ready", "pid": r.st.pid, "ifaces": r.steer.attached_names(), "missing": r.missing_json(),
            "shared": r.steer.downstream_names(), "features": r.st.features,
        }),
    );
    if let LoopEnd::Stale(why) = event_loop(&mut r, first) {
        // Leave every filter, the rule and the route in place (working uplinks stay steered)
        // and exit without running destructors (aya would detach on drop). The next kited
        // cleans up after this run from state.json and attaches everything afresh.
        log!(
            "still not steered {}s after the rebuild: {why}; exiting (status 9) so the supervisor restarts kited",
            o.stale_exit
        );
        emit(
            o.json,
            json!({"event": "error", "code": exit::STALE, "message": format!("not steered for {}s: {why}", o.stale_exit)}),
        );
        std::process::exit(exit::STALE);
    }
    log!("shutting down");
    r.steer.detach_all();
    let st = r.st.clone();
    drop(r);
    cleanup(&st, &o.run_dir);
    emit(o.json, json!({"event": "down"}));
    log!("down");
    Ok(())
}

/// Quiet time after a netlink event before resyncing.
const RESYNC_DEBOUNCE: Duration = Duration::from_millis(700);
/// Longest a resync waits after the first event of a burst, however many events follow.
const RESYNC_MAX_DELAY: Duration = Duration::from_secs(2);
/// Resync without any event this often (catches missed events; logs only changes).
const PERIODIC_RESYNC: Duration = Duration::from_secs(15);
/// tc events arriving this soon after kited's own attach/detach are its own echo: ignored.
const OWN_EVENT_QUIET: Duration = Duration::from_millis(1500);
/// A wanted uplink or lo without its filter this long (despite the retries): rebuild in process.
const REBUILD_AFTER: Duration = Duration::from_secs(30);
/// kited.log size at which kited asks the supervisor to trim it (`log_big` event).
const LOG_CAP: u64 = 512 * 1024;

/// Retry delay after `streak` resyncs in a row that failed or had to repair something:
/// 1, 2, 4, 8, 16, 30 s.
fn backoff(streak: u32) -> Duration {
    if streak == 0 {
        return Duration::ZERO;
    }
    Duration::from_secs((1u64 << (streak - 1).min(5)).min(30))
}

/// Retry/backoff bookkeeping of the event loop.
#[derive(Debug)]
struct Pace {
    /// resyncs in a row that failed or changed something (reset by a quiet, healthy one)
    streak: u32,
    /// earliest time the next event-triggered resync may run (damps fights over a filter)
    not_before: Instant,
    /// retry while something wanted is missing
    retry_at: Option<Instant>,
    /// ignore tc-only netlink batches until then (our own attach/detach)
    quiet_until: Instant,
}

impl Pace {
    fn new(now: Instant) -> Self {
        Pace { streak: 0, not_before: now, retry_at: None, quiet_until: now }
    }

    fn after(&mut self, out: Outcome, now: Instant) {
        if out.tc_changes > 0 {
            self.quiet_until = now + OWN_EVENT_QUIET;
        }
        if out.healthy && out.tc_changes == 0 {
            self.streak = 0;
        } else {
            self.streak = (self.streak + 1).min(16);
        }
        // a normal network switch (one resync with changes) adds no delay; repeated repairs do
        self.not_before = now + if self.streak >= 2 { backoff(self.streak - 1) } else { Duration::ZERO };
        self.retry_at = if out.healthy { None } else { Some(now + backoff(self.streak.max(1))) };
    }

    /// Should a batch of netlink events trigger a resync?
    fn wants_events(&self, d: &netlink::Drained, now: Instant) -> bool {
        d.msgs > 0 && (d.other || now >= self.quiet_until)
    }
}

enum LoopEnd {
    Signal,
    Stale(String),
    Error,
}

/// Size of our stderr (kited.log under the supervisor), when it is a regular file.
fn stderr_size() -> Option<u64> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(2, &mut st) } != 0 || (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return None;
    }
    Some(st.st_size as u64)
}

/// Block on signals and rtnetlink events; resync 700 ms after the last event of a burst (at most
/// 2 s after its first event), every 15 s regardless, and with backoff (1 s .. 30 s) while a
/// wanted uplink or lo has no filter. tc events caused by kited's own attach/detach are ignored.
fn event_loop(r: &mut Runner, first: Outcome) -> LoopEnd {
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut set);
        for s in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            libc::sigaddset(&mut set, s);
        }
        libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    let sfd = unsafe { libc::signalfd(-1, &set, libc::SFD_CLOEXEC) };
    let ev = match Nl::events(r.o.v6) {
        Ok(e) => Some(e),
        Err(e) => {
            log!("WARNING: cannot watch netlink events ({e}); uplink changes are picked up every 15 s only");
            None
        }
    };
    let stale_exit = (r.o.stale_exit > 0).then(|| Duration::from_secs(r.o.stale_exit));
    let mut pace = Pace::new(Instant::now());
    pace.after(first, Instant::now());
    let mut deadline: Option<Instant> = None;
    // first event of the current burst: a steady trickle of events (Wi-Fi scan results arrive as
    // link events) must not postpone the resync forever
    let mut burst: Option<Instant> = None;
    let mut next_periodic = Instant::now() + PERIODIC_RESYNC;
    let mut log_big_sent: Option<Instant> = None;
    loop {
        let now = Instant::now();
        // A problem that outlasted the backoff retries: first rebuild in process (fresh aya
        // objects), then, if it is still there, exit 9 for the supervisor (`--stale-exit`).
        match r.stale_since {
            None => r.rebuilt = false,
            Some(since) if !r.rebuilt && now.duration_since(since) >= REBUILD_AFTER => {
                r.rebuilt = true;
                let out = r.rebuild();
                pace.after(out, Instant::now());
                if r.stale_since.is_some() {
                    // a fresh period before giving up
                    r.stale_since = Some(Instant::now());
                }
                continue;
            }
            Some(since) => {
                if stale_exit.is_some_and(|l| r.rebuilt && now.duration_since(since) >= l) {
                    return LoopEnd::Stale(r.problem());
                }
            }
        }
        let due = |t: Option<Instant>| t.is_some_and(|t| now >= t);
        if due(deadline) || due(pace.retry_at) || (deadline.is_none() && now >= next_periodic) {
            if !due(deadline) && !due(pace.retry_at) {
                // periodic: also the moment to look at the log size
                if stderr_size().is_some_and(|s| s > LOG_CAP)
                    && log_big_sent.is_none_or(|t| now.duration_since(t) > Duration::from_secs(60))
                {
                    emit(r.o.json, json!({"event": "log_big"}));
                    log_big_sent = Some(now);
                }
            }
            deadline = None;
            burst = None;
            let out = r.resync();
            pace.after(out, Instant::now());
            next_periodic = Instant::now() + PERIODIC_RESYNC;
            // our own attach/detach just queued tc events: read them now, inside the quiet window
            if let Some(e) = &ev {
                let d = e.drain();
                if pace.wants_events(&d, Instant::now()) {
                    let n = Instant::now();
                    burst = Some(n);
                    deadline = Some((n + RESYNC_DEBOUNCE).max(pace.not_before));
                }
            }
            continue;
        }
        let mut fds = vec![libc::pollfd { fd: sfd, events: libc::POLLIN, revents: 0 }];
        if let Some(e) = &ev {
            fds.push(libc::pollfd { fd: e.raw_fd(), events: libc::POLLIN, revents: 0 });
        }
        let mut wake = next_periodic;
        let stale_wake =
            r.stale_since.and_then(|s| if !r.rebuilt { Some(s + REBUILD_AFTER) } else { stale_exit.map(|l| s + l) });
        for t in [deadline, pace.retry_at, stale_wake].into_iter().flatten() {
            wake = wake.min(t);
        }
        let timeout = wake.saturating_duration_since(now).as_millis().min(i32::MAX as u128) as i32;
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, timeout) };
        if rc < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            log!("poll: {}", std::io::Error::last_os_error());
            return LoopEnd::Error;
        }
        if fds[0].revents & libc::POLLIN != 0 {
            let mut info: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
            unsafe { libc::read(sfd, (&mut info as *mut libc::signalfd_siginfo).cast(), std::mem::size_of_val(&info)) };
            if info.ssi_signo == libc::SIGHUP as u32 {
                log!("SIGHUP: resync");
                let out = r.resync();
                pace.after(out, Instant::now());
                continue;
            }
            log!("signal {} received", info.ssi_signo);
            return LoopEnd::Signal;
        }
        if fds.len() > 1 && fds[1].revents & libc::POLLIN != 0 {
            let d = ev.as_ref().map(|e| e.drain()).unwrap_or_default();
            let now = Instant::now();
            // an interface just came up that has no filter yet: attach right away (no debounce),
            // so its first packets are already steered
            let new_up = d.up_links.iter().any(|i| !r.steer.attached().iter().any(|a| a.ifindex == *i));
            if pace.wants_events(&d, now) {
                let first = *burst.get_or_insert(now);
                let wait = if new_up { now } else { (now + RESYNC_DEBOUNCE).min(first + RESYNC_MAX_DELAY) };
                deadline = Some(wait.max(pace.not_before));
            }
        }
    }
}

/// Fork; the parent waits until the child reports ready (exit 0) or its error code.
fn daemonize(o: &Opts) -> Result<Option<std::fs::File>, Fail> {
    use std::io::Read;
    use std::os::fd::FromRawFd;
    let mut p = [0i32; 2];
    if unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(Fail::Error("pipe".into()));
    }
    match unsafe { libc::fork() } {
        -1 => Err(Fail::Error("fork failed".into())),
        0 => {
            unsafe {
                libc::close(p[0]);
                libc::setsid();
            }
            std::fs::create_dir_all(&o.run_dir).ok();
            let log = o.log_file.clone().unwrap_or_else(|| o.run_dir.join("kited.log"));
            let f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log)
                .map_err(|e| Fail::Error(format!("{}: {e}", log.display())))?;
            use std::os::fd::AsRawFd;
            let null = std::fs::File::open("/dev/null").map_err(|e| Fail::Error(e.to_string()))?;
            unsafe {
                libc::dup2(null.as_raw_fd(), 0);
                libc::dup2(f.as_raw_fd(), 1);
                libc::dup2(f.as_raw_fd(), 2);
            }
            Ok(Some(unsafe { std::fs::File::from_raw_fd(p[1]) }))
        }
        child => {
            unsafe { libc::close(p[1]) };
            let mut r = unsafe { std::fs::File::from_raw_fd(p[0]) };
            let mut s = String::new();
            let _ = r.read_to_string(&mut s);
            let (code, msg) = s.split_once(' ').unwrap_or((s.as_str(), ""));
            let code: i32 = code.trim().parse().unwrap_or(exit::ERROR);
            if code == 0 {
                if o.json {
                    println!("{}", json!({"event": "ready", "pid": child, "daemon": true}));
                } else {
                    println!("kited-ebpf running in the background (pid {child})");
                }
                std::process::exit(0);
            }
            eprintln!("kited: {}", if msg.is_empty() { "daemon failed to start (see log)" } else { msg });
            std::process::exit(code);
        }
    }
}

// ---------------------------------------------------------------- down / status / probe

fn down(o: &Opts) -> Result<(), Fail> {
    require_root()?;
    let st = State::load(&o.run_dir);
    if let Some(st) = &st {
        if st.pid != 0 && sys::pid_is_kited(st.pid) {
            log!("stopping pid {}", st.pid);
            unsafe { libc::kill(st.pid as i32, libc::SIGTERM) };
            let t0 = Instant::now();
            while sys::pid_is_kited(st.pid) && t0.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(100));
            }
            if sys::pid_is_kited(st.pid) {
                log!("pid {} did not exit, killing it", st.pid);
                unsafe { libc::kill(st.pid as i32, libc::SIGKILL) };
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
    // The daemon cleans up itself; this pass catches crashes/SIGKILL and is a no-op otherwise.
    let mut st = st.or_else(|| State::load(&o.run_dir)).unwrap_or_default();
    if st.table == 0 {
        st.table = o.table;
        st.rule_pref = o.rule_pref;
        st.steer_mark = o.steer_mark;
        st.pin_dir = o.pin_dir.display().to_string();
        if let Ok(mut n) = Nl::open() {
            st.lo_ifindex = lo_ifindex(&mut n).unwrap_or(1);
        }
        // no state file: also remove the optional rules/route a crashed run may have left
        let (pref, mark, table) = (st.rule_pref, st.steer_mark, st.table);
        st.extra_rules = [(libc::AF_INET, false), (libc::AF_INET6, true), (libc::AF_INET6, false)]
            .iter()
            .map(|&(f, iif_lo)| SavedRule { family: f as u8, pref, mark, table, iif_lo })
            .collect();
        st.route6_installed = true;
        st.fake6 = Some(fake6::orphan_record());
    }
    cleanup(&st, &o.run_dir);
    if o.json {
        println!("{}", json!({"down": true}));
    } else {
        println!("kited-ebpf is down");
    }
    Ok(())
}

fn status(o: &Opts) -> i32 {
    let st = State::load(&o.run_dir);
    let running = st.as_ref().is_some_and(|s| sys::pid_is_kited(s.pid));
    let port = st.as_ref().map(|s| s.port).unwrap_or(o.port);
    let (tcp_l, udp_l) = sys::listening(port);
    let listener6 = sys::listening6(port);
    let pin_dir = st.as_ref().map(|s| PathBuf::from(&s.pin_dir)).unwrap_or_else(|| o.pin_dir.clone());
    let counters = if running { steer::read_stats(&pin_dir) } else { Err("not running".into()) };
    let rule = st.as_ref().and_then(|s| {
        Nl::open().ok()?.rules4().ok().map(|rs| rs.iter().any(|r| r.table == s.table && r.fwmark == s.steer_mark))
    });
    // Network view right now, to compare with what kited attached (network-switch problems):
    // which uplinks kited should steer (every interface with an IPv4 default route), which one is
    // Android's default network, per attached uplink whether the interface still has that ifindex
    // and our filter is really on its egress, and every wanted uplink (and lo) without a filter.
    let mut net = serde_json::Value::Null;
    let mut uplink_check = Vec::<serde_json::Value>::new();
    let mut missing = Vec::<serde_json::Value>::new();
    let mut lo_present: Option<bool> = None;
    let mut shared_check = Vec::<serde_json::Value>::new();
    if let Ok(mut n) = Nl::open() {
        if let (Ok(l), Ok(r), Ok(ru)) = (n.links(), n.routes4(), n.rules4()) {
            let mode = st.as_ref().map(|s| IfaceMode::parse(&s.ifaces_mode)).unwrap_or(IfaceMode::Auto);
            let dn: Vec<String> = st
                .as_ref()
                .filter(|_| running)
                .map(|s| sys::pick_downstream(&s.shared_patterns, &l, &sys::default_ifaces(&l, &r, &ru)))
                .unwrap_or_default();
            let mut want = sys::pick_uplinks(&mode, &l, &r, &ru, &dn);
            if st.as_ref().filter(|_| running).is_some_and(|s| s.fake6.is_some())
                && l.iter().any(|x| x.name == FAKE6_IFNAME)
            {
                want.push(FAKE6_IFNAME.to_string());
            }
            let rule = sys::android_default_rule(&ru, &r);
            net = json!({
                "default_rule_pref": rule.map(|x| x.1),
                "default_table": rule.map(|x| x.0),
                "default_ifaces": sys::default_ifaces(&l, &r, &ru),
                "want_ifaces": want.iter().map(|w| json!({
                    "ifname": w, "ifindex": l.iter().find(|x| &x.name == w).map(|x| x.index),
                })).collect::<Vec<_>>(),
            });
            if let Some(s) = st.as_ref().filter(|_| running) {
                // either lo program (the IPv6 one when the IPv6 feature is ready)
                lo_present = [kited_common::PROG_LO_INGRESS, kited_common::PROG_LO_INGRESS6]
                    .iter()
                    .map(|p| steer::present(s.lo_ifindex, aya::programs::tc::TcAttachType::Ingress, p))
                    .reduce(|a, b| match (a, b) {
                        (Some(x), Some(y)) => Some(x || y),
                        _ => None,
                    })
                    .flatten();
                for a in &s.shared {
                    let now = l.iter().find(|x| x.name == a.ifname);
                    let present =
                        now.and_then(|x| steer::present(x.index, aya::programs::tc::TcAttachType::Ingress, &a.prog));
                    shared_check.push(json!({
                        "ifname": a.ifname, "prog": a.prog, "attached_ifindex": a.ifindex,
                        "ifindex_now": now.map(|x| x.index), "filter_present": present,
                        "ok": now.is_some_and(|x| x.index == a.ifindex) && present == Some(true),
                    }));
                }
                for w in want.iter().filter(|w| !s.attached.iter().any(|a| &a.ifname == *w)) {
                    let rec = s.missing.iter().find(|m| &m.ifname == w);
                    missing.push(json!({
                        "ifname": w,
                        "since_unix": rec.map(|m| m.since_unix),
                        "conflict": rec.map(|m| m.conflict),
                        "error": rec.map(|m| m.error.clone()),
                    }));
                }
            }
            if let Some(s) = st.as_ref().filter(|_| running) {
                for a in &s.attached {
                    let now = l.iter().find(|x| x.name == a.ifname);
                    let prog = a.egress_prog();
                    let present =
                        now.and_then(|x| steer::present(x.index, aya::programs::tc::TcAttachType::Egress, &prog));
                    uplink_check.push(json!({
                        "ifname": a.ifname,
                        "attached_ifindex": a.ifindex,
                        "ifindex_now": now.map(|x| x.index),
                        "filter_present": present,
                        "wanted": want.contains(&a.ifname),
                        "ok": now.is_some_and(|x| x.index == a.ifindex) && present == Some(true) && want.contains(&a.ifname),
                    }));
                }
            }
        }
    }
    let sysctls: serde_json::Map<String, serde_json::Value> =
        [sys::SYSCTL_LO_ACCEPT_LOCAL, sys::SYSCTL_LO_RP_FILTER, sys::SYSCTL_ALL_RP_FILTER]
            .iter()
            .map(|p| (p.trim_start_matches("/proc/sys/net/ipv4/").to_string(), json!(sys::read_sysctl(p))))
            .collect();
    let v = json!({
        "version": VERSION,
        "running": running,
        "pid": st.as_ref().filter(|_| running).map(|s| s.pid),
        "started_unix": st.as_ref().filter(|_| running).map(|s| s.started_unix),
        "stale_state": st.is_some() && !running,
        "ifaces": st.as_ref().filter(|_| running).map(|s| s.attached.clone()).unwrap_or_default(),
        "listener": {"port": port, "tcp": tcp_l, "udp": udp_l},
        "rule_present": rule,
        "network": net,
        "uplink_check": uplink_check,
        "missing": missing,
        "lo_filter_present": lo_present,
        "healthy": running && missing.is_empty() && lo_present != Some(false)
            && uplink_check.iter().all(|c| c["ok"].as_bool() == Some(true)),
        "default_network": st.as_ref().filter(|_| running).map(|s| s.default_network.clone()),
        "features": st.as_ref().filter(|_| running).map(|s| s.features.clone()),
        "shared": shared_check,
        "shared_missing": st.as_ref().filter(|_| running).map(|s| s.shared_missing.clone()).unwrap_or_default(),
        "uid_count": st.as_ref().filter(|_| running).map(|s| s.uid_count),
        "fake6": st.as_ref().filter(|_| running).and_then(|s| s.fake6.clone()),
        "listener6": {"tcp": listener6.0, "udp": listener6.1},
        "sysctls": sysctls,
        "counters": counters.as_ref().ok(),
        "counters_error": counters.as_ref().err(),
        "config": st.as_ref().map(|s| json!({
            "proxy": format!("{}:{}", s.proxy_ip, s.port),
            "core_mark": format!("{:#x}", s.core_mark),
            "steer_mark": format!("{:#x}", s.steer_mark),
            "table": s.table, "rule_pref": s.rule_pref, "ifaces_mode": s.ifaces_mode,
            "tcp": s.tcp, "udp": s.udp, "skip_dns": s.skip_dns, "bypass": s.bypass,
        })),
    });
    if o.json {
        println!("{v}");
    } else {
        println!("kited-ebpf {VERSION}: {}", if running { "RUNNING" } else { "not running" });
        if let Some(s) = st.as_ref().filter(|_| running) {
            println!(
                "  pid {}  proxy {}:{}  core-mark {:#x}  steer-mark {:#x}  table {}",
                s.pid, s.proxy_ip, s.port, s.core_mark, s.steer_mark, s.table
            );
            let ifs: Vec<String> = s
                .attached
                .iter()
                .map(|a| format!("{} ({:?}, prio {}, {})", a.ifname, a.kind, a.prio, a.egress_prog()))
                .collect();
            println!("  uplinks: {}", if ifs.is_empty() { "none".into() } else { ifs.join(", ") });
            for (k, v) in &s.features {
                let name = match k.as_str() {
                    "uid" => "per-app selection",
                    "v6" => "IPv6",
                    "shared" => "hotspot/USB tethering",
                    "shared6" => "hotspot clients' IPv6",
                    "fake6" => "fake IPv6",
                    _ => k,
                };
                println!("  feature {name}: {v}");
            }
            if let Some(f) = &s.fake6 {
                println!(
                    "  fake IPv6: {}#{} {} default route in table(s) {:?} (metric {})",
                    f.ifname, f.ifindex, f.addr, f.tables, f.metric
                );
            }
            if s.features.get("uid").is_some_and(|v| v == "active") {
                println!("  per-app uids: {}", s.uid_count);
            }
            if !s.shared_patterns.is_empty() {
                let d: Vec<String> = shared_check
                    .iter()
                    .map(|c| {
                        format!(
                            "{} ({}){}",
                            c["ifname"].as_str().unwrap_or("?"),
                            c["prog"].as_str().unwrap_or("?"),
                            if c["ok"].as_bool() == Some(true) { "" } else { "  <-- STALE" }
                        )
                    })
                    .collect();
                println!(
                    "  hotspot/USB interfaces ({}): {}",
                    s.shared_patterns.join(" "),
                    if d.is_empty() { "none up".into() } else { d.join(", ") }
                );
                for m in &s.shared_missing {
                    println!("  downstream {}: wanted but NOT attached ({})  <-- STALE", m.ifname, m.error);
                }
            }
            println!("  ip rule present: {}", rule.map(|b| b.to_string()).unwrap_or("?".into()));
            if lo_present == Some(false) {
                println!("  lo ingress filter: MISSING (steered packets cannot reach the core)  <-- STALE");
            }
            for m in &missing {
                println!(
                    "  uplink {}: wanted but NOT attached{}  <-- STALE",
                    m["ifname"].as_str().unwrap_or("?"),
                    match m["error"].as_str() {
                        Some(e) => format!(
                            " ({}{e}; since {})",
                            if m["conflict"].as_bool() == Some(true) { "conflict: " } else { "" },
                            m["since_unix"]
                        ),
                        None => " (not tried yet)".into(),
                    }
                );
            }
            for c in &uplink_check {
                println!(
                    "  uplink {}: attached ifindex {} / now {} / filter on egress {} / wanted {}{}",
                    c["ifname"].as_str().unwrap_or("?"),
                    c["attached_ifindex"],
                    c["ifindex_now"],
                    c["filter_present"],
                    c["wanted"],
                    if c["ok"].as_bool() == Some(true) { "" } else { "  <-- STALE" }
                );
            }
            println!(
                "  default network (kited): {}",
                if s.default_network.is_empty() { "none" } else { &s.default_network }
            );
            println!("  network now: {net}");
            println!("  sysctls: {}", serde_json::Value::Object(sysctls.clone()));
        } else if st.is_some() {
            println!("  stale state file from a crashed run: run 'kited-ebpf down'");
        }
        println!("  listener on {port}: tcp={tcp_l} udp={udp_l} (IPv6: tcp={} udp={})", listener6.0, listener6.1);
        match &counters {
            Ok(c) => {
                for (k, v) in c {
                    println!("  {k:<22} {v}");
                }
            }
            Err(e) if running => println!("  counters unavailable: {e}"),
            Err(_) => {}
        }
    }
    if running {
        exit::OK
    } else {
        exit::NOT_RUNNING
    }
}

fn probe(o: &Opts) -> i32 {
    let mut checks: Vec<serde_json::Value> = Vec::new();
    let mut fatal = None::<i32>;
    let mut add = |name: &str, ok: bool, critical: bool, detail: String, code: i32| {
        checks.push(json!({"name": name, "ok": ok, "critical": critical, "detail": detail}));
        if critical && !ok && fatal.is_none() {
            fatal = Some(code);
        }
    };
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    unsafe { libc::uname(&mut uts) };
    let rel = unsafe { std::ffi::CStr::from_ptr(uts.release.as_ptr()) }.to_string_lossy().into_owned();
    let mach = unsafe { std::ffi::CStr::from_ptr(uts.machine.as_ptr()) }.to_string_lossy().into_owned();
    add("kernel", true, false, format!("{rel} {mach}"), 0);
    let root = unsafe { libc::geteuid() } == 0;
    add("root", root, true, format!("euid {}", unsafe { libc::geteuid() }), exit::PERMISSION);
    add("bpffs", Path::new("/sys/fs/bpf").is_dir(), false, "/sys/fs/bpf (needed for status counters)".into(), 0);
    if sys::lpm_risk(&rel) {
        add(
            "lpm_kernel",
            false,
            false,
            format!("kernel {rel} is in 6.6.0-6.6.46: LPM map updates may fault on UBSAN/FORTIFY builds (KITED_BYPASS is an LPM trie)"),
            0,
        );
    }
    match steer::load() {
        Ok((_, res)) => {
            add("bpf_load", true, true, "base tc programs loaded and passed the verifier".into(), 0);
            let all = steer::Wants { uid: true, v6: true, shared: true };
            let c = steer::choose(all, &res);
            for (name, r, what) in [
                ("feature_uid", &c.uid, "per-app selection"),
                ("feature_v6", &c.v6, "IPv6"),
                ("feature_shared", &c.shared, "hotspot/USB tethering"),
                ("feature_shared6", &c.shared6, "hotspot clients' IPv6"),
            ] {
                let (ok, d) = match r {
                    Ready::Failed(e) => (false, format!("{what}: program rejected ({e})")),
                    _ => (true, format!("{what}: programs loaded")),
                };
                add(name, ok, false, d, 0);
            }
        }
        Err(e) => {
            let code = e.code();
            add(
                "bpf_load",
                false,
                true,
                e.msg().to_string(),
                if code == exit::PERMISSION { code } else { exit::UNSUPPORTED },
            );
        }
    }
    if root {
        let lo = Nl::open().ok().and_then(|mut n| lo_ifindex(&mut n).ok());
        match lo.map(steer::ensure_clsact) {
            Some(Ok(created)) => {
                let how = if created { "added (empty, left in place)" } else { "already present" };
                add("clsact_lo", true, true, format!("clsact on lo {how}"), 0);
                let lo = lo.unwrap_or(1);
                let other = steer::foreign_at(lo, aya::programs::tc::TcAttachType::Ingress, o.tc_prio);
                add(
                    "tc_prio_lo_ingress_free",
                    other.is_none(),
                    true,
                    match &other {
                        Some(f) => format!("tc prio {} on lo ingress is used by {f}", o.tc_prio),
                        None => format!("tc prio {} on lo ingress is free", o.tc_prio),
                    },
                    exit::CONFLICT,
                );
            }
            Some(Err(e)) => add("clsact_lo", false, true, e.msg().to_string(), exit::UNSUPPORTED),
            None => add("clsact_lo", false, true, "no lo".into(), exit::UNSUPPORTED),
        }
    }
    if o.fake6.is_some() && o.v6 && root {
        // IPV6_FAKE needs a dummy link: create a throw-away one and delete it again
        const PROBE_IF: &str = "kitedprobe6";
        let r = Nl::open().and_then(|mut n| {
            let added = n.add_dummy_link(PROBE_IF);
            if let Some(l) = n.links().ok().and_then(|ls| ls.into_iter().find(|l| l.name == PROBE_IF)) {
                let _ = n.del_link(l.index);
            }
            added.or_else(|e| if e.raw_os_error() == Some(libc::EEXIST) { Ok(()) } else { Err(e) })
        });
        add(
            "dummy_link",
            r.is_ok(),
            false,
            match &r {
                Ok(()) => "dummy links can be created (fake IPv6)".into(),
                Err(e) => format!("cannot create a dummy link: {e} (fake IPv6 stays off; CONFIG_DUMMY?)"),
            },
            0,
        );
    }
    for p in
        [sys::SYSCTL_LO_ACCEPT_LOCAL, sys::SYSCTL_LO_RP_FILTER, sys::SYSCTL_ALL_RP_FILTER, sys::SYSCTL_FWMARK_ACCEPT]
    {
        add(p.trim_start_matches("/proc/sys/"), true, false, sys::read_sysctl(p).unwrap_or_else(|| "?".into()), 0);
    }
    let (t, u) = sys::listening(o.port);
    add("listener", t, false, format!("port {}: tcp={t} udp={u}", o.port), 0);
    if o.v6 {
        let (t6, u6) = sys::listening6(o.port);
        add("listener6", t6, false, format!("[::]:{}: tcp={t6} udp={u6} (IPv6 needs it)", o.port), 0);
    }
    if let Ok(mut n) = Nl::open() {
        if let (Ok(l), Ok(r), Ok(ru)) = (n.links(), n.routes4(), n.rules4()) {
            let ifs = sys::pick_ifaces(&o.ifaces, &l, &r, &ru);
            add(
                "uplinks",
                !ifs.is_empty(),
                false,
                format!(
                    "{} -> {:?} (android default table: {:?})",
                    o.ifaces.describe(),
                    ifs,
                    sys::android_default_rule(&ru, &r)
                ),
                0,
            );
            // Another tc program at our priority on the default network's interface means another
            // transparent proxy (or tool) is active: refuse. On the other uplinks it is only a
            // warning: kited steers the rest and reports that one (status / last_error).
            let dflt = sys::default_ifaces(&l, &r, &ru);
            for name in &ifs {
                let Some(link) = l.iter().find(|x| &x.name == name) else { continue };
                let other = steer::foreign_at(link.index, aya::programs::tc::TcAttachType::Egress, o.tc_prio);
                add(
                    &format!("tc_prio_{name}_egress_free"),
                    other.is_none(),
                    dflt.contains(name) || matches!(o.ifaces, IfaceMode::List(_)),
                    match &other {
                        Some(f) => format!("tc prio {} on {name} egress is used by {f}", o.tc_prio),
                        None => format!("tc prio {} on {name} egress is free", o.tc_prio),
                    },
                    exit::CONFLICT,
                );
            }
            let busy: Vec<String> = ru
                .iter()
                .filter(|x| x.fwmark & o.steer_mark != 0 && x.table != o.table)
                .map(|x| format!("pref {} fwmark {:#x}/{:#x} lookup {}", x.prio, x.fwmark, x.fwmask, x.table))
                .collect();
            add(
                "steer_mark_unused",
                busy.is_empty(),
                true,
                if busy.is_empty() {
                    format!("no other ip rule matches fwmark bit {:#x}", o.steer_mark)
                } else {
                    format!("other ip rules use fwmark bit {:#x}: {}", o.steer_mark, busy.join("; "))
                },
                exit::CONFLICT,
            );
        }
    }
    let ok = fatal.is_none();
    if o.json {
        println!("{}", json!({"version": VERSION, "ok": ok, "checks": checks}));
    } else {
        for c in &checks {
            println!(
                "[{}] {:<34} {}",
                if c["ok"].as_bool().unwrap() {
                    " ok "
                } else if c["critical"].as_bool().unwrap() {
                    "FAIL"
                } else {
                    "warn"
                },
                c["name"].as_str().unwrap(),
                c["detail"].as_str().unwrap()
            );
        }
        println!("{}", if ok { "probe: OK" } else { "probe: NOT SUPPORTED" });
    }
    fatal.unwrap_or(exit::OK)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let o = match parse_args(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("kited: {e}\n\n{USAGE}");
            std::process::exit(exit::USAGE);
        }
    };
    let code = match o.cmd.as_str() {
        "" | "help" => {
            print!("{USAGE}");
            if o.cmd.is_empty() {
                exit::USAGE
            } else {
                exit::OK
            }
        }
        "version" => {
            if o.json {
                println!("{}", json!({"version": VERSION}));
            } else {
                println!("kited-ebpf {VERSION}");
            }
            exit::OK
        }
        "status" => status(&o),
        "probe" => probe(&o),
        "down" => match down(&o) {
            Ok(()) => exit::OK,
            Err(e) => {
                log!("{}", e.msg());
                e.code()
            }
        },
        "up" => {
            let mut pipe = None;
            if o.daemon {
                if let Err(e) = require_root() {
                    eprintln!("kited: {}", e.msg());
                    std::process::exit(e.code());
                }
                match daemonize(&o) {
                    Ok(p) => pipe = p,
                    Err(e) => {
                        eprintln!("kited: {}", e.msg());
                        std::process::exit(e.code());
                    }
                }
            }
            let mut report = |r: Result<&State, &Fail>| {
                if let Some(mut f) = pipe.take() {
                    use std::io::Write;
                    let line = match r {
                        Ok(_) => "0".to_string(),
                        Err(e) => format!("{} {}", e.code(), e.msg()),
                    };
                    let _ = f.write_all(line.as_bytes());
                }
            };
            match up(o.clone(), &mut report) {
                Ok(()) => exit::OK,
                Err(e) => {
                    log!("{}", e.msg());
                    report(Err(&e));
                    if o.json {
                        println!("{}", json!({"event": "error", "code": e.code(), "message": e.msg()}));
                    }
                    e.code()
                }
            }
        }
        other => {
            eprintln!("kited: unknown command {other}\n\n{USAGE}");
            exit::USAGE
        }
    };
    std::process::exit(code);
}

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
        assert_eq!(parse_u32("0x10").unwrap(), 16);
    }
}

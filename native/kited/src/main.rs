//! kited: the eBPF data plane of the Concord TProxy module (concord-kite). Sends local IPv4
//! TCP/UDP into the concord core's tproxy listener with tc eBPF (no iptables TPROXY). The module
//! (scripts/ebpf.sh) starts, supervises and stops it. See README.md for the interface contract
//! (commands, flags, JSON, exit codes) and ebpf/src/main.rs for the kernel side.
mod cidr;
mod netlink;
mod steer;
mod sys;

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use kited_common::{Config, FLAG_SKIP_DNS, FLAG_TCP, FLAG_UDP};
use serde_json::json;

use crate::cidr::Cidr4;
use crate::netlink::Nl;
use crate::steer::{Kind, Steer};
use crate::sys::{IfaceMode, State};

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
  --ifaces auto|LIST  uplinks (default auto = Android default network; LIST = wlan0,rmnet_data0)
  --bypass-cidr LIST  extra destinations to leave alone (repeatable, comma separated)
  --no-default-bypass do not add the reserved ranges and default DNS upstreams
  --steer-dns         also steer port 53 (default: system DNS untouched)
  --no-tcp / --no-udp leave that protocol alone
  --tc-prio N         tc filter priority (default 1); refused if another filter uses it
  --allow-no-listener start even if nothing listens on --port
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
    daemon: bool,
    log_file: Option<PathBuf>,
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
        daemon: false,
        log_file: None,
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
            "--daemon" => o.daemon = true,
            "--log" => o.log_file = Some(val(a)?.into()),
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
        }
    }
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
                let k = steer::detach_by_name(l.index, l.name == "lo");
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

// ---------------------------------------------------------------- up

struct Runner {
    o: Opts,
    st: State,
    steer: Steer,
    /// last logged uplink decision, so every change (and only a change) reaches the log
    last_choice: String,
}

impl Runner {
    fn save(&mut self) {
        self.st.attached = self.steer.attached();
        if let Err(e) = self.st.save(&self.o.run_dir) {
            log!("writing state: {e}");
        }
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
        self.save();
        Ok(())
    }

    /// Re-read links/addresses/routes/rules and converge attachments to the wanted uplinks.
    fn resync(&mut self) {
        let mut n = match Nl::open() {
            Ok(n) => n,
            Err(e) => return log!("resync: netlink: {e}"),
        };
        let (Ok(links), Ok(routes), Ok(rules), Ok(addrs)) = (n.links(), n.routes4(), n.rules4(), n.addrs4()) else {
            return log!("resync: netlink dump failed, will retry on the next event");
        };
        let local: BTreeSet<Ipv4Addr> = addrs.iter().map(|(_, a)| *a).collect();
        if let Err(e) = self.steer.set_local(&local) {
            log!("updating local addresses: {}", e.msg());
        }
        // keep our rule/route even if something flushed them
        let rule_ok = rules
            .iter()
            .any(|r| r.prio == self.o.rule_pref && r.table == self.o.table && r.fwmark == self.o.steer_mark);
        if !rule_ok && n.add_rule(self.o.rule_pref, self.o.steer_mark, self.o.table).is_ok() {
            log!("ip rule was missing, re-added");
        }
        let route_ok = routes.iter().any(|r| r.table == self.o.table && r.dst_len == 0 && r.rtype == 2);
        if !route_ok && n.add_local_route(self.o.table, self.st.lo_ifindex).is_ok() {
            log!("local route was missing, re-added");
        }

        // The sysctls steered packets need on lo: if something reset them, steered packets fail
        // fib_validate_source and are dropped (no connectivity until kited is restarted).
        if self.st.rule_installed {
            self.recheck_sysctls();
        }

        // an interface re-created under the same name (Wi-Fi HAL, network switch) has a new
        // ifindex and none of our filters: forget the old attachment so it is attached again
        let mut changed = self.steer.forget_stale(&links) > 0;
        // what the kernel really has, not what we remember (someone may have deleted a filter)
        self.steer.verify_kernel();

        let want: BTreeSet<String> = sys::pick_ifaces(&self.o.ifaces, &links, &routes, &rules).into_iter().collect();
        let choice = match &self.o.ifaces {
            IfaceMode::Auto => {
                let ifs: Vec<String> = want
                    .iter()
                    .map(|n| format!("{n}#{}", links.iter().find(|l| &l.name == n).map(|l| l.index).unwrap_or(0)))
                    .collect();
                match sys::android_default_rule(&rules, &routes) {
                    Some((t, p)) => format!("default network: rule pref {p} -> table {t} -> {ifs:?}"),
                    None => format!("default network: no netd default rule, main table -> {ifs:?}"),
                }
            }
            IfaceMode::List(_) => format!("uplinks (fixed list): {want:?}"),
        };
        if choice != self.last_choice {
            log!("{choice}");
            self.last_choice = choice;
        }
        let have = self.steer.attached_names();
        if want == have {
            self.save();
            if changed && self.o.json {
                println!("{}", json!({"event": "ifaces", "ifaces": self.steer.attached_names()}));
            }
            return;
        }
        changed = true;
        for gone in have.difference(&want) {
            self.steer.detach_uplink(gone);
        }
        for new in want.difference(&have) {
            let Some(l) = links.iter().find(|l| &l.name == new) else { continue };
            if let Err(e) = self.steer.attach_uplink(&l.name, l.index, Kind::from_hwtype(l.hwtype)) {
                log!("ERROR attaching {}: {} (this uplink is NOT steered)", l.name, e.msg());
                if self.o.json {
                    println!(
                        "{}",
                        json!({"event": "attach_error", "ifname": l.name, "code": e.code(), "message": e.msg()})
                    );
                }
            }
        }
        if want.is_empty() {
            log!("no uplink right now (offline?); waiting for a default network");
        }
        self.save();
        if changed && self.o.json {
            println!("{}", json!({"event": "ifaces", "ifaces": self.steer.attached_names()}));
        }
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
        // filters left by a run whose state file is gone
        cleanup(&State::default(), &o.run_dir);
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
    let steer = Steer::new(o.bpf_config(lo), &bypass, o.tc_prio)?;
    log!("eBPF programs loaded and verified");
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
        ..Default::default()
    };
    let mut r = Runner { o: o.clone(), st, steer, last_choice: String::new() };
    r.save();

    let res = (|| -> Result<(), Fail> {
        match r.steer.pin(&r.o.pin_dir) {
            Ok(()) => r.st.pinned = true,
            Err(e) => log!("WARNING: pinning maps failed ({e}); 'status' will not show counters"),
        }
        r.setup_routing()?;
        r.st.lo_clsact_created = steer::ensure_clsact(lo)?;
        r.save();
        r.steer.attach_lo(lo)?;
        // Uplinks present at start must attach, or `up` fails (a taken tc priority = exit 8).
        // Later uplinks (network switches) are attached by resync, which only logs failures.
        let mut n = nl()?;
        let (links, routes, rules, addrs) = match (n.links(), n.routes4(), n.rules4(), n.addrs4()) {
            (Ok(l), Ok(rt), Ok(ru), Ok(ad)) => (l, rt, ru, ad),
            _ => return Err(Fail::Error("netlink dump failed".into())),
        };
        // the phone's own addresses first, so replies to apps are never taken for new flows
        let local: BTreeSet<Ipv4Addr> = addrs.iter().map(|(_, a)| *a).collect();
        r.steer.set_local(&local)?;
        for name in sys::pick_ifaces(&r.o.ifaces, &links, &routes, &rules) {
            if let Some(l) = links.iter().find(|l| l.name == name) {
                r.steer.attach_uplink(&l.name, l.index, Kind::from_hwtype(l.hwtype))?;
            }
        }
        r.resync();
        Ok(())
    })();
    if let Err(e) = res {
        r.steer.detach_all();
        let st = r.st.clone();
        drop(r);
        cleanup(&st, &o.run_dir);
        return Err(e);
    }
    log!(
        "up: proxy {}:{} core-mark {:#x} steer-mark {:#x} uplinks {:?}",
        o.proxy_ip,
        o.port,
        o.core_mark,
        o.steer_mark,
        r.steer.attached_names()
    );
    ready(Ok(&r.st));
    if o.json {
        println!("{}", json!({"event": "ready", "pid": r.st.pid, "ifaces": r.steer.attached_names()}));
    }
    event_loop(&mut r);
    log!("shutting down");
    r.steer.detach_all();
    let st = r.st.clone();
    drop(r);
    cleanup(&st, &o.run_dir);
    if o.json {
        println!("{}", json!({"event": "down"}));
    }
    log!("down");
    Ok(())
}

/// Quiet time after a netlink event before resyncing.
const RESYNC_DEBOUNCE: Duration = Duration::from_millis(700);
/// Longest a resync waits after the first event of a burst, however many events follow.
const RESYNC_MAX_DELAY: Duration = Duration::from_secs(2);
/// Resync without any event this often (catches missed events; logs only changes).
const PERIODIC_RESYNC: Duration = Duration::from_secs(15);

/// Block on signals and rtnetlink events; resync 700 ms after the last event of a burst (at most
/// 2 s after its first event) and every 15 s regardless.
fn event_loop(r: &mut Runner) {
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
    let ev = match Nl::events() {
        Ok(e) => Some(e),
        Err(e) => {
            log!("WARNING: cannot watch netlink events ({e}); uplink changes will not be followed");
            None
        }
    };
    let mut deadline: Option<Instant> = None;
    // first event of the current burst: a steady trickle of events (Wi-Fi scan results arrive as
    // link events) must not postpone the resync forever
    let mut burst: Option<Instant> = None;
    let mut next_periodic = Instant::now() + PERIODIC_RESYNC;
    loop {
        if deadline.is_none() && Instant::now() >= next_periodic {
            // safety net for missed or overflowed netlink events
            r.resync();
            next_periodic = Instant::now() + PERIODIC_RESYNC;
            continue;
        }
        let mut fds = vec![libc::pollfd { fd: sfd, events: libc::POLLIN, revents: 0 }];
        if let Some(e) = &ev {
            fds.push(libc::pollfd { fd: e.raw_fd(), events: libc::POLLIN, revents: 0 });
        }
        let wake = deadline.map_or(next_periodic, |d| d.min(next_periodic));
        let timeout = wake.saturating_duration_since(Instant::now()).as_millis() as i32;
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, timeout) };
        if rc < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            log!("poll: {}", std::io::Error::last_os_error());
            return;
        }
        if fds[0].revents & libc::POLLIN != 0 {
            let mut info: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
            unsafe { libc::read(sfd, (&mut info as *mut libc::signalfd_siginfo).cast(), std::mem::size_of_val(&info)) };
            if info.ssi_signo == libc::SIGHUP as u32 {
                log!("SIGHUP: resync");
                r.resync();
                continue;
            }
            log!("signal {} received", info.ssi_signo);
            return;
        }
        if fds.len() > 1 && fds[1].revents & libc::POLLIN != 0 {
            ev.as_ref().map(|e| e.drain());
            let now = Instant::now();
            let first = *burst.get_or_insert(now);
            deadline = Some((now + RESYNC_DEBOUNCE).min(first + RESYNC_MAX_DELAY));
            continue;
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            deadline = None;
            burst = None;
            r.resync();
            next_periodic = Instant::now() + PERIODIC_RESYNC;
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
    let pin_dir = st.as_ref().map(|s| PathBuf::from(&s.pin_dir)).unwrap_or_else(|| o.pin_dir.clone());
    let counters = if running { steer::read_stats(&pin_dir) } else { Err("not running".into()) };
    let rule = st.as_ref().and_then(|s| {
        Nl::open().ok()?.rules4().ok().map(|rs| rs.iter().any(|r| r.table == s.table && r.fwmark == s.steer_mark))
    });
    // Network view right now, to compare with what kited attached (network-switch problems):
    // which uplink(s) Android's default network uses, and per attached uplink whether the
    // interface still has that ifindex and our filter is really on its egress.
    let mut net = serde_json::Value::Null;
    let mut uplink_check = Vec::<serde_json::Value>::new();
    if let Ok(mut n) = Nl::open() {
        if let (Ok(l), Ok(r), Ok(ru)) = (n.links(), n.routes4(), n.rules4()) {
            let mode = st.as_ref().map(|s| IfaceMode::parse(&s.ifaces_mode)).unwrap_or(IfaceMode::Auto);
            let want = sys::pick_ifaces(&mode, &l, &r, &ru);
            let rule = sys::android_default_rule(&ru, &r);
            net = json!({
                "default_rule_pref": rule.map(|x| x.1),
                "default_table": rule.map(|x| x.0),
                "want_ifaces": want.iter().map(|w| json!({
                    "ifname": w, "ifindex": l.iter().find(|x| &x.name == w).map(|x| x.index),
                })).collect::<Vec<_>>(),
            });
            if let Some(s) = st.as_ref().filter(|_| running) {
                for a in &s.attached {
                    let now = l.iter().find(|x| x.name == a.ifname);
                    let prog = match a.kind {
                        Kind::Eth => kited_common::PROG_EGRESS_ETH,
                        Kind::Rawip => kited_common::PROG_EGRESS_RAWIP,
                    };
                    let present =
                        now.and_then(|x| steer::present(x.index, aya::programs::tc::TcAttachType::Egress, prog));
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
            let ifs: Vec<String> =
                s.attached.iter().map(|a| format!("{} ({:?}, prio {})", a.ifname, a.kind, a.prio)).collect();
            println!("  uplinks: {}", if ifs.is_empty() { "none".into() } else { ifs.join(", ") });
            println!("  ip rule present: {}", rule.map(|b| b.to_string()).unwrap_or("?".into()));
            for c in &uplink_check {
                println!(
                    "  uplink {}: attached ifindex {} / now {} / filter on egress {} / default network {}{}",
                    c["ifname"].as_str().unwrap_or("?"),
                    c["attached_ifindex"],
                    c["ifindex_now"],
                    c["filter_present"],
                    c["wanted"],
                    if c["ok"].as_bool() == Some(true) { "" } else { "  <-- STALE" }
                );
            }
            println!("  default network now: {net}");
            println!("  sysctls: {}", serde_json::Value::Object(sysctls.clone()));
        } else if st.is_some() {
            println!("  stale state file from a crashed run: run 'kited-ebpf down'");
        }
        println!("  listener on {port}: tcp={tcp_l} udp={udp_l}");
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
    match steer::load() {
        Ok(_) => add("bpf_load", true, true, "3 tc programs loaded and passed the verifier".into(), 0),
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
    for p in
        [sys::SYSCTL_LO_ACCEPT_LOCAL, sys::SYSCTL_LO_RP_FILTER, sys::SYSCTL_ALL_RP_FILTER, sys::SYSCTL_FWMARK_ACCEPT]
    {
        add(p.trim_start_matches("/proc/sys/"), true, false, sys::read_sysctl(p).unwrap_or_else(|| "?".into()), 0);
    }
    let (t, u) = sys::listening(o.port);
    add("listener", t, false, format!("port {}: tcp={t} udp={u}", o.port), 0);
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
            for name in &ifs {
                let Some(link) = l.iter().find(|x| &x.name == name) else { continue };
                let other = steer::foreign_at(link.index, aya::programs::tc::TcAttachType::Egress, o.tc_prio);
                add(
                    &format!("tc_prio_{name}_egress_free"),
                    other.is_none(),
                    true,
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

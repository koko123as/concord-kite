//! The eBPF data plane, the module's only data plane since r8-fix29, as concordd sees it now that
//! the concord core runs it (the core loads and attaches it with the `ebpf:` section of its
//! profile and shows it as `GET /ebpf` on its external controller; there is no kited process and
//! no `concordd ebpf run` supervisor any more):
//!
//!   concordd ebpf status        the core's data plane (`GET /ebpf`: attached hooks, unsteered
//!                               interfaces, features, last error), the helper rules' state, the
//!                               settings eBPF mode ignores
//!   concordd ebpf diag          status plus the network view (ip rules, routes, tc filters, the
//!                               core's last eBPF events and log lines)
//!   concordd service rules up   (internal: service start, the supervisor, the panel) the other
//!                               transparent proxies check, the helper netfilter rules, then waits
//!                               until the core reports its data plane running and applies what it
//!                               reports (feature fallbacks, FAIL_MODE=closed guard)
//!   concordd service rules down the helper rules (and, once after an upgrade from a version with
//!                               the iptables data plane, its leftovers)
//!
//! While the helper rules are up, the daemon (`concordd serve`, `watch.rs`) reads `GET /ebpf`
//! every few seconds and rebuilds from it what kited's JSON events drove before: the
//! FAIL_MODE=closed guard (an unsteered uplink blocked by interface, everything while lo is not
//! hooked or the core's data plane is not running), run/last_error while an uplink is not
//! steered, and the optional features' fallbacks.
//!
//! The helper netfilter rules (core gid mark, DNS hijack, IPv6 / fake-IPv6 fail-fast, the per-app
//! and hotspot fallbacks, the FAIL_MODE=closed guard, the old data plane's leftovers) are the
//! child module `rules` (`rules.rs`, was scripts/ebpf-rules.sh, unchanged).
#[path = "rules.rs"]
mod rules;
#[path = "watch.rs"]
pub mod watch;

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::apps::{self, Sel};
use crate::json::{self, Map, Value};
use crate::settings::{self, Ini, FAKE6_DOC, FAKE6_ULA};
use crate::util::{alive, cat, local_time, read_text, Paths};

const USAGE: &str = "usage: concordd ebpf status|diag|probe [--json]";
const RULES_USAGE: &str = "usage: concordd service rules up|down";
pub(crate) const IPT: &str = "iptables -w 64";
pub(crate) const IP6T: &str = "ip6tables -w 64";

/// Shell arithmetic of a setting: 0x.. hex, 0.. octal, decimal (anything else 0).
pub fn shnum(s: &str) -> i64 {
    let t = s.trim();
    let (neg, t) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    let v = if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i64::from_str_radix(h, 16).unwrap_or(0)
    } else if t.len() > 1 && t.starts_with('0') {
        i64::from_str_radix(&t[1..], 8).unwrap_or(0)
    } else {
        t.parse().unwrap_or(0)
    };
    if neg {
        -v
    } else {
        v
    }
}

/// A usable fake IPv6 source (ebpf.sh fake6_valid): a plain IPv6 address (hex groups only)
/// that settings::fake6_ok accepts.
fn fake6_valid(a: &str) -> bool {
    a.len() >= 2 && a.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') && settings::fake6_ok(a)
}

fn executable(p: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(p.as_os_str().as_bytes()) else { return false };
    p.is_file() && unsafe { libc::access(c.as_ptr(), libc::X_OK) } == 0
}

fn code_of(s: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(0))
}

/// stdout of a command (stderr dropped), its exit status (127 when it cannot run)
fn run_out(prog: &str, args: &[&str]) -> (String, i32) {
    match Command::new(prog).args(args).stdin(Stdio::null()).stderr(Stdio::null()).output() {
        Ok(o) => (String::from_utf8_lossy(&o.stdout).into_owned(), code_of(o.status)),
        Err(_) => (String::new(), 127),
    }
}

/// `cmd 2>&1`: stdout and stderr through one pipe, in the order written
fn run_merged(prog: &str, args: &[&str]) -> String {
    let Ok((mut r, w)) = std::io::pipe() else { return String::new() };
    let Ok(w2) = w.try_clone() else { return String::new() };
    let mut c = Command::new(prog);
    c.args(args).stdin(Stdio::null()).stdout(w).stderr(w2);
    let child = c.spawn();
    drop(c);
    match child {
        Ok(mut ch) => {
            let mut b = Vec::new();
            let _ = r.read_to_end(&mut b);
            let _ = ch.wait();
            String::from_utf8_lossy(&b).into_owned()
        }
        Err(_) => format!("{prog}: not found\n"),
    }
}

/// the first `n` lines (`head -n`), each with its newline
fn head(s: &str, n: usize) -> String {
    s.split_inclusive('\n').take(n).collect()
}

/// the last `n` lines (`tail -n`), the last one possibly without a newline
fn tail(s: &str, n: usize) -> String {
    let v: Vec<&str> = s.split_inclusive('\n').collect();
    v[v.len().saturating_sub(n)..].concat()
}

/// every line with a newline (what grep / awk print)
fn lines_nl<'a>(it: impl Iterator<Item = &'a str>) -> String {
    it.map(|l| format!("{l}\n")).collect()
}

/// the lines of a text the way `read` / awk see them (only "\n" ends a line; a "\r" stays)
fn rows(s: &str) -> Vec<&str> {
    s.split_inclusive('\n').map(|l| l.strip_suffix('\n').unwrap_or(l)).collect()
}

/// Is `prog` an executable in PATH? (`command -v`)
fn in_path(prog: &str) -> bool {
    std::env::var_os("PATH").map(|ps| std::env::split_paths(&ps).any(|d| executable(&d.join(prog)))).unwrap_or(false)
}

// ------------------------------------------------------------------ the core's GET /ebpf

/// What the core's external controller says about its eBPF data plane.
#[derive(Clone, Debug, PartialEq)]
pub enum Core {
    /// nothing answers on CONTROLLER_PORT (the core is not running, or restarting)
    Down,
    /// `GET /ebpf` is 404: a core without the module's eBPF hooks (or not started them yet)
    NoHooks,
    /// any other answer (status code, or 200 with a body that is not a JSON object)
    Bad(u16),
    /// the body: core-ebpf's `Status` (running, healthy, missing, lo_attached, attached,
    /// features, default_network, v6_active, generation, last_error, config, events, ...)
    Up(Value),
}

impl Core {
    /// Parse one controller answer (None: no answer).
    pub fn from_answer(a: Option<(u16, String)>) -> Core {
        match a {
            None => Core::Down,
            Some((404, _)) => Core::NoHooks,
            Some((200, b)) => match json::parse(b.trim()) {
                Ok(v @ Value::Obj(_)) => Core::Up(v),
                _ => Core::Bad(200),
            },
            Some((c, _)) => Core::Bad(c),
        }
    }
    fn status(&self) -> Option<&Value> {
        match self {
            Core::Up(v) => Some(v),
            _ => None,
        }
    }
    /// the data plane runs in the core (programs loaded, lo hooked at least once)
    pub fn running(&self) -> bool {
        self.status().is_some_and(|v| flag(v, "running"))
    }
    /// the core's default network signature (`table 1020: wlan0#30[192.168.1.5]`, "" when unknown)
    pub fn default_network(&self) -> String {
        self.status().and_then(|v| v.get("default_network")).and_then(Value::as_str).unwrap_or("").to_string()
    }
    /// the core's last start / reload / steering error
    pub fn last_error(&self) -> String {
        self.status().and_then(|v| v.get("last_error")).and_then(Value::as_str).unwrap_or("").to_string()
    }
    /// One line saying why there is no running data plane (for the log and last_error).
    pub fn why_not(&self) -> String {
        match self {
            Core::Down => "核心的控制接口没有响应（核心没有运行）".into(),
            Core::NoHooks => "核心没有 eBPF 数据面（GET /ebpf 返回 404，核心不带 ebpf 功能或尚未启动它）".into(),
            Core::Bad(c) => format!("核心的 GET /ebpf 返回了无法识别的结果（HTTP {c}）"),
            Core::Up(_) => {
                let e = self.last_error();
                if e.is_empty() {
                    "核心的 eBPF 数据面没有运行".into()
                } else {
                    e
                }
            }
        }
    }
}

fn flag(v: &Value, k: &str) -> bool {
    matches!(v.get(k), Some(Value::Bool(true)))
}

/// A setting's interface pattern list (HOTSPOT_IFACES: `ap+ swlan+ bt-pan`, iptables style: a
/// trailing `+` matches any suffix) against one interface name.
pub fn iface_match(pats: &str, name: &str) -> bool {
    pats.split_whitespace().any(|p| match p.strip_suffix('+') {
        Some(pre) => name.starts_with(pre),
        None => name == p,
    })
}

/// What the FAIL_MODE=closed guard has to block for this answer: "all" while the core's data
/// plane is not running or lo is not hooked (nothing steered reaches the core), the uplinks
/// without their filter (space separated; hotspot downstreams, `hotspot`, are not uplinks: their
/// clients' traffic is not the phone's own), "" when everything wanted is steered.
pub fn guard_target(c: &Core, hotspot: &str) -> String {
    let Some(v) = c.status().filter(|_| c.running()) else { return "all".into() };
    if !flag(v, "lo_attached") {
        return "all".into();
    }
    let missing: Vec<&str> = v
        .get("missing")
        .and_then(Value::as_obj)
        .map(|m| m.keys().map(String::as_str).filter(|k| !iface_match(hotspot, k)).collect())
        .unwrap_or_default();
    missing.join(" ")
}

/// What is not steered, in one line (the core's last_error names it; else built from `missing`).
pub fn problem(c: &Core) -> String {
    let e = c.last_error();
    if !e.is_empty() {
        return e;
    }
    let Some(v) = c.status() else { return c.why_not() };
    let mut p = Vec::new();
    if !flag(v, "lo_attached") {
        p.push("lo ingress filter missing".to_string());
    }
    if let Some(m) = v.get("missing").and_then(Value::as_obj) {
        for (k, e) in m.iter() {
            p.push(format!("{k}: {}", e.as_str().unwrap_or("")));
        }
    }
    p.join("; ")
}

/// The core's features as (name, state, message): `active`, `off`, `inactive: why`, `failed: why`
/// (the `feature` events kited printed, split the same way).
pub fn features(c: &Core) -> Vec<(String, String, String)> {
    let Some(m) = c.status().and_then(|v| v.get("features")).and_then(Value::as_obj) else { return Vec::new() };
    m.iter()
        .map(|(k, v)| {
            let s = v.as_str().unwrap_or("");
            let (st, msg) = s.split_once(": ").unwrap_or((s, ""));
            (k.clone(), st.to_string(), msg.to_string())
        })
        .collect()
}

/// The line `on_feature` keeps in run/ebpf.features for a feature.
fn feature_line(n: &str, st: &str, msg: &str) -> String {
    if msg.is_empty() {
        format!("{n}={st}")
    } else {
        format!("{n}={st}: {msg}")
    }
}
pub struct Eb {
    p: Paths,
    ini: Ini,
    sel: Sel,
    tproxy_port: String,
    routing_mark: String,
    tproxy_mark: String,
    route_table: String,
    rule_pref: String,
    steer_mark: String,
    ebpf_table: String,
    ebpf_pref: String,
    tc_prio: String,
    dns_upstreams: String,
    hotspot_ifaces: String,
    fake6: String,
    fake6_raw: String,
    fake6_bad: String,
    reserved4: String,
    reserved6: String,
    /// stderr of log lines and of the helper rules dropped (`down > /dev/null 2>&1`)
    quiet: std::cell::Cell<bool>,
}

impl Eb {
    pub fn new(p: &Paths) -> Eb {
        let ini = Ini::load(&p.settings_ini());
        let sel = Sel::from_ini(&ini);
        let mut e = Eb {
            p: p.clone(),
            sel,
            tproxy_port: String::new(),
            routing_mark: String::new(),
            tproxy_mark: String::new(),
            route_table: String::new(),
            rule_pref: String::new(),
            steer_mark: String::new(),
            ebpf_table: String::new(),
            ebpf_pref: String::new(),
            tc_prio: String::new(),
            dns_upstreams: String::new(),
            hotspot_ifaces: String::new(),
            fake6: String::new(),
            fake6_raw: String::new(),
            fake6_bad: String::new(),
            reserved4: settings::def_list(settings::DEF, "RESERVED4").unwrap_or_default(),
            reserved6: settings::def_list(settings::DEF, "RESERVED6").unwrap_or_default(),
            quiet: std::cell::Cell::new(false),
            ini,
        };
        e.tproxy_port = e.d("TPROXY_PORT", "7893");
        e.routing_mark = e.d("ROUTING_MARK", "0x2000000");
        e.tproxy_mark = e.d("TPROXY_MARK", "0x1000000");
        e.route_table = e.d("ROUTE_TABLE", "2024");
        e.rule_pref = e.d("RULE_PREF", "8000");
        e.steer_mark = e.d("EBPF_STEER_MARK", "0x10000000");
        e.ebpf_table = e.d("EBPF_ROUTE_TABLE", "2026");
        e.ebpf_pref = e.d("EBPF_RULE_PREF", "7990");
        e.tc_prio = e.d("EBPF_TC_PRIO", "1");
        e.dns_upstreams = e.d("DNS_UPSTREAMS", "223.5.5.5 119.29.29.29 1.12.12.12");
        e.hotspot_ifaces = e.d("HOTSPOT_IFACES", "ap+ swlan+ rndis+ ncm+ bt-pan");
        // IPV6_FAKE's address: FAKE6_PREFER=ipv4 -> the ULA (loses to IPv4 for a global
        // destination, RFC 6724), ipv6 -> the documentation prefix; a valid FAKE6 replaces it
        e.fake6_raw = e.v("FAKE6");
        e.fake6 = if e.d("FAKE6_PREFER", "ipv4") == "ipv6" { FAKE6_DOC } else { FAKE6_ULA }.to_string();
        if !e.fake6_raw.is_empty() {
            if fake6_valid(&e.fake6_raw) {
                e.fake6 = e.fake6_raw.clone();
            } else {
                e.fake6_bad = e.fake6_raw.clone();
            }
        }
        e
    }

    /// a setting as the sourced settings.ini gave it (else the environment), "" when unset
    fn v(&self, k: &str) -> String {
        self.ini.raw(k).map(str::to_string).or_else(|| std::env::var(k).ok()).unwrap_or_default()
    }
    /// `${K:-d}`
    fn d(&self, k: &str, d: &str) -> String {
        let v = self.v(k);
        if v.is_empty() {
            d.to_string()
        } else {
            v
        }
    }
    fn on(&self, k: &str) -> bool {
        self.v(k) == "1"
    }

    // ------------------------------------------------------------------ paths
    fn run(&self, f: &str) -> PathBuf {
        self.p.run.join(f)
    }
    fn krun(&self) -> PathBuf {
        self.p.run.join("kited")
    }
    fn uidf(&self) -> PathBuf {
        self.krun().join("uids")
    }
    fn s(p: &Path) -> String {
        p.display().to_string()
    }

    fn rm(&self) -> String {
        format!("{0}/{0}", self.routing_mark)
    }
    fn crm(&self) -> String {
        format!("0x{:x}", shnum(&self.routing_mark) | 0x20000)
    }
    fn ipt_marks(&self) -> i64 {
        shnum(&self.tproxy_mark) | 0x4000000 | 0x8000000 | 0x1fffff
    }

    // ------------------------------------------------------------------ log
    /// "[time] ebpf: msg" in service.log, the message on stderr
    pub fn elog(&self, msg: &str) {
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&self.p.svc) {
            let _ = f.write_all(format!("[{}] ebpf: {msg}\n", local_time()).as_bytes());
        }
        if !self.quiet.get() {
            eprintln!("{msg}");
        }
    }

    /// one line in run/ebpf.ignored (and the log), once
    fn ign_add(&self, l: &str) {
        let ign = self.run("ebpf.ignored");
        if read_text(&ign).is_some_and(|t| t.lines().any(|x| x == l)) {
            return;
        }
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&ign) {
            let _ = writeln!(f, "{l}");
        }
        self.elog(&format!("WARN: {l}"));
    }

    // ------------------------------------------------------------------ the core's ebpf: section
    /// The concord core's top-level `ebpf:` section (docs/ebpf-config.md): the options `kited up`
    /// gets (`kited_args`), from two sources. From settings.ini: the port, marks, table, rule
    /// preference, tc priority, the bypass list (RESERVED4 + DNS_UPSTREAMS), hotspot sharing, IPv6
    /// and fake IPv6, the stale timeout. From the per-app selection (`concordd apps`): `uid-mode`
    /// and the selected apps' uids, inline and in `uid-file` (written here too, so an empty
    /// selection in proxy mode is still a valid section).
    pub fn core_section(&self) -> Value {
        let num = |s: &str| Value::Num(shnum(s) as f64);
        let hex = |s: &str| Value::Str(format!("0x{:x}", shnum(s)));
        let words = |s: &str| Value::Arr(s.split_whitespace().map(Value::str).collect());
        let mut m = Map::new();
        // settings.ini
        m.insert("enable", Value::Bool(true));
        m.insert("port", num(&self.tproxy_port));
        m.insert("proxy-ip", Value::str("127.0.0.1"));
        m.insert("mark", hex(&self.routing_mark));
        m.insert("steer-mark", hex(&self.steer_mark));
        m.insert("table", num(&self.ebpf_table));
        m.insert("rule-pref", num(&self.ebpf_pref));
        m.insert("tc-prio", num(&self.tc_prio));
        m.insert("ifaces", Value::str("auto"));
        m.insert("default-bypass", Value::Bool(false));
        m.insert("bypass-cidr", words(&format!("{} {}", self.reserved4, self.dns_upstreams)));
        m.insert("stale-exit", num(self.d("EBPF_STALE_EXIT", "30").split_whitespace().next().unwrap_or("30")));
        let hotspot = self.on("PROXY_HOTSPOT");
        m.insert("shared-ifaces", if hotspot { words(&self.hotspot_ifaces) } else { Value::Arr(Vec::new()) });
        let v6 = self.on("IPV6_TPROXY");
        m.insert("v6", Value::Bool(v6));
        if v6 && self.on("IPV6_FAKE") {
            m.insert("fake6", Value::str(self.fake6.clone()));
        }
        // EBPF_LOCAL_PLANE: the experimental cgroup socket plane; tc (the default) writes nothing
        if let Some(plane) = local_plane(&self.d("EBPF_LOCAL_PLANE", "tc")) {
            m.insert("local-plane", Value::str(plane));
        }
        m.insert("run-dir", Value::str(Self::s(&self.krun())));
        m.insert("pin-dir", Value::str(Self::s(&self.p.kited_pin)));
        m.insert("log-file", Value::str(Self::s(&self.run("kited.log"))));
        m.insert("events-file", Value::str(Self::s(&self.run("kited.events"))));
        // the per-app selection
        if self.sel.selecting() {
            m.insert("uid-mode", Value::str(if self.sel.proxy_mode { "proxy" } else { "bypass" }));
            let uids = apps::selected_uids(&self.p, &self.sel, false);
            m.insert("uids", Value::Arr(uids.iter().filter_map(|u| u.parse::<f64>().ok()).map(Value::Num).collect()));
            self.write_uids(false);
            m.insert("uid-file", Value::str(Self::s(&self.uidf())));
        } else {
            m.insert("uid-mode", Value::str("off"));
            m.insert("uids", Value::Arr(Vec::new()));
        }
        Value::Obj(m)
    }

    /// EBPF_LOCAL_PLANE (tc, the default, or cgroup): how the phone's own traffic is taken
    pub fn local_plane(&self) -> String {
        self.d("EBPF_LOCAL_PLANE", "tc")
    }

    /// The configuration `Ebpf::probe` checks against (ebpfprobe.rs): the core section's port,
    /// marks, table, rule preference, tc priority, IPv6 / fake IPv6, hotspot interfaces and
    /// directories, without the per-app selection (the probe checks no uid) and without writing
    /// the uid file.
    pub fn probe_config(&self) -> concord_core_ebpf::Config {
        let u32of = |s: &str| u32::try_from(shnum(s)).unwrap_or(0);
        let v6 = self.on("IPV6_TPROXY");
        concord_core_ebpf::Config {
            enable: true,
            port: u16::try_from(shnum(&self.tproxy_port)).ok(),
            mark: u32of(&self.routing_mark),
            steer_mark: u32of(&self.steer_mark),
            table: u32of(&self.ebpf_table),
            rule_pref: u32of(&self.ebpf_pref),
            tc_prio: u16::try_from(shnum(&self.tc_prio)).unwrap_or(1),
            v6,
            fake6: if v6 && self.on("IPV6_FAKE") { self.fake6.parse().ok() } else { None },
            shared_ifaces: if self.on("PROXY_HOTSPOT") {
                self.hotspot_ifaces.split_whitespace().map(str::to_string).collect()
            } else {
                Vec::new()
            },
            run_dir: Some(self.krun()),
            pin_dir: self.p.kited_pin.clone(),
            // the plane the core section asks for (`local-plane`, the same reading as
            // core_section): cgroup makes the probe check the socket hooks where the core would
            // attach them; settings.ini has no cgroup-path, so the core resolves it (None) too
            local_plane: if local_plane(&self.local_plane()).is_some() {
                concord_core_ebpf::LocalPlane::Cgroup
            } else {
                concord_core_ebpf::LocalPlane::Tc
            },
            cgroup_path: None,
            ..concord_core_ebpf::Config::default()
        }
    }

    // ------------------------------------------------------------------ uids
    /// uids of the selected apps (every Android user) for the core's uid file (the `ebpf:`
    /// section's uid-file, run/kited/uids), refreshed at every start; `report` logs packages that
    /// are not installed
    fn write_uids(&self, report: bool) {
        if !self.sel.selecting() {
            return;
        }
        let _ = fs::create_dir_all(self.krun());
        let u = apps::selected_uids(&self.p, &self.sel, report);
        let tmp = self.uidf().with_extension("tmp");
        let text: String = u.iter().map(|x| format!("{x}\n")).collect();
        if fs::write(&tmp, text).is_ok() {
            let _ = fs::rename(&tmp, self.uidf());
        }
    }

    // ------------------------------------------------------------------ check
    /// one line per conflict: other transparent proxies
    fn conflicts(&self) -> Vec<String> {
        let mut out = Vec::new();
        // 1. known transparent-proxy modules that are enabled and running
        for (id, own) in [("netproxy", "netproxyd"), ("box_for_root", ""), ("box_for_magisk", ""), ("box4magisk", "")] {
            let md = self.p.modules_dir.join(id);
            if !md.is_dir() || md.join("disable").is_file() || md.join("remove").is_file() {
                continue;
            }
            let names = own.split_whitespace().chain(["sing-box", "mihomo", "clash", "xray", "v2ray", "hysteria"]);
            for n in names {
                let up = Command::new("pidof")
                    .arg(n)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if up {
                    out.push(format!("透明代理模块 {id} 正在运行（进程 {n}），请先停用它"));
                    break;
                }
            }
        }
        // 2. TPROXY rules that are not ours
        for c in [IPT, IP6T] {
            let w: Vec<&str> = c.split_whitespace().collect();
            let mut a = w[1..].to_vec();
            a.extend(["-t", "mangle", "-S"]);
            let (o, _) = run_out(w[0], &a);
            if let Some(l) = rows(&o).into_iter().find(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                f.first() == Some(&"-A") && !f.get(1).unwrap_or(&"").starts_with("CONCORD") && l.contains(" -j TPROXY")
            }) {
                out.push(format!("其他程序的 TPROXY 规则：{l}"));
            }
        }
        // 3. fwmark rules into a table that sends everything to lo (someone else's TProxy routing)
        // (awk's number of RULE_PREF: its leading decimal digits)
        let p1n: i64 =
            self.rule_pref.trim().chars().take_while(char::is_ascii_digit).collect::<String>().parse().unwrap_or(0);
        for fam in ["-4", "-6"] {
            let (rules, _) = run_out("ip", &[fam, "rule", "show"]);
            for l in rows(&rules) {
                if !(l.contains("fwmark") && l.contains(" lookup ")) {
                    continue;
                }
                let f: Vec<&str> = l.split_whitespace().collect();
                let pref = f.first().map(|x| x.strip_suffix(':').unwrap_or(x)).unwrap_or("");
                let mut tb = "";
                for i in 0..f.len().saturating_sub(1) {
                    if f[i] == "lookup" {
                        tb = f[i + 1];
                    }
                }
                let eqn = |a: &str, b: &str| match (a.parse::<f64>(), b.parse::<f64>()) {
                    (Ok(x), Ok(y)) => x == y,
                    _ => a == b,
                };
                if eqn(tb, &self.route_table) && (pref == self.rule_pref || pref == (p1n + 1).to_string()) {
                    continue;
                }
                if eqn(tb, &self.ebpf_table) && pref == self.ebpf_pref {
                    continue;
                }
                if tb.is_empty() {
                    continue;
                }
                let (routes, _) = run_out("ip", &[fam, "route", "show", "table", tb]);
                let local = rows(&routes).into_iter().any(|r| {
                    r.strip_prefix("local ")
                        .and_then(|r| ["default", "0.0.0.0/0", "::/0"].iter().find_map(|d| r.strip_prefix(d)))
                        .is_some_and(|r| r.starts_with(" dev lo"))
                });
                if local {
                    out.push(format!("其他透明代理的策略路由：{}", l.trim_matches([' ', '\t'])));
                }
            }
        }
        out
    }

    /// settings that cannot take effect as set (run/ebpf.ignored); features the kernel rejects at
    /// run time are added when the core reports them (sync)
    fn ignored(&self) -> Vec<String> {
        let mut v = Vec::new();
        if self.on("IPV6_FAKE") && !self.on("IPV6_TPROXY") {
            v.push("无 IPv6 网络也走 IPv6：需要同时打开 IPv6 透明代理（IPV6_TPROXY=1），未生效".to_string());
        }
        if self.on("IPV6_FAKE") {
            let pr = self.d("FAKE6_PREFER", "ipv4");
            if pr != "ipv4" && pr != "ipv6" {
                v.push(format!("FAKE6_PREFER={} 无效（只能是 ipv4 或 ipv6），按 ipv4 处理", self.v("FAKE6_PREFER")));
            }
            if !self.fake6_bad.is_empty() {
                v.push(format!(
                    "FAKE6={} 不能用作假 IPv6 地址（不能是 ::、::1、链路本地、组播或真实公网地址），改用 {}",
                    self.fake6_bad, self.fake6
                ));
            }
        }
        v
    }

    /// (reasons, ok): the settings and other transparent proxies (the core checks the kernel
    /// itself when it starts the data plane and reports a failure in GET /ebpf)
    fn check(&self) -> (Vec<String>, bool) {
        let sm = shnum(&self.steer_mark);
        if sm & (self.ipt_marks() | shnum(&self.routing_mark) | 0x20000) != 0 || sm == 0 {
            return (vec![format!("EBPF_STEER_MARK={} 与模块已有的 fwmark 位重叠", self.steer_mark)], false);
        }
        let c = self.conflicts();
        let ok = c.is_empty();
        (c, ok)
    }

    // ------------------------------------------------------------------ the core
    /// `GET /ebpf` on the core's controller (CONTROLLER_PORT, the panel token as its secret)
    pub fn core(&self) -> Core {
        let port: u16 = self.d("CONTROLLER_PORT", "9090").trim().parse().unwrap_or(9090);
        let tok = read_text(&self.p.token).map(|t| t.replace(['\r', '\n'], "")).unwrap_or_default();
        Core::from_answer(crate::service::clash(port, &tok, "GET", "/ebpf", "", Duration::from_secs(3)))
    }

    /// Wait (CONCORD_EBPF_WAIT seconds, 15 by default) until the core reports its data plane
    /// running; stops early when it reports that the start failed.
    fn wait_core(&self) -> Core {
        let secs: u64 = std::env::var("CONCORD_EBPF_WAIT").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(15);
        let t = Instant::now();
        loop {
            let c = self.core();
            let failed = matches!(c, Core::Up(_)) && !c.running() && !c.last_error().is_empty();
            if c.running() || failed || t.elapsed() >= Duration::from_secs(secs) {
                return c;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    /// After the core took a hot reload (PUT /configs 2xx): wait for the data plane to take the
    /// new `ebpf:` section and say when it did not. Polls GET /ebpf until the generation moves on
    /// and the data plane runs again (a restarting reload, CONCORD_EBPF_WAIT seconds at most) or a
    /// new last_error shows up; an in-place reload keeps the generation, so that wait is short
    /// (CONCORD_EBPF_RELOAD_WAIT seconds, 2 by default). None: nothing to report (also when the
    /// core had no eBPF data plane before the reload).
    pub fn after_reload(&self, before: &Core) -> Option<String> {
        if !matches!(before, Core::Up(_)) {
            return None;
        }
        let env = |k: &str, d: u64| std::env::var(k).ok().and_then(|v| v.trim().parse().ok()).unwrap_or(d);
        let (short, long) = (env("CONCORD_EBPF_RELOAD_WAIT", 2), env("CONCORD_EBPF_WAIT", 15));
        let t = Instant::now();
        loop {
            let c = self.core();
            let moved = generation(&c) != generation(before);
            let e = c.last_error();
            let fresh = !e.is_empty() && e != before.last_error();
            let waited = t.elapsed();
            if fresh
                || (moved && (c.running() || !e.is_empty()))
                || waited >= Duration::from_secs(if moved { long } else { short })
            {
                return reload_verdict(before, &c);
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    /// One line for the log: the hooks the core attached and what is missing.
    fn summary(c: &Core) -> String {
        let Some(v) = c.status() else { return String::new() };
        let att: Vec<String> = v
            .get("attached")
            .and_then(Value::as_arr)
            .map(|a| {
                a.iter()
                    .map(|x| {
                        let f = |k: &str| x.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                        format!("{} {}", f("ifname"), f("hook"))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let miss: Vec<&str> = v
            .get("missing")
            .and_then(Value::as_obj)
            .map(|m| m.keys().map(String::as_str).collect())
            .unwrap_or_default();
        let gen = v.get("generation").map(Value::js_string).unwrap_or_default();
        format!("attached [{}], missing [{}], generation {gen}", att.join(", "), miss.join(" "))
    }

    // ------------------------------------------------------------------ up / down
    pub fn up(&self) -> i32 {
        let _ = fs::create_dir_all(self.krun());
        self.quiet.set(true);
        self.down();
        self.quiet.set(false);
        let errf = self.run("last_error");
        let (why, ok) = self.check();
        if !ok {
            let one = why.join(" ");
            self.elog(&format!("ERROR: eBPF data plane refused: {one}"));
            let _ = fs::write(
                &errf,
                format!("eBPF 数据面未启用，模块拒绝启动：{one}（iptables 数据面已移除，没有可退回的数据面）\n"),
            );
            eprintln!("{}", why.join("\n"));
            return 1;
        }
        let ign = self.ignored();
        let _ = fs::write(self.run("ebpf.ignored"), ign.iter().map(|l| format!("{l}\n")).collect::<String>());
        for l in &ign {
            if !l.is_empty() {
                self.elog(&format!("WARN: {l}"));
            }
        }
        let _ = fs::remove_file(self.run("ebpf.features"));
        let _ = fs::remove_file(self.run("ebpf.v6"));
        self.write_uids(true);
        if !self.aux_up() {
            self.elog("ERROR: helper netfilter rules failed");
            let _ = fs::write(&errf, "eBPF 数据面：iptables 辅助规则失败\n");
            self.aux_down(false);
            return 1;
        }
        // FAIL_MODE=closed: block everything the data plane would take while the core has not
        // reported it running yet (`down` above removed the old guard; sync narrows it to the
        // unsteered uplinks, or removes it, once the core answers)
        self.fc_set("all");
        let c = self.wait_core();
        if c.running() {
            self.elog(&format!("eBPF data plane up (in the core): {}", Self::summary(&c)));
            let _ = fs::write(self.run("dataplane"), "ebpf\n");
            // what the core reports now: feature fallbacks, the guard (the daemon follows it)
            self.sync(&c);
            return 0;
        }
        let m = c.why_not();
        self.elog(&format!("ERROR: the core's eBPF data plane is not running: {m}"));
        let _ = fs::write(&errf, format!("eBPF 数据面启动失败，模块拒绝启动：{m}（没有可退回的数据面）\n"));
        self.quiet.set(true);
        self.down();
        self.quiet.set(false);
        1
    }

    pub fn down(&self) -> i32 {
        if self.run("legacy_iptables.pending").is_file() {
            self.legacy_down();
        }
        let mut was = self.run("dataplane").is_file();
        // an r9 kited and its `concordd ebpf run` supervisor left running across an in-place
        // upgrade: they would fight the core over the same hooks
        for (f, name) in [("ebpf.pid", "ebpf\0run"), ("ebpf.pid", "ebpf.sh"), ("kited.pid", "kited")] {
            if let Some(pid) = alive(&self.run(f), name) {
                unsafe { libc::kill(pid as i32, libc::SIGTERM) };
                was = true;
            }
        }
        self.aux_down(true);
        for f in [
            "ebpf.pid",
            "kited.pid",
            "kited.rc",
            "kited.events",
            "ebpf.stopping",
            "ebpf.ignored",
            "ebpf.failclosed",
            "ebpf.stale",
            "ebpf.reset",
            "dataplane",
        ] {
            let _ = fs::remove_file(self.run(f));
        }
        if was {
            self.elog("eBPF data plane down (helper rules removed)");
        }
        0
    }

    // ------------------------------------------------------------------ following the core
    /// Apply one GET /ebpf answer (after "up", then every few seconds from the daemon while the
    /// helper rules are up): what kited's events did before. Features that changed get their
    /// fallback (run/ebpf.features keeps the applied line), the FAIL_MODE=closed guard follows
    /// the unsteered uplinks (everything while the data plane is not running or lo is not
    /// hooked), and a steering problem is logged and kept in run/last_error until it is gone.
    pub fn sync(&self, c: &Core) {
        if c.running() {
            let have = read_text(&self.run("ebpf.features")).unwrap_or_default();
            for (n, st, msg) in features(c) {
                let line = feature_line(&n, &st, &msg);
                if !have.lines().any(|l| l == line) {
                    self.on_feature(&n, &st, &msg);
                }
            }
        } else if self.on("IPV6_TPROXY") {
            // no data plane: its IPv6 with it (fail fast again until the core reports it)
            self.v6_off("the core's eBPF data plane is not running");
            let _ = fs::remove_file(self.run("ebpf.features"));
        }
        let to = guard_target(c, &self.hotspot_ifaces);
        self.stale(c, &to);
        self.fc_set(&to);
    }

    /// Log a change of what is not steered (run/ebpf.stale holds the last state): a problem of a
    /// running data plane also goes to run/last_error, removed again once all is steered.
    fn stale(&self, c: &Core, to: &str) {
        let f = self.run("ebpf.stale");
        let prev = read_text(&f).map(|t| t.trim_end_matches('\n').to_string()).unwrap_or_default();
        if prev == to {
            return;
        }
        let errf = self.run("last_error");
        if to.is_empty() {
            let _ = fs::remove_file(&f);
            self.elog("core: every uplink steered again");
            if read_text(&errf).is_some_and(|t| t.lines().any(|x| x.starts_with("eBPF 数据面运行中"))) {
                let _ = fs::remove_file(&errf);
            }
            return;
        }
        let _ = fs::write(&f, format!("{to}\n"));
        if c.running() {
            let m = problem(c);
            self.elog(&format!("WARN: core: not steered right now: {m}"));
            let _ = fs::write(&errf, format!("eBPF 数据面运行中：有网卡没有接管（核心正在重试）：{m}\n"));
        } else {
            self.elog(&format!("WARN: core: eBPF data plane not running: {}", c.why_not()));
        }
    }

    // ------------------------------------------------------------------ the core died
    /// The core exited unexpectedly (supervisor, under the state lock): with FAIL_MODE=closed and
    /// the helper rules up, the guard blocks everything at once, before the daemon removes the
    /// dead core's hooks (`Ebpf::cleanup`), instead of on the watcher's next pass (up to 2 s of
    /// apps going direct). Returns whether it acted.
    pub fn core_died(&self) -> bool {
        if !crash_guard_needed(&self.d("FAIL_MODE", "open"), self.run("dataplane").is_file()) {
            return false;
        }
        self.quiet.set(true);
        self.sync(&Core::Down);
        true
    }

    // ------------------------------------------------------------------ status / diag
    fn core_text(c: &Core) -> String {
        let mut o = String::new();
        let Some(v) = c.status() else {
            o.push_str(&format!("core: {}\n", c.why_not()));
            return o;
        };
        let yn = |k: &str| if flag(v, k) { "yes" } else { "no" };
        let s = |k: &str| v.get(k).map(Value::js_string).unwrap_or_default();
        o.push_str(&format!(
            "core: running {}, healthy {}, lo ingress {}, IPv6 {}\n",
            yn("running"),
            yn("healthy"),
            if flag(v, "lo_attached") { "attached" } else { "missing" },
            if flag(v, "v6_active") { "active" } else { "inactive" }
        ));
        o.push_str(&format!(
            "default network: {}\ngeneration: {}, started at: {}, re-attached: {}\n",
            s("default_network"),
            s("generation"),
            s("started_at"),
            s("reattached")
        ));
        let e = c.last_error();
        if !e.is_empty() {
            o.push_str(&format!("last error: {e}\n"));
        }
        if let Some(a) = v.get("attached").and_then(Value::as_arr) {
            o.push_str(&format!("attached ({}):\n", a.len()));
            for x in a {
                let f = |k: &str| x.get(k).map(Value::js_string).unwrap_or_default();
                o.push_str(&format!("  {} {} {} prio {}\n", f("ifname"), f("hook"), f("prog"), f("prio")));
            }
        }
        if let Some(m) = v.get("missing").and_then(Value::as_obj).filter(|m| !m.is_empty()) {
            o.push_str("not steered:\n");
            for (k, e) in m.iter() {
                o.push_str(&format!("  {k}: {}\n", e.js_string()));
            }
        }
        let fs = features(c);
        if !fs.is_empty() {
            o.push_str("features (core view):\n");
            for (n, st, msg) in fs {
                o.push_str(&format!("  {}\n", feature_line(&n, &st, &msg)));
            }
        }
        if let Some(m) = v.get("counters").and_then(Value::as_obj).filter(|m| !m.is_empty()) {
            let l: Vec<String> = m.iter().map(|(k, n)| format!("{k}={}", n.js_string())).collect();
            o.push_str(&format!("counters: {}\n", l.join(" ")));
        }
        o
    }

    pub fn status_text(&self) -> String {
        self.status_of(&self.core())
    }

    fn status_of(&self, c: &Core) -> String {
        let mut o = String::new();
        let dp = self.run("dataplane");
        let active = if dp.is_file() { cat(&dp) } else { "none".into() };
        o.push_str(&format!("dataplane: ebpf in the core (helper rules: {active})\n"));
        o.push_str(&Self::core_text(c));
        let feat = read_text(&self.run("ebpf.features")).unwrap_or_default();
        if !feat.is_empty() {
            o.push_str("features (applied by concordd):\n");
            for l in rows(&feat) {
                o.push_str(&format!("  {l}\n"));
            }
        }
        let ign = read_text(&self.run("ebpf.ignored")).unwrap_or_default();
        if !ign.is_empty() {
            o.push_str("not applied as set in eBPF mode:\n");
            o.push_str(&ign);
        }
        o
    }

    /// everything needed to tell why steering stopped after a network switch, in one paste
    pub fn diag_text(&self) -> String {
        let c = self.core();
        let mut o = self.status_of(&c);
        o.push_str("== ip -4 rule\n");
        o.push_str(&head(&run_merged("ip", &["-4", "rule"]), 60));
        o.push_str("== IPv4 default routes (all tables)\n");
        let (r, _) = run_out("ip", &["-4", "route", "show", "table", "all"]);
        o.push_str(&lines_nl(rows(&r).into_iter().filter(|l| l.starts_with("default")).take(20)));
        o.push_str("== route to 1.1.1.1 now (gateway / interface of the default network)\n");
        o.push_str(&head(&run_merged("ip", &["-4", "route", "get", "1.1.1.1"]), 2));
        o.push_str("== links\n");
        let (links, _) = run_out("ip", &["-o", "link"]);
        let lk: Vec<String> = rows(&links)
            .into_iter()
            .map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                let n2 = f.get(1).map(|x| x.split('@').next().unwrap_or("")).unwrap_or("");
                format!("{} {} {}", f.first().unwrap_or(&""), n2, f.get(2).unwrap_or(&""))
            })
            .filter(|l| [" lo", " wlan", " rmnet", " ccmni", " eth", " v4-"].iter().any(|p| l.contains(p)))
            .take(30)
            .collect();
        o.push_str(&lines_nl(lk.iter().map(String::as_str)));
        o.push_str("== IPv4 addresses\n");
        let (ad, _) = run_out("ip", &["-4", "-o", "addr"]);
        let ad: Vec<String> = rows(&ad)
            .into_iter()
            .map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                format!("{} {}", f.get(1).unwrap_or(&""), f.get(3).unwrap_or(&""))
            })
            .collect();
        o.push_str(&lines_nl(ad.iter().map(String::as_str)));
        if in_path("tc") {
            o.push_str("== tc filters\n-- lo ingress\n");
            o.push_str(&head(&run_merged("tc", &["filter", "show", "dev", "lo", "ingress"]), 10));
            let (links, _) = run_out("ip", &["-o", "link"]);
            let pre = ["wlan", "rmnet_data", "ccmni", "eth", "v4-", "ap", "swlan", "rndis", "ncm", "bt-pan"];
            for l in rows(&links) {
                let f: Vec<&str> = l.split_whitespace().collect();
                let Some(n) = f.get(1) else { continue };
                let n = n.strip_suffix(':').unwrap_or(n);
                let n = n.split('@').next().unwrap_or("");
                if n.is_empty() || !pre.iter().any(|p| n.starts_with(p)) {
                    continue;
                }
                for dir in ["egress", "ingress"] {
                    let (t, _) = run_out("tc", &["filter", "show", "dev", n, dir]);
                    let t = head(&t, 6);
                    let t = t.trim_end_matches('\n');
                    if !t.is_empty() {
                        o.push_str(&format!("-- {n} {dir}\n{t}\n"));
                    }
                }
            }
        } else {
            o.push_str("== tc: not installed (the core status above lists the attached filters)\n");
        }
        o.push_str("== settings\n");
        let keys = [
            "BLOCK_IPV6",
            "IPV6_TPROXY",
            "IPV6_FAKE",
            "DNS_HIJACK",
            "FAIL_MODE",
            "EBPF_",
            "PROXY_HOTSPOT",
            "HOTSPOT_IFACES",
            "APP_MODE",
        ];
        let ini = read_text(&self.p.settings_ini()).unwrap_or_default();
        o.push_str(&lines_nl(rows(&ini).into_iter().filter(|l| keys.iter().any(|k| l.starts_with(k)))));
        let nuid = read_text(&self.uidf()).map(|t| t.matches('\n').count()).unwrap_or(0);
        o.push_str(&format!("== per-app uids ({nuid})\n"));
        o.push_str("== ip -6 rule\n");
        let lt = format!("lookup {}", self.ebpf_table);
        let r6 = run_merged("ip", &["-6", "rule"]);
        o.push_str(&lines_nl(rows(&r6).into_iter().filter(|l| l.contains("fwmark") || l.contains(&lt)).take(10)));
        o.push_str(&format!("== ip -6 route table {}\n", self.ebpf_table));
        o.push_str(&head(&run_merged("ip", &["-6", "route", "show", "table", &self.ebpf_table]), 5));
        for ch in ["CONCORD_EB_V6", "CONCORD_EB_V6FAKE"] {
            o.push_str(&format!("== ip6tables {ch}\n"));
            o.push_str(&head(&run_merged("ip6tables", &["-w", "64", "-S", ch]), 20));
        }
        o.push_str("== fake IPv6 (the core's concord6 dummy link)\n");
        o.push_str(&head(&run_merged("ip", &["-6", "addr", "show", "dev", "concord6"]), 6));
        let (r, _) = run_out("ip", &["-6", "route", "show", "table", "all"]);
        o.push_str(&lines_nl(
            rows(&r)
                .into_iter()
                .filter(|l| l.contains(" dev concord6 "))
                .filter(|l| !["fe80", "local", "multicast", "ff00"].iter().any(|p| l.starts_with(p)))
                .take(10),
        ));
        let fcf = self.run("ebpf.failclosed");
        if fcf.is_file() {
            o.push_str(&format!("== FAIL_MODE=closed guard ({})\n", cat(&fcf)));
            o.push_str(&head(&run_merged("iptables", &["-w", "64", "-S", "CONCORD_EB_FC"]), 30));
        }
        o.push_str("== core eBPF events (last 10)\n");
        let ev: Vec<String> = c
            .status()
            .and_then(|v| v.get("events"))
            .and_then(Value::as_arr)
            .map(|a| a.iter().map(json::compact).collect())
            .unwrap_or_default();
        o.push_str(&lines_nl(ev[ev.len().saturating_sub(10)..].iter().map(String::as_str)));
        o.push_str("== concord.log, eBPF lines (last 40)\n");
        let log = read_text(&self.run("concord.log")).unwrap_or_default();
        o.push_str(&tail(&lines_nl(rows(&log).into_iter().filter(|l| l.contains("ebpf"))), 40));
        o
    }
}

/// Whether a dead core needs the FAIL_MODE=closed guard right away (helper rules up).
fn crash_guard_needed(fail_mode: &str, rules_up: bool) -> bool {
    fail_mode == "closed" && rules_up
}

pub fn main(p: &Paths, args: &[String]) -> i32 {
    let cmd = args.first().map(String::as_str).unwrap_or("");
    let e = Eb::new(p);
    let print = |s: &str| {
        let mut o = std::io::stdout().lock();
        let _ = o.write_all(s.as_bytes());
        let _ = o.flush();
    };
    match cmd {
        "status" => {
            print(&e.status_text());
            0
        }
        "diag" => {
            print(&e.diag_text());
            0
        }
        "probe" => crate::ebpfprobe::main(p, &args[1..]),
        _ => {
            println!("{USAGE}");
            1
        }
    }
}

/// `concordd service rules up|down`: the helper netfilter rules around the core's data plane.
pub fn rules_main(p: &Paths, args: &[String]) -> i32 {
    let cmd = args.first().map(String::as_str).unwrap_or("");
    let e = Eb::new(p);
    if e.reserved4.is_empty() || e.reserved6.is_empty() {
        eprintln!("concordd service rules: reserved ranges missing (settings.def)");
        return 1;
    }
    if !matches!(cmd, "up" | "down") {
        println!("{RULES_USAGE}");
        return 1;
    }
    // the state lock (the daemon's watcher changes the same rules under it): a child of a holder
    // (service start / stop, the supervisor, the panel) inherits it; from a terminal it is taken
    // here, waiting up to 120 s like `service`
    let Ok(_g) = crate::util::cli_lock(p, true) else {
        eprintln!("concordd service rules: 正在执行其他操作，请稍后再试");
        return 75;
    };
    match cmd {
        "up" => {
            crate::service::log_caller(p, "concordd service rules up");
            e.up()
        }
        "down" => {
            crate::service::log_caller(p, "concordd service rules down");
            e.down()
        }
        _ => {
            println!("{RULES_USAGE}");
            1
        }
    }
}

/// The status API's `localPlane`: the setting (EBPF_LOCAL_PLANE, tc / cgroup) and, on cgroup,
/// what the running core reported for its socket hooks (GET /ebpf features.cgroup, which the
/// daemon keeps in run/ebpf.features: `active`, `off`, `failed: why`; "" when not known yet or
/// on tc).
pub fn local_plane_status(p: &Paths, ini: &Ini) -> String {
    let cg = local_plane(ini.raw("EBPF_LOCAL_PLANE").unwrap_or("tc")).is_some();
    let state = if cg {
        read_text(&p.run.join("ebpf.features"))
            .unwrap_or_default()
            .lines()
            .find_map(|l| l.strip_prefix("cgroup=").map(str::to_string))
            .unwrap_or_default()
    } else {
        String::new()
    };
    format!(
        "{{\"setting\":{},\"state\":{}}}",
        crate::util::json_str(if cg { "cgroup" } else { "tc" }),
        crate::util::json_str(&state)
    )
}

fn generation(c: &Core) -> Option<String> {
    c.status().and_then(|v| v.get("generation")).map(Value::js_string)
}

/// What a hot reload left the data plane with (`before`/`after`: GET /ebpf before the reload
/// and once it settled): Some(error) when the core reports a new error, or its data plane is
/// not running with an error after the reload. Only a data plane that answered before counts;
/// an answer that is no status after it is not judged (no false alarm on a slow controller).
pub fn reload_verdict(before: &Core, after: &Core) -> Option<String> {
    if !matches!(before, Core::Up(_)) || !matches!(after, Core::Up(_)) {
        return None;
    }
    let e = after.last_error();
    if e.is_empty() {
        return None;
    }
    if e != before.last_error() || !after.running() {
        return Some(e);
    }
    None
}

/// settings.ini EBPF_LOCAL_PLANE as the `ebpf:` section's `local-plane`: Some("cgroup") for the
/// experimental cgroup socket plane, None for `tc` (the default, the key is left out) and
/// anything else (settings.def only allows tc / cgroup).
pub fn local_plane(v: &str) -> Option<&'static str> {
    match v.trim().trim_matches('"').trim() {
        "cgroup" => Some("cgroup"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn local_plane_setting() {
        assert_eq!(local_plane("cgroup"), Some("cgroup"));
        assert_eq!(local_plane("\"cgroup\""), Some("cgroup"));
        assert_eq!(local_plane(" cgroup "), Some("cgroup"));
        assert_eq!(local_plane("tc"), None);
        assert_eq!(local_plane(""), None);
        assert_eq!(local_plane("iptables"), None);
    }

    use super::*;

    fn eb_with(name: &str, ini: &str) -> Eb {
        let d = std::env::temp_dir().join(format!("concordd-eb-{name}-{}", std::process::id()));
        let run = d.join("run");
        std::fs::create_dir_all(&run).unwrap();
        std::fs::write(d.join("settings.ini"), ini).unwrap();
        Eb::new(&Paths { dir: d, run, ..Paths::from_env() })
    }

    #[test]
    fn local_plane_status_reads_the_cgroup_feature() {
        let d = std::env::temp_dir().join(format!("concordd-lps-{}", std::process::id()));
        let run = d.join("run");
        std::fs::create_dir_all(&run).unwrap();
        let p = Paths { dir: d.clone(), run: run.clone(), ..Paths::from_env() };
        let tc = Ini::parse("EBPF_LOCAL_PLANE=tc\n");
        let cg = Ini::parse("EBPF_LOCAL_PLANE=cgroup\n");
        assert_eq!(local_plane_status(&p, &tc), r#"{"setting":"tc","state":""}"#);
        assert_eq!(local_plane_status(&p, &cg), r#"{"setting":"cgroup","state":""}"#);
        std::fs::write(run.join("ebpf.features"), "v6=active\ncgroup=failed: attach connect4: EPERM\n").unwrap();
        assert_eq!(local_plane_status(&p, &cg), r#"{"setting":"cgroup","state":"failed: attach connect4: EPERM"}"#);
        // tc: a cgroup line left from before the switch is not shown
        assert_eq!(local_plane_status(&p, &tc), r#"{"setting":"tc","state":""}"#);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn reload_verdict_reports_data_plane_errors() {
        let ok = up(r#"{"running":true,"generation":1}"#);
        // the core has no eBPF data plane: nothing to judge
        assert_eq!(reload_verdict(&Core::NoHooks, &up(r#"{"running":false,"last_error":"x"}"#)), None);
        assert_eq!(reload_verdict(&ok, &Core::Down), None);
        // took it: still running, no error
        assert_eq!(reload_verdict(&ok, &up(r#"{"running":true,"generation":2}"#)), None);
        // a restarting reload that failed: down with the error
        let failed = up(r#"{"running":false,"generation":2,"last_error":"cgroup v2 needs Linux 5.7"}"#);
        assert_eq!(reload_verdict(&ok, &failed).as_deref(), Some("cgroup v2 needs Linux 5.7"));
        // an in-place reload that kept the previous tables but reported a new error
        let kept = up(r#"{"running":true,"generation":1,"last_error":"reload: direct tables"}"#);
        assert_eq!(reload_verdict(&ok, &kept).as_deref(), Some("reload: direct tables"));
        // the same old error on a running data plane is not this reload's
        assert_eq!(reload_verdict(&kept, &kept), None);
        // still down with the old error: the reload did not bring it back
        let down = up(r#"{"running":false,"generation":3,"last_error":"e"}"#);
        assert_eq!(reload_verdict(&down, &down).as_deref(), Some("e"));
    }

    #[test]
    fn probe_config_follows_local_plane() {
        use concord_core_ebpf::LocalPlane;
        let cg = eb_with("cg", "EBPF_LOCAL_PLANE=cgroup\n").probe_config();
        assert_eq!((cg.local_plane, cg.cgroup_path.clone()), (LocalPlane::Cgroup, None));
        let sp = eb_with("sp", "EBPF_LOCAL_PLANE=\"cgroup\"\n").probe_config();
        assert_eq!(sp.local_plane, LocalPlane::Cgroup);
        let tc = eb_with("tc", "EBPF_LOCAL_PLANE=tc\n").probe_config();
        assert_eq!((tc.local_plane, tc.cgroup_path), (LocalPlane::Tc, None));
        let bad = eb_with("bad", "EBPF_LOCAL_PLANE=iptables\n").probe_config();
        assert_eq!(bad.local_plane, LocalPlane::Tc);
    }

    fn up(body: &str) -> Core {
        Core::from_answer(Some((200, body.to_string())))
    }

    #[test]
    fn shell_numbers() {
        assert_eq!(shnum("0x2000000"), 0x2000000);
        assert_eq!(shnum("010"), 8);
        assert_eq!(shnum("7990"), 7990);
        assert_eq!(shnum("x"), 0);
        assert_eq!(shnum(""), 0);
    }

    #[test]
    fn controller_answers() {
        assert_eq!(Core::from_answer(None), Core::Down);
        assert_eq!(Core::from_answer(Some((404, "not found".into()))), Core::NoHooks);
        assert_eq!(Core::from_answer(Some((401, String::new()))), Core::Bad(401));
        assert_eq!(Core::from_answer(Some((200, "[1]".into()))), Core::Bad(200));
        let c = up(r#"{"running":true,"last_error":null}"#);
        assert!(c.running());
        assert_eq!(c.last_error(), "");
        let f = up(r#"{"running":false,"last_error":"tc priority 1 is used"}"#);
        assert!(!f.running());
        assert_eq!(f.why_not(), "tc priority 1 is used");
        assert!(Core::NoHooks.why_not().contains("404"));
    }

    #[test]
    fn guard_follows_the_status() {
        let hs = "ap+ swlan+ bt-pan";
        assert_eq!(guard_target(&Core::Down, hs), "all");
        assert_eq!(guard_target(&Core::NoHooks, hs), "all");
        assert_eq!(guard_target(&up(r#"{"running":false,"lo_attached":true}"#), hs), "all");
        assert_eq!(guard_target(&up(r#"{"running":true,"lo_attached":false,"missing":{}}"#), hs), "all");
        let s = up(r#"{"running":true,"lo_attached":true,"missing":{"rmnet_data0":"x","ap0":"y","wlan0":"z"}}"#);
        assert_eq!(guard_target(&s, hs), "rmnet_data0 wlan0");
        assert_eq!(guard_target(&up(r#"{"running":true,"lo_attached":true,"missing":{}}"#), hs), "");
    }

    #[test]
    fn problem_line() {
        let s = up(r#"{"running":true,"lo_attached":false,"missing":{"wlan0":"attach failed"},"last_error":null}"#);
        assert_eq!(problem(&s), "lo ingress filter missing; wlan0: attach failed");
        let s = up(r#"{"running":true,"lo_attached":true,"missing":{"wlan0":"x"},"last_error":"wlan0: x"}"#);
        assert_eq!(problem(&s), "wlan0: x");
    }

    #[test]
    fn features_like_the_events() {
        let s = up(
            r#"{"running":true,"features":{"uid":"off","v6":"inactive: no listener","fake6":"failed: no dummy: x","shared":"active"}}"#,
        );
        let f = features(&s);
        assert_eq!(f[0], ("uid".to_string(), "off".to_string(), String::new()));
        assert_eq!(f[1], ("v6".to_string(), "inactive".to_string(), "no listener".to_string()));
        assert_eq!(f[2], ("fake6".to_string(), "failed".to_string(), "no dummy: x".to_string()));
        assert_eq!(feature_line("fake6", "failed", "no dummy: x"), "fake6=failed: no dummy: x");
        assert_eq!(feature_line("shared", "active", ""), "shared=active");
        assert!(features(&Core::Down).is_empty());
    }

    #[test]
    fn dead_core_guard_only_when_closed_and_up() {
        assert!(crash_guard_needed("closed", true));
        assert!(!crash_guard_needed("closed", false));
        assert!(!crash_guard_needed("open", true));
        assert!(!crash_guard_needed("", true));
    }

    #[test]
    fn hotspot_patterns() {
        assert!(iface_match("ap+ swlan+ bt-pan", "ap0"));
        assert!(iface_match("ap+ swlan+ bt-pan", "bt-pan"));
        assert!(!iface_match("ap+ swlan+ bt-pan", "bt-pan1"));
        assert!(!iface_match("ap+ swlan+ bt-pan", "wlan0"));
        assert!(!iface_match("", "wlan0"));
    }

    #[test]
    fn head_tail_like_coreutils() {
        assert_eq!(head("a\nb\nc\n", 2), "a\nb\n");
        assert_eq!(tail("a\nb\nc\n", 2), "b\nc\n");
        assert_eq!(tail("a\nb", 1), "b");
        assert_eq!(tail("", 3), "");
    }

    #[test]
    fn fake6_like_the_shell() {
        assert!(fake6_valid("fd12:3456::1"));
        assert!(!fake6_valid("2408:8207::5"));
        assert!(!fake6_valid("fe80::1"));
        assert!(!fake6_valid("::ffff:1.2.3.4"));
        assert!(!fake6_valid("64:ff9b::1.2.3.4"));
    }
}

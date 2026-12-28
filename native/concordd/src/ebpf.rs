//! The `ebpf` command group (replaces scripts/ebpf.sh, ebpf-sup.sh and ebpf-diag.sh): the eBPF data
//! plane, the module's only data plane since r8-fix29.
//!
//!   concordd ebpf check   kited probe + other transparent proxies; the reasons, exit 1 when refused
//!   concordd ebpf up      check, the helper netfilter rules, kited under the supervisor; waits until
//!                         kited reports ready
//!   concordd ebpf down    kited down (it removes only its own filters, rules, routes, sysctls and
//!                         the fake IPv6 dummy link) + the helper rules; once after an upgrade from a
//!                         version with the iptables data plane, also its leftovers
//!   concordd ebpf status  kited status, the supervisor, the settings eBPF mode ignores
//!   concordd ebpf diag    status plus the network view (ip rules, routes, tc filters, kited.log)
//!   concordd ebpf ignored | legacy-down
//!   concordd ebpf run     (internal) the supervisor "up" starts: restarts kited, reads its JSON
//!                         events (problems -> run/last_error, network change -> core connections /
//!                         DNS cache reset, FAIL_MODE=closed guard, optional features -> fallbacks)
//!
//! Output, exit codes, service.log lines, state files and every ip / iptables / ip6tables / tc /
//! kited command are those of the old scripts (`tests/dataplane.sh` compares them with a golden
//! recorded from ebpf.sh); only the command name in the caller line and the usage changed.
//!
//! The helper netfilter rules are still `scripts/ebpf-rules.sh` (ported later): its functions
//! (aux_up, aux_down, del_chain, fc_set, on_feature, v6_off, legacy_down) run in `sh` with the
//! environment ebpf.sh gave them (the settings plus the paths and values it derived), and the
//! helpers they called come back here: elog / ign_add / alive (`concordd ebpf log|ignored-add|
//! alive`) and the per-app chain parts (`concordd apps filter|apply-unproxied`).
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::apps::{self, Sel};
use crate::settings::{self, Ini, FAKE6_DOC, FAKE6_ULA};
use crate::util::{alive, cat, local_time, now_secs, protect_pid, read_text, self_exe, trim_log, Paths};

const USAGE: &str = "usage: concordd ebpf check|up|down|status|diag|legacy-down";
const IPT: &str = "iptables -w 64";
const IP6T: &str = "ip6tables -w 64";

/// What the helper functions of ebpf-rules.sh call back (the shell has no other way to reach them).
const PRELUDE: &str = r#"elog() { "$CONCORDD" ebpf log "$*"; }
ign_add() { "$CONCORDD" ebpf ignored-add "$1"; }
alive() { "$CONCORDD" ebpf alive "$1" "$2"; }
app_filter() { "$CONCORDD" apps filter "$@"; }
app_apply_unproxied() { "$CONCORDD" apps apply-unproxied "$@"; }
"#;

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

/// kited exit code -> text
pub fn exit_reason(rc: i32, port: &str) -> String {
    match rc {
        4 => "内核或设备不支持（需要 Linux 5.7+ 的 bpf_sk_assign，一般是 GKI 5.10+）".into(),
        6 => "权限不足（需要 root，且 SELinux 允许加载 BPF）".into(),
        7 => format!("核心没有在 TProxy 端口 {port} 监听"),
        8 => "资源冲突（tc 优先级或 fwmark 位已被占用）".into(),
        9 => "有网卡或 lo 的 eBPF 过滤器重试和重建后仍然挂不上".into(),
        5 => "kited 已经在运行".into(),
        2 => "kited 参数错误".into(),
        _ => format!("kited 出错（退出码 {rc}）"),
    }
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

/// A text field of a one-line JSON event (ebpf-sup.sh ev_field: the last `"key":"` followed by a
/// value up to its quote; kited's values have no escaped quotes).
pub fn ev_field(line: &str, key: &str) -> String {
    let pat = format!("\"{key}\":\"");
    let mut end = line.len();
    while let Some(i) = line[..end].rfind(&pat) {
        let rest = &line[i + pat.len()..];
        if let Some(q) = rest.find('"') {
            return rest[..q].to_string();
        }
        end = i;
        if end == 0 {
            break;
        }
    }
    String::new()
}

/// the ready event's pid: the last `"pid":` followed by digits
fn ev_pid(line: &str) -> Option<String> {
    let mut end = line.len();
    while let Some(i) = line[..end].rfind("\"pid\":") {
        let d: String = line[i + 6..].chars().take_while(char::is_ascii_digit).collect();
        if !d.is_empty() {
            return Some(d);
        }
        end = i;
    }
    None
}

/// kited's error message from its events (the two sed patterns of ebpf.sh up)
fn error_message(kev: &str) -> String {
    let mut last = String::new();
    let ev = "\"event\":\"error\"";
    let msg = "\"message\":\"";
    for l in kev.lines() {
        let mut cur = l.to_string();
        // .*"event":"error".*"message":"\(.*\)".*
        if let Some(e) = cur.rfind(ev) {
            if let Some(m) = cur[e + ev.len()..].rfind(msg).map(|m| m + e + ev.len()) {
                let rest = &cur[m + msg.len()..];
                if let Some(q) = rest.rfind('"') {
                    let v = rest[..q].to_string();
                    last = v.clone();
                    cur = v;
                }
            }
        }
        // .*"message":"\(.*\)".*"event":"error".*
        if let Some(s) = cur.rfind(ev) {
            if let Some(q) = cur[..s].rfind('"') {
                if let Some(m) = cur[..q].rfind(msg).filter(|m| m + msg.len() <= q) {
                    last = cur[m + msg.len()..q].to_string();
                }
            }
        }
    }
    last
}

/// The failed critical checks of `kited probe --json` (name: detail, at most 3, joined by ';').
fn probe_why(pj: &str) -> String {
    let mut v = Vec::new();
    for rec in pj.split(['{', '\n']) {
        let r = rec.split('}').next().unwrap_or("");
        if !(r.contains("\"critical\":true") && r.contains("\"ok\":false")) {
            continue;
        }
        let mut d = r.to_string();
        if let Some(i) = d.rfind("\"detail\":\"") {
            d = d[i + 10..].to_string();
        }
        if let Some(i) = d.find("\",\"name\"") {
            d.truncate(i);
        }
        let mut n = r.to_string();
        if let Some(i) = n.rfind("\"name\":\"") {
            n = n[i + 8..].to_string();
        }
        if let Some(i) = n.find('"') {
            n.truncate(i);
        }
        v.push(format!("{n}: {d}"));
        if v.len() == 3 {
            break;
        }
    }
    v.join(";")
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
    fn kited(&self) -> PathBuf {
        self.p.bin("kited")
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

    // ------------------------------------------------------------------ ebpf-rules.sh
    /// The environment ebpf.sh gave the helper functions: every setting as sourcing settings.ini
    /// set it, the defaults and derived values, the paths.
    fn rules_env(&self) -> Vec<(String, String)> {
        let mut e: Vec<(String, String)> = self.ini.vals.clone();
        let r = |f: &str| Self::s(&self.run(f));
        let set = [
            ("TPROXY_PORT", self.tproxy_port.clone()),
            ("DNS_PORT", self.d("DNS_PORT", "1153")),
            ("CONTROLLER_PORT", self.d("CONTROLLER_PORT", "9090")),
            ("WEB_PORT", self.d("WEB_PORT", "9091")),
            ("ROUTING_MARK", self.routing_mark.clone()),
            ("TPROXY_MARK", self.tproxy_mark.clone()),
            ("ROUTE_TABLE", self.route_table.clone()),
            ("RULE_PREF", self.rule_pref.clone()),
            ("CORE_GID", self.d("CORE_GID", "3005")),
            ("EBPF_STEER_MARK", self.steer_mark.clone()),
            ("EBPF_ROUTE_TABLE", self.ebpf_table.clone()),
            ("EBPF_RULE_PREF", self.ebpf_pref.clone()),
            ("EBPF_TC_PRIO", self.tc_prio.clone()),
            ("DNS_UPSTREAMS", self.dns_upstreams.clone()),
            ("HOTSPOT_IFACES", self.hotspot_ifaces.clone()),
            ("FAKE6", self.fake6.clone()),
            ("FAKE6_RAW", self.fake6_raw.clone()),
            ("FAKE6_BAD", self.fake6_bad.clone()),
            ("FAKE6_ULA", FAKE6_ULA.to_string()),
            ("FAKE6_DOC", FAKE6_DOC.to_string()),
            ("RESERVED4", self.reserved4.clone()),
            ("RESERVED6", self.reserved6.clone()),
            ("IPT_MARKS", self.ipt_marks().to_string()),
            ("RM", self.rm()),
            ("CRM", self.crm()),
            ("SELV", apps::SELV.to_string()),
            ("IPT", IPT.to_string()),
            ("IP6T", IP6T.to_string()),
            ("DIR", Self::s(&self.p.dir)),
            ("CONCORD_DIR", Self::s(&self.p.dir)),
            ("RUN", Self::s(&self.p.run)),
            ("SVC", Self::s(&self.p.svc)),
            ("TOKEN_FILE", Self::s(&self.p.token)),
            ("CONCORDD", Self::s(&self_exe(&self.p))),
            ("KITED", Self::s(&self.kited())),
            ("KRUN", Self::s(&self.krun())),
            ("KPIN", Self::s(&self.p.kited_pin)),
            ("UIDF", Self::s(&self.uidf())),
            ("MODULES_DIR", Self::s(&self.p.modules_dir)),
            ("SUPF", r("ebpf.pid")),
            ("KSTOP", r("ebpf.stopping")),
            ("KEV", r("kited.events")),
            ("KLOG", r("kited.log")),
            ("ERRF", r("last_error")),
            ("KRC", r("kited.rc")),
            ("FCF", r("ebpf.failclosed")),
            ("IGN", r("ebpf.ignored")),
            ("FEATF", r("ebpf.features")),
            ("V6STF", r("ebpf.v6")),
            ("V6FWD", r("ebpf.v6fwd")),
            ("V6FAKE_ADDR", r("v6fake.addr")),
            ("LEGACY", r("legacy_iptables.pending")),
        ];
        for (k, v) in set {
            e.retain(|(x, _)| x != k);
            e.push((k.to_string(), v));
        }
        e
    }

    /// Run functions of scripts/ebpf-rules.sh (`sh -c '. ebpf-rules.sh; FUNC ARGS'`, several
    /// separated by ";" in `script`); the exit status of the last.
    fn rules(&self, script: &str, args: &[&str]) -> i32 {
        let _ = std::io::stdout().flush();
        let mut c = Command::new("sh");
        c.arg("-c")
            .arg(format!("{PRELUDE}. \"$0\" || exit 1\n{script}"))
            .arg(self.p.script("ebpf-rules.sh"))
            .args(args)
            .envs(self.rules_env())
            .stdin(Stdio::null());
        if self.quiet.get() {
            c.stdout(Stdio::null()).stderr(Stdio::null());
        }
        c.status().map(code_of).unwrap_or(127)
    }
    fn rule(&self, func: &str, args: &[&str]) -> i32 {
        self.rules(&format!("{func} \"$@\""), args)
    }

    // ------------------------------------------------------------------ kited
    /// up / probe options, all from settings.ini (a string split into words, like the shell did)
    fn kited_args(&self) -> Vec<String> {
        let b: Vec<&str> = self.reserved4.split_whitespace().chain(self.dns_upstreams.split_whitespace()).collect();
        let mut s = format!(
            "--run-dir {} --pin-dir {} --port {} --proxy-ip 127.0.0.1 --mark {} --steer-mark {} --table {} --rule-pref {} --tc-prio {} --no-default-bypass --bypass-cidr {}",
            Self::s(&self.krun()),
            Self::s(&self.p.kited_pin),
            self.tproxy_port,
            self.routing_mark,
            self.steer_mark,
            self.ebpf_table,
            self.ebpf_pref,
            self.tc_prio,
            b.join(",")
        );
        if self.sel.selecting() {
            s.push_str(&format!(" --uid-mode {} --uid-file {}", self.sel.mode, Self::s(&self.uidf())));
        }
        if self.on("PROXY_HOTSPOT") {
            let h: Vec<&str> = self.hotspot_ifaces.split_whitespace().collect();
            s.push_str(&format!(" --shared-ifaces {}", h.join(",")));
        }
        if self.on("IPV6_TPROXY") {
            s.push_str(" --v6");
            if self.on("IPV6_FAKE") {
                s.push_str(&format!(" --fake6 {}", self.fake6));
            }
        }
        s.split_whitespace().map(str::to_string).collect()
    }

    /// TZ for kited: the phone's UTC offset as a POSIX zone (kited is static musl without
    /// zoneinfo; its kited.log lines would be in UTC otherwise)
    fn kited_tz() -> String {
        let z = Command::new("date")
            .arg("+%z")
            .stderr(Stdio::null())
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        crate::web::tz_posix(&z)
    }

    /// `kited ARGS >> run/kited.log 2>&1`
    fn kited_logged(&self, args: &[String], tz: bool) {
        let mut c = Command::new(self.kited());
        c.args(args).stdin(Stdio::null());
        if tz {
            c.env("TZ", Self::kited_tz());
        }
        if let Ok(f) = fs::OpenOptions::new().create(true).append(true).open(self.run("kited.log")) {
            if let Ok(g) = f.try_clone() {
                c.stdout(f).stderr(g);
            }
        }
        let _ = c.status();
    }

    /// uids of the selected apps (every Android user) for kited --uid-file, refreshed at every
    /// start; `report` logs packages that are not installed ("up" only)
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

    /// the supervisor's pid (an old version's "sh ebpf.sh run" too, so a down after an upgrade
    /// stops it)
    fn sup_pid(&self) -> Option<u32> {
        let f = self.run("ebpf.pid");
        alive(&f, "ebpf\0run").or_else(|| alive(&f, "ebpf.sh"))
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
    /// run time are added by the supervisor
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

    /// (reasons, ok)
    fn check(&self) -> (Vec<String>, bool) {
        let mut out = Vec::new();
        if !executable(&self.kited()) {
            return (vec!["模块里没有 kited（这个安装包不含 eBPF 数据面）".into()], false);
        }
        let sm = shnum(&self.steer_mark);
        if sm & (self.ipt_marks() | shnum(&self.routing_mark) | 0x20000) != 0 || sm == 0 {
            return (vec![format!("EBPF_STEER_MARK={} 与模块已有的 fwmark 位重叠", self.steer_mark)], false);
        }
        let mut bad = false;
        let mut a = vec!["probe".to_string(), "--json".to_string()];
        a.extend(self.kited_args());
        let (pj, rc) = match Command::new(self.kited()).args(&a).stdin(Stdio::null()).stderr(Stdio::null()).output() {
            Ok(o) => (String::from_utf8_lossy(&o.stdout).into_owned(), code_of(o.status)),
            Err(_) => (String::new(), 126),
        };
        let pj = pj.trim_end_matches('\n').to_string();
        if rc != 0 {
            let why = probe_why(&pj);
            let why = if why.is_empty() { String::new() } else { format!("（{why}）") };
            out.push(format!("eBPF 能力检测未通过：{}{why}", exit_reason(rc, &self.tproxy_port)));
            bad = true;
        }
        let _ = fs::write(self.run("ebpf.probe.json"), format!("{pj}\n"));
        let c = self.conflicts();
        if !c.is_empty() {
            out.extend(c);
            bad = true;
        }
        (out, !bad)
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
        if self.rule("aux_up", &[]) != 0 {
            self.elog("ERROR: helper netfilter rules failed");
            let _ = fs::write(&errf, "eBPF 数据面：iptables 辅助规则失败\n");
            self.rule("aux_down", &[]);
            return 1;
        }
        let _ = fs::remove_file(self.run("ebpf.stopping"));
        let _ = fs::remove_file(self.run("kited.rc"));
        let kev = self.run("kited.events");
        let _ = fs::write(&kev, "");
        // the supervisor: no terminal, SIGHUP ignored (nohup), stays in this process group
        let mut c = Command::new(self_exe(&self.p));
        c.args(["ebpf", "run"])
            .env("CONCORD_DIR", &self.p.dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        unsafe {
            c.pre_exec(|| {
                libc::signal(libc::SIGHUP, libc::SIG_IGN);
                Ok(())
            });
        }
        let _ = c.spawn();
        let ready = || read_text(&kev).is_some_and(|t| t.contains("\"event\":\"ready\""));
        let mut i = 0;
        while i < 150 {
            if ready() {
                break;
            }
            if i > 5 && self.sup_pid().is_none() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
            i += 1;
        }
        if ready() {
            let t = read_text(&kev).unwrap_or_default();
            let l = t.lines().filter(|l| l.contains("\"event\":\"ready\"")).next_back().unwrap_or("");
            self.elog(&format!("eBPF data plane up: {l}"));
            let _ = fs::write(self.run("dataplane"), "ebpf\n");
            return 0;
        }
        let rc = cat(&self.run("kited.rc"));
        let mut m = error_message(&read_text(&kev).unwrap_or_default());
        if m.is_empty() {
            m = read_text(&self.run("kited.log"))
                .map(|t| t.trim_end_matches('\n').rsplit('\n').next().unwrap_or("").to_string())
                .unwrap_or_default();
        }
        let reason = |sep: &str| {
            if rc.is_empty() {
                String::new()
            } else {
                format!("{}{sep}", exit_reason(shnum(&rc) as i32, &self.tproxy_port))
            }
        };
        self.elog(&format!("ERROR: kited did not start: {}{m}", reason(": ")));
        let _ =
            fs::write(&errf, format!("eBPF 数据面启动失败，模块拒绝启动：{}{m}（没有可退回的数据面）\n", reason("：")));
        self.quiet.set(true);
        self.down();
        self.quiet.set(false);
        1
    }

    pub fn down(&self) -> i32 {
        let _ = fs::write(self.run("ebpf.stopping"), "");
        if self.run("legacy_iptables.pending").is_file() {
            self.rule("legacy_down", &[]);
        }
        let mut was = self.krun().join("state.json").is_file();
        if let Some(s) = self.sup_pid() {
            unsafe { libc::kill(s as i32, libc::SIGTERM) };
            was = true;
        }
        // kited removes only what it added (its filters by name, rule, route, sysctls, pins)
        if executable(&self.kited()) {
            let a: Vec<String> = [
                "down",
                "--run-dir",
                &Self::s(&self.krun()),
                "--pin-dir",
                &Self::s(&self.p.kited_pin),
                "--table",
                &self.ebpf_table,
                "--rule-pref",
                &self.ebpf_pref,
                "--steer-mark",
                &self.steer_mark,
                "--mark",
                &self.routing_mark,
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
            self.kited_logged(&a, true);
        }
        self.rules("aux_down; del_chain \"$IPT\" filter OUTPUT CONCORD_EB_FC", &[]);
        for f in ["ebpf.pid", "kited.pid", "ebpf.ignored", "ebpf.failclosed", "ebpf.reset", "dataplane"] {
            let _ = fs::remove_file(self.run(f));
        }
        for e in fs::read_dir(&self.p.run).into_iter().flatten().flatten() {
            if e.file_name().to_str().is_some_and(|n| n.starts_with("kited.rc.")) {
                let _ = fs::remove_file(e.path());
            }
        }
        if was {
            self.elog("eBPF data plane down");
        }
        0
    }

    // ------------------------------------------------------------------ supervisor
    fn give_up(&self, why: &str) {
        let fm = self.d("FAIL_MODE", "open");
        let errf = self.run("last_error");
        if fm == "closed" {
            self.rule("fc_set", &["all"]);
            let _ =
                fs::write(&errf, format!("{why}；FAIL_MODE=closed：IPv4 出站已拦截（不会直连），请在面板重启内核\n"));
        } else {
            let _ = fs::write(&errf, format!("{why}（现在应用直连，不经过代理；请在面板重启内核）\n"));
        }
        self.elog(&format!("ERROR: {why} (FAIL_MODE={fm})"));
        let a: Vec<String> = ["down", "--run-dir", &Self::s(&self.krun()), "--pin-dir", &Self::s(&self.p.kited_pin)]
            .iter()
            .map(|s| s.to_string())
            .collect();
        self.kited_logged(&a, false);
    }

    /// Default network changed: the core's connections and DNS cache belong to the old network.
    /// Close them through the Clash API so apps reconnect over the new one at once (at most once
    /// in 30 s).
    fn core_reset(&self) {
        let l = self.run("ebpf.reset");
        let now = now_secs();
        if l.is_file() {
            let t: u64 = cat(&l).trim().parse().unwrap_or(0);
            if (now as i64) - (t as i64) < 30 {
                return;
            }
        }
        let _ = fs::write(&l, format!("{now}\n"));
        let port: u16 = self.d("CONTROLLER_PORT", "9090").trim().parse().unwrap_or(9090);
        let tok = read_text(&self.p.token).map(|t| t.replace(['\r', '\n'], "")).unwrap_or_default();
        let max = Duration::from_secs(std::env::var("API_MAX_TIME").ok().and_then(|v| v.parse().ok()).unwrap_or(60));
        let me = Eb::new(&self.p);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(1));
            let code = |m: &str, path: &str| {
                crate::service::clash(port, &tok, m, path, "", max)
                    .map(|(c, _)| c.to_string())
                    .unwrap_or_else(|| "no answer".into())
            };
            let c = code("DELETE", "/connections");
            let d = code("POST", "/cache/dns/flush");
            me.quiet.set(true);
            me.elog(&format!("network changed: core connections closed (HTTP {c}), DNS cache flushed (HTTP {d})"));
            let _ = fs::remove_file(me.run("ebpf.reset"));
        });
    }

    /// one kited JSON event line
    fn on_event(&self, l: &str) {
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(self.run("kited.events")) {
            let _ = writeln!(f, "{l}");
        }
        let errf = self.run("last_error");
        if l.contains("\"event\":\"ready\"") {
            if let Some(pid) = ev_pid(l) {
                let _ = fs::write(self.run("kited.pid"), format!("{pid}\n"));
                if let Ok(n) = pid.parse() {
                    protect_pid(n);
                }
            }
        } else if l.contains("\"event\":\"netchange\"") {
            self.core_reset();
        } else if l.contains("\"event\":\"stale\"") {
            let m = ev_field(l, "message");
            self.elog(&format!("WARN: kited: not steered right now: {m}"));
            let _ = fs::write(&errf, format!("eBPF 数据面运行中：有网卡没有接管（kited 正在重试）：{m}\n"));
            if l.contains("\"lo\":false") {
                self.rule("fc_set", &["all"]);
            } else {
                self.rule("fc_set", &[&ev_field(l, "missing_ifaces")]);
            }
        } else if l.contains("\"event\":\"healthy\"") {
            self.elog("kited: every uplink steered again");
            if read_text(&errf).is_some_and(|t| t.lines().any(|x| x.starts_with("eBPF 数据面运行中"))) {
                let _ = fs::remove_file(&errf);
            }
            self.rule("fc_set", &[""]);
        } else if l.contains("\"event\":\"feature\"") {
            self.rule("on_feature", &[&ev_field(l, "name"), &ev_field(l, "state"), &ev_field(l, "message")]);
        } else if l.contains("\"event\":\"shared_error\"") {
            self.elog(&format!(
                "WARN: kited: hotspot interface {} not taken: {}",
                ev_field(l, "ifname"),
                ev_field(l, "message")
            ));
        }
        // ready with nothing missing: lift the guard left from a restart
        if l.contains("\"event\":\"ready\"") && l.contains("\"missing\":[]") {
            self.rule("fc_set", &[""]);
        }
        trim_log(&self.run("kited.log"), 524288);
    }

    /// The supervisor ("up" starts it): restarts kited, reads its events while it runs (blocks on
    /// the pipe: no wake-ups of its own).
    pub fn supervise(&self) -> i32 {
        // never holds (or passes on) the state lock: the event handlers run outside it
        std::env::remove_var("CONCORD_LOCKED");
        self.quiet.set(true);
        let me = std::process::id();
        let _ = fs::write(self.run("ebpf.pid"), format!("{me}\n"));
        protect_pid(me);
        let (mut n, mut ns, mut t0, mut first) = (0u32, 0u32, now_secs(), true);
        let tz = Self::kited_tz();
        let (kev, klog, krc, kstop) =
            (self.run("kited.events"), self.run("kited.log"), self.run("kited.rc"), self.run("ebpf.stopping"));
        let krc_me = self.run(&format!("kited.rc.{me}"));
        let max: u32 = self.d("WATCHDOG_MAX", "5").trim().parse().unwrap_or(5);
        loop {
            let _ = fs::write(&kev, "");
            trim_log(&klog, 524288);
            let _ = fs::remove_file(&krc);
            let _ = fs::remove_file(&krc_me);
            // after the first start: the core may be restarting too (no listener yet), and an
            // uplink that fails to attach is retried by kited itself; after 3 stale exits in the
            // window kited stays up and keeps retrying instead
            if !first {
                self.write_uids(false);
            }
            let mut a = vec!["up".to_string(), "--json".to_string()];
            a.extend(self.kited_args());
            if !first {
                a.push("--allow-no-listener".into());
            }
            if ns < 3 {
                a.push("--stale-exit".into());
                a.extend(self.d("EBPF_STALE_EXIT", "30").split_whitespace().map(str::to_string));
            }
            let mut c = Command::new(self.kited());
            c.args(&a).env("TZ", &tz).stdin(Stdio::null()).stdout(Stdio::piped());
            match fs::OpenOptions::new().create(true).append(true).open(&klog) {
                Ok(f) => c.stderr(f),
                Err(_) => c.stderr(Stdio::null()),
            };
            let rc = match c.spawn() {
                Ok(mut ch) => {
                    if let Some(out) = ch.stdout.take() {
                        let mut r = BufReader::new(out);
                        let mut buf = Vec::new();
                        loop {
                            buf.clear();
                            match r.read_until(b'\n', &mut buf) {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {}
                            }
                            // (read -r: a last line without its newline is not read)
                            if buf.last() != Some(&b'\n') {
                                break;
                            }
                            buf.pop();
                            self.on_event(&String::from_utf8_lossy(&buf));
                        }
                    }
                    ch.wait().map(code_of).unwrap_or(1)
                }
                Err(_) => 127,
            };
            let _ = fs::write(&krc_me, format!("{rc}\n"));
            let _ = fs::rename(&krc_me, &krc);
            if kstop.exists() {
                break;
            }
            // kited is gone: its IPv6 with it (fail fast again until the next kited reports it)
            if self.on("IPV6_TPROXY") {
                self.rule("v6_off", &["kited exited"]);
            }
            if first && !read_text(&kev).is_some_and(|t| t.contains("\"event\":\"ready\"")) {
                // the first start failed: "up" reports it and takes everything down
                break;
            }
            first = false;
            let now = now_secs();
            if now.saturating_sub(t0) > 600 {
                n = 0;
                ns = 0;
                t0 = now;
            }
            match rc {
                2 | 4 | 6 => {
                    // deterministic: a restart would fail the same way
                    self.give_up(&format!("eBPF 数据面已停止：{}", exit_reason(rc, &self.tproxy_port)));
                    break;
                }
                9 => {
                    ns += 1;
                    self.elog(&format!("kited exited: {} ({ns} in this window); restarting", exit_reason(9, "")));
                    std::thread::sleep(Duration::from_secs(1));
                    if kstop.exists() {
                        break;
                    }
                    continue;
                }
                _ => {}
            }
            n += 1;
            self.elog(&format!(
                "kited exited unexpectedly (status {rc}: {}, {n} in this window)",
                exit_reason(rc, &self.tproxy_port)
            ));
            if n > max {
                self.give_up(&format!(
                    "eBPF 数据面 10 分钟内退出超过 {} 次，已停止（最后一次：{}）",
                    self.d("WATCHDOG_MAX", "5"),
                    exit_reason(rc, &self.tproxy_port)
                ));
                break;
            }
            self.rule("fc_set", &["all"]);
            std::thread::sleep(Duration::from_secs(match n {
                1 => 2,
                2 => 5,
                3 => 15,
                _ => 60,
            }));
            if kstop.exists() {
                break;
            }
        }
        let _ = fs::remove_file(self.run("ebpf.pid"));
        let _ = fs::remove_file(self.run("kited.pid"));
        0
    }

    // ------------------------------------------------------------------ status / diag
    pub fn status_text(&self) -> String {
        let mut o = String::new();
        let s = match self.sup_pid() {
            Some(p) => format!("running pid {p}"),
            None => "stopped".into(),
        };
        let dp = self.run("dataplane");
        let active = if dp.is_file() { cat(&dp) } else { "none".into() };
        o.push_str(&format!("dataplane: ebpf (active: {active})\nsupervisor: {s}\n"));
        if executable(&self.kited()) {
            o.push_str(&run_merged(
                &Self::s(&self.kited()),
                &["status", "--run-dir", &Self::s(&self.krun()), "--pin-dir", &Self::s(&self.p.kited_pin)],
            ));
        }
        let feat = read_text(&self.run("ebpf.features")).unwrap_or_default();
        if !feat.is_empty() {
            o.push_str("features (supervisor view):\n");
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
        let mut o = self.status_text();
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
            o.push_str("== tc: not installed (kited status above reads the filters itself)\n");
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
        o.push_str("== fake IPv6 (kited's concord6 dummy link)\n");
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
        o.push_str("== kited events (last 10)\n");
        o.push_str(&tail(&read_text(&self.run("kited.events")).unwrap_or_default(), 10));
        o.push_str("== kited.log (last 40)\n");
        o.push_str(&tail(&read_text(&self.run("kited.log")).unwrap_or_default(), 40));
        o
    }
}

pub fn main(p: &Paths, args: &[String]) -> i32 {
    let cmd = args.first().map(String::as_str).unwrap_or("");
    let arg = |i: usize| args.get(i).map(String::as_str).unwrap_or("");
    let e = Eb::new(p);
    if e.reserved4.is_empty() || e.reserved6.is_empty() {
        eprintln!("concordd ebpf: reserved ranges missing (settings.def)");
        return 1;
    }
    let print = |s: &str| {
        let mut o = std::io::stdout().lock();
        let _ = o.write_all(s.as_bytes());
        let _ = o.flush();
    };
    match cmd {
        "check" => {
            let (lines, ok) = e.check();
            for l in lines {
                println!("{l}");
            }
            if ok {
                0
            } else {
                1
            }
        }
        "up" => {
            crate::service::log_caller(p, "concordd ebpf up");
            e.up()
        }
        "down" => {
            crate::service::log_caller(p, "concordd ebpf down");
            e.down()
        }
        "status" => {
            print(&e.status_text());
            0
        }
        "diag" => {
            print(&e.diag_text());
            0
        }
        "run" => e.supervise(),
        "ignored" => {
            for l in e.ignored() {
                println!("{l}");
            }
            0
        }
        "legacy-down" => e.rule("legacy_down", &[]),
        // (internal: the helpers scripts/ebpf-rules.sh calls back)
        "log" => {
            e.elog(arg(1));
            0
        }
        "ignored-add" => {
            e.ign_add(arg(1));
            0
        }
        "alive" => match alive(Path::new(arg(1)), arg(2)) {
            Some(pid) => {
                println!("{pid}");
                0
            }
            None => 1,
        },
        _ => {
            println!("{USAGE}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_numbers() {
        assert_eq!(shnum("0x2000000"), 0x2000000);
        assert_eq!(shnum("010"), 8);
        assert_eq!(shnum("7990"), 7990);
        assert_eq!(shnum("x"), 0);
        assert_eq!(shnum(""), 0);
    }

    #[test]
    fn event_fields_like_sed() {
        let l = r#"{"event":"stale","lo":true,"message":"wlan0: x","missing":[{"ifname":"wlan0"}],"missing_ifaces":"wlan0 rmnet_data0"}"#;
        assert_eq!(ev_field(l, "message"), "wlan0: x");
        assert_eq!(ev_field(l, "missing_ifaces"), "wlan0 rmnet_data0");
        assert_eq!(ev_field(l, "ifname"), "wlan0");
        assert_eq!(ev_field(l, "nope"), "");
        assert_eq!(ev_pid(r#"{"event":"ready","pid":123,"x":"pid"}"#).as_deref(), Some("123"));
        assert_eq!(ev_pid(r#"{"event":"ready"}"#), None);
    }

    #[test]
    fn kited_error_message() {
        let e = r#"{"code":8,"event":"error","message":"tc priority 1 is used (bpf sb_tc)"}"#;
        assert_eq!(error_message(e), "tc priority 1 is used (bpf sb_tc)");
        let e2 = r#"{"message":"first","event":"error"}"#;
        assert_eq!(error_message(e2), "first");
        assert_eq!(error_message("{\"event\":\"ready\"}\n"), "");
    }

    #[test]
    fn probe_reasons() {
        let pj = r#"{"checks":[{"critical":true,"detail":"verifier rejected x: unknown func","name":"bpf_load","ok":false},{"critical":true,"detail":"fine","name":"steer","ok":true},{"critical":false,"detail":"d","name":"n","ok":false}],"ok":false}"#;
        assert_eq!(probe_why(pj), "bpf_load: verifier rejected x: unknown func");
        assert_eq!(probe_why(""), "");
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

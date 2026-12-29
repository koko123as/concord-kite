//! Wi-Fi auto direct (settings.ini WIFI_DIRECT_SSIDS): while the phone's default network is a
//! Wi-Fi whose name (SSID) is on the list, the core runs in `direct` mode; when it leaves that
//! Wi-Fi the mode it had before is put back. (NetProxy's "按 Wi-Fi SSID 在基础模式与 Direct 之间
//! 自动切换", host/network.go networkPolicy: the data plane stays as it is and only the core's
//! routing becomes Direct.)
//!
//! Driven by the daemon's eBPF watcher (`watch.rs`, after its data plane sync, only while the
//! helper rules are up). The reading (the core's mode, the Wi-Fi name: nl80211, `cmd`, `dumpsys`,
//! together up to ~15 s on a busy phone) is done without the state lock; the lock is taken again,
//! once and without waiting, only for the decision, the switch and the state file, and the pass
//! is dropped when a start / stop / apply holds it or reloaded the core meanwhile (findings F2-4).
//! Every pass reads the core's mode (`GET /configs`); the SSID is read again when
//! the core's `GET /ebpf` reports another default network (its netchange signature) and at least
//! every CONCORD_WIFI_POLL_MS (30 s). The mode is switched through the core's external controller
//! (`PATCH /configs {"mode":...}`), the way the panel switches it.
//!
//! Who set the mode is remembered in run/wifi_direct.json, so a manual choice is never overridden:
//! - switched here: `active`, with the mode it replaced (`prevMode`);
//! - the mode left `direct` while active and the core was not reloaded / restarted in between
//!   (run/core.reloaded, the core's pid, the generated profile's mtime): someone (the panel, an
//!   external dashboard) chose another mode, so it is `manual` and left alone until the phone
//!   leaves that Wi-Fi; nothing is restored then either;
//! - the mode left `direct` because the core reloaded or restarted (the profile's own mode is back):
//!   switched to `direct` again while still on that Wi-Fi;
//! - `direct` chosen by hand on a listed Wi-Fi is not taken over (nothing is restored later).
//!
//! The SSID, in this order: the kernel's nl80211 interface info for the default network's Wi-Fi
//! interface (generic netlink, no Android permission involved: what NetProxy's netproxyd reads),
//! then `cmd wifi status`, then `dumpsys wifi`. Since Android 10 the framework answers
//! `<unknown ssid>` while location is off; that is shown in the status (`note`) and the state is
//! kept as it was (an unreadable name neither switches nor restores).
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::ebpf::Core;
use crate::json::{self, Map, Value};
use crate::settings::Ini;
use crate::util::{json_str, read_text, Paths};

pub const STATE_FILE: &str = "wifi_direct.json";
/// written by `concordd service` after every profile the core took over its controller (apply,
/// rollback, reload): the mode the core runs in is the profile's own again
pub const RELOAD_FILE: &str = "core.reloaded";
pub const KEY: &str = "WIFI_DIRECT_SSIDS";
/// what the framework says for a name it hides (Android 10+ without location)
pub const UNKNOWN_SSID: &str = "<unknown ssid>";
pub const NOTE_HIDDEN: &str = "系统隐藏了 Wi-Fi 名称（<unknown ssid>）：Android 10 起未开启定位服务时读不到 SSID，内核 nl80211 也没有给出名称。请打开系统定位，自动直连保持原状态";

fn poll() -> Duration {
    let ms = std::env::var("CONCORD_WIFI_POLL_MS").ok().and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(30_000);
    Duration::from_millis(ms)
}

/// How long the phone must stay off the Wi-Fi before the old mode is put back / a manual choice
/// is dropped (debounce for roaming, a reconnect, a moment on mobile data):
/// CONCORD_WIFI_LEAVE_MS, else 10 s, at most one Wi-Fi poll interval.
fn leave_hold() -> u64 {
    let ms = std::env::var("CONCORD_WIFI_LEAVE_MS").ok().and_then(|v| v.trim().parse::<u64>().ok());
    let ms = ms.unwrap_or_else(|| 10_000.min(poll().as_millis() as u64));
    ms.div_ceil(1000)
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The setting split into names: separated by spaces; a name with spaces in it is written
/// between single quotes (`Home 'My Cafe 5G' 家里`, findings F2-3). A quote opens a name only at
/// the start of a word and closes it only before a space or the end, so an apostrophe inside a
/// name (`Bob's`) is kept as it is and `'Bob's iPhone'` is one name. Err: a quote left open.
/// (Empty names `''` are dropped.)
pub fn parse_ssids(raw: &str) -> Result<Vec<String>, String> {
    let c: Vec<char> = raw.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        if c[i].is_whitespace() {
            i += 1;
            continue;
        }
        let name: String;
        if c[i] == '\'' {
            // quoted: up to a quote followed by a space or the end
            let start = i + 1;
            let mut j = start;
            loop {
                if j >= c.len() {
                    return Err(c[i..].iter().collect());
                }
                if c[j] == '\'' && (j + 1 == c.len() || c[j + 1].is_whitespace()) {
                    break;
                }
                j += 1;
            }
            name = c[start..j].iter().collect();
            i = j + 1;
        } else {
            let start = i;
            while i < c.len() && !c[i].is_whitespace() {
                i += 1;
            }
            name = c[start..i].iter().collect();
        }
        if !name.is_empty() {
            out.push(name);
        }
    }
    Ok(out)
}

/// The SSIDs of the setting (see `parse_ssids`; duplicates dropped, order kept). A quote left
/// open (which `validate` refuses) takes the rest as one name.
pub fn ssid_list(raw: &str) -> Vec<String> {
    let names = parse_ssids(raw).unwrap_or_else(|open| {
        let head = &raw[..raw.len() - open.len()];
        let mut v = parse_ssids(head).unwrap_or_default();
        let rest = open.trim_start_matches('\'');
        if !rest.is_empty() {
            v.push(rest.to_string());
        }
        v
    });
    let mut v: Vec<String> = Vec::new();
    for s in names {
        if !v.contains(&s) {
            v.push(s);
        }
    }
    v
}

/// The names written back the way the setting takes them (a name with a space quoted): one
/// string that changes whenever the list does (the state file's `list`, the log).
pub fn ssid_join(list: &[String]) -> String {
    let q: Vec<String> =
        list.iter().map(|s| if s.chars().any(char::is_whitespace) { format!("'{s}'") } else { s.clone() }).collect();
    q.join(" ")
}

/// The setting's own check (settings.def kind `ssids`): it is written into settings.ini between
/// double quotes, so no double quote, backtick, `$`, backslash or control character; names are
/// split by `parse_ssids` (a name with spaces between single quotes) and each is at most 32
/// bytes.
pub fn validate(k: &str, v: &str) -> Result<(), String> {
    if v.chars().any(|c| c.is_control() || "\"`$\\".contains(c)) {
        return Err(format!("{k} 含不允许的字符（引号、反引号、$、反斜杠或控制字符）"));
    }
    if v.len() > 1024 {
        return Err(format!("{k} 太长（最多 1024 字节）"));
    }
    let names =
        parse_ssids(v).map_err(|open| format!("{k} 里的单引号没有闭合：{open}（含空格的名称写成 'My Wi-Fi'）"))?;
    if let Some(s) = names.iter().find(|s| s.len() > 32) {
        return Err(format!("{k} 里的「{s}」超过 32 字节，不是有效的 Wi-Fi 名称"));
    }
    Ok(())
}

// ------------------------------------------------------------------ what the phone is on

/// One reading of the network: on Wi-Fi or not, and the name when it could be read.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Seen {
    /// the default network is a Wi-Fi interface
    pub wifi: bool,
    pub iface: String,
    /// None on Wi-Fi: the name could not be read (hidden by the framework, nothing answered)
    pub ssid: Option<String>,
    /// where the name came from: nl80211, cmd, dumpsys ("" when none)
    pub source: String,
    pub note: String,
}

/// The interfaces named in the core's default network signature
/// (`table 1020: wlan0#30[192.168.1.5] v4-rmnet0#12[]`, core-ebpf sys.rs).
pub fn default_ifaces(sig: &str) -> Vec<String> {
    let rest = match sig.split_once(':') {
        Some((h, r)) if h.trim_start().starts_with("table") => r,
        _ => sig,
    };
    rest.split_whitespace()
        .filter_map(|t| t.split('#').next())
        .filter(|n| !n.is_empty() && !n.contains('['))
        .map(str::to_string)
        .collect()
}

/// Whether the default network moved to other interfaces between two signatures (`old`, `new`).
/// Only the interface names count: an address or route change on the same interface (DHCP
/// renew, `wlan0#30[192.168.1.5]` to `wlan0#30[192.168.1.6]`) is the same network. An empty
/// `old` (first pass) is not a move.
pub fn ifaces_moved(old: &str, new: &str) -> bool {
    !old.trim().is_empty() && default_ifaces(old) != default_ifaces(new)
}

/// A Wi-Fi (802.11 station) interface: it has a phy in sysfs, or is named like one (wlan*).
pub fn wireless(name: &str) -> bool {
    let sys = Path::new("/sys/class/net").join(name);
    name.starts_with("wlan") || sys.join("phy80211").exists() || sys.join("wireless").exists()
}

/// A name as Android prints it: quoted UTF-8 (`"Home"`), or bare (hex for a non-UTF-8 SSID);
/// None for `<unknown ssid>` and empty.
pub fn clean_ssid(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() || t.eq_ignore_ascii_case(UNKNOWN_SSID) {
        return None;
    }
    let t = match t.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        Some(inner) => inner,
        None => t,
    };
    (!t.is_empty()).then(|| t.to_string())
}

/// What the framework answered.
#[derive(Clone, Debug, PartialEq)]
pub enum Fw {
    Name(String),
    /// connected, but the name is hidden (`<unknown ssid>`)
    Hidden,
    NotConnected,
    /// no answer it could read (the command is missing, Android 10 has no `cmd wifi status`)
    Nothing,
}

/// `cmd wifi status` (Android 11+): `Wifi is connected to "Home"` / `WifiInfo: SSID: "Home",
/// BSSID: ...` / `Wifi is not connected`.
pub fn parse_cmd_status(out: &str) -> Fw {
    let mut hidden = false;
    let mut not_conn = false;
    for l in out.lines() {
        let l = l.trim();
        if let Some(r) = l.strip_prefix("Wifi is connected to ") {
            match clean_ssid(r) {
                Some(s) => return Fw::Name(s),
                None => hidden = true,
            }
        } else if let Some(r) = l.strip_prefix("WifiInfo: SSID: ") {
            let r = r.split(", BSSID").next().unwrap_or(r);
            match clean_ssid(r) {
                Some(s) => return Fw::Name(s),
                None => hidden = true,
            }
        } else if l.starts_with("Wifi is not connected") || l.starts_with("Wifi is disabled") {
            not_conn = true;
        }
    }
    if hidden {
        Fw::Hidden
    } else if not_conn {
        Fw::NotConnected
    } else {
        Fw::Nothing
    }
}

/// `dumpsys wifi`: the first connected `mWifiInfo SSID: "Home", BSSID: ..., Supplicant state:
/// COMPLETED` (the client mode machine's own copy, not redacted for location).
pub fn parse_dumpsys(out: &str) -> Fw {
    let mut hidden = false;
    let mut first: Option<String> = None;
    for l in out.lines() {
        let Some(i) = l.find("mWifiInfo SSID: ") else { continue };
        let r = &l[i + "mWifiInfo SSID: ".len()..];
        let name = r.split(", BSSID").next().unwrap_or(r);
        let done = l.contains("Supplicant state: COMPLETED");
        match clean_ssid(name) {
            Some(s) if done => return Fw::Name(s),
            Some(s) => {
                first.get_or_insert(s);
            }
            None => hidden |= done,
        }
    }
    match first {
        Some(s) => Fw::Name(s),
        None if hidden => Fw::Hidden,
        None => Fw::Nothing,
    }
}

fn run_fw(prog: &str, args: &[&str]) -> String {
    let mut c = Command::new(prog);
    c.args(args);
    crate::util::run_limited(c, None, Duration::from_secs(5)).stdout
}

/// Read the network now. `sig`: the core's default network signature.
pub fn observe(sig: &str) -> Seen {
    let Some(iface) = default_ifaces(sig).into_iter().find(|n| wireless(n)) else {
        return Seen::default();
    };
    let mut seen = Seen { wifi: true, iface: iface.clone(), ..Seen::default() };
    let nl_on = std::env::var("CONCORD_WIFI_NL80211").map(|v| v.trim() != "0").unwrap_or(true);
    if nl_on {
        if let Some(s) = nl80211::ssid(&iface) {
            seen.ssid = Some(s);
            seen.source = "nl80211".into();
            return seen;
        }
    }
    let mut hidden = false;
    for (src, prog, args, parse) in [
        ("cmd", "cmd", &["wifi", "status"][..], parse_cmd_status as fn(&str) -> Fw),
        ("dumpsys", "dumpsys", &["wifi"][..], parse_dumpsys as fn(&str) -> Fw),
    ] {
        match parse(&run_fw(prog, args)) {
            Fw::Name(s) => {
                seen.ssid = Some(s);
                seen.source = src.into();
                return seen;
            }
            Fw::Hidden => hidden = true,
            Fw::NotConnected | Fw::Nothing => {}
        }
    }
    seen.note = if hidden {
        NOTE_HIDDEN.into()
    } else {
        format!("读不到 {iface} 的 Wi-Fi 名称（nl80211、cmd wifi status、dumpsys wifi 都没有给出），自动直连保持原状态")
    };
    seen
}

// ------------------------------------------------------------------ the decision

/// What run/wifi_direct.json keeps between passes.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct State {
    /// the core is in `direct` because of this feature
    pub active: bool,
    /// the mode it replaced (put back on leaving)
    pub prev_mode: String,
    /// the core's reload stamp when it was switched (a change: the profile's mode is back)
    pub stamp: String,
    /// someone chose another mode while active: left alone until the phone leaves that Wi-Fi
    pub manual: bool,
    /// the SSID it was switched / left manual for
    pub ssid_for: String,
    // the last reading
    pub wifi: bool,
    pub iface: String,
    pub ssid: String,
    pub source: String,
    pub note: String,
    pub net: String,
    pub list: String,
    pub checked: u64,
    /// the last switch, for the status ("direct" / "rule" ...)
    pub last: String,
    pub last_at: u64,
    pub error: String,
    /// unix seconds of the first reading off the Wi-Fi (0: on it); see `leave_hold`
    pub left_since: u64,
}

impl State {
    pub fn load(p: &Path) -> State {
        let Some(t) = read_text(p) else { return State::default() };
        let Ok(Value::Obj(m)) = json::parse(t.trim()) else { return State::default() };
        let s = |k: &str| m.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let b = |k: &str| matches!(m.get(k), Some(Value::Bool(true)));
        let n = |k: &str| match m.get(k) {
            Some(Value::Num(x)) if *x >= 0.0 => *x as u64,
            _ => 0,
        };
        State {
            active: b("active"),
            prev_mode: s("prevMode"),
            stamp: s("stamp"),
            manual: b("manual"),
            ssid_for: s("ssidFor"),
            wifi: b("wifi"),
            iface: s("iface"),
            ssid: s("ssid"),
            source: s("source"),
            note: s("note"),
            net: s("net"),
            list: s("list"),
            checked: n("checked"),
            last: s("last"),
            last_at: n("lastAt"),
            error: s("error"),
            left_since: n("leftSince"),
        }
    }
    pub fn to_json(&self) -> String {
        let mut m = Map::new();
        m.insert("active", Value::Bool(self.active));
        m.insert("prevMode", Value::str(&self.prev_mode));
        m.insert("stamp", Value::str(&self.stamp));
        m.insert("manual", Value::Bool(self.manual));
        m.insert("ssidFor", Value::str(&self.ssid_for));
        m.insert("wifi", Value::Bool(self.wifi));
        m.insert("iface", Value::str(&self.iface));
        m.insert("ssid", Value::str(&self.ssid));
        m.insert("source", Value::str(&self.source));
        m.insert("note", Value::str(&self.note));
        m.insert("net", Value::str(&self.net));
        m.insert("list", Value::str(&self.list));
        m.insert("checked", Value::Num(self.checked as f64));
        m.insert("last", Value::str(&self.last));
        m.insert("lastAt", Value::Num(self.last_at as f64));
        m.insert("error", Value::str(&self.error));
        if self.left_since != 0 {
            m.insert("leftSince", Value::Num(self.left_since as f64));
        }
        json::compact(&Value::Obj(m))
    }
    fn seen(&self) -> Seen {
        Seen {
            wifi: self.wifi,
            iface: self.iface.clone(),
            ssid: (!self.ssid.is_empty()).then(|| self.ssid.clone()),
            source: self.source.clone(),
            note: self.note.clone(),
        }
    }
    fn set_seen(&mut self, s: &Seen) {
        self.wifi = s.wifi;
        self.iface = s.iface.clone();
        self.ssid = s.ssid.clone().unwrap_or_default();
        self.source = s.source.clone();
        self.note = s.note.clone();
    }
}

fn is_direct(mode: &str) -> bool {
    mode.trim().eq_ignore_ascii_case("direct")
}

/// One decision: the mode to switch the core to (None: leave it) and the state after it.
/// `list`: the setting's SSIDs; `mode`: the core's mode now; `stamp`: its reload stamp now.
pub fn decide(st: &State, list: &[String], seen: &Seen, mode: &str, stamp: &str) -> (Option<String>, State) {
    decide_on(st, list, seen, mode, stamp, false)
}

/// `decide` knowing whether the default network moved to another interface since the last pass
/// (`moved`, see `ifaces_moved`): a Wi-Fi whose name cannot be read keeps the automatic direct
/// mode on the same interface (an address change is not a move); on another interface the old
/// mode is put back, fail-safe towards the proxy.
pub fn decide_on(
    st: &State,
    list: &[String],
    seen: &Seen,
    mode: &str,
    stamp: &str,
    moved: bool,
) -> (Option<String>, State) {
    decide_at(st, list, seen, mode, stamp, moved, 0, 0)
}

/// `decide_on` with a debounce: leaving the Wi-Fi (the automatic direct mode put back, a manual
/// choice dropped) only counts once the phone has been off it for `hold` seconds since the first
/// such reading (`now`: unix seconds). A short drop (roaming, reconnecting, a moment on mobile
/// data) keeps the state; back on the Wi-Fi the count starts over. Taking a Wi-Fi off the list
/// is not debounced.
#[allow(clippy::too_many_arguments)]
pub fn decide_at(
    st: &State,
    list: &[String],
    seen: &Seen,
    mode: &str,
    stamp: &str,
    moved: bool,
    now: u64,
    hold: u64,
) -> (Option<String>, State) {
    let mut n = st.clone();
    n.set_seen(seen);
    let unreadable = seen.wifi && seen.ssid.is_none();
    let here = seen.ssid.as_deref().filter(|s| seen.wifi && list.iter().any(|x| x == s));
    let listed = list.iter().any(|x| *x == st.ssid_for);
    // off the Wi-Fi long enough to count (sets / keeps the start of the count in `n`)
    let gone = |n: &mut State| -> bool {
        if !listed || hold == 0 {
            return true;
        }
        if n.left_since == 0 {
            n.left_since = now;
        }
        now.saturating_sub(n.left_since) >= hold
    };
    if n.active {
        if !is_direct(mode) {
            if stamp != st.stamp {
                // the core reloaded / restarted: its profile's mode is back, which is the new
                // mode to restore; switched again while still on that Wi-Fi
                n.active = false;
                if let Some(s) = here {
                    n.active = true;
                    n.prev_mode = mode.to_string();
                    n.stamp = stamp.to_string();
                    n.ssid_for = s.to_string();
                    return (Some("direct".into()), n);
                }
                n.prev_mode.clear();
                n.ssid_for.clear();
                n.left_since = 0;
                return (None, n);
            }
            // someone chose this mode: theirs until the phone leaves the Wi-Fi
            n.active = false;
            n.manual = true;
            n.prev_mode.clear();
            n.left_since = 0;
            return (None, n);
        }
        if here.is_some() || (unreadable && !list.is_empty() && !moved) {
            // still there (or cannot tell on the same network: keep it as it is)
            n.left_since = 0;
            return (None, n);
        }
        if !gone(&mut n) {
            // off it only for a moment so far
            return (None, n);
        }
        // left the Wi-Fi (or the list no longer has it): put the old mode back
        n.left_since = 0;
        let back = if n.prev_mode.trim().is_empty() { "rule".to_string() } else { n.prev_mode.clone() };
        n.active = false;
        n.prev_mode.clear();
        n.ssid_for.clear();
        n.stamp = stamp.to_string();
        return (Some(back), n);
    }
    if n.manual {
        if unreadable {
            return (None, n);
        }
        if here != Some(n.ssid_for.as_str()) {
            if !gone(&mut n) {
                return (None, n);
            }
            // left the Wi-Fi the manual choice was made on: automatic again (nothing restored)
            n.left_since = 0;
            n.manual = false;
            n.ssid_for.clear();
        } else {
            n.left_since = 0;
            return (None, n);
        }
    }
    match here {
        Some(s) if !is_direct(mode) => {
            n.active = true;
            n.prev_mode = mode.to_string();
            n.stamp = stamp.to_string();
            n.ssid_for = s.to_string();
            (Some("direct".into()), n)
        }
        // direct already (chosen by hand): not taken over
        _ => (None, n),
    }
}

// ------------------------------------------------------------------ the daemon's pass

/// The core's reload stamp: its pid, the generated profile's mtime and run/core.reloaded.
pub fn stamp(p: &Paths) -> String {
    let pid = read_text(&p.run.join("concord.pid")).unwrap_or_default();
    let gen = crate::util::mtime(&p.run.join("profile.gen.yaml")).unwrap_or(0);
    let rl = read_text(&p.run.join(RELOAD_FILE)).unwrap_or_default();
    format!("{}/{gen}/{}", pid.trim(), rl.trim())
}

/// `concordd service` took a profile over the controller (the core's mode is the profile's again).
pub fn mark_reload(p: &Paths) {
    let t = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let _ = fs::write(p.run.join(RELOAD_FILE), format!("{t}\n"));
}

fn ctl(p: &Paths, ini: &Ini) -> (u16, String) {
    let port = ini.num("CONTROLLER_PORT", 9090).min(65535) as u16;
    let tok = read_text(&p.token).map(|t| t.replace(['\r', '\n'], "")).unwrap_or_default();
    (port, tok)
}

/// The core's mode (`GET /configs`), None when it does not answer.
pub fn core_mode(p: &Paths, ini: &Ini) -> Option<String> {
    let (port, tok) = ctl(p, ini);
    let (code, body) = crate::service::clash(port, &tok, "GET", "/configs", "", Duration::from_secs(3))?;
    if code != 200 {
        return None;
    }
    let v = json::parse(body.trim()).ok()?;
    v.get("mode").and_then(Value::as_str).map(|m| m.trim().to_ascii_lowercase())
}

fn set_mode(p: &Paths, ini: &Ini, mode: &str) -> Result<(), String> {
    let (port, tok) = ctl(p, ini);
    let body = format!("{{\"mode\":{}}}", json_str(mode));
    match crate::service::clash(port, &tok, "PATCH", "/configs", &body, Duration::from_secs(3)) {
        Some((200 | 204, _)) => Ok(()),
        Some((c, b)) => Err(format!("核心拒绝切换模式（HTTP {c}）{}", b.trim().chars().take(200).collect::<String>())),
        None => Err("核心的控制接口没有响应".into()),
    }
}

/// One pass of the daemon (watch.rs, after the data plane sync, called without the state lock).
pub fn tick(p: &Paths, core: &Core) {
    let f = p.run.join(STATE_FILE);
    let ini = Ini::load(&p.settings_ini());
    let raw = ini.get(KEY);
    let list = ssid_list(&raw);
    let st = State::load(&f);
    if list.is_empty() && !st.active && !st.manual {
        if f.exists() {
            let _ = fs::remove_file(&f);
        }
        return;
    }
    // ---- reading, without the state lock (external commands, the core's controller)
    let stp = stamp(p);
    let Some(mode) = core_mode(p, &ini) else { return };
    let net = core.default_network();
    let want = ssid_join(&list);
    let t = now();
    let fresh = st.checked == 0
        || net != st.net
        || want != st.list
        || Duration::from_secs(t.saturating_sub(st.checked)) >= poll();
    let seen = if fresh { observe(&net) } else { st.seen() };
    // ---- deciding and switching, under the state lock (tried once: a start / stop / apply that
    // holds it changes the core itself; this pass is dropped and the next one reads again)
    let Some(_g) = crate::util::STATE_LOCK.take(p, Duration::ZERO) else { return };
    // the helper rules taken down, or the core restarted / reloaded while reading: the mode read
    // is stale, read again next pass
    if !p.run.join("dataplane").is_file() || stamp(p) != stp {
        return;
    }
    let moved = ifaces_moved(&st.net, &net);
    let (set, mut n) = decide_at(&st, &list, &seen, &mode, &stp, moved, t, leave_hold());
    n.net = net;
    n.list = want;
    if fresh {
        n.checked = t;
    }
    if let Some(m) = set {
        match set_mode(p, &ini, &m) {
            Ok(()) => {
                let why = if is_direct(&m) {
                    format!("Wi-Fi「{}」在自动直连名单里，核心模式 {mode} -> direct", n.ssid_for)
                } else {
                    format!("离开自动直连的 Wi-Fi，核心模式恢复为 {m}")
                };
                crate::util::log(p, "wifi-direct", &why);
                n.last = m;
                n.last_at = t;
                n.error.clear();
            }
            Err(e) => {
                crate::util::log(p, "wifi-direct", &format!("切换核心模式到 {m} 失败：{e}"));
                // try again next pass
                let mut keep = st.clone();
                keep.set_seen(&seen);
                keep.net = n.net;
                keep.list = n.list;
                keep.checked = n.checked;
                keep.error = e;
                n = keep;
            }
        }
    }
    if n != st {
        let tmp = f.with_extension("json.tmp");
        if fs::write(&tmp, format!("{}\n", n.to_json())).is_ok() {
            let _ = fs::rename(&tmp, &f);
        }
    }
}

/// The status API's `wifiDirect`: the setting and what the last pass saw and did.
pub fn status_json(p: &Paths, ini: &Ini) -> String {
    let list = ssid_list(&ini.get(KEY));
    let st = State::load(&p.run.join(STATE_FILE));
    let ss: Vec<String> = list.iter().map(|s| json_str(s)).collect();
    let matched = st.wifi && !st.ssid.is_empty() && list.iter().any(|x| *x == st.ssid);
    let by = if st.active {
        "auto"
    } else if st.manual {
        "user"
    } else {
        ""
    };
    format!(
        "{{\"enabled\":{},\"ssids\":[{}],\"wifi\":{},\"iface\":{},\"ssid\":{},\"ssidSource\":{},\"matched\":{},\"active\":{},\"manual\":{},\"modeBy\":{},\"prevMode\":{},\"note\":{},\"error\":{},\"checkedAt\":{},\"last\":{},\"lastAt\":{}}}",
        !list.is_empty(),
        ss.join(","),
        st.wifi,
        json_str(&st.iface),
        json_str(&st.ssid),
        json_str(&st.source),
        matched,
        st.active,
        st.manual,
        json_str(by),
        json_str(&st.prev_mode),
        json_str(&st.note),
        json_str(&st.error),
        st.checked,
        json_str(&st.last),
        st.last_at
    )
}

// ------------------------------------------------------------------ nl80211 (generic netlink)

/// The SSID of a station interface from the kernel's nl80211 (`NL80211_CMD_GET_INTERFACE`, the
/// `NL80211_ATTR_SSID` cfg80211 reports for a connected station since long before 5.15). No
/// Android permission is involved, only CAP_NET_ADMIN-free generic netlink; None when there is
/// no nl80211 (no cfg80211 driver), the interface is not a connected station or anything fails.
pub mod nl80211 {
    const NETLINK_GENERIC: i32 = 16;
    const GENL_ID_CTRL: u16 = 0x10;
    const CTRL_CMD_GETFAMILY: u8 = 3;
    const CTRL_ATTR_FAMILY_ID: u16 = 1;
    const CTRL_ATTR_FAMILY_NAME: u16 = 2;
    const NL80211_CMD_GET_INTERFACE: u8 = 5;
    const NL80211_ATTR_IFINDEX: u16 = 3;
    const NL80211_ATTR_IFTYPE: u16 = 5;
    const NL80211_ATTR_SSID: u16 = 52;
    const NL80211_IFTYPE_STATION: u32 = 2;
    const NLM_F_REQUEST: u16 = 1;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;

    fn align4(n: usize) -> usize {
        (n + 3) & !3
    }

    /// One attribute (type, payload), padded.
    pub fn attr(t: u16, data: &[u8], out: &mut Vec<u8>) {
        let len = 4 + data.len();
        out.extend_from_slice(&(len as u16).to_ne_bytes());
        out.extend_from_slice(&t.to_ne_bytes());
        out.extend_from_slice(data);
        out.resize(align4(out.len()), 0);
    }

    /// A generic netlink request: nlmsghdr + genlmsghdr + attributes.
    pub fn request(family: u16, cmd: u8, seq: u32, attrs: &[u8]) -> Vec<u8> {
        let len = 16 + 4 + attrs.len();
        let mut m = Vec::with_capacity(len);
        m.extend_from_slice(&(len as u32).to_ne_bytes());
        m.extend_from_slice(&family.to_ne_bytes());
        m.extend_from_slice(&NLM_F_REQUEST.to_ne_bytes());
        m.extend_from_slice(&seq.to_ne_bytes());
        m.extend_from_slice(&0u32.to_ne_bytes());
        m.extend_from_slice(&[cmd, 1, 0, 0]);
        m.extend_from_slice(attrs);
        m
    }

    /// The attributes of the first generic netlink message in `buf` (None for an error / done
    /// message or a short buffer).
    pub fn attrs(buf: &[u8]) -> Option<Vec<(u16, Vec<u8>)>> {
        if buf.len() < 20 {
            return None;
        }
        let len = u32::from_ne_bytes(buf[0..4].try_into().ok()?) as usize;
        let ty = u16::from_ne_bytes(buf[4..6].try_into().ok()?);
        if ty == NLMSG_ERROR || ty == NLMSG_DONE || len < 20 || len > buf.len() {
            return None;
        }
        let mut out = Vec::new();
        let mut i = 20;
        while i + 4 <= len {
            let al = u16::from_ne_bytes(buf[i..i + 2].try_into().ok()?) as usize;
            let at = u16::from_ne_bytes(buf[i + 2..i + 4].try_into().ok()?) & 0x3fff;
            if al < 4 || i + al > len {
                break;
            }
            out.push((at, buf[i + 4..i + al].to_vec()));
            i += align4(al);
        }
        Some(out)
    }

    /// The SSID in a GET_INTERFACE answer, when the interface is a station that has one.
    pub fn ssid_of(buf: &[u8]) -> Option<String> {
        let a = attrs(buf)?;
        let ty = a.iter().find(|(t, _)| *t == NL80211_ATTR_IFTYPE).and_then(|(_, d)| d.get(..4)?.try_into().ok());
        if let Some(t) = ty.map(u32::from_ne_bytes) {
            if t != NL80211_IFTYPE_STATION && t != 8 {
                // not a station / P2P client (an AP's SSID is its own hotspot)
                return None;
            }
        }
        let d = &a.iter().find(|(t, _)| *t == NL80211_ATTR_SSID)?.1;
        if d.is_empty() {
            return None;
        }
        Some(match std::str::from_utf8(d) {
            Ok(s) => s.to_string(),
            // non-UTF-8 SSID: hex, the way Android prints it
            Err(_) => d.iter().map(|b| format!("{b:02x}")).collect(),
        })
    }

    struct Sock(i32);
    impl Drop for Sock {
        fn drop(&mut self) {
            unsafe { libc::close(self.0) };
        }
    }

    fn exchange(s: &Sock, msg: &[u8]) -> Option<Vec<u8>> {
        let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let r = unsafe {
            libc::sendto(
                s.0,
                msg.as_ptr() as *const libc::c_void,
                msg.len(),
                0,
                &sa as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if r < 0 {
            return None;
        }
        let mut buf = vec![0u8; 16384];
        let n = unsafe { libc::recv(s.0, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n <= 0 {
            return None;
        }
        buf.truncate(n as usize);
        Some(buf)
    }

    pub fn ssid(ifname: &str) -> Option<String> {
        let cname = std::ffi::CString::new(ifname).ok()?;
        let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
        if idx == 0 {
            return None;
        }
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, NETLINK_GENERIC) };
        if fd < 0 {
            return None;
        }
        let s = Sock(fd);
        let tv = libc::timeval { tv_sec: 1, tv_usec: 0 };
        unsafe {
            libc::setsockopt(
                s.0,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        let mut a = Vec::new();
        attr(CTRL_ATTR_FAMILY_NAME, b"nl80211\0", &mut a);
        let fam = exchange(&s, &request(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 1, &a))?;
        let id = attrs(&fam)?
            .into_iter()
            .find(|(t, _)| *t == CTRL_ATTR_FAMILY_ID)
            .and_then(|(_, d)| d.get(..2).and_then(|x| x.try_into().ok()).map(u16::from_ne_bytes))?;
        let mut a = Vec::new();
        attr(NL80211_ATTR_IFINDEX, &idx.to_ne_bytes(), &mut a);
        let ans = exchange(&s, &request(id, NL80211_CMD_GET_INTERFACE, 2, &a))?;
        ssid_of(&ans)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn l(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }
    fn on(ssid: &str) -> Seen {
        Seen { wifi: true, iface: "wlan0".into(), ssid: Some(ssid.into()), source: "cmd".into(), note: String::new() }
    }
    fn hidden() -> Seen {
        Seen { wifi: true, iface: "wlan0".into(), ssid: None, source: String::new(), note: NOTE_HIDDEN.into() }
    }
    fn mobile() -> Seen {
        Seen::default()
    }

    #[test]
    fn short_drop_keeps_the_direct_mode() {
        let list = l(&["Home"]);
        let (set, st) = decide_at(&State::default(), &list, &on("Home"), "rule", "s1", false, 100, 10);
        assert_eq!(set.as_deref(), Some("direct"));
        // a moment on mobile data: kept, the count starts
        let (set, st) = decide_at(&st, &list, &mobile(), "direct", "s1", true, 103, 10);
        assert_eq!(set, None);
        assert!(st.active && st.left_since == 103, "{st:?}");
        // back on the Wi-Fi before the hold: still direct, count reset
        let (set, st) = decide_at(&st, &list, &on("Home"), "direct", "s1", true, 108, 10);
        assert_eq!(set, None);
        assert!(st.active && st.left_since == 0, "{st:?}");
        // off it for the whole hold: the old mode is put back
        let (set, st) = decide_at(&st, &list, &mobile(), "direct", "s1", true, 120, 10);
        assert_eq!(set, None);
        let (set, st) = decide_at(&st, &list, &mobile(), "direct", "s1", false, 125, 10);
        assert_eq!(set, None);
        let (set, st) = decide_at(&st, &list, &mobile(), "direct", "s1", false, 130, 10);
        assert_eq!(set.as_deref(), Some("rule"));
        assert!(!st.active && st.left_since == 0, "{st:?}");
        // the state file keeps the count only while it runs
        assert!(!st.to_json().contains("leftSince"));
    }

    #[test]
    fn short_drop_keeps_a_manual_choice() {
        let list = l(&["Home"]);
        let (_, st) = decide_at(&State::default(), &list, &on("Home"), "rule", "s1", false, 100, 10);
        // the user picks global on the panel: manual
        let (set, st) = decide_at(&st, &list, &on("Home"), "global", "s1", false, 101, 10);
        assert!(set.is_none() && st.manual);
        // a reconnect: still manual, and not switched back to direct when it is back
        let (_, st) = decide_at(&st, &list, &mobile(), "global", "s1", true, 102, 10);
        assert!(st.manual, "{st:?}");
        let (set, st) = decide_at(&st, &list, &on("Home"), "global", "s1", true, 104, 10);
        assert!(set.is_none() && st.manual && st.left_since == 0, "{st:?}");
        // really gone: automatic again
        let (_, st) = decide_at(&st, &list, &mobile(), "global", "s1", true, 110, 10);
        let (_, st) = decide_at(&st, &list, &mobile(), "global", "s1", false, 121, 10);
        assert!(!st.manual, "{st:?}");
    }

    #[test]
    fn taking_the_wifi_off_the_list_is_not_debounced() {
        let (_, st) = decide_at(&State::default(), &l(&["Home"]), &on("Home"), "rule", "s1", false, 100, 10);
        let (set, st) = decide_at(&st, &l(&["Office"]), &on("Home"), "direct", "s1", false, 101, 10);
        assert_eq!(set.as_deref(), Some("rule"));
        assert!(!st.active);
        // the state file round-trips the count
        let mut c = State { left_since: 77, ..State::default() };
        c.active = true;
        let f = std::env::temp_dir().join(format!("concordd-wd-left-{}", std::process::id()));
        std::fs::write(&f, c.to_json()).unwrap();
        assert_eq!(State::load(&f).left_since, 77);
        let _ = std::fs::remove_file(&f);
    }

    #[test]
    fn list_and_validation() {
        assert_eq!(ssid_list("  Home  Office Home "), l(&["Home", "Office"]));
        assert!(ssid_list("").is_empty());
        assert!(validate("K", "").is_ok());
        assert!(validate("K", "家里 Office-5G").is_ok());
        assert!(validate("K", "a\"b").is_err());
        assert!(validate("K", "a$b").is_err());
        assert!(validate("K", "a`b").is_err());
        assert!(validate("K", "a\\b").is_err());
        assert!(validate("K", "a\tb").is_err());
        assert!(validate("K", &"x".repeat(33)).is_err());
        assert!(validate("K", &"x".repeat(32)).is_ok());
    }

    #[test]
    fn names_with_spaces() {
        // findings F2-3: a name with spaces between single quotes
        assert_eq!(ssid_list("Home 'My Cafe 5G' 家里"), l(&["Home", "My Cafe 5G", "家里"]));
        assert_eq!(ssid_list("'Home'"), l(&["Home"]));
        assert_eq!(ssid_list("  'a  b'   'a  b' c"), l(&["a  b", "c"]));
        // an apostrophe inside a name is kept; quoted, a name may hold one too
        assert_eq!(ssid_list("Bob's 'Bob's iPhone'"), l(&["Bob's", "Bob's iPhone"]));
        assert_eq!(ssid_list("it's"), l(&["it's"]));
        // a quote closes only before a space or the end
        assert_eq!(ssid_list("'x'y z'"), l(&["x'y z"]));
        // empty quotes dropped
        assert_eq!(ssid_list("'' Home"), l(&["Home"]));
        // a quote left open: refused by validate, read as the rest
        assert!(parse_ssids("Home 'My Cafe").is_err());
        assert_eq!(ssid_list("Home 'My Cafe"), l(&["Home", "My Cafe"]));
        assert!(validate("K", "Home 'My Cafe").is_err());
        assert!(validate("K", "Home 'My Cafe 5G' 家里").is_ok());
        assert!(validate("K", "Bob's 'Bob's iPhone'").is_ok());
        // 32 bytes counts the name, not the quotes or the words
        assert!(validate("K", &format!("'{} {}'", "x".repeat(15), "y".repeat(16))).is_ok());
        assert!(validate("K", &format!("'{} {}'", "x".repeat(16), "y".repeat(16))).is_err());
        // written back the same way
        let v = l(&["Home", "My Cafe 5G", "家里"]);
        assert_eq!(ssid_join(&v), "Home 'My Cafe 5G' 家里");
        assert_eq!(ssid_list(&ssid_join(&v)), v);
        // a list that differs only in where the spaces split is another list
        assert_ne!(ssid_join(&l(&["a b"])), ssid_join(&l(&["a", "b"])));
        // a Wi-Fi with spaces in its name matches
        let list = ssid_list("'My Cafe 5G'");
        let (set, st) = decide(&State::default(), &list, &on("My Cafe 5G"), "rule", "s");
        assert_eq!(set.as_deref(), Some("direct"));
        assert_eq!(st.ssid_for, "My Cafe 5G");
    }

    #[test]
    fn moved_only_when_the_interface_changes() {
        // same interface, another address (DHCP renew): not a move, a hidden name stays direct
        assert!(!ifaces_moved("table 1020: wlan0#30[192.168.1.5]", "table 1020: wlan0#30[192.168.1.6]"));
        assert!(!ifaces_moved("table 1020: wlan0#30[192.168.1.5]", "table 1021: wlan0#30[192.168.1.5]"));
        // first pass: nothing to compare with
        assert!(!ifaces_moved("", "table 1020: wlan0#30[192.168.1.5]"));
        // another interface: a move
        assert!(ifaces_moved("table 1020: wlan0#30[192.168.1.5]", "table 1022: wlan1#31[10.1.0.3]"));
        assert!(ifaces_moved("table 1020: wlan0#30[192.168.1.5]", "table 1021: rmnet_data0#12[10.0.0.2]"));
        assert!(ifaces_moved("table 1020: wlan0#30[192.168.1.5]", ""));
        // with decide_on: an address change on wlan0 with the name hidden keeps direct
        let list = l(&["Home"]);
        let (_, st) = decide(&State::default(), &list, &on("Home"), "rule", "s");
        let moved = ifaces_moved("table 1020: wlan0#30[192.168.1.5]", "table 1020: wlan0#30[192.168.1.6]");
        let (set, kept) = decide_on(&st, &list, &hidden(), "direct", "s", moved);
        assert_eq!(set, None);
        assert!(kept.active);
    }

    #[test]
    fn default_network_interfaces() {
        assert_eq!(default_ifaces("table 1020: wlan0#30[192.168.1.5]"), l(&["wlan0"]));
        assert_eq!(
            default_ifaces("table 1021: rmnet_data0#12[10.0.0.2] v4-rmnet_data0#40[]"),
            l(&["rmnet_data0", "v4-rmnet_data0"])
        );
        assert!(default_ifaces("").is_empty());
        assert!(wireless("wlan0"));
        assert!(!wireless("rmnet_data0-not-a-real-iface"));
    }

    #[test]
    fn framework_answers() {
        let s = "Wifi is enabled\n==== Primary ClientModeManager instance ====\nWifi is connected to \"Home AP\"\nWifiInfo: SSID: \"Home AP\", BSSID: 02:00:00:00:00:00, MAC: x\n";
        assert_eq!(parse_cmd_status(s), Fw::Name("Home AP".into()));
        let h = "Wifi is enabled\nWifi is connected to <unknown ssid>\nWifiInfo: SSID: <unknown ssid>, BSSID: 02:00:00:00:00:00\n";
        assert_eq!(parse_cmd_status(h), Fw::Hidden);
        assert_eq!(parse_cmd_status("Wifi is enabled\nWifi is not connected\n"), Fw::NotConnected);
        assert_eq!(parse_cmd_status("Unknown command: status\n"), Fw::Nothing);
        let d = "  mWifiInfo SSID: <unknown ssid>, BSSID: x, Supplicant state: DISCONNECTED\n  mWifiInfo SSID: \"Office\", BSSID: aa:bb, MAC: y, Supplicant state: COMPLETED, RSSI: -50\n";
        assert_eq!(parse_dumpsys(d), Fw::Name("Office".into()));
        assert_eq!(
            parse_dumpsys("mWifiInfo SSID: <unknown ssid>, BSSID: x, Supplicant state: COMPLETED\n"),
            Fw::Hidden
        );
        assert_eq!(parse_dumpsys("nothing\n"), Fw::Nothing);
        assert_eq!(clean_ssid("\"\""), None);
        assert_eq!(clean_ssid("e5aeb6"), Some("e5aeb6".into()));
    }

    #[test]
    fn switches_on_and_back() {
        let list = l(&["Home"]);
        let st = State::default();
        let (set, st) = decide(&st, &list, &on("Home"), "rule", "1/1/");
        assert_eq!(set.as_deref(), Some("direct"));
        assert!(st.active && st.prev_mode == "rule" && st.ssid_for == "Home");
        // stays while there (core reports direct)
        let (set, st) = decide(&st, &list, &on("Home"), "direct", "1/1/");
        assert_eq!(set, None);
        assert!(st.active);
        // left for mobile data: the old mode back
        let (set, st) = decide(&st, &list, &mobile(), "direct", "1/1/");
        assert_eq!(set.as_deref(), Some("rule"));
        assert!(!st.active && st.prev_mode.is_empty());
        // another Wi-Fi: nothing
        let (set, _) = decide(&st, &list, &on("Cafe"), "rule", "1/1/");
        assert_eq!(set, None);
    }

    #[test]
    fn global_is_restored_too() {
        let list = l(&["Home"]);
        let (_, st) = decide(&State::default(), &list, &on("Home"), "global", "s");
        let (set, _) = decide(&st, &list, &on("Cafe"), "direct", "s");
        assert_eq!(set.as_deref(), Some("global"));
    }

    #[test]
    fn unreadable_name_on_another_network_restores() {
        // findings-core F2-1: switched on Home, then the name is hidden
        let list = l(&["Home"]);
        let (_, st) = decide(&State::default(), &list, &on("Home"), "rule", "s");
        assert!(st.active);
        // same network, name hidden: kept as it is
        let (set, kept) = decide_on(&st, &list, &hidden(), "direct", "s", false);
        assert_eq!(set, None);
        assert!(kept.active);
        // another network with a hidden name: the old mode comes back
        let (set, back) = decide_on(&st, &list, &hidden(), "direct", "s", true);
        assert_eq!(set.as_deref(), Some("rule"));
        assert!(!back.active && back.prev_mode.is_empty());
    }

    #[test]
    fn manual_choice_is_not_overridden() {
        let list = l(&["Home"]);
        let (_, st) = decide(&State::default(), &list, &on("Home"), "rule", "s");
        // the user picks global on the panel (no reload in between)
        let (set, st) = decide(&st, &list, &on("Home"), "global", "s");
        assert_eq!(set, None);
        assert!(st.manual && !st.active);
        // still on Home: left alone, also on later passes
        let (set, st) = decide(&st, &list, &on("Home"), "global", "s");
        assert_eq!(set, None);
        // leaving: nothing restored (the user's mode stays), automatic again
        let (set, st) = decide(&st, &list, &mobile(), "global", "s");
        assert_eq!(set, None);
        assert!(!st.manual);
        // back home: switched again
        let (set, st) = decide(&st, &list, &on("Home"), "global", "s");
        assert_eq!(set.as_deref(), Some("direct"));
        assert_eq!(st.prev_mode, "global");
    }

    #[test]
    fn direct_by_hand_is_not_taken_over() {
        let list = l(&["Home"]);
        let (set, st) = decide(&State::default(), &list, &on("Home"), "direct", "s");
        assert_eq!(set, None);
        assert!(!st.active);
        let (set, _) = decide(&st, &list, &mobile(), "direct", "s");
        assert_eq!(set, None, "nothing restored that was not switched here");
    }

    #[test]
    fn reload_or_restart_switches_again() {
        let list = l(&["Home"]);
        let (_, st) = decide(&State::default(), &list, &on("Home"), "rule", "100/5/");
        // the core restarted (new pid): the profile's mode is back, not a manual choice
        let (set, st) = decide(&st, &list, &on("Home"), "rule", "200/5/");
        assert_eq!(set.as_deref(), Some("direct"));
        assert!(st.active && !st.manual && st.stamp == "200/5/");
        // a reload after leaving the Wi-Fi: nothing to restore
        let (_, st2) = decide(&st, &list, &on("Home"), "direct", "200/5/");
        let (set, st2) = decide(&st2, &list, &mobile(), "rule", "200/5/9");
        assert_eq!(set, None);
        assert!(!st2.active && !st2.manual);
    }

    #[test]
    fn unreadable_name_keeps_the_state() {
        let list = l(&["Home"]);
        let (_, st) = decide(&State::default(), &list, &on("Home"), "rule", "s");
        let (set, st) = decide(&st, &list, &hidden(), "direct", "s");
        assert_eq!(set, None);
        assert!(st.active, "hidden name: still direct");
        assert_eq!(st.note, NOTE_HIDDEN);
        // not active + hidden: no switch
        let (set, _) = decide(&State::default(), &list, &hidden(), "rule", "s");
        assert_eq!(set, None);
    }

    #[test]
    fn list_emptied_restores() {
        let (_, st) = decide(&State::default(), &l(&["Home"]), &on("Home"), "rule", "s");
        let (set, st) = decide(&st, &[], &on("Home"), "direct", "s");
        assert_eq!(set.as_deref(), Some("rule"));
        assert!(!st.active);
        // also with the name hidden
        let (_, st) = decide(&State::default(), &l(&["Home"]), &on("Home"), "rule", "s");
        let (set, _) = decide(&st, &[], &hidden(), "direct", "s");
        assert_eq!(set.as_deref(), Some("rule"));
    }

    #[test]
    fn state_round_trip() {
        let (_, mut st) = decide(&State::default(), &l(&["家"]), &on("家"), "rule", "1/2/3");
        st.checked = 1798454101;
        st.note = "a \"q\"".into();
        let d = std::env::temp_dir().join(format!("wd-{}", std::process::id()));
        fs::write(&d, st.to_json()).unwrap();
        assert_eq!(State::load(&d), st);
        fs::write(&d, "not json").unwrap();
        assert_eq!(State::load(&d), State::default());
        let _ = fs::remove_file(&d);
    }

    #[test]
    fn nl80211_messages() {
        use nl80211::*;
        let mut a = Vec::new();
        attr(52, b"Home", &mut a);
        attr(5, &2u32.to_ne_bytes(), &mut a);
        let mut m = request(0x1c, 5, 2, &a);
        assert_eq!(m.len(), 20 + 8 + 8);
        assert_eq!(ssid_of(&m), Some("Home".into()));
        // an AP interface: its SSID is the hotspot's own
        let mut a = Vec::new();
        attr(52, b"Hotspot", &mut a);
        attr(5, &3u32.to_ne_bytes(), &mut a);
        assert_eq!(ssid_of(&request(0x1c, 5, 2, &a)), None);
        // an error message
        m[4..6].copy_from_slice(&2u16.to_ne_bytes());
        assert_eq!(ssid_of(&m), None);
        // non-UTF-8 name as hex
        let mut a = Vec::new();
        attr(52, &[0xff, 0x01], &mut a);
        assert_eq!(ssid_of(&request(0x1c, 5, 2, &a)), Some("ff01".into()));
        // no nl80211 for a missing interface
        assert_eq!(ssid("no-such-iface0"), None);
    }
}

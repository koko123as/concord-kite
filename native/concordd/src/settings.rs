//! Settings from the module's single definition (files/scripts/settings.def, embedded at build
//! time) and the installed settings.ini; `concordd settings ...` (was scripts/settings.sh) prints the
//! default settings.ini, migrates an installed one and answers the definition's lists / defaults.
use std::path::Path;

pub const DEF: &str = include_str!("../../../files/scripts/settings.def");

#[derive(Clone, Debug, PartialEq)]
pub enum Kind {
    Bool,
    Int {
        min: u64,
        max: u64,
        unit: String,
    },
    Enum(Vec<String>),
    Ifaces,
    Packages,
    Ipv4List,
    Ua,
    /// IPV6_FAKE's own address (FAKE6): empty, or an IPv6 address `concordd ebpf` accepts as fake source
    Fake6,
    /// WIFI_DIRECT_SSIDS: space separated Wi-Fi names (wifidirect.rs validate)
    Ssids,
    Other,
}

#[derive(Clone, Debug)]
pub struct Key {
    pub name: String,
    pub kind: Kind,
    pub edit: bool,
    pub ro: bool,
    pub dp: bool,
    pub regen: bool,
    pub upd: bool,
    pub restart: bool,
    pub default: String,
}

#[derive(Debug)]
pub struct Def {
    pub schema: u32,
    pub keys: Vec<Key>,
    /// keys that are reported with a fixed value and never written (DATAPLANE)
    pub virtuals: Vec<(String, String)>,
}

fn unquote(v: &str) -> String {
    let v = v.trim();
    let v = v.strip_prefix('"').unwrap_or(v);
    v.strip_suffix('"').unwrap_or(v).to_string()
}

impl Def {
    pub fn parse(text: &str) -> Def {
        let mut d = Def { schema: 0, keys: Vec::new(), virtuals: Vec::new() };
        for line in text.lines() {
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }
            if let Some(r) = line.strip_prefix("@schema ") {
                d.schema = r.trim().parse().unwrap_or(0);
                continue;
            }
            if let Some(r) = line.strip_prefix("@virtual ") {
                let mut w = r.split_whitespace();
                if let (Some(k), Some(v)) = (w.next(), w.next()) {
                    d.virtuals.push((k.to_string(), v.to_string()));
                }
                continue;
            }
            if line.starts_with('@') {
                continue;
            }
            let f: Vec<&str> = line.splitn(4, " | ").collect();
            if f.len() < 4 {
                continue;
            }
            let kind = match f[1] {
                "bool" => Kind::Bool,
                "ifaces" => Kind::Ifaces,
                "packages" => Kind::Packages,
                "ipv4list" => Kind::Ipv4List,
                "ua" => Kind::Ua,
                "fake6" => Kind::Fake6,
                "ssids" => Kind::Ssids,
                t if t.starts_with("int:") => {
                    let p: Vec<&str> = t.splitn(4, ':').collect();
                    Kind::Int {
                        min: p.get(1).and_then(|x| x.parse().ok()).unwrap_or(0),
                        max: p.get(2).and_then(|x| x.parse().ok()).unwrap_or(u64::MAX),
                        unit: p.get(3).unwrap_or(&"").to_string(),
                    }
                }
                t if t.starts_with("enum:") => Kind::Enum(t[5..].split('/').map(str::to_string).collect()),
                _ => Kind::Other,
            };
            let flags: Vec<&str> = f[2].split(',').collect();
            let has = |x: &str| flags.contains(&x);
            d.keys.push(Key {
                name: f[0].trim().to_string(),
                kind,
                edit: has("edit"),
                ro: has("ro"),
                dp: has("dp"),
                regen: has("regen"),
                upd: has("upd"),
                restart: has("restart"),
                default: unquote(f[3]),
            });
        }
        d
    }

    pub fn get() -> &'static Def {
        static D: std::sync::OnceLock<Def> = std::sync::OnceLock::new();
        D.get_or_init(|| Def::parse(DEF))
    }

    pub fn key(&self, name: &str) -> Option<&Key> {
        self.keys.iter().find(|k| k.name == name)
    }

    pub fn virtual_value(&self, name: &str) -> Option<&str> {
        self.virtuals.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    /// Validate one value the panel sends (the messages are the ones the shell API used).
    pub fn validate(&self, key: &Key, v: &str) -> Result<(), String> {
        let k = &key.name;
        let only = |allowed: &dyn Fn(char) -> bool| v.chars().all(allowed);
        match &key.kind {
            Kind::Bool => (v == "0" || v == "1").then_some(()).ok_or(format!("{k} 只能是 0 或 1")),
            Kind::Int { min, max, unit } => {
                if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("{k} 只能是数字"));
                }
                let n: u64 = if v.len() <= 6 { v.parse().unwrap_or(u64::MAX) } else { u64::MAX };
                if n < *min || n > *max {
                    return Err(format!("{k} 要在 {min} 到 {max} {unit}之间").replace("  ", " "));
                }
                Ok(())
            }
            Kind::Enum(opts) => {
                opts.iter().any(|o| o == v).then_some(()).ok_or(format!("{k} 只能是 {}", opts.join(" 或 ")))
            }
            Kind::Ifaces => only(&|c| c.is_ascii_alphanumeric() || "+._ -".contains(c))
                .then_some(())
                .ok_or(format!("{k} 含不允许的字符")),
            // `package` (every user) or `user:package` (one Android user)
            Kind::Packages => {
                if !only(&|c| c.is_ascii_alphanumeric() || "._ :".contains(c)) {
                    Err(format!("{k} 含不允许的字符"))
                } else if v.split_whitespace().any(|w| crate::apps::Entry::parse(w).is_none()) {
                    Err(format!("{k} 每项要是 包名 或 用户ID:包名"))
                } else {
                    Ok(())
                }
            }
            Kind::Ipv4List => only(&|c| c.is_ascii_digit() || c == '.' || c == ' ')
                .then_some(())
                .ok_or(format!("{k} 只能填 IPv4 地址")),
            Kind::Ua => {
                if v.chars().any(|c| "\"`$\\".contains(c)) {
                    Err(format!("{k} 含不允许的字符"))
                } else if v.is_empty() {
                    Err("UA 不能为空".to_string())
                } else {
                    Ok(())
                }
            }
            Kind::Fake6 => {
                if v.is_empty() || fake6_ok(v) {
                    Ok(())
                } else {
                    Err(format!("{k} 不能用作假 IPv6 地址（不能是 ::、::1、链路本地、组播或真实公网地址）"))
                }
            }
            Kind::Ssids => crate::wifidirect::validate(k, v),
            Kind::Other => Ok(()),
        }
    }
}

/// The built-in fake IPv6 addresses (the old ebpf.sh FAKE6_ULA / FAKE6_DOC).
pub const FAKE6_ULA: &str = "fd00:c0c0::1";
pub const FAKE6_DOC: &str = "2001:db8:c0c0::1";

/// Same rule as the old ebpf.sh fake6_valid (ebpf.rs) and kited's fake_addr_ok: an IPv6 address that is not ::/96,
/// ::ffff:0:0/96, link-local, multicast, or real global (2000::/3 outside 2001:db8::/32).
pub fn fake6_ok(v: &str) -> bool {
    let Ok(a) = v.parse::<std::net::Ipv6Addr>() else { return false };
    let s = a.segments();
    !(s[..6].iter().all(|&x| x == 0)
        || (s[..5].iter().all(|&x| x == 0) && s[5] == 0xffff)
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] & 0xff00) == 0xff00
        || ((s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8)))
}

/// The fake IPv6 address `concordd ebpf` passes to kited for these settings (FAKE6 when valid, else by
/// FAKE6_PREFER).
pub fn fake6_configured(ini: &Ini) -> String {
    let raw = ini.get("FAKE6");
    if !raw.is_empty() && fake6_ok(&raw) {
        return raw;
    }
    if ini.get("FAKE6_PREFER") == "ipv6" { FAKE6_DOC } else { FAKE6_ULA }.to_string()
}

/// `concordd settings migrate FILE`: FILE brought to the current schema in place (it keeps its
/// owner and mode); the lines that say what changed, or the error message.
pub fn migrate_file(file: &str) -> Result<Vec<String>, String> {
    let p = Path::new(file);
    let Some(text) = (!file.is_empty()).then(|| std::fs::read(p).ok()).flatten() else {
        return Err(format!("concordd settings: {file} missing"));
    };
    let (t, log) = migrate_text(DEF, &String::from_utf8_lossy(&text));
    if t.as_bytes() != text.as_slice() {
        std::fs::write(p, t.as_bytes()).map_err(|e| format!("concordd settings: {}: {e}", p.display()))?;
    }
    Ok(log)
}

/// The installed settings.ini: first assignment of each key, one pair of quotes removed, CR
/// dropped (what the shell API's ini_get and settings reader did).
#[derive(Clone, Debug, Default)]
pub struct Ini {
    pub vals: Vec<(String, String)>,
}

impl Ini {
    pub fn load(path: &Path) -> Ini {
        let text = crate::util::read_text(path).unwrap_or_default();
        Ini::parse(&text)
    }

    pub fn parse(text: &str) -> Ini {
        let mut vals: Vec<(String, String)> = Vec::new();
        for l in text.lines() {
            let Some((k, v)) = l.split_once('=') else { continue };
            if k.is_empty() || k.starts_with('#') || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                continue;
            }
            if vals.iter().any(|(x, _)| x == k) {
                continue;
            }
            vals.push((k.to_string(), unquote_ini(v.trim_end_matches('\r'))));
        }
        Ini { vals }
    }

    pub fn raw(&self, k: &str) -> Option<&str> {
        self.vals.iter().find(|(x, _)| x == k).map(|(_, v)| v.as_str())
    }

    /// value, else the definition's default
    pub fn get(&self, k: &str) -> String {
        match self.raw(k) {
            Some(v) => v.to_string(),
            None => Def::get().key(k).map(|d| d.default.clone()).unwrap_or_default(),
        }
    }

    pub fn num(&self, k: &str, d: u64) -> u64 {
        self.get(k).trim().parse().unwrap_or(d)
    }

    /// The core's external controller port, the one way every caller that dials it (or tells the
    /// panel where it is) reads it (findings F1-4: service.rs `api`, ebpf.rs `Eb::core`,
    /// wifidirect.rs, the status API's controllerPort each had their own parse, and out of range
    /// they disagreed: 70000 was 4464 in one, 9090 in another, 65535 in the third). CONTROLLER_PORT,
    /// the definition's default when the key is missing; empty, not a number or outside 1–65535:
    /// CONTROLLER_PORT_DEFAULT. (gen.rs writes the profile's external-controller from this too.)
    pub fn controller_port(&self) -> u16 {
        port_value(&self.get("CONTROLLER_PORT"), CONTROLLER_PORT_DEFAULT)
    }
}

pub const CONTROLLER_PORT_DEFAULT: u16 = 9090;

/// A TCP / UDP port from a settings value: 1–65535, else `d`.
pub fn port_value(v: &str, d: u16) -> u16 {
    match v.trim().parse::<u32>() {
        Ok(n @ 1..=65535) => n as u16,
        _ => d,
    }
}

/// gsub(/^"|"$/, "") : a leading and a trailing quote, each independently
fn unquote_ini(v: &str) -> String {
    let v = v.strip_prefix('"').unwrap_or(v);
    v.strip_suffix('"').unwrap_or(v).to_string()
}

/// `KEY="value"` in settings.ini: every line of that key replaced, or appended (api ini_set).
pub fn ini_set(path: &Path, key: &str, val: &str) -> std::io::Result<()> {
    let text = crate::util::read_text(path).unwrap_or_default();
    let mut out = String::new();
    let mut found = false;
    for l in text.lines() {
        if l.split_once('=').map(|(k, _)| k == key).unwrap_or(false) {
            out.push_str(&format!("{key}=\"{val}\"\n"));
            found = true;
        } else {
            out.push_str(l);
            out.push('\n');
        }
    }
    if !found {
        out.push_str(&format!("{key}=\"{val}\"\n"));
    }
    crate::util::write_atomic(path, out.as_bytes(), 0o600)
}

// ------------------------------------------------------------------ concordd settings (was settings.sh)

/// the definition's value field of a `KEY | type | flags | value` line (the old awk:
/// sub(/^[^|]*[|][^|]*[|][^|]*[|] /, "")), None for lines that are not settings
fn def_line(line: &str) -> Option<(&str, &str)> {
    if line.split(" | ").count() < 4 {
        return None;
    }
    let key = line.split(" | ").next().unwrap_or("");
    let mut rest = line;
    for _ in 0..3 {
        rest = &rest[rest.find('|')? + 1..];
    }
    Some((key, rest.strip_prefix(' ').unwrap_or(line)))
}

/// `@schema N`
pub fn def_schema(def: &str) -> String {
    def.lines()
        .find_map(|l| {
            let mut w = l.split_whitespace();
            (w.next() == Some("@schema")).then(|| w.next().unwrap_or("").to_string())
        })
        .unwrap_or_default()
}

const SCHEMA_NOTE: &str = "# schema of this file (scripts/settings.def); keep it, the installer migrates from it";

/// `settings ini`: the default settings.ini (files/settings.ini is this output)
pub fn default_ini(def: &str) -> String {
    let mut o = String::new();
    for l in def.lines() {
        if l.starts_with("#!") || l.starts_with('@') {
            continue;
        }
        if l.starts_with('#') || l.trim_matches([' ', '\t']).is_empty() {
            o.push_str(l);
            o.push('\n');
            continue;
        }
        if let Some((k, v)) = def_line(l) {
            o.push_str(&format!("{k}={v}\n"));
        }
    }
    o.push_str(&format!("\n{SCHEMA_NOTE}\nSETTINGS_SCHEMA={}\n", def_schema(def)));
    o
}

/// `settings list NAME`: an `@list NAME a b c` line's items, one space apart
pub fn def_list(def: &str, name: &str) -> Option<String> {
    def.lines().find_map(|l| {
        let w: Vec<&str> = l.split_whitespace().collect();
        (w.len() >= 2 && w[0] == "@list" && w[1] == name).then(|| w[2..].join(" "))
    })
}

/// `settings default KEY`: its value, one leading and one trailing quote removed
pub fn def_default(def: &str, key: &str) -> Option<String> {
    def.lines().find_map(|l| {
        let (k, v) = def_line(l)?;
        (k == key).then(|| {
            let v = v.strip_prefix('"').unwrap_or(v);
            v.strip_suffix('"').unwrap_or(v).to_string()
        })
    })
}

fn has_line(text: &str, f: impl Fn(&str) -> bool) -> bool {
    text.split_terminator('\n').any(f)
}

/// every line for which `f` gives a replacement replaced (sed -i 's/^...$/.../'), the rest kept
/// byte for byte
fn replace_lines(text: &str, f: impl Fn(&str) -> Option<String>) -> String {
    let mut o = String::with_capacity(text.len());
    for (i, l) in text.split('\n').enumerate() {
        if i > 0 {
            o.push('\n');
        }
        match f(l) {
            Some(r) => o.push_str(&r),
            None => o.push_str(l),
        }
    }
    o
}

/// migration to schema 2 (r8-fix30): what the installer did by hand before settings.def existed
fn step_2(text: &mut String, log: &mut Vec<String>) {
    // r3 moved Concord's DNS listener from 1053 to 1153 (1053 is commonly taken by FlClash)
    if has_line(text, |l| l == "DNS_PORT=1053") {
        *text = replace_lines(text, |l| (l == "DNS_PORT=1053").then(|| "DNS_PORT=1153".to_string()));
        log.push("DNS_PORT 1053 -> 1153".into());
    }
    // r5 added these as 1 for installs that predate them (their defaults are 0 for new installs)
    if !has_line(text, |l| l.starts_with("DNS_HIJACK=")) {
        text.push_str("\n# 1 = phone DNS to core fake-ip DNS; 0 = leave DNS to system, sniffer picks route by domain\nDNS_HIJACK=1\n");
        log.push("DNS_HIJACK=1 added (r5 default for old installs)".into());
    }
    if !has_line(text, |l| l.starts_with("SUB_DNS=")) {
        text.push_str("\n# 1 = use the subscription dns block when it has one\nSUB_DNS=1\n");
        log.push("SUB_DNS=1 added (r5 default for old installs)".into());
    }
    // r8-fix29: eBPF is the only data plane; drop DATAPLANE and the comment lines right above it
    if has_line(text, |l| l.starts_with("DATAPLANE=")) {
        let mut o = String::new();
        let mut buf = String::new();
        for l in text.split_terminator('\n') {
            if l.starts_with('#') {
                buf.push_str(l);
                buf.push('\n');
            } else if l.starts_with("DATAPLANE=") {
                buf.clear();
            } else {
                o.push_str(&buf);
                buf.clear();
                o.push_str(l);
                o.push('\n');
            }
        }
        o.push_str(&buf);
        *text = o;
        log.push("DATAPLANE removed (eBPF is the only data plane)".into());
    }
}

/// migration to schema 3 (r8-fix31): FAKE6_PREFER / FAKE6 are added like any missing key; a FAKE6
/// line the user wrote by hand is kept and still wins. Only says what changes for IPV6_FAKE=1.
fn step_3(text: &mut String, log: &mut Vec<String>) {
    let on = has_line(text, |l| {
        let v = l.strip_prefix("IPV6_FAKE=").unwrap_or("x");
        let v = v.strip_prefix('"').unwrap_or(v);
        v.strip_suffix('"').unwrap_or(v) == "1"
    });
    if !on {
        return;
    }
    let own = has_line(text, |l| l.strip_prefix("FAKE6=").is_some_and(|v| !v.is_empty()))
        && !has_line(text, |l| l == "FAKE6=\"\"");
    log.push(if own {
        "IPV6_FAKE: your own FAKE6 address is kept".into()
    } else {
        "IPV6_FAKE: fake IPv6 is now fd00:c0c0::1 (FAKE6_PREFER=ipv4, dual-stack sites use IPv4); FAKE6_PREFER=ipv6 restores 2001:db8:c0c0::1".into()
    });
}

/// migration to schema 5 (r3-1): EBPF_DIRECT_CN goes from a bool (0 / 1) to 0 off / 1 strict /
/// 2 loose. 0 and 1 mean what they meant; any other value the old generator took as off (it only
/// checked for "1") becomes 0, so the switch does what it did before. The comment above it is
/// the old one until the user edits it; the panel and `settings list` show the new meaning.
fn step_5(text: &mut String, log: &mut Vec<String>) {
    let val = |l: &str| -> Option<String> {
        let v = l.strip_prefix("EBPF_DIRECT_CN=")?.trim();
        Some(v.strip_prefix('"').and_then(|x| x.strip_suffix('"')).unwrap_or(v).trim().to_string())
    };
    let cur = text.split_terminator('\n').find_map(|l| val(l.trim_end_matches('\r')));
    match cur.as_deref() {
        None | Some("0") | Some("2") => {}
        Some("1") => log.push("EBPF_DIRECT_CN=1 kept (1 = strict; 2 = loose is new)".into()),
        Some(v) => {
            let v = v.to_string();
            *text = replace_lines(text, |l| val(l.trim_end_matches('\r')).map(|_| "EBPF_DIRECT_CN=0".to_string()));
            log.push(format!("EBPF_DIRECT_CN {v:?} -> 0 (it was off; 0 off, 1 strict, 2 loose)"));
        }
    }
}

/// `settings migrate FILE`: bring an installed settings.ini to the current schema (the steps newer
/// than its SETTINGS_SCHEMA, then the keys it lacks with the comments above them in the
/// definition); a value the user set is never touched. One log line per change.
pub fn migrate_text(def: &str, text: &str) -> (String, Vec<String>) {
    let mut t = text.to_string();
    let mut log = Vec::new();
    let new = def_schema(def);
    let cur: String = text
        .split_terminator('\n')
        .filter_map(|l| l.strip_prefix("SETTINGS_SCHEMA="))
        .last()
        .map(|v| v.chars().filter(|c| c.is_ascii_digit()).collect())
        .filter(|v: &String| !v.is_empty())
        .unwrap_or_else(|| "1".to_string());
    let (c, n) = (cur.parse::<u32>().unwrap_or(1), new.parse::<u32>().unwrap_or(0));
    let mut s = c + 1;
    while s <= n {
        match s {
            2 => step_2(&mut t, &mut log),
            3 => step_3(&mut t, &mut log),
            5 => step_5(&mut t, &mut log),
            _ => {}
        }
        s += 1;
    }
    // keys the file lacks, each with the comment lines right above it in the definition
    let have: std::collections::HashSet<String> = t
        .split_terminator('\n')
        .filter_map(|l| {
            let (k, _) = l.split_once('=')?;
            let mut b = k.bytes();
            let first = b.next()?;
            ((first.is_ascii_alphabetic() || first == b'_') && b.all(|x| x.is_ascii_alphanumeric() || x == b'_'))
                .then(|| k.to_string())
        })
        .collect();
    let mut add = String::new();
    let mut c_buf = String::new();
    for l in def.lines() {
        if l.starts_with("#!") || l.starts_with('@') {
            continue;
        }
        if l.starts_with('#') {
            c_buf.push_str(l);
            c_buf.push('\n');
            continue;
        }
        if l.trim_matches([' ', '\t']).is_empty() {
            c_buf.clear();
            continue;
        }
        if let Some((k, v)) = def_line(l) {
            if !have.contains(k) {
                add.push_str(&format!("\n{c_buf}{k}={v}\n"));
                log.push(format!("{k} added"));
            }
            c_buf.clear();
        }
    }
    t.push_str(&add);
    if cur != new {
        if has_line(&t, |l| l.starts_with("SETTINGS_SCHEMA=")) {
            t = replace_lines(&t, |l| l.starts_with("SETTINGS_SCHEMA=").then(|| format!("SETTINGS_SCHEMA={new}")));
        } else {
            t.push_str(&format!("\n{SCHEMA_NOTE}\nSETTINGS_SCHEMA={new}\n"));
        }
        log.push(format!("schema {cur} -> {new}"));
    }
    (t, log)
}

const SETTINGS_USAGE: &str = "usage: concordd settings ini | migrate FILE | list NAME | default KEY | schema";

/// `concordd settings ini | migrate FILE | list NAME | default KEY | schema` (was settings.sh;
/// the definition is the one built in)
pub fn main(args: &[String]) -> i32 {
    let a = |i: usize| args.get(i).map(String::as_str).unwrap_or("");
    match a(0) {
        "ini" => print!("{}", default_ini(DEF)),
        "schema" => println!("{}", def_schema(DEF)),
        "list" => {
            if let Some(v) = def_list(DEF, a(1)) {
                println!("{v}");
            }
        }
        "default" => {
            if let Some(v) = def_default(DEF, a(1)) {
                println!("{v}");
            }
        }
        "migrate" => match migrate_file(a(1)) {
            Ok(log) => {
                for l in log {
                    println!("{l}");
                }
            }
            Err(e) => {
                eprintln!("{e}");
                return 1;
            }
        },
        _ => {
            eprintln!("{SETTINGS_USAGE}");
            return 2;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn controller_port_one_reading() {
        // findings F1-4
        let port = |t: &str| Ini::parse(t).controller_port();
        assert_eq!(port("CONTROLLER_PORT=9191\n"), 9191);
        assert_eq!(port("CONTROLLER_PORT=\" 9192 \"\n"), 9192);
        assert_eq!(port("CONTROLLER_PORT=65535\n"), 65535);
        assert_eq!(port("CONTROLLER_PORT=1\n"), 1);
        // missing: settings.def's default; empty / junk / out of range: 9090
        assert_eq!(port(""), Def::get().key("CONTROLLER_PORT").unwrap().default.parse::<u16>().unwrap());
        for bad in [
            "CONTROLLER_PORT=\n",
            "CONTROLLER_PORT=abc\n",
            "CONTROLLER_PORT=0\n",
            "CONTROLLER_PORT=70000\n",
            "CONTROLLER_PORT=-1\n",
        ] {
            assert_eq!(port(bad), CONTROLLER_PORT_DEFAULT, "{bad:?}");
        }
        assert_eq!(port_value("8080", 1), 8080);
        assert_eq!(port_value("65536", 7), 7);
        // the callers that dial the controller read it only through Ini::controller_port
        for (name, src) in [
            ("service.rs", include_str!("service.rs")),
            ("ebpf.rs", include_str!("ebpf.rs")),
            ("wifidirect.rs", include_str!("wifidirect.rs")),
            ("api.rs", include_str!("api.rs")),
            ("gen.rs", include_str!("gen.rs")),
        ] {
            let own = ["(\"CONTROLLER_PORT\", 9090)", "\"CONTROLLER_PORT\", \"9090\")"];
            assert!(!own.iter().any(|x| src.contains(x)), "{name} parses CONTROLLER_PORT itself");
        }
    }

    #[test]
    fn definition_parses() {
        let d = Def::get();
        assert!(d.schema >= 2);
        assert_eq!(d.virtual_value("DATAPLANE"), Some("ebpf"));
        let edit: Vec<&str> = d.keys.iter().filter(|k| k.edit).map(|k| k.name.as_str()).collect();
        for k in ["AUTO_START", "HOTSPOT_IFACES", "SUB_UA", "GEO_UPDATE_HOURS", "HEALTH_MIN_INTERVAL", "IPV6_TPROXY"] {
            assert!(edit.contains(&k), "{k} editable");
        }
        assert!(!edit.contains(&"WEB_PORT"));
        assert!(d.key("WEB_PORT").unwrap().ro);
        assert_eq!(d.key("HOTSPOT_IFACES").unwrap().default, "ap+ swlan+ rndis+ ncm+ bt-pan");
        assert!(d.key("IPV6_TPROXY").unwrap().restart);
        // EBPF_LOCAL_PLANE: saving it restarts the core, so `service start`'s eBPF preflight
        // (ebpfprobe) refuses cgroup on a kernel without it instead of a hot reload that leaves
        // the data plane down (findings-core F5-2)
        let lp = d.key("EBPF_LOCAL_PLANE").unwrap();
        assert!(lp.edit && lp.regen && lp.restart);
        assert!(d.key("BLOCK_IPV6").unwrap().dp);
        // helper rules only: no profile change
        assert!(!d.key("BLOCK_IPV6").unwrap().regen && !d.key("DNS_HIJACK").unwrap().regen);
        // the keys ebpf::Eb::core_section reads (the core's ebpf: section): changing one must
        // generate and apply the profile, else the core keeps its old data plane settings
        for k in [
            "PROXY_HOTSPOT",
            "HOTSPOT_IFACES",
            "APP_MODE",
            "BYPASS_PACKAGES",
            "PROXY_PACKAGES",
            "DNS_UPSTREAMS",
            "IPV6_FAKE",
            "FAKE6_PREFER",
        ] {
            let key = d.key(k).unwrap();
            assert!(key.edit && key.dp && key.regen, "{k}: edit,dp,regen");
        }
    }

    #[test]
    fn validation_messages() {
        let d = Def::get();
        let v = |k: &str, x: &str| d.validate(d.key(k).unwrap(), x);
        assert_eq!(v("AUTO_START", "2").unwrap_err(), "AUTO_START 只能是 0 或 1");
        assert_eq!(v("GEO_UPDATE_HOURS", "5").unwrap_err(), "GEO_UPDATE_HOURS 要在 6 到 168 小时之间");
        assert_eq!(v("HEALTH_MIN_INTERVAL", "59").unwrap_err(), "HEALTH_MIN_INTERVAL 要在 60 到 86400 秒之间");
        assert_eq!(v("GEO_UPDATE_HOURS", "x").unwrap_err(), "GEO_UPDATE_HOURS 只能是数字");
        assert_eq!(v("APP_MODE", "all").unwrap_err(), "APP_MODE 只能是 bypass 或 proxy");
        assert_eq!(v("DNS_UPSTREAMS", "dns.google").unwrap_err(), "DNS_UPSTREAMS 只能填 IPv4 地址");
        assert_eq!(v("SUB_UA", "").unwrap_err(), "UA 不能为空");
        assert_eq!(v("SUB_UA", "a$b").unwrap_err(), "SUB_UA 含不允许的字符");
        assert!(v("HOTSPOT_IFACES", "ap+ rndis0 bt-pan").is_ok());
        assert!(v("BYPASS_PACKAGES", "com.a com/b").is_err());
        // per-user entries (NetProxy's 用户ID:包名) next to bare package names
        assert!(v("BYPASS_PACKAGES", "com.a 0:com.b 10:com.b").is_ok());
        assert!(v("PROXY_PACKAGES", "").is_ok());
        assert_eq!(v("PROXY_PACKAGES", "x:com.a").unwrap_err(), "PROXY_PACKAGES 每项要是 包名 或 用户ID:包名");
        assert!(v("PROXY_PACKAGES", ":com.a").is_err() && v("PROXY_PACKAGES", "10:").is_err());
        assert!(v("GEO_UPDATE_HOURS", "168").is_ok());
    }

    #[test]
    fn fake6_setting() {
        let d = Def::get();
        let p = d.key("FAKE6_PREFER").unwrap();
        assert!(p.edit && p.dp && p.default == "ipv4");
        assert_eq!(d.validate(p, "auto").unwrap_err(), "FAKE6_PREFER 只能是 ipv4 或 ipv6");
        let f = d.key("FAKE6").unwrap();
        assert!(!f.edit && f.kind == Kind::Fake6 && f.default.is_empty());
        for ok in ["", "fd00:c0c0::1", "2001:db8:c0c0::1", "fd12::5"] {
            assert!(d.validate(f, ok).is_ok(), "{ok}");
        }
        for bad in ["::", "::1", "fe80::1", "ff02::1", "2408:8207::5", "::ffff:1.2.3.4", "1.2.3.4", "x"] {
            assert!(d.validate(f, bad).is_err(), "{bad}");
        }
        assert_eq!(fake6_configured(&Ini::parse("")), FAKE6_ULA);
        assert_eq!(fake6_configured(&Ini::parse("FAKE6_PREFER=ipv6\n")), FAKE6_DOC);
        assert_eq!(fake6_configured(&Ini::parse("FAKE6_PREFER=ipv6\nFAKE6=\"fd99::9\"\n")), "fd99::9");
        assert_eq!(fake6_configured(&Ini::parse("FAKE6=2408::1\n")), FAKE6_ULA);
    }

    #[test]
    fn direct_cn_setting_is_three_way() {
        let d = Def::get();
        let k = d.key("EBPF_DIRECT_CN").unwrap();
        assert!(k.edit && k.regen && k.default == "0");
        assert_eq!(k.kind, Kind::Enum(vec!["0".into(), "1".into(), "2".into()]));
        for ok in ["0", "1", "2"] {
            assert!(d.validate(k, ok).is_ok(), "{ok}");
        }
        assert_eq!(d.validate(k, "3").unwrap_err(), "EBPF_DIRECT_CN 只能是 0 或 1 或 2");
        assert!(d.validate(k, "true").is_err());
        assert!(d.schema >= 5);
    }

    #[test]
    fn schema_5_keeps_the_direct_cn_value() {
        let def = DEF;
        let m = |t: &str| migrate_text(def, t);
        // 0 / 1 (the old bool) and 2 stay as the user set them
        for (v, line) in [
            ("0", "EBPF_DIRECT_CN=0"),
            ("1", "EBPF_DIRECT_CN=1"),
            ("\"1\"", "EBPF_DIRECT_CN=\"1\""),
            ("2", "EBPF_DIRECT_CN=2"),
        ] {
            let (t, log) = m(&format!("SETTINGS_SCHEMA=4\nEBPF_DIRECT_CN={v}\n"));
            assert!(t.lines().any(|l| l == line), "{v}: {t}");
            assert_eq!(t.lines().filter(|l| l.starts_with("EBPF_DIRECT_CN=")).count(), 1, "{t}");
            assert!(log.iter().any(|l| l == "schema 4 -> 5"), "{log:?}");
            assert_eq!(log.iter().any(|l| l.contains("kept (1 = strict")), v.contains('1'), "{v}: {log:?}");
        }
        // a value the old generator read as off becomes 0
        let (t, log) = m("SETTINGS_SCHEMA=4\nEBPF_DIRECT_CN=\"true\"\n");
        assert!(t.lines().any(|l| l == "EBPF_DIRECT_CN=0"), "{t}");
        assert!(log.iter().any(|l| l.starts_with("EBPF_DIRECT_CN \"true\" -> 0")), "{log:?}");
        // a schema 3 file without the key gets the default, nothing else
        let (t, log) = m("SETTINGS_SCHEMA=3\n");
        assert!(t.lines().any(|l| l == "EBPF_DIRECT_CN=0"), "{t}");
        assert!(!log.iter().any(|l| l.contains("kept") || l.contains("-> 0")), "{log:?}");
        // already at schema 5: the step does not run again
        let (t2, log2) = m(&t);
        assert_eq!(t2, t);
        assert!(log2.is_empty(), "{log2:?}");
    }

    #[test]
    fn ini_first_value_wins_and_quotes_go() {
        let i = Ini::parse("A=\"x y\"\nA=2\nB=1\r\n# C=3\n");
        assert_eq!(i.raw("A"), Some("x y"));
        assert_eq!(i.raw("B"), Some("1"));
        assert_eq!(i.raw("C"), None);
    }
}

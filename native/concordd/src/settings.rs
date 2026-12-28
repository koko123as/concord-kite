//! Settings from the module's single definition (files/scripts/settings.def, embedded at build
//! time) and the installed settings.ini.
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
    /// IPV6_FAKE's own address (FAKE6): empty, or an IPv6 address ebpf.sh accepts as fake source
    Fake6,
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
            Kind::Packages => only(&|c| c.is_ascii_alphanumeric() || "._ ".contains(c))
                .then_some(())
                .ok_or(format!("{k} 含不允许的字符")),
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
            Kind::Other => Ok(()),
        }
    }
}

/// The built-in fake IPv6 addresses (ebpf.sh FAKE6_ULA / FAKE6_DOC).
pub const FAKE6_ULA: &str = "fd00:c0c0::1";
pub const FAKE6_DOC: &str = "2001:db8:c0c0::1";

/// Same rule as ebpf.sh fake6_valid and kited's fake_addr_ok: an IPv6 address that is not ::/96,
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

/// The fake IPv6 address ebpf.sh passes to kited for these settings (FAKE6 when valid, else by
/// FAKE6_PREFER).
pub fn fake6_configured(ini: &Ini) -> String {
    let raw = ini.get("FAKE6");
    if !raw.is_empty() && fake6_ok(&raw) {
        return raw;
    }
    if ini.get("FAKE6_PREFER") == "ipv6" { FAKE6_DOC } else { FAKE6_ULA }.to_string()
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

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(d.key("BLOCK_IPV6").unwrap().dp);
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
    fn ini_first_value_wins_and_quotes_go() {
        let i = Ini::parse("A=\"x y\"\nA=2\nB=1\r\n# C=3\n");
        assert_eq!(i.raw("A"), Some("x y"));
        assert_eq!(i.raw("B"), Some("1"));
        assert_eq!(i.raw("C"), None);
    }
}

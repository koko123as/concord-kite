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
        /// `int:MIN:MAX:unit:0`: 0 is also taken and means the consumer's own default (sing-box
        /// udp_timeout 0 = 5m), so it is not held to MIN
        zero: bool,
    },
    Enum(Vec<String>),
    Ifaces,
    Packages,
    Ipv4List,
    Ua,
    /// IPV6_FAKE's own address (FAKE6): empty, or an IPv6 address `concordd ebpf` accepts as fake source
    Fake6,
    /// WIFI_BLACKLIST / WIFI_WHITELIST: space separated Wi-Fi names (wifipolicy.rs validate)
    Ssids,
    /// exact interface names (EBPF_SHARED_INTERFACE, sing-box shared.interface: no empty name,
    /// not lo; kite: no wildcard)
    IfNames,
    /// EBPF_NETWORK (sing-box network): tcp / udp, empty = both
    Networks,
    /// MARK/MASK pairs (sing-box local.bypass_mark: mask non-zero, no mark bit outside the mask)
    Marks,
    /// IPv4 / IPv6 prefixes (sing-box bypass_exclude, include / exclude_source_cidr)
    Cidrs,
    /// ports 1-65535 (sing-box bypass_port: port 0 refused)
    Ports,
    /// START:END port ranges, 1 <= START <= END (sing-box bypass_port_range)
    PortRanges,
    /// 48-bit MAC addresses (sing-box include / exclude_mac_address)
    Macs,
    /// non-negative 32-bit integers (sing-box local.include_android_user)
    Ints,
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
    /// `@retired KEY | 原因` (docs/settings-schema-6.md §1, §2.4): no longer in the definition;
    /// migration keeps the user's line and value, logs one INFO line, concordd ignores the key
    pub retired: Vec<(String, String)>,
}

fn unquote(v: &str) -> String {
    let v = v.trim();
    let v = v.strip_prefix('"').unwrap_or(v);
    v.strip_suffix('"').unwrap_or(v).to_string()
}

impl Def {
    pub fn parse(text: &str) -> Def {
        let mut d = Def { schema: 0, keys: Vec::new(), virtuals: Vec::new(), retired: Vec::new() };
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
            if let Some((k, why)) = retired_line(line) {
                d.retired.push((k.to_string(), why.to_string()));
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
                "ifnames" => Kind::IfNames,
                "networks" => Kind::Networks,
                "marks" => Kind::Marks,
                "cidrs" => Kind::Cidrs,
                "ports" => Kind::Ports,
                "portranges" => Kind::PortRanges,
                "macs" => Kind::Macs,
                "ints" => Kind::Ints,
                t if t.starts_with("int:") => {
                    let p: Vec<&str> = t.splitn(5, ':').collect();
                    Kind::Int {
                        min: p.get(1).and_then(|x| x.parse().ok()).unwrap_or(0),
                        max: p.get(2).and_then(|x| x.parse().ok()).unwrap_or(u64::MAX),
                        unit: p.get(3).unwrap_or(&"").to_string(),
                        zero: p.get(4) == Some(&"0"),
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

    /// Validate one value the panel sends (the messages are the ones the shell API used; a key that
    /// stands for a NetProxy inbound field takes NetProxy's text instead, see `netproxy_text`).
    pub fn validate(&self, key: &Key, v: &str) -> Result<(), String> {
        self.validate_kite(key, v).map_err(|e| netproxy_text(&key.name, v).map_or(e, str::to_string))
    }

    fn validate_kite(&self, key: &Key, v: &str) -> Result<(), String> {
        let k = &key.name;
        let only = |allowed: &dyn Fn(char) -> bool| v.chars().all(allowed);
        match &key.kind {
            Kind::Bool => (v == "0" || v == "1").then_some(()).ok_or(format!("{k} 只能是 0 或 1")),
            Kind::Int { min, max, unit, zero } => {
                if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("{k} 只能是数字"));
                }
                // the whole value against the declared range (a number past u64 is out of range);
                // NetProxy takes udp_timeout up to its schema's 32-bit bound (option/inbound.go:157-171)
                let n: u64 = v.parse().unwrap_or(u64::MAX);
                // NetProxy validateEBPF only holds a non-zero udp_timeout to 5 s
                // (src/netproxyd/internal/inbound/ebpf.go:18); 0 is sing-box's default
                if *zero && n == 0 {
                    return Ok(());
                }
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
            // P1 (user decision 2027-01-01, docs/interface-sweep.md P1): empty is allowed, as NetProxy
            // puts no floor on its DNS servers (np dfa0788 src/netproxyd/internal/host/
            // config_validation.go:125-137 only checks routing_mark; sing-box e04d310 box.go:559-566
            // falls back to the local server); a non-empty value is space separated dotted quads
            // (std Ipv4Addr: 0-255, no leading zeros), the panel's ipv4list check (tools.tsx)
            Kind::Ipv4List => (only(&|c| c.is_ascii_digit() || c == '.' || c == ' ')
                && v.split(' ').filter(|w| !w.is_empty()).all(|w| w.parse::<std::net::Ipv4Addr>().is_ok()))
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
            Kind::Ssids => crate::wifipolicy::validate(k, v),
            Kind::IfNames => {
                for w in v.split_whitespace() {
                    if w.len() > 15 || !w.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
                        return Err(format!("{k} 只能填网卡的完整名字（不能用通配）"));
                    }
                    if w == "lo" {
                        return Err(format!("{k} 不能含 lo"));
                    }
                }
                Ok(())
            }
            Kind::Networks => v
                .split_whitespace()
                .all(|w| w == "tcp" || w == "udp")
                .then_some(())
                .ok_or(format!("{k} 只能是 tcp、udp 或留空（两者）")),
            Kind::Marks => v
                .split_whitespace()
                .all(mark_ok)
                .then_some(())
                .ok_or(format!("{k} 每项要是 标记/掩码，掩码非零且标记不超出掩码")),
            Kind::Cidrs => {
                v.split_whitespace().all(cidr_ok).then_some(()).ok_or(format!("{k} 每项要是 IPv4 或 IPv6 网段"))
            }
            Kind::Ports => v
                .split_whitespace()
                .all(|w| port_num(w).is_some())
                .then_some(())
                .ok_or(format!("{k} 每项要是 1 到 65535 的端口")),
            Kind::PortRanges => v
                .split_whitespace()
                .all(|w| {
                    w.split_once(':')
                        .is_some_and(|(a, b)| matches!((port_num(a), port_num(b)), (Some(a), Some(b)) if a <= b))
                })
                .then_some(())
                .ok_or(format!("{k} 每项要是 起:止（1 到 65535，起不大于止）")),
            Kind::Macs => v.split_whitespace().all(mac_ok).then_some(()).ok_or(format!("{k} 每项要是 48 位 MAC 地址")),
            Kind::Ints if k == "EBPF_LOCAL_INCLUDE_ANDROID_USER" => {
                // d7 (user decision 2026-12-31): sing-box validateAndroidUIDOptions bounds each user
                // to 0..=(2^32-2-99999)/100000 = 42948 (e04d310 protocol/ebpf/config.go:181-185;
                // core-ebpf config.rs:241-245) with the core's text (docs/ebpf-config.md:115); an
                // entry that is no integer keeps the kite text. User IDs in the app lists (`user:package`) keep their
                // own bound (apps::MAX_USER, §109).
                for w in v.split_whitespace() {
                    let int = w.strip_prefix('-').unwrap_or(w);
                    if int.is_empty() || !int.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(format!("{k} 每项要是 0 到 {MAX_ANDROID_USER} 的整数"));
                    }
                    if w.starts_with('-') || w.parse::<u64>().map_or(true, |n| n > u64::from(MAX_ANDROID_USER)) {
                        return Err(format!("invalid include-android-user: {w}"));
                    }
                }
                Ok(())
            }
            Kind::Ints => v
                .split_whitespace()
                .all(|w| w.len() <= 10 && w.bytes().all(|b| b.is_ascii_digit()) && w.parse::<u32>().is_ok())
                .then_some(())
                .ok_or(format!("{k} 每项要是 0 到 4294967295 的整数")),
            Kind::Other => Ok(()),
        }
    }
}

/// The highest Android user sing-box takes in local.include_android_user: (2^32-2-(100000-1))/100000
/// (sing-box e04d310 protocol/ebpf/config.go:181; core-ebpf config.rs:241)
pub const MAX_ANDROID_USER: u32 = ((u32::MAX - 1) - (100_000 - 1)) / 100_000;

/// NetProxy's text for a refused value of a key that stands for one of its inbound fields
/// (dfa0788 src/netproxyd/internal/inbound/); the accepted values stay the kite key's own. None:
/// the kite text stays (a kite-only key, or a value NetProxy words otherwise).
fn netproxy_text(key: &str, v: &str) -> Option<&'static str> {
    Some(match key {
        // config.go:156-158 (inbound.root_policy_invalid)
        "ROOT_POLICY" => "Root 进程策略只能是 default、include 或 exclude",
        // ebpf.go:18-20 (ebpf.udp_timeout_invalid): a non-zero value below 5 s; a value past the
        // schema's 32-bit bound or not a number keeps the kite text
        "EBPF_UDP_TIMEOUT" => {
            let short = !v.is_empty()
                && v.len() <= 20
                && v.bytes().all(|b| b.is_ascii_digit())
                && v.parse::<u64>().is_ok_and(|n| n != 0 && n < 5);
            if !short {
                return None;
            }
            "UDP 会话超时不能小于 5 秒"
        }
        // ebpf.go:21-23 (ebpf.fakeip_icmp_invalid)
        "EBPF_FAKEIP_ICMP" => "FakeIP ICMP 模式只能是 off 或 reply",
        // ebpf.go:26-28 (ebpf.local_data_plane_invalid)
        "EBPF_LOCAL_DATA_PLANE" => "本机数据平面只能是 socket_assign 或 cgroup",
        // ebpf.go:44-46 (ebpf.shared_data_plane_invalid)
        "EBPF_SHARED_DATA_PLANE" => "共享网络数据平面只能是 packet_rewrite 或 socket_assign",
        // ebpf.go:88-93 validateEBPFDNS (ebpf.dns_mode_invalid), called at :32 and :55
        "EBPF_LOCAL_DNS_MODE" | "EBPF_SHARED_DNS_MODE" => "eBPF DNS 模式只能是 hijack、respect_policy 或 off",
        // ebpf.go:73-76 validateBypassPorts (ebpf.port_invalid), called at :38 and :58
        "EBPF_LOCAL_BYPASS_PORT" | "EBPF_SHARED_BYPASS_PORT" => "绕过端口必须是 1 到 65535 之间的整数",
        // ebpf.go:77-84 (ebpf.port_range_invalid)
        "EBPF_LOCAL_BYPASS_PORT_RANGE" | "EBPF_SHARED_BYPASS_PORT_RANGE" => {
            "绕过端口范围必须是 1 到 65535 之间的 start:end"
        }
        // ebpf.go:61-68 (ebpf.mac_invalid)
        "EBPF_SHARED_INCLUDE_MAC_ADDRESS" | "EBPF_SHARED_EXCLUDE_MAC_ADDRESS" => "MAC 筛选必须是 EUI-48 地址",
        _ => return None,
    })
}

/// 1-65535 in decimal (sing-box parsePortRanges: base 10, 0 refused)
fn port_num(w: &str) -> Option<u16> {
    if w.is_empty() || !w.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    w.parse::<u16>().ok().filter(|&p| p != 0)
}

/// a 32-bit mark: decimal or 0x hex
fn mark_num(w: &str) -> Option<u32> {
    match w.strip_prefix("0x").or_else(|| w.strip_prefix("0X")) {
        Some(h) => u32::from_str_radix(h, 16).ok(),
        None => w.parse().ok(),
    }
}

/// MARK/MASK as sing-box normalizeBypassMarks takes it: mask non-zero, no mark bit outside the mask
fn mark_ok(w: &str) -> bool {
    let Some((m, k)) = w.split_once('/') else { return false };
    matches!((mark_num(m), mark_num(k)), (Some(m), Some(k)) if k != 0 && m & !k == 0)
}

/// ADDR/BITS (netip.ParsePrefix: the length is required)
fn cidr_ok(w: &str) -> bool {
    let Some((a, b)) = w.split_once('/') else { return false };
    let Ok(addr) = a.parse::<std::net::IpAddr>() else { return false };
    if b.is_empty() || !b.bytes().all(|x| x.is_ascii_digit()) || b.len() > 3 {
        return false;
    }
    let bits: u32 = b.parse().unwrap_or(u32::MAX);
    bits <= if addr.is_ipv4() { 32 } else { 128 }
}

/// a 48-bit MAC address in the forms Go's net.ParseMAC reads (aa:bb:cc:dd:ee:ff, aa-bb-..,
/// aabb.ccdd.eeff)
fn mac_ok(w: &str) -> bool {
    let hex = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
    for sep in [':', '-'] {
        let p: Vec<&str> = w.split(sep).collect();
        if p.len() == 6 && p.iter().all(|x| hex(x, 2)) {
            return true;
        }
    }
    let p: Vec<&str> = w.split('.').collect();
    p.len() == 3 && p.iter().all(|x| hex(x, 4))
}

/// The built-in fake IPv6 addresses (the old ebpf.sh FAKE6_ULA / FAKE6_DOC).
pub const FAKE6_ULA: &str = "fd00:c0c0::1";
pub const FAKE6_DOC: &str = "2001:db8:c0c0::1";

/// An IPv6 address that can be the fake source (`local.fake6`): not ::/96, ::ffff:0:0/96, link-local,
/// multicast, or real global (2000::/3 outside 2001:db8::/32). One rule with the listener config's
/// `local.fake6` check: `core_ebpf_config::inbound::fake6_addr_ok`, so settings never accept an address the core refuses.
pub fn fake6_ok(v: &str) -> bool {
    v.parse::<std::net::Ipv6Addr>().is_ok_and(|a| core_ebpf_config::inbound::fake6_addr_ok(&a).is_ok())
}

/// The fake IPv6 address `concordd ebpf` passes to kited for these settings (FAKE6 when valid, else by
/// FAKE6_PREFER).
/// Whether gen writes `local.fake6`: IPV6_FAKE=1 and the local path on (gen.rs ebpf_listener writes
/// local fields only for an enabled local path, so IPV6_FAKE=1 with EBPF_LOCAL_ENABLED=0 projects
/// nothing). The status API (`fake6.projected`) and gen's warning share this one predicate.
/// §261: both keys are read the way gen.rs `eb_spec` reads them (`gen_value`: an empty value takes
/// settings.def's default, a missing key the environment), so `EBPF_LOCAL_ENABLED=` counts as on.
/// diag-fake6: EBPF_LOCAL_IPV6=0 with IPV6_FAKE=1 is not projected either (gen.rs ebpf_listener
/// refuses local.fake6 without local.ipv6, so the generation fails and the core keeps its profile).
pub fn fake6_projected(ini: &Ini) -> bool {
    gen_value(ini, "IPV6_FAKE") == "1" && fake6_not_projected_reason(ini).is_none()
}

/// Why IPV6_FAKE=1 does not reach `local.fake6` (None when it does, or IPV6_FAKE is off): the
/// eBPF diagnosis names it (ebpfview.rs).
pub fn fake6_not_projected_reason(ini: &Ini) -> Option<&'static str> {
    if gen_value(ini, "IPV6_FAKE") != "1" {
        return None;
    }
    if gen_value(ini, "EBPF_LOCAL_ENABLED") != "1" {
        return Some("本机路径已关闭（EBPF_LOCAL_ENABLED=0），不写 local.fake6");
    }
    if gen_value(ini, "EBPF_LOCAL_IPV6") != "1" {
        return Some("本机 IPv6 已关闭（EBPF_LOCAL_IPV6=0）：假 IPv6 需要本机 IPv6，生成配置会报错，请打开本机 IPv6");
    }
    None
}

/// Whether an enabled eBPF path that takes IPv6 turns the core's IPv6 on whatever override/options
/// IPV6 says (gen.rs: core `ipv6` = IPV6=1 || local on with EBPF_LOCAL_IPV6=1 || shared on with
/// EBPF_SHARED_IPV6=1). The one predicate gen, the options API (`IPV6_BY_EBPF`) and the eBPF
/// diagnosis share, so the panel shows what the core really gets.
pub fn ebpf_forces_core_ipv6(ini: &Ini) -> bool {
    let on = |en: &str, en_d: &str, v6: &str| setting(ini, en, en_d) == "1" && setting(ini, v6, "1") == "1";
    on("EBPF_LOCAL_ENABLED", "1", "EBPF_LOCAL_IPV6") || on("EBPF_SHARED_ENABLED", "0", "EBPF_SHARED_IPV6")
}

/// The core's effective IPv6 for override/options IPV6 `opt`: (effective, forced by an eBPF path).
pub fn core_ipv6(opt: &str, ini: &Ini) -> (bool, bool) {
    let forced = ebpf_forces_core_ipv6(ini);
    (opt == "1" || forced, forced)
}

/// One key as gen.rs `eb_spec` reads it: `setting` with settings.def's default (so an empty value
/// or a missing key falls back like `${KEY:-default}`), except a key whose empty value is its own
/// value ([`empty_is_value`]): there only a missing key takes the default.
pub fn gen_value(ini: &Ini, k: &str) -> String {
    if empty_is_value(k) {
        if let Some(v) = ini.raw(k) {
            return v.to_string();
        }
    }
    setting(ini, k, &def_default(DEF, k).unwrap_or_default())
}

/// r14 A4-2: an empty EBPF_SHARED_INTERFACE is an empty list, not settings.def's wlan2. Decision:
/// NetProxy keeps `shared.interface` as written (a JSON list: `[]` stays empty; only a missing
/// field has the template's `wlan2`, src/defaults/inbound/android.json:28) and refuses an enabled
/// shared path without one (inbound/ebpf.go:47-49, ebpf.shared_interface_required). The ifnames
/// list is the only list key whose settings.def default is not empty and that gen reads with
/// `setting` (DNS_UPSTREAMS: gen.rs reads it with an empty default already; EBPF_NETWORK: empty is
/// both either way), so the rule is kept to it. Reason: an empty value used to save, show
/// 「（空）」 and still take wlan2.
pub fn empty_is_value(k: &str) -> bool {
    Def::get().key(k).is_some_and(|d| d.kind == Kind::IfNames)
}

/// r14 A4-9: one editable key as the panel API reports it, the value gen really uses. Decision: a
/// switch, number or choice (bool / int / enum) that is empty in settings.ini reports settings.def's
/// default, as gen.rs (`gen_value`) and wifipolicy read it; every other key as written (`Ini::get`:
/// a missing key is its default). Reference: NetProxy reads an unset scalar as its default
/// (inbound/ebpf.go:95-102 dataPlane, enabledByDefault). Reason: `EBPF_LOCAL_ENABLED=` written by
/// hand showed off in the panel while gen took the local path on.
pub fn effective_value(ini: &Ini, k: &str) -> String {
    match Def::get().key(k).map(|d| &d.kind) {
        Some(Kind::Bool | Kind::Int { .. } | Kind::Enum(_)) => gen_value(ini, k),
        _ => ini.get(k),
    }
}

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

/// `${KEY:-default}` of the installed settings: the settings.ini value, else the environment (the
/// shell sourced the file, so the env stood in for a missing key); empty means unset. Shared by
/// gen.rs and module.rs.
pub fn setting(ini: &Ini, k: &str, d: &str) -> String {
    let v = ini.raw(k).map(str::to_string).or_else(|| std::env::var(k).ok()).unwrap_or_default();
    if v.is_empty() {
        d.to_string()
    } else {
        v
    }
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
    /// the old Wi-Fi auto direct (now mode.rs), the status API's controllerPort each had their own parse, and out of range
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

/// NetProxy validateEBPF (dfa0788 src/netproxyd/internal/inbound/ebpf.go:13-71) over the eBPF
/// inbound's settings as they would be after a write (`raw`: a key's value as written, `None` when
/// unset; empty or unset reads as settings.def's default, the way gen.rs `setting` reads it for the
/// listener), in its order and with its messages. NetProxy runs it on the whole inbound section,
/// both before it saves anything (host/config_validation.go:25 -> inbound/config.go:77-92 -> :225)
/// and when it builds the inbound (runtime.go:150-154 -> config.go:273); so do the panel API and
/// gen.rs. The per-field checks are the keys' own (`Def::validate`, NetProxy's text through
/// `netproxy_text`) and look at a disabled path's fields too, as validateEBPF does.
///
/// ebpf.go:29-31 (a cgroup path needs the cgroup data plane and must be absolute) runs only where
/// the profile is generated (`validate_ebpf_for_gen`, N1-b, decided by the user 2026-12-31: option
/// ③): EBPF_LOCAL_CGROUP_PATH is not editable from the panel, so in the panel API's check it would
/// refuse every later data-plane change with no way to clear the path there; settings.def is not
/// changed. ebpf.go:35-37 (validateUIDFilters) has no key (gen.rs builds the UID lists);
/// ebpf.go:50-54 (a blank interface name) cannot happen, the list is split on blanks.
pub fn validate_ebpf(raw: &dyn Fn(&str) -> Option<String>) -> Result<(), String> {
    validate_ebpf_with(raw, false)
}

/// N1-b (user decision 2026-12-31, option ③). Decision: gen.rs runs validate_ebpf with NetProxy's
/// local cgroup path branch in its place (ebpf.go:29-31: a non-empty EBPF_LOCAL_CGROUP_PATH must
/// start with `/` and the local data plane must be cgroup, else `本机 cgroup 路径必须为绝对路径且使用
/// cgroup 数据平面`); the panel API keeps `validate_ebpf`. Reference: NetProxy validateEBPF
/// (inbound/ebpf.go:29-31, dataPlane :95-100: empty is socket_assign, settings.def's default too).
/// Reason: NetProxy refuses such an inbound before building it; a hand-edited settings.ini now
/// fails generation with NetProxy's text instead of reaching the core's English error.
pub fn validate_ebpf_for_gen(raw: &dyn Fn(&str) -> Option<String>) -> Result<(), String> {
    validate_ebpf_with(raw, true)
}

/// NetProxy ebpf.go:29-30 (ebpf.local_cgroup_path_invalid)
pub const CGROUP_PATH_INVALID: &str = "本机 cgroup 路径必须为绝对路径且使用 cgroup 数据平面";

fn validate_ebpf_with(raw: &dyn Fn(&str) -> Option<String>, cgroup_path: bool) -> Result<(), String> {
    let get = |k: &str| {
        let v = raw(k);
        // r14 A4-2: an empty interface list is empty (empty_is_value)
        if empty_is_value(k) && v.is_some() {
            return v.unwrap_or_default();
        }
        v.filter(|v| !v.is_empty()).or_else(|| def_default(DEF, k)).unwrap_or_default()
    };
    let on = |k: &str| get(k) == "1";
    let def = Def::get();
    let field = |k: &str| def.key(k).map_or(Ok(()), |key| def.validate(key, &get(k)));
    let (local, shared) = (on("EBPF_LOCAL_ENABLED"), on("EBPF_SHARED_ENABLED"));
    // ebpf.go:14-17 (ebpf.path_required)
    if !local && !shared {
        return Err("本机或共享网络至少需要启用一条 eBPF 数据路径".into());
    }
    // ebpf.go:18-20 udp_timeout, :21-23 fakeip_icmp
    field("EBPF_UDP_TIMEOUT")?;
    field("EBPF_FAKEIP_ICMP")?;
    // ebpf.go:24-41 local: data plane (:25-28), cgroup path (:29-31, gen only), DNS mode (:32-34),
    // bypass ports and ranges (:38-40)
    field("EBPF_LOCAL_DATA_PLANE")?;
    if cgroup_path {
        let path = raw("EBPF_LOCAL_CGROUP_PATH").unwrap_or_default();
        if !path.is_empty() && (get("EBPF_LOCAL_DATA_PLANE") != "cgroup" || !path.starts_with('/')) {
            return Err(CGROUP_PATH_INVALID.into());
        }
    }
    for k in ["EBPF_LOCAL_DNS_MODE", "EBPF_LOCAL_BYPASS_PORT", "EBPF_LOCAL_BYPASS_PORT_RANGE"] {
        field(k)?;
    }
    // ebpf.go:42-69 shared: data plane (:43-46)
    field("EBPF_SHARED_DATA_PLANE")?;
    // ebpf.go:47-49 (ebpf.shared_interface_required); r14 A4-2: an empty value is an empty list,
    // as blanks are (only a missing key is the default wlan2)
    if shared && get("EBPF_SHARED_INTERFACE").split_whitespace().next().is_none() {
        return Err("启用共享网络时至少需要一个下游接口".into());
    }
    // DNS mode (:55-57), bypass ports and ranges (:58-60), MAC filters include then exclude (:61-68)
    for k in [
        "EBPF_SHARED_DNS_MODE",
        "EBPF_SHARED_BYPASS_PORT",
        "EBPF_SHARED_BYPASS_PORT_RANGE",
        "EBPF_SHARED_INCLUDE_MAC_ADDRESS",
        "EBPF_SHARED_EXCLUDE_MAC_ADDRESS",
    ] {
        field(k)?;
    }
    Ok(())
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

/// What a wildcard of HOTSPOT_IFACES (`ap+`) stands for from schema 6: the shared path of the
/// eBPF inbound takes exact interface names only (sing-box shared.interface), so the migration
/// writes these in its place.
pub const SHARED_IFACES_EXPANDED: [&str; 7] = ["wlan1", "wlan2", "swlan0", "ap0", "rndis0", "ncm0", "bt-pan"];

/// HOTSPOT_IFACES -> EBPF_SHARED_INTERFACE (docs/settings-schema-6.md §3): the exact names kept
/// first, in their order; when there is any wildcard, every wildcard is replaced by
/// SHARED_IFACES_EXPANDED after them; each name once. The bool says whether there was a wildcard.
pub fn expand_shared_ifaces(v: &str) -> (String, bool) {
    let mut out: Vec<&str> = Vec::new();
    let mut wild = false;
    for w in v.split_whitespace() {
        if w.contains('+') {
            wild = true;
        } else if !out.contains(&w) {
            out.push(w);
        }
    }
    if wild {
        for n in SHARED_IFACES_EXPANDED {
            if !out.contains(&n) {
                out.push(n);
            }
        }
    }
    (out.join(" "), wild)
}

/// every `KEY=` line taken out, with the comment lines right above each (the shipped comment of
/// the old key); the first one's value (the one Ini reads: one leading / trailing quote off, CR
/// dropped), None when there was none. The rest of the file stays byte for byte.
fn take_key(text: &mut String, key: &str) -> Option<String> {
    let lines: Vec<&str> = text.split('\n').collect();
    let pre = format!("{key}=");
    let mut drop = vec![false; lines.len()];
    let mut first = None;
    for (i, l) in lines.iter().enumerate() {
        if let Some(v) = l.strip_prefix(&pre) {
            if first.is_none() {
                first = Some(unquote_ini(v.trim_end_matches('\r')));
            }
            drop[i] = true;
            let mut j = i;
            while j > 0 && lines[j - 1].starts_with('#') && !drop[j - 1] {
                j -= 1;
                drop[j] = true;
            }
        }
    }
    if first.is_some() {
        *text = lines.iter().zip(&drop).filter(|(_, d)| !**d).map(|(l, _)| *l).collect::<Vec<_>>().join("\n");
    }
    first
}

fn has_key(text: &str, key: &str) -> bool {
    let pre = format!("{key}=");
    has_line(text, |l| l.starts_with(&pre))
}

/// migration to schema 6 (B3): the eBPF data plane becomes the core's eBPF inbound (sing-box
/// option/ebpf.go, protocol/ebpf/config.go; new-install values as NetProxy
/// src/defaults/inbound/android.json), so the keys that fed the old ebpf: section are renamed to
/// the inbound's fields (docs/settings-schema-6.md §2.2). Only renames: what the user set means what
/// it meant (an old key left out of the file counts as its old default, the value the old reader
/// took); the new-install defaults only fill keys nothing maps to. When every new key an old one
/// maps to is already in the file (written by hand), nothing is overwritten and the old line stays
/// as a retired line. The new keys are written where the definition puts them, with its comments.
///   EBPF_LOCAL_PLANE tc / cgroup  -> EBPF_LOCAL_DATA_PLANE socket_assign / cgroup
///   DNS_HIJACK 1 / else           -> EBPF_LOCAL_DNS_MODE and EBPF_SHARED_DNS_MODE hijack / off
///   IPV6_TPROXY                   -> EBPF_LOCAL_IPV6 and EBPF_SHARED_IPV6
///   PROXY_HOTSPOT                 -> EBPF_SHARED_ENABLED
///   HOTSPOT_IFACES                -> EBPF_SHARED_INTERFACE (wildcards expanded, an INFO line)
///   EBPF_DIRECT_CN 1 / 2          -> EBPF_LOCAL_BYPASS_CN=1 and EBPF_SHARED_BYPASS_CN=1 (else 0)
///   EBPF_TC_PRIO                  -> EBPF_TC_PRIORITY (the value as it is)
///   WIFI_DIRECT_SSIDS             -> WIFI_BLACKLIST (as it is); WIFI_POLICY_ENABLED 1 when not empty
/// Kept as they are: ROUTING_MARK (the profile's routing-mark), DNS_UPSTREAMS and the
/// definition's RESERVED4 / RESERVED6 (the kite-bypass rule set), IPV6_FAKE / FAKE6_PREFER / FAKE6.
/// Returns the new keys' values for the missing-key pass.
fn step_6(text: &mut String, log: &mut Vec<String>) -> Vec<(String, String)> {
    let mut set: Vec<(String, String)> = Vec::new();
    // one old key: its value (None when unset), or no rename at all when every new key it maps to
    // is in the file already (the old line is then left where it is)
    let take = |text: &mut String, log: &mut Vec<String>, old: &str, new: &[&str]| -> Option<Option<String>> {
        if new.iter().all(|k| has_key(text, k)) {
            if has_key(text, old) {
                log.push(format!("INFO: {old} 已不再使用（已改名为 {}，新键已手写，旧行保留）", new.join("、")));
            }
            return None;
        }
        Some(take_key(text, old))
    };
    let mut put = |text: &str, log: &mut Vec<String>, key: &str, val: String, why: String| {
        if has_key(text, key) {
            log.push(format!("{key} kept as set ({why} dropped)"));
        } else {
            log.push(format!("{key}={val} ({why})"));
            set.push((key.to_string(), val));
        }
    };
    let from = |old: &str, v: &Option<String>, d: &str| match v {
        Some(v) => format!("from {old}={v:?}"),
        None => format!("{old} unset, its default {d}"),
    };
    let word = |v: &Option<String>| v.as_deref().map(|x| x.trim().trim_matches('"').trim().to_string());

    if let Some(v) = take(text, log, "EBPF_LOCAL_PLANE", &["EBPF_LOCAL_DATA_PLANE"]) {
        // the old reader (ebpf.rs local_plane): cgroup, anything else is tc
        let plane = if word(&v).as_deref() == Some("cgroup") { "cgroup" } else { "socket_assign" };
        put(text, log, "EBPF_LOCAL_DATA_PLANE", plane.into(), from("EBPF_LOCAL_PLANE", &v, "tc"));
    }

    if let Some(v) = take(text, log, "DNS_HIJACK", &["EBPF_LOCAL_DNS_MODE", "EBPF_SHARED_DNS_MODE"]) {
        // the old reader (rules.rs): "1" hijacks, anything else leaves DNS alone
        let mode = if word(&v).as_deref() == Some("1") { "hijack" } else { "off" };
        put(text, log, "EBPF_LOCAL_DNS_MODE", mode.into(), from("DNS_HIJACK", &v, "0"));
        put(text, log, "EBPF_SHARED_DNS_MODE", mode.into(), from("DNS_HIJACK", &v, "0"));
    }

    if let Some(v) = take(text, log, "IPV6_TPROXY", &["EBPF_LOCAL_IPV6", "EBPF_SHARED_IPV6"]) {
        let on = if v.as_deref() == Some("1") { "1" } else { "0" };
        put(text, log, "EBPF_LOCAL_IPV6", on.into(), from("IPV6_TPROXY", &v, "0"));
        put(text, log, "EBPF_SHARED_IPV6", on.into(), from("IPV6_TPROXY", &v, "0"));
    }

    if let Some(v) = take(text, log, "PROXY_HOTSPOT", &["EBPF_SHARED_ENABLED"]) {
        let on = if v.as_deref().unwrap_or("1") == "1" { "1" } else { "0" };
        put(text, log, "EBPF_SHARED_ENABLED", on.into(), from("PROXY_HOTSPOT", &v, "1"));
    }

    const OLD_IFACES: &str = "ap+ swlan+ rndis+ ncm+ bt-pan";
    if let Some(v) = take(text, log, "HOTSPOT_IFACES", &["EBPF_SHARED_INTERFACE"]) {
        // docs/settings-schema-6.md §5 v5-defaults: the old default (or no line) becomes the fixed
        // list itself; any other value follows §3 (exact names first, v5-hotspot-mixed)
        let raw = v.as_deref().unwrap_or(OLD_IFACES);
        let (names, wild) = if raw.split_whitespace().eq(OLD_IFACES.split_whitespace()) {
            (SHARED_IFACES_EXPANDED.join(" "), true)
        } else {
            expand_shared_ifaces(raw)
        };
        if wild {
            log.push(format!("INFO: HOTSPOT_IFACES 的通配（{}）已展开为 {names}", v.as_deref().unwrap_or(OLD_IFACES)));
        }
        put(text, log, "EBPF_SHARED_INTERFACE", names, from("HOTSPOT_IFACES", &v, OLD_IFACES));
    }

    if let Some(v) = take(text, log, "EBPF_DIRECT_CN", &["EBPF_LOCAL_BYPASS_CN", "EBPF_SHARED_BYPASS_CN"]) {
        let cn = match word(&v).as_deref() {
            Some("1") | Some("2") => "1",
            _ => "0",
        };
        put(text, log, "EBPF_LOCAL_BYPASS_CN", cn.into(), from("EBPF_DIRECT_CN", &v, "0"));
        put(text, log, "EBPF_SHARED_BYPASS_CN", cn.into(), from("EBPF_DIRECT_CN", &v, "0"));
    }

    if let Some(v) = take(text, log, "EBPF_TC_PRIO", &["EBPF_TC_PRIORITY"]) {
        let prio = v.clone().unwrap_or_else(|| "1".into());
        put(text, log, "EBPF_TC_PRIORITY", prio, from("EBPF_TC_PRIO", &v, "1"));
    }

    // R3-4 Wi-Fi auto direct -> NetProxy wifi policy (docs/settings-schema-6.md §2.2): the list is
    // the blacklist as it is; the old behaviour was "a list means on", so a non-empty list turns
    // the policy on (WIFI_POLICY_MODE keeps its blacklist default from the missing-key pass)
    if let Some(v) = take(text, log, "WIFI_DIRECT_SSIDS", &["WIFI_BLACKLIST", "WIFI_POLICY_ENABLED"]) {
        let list = v.clone().unwrap_or_default();
        let on = if list.trim().is_empty() { "0" } else { "1" };
        put(text, log, "WIFI_POLICY_ENABLED", on.into(), from("WIFI_DIRECT_SSIDS", &v, "\"\""));
        put(text, log, "WIFI_BLACKLIST", list, from("WIFI_DIRECT_SSIDS", &v, "\"\""));
    }
    set
}

/// `@retired KEY | 原因` -> (KEY, 原因)
fn retired_line(line: &str) -> Option<(&str, &str)> {
    let r = line.strip_prefix("@retired ")?;
    let (k, why) = r.split_once(" | ").unwrap_or((r, ""));
    Some((k.trim(), why.trim()))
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
    let mut renamed: Vec<(String, String)> = Vec::new();
    while s <= n {
        match s {
            2 => step_2(&mut t, &mut log),
            3 => step_3(&mut t, &mut log),
            5 => step_5(&mut t, &mut log),
            6 => renamed = step_6(&mut t, &mut log),
            _ => {}
        }
        s += 1;
    }
    // retired keys (docs/settings-schema-6.md §1): the line and its value stay, one INFO line each
    if c < 6 && n >= 6 {
        for (k, why) in def.lines().filter_map(retired_line) {
            if has_key(&t, k) {
                log.push(format!("INFO: {k} 已不再使用（{why}）"));
            }
        }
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
                // a renamed key (step_6) takes the old key's value, quoted like the definition's
                match renamed.iter().find(|(r, _)| r == k) {
                    Some((_, val)) => {
                        let val = if v.starts_with('"') { format!("\"{val}\"") } else { val.clone() };
                        add.push_str(&format!("\n{c_buf}{k}={val}\n"));
                    }
                    None => {
                        add.push_str(&format!("\n{c_buf}{k}={v}\n"));
                        log.push(format!("{k} added"));
                    }
                }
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

    /// gen's core `ipv6` (and the options API's IPV6_EFFECTIVE / IPV6_BY_EBPF): an enabled eBPF
    /// path with IPv6 turns it on whatever override/options IPV6 says.
    #[test]
    fn core_ipv6_follows_the_ebpf_paths() {
        let c = |opt: &str, ini: &str| core_ipv6(opt, &Ini::parse(ini));
        // fresh settings: local on, local IPv6 on -> forced
        assert_eq!(c("0", "EBPF_LOCAL_ENABLED=1\nEBPF_LOCAL_IPV6=1\n"), (true, true));
        assert_eq!(c("0", "EBPF_LOCAL_IPV6=0\nEBPF_SHARED_ENABLED=0\n"), (false, false));
        assert_eq!(c("1", "EBPF_LOCAL_IPV6=0\nEBPF_SHARED_ENABLED=0\n"), (true, false));
        assert_eq!(c("0", "EBPF_LOCAL_ENABLED=0\nEBPF_SHARED_ENABLED=1\nEBPF_SHARED_IPV6=1\n"), (true, true));
        assert_eq!(c("0", "EBPF_LOCAL_ENABLED=0\nEBPF_SHARED_ENABLED=0\n"), (false, false));
    }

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
            ("wifipolicy.rs", include_str!("wifipolicy.rs")),
            ("mode.rs", include_str!("mode.rs")),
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
        assert!(d.schema >= 6);
        assert_eq!(d.virtual_value("DATAPLANE"), Some("ebpf"));
        let edit: Vec<&str> = d.keys.iter().filter(|k| k.edit).map(|k| k.name.as_str()).collect();
        for k in
            ["AUTO_START", "EBPF_SHARED_INTERFACE", "SUB_UA", "SUB_AUTO_UPDATE", "EBPF_LOCAL_IPV6", "EBPF_SHARED_IPV6"]
        {
            assert!(edit.contains(&k), "{k} editable");
        }
        assert!(!edit.contains(&"WEB_PORT"));
        assert!(d.key("WEB_PORT").unwrap().ro);
        // shared.interface: android.json's wlan2 (the migration still expands the old wildcards)
        assert_eq!(d.key("EBPF_SHARED_INTERFACE").unwrap().default, "wlan2");
        assert_eq!(d.key("EBPF_SHARED_INTERFACE").unwrap().kind, Kind::IfNames);
        // IPv6 (was IPV6_TPROXY) no longer restarts the core: it does not hang on the core's [::]
        // listener any more; a changed listener is closed and built again by the core
        // (docs/settings-schema-6.md §1 flags)
        for k in ["EBPF_LOCAL_IPV6", "EBPF_SHARED_IPV6"] {
            let key = d.key(k).unwrap();
            assert!(key.edit && key.regen && !key.restart && !key.dp, "{k}");
        }
        // EBPF_LOCAL_DATA_PLANE (was EBPF_LOCAL_PLANE): regen only; the core's listener factory
        // refuses a data plane the kernel lacks (sing-box NewInbound) instead of the old restart +
        // ebpfprobe preflight (deleted in b3)
        let lp = d.key("EBPF_LOCAL_DATA_PLANE").unwrap();
        assert!(lp.edit && lp.regen && !lp.restart);
        // schema 6: no key re-applies helper rules any more (BLOCK_IPV6, the last dp key, retired)
        assert!(!d.keys.iter().any(|k| k.dp), "a dp key is left");
        // DNS (was DNS_HIJACK, helper rules only) is now the listener's dns_mode: regen
        for k in ["EBPF_LOCAL_DNS_MODE", "EBPF_SHARED_DNS_MODE"] {
            let key = d.key(k).unwrap();
            assert!(key.edit && key.regen && !key.dp, "{k}");
        }
        // the keys the core's eBPF configuration is made from: changing one must generate and
        // apply the profile, else the core keeps its old data plane settings
        for k in ["EBPF_SHARED_ENABLED", "EBPF_SHARED_INTERFACE", "EBPF_LOCAL_BYPASS_CN", "EBPF_SHARED_BYPASS_CN"] {
            let key = d.key(k).unwrap();
            assert!(key.edit && key.regen && !key.dp, "{k}: edit,regen");
        }
        for k in ["APP_MODE", "BYPASS_PACKAGES", "PROXY_PACKAGES", "DNS_UPSTREAMS", "IPV6_FAKE", "FAKE6_PREFER"] {
            // schema 6: no helper rules any more, so no dp (docs/settings-schema-6.md §1 flags)
            let key = d.key(k).unwrap();
            assert!(key.edit && !key.dp && key.regen, "{k}: edit,regen");
        }
        // the renamed keys are gone from the definition (EBPF_BYPASS_CN: the draft's single key,
        // split per path)
        for k in [
            "EBPF_LOCAL_PLANE",
            "DNS_HIJACK",
            "PROXY_HOTSPOT",
            "HOTSPOT_IFACES",
            "IPV6_TPROXY",
            "EBPF_DIRECT_CN",
            "EBPF_TC_PRIO",
            "EBPF_BYPASS_CN",
        ] {
            assert!(d.key(k).is_none(), "{k} renamed in schema 6");
        }
    }

    /// One key per sing-box ebpf inbound field (option/ebpf.go EBPFInboundOptions /
    /// EBPFLocalOptions / EBPFSharedOptions), with NetProxy's new-install values
    /// (src/defaults/inbound/android.json) and, for a field it leaves out, the default sing-box
    /// applies (protocol/ebpf/config.go, inbound.go NewInbound); the uid / package fields have
    /// none (concordd derives them from APP_MODE, the package lists and ROOT_POLICY).
    #[test]
    fn sing_box_fields_have_keys_with_their_defaults() {
        let d = Def::get();
        let want: [(&str, &str, &str); 37] = [
            ("network", "EBPF_NETWORK", "tcp udp"),     // android.json ["tcp", "udp"]
            ("udp_timeout", "EBPF_UDP_TIMEOUT", "300"), // android.json 5m
            ("udp_fragment", "EBPF_UDP_FRAGMENT", "0"),
            ("tc_priority", "EBPF_TC_PRIORITY", "1"), // android.json 1
            ("fakeip_icmp", "EBPF_FAKEIP_ICMP", "off"),
            ("local.enabled", "EBPF_LOCAL_ENABLED", "1"), // android.json true
            ("local.data_plane", "EBPF_LOCAL_DATA_PLANE", "socket_assign"), // android.json
            ("local.dns_mode", "EBPF_LOCAL_DNS_MODE", "respect_policy"), // android.json
            ("local.cgroup_path", "EBPF_LOCAL_CGROUP_PATH", ""),
            ("local.netns_filter", "EBPF_LOCAL_NETNS_FILTER", "0"),
            ("local.bypass_mark", "EBPF_LOCAL_BYPASS_MARK", ""),
            ("local.ipv6", "EBPF_LOCAL_IPV6", "1"), // android.json true
            ("local.bypass_private_address", "EBPF_LOCAL_BYPASS_PRIVATE_ADDRESS", "1"),
            ("local.bypass_rule_set: [kite-cn]", "EBPF_LOCAL_BYPASS_CN", "1"), // android.json geoip/cn
            ("local.bypass_rule_set", "EBPF_LOCAL_BYPASS_RULE_SET", ""),
            ("local.bypass_exclude", "EBPF_LOCAL_BYPASS_EXCLUDE", ""),
            ("local.bypass_port", "EBPF_LOCAL_BYPASS_PORT", ""),
            ("local.bypass_port_range", "EBPF_LOCAL_BYPASS_PORT_RANGE", ""),
            ("local.include_android_user", "EBPF_LOCAL_INCLUDE_ANDROID_USER", ""),
            ("shared.enabled", "EBPF_SHARED_ENABLED", "0"), // android.json false
            ("shared.allow_default_upstream_interface", "EBPF_SHARED_ALLOW_DEFAULT_UPSTREAM_INTERFACE", "0"),
            ("shared.data_plane", "EBPF_SHARED_DATA_PLANE", "socket_assign"), // android.json
            ("shared.dns_mode", "EBPF_SHARED_DNS_MODE", "hijack"),            // android.json
            ("shared.interface", "EBPF_SHARED_INTERFACE", "wlan2"),           // android.json
            ("shared.ipv6", "EBPF_SHARED_IPV6", "1"),
            ("shared.bypass_private_address", "EBPF_SHARED_BYPASS_PRIVATE_ADDRESS", "1"),
            ("shared.bypass_rule_set: [kite-cn]", "EBPF_SHARED_BYPASS_CN", "1"), // android.json geoip/cn
            ("shared.bypass_rule_set", "EBPF_SHARED_BYPASS_RULE_SET", ""),
            ("shared.bypass_exclude", "EBPF_SHARED_BYPASS_EXCLUDE", ""),
            ("shared.include_source_cidr", "EBPF_SHARED_INCLUDE_SOURCE_CIDR", ""),
            ("shared.exclude_source_cidr", "EBPF_SHARED_EXCLUDE_SOURCE_CIDR", ""),
            ("shared.include_mac_address", "EBPF_SHARED_INCLUDE_MAC_ADDRESS", ""),
            ("shared.exclude_mac_address", "EBPF_SHARED_EXCLUDE_MAC_ADDRESS", ""),
            ("shared.bypass_port", "EBPF_SHARED_BYPASS_PORT", ""),
            ("shared.bypass_port_range", "EBPF_SHARED_BYPASS_PORT_RANGE", ""),
            ("routing-mark (no bypass_mark)", "ROUTING_MARK", "0x2000000"),
            ("udp_timeout lower bound", "EBPF_UDP_TIMEOUT", "300"),
        ];
        for (field, key, default) in want {
            let k = d.key(key).unwrap_or_else(|| panic!("{field}: no {key}"));
            assert_eq!(k.default, default, "{field} ({key})");
        }
        assert_eq!(
            d.key("EBPF_LOCAL_DATA_PLANE").unwrap().kind,
            Kind::Enum(vec!["socket_assign".into(), "cgroup".into()])
        );
        for k in ["EBPF_LOCAL_DNS_MODE", "EBPF_SHARED_DNS_MODE"] {
            assert_eq!(
                d.key(k).unwrap().kind,
                Kind::Enum(vec!["hijack".into(), "respect_policy".into(), "off".into()]),
                "{k}"
            );
        }
        assert_eq!(d.key("EBPF_LOCAL_INCLUDE_ANDROID_USER").unwrap().kind, Kind::Ints);
        assert_eq!(
            d.key("EBPF_SHARED_DATA_PLANE").unwrap().kind,
            Kind::Enum(vec!["socket_assign".into(), "packet_rewrite".into()])
        );
        assert_eq!(d.key("EBPF_FAKEIP_ICMP").unwrap().kind, Kind::Enum(vec!["off".into(), "reply".into()]));
        assert_eq!(
            d.key("EBPF_TC_PRIORITY").unwrap().kind,
            Kind::Int { min: 1, max: 65535, unit: String::new(), zero: false }
        );
        // udp_timeout below 5s is refused (eBPF UDP timeout must be at least 5s)
        assert!(matches!(d.key("EBPF_UDP_TIMEOUT").unwrap().kind, Kind::Int { min: 5, zero: true, .. }));
        for k in [
            "EBPF_LOCAL_INCLUDE_UID",
            "EBPF_LOCAL_EXCLUDE_UID",
            "EBPF_LOCAL_INCLUDE_PACKAGE",
            "EBPF_LOCAL_EXCLUDE_PACKAGE",
        ] {
            assert!(d.key(k).is_none(), "{k}: derived from APP_MODE / package lists");
        }
        // local.dns_mode / shared.dns_mode replace DNS_HIJACK (decided 2026-12-30)
        assert!(d.key("DNS_HIJACK").is_none());
    }

    #[test]
    fn inbound_value_validation() {
        let d = Def::get();
        let v = |k: &str, x: &str| d.validate(d.key(k).unwrap(), x);
        // shared.interface: exact names, never lo (normalizeSharedOptions), no wildcard
        assert!(v("EBPF_SHARED_INTERFACE", "ap0 rndis0 bt-pan").is_ok());
        assert_eq!(
            v("EBPF_SHARED_INTERFACE", "ap+ rndis0").unwrap_err(),
            "EBPF_SHARED_INTERFACE 只能填网卡的完整名字（不能用通配）"
        );
        assert_eq!(v("EBPF_SHARED_INTERFACE", "ap0 lo").unwrap_err(), "EBPF_SHARED_INTERFACE 不能含 lo");
        assert!(v("EBPF_SHARED_INTERFACE", "a234567890123456").is_err()); // longer than IFNAMSIZ-1
                                                                          // network
        for ok in ["", "tcp", "udp", "tcp udp"] {
            assert!(v("EBPF_NETWORK", ok).is_ok(), "{ok}");
        }
        assert!(v("EBPF_NETWORK", "icmp").is_err());
        // bypass_mark: mask non-zero, mark inside the mask (normalizeBypassMarks)
        assert!(v("EBPF_LOCAL_BYPASS_MARK", "0x2000000/0x2000000 256/0xff00").is_ok());
        assert!(v("EBPF_LOCAL_BYPASS_MARK", "0x1/0").is_err());
        assert!(v("EBPF_LOCAL_BYPASS_MARK", "0x3/0x1").is_err());
        assert!(v("EBPF_LOCAL_BYPASS_MARK", "0x1").is_err());
        // prefixes (netip.ParsePrefix needs the length)
        assert!(v("EBPF_LOCAL_BYPASS_EXCLUDE", "10.1.0.0/16 fd00::/8").is_ok());
        for bad in ["10.1.0.0", "10.1.0.0/33", "fd00::/129", "x/8", "1.2.3.4/"] {
            assert!(v("EBPF_SHARED_INCLUDE_SOURCE_CIDR", bad).is_err(), "{bad}");
        }
        // ports and ranges (parsePortRanges: 0 refused, start <= end)
        assert!(v("EBPF_LOCAL_BYPASS_PORT", "53 443 65535").is_ok());
        for bad in ["0", "65536", "x"] {
            assert!(v("EBPF_SHARED_BYPASS_PORT", bad).is_err(), "{bad}");
        }
        assert!(v("EBPF_LOCAL_BYPASS_PORT_RANGE", "1000:2000 5:5").is_ok());
        for bad in ["2000:1000", "0:10", ":10", "10:", "10"] {
            assert!(v("EBPF_SHARED_BYPASS_PORT_RANGE", bad).is_err(), "{bad}");
        }
        // MAC addresses (net.ParseMAC, 48 bits only)
        assert!(v("EBPF_SHARED_INCLUDE_MAC_ADDRESS", "aa:bb:cc:dd:ee:ff AA-BB-CC-DD-EE-01 aabb.ccdd.eeff").is_ok());
        for bad in ["aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:ff:00:11", "zz:bb:cc:dd:ee:ff"] {
            assert!(v("EBPF_SHARED_EXCLUDE_MAC_ADDRESS", bad).is_err(), "{bad}");
        }
        // NetProxy inbound/ebpf.go:18-20 words a non-zero udp_timeout below 5 s
        assert_eq!(v("EBPF_UDP_TIMEOUT", "4").unwrap_err(), "UDP 会话超时不能小于 5 秒");
        assert!(v("EBPF_UDP_TIMEOUT", "300").is_ok());
    }

    #[test]
    fn retired_keys_logged_kept_and_ignored() {
        // docs/settings-schema-6.md §1: @retired keys are not in the definition; migration keeps the
        // user's line and value and logs one INFO line each
        let d = Def::get();
        for k in [
            "SUB_TLS_VERIFY",
            "HEALTH_TUNE",
            "HEALTH_MIN_INTERVAL",
            "KEEPALIVE_TUNE",
            "SKIP_BAD_NODES",
            "UPDATE_VIA_CORE",
            "BLOCK_IPV6",
            "FAIL_MODE",
            "WATCHDOG",
            "WATCHDOG_MAX",
            "TPROXY_PORT",
            "TPROXY_MARK",
            "ROUTE_TABLE",
            "RULE_PREF",
            "EBPF_STEER_MARK",
            "EBPF_ROUTE_TABLE",
            "EBPF_RULE_PREF",
            "GEO_AUTO_UPDATE",
            "GEO_UPDATE_HOURS",
        ] {
            assert!(d.key(k).is_none(), "{k} still defined");
            assert!(d.retired.iter().any(|(r, why)| r == k && !why.is_empty()), "{k} not @retired");
        }
        let (t, log) = migrate_text(DEF, "SETTINGS_SCHEMA=5\nKEEPALIVE_TUNE=0\nHEALTH_TUNE=1\n");
        assert!(t.contains("\nKEEPALIVE_TUNE=0\n") && t.contains("\nHEALTH_TUNE=1\n"), "{t}");
        assert!(log.iter().any(|l| l.starts_with("INFO: KEEPALIVE_TUNE 已不再使用（已删除")), "{log:?}");
        assert!(log.iter().any(|l| l.starts_with("INFO: HEALTH_TUNE 已不再使用")), "{log:?}");
        assert!(!log.iter().any(|l| l.contains("SKIP_BAD_NODES")), "absent key: no INFO {log:?}");
        // already schema 6: nothing logged again
        let (_, log) = migrate_text(DEF, &t);
        assert!(!log.iter().any(|l| l.contains("已不再使用")), "{log:?}");
    }

    #[test]
    fn validation_messages() {
        let d = Def::get();
        let v = |k: &str, x: &str| d.validate(d.key(k).unwrap(), x);
        assert_eq!(v("AUTO_START", "2").unwrap_err(), "AUTO_START 只能是 0 或 1");
        // (int with a unit: was GEO_UPDATE_HOURS, retired with geo.rs)
        assert_eq!(v("EBPF_UDP_TIMEOUT", "x").unwrap_err(), "EBPF_UDP_TIMEOUT 只能是数字");
        assert_eq!(v("APP_MODE", "all").unwrap_err(), "APP_MODE 只能是 bypass 或 proxy");
        assert_eq!(v("DNS_UPSTREAMS", "dns.google").unwrap_err(), "DNS_UPSTREAMS 只能填 IPv4 地址");
        // P1: empty clears the extra exemptions (NetProxy: no floor on dns.servers,
        // config_validation.go:125-137; sing-box box.go:559-566 local fallback); each entry a
        // dotted quad as the panel's ipv4list (tools.tsx)
        for ok in ["", "223.5.5.5", "223.5.5.5 119.29.29.29  1.12.12.12", "0.0.0.0 255.255.255.255"] {
            assert!(v("DNS_UPSTREAMS", ok).is_ok(), "{ok:?}");
        }
        for bad in
            ["1.2.3", "256.1.1.1", "1.2.3.4.5", "01.2.3.4", "1..2.3", "...", "1.2.3.4,5.6.7.8", "1.2.3.4\t5.6.7.8"]
        {
            assert_eq!(v("DNS_UPSTREAMS", bad).unwrap_err(), "DNS_UPSTREAMS 只能填 IPv4 地址", "{bad:?}");
        }
        assert_eq!(v("SUB_UA", "").unwrap_err(), "UA 不能为空");
        assert_eq!(v("SUB_UA", "a$b").unwrap_err(), "SUB_UA 含不允许的字符");
        assert!(v("EBPF_SHARED_INTERFACE", "ap0 rndis0 bt-pan").is_ok());
        assert!(v("BYPASS_PACKAGES", "com.a com/b").is_err());
        // per-user entries (NetProxy's 用户ID:包名) next to bare package names
        assert!(v("BYPASS_PACKAGES", "com.a 0:com.b 10:com.b").is_ok());
        assert!(v("PROXY_PACKAGES", "").is_ok());
        assert_eq!(v("PROXY_PACKAGES", "x:com.a").unwrap_err(), "PROXY_PACKAGES 每项要是 包名 或 用户ID:包名");
        assert!(v("PROXY_PACKAGES", ":com.a").is_err() && v("PROXY_PACKAGES", "10:").is_err());
        // inclusive upper bound (was GEO_UPDATE_HOURS 168)
        assert!(v("REV_KEEP", "100").is_ok());
        assert_eq!(v("REV_KEEP", "101").unwrap_err(), "REV_KEEP 要在 1 到 100 之间");
        assert!(v("EBPF_UDP_TIMEOUT", "999999").is_ok());
    }

    /// The whole value is checked against the declared range: EBPF_UDP_TIMEOUT takes NetProxy's
    /// udp_timeout range, at least 5 s (sing-box beta.6-reF1nd.1 / NetProxy
    /// src/netproxyd/internal/inbound/ebpf.go:18-20) and at most the schema's unsigned 32-bit
    /// number of seconds (option/inbound.go:157-171 `UnsignedNode(32)`), which Go's
    /// `time.Second * time.Duration(n)` holds without overflow.
    #[test]
    fn int_range_checks_the_whole_value() {
        let d = Def::get();
        let v = |k: &str, x: &str| d.validate(d.key(k).unwrap(), x);
        let range = "EBPF_UDP_TIMEOUT 要在 5 到 4294967295 秒之间";
        assert!(v("EBPF_UDP_TIMEOUT", "1000000").is_ok(), "7 digits");
        assert!(v("EBPF_UDP_TIMEOUT", "4294967295").is_ok(), "the maximum itself");
        assert_eq!(v("EBPF_UDP_TIMEOUT", "4294967296").unwrap_err(), range);
        assert_eq!(v("EBPF_UDP_TIMEOUT", "99999999999999999999999").unwrap_err(), range, "past u64");
        // a non-zero value below 5 s takes NetProxy's text (inbound/ebpf.go:18-20)
        assert_eq!(v("EBPF_UDP_TIMEOUT", "4").unwrap_err(), "UDP 会话超时不能小于 5 秒");
        assert!(v("EBPF_TC_PRIORITY", "65535").is_ok() && v("EBPF_TC_PRIORITY", "65536").is_err());
    }

    /// EBPF_UDP_TIMEOUT=0 is taken like NetProxy takes udp_timeout 0: its validateEBPF only checks
    /// a non-zero value against 5 s (NetProxy src/netproxyd/internal/inbound/ebpf.go:18) and
    /// sing-box beta.6-reF1nd.1 then uses C.UDPTimeout, 5m (protocol/ebpf/inbound.go:410-413,
    /// constant/timeout.go:12). 1 to 4 stay refused; other int keys keep 0 under their minimum.
    #[test]
    fn udp_timeout_zero_is_the_default() {
        let d = Def::get();
        let v = |k: &str, x: &str| d.validate(d.key(k).unwrap(), x);
        let range = "EBPF_UDP_TIMEOUT 要在 5 到 4294967295 秒之间";
        assert!(v("EBPF_UDP_TIMEOUT", "0").is_ok());
        // 1 to 4: NetProxy's text (inbound/ebpf.go:18-20); past the 32-bit bound: the kite range
        assert_eq!(v("EBPF_UDP_TIMEOUT", "1").unwrap_err(), "UDP 会话超时不能小于 5 秒");
        assert_eq!(v("EBPF_UDP_TIMEOUT", "4").unwrap_err(), "UDP 会话超时不能小于 5 秒");
        assert_eq!(v("EBPF_UDP_TIMEOUT", "4294967296").unwrap_err(), range);
        assert!(v("EBPF_UDP_TIMEOUT", "5").is_ok());
        assert_eq!(v("EBPF_TC_PRIORITY", "0").unwrap_err(), "EBPF_TC_PRIORITY 要在 1 到 65535 之间");
        assert!(v("EBPF_UDP_TIMEOUT", "00").is_ok(), "00 is the number 0");
    }

    #[test]
    fn fake6_setting() {
        let d = Def::get();
        let p = d.key("FAKE6_PREFER").unwrap();
        assert!(p.edit && p.regen && !p.dp && p.default == "ipv4");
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
    fn bypass_cn_setting_is_a_switch() {
        // was EBPF_DIRECT_CN 0 / 1 strict / 2 loose (strict mode is gone: sing-box has no such
        // gate); now one switch per path that adds the kite-cn rule set to that path's
        // bypass_rule_set, on for a new install (android.json bypass_rule_set: [geoip/cn])
        let d = Def::get();
        for name in ["EBPF_LOCAL_BYPASS_CN", "EBPF_SHARED_BYPASS_CN"] {
            let k = d.key(name).unwrap();
            assert!(k.edit && k.regen && k.default == "1", "{name}");
            assert_eq!(k.kind, Kind::Bool);
            for ok in ["0", "1"] {
                assert!(d.validate(k, ok).is_ok(), "{ok}");
            }
            assert_eq!(d.validate(k, "2").unwrap_err(), format!("{name} 只能是 0 或 1"));
        }
        assert!(d.schema >= 6);
    }

    #[test]
    fn schema_5_keeps_the_direct_cn_value() {
        let def = DEF;
        let m = |t: &str| migrate_text(def, t);
        // 0 / 1 (the old bool) and 2 stay as the user set them through 4 -> 5; 5 -> 6 then
        // turns 1 and 2 into EBPF_LOCAL_BYPASS_CN=1 / EBPF_SHARED_BYPASS_CN=1, 0 into 0
        for (v, cn) in [("0", "0"), ("1", "1"), ("\"1\"", "1"), ("2", "1")] {
            let (t, log) = m(&format!("SETTINGS_SCHEMA=4\nEBPF_DIRECT_CN={v}\n"));
            assert!(t.lines().any(|l| l == format!("EBPF_LOCAL_BYPASS_CN={cn}")), "{v}: {t}");
            assert!(t.lines().any(|l| l == format!("EBPF_SHARED_BYPASS_CN={cn}")), "{v}: {t}");
            assert!(vals(&t, "EBPF_DIRECT_CN").is_empty(), "{t}");
            assert!(log.iter().any(|l| l == "schema 4 -> 6"), "{log:?}");
            assert_eq!(log.iter().any(|l| l.contains("kept (1 = strict")), v.contains('1'), "{v}: {log:?}");
        }
        // a value the old generator read as off becomes 0
        let (t, log) = m("SETTINGS_SCHEMA=4\nEBPF_DIRECT_CN=\"true\"\n");
        assert!(t.lines().any(|l| l == "EBPF_LOCAL_BYPASS_CN=0"), "{t}");
        assert!(t.lines().any(|l| l == "EBPF_SHARED_BYPASS_CN=0"), "{t}");
        assert!(log.iter().any(|l| l.starts_with("EBPF_DIRECT_CN \"true\" -> 0")), "{log:?}");
        // a schema 3 file without the key gets the old default (off), not the new-install 1
        let (t, log) = m("SETTINGS_SCHEMA=3\n");
        assert!(t.lines().any(|l| l == "EBPF_LOCAL_BYPASS_CN=0"), "{t}");
        assert!(t.lines().any(|l| l == "EBPF_SHARED_BYPASS_CN=0"), "{t}");
        assert!(!log.iter().any(|l| l.contains("kept") || l.contains("-> 0")), "{log:?}");
        // already at schema 6: no step runs again
        let (t2, log2) = m(&t);
        assert_eq!(t2, t);
        assert!(log2.is_empty(), "{log2:?}");
    }

    /// a schema 5 settings.ini migrated: the file and the log
    fn m6(body: &str) -> (String, Vec<String>) {
        migrate_text(DEF, &format!("SETTINGS_SCHEMA=5\n{body}"))
    }

    /// the raw right-hand sides of every `KEY=` line
    fn vals(t: &str, k: &str) -> Vec<String> {
        let pre = format!("{k}=");
        t.lines().filter_map(|l| l.strip_prefix(&pre)).map(str::to_string).collect()
    }

    #[test]
    fn schema_6_local_plane_becomes_data_plane() {
        for (old, new) in [
            ("EBPF_LOCAL_PLANE=\"tc\"\n", "\"socket_assign\""),
            ("EBPF_LOCAL_PLANE=tc\n", "\"socket_assign\""),
            ("EBPF_LOCAL_PLANE=\"cgroup\"\n", "\"cgroup\""),
            // the old reader took anything but cgroup as tc
            ("EBPF_LOCAL_PLANE=\"xdp\"\n", "\"socket_assign\""),
            // unset: the old default tc
            ("", "\"socket_assign\""),
        ] {
            let (t, log) = m6(old);
            assert_eq!(vals(&t, "EBPF_LOCAL_DATA_PLANE"), [new], "{old:?}: {t}");
            assert!(vals(&t, "EBPF_LOCAL_PLANE").is_empty(), "{t}");
            assert!(log.iter().any(|l| l.starts_with("EBPF_LOCAL_DATA_PLANE=")), "{log:?}");
            assert!(!log.iter().any(|l| l == "EBPF_LOCAL_DATA_PLANE added"), "{log:?}");
        }
        // a fresh settings.ini has android.json's socket_assign
        let fresh = default_ini(DEF);
        assert_eq!(vals(&fresh, "EBPF_LOCAL_DATA_PLANE"), ["\"socket_assign\""]);
    }

    #[test]
    fn schema_6_ipv6_goes_to_both_paths() {
        for (old, new) in [("IPV6_TPROXY=1\n", "1"), ("IPV6_TPROXY=\"1\"\n", "1"), ("IPV6_TPROXY=0\n", "0"), ("", "0")]
        {
            let (t, _) = m6(old);
            assert_eq!(vals(&t, "EBPF_LOCAL_IPV6"), [new], "{old:?}");
            assert_eq!(vals(&t, "EBPF_SHARED_IPV6"), [new], "{old:?}");
            assert!(vals(&t, "IPV6_TPROXY").is_empty());
        }
        let fresh = default_ini(DEF);
        assert_eq!(vals(&fresh, "EBPF_LOCAL_IPV6"), ["1"]);
        assert_eq!(vals(&fresh, "EBPF_SHARED_IPV6"), ["1"]);
    }

    #[test]
    fn schema_6_hotspot_becomes_shared() {
        for (old, new) in
            [("PROXY_HOTSPOT=1\n", "1"), ("PROXY_HOTSPOT=0\n", "0"), ("PROXY_HOTSPOT=\"0\"\n", "0"), ("", "1")]
        {
            let (t, _) = m6(old);
            assert_eq!(vals(&t, "EBPF_SHARED_ENABLED"), [new], "{old:?}");
            assert!(vals(&t, "PROXY_HOTSPOT").is_empty());
        }
        // a fresh settings.ini: shared off (sing-box EffectiveEnablement)
        assert_eq!(vals(&default_ini(DEF), "EBPF_SHARED_ENABLED"), ["0"]);
    }

    #[test]
    fn schema_6_hotspot_wildcards_are_expanded() {
        let all = "wlan1 wlan2 swlan0 ap0 rndis0 ncm0 bt-pan";
        // the old default
        let (t, log) = m6("HOTSPOT_IFACES=\"ap+ swlan+ rndis+ ncm+ bt-pan\"\n");
        assert_eq!(vals(&t, "EBPF_SHARED_INTERFACE"), [format!("\"{all}\"")], "{t}");
        assert!(log.iter().any(|l| l.starts_with("INFO: HOTSPOT_IFACES") && l.contains(all)), "{log:?}");
        assert!(vals(&t, "HOTSPOT_IFACES").is_empty());
        // unset: the old default, expanded
        let (t, log) = m6("");
        assert_eq!(vals(&t, "EBPF_SHARED_INTERFACE"), [format!("\"{all}\"")]);
        assert!(log.iter().any(|l| l.starts_with("INFO:")), "{log:?}");
        // exact names stay as they are, in their order, and no INFO line
        let (t, log) = m6("HOTSPOT_IFACES=\"rndis0 ap1\"\n");
        assert_eq!(vals(&t, "EBPF_SHARED_INTERFACE"), ["\"rndis0 ap1\""]);
        assert!(!log.iter().any(|l| l.starts_with("INFO:")), "{log:?}");
        // a user's own wildcard: exact names kept, wildcards stand for the fixed list once
        assert_eq!(
            expand_shared_ifaces("wlan9 ap+ rndis+ ap0"),
            ("wlan9 ap0 wlan1 wlan2 swlan0 rndis0 ncm0 bt-pan".into(), true)
        );
        // docs/settings-schema-6.md §5 v5-hotspot-mixed
        assert_eq!(expand_shared_ifaces("rndis0 ap+"), ("rndis0 wlan1 wlan2 swlan0 ap0 ncm0 bt-pan".into(), true));
        assert_eq!(expand_shared_ifaces(""), (String::new(), false));
        assert_eq!(expand_shared_ifaces("ap0 ap0"), ("ap0".into(), false));
        // what migration writes is a valid EBPF_SHARED_INTERFACE
        let d = Def::get();
        assert!(d.validate(d.key("EBPF_SHARED_INTERFACE").unwrap(), all).is_ok());
    }

    #[test]
    fn schema_6_direct_cn_becomes_bypass_cn() {
        for (old, new) in [
            ("EBPF_DIRECT_CN=0\n", "0"),
            ("EBPF_DIRECT_CN=1\n", "1"),
            ("EBPF_DIRECT_CN=2\n", "1"),
            ("EBPF_DIRECT_CN=\"2\"\n", "1"),
            ("EBPF_DIRECT_CN=7\n", "0"),
            ("", "0"),
        ] {
            let (t, _) = m6(old);
            assert_eq!(vals(&t, "EBPF_LOCAL_BYPASS_CN"), [new], "{old:?}");
            assert_eq!(vals(&t, "EBPF_SHARED_BYPASS_CN"), [new], "{old:?}");
            assert!(vals(&t, "EBPF_DIRECT_CN").is_empty());
            assert!(vals(&t, "EBPF_BYPASS_CN").is_empty());
        }
    }

    #[test]
    fn schema_6_tc_prio_is_renamed_as_it_is() {
        for (old, new) in
            [("EBPF_TC_PRIO=1\n", "1"), ("EBPF_TC_PRIO=7\n", "7"), ("EBPF_TC_PRIO=\"9\"\n", "9"), ("", "1")]
        {
            let (t, _) = m6(old);
            assert_eq!(vals(&t, "EBPF_TC_PRIORITY"), [new], "{old:?}");
            assert!(vals(&t, "EBPF_TC_PRIO").is_empty());
        }
    }

    #[test]
    fn schema_6_keeps_what_it_does_not_rename() {
        let body = "ROUTING_MARK=0x4000000\nDNS_UPSTREAMS=\"1.1.1.1 8.8.8.8\"\nIPV6_FAKE=1\nFAKE6_PREFER=\"ipv6\"\nFAKE6=\"fd12::1\"\nAPP_MODE=\"proxy\"\n";
        let (t, log) = m6(body);
        for l in body.lines() {
            assert!(t.lines().any(|x| x == l), "{l} kept: {t}");
        }
        // ROUTING_MARK is not copied into EBPF_LOCAL_BYPASS_MARK (no bypass_mark, as NetProxy)
        assert_eq!(vals(&t, "EBPF_LOCAL_BYPASS_MARK"), ["\"\""]);
        assert!(!log.iter().any(|l| l.contains("ROUTING_MARK") || l.contains("DNS_UPSTREAMS") || l.contains("FAKE6")));
        // DNS_HIJACK is renamed now (schema_6_dns_hijack_becomes_dns_mode); unset: the old 0
        assert_eq!(vals(&t, "EBPF_LOCAL_DNS_MODE"), ["\"off\""]);
        assert_eq!(vals(&t, "EBPF_SHARED_DNS_MODE"), ["\"off\""]);
    }

    #[test]
    fn schema_6_new_fields_get_sing_box_defaults() {
        let (t, log) = m6("");
        for (k, v) in [
            ("EBPF_NETWORK", "\"tcp udp\""),
            ("EBPF_UDP_TIMEOUT", "300"),
            ("EBPF_UDP_FRAGMENT", "0"),
            ("EBPF_FAKEIP_ICMP", "\"off\""),
            ("EBPF_LOCAL_ENABLED", "1"),
            ("EBPF_LOCAL_BYPASS_PRIVATE_ADDRESS", "1"),
            ("EBPF_SHARED_DATA_PLANE", "\"socket_assign\""),
            ("EBPF_LOCAL_INCLUDE_ANDROID_USER", "\"\""),
            ("EBPF_SHARED_BYPASS_PRIVATE_ADDRESS", "1"),
            ("EBPF_SHARED_INCLUDE_MAC_ADDRESS", "\"\""),
        ] {
            assert_eq!(vals(&t, k), [v], "{k}");
            assert!(log.iter().any(|l| l == &format!("{k} added")), "{k}: {log:?}");
        }
        // the new keys come with the definition's comments
        assert!(t.contains("# [shared.allow_default_upstream_interface]"), "{t}");
        assert!(log.iter().any(|l| l == "schema 5 -> 6"), "{log:?}");
        // and the result has every key a fresh settings.ini has
        let keys = |t: &str| -> std::collections::BTreeSet<String> {
            t.lines()
                .filter_map(|l| l.split_once('='))
                .map(|(k, _)| k.to_string())
                .filter(|k| !k.starts_with('#'))
                .collect()
        };
        assert_eq!(keys(&t), keys(&default_ini(DEF)));
    }

    #[test]
    fn schema_6_drops_the_old_comments_and_keeps_the_rest() {
        // the shipped schema 5 lines with their comments, between lines the user wrote
        let body = "# mine\nAUTO_START=0\n\n# Proxy hotspot / USB-tethered clients too\nPROXY_HOTSPOT=0\n# Tethering interfaces (a trailing + matches a prefix, ap+ = ap0, ap1...). Never add your Wi-Fi\n# uplink (wlan0).\nHOTSPOT_IFACES=\"rndis0\"\n\nSUB_UA=\"x\"\n";
        let (t, _) = m6(body);
        assert!(t.starts_with("SETTINGS_SCHEMA=6\n# mine\nAUTO_START=0\n\n\nSUB_UA=\"x\"\n"), "{t}");
        assert!(!t.contains("trailing + matches") && !t.contains("Proxy hotspot / USB"), "{t}");
        assert_eq!(vals(&t, "EBPF_SHARED_ENABLED"), ["0"]);
        assert_eq!(vals(&t, "EBPF_SHARED_INTERFACE"), ["\"rndis0\""]);
        // CRLF lines and a repeated key: the first value (the one Ini reads), every line goes
        let (t, _) = m6("PROXY_HOTSPOT=0\r\nPROXY_HOTSPOT=1\r\nAUTO_START=1\r\n");
        assert_eq!(vals(&t, "EBPF_SHARED_ENABLED"), ["0"]);
        assert!(vals(&t, "PROXY_HOTSPOT").is_empty() && t.contains("AUTO_START=1\r\n"), "{t:?}");
    }

    #[test]
    fn schema_6_leaves_a_new_key_the_user_set() {
        // docs/settings-schema-6.md §1: the new key is not overwritten and the old line stays as
        // a retired line (concordd no longer reads it)
        let (t, log) = m6("EBPF_SHARED_INTERFACE=\"ap9\"\nHOTSPOT_IFACES=\"ap+\"\nEBPF_LOCAL_DATA_PLANE=\"cgroup\"\nEBPF_LOCAL_PLANE=tc\n");
        assert_eq!(vals(&t, "EBPF_SHARED_INTERFACE"), ["\"ap9\""]);
        assert_eq!(vals(&t, "EBPF_LOCAL_DATA_PLANE"), ["\"cgroup\""]);
        assert_eq!(vals(&t, "HOTSPOT_IFACES"), ["\"ap+\""]);
        assert_eq!(vals(&t, "EBPF_LOCAL_PLANE"), ["tc"]);
        assert!(log.iter().any(|l| l.starts_with("INFO: HOTSPOT_IFACES 已不再使用")), "{log:?}");
        assert!(log.iter().any(|l| l.starts_with("INFO: EBPF_LOCAL_PLANE 已不再使用")), "{log:?}");
        assert!(!log.iter().any(|l| l.starts_with("INFO: HOTSPOT_IFACES \"")), "no wildcard INFO: {log:?}");
        // one of two new keys set by hand: the old line goes, the other new key gets its value,
        // the hand-set one is kept
        let (t, log) = m6("EBPF_LOCAL_DNS_MODE=\"respect_policy\"\nDNS_HIJACK=1\n");
        assert_eq!(vals(&t, "EBPF_LOCAL_DNS_MODE"), ["\"respect_policy\""]);
        assert_eq!(vals(&t, "EBPF_SHARED_DNS_MODE"), ["\"hijack\""]);
        assert!(vals(&t, "DNS_HIJACK").is_empty(), "{t}");
        assert!(log.iter().any(|l| l.starts_with("EBPF_LOCAL_DNS_MODE kept as set")), "{log:?}");
        // both set by hand (docs/settings-schema-6.md §5 v5-new-key-present)
        let (t, _) = m6("EBPF_LOCAL_DNS_MODE=\"off\"\nEBPF_SHARED_DNS_MODE=\"off\"\nDNS_HIJACK=1\n");
        assert_eq!(vals(&t, "DNS_HIJACK"), ["1"]);
        assert_eq!(vals(&t, "EBPF_LOCAL_DNS_MODE"), ["\"off\""]);
    }

    #[test]
    fn schema_6_wifi_direct_becomes_blacklist() {
        // docs/settings-schema-6.md §5 v5-wifi-direct: a list means on, names kept as they are
        let (t, log) = m6("WIFI_DIRECT_SSIDS=\"Home 'My Cafe 5G'\"\n");
        assert_eq!(vals(&t, "WIFI_BLACKLIST"), ["\"Home 'My Cafe 5G'\""]);
        assert_eq!(vals(&t, "WIFI_POLICY_ENABLED"), ["1"]);
        assert_eq!(vals(&t, "WIFI_POLICY_MODE"), ["\"blacklist\""]);
        assert_eq!(vals(&t, "WIFI_WHITELIST"), ["\"\""]);
        assert_eq!(vals(&t, "WIFI_PROXY_ON_NON_WIFI"), ["1"]);
        assert!(vals(&t, "WIFI_DIRECT_SSIDS").is_empty(), "{t}");
        assert!(log.iter().any(|l| l.starts_with("WIFI_POLICY_ENABLED=1 (from WIFI_DIRECT_SSIDS")), "{log:?}");
        // the enable line sits above the blacklist (definition order)
        let e = t.find("WIFI_POLICY_ENABLED=").unwrap();
        let b = t.find("WIFI_BLACKLIST=").unwrap();
        assert!(e < b, "{t}");
        // empty or unset (v5-defaults): policy off, empty blacklist
        for body in ["WIFI_DIRECT_SSIDS=\"\"\n", "WIFI_DIRECT_SSIDS=\n", ""] {
            let (t, _) = m6(body);
            assert_eq!(vals(&t, "WIFI_POLICY_ENABLED"), ["0"], "{body:?}: {t}");
            assert_eq!(vals(&t, "WIFI_BLACKLIST"), ["\"\""], "{body:?}: {t}");
            assert!(vals(&t, "WIFI_DIRECT_SSIDS").is_empty(), "{t}");
        }
        // both new keys set by hand: the old line stays as a retired line
        let (t, log) = m6("WIFI_POLICY_ENABLED=0\nWIFI_BLACKLIST=\"Work\"\nWIFI_DIRECT_SSIDS=\"Home\"\n");
        assert_eq!(vals(&t, "WIFI_DIRECT_SSIDS"), ["\"Home\""]);
        assert_eq!(vals(&t, "WIFI_POLICY_ENABLED"), ["0"]);
        assert_eq!(vals(&t, "WIFI_BLACKLIST"), ["\"Work\""]);
        assert!(log.iter().any(|l| l.starts_with("INFO: WIFI_DIRECT_SSIDS 已不再使用")), "{log:?}");
        // the enable key set by hand: kept, the list still moves
        let (t, _) = m6("WIFI_POLICY_ENABLED=0\nWIFI_DIRECT_SSIDS=\"Home\"\n");
        assert_eq!(vals(&t, "WIFI_POLICY_ENABLED"), ["0"]);
        assert_eq!(vals(&t, "WIFI_BLACKLIST"), ["\"Home\""]);
        // idempotent
        let (t, _) = m6("WIFI_DIRECT_SSIDS=\"Home\"\n");
        let (t2, log2) = migrate_text(DEF, &t);
        assert_eq!(t2, t);
        assert!(log2.is_empty(), "{log2:?}");
    }

    #[test]
    fn schema_6_root_policy_and_wifi_keys_defined() {
        let d = Def::parse(DEF);
        for (k, v) in [
            ("ROOT_POLICY", "\"include\""),
            ("WIFI_POLICY_ENABLED", "0"),
            ("WIFI_POLICY_MODE", "\"blacklist\""),
            ("WIFI_BLACKLIST", "\"\""),
            ("WIFI_WHITELIST", "\"\""),
            ("WIFI_PROXY_ON_NON_WIFI", "1"),
        ] {
            assert!(d.key(k).is_some(), "{k} missing from settings.def");
            let (t, _) = m6("");
            assert_eq!(vals(&t, k), [v], "{k}: {t}");
        }
        assert!(d.key("WIFI_DIRECT_SSIDS").is_none());
        // ROOT_POLICY takes the three values only
        let rk = d.key("ROOT_POLICY").unwrap();
        let ok = |v: &str| d.validate(rk, v).is_ok();
        assert!(ok("default") && ok("include") && ok("exclude"));
        assert!(!ok("root"));
        let wk = d.key("WIFI_POLICY_MODE").unwrap();
        let ok = |v: &str| d.validate(wk, v).is_ok();
        assert!(ok("blacklist") && ok("whitelist") && !ok("off"));
        // a user's ROOT_POLICY is never touched by the migration
        let (t, _) = m6("ROOT_POLICY=\"exclude\"\n");
        assert_eq!(vals(&t, "ROOT_POLICY"), ["\"exclude\""]);
    }

    #[test]
    fn schema_6_is_idempotent_and_not_run_again() {
        let (t, log) = m6("EBPF_LOCAL_PLANE=\"cgroup\"\nDNS_HIJACK=1\nPROXY_HOTSPOT=0\nHOTSPOT_IFACES=\"ap+\"\nIPV6_TPROXY=1\nEBPF_DIRECT_CN=2\nEBPF_TC_PRIO=3\n");
        assert!(!log.is_empty());
        let (t2, log2) = migrate_text(DEF, &t);
        assert_eq!(t2, t);
        assert!(log2.is_empty(), "{log2:?}");
        // a file already at 6 that still has an old key (written by hand): not migrated again
        let at6 = format!("{t}PROXY_HOTSPOT=1\nEBPF_LOCAL_PLANE=tc\n");
        let (t3, log3) = migrate_text(DEF, &at6);
        assert_eq!(t3, at6);
        assert!(log3.is_empty(), "{log3:?}");
        // a fresh settings.ini needs nothing
        let fresh = default_ini(DEF);
        assert_eq!(migrate_text(DEF, &fresh), (fresh.clone(), Vec::new()));
        assert!(fresh.contains("SETTINGS_SCHEMA=6\n"));
    }

    #[test]
    fn schema_6_dns_hijack_becomes_dns_mode() {
        // decided 2026-12-30: the user's value maps to both paths (1 -> hijack, 0 -> off), the
        // new-install respect_policy / hijack only fill a file that had nothing to map
        for (old, new) in [
            ("DNS_HIJACK=1\n", "\"hijack\""),
            ("DNS_HIJACK=\"1\"\n", "\"hijack\""),
            ("DNS_HIJACK=0\n", "\"off\""),
            ("DNS_HIJACK=\"0\"\n", "\"off\""),
            // the old reader took anything but 1 as off
            ("DNS_HIJACK=yes\n", "\"off\""),
            // unset: the schema 5 default 0
            ("", "\"off\""),
        ] {
            let (t, log) = m6(old);
            assert_eq!(vals(&t, "EBPF_LOCAL_DNS_MODE"), [new], "{old:?}: {t}");
            assert_eq!(vals(&t, "EBPF_SHARED_DNS_MODE"), [new], "{old:?}: {t}");
            assert!(vals(&t, "DNS_HIJACK").is_empty(), "{t}");
            assert!(log.iter().any(|l| l.starts_with("EBPF_LOCAL_DNS_MODE=")), "{log:?}");
            assert!(log.iter().any(|l| l.starts_with("EBPF_SHARED_DNS_MODE=")), "{log:?}");
            assert!(!log.iter().any(|l| l.ends_with("DNS_MODE added")), "{log:?}");
        }
        // the shipped comment above DNS_HIJACK goes with it
        let (t, _) = m6("# 1 = send the phone's DNS (port 53) to the core's fake-ip DNS.\nDNS_HIJACK=1\n");
        assert!(!t.contains("fake-ip DNS."), "{t}");
        // what migration writes is valid
        let d = Def::get();
        for v in ["hijack", "off", "respect_policy"] {
            assert!(d.validate(d.key("EBPF_LOCAL_DNS_MODE").unwrap(), v).is_ok());
        }
        assert_eq!(
            d.validate(d.key("EBPF_SHARED_DNS_MODE").unwrap(), "1").unwrap_err(),
            "eBPF DNS 模式只能是 hijack、respect_policy 或 off"
        );
    }

    /// A refused value of a key that stands for a NetProxy inbound field takes NetProxy's text
    /// (dfa0788 src/netproxyd/internal/inbound/); what is accepted does not change.
    #[test]
    fn netproxy_field_texts() {
        let d = Def::get();
        let v = |k: &str, x: &str| d.validate(d.key(k).unwrap(), x);
        // config.go:156-158
        assert_eq!(v("ROOT_POLICY", "all").unwrap_err(), "Root 进程策略只能是 default、include 或 exclude");
        assert!(v("ROOT_POLICY", "exclude").is_ok());
        // ebpf.go:18-20: a non-zero value below 5 s; 0, 5 and up taken
        for bad in ["1", "4", "04"] {
            assert_eq!(v("EBPF_UDP_TIMEOUT", bad).unwrap_err(), "UDP 会话超时不能小于 5 秒", "{bad}");
        }
        // not NetProxy's case: the kite text stays
        assert_eq!(v("EBPF_UDP_TIMEOUT", "x").unwrap_err(), "EBPF_UDP_TIMEOUT 只能是数字");
        // ebpf.go:21-23
        assert_eq!(v("EBPF_FAKEIP_ICMP", "drop").unwrap_err(), "FakeIP ICMP 模式只能是 off 或 reply");
        assert!(v("EBPF_FAKEIP_ICMP", "reply").is_ok());
        // ebpf.go:26-28
        assert_eq!(v("EBPF_LOCAL_DATA_PLANE", "tc").unwrap_err(), "本机数据平面只能是 socket_assign 或 cgroup");
        // ebpf.go:44-46: packet_rewrite is shared only
        assert_eq!(
            v("EBPF_LOCAL_DATA_PLANE", "packet_rewrite").unwrap_err(),
            "本机数据平面只能是 socket_assign 或 cgroup"
        );
        assert_eq!(
            v("EBPF_SHARED_DATA_PLANE", "cgroup").unwrap_err(),
            "共享网络数据平面只能是 packet_rewrite 或 socket_assign"
        );
        // ebpf.go:88-93 for both paths (:32, :55)
        for k in ["EBPF_LOCAL_DNS_MODE", "EBPF_SHARED_DNS_MODE"] {
            assert_eq!(v(k, "on").unwrap_err(), "eBPF DNS 模式只能是 hijack、respect_policy 或 off", "{k}");
        }
        // ebpf.go:73-76 (:38, :58)
        for k in ["EBPF_LOCAL_BYPASS_PORT", "EBPF_SHARED_BYPASS_PORT"] {
            assert_eq!(v(k, "53 0").unwrap_err(), "绕过端口必须是 1 到 65535 之间的整数", "{k}");
        }
        // ebpf.go:77-84
        for k in ["EBPF_LOCAL_BYPASS_PORT_RANGE", "EBPF_SHARED_BYPASS_PORT_RANGE"] {
            for bad in ["2000:1000", "0:10", "10", "1:65536"] {
                assert_eq!(v(k, bad).unwrap_err(), "绕过端口范围必须是 1 到 65535 之间的 start:end", "{k} {bad}");
            }
        }
        // ebpf.go:61-68
        for k in ["EBPF_SHARED_INCLUDE_MAC_ADDRESS", "EBPF_SHARED_EXCLUDE_MAC_ADDRESS"] {
            assert_eq!(v(k, "aa:bb:cc:dd:ee:ff:00:11").unwrap_err(), "MAC 筛选必须是 EUI-48 地址", "{k}");
        }
        // a kite-only key keeps the kite text
        assert_eq!(v("APP_MODE", "whitelist").unwrap_err(), "APP_MODE 只能是 bypass 或 proxy");
    }

    /// a new install (`concordd settings ini`) is NetProxy's src/defaults/inbound/android.json
    /// (docs/settings-schema-6.md §5 fresh-install)
    #[test]
    fn fresh_install_is_netproxy_android_json() {
        let fresh = default_ini(DEF);
        for (k, v) in [
            ("EBPF_LOCAL_ENABLED", "1"),
            ("EBPF_SHARED_ENABLED", "0"),
            ("EBPF_LOCAL_DATA_PLANE", "\"socket_assign\""),
            ("EBPF_SHARED_DATA_PLANE", "\"socket_assign\""),
            ("EBPF_LOCAL_DNS_MODE", "\"respect_policy\""),
            ("EBPF_SHARED_DNS_MODE", "\"hijack\""),
            ("EBPF_LOCAL_IPV6", "1"),
            ("EBPF_SHARED_IPV6", "1"),
            ("EBPF_LOCAL_BYPASS_PRIVATE_ADDRESS", "1"),
            ("EBPF_SHARED_BYPASS_PRIVATE_ADDRESS", "1"),
            ("EBPF_LOCAL_BYPASS_CN", "1"),
            ("EBPF_SHARED_BYPASS_CN", "1"),
            ("EBPF_SHARED_INTERFACE", "\"wlan2\""),
            ("EBPF_UDP_TIMEOUT", "300"),
            ("EBPF_TC_PRIORITY", "1"),
            ("EBPF_NETWORK", "\"tcp udp\""),
            ("EBPF_SHARED_ALLOW_DEFAULT_UPSTREAM_INTERFACE", "0"),
        ] {
            assert_eq!(vals(&fresh, k), [v], "{k}");
        }
        for k in ["DNS_HIJACK", "EBPF_BYPASS_CN", "EBPF_LOCAL_PLANE", "PROXY_HOTSPOT", "HOTSPOT_IFACES", "IPV6_TPROXY"]
        {
            assert!(vals(&fresh, k).is_empty(), "{k} not in a new settings.ini");
        }
        // every value of the new settings.ini passes the definition's own validation
        let d = Def::get();
        for k in &d.keys {
            if k.kind == Kind::Other || k.kind == Kind::Ua && k.default.is_empty() {
                continue;
            }
            assert!(d.validate(k, &k.default).is_ok(), "{} default {:?}", k.name, k.default);
        }
    }

    #[test]
    fn include_android_user_takes_user_ids() {
        // sing-box local.include_android_user (e04d310 protocol/ebpf/config.go:181-185): each user
        // 0..=42948 (d7, user decision 2026-12-31; was any uint32 before)
        let d = Def::get();
        let k = d.key("EBPF_LOCAL_INCLUDE_ANDROID_USER").unwrap();
        for ok in ["", "0", "0 10 999", "42948"] {
            assert!(d.validate(k, ok).is_ok(), "{ok}");
        }
        for bad in ["x", "1.5", "10,11", "-", "+1"] {
            assert_eq!(
                d.validate(k, bad).unwrap_err(),
                "EBPF_LOCAL_INCLUDE_ANDROID_USER 每项要是 0 到 42948 的整数",
                "{bad}"
            );
        }
        for out in ["-1", "4294967295", "4294967296", "99999999999"] {
            assert_eq!(d.validate(k, out).unwrap_err(), format!("invalid include-android-user: {out}"), "{out}");
        }
    }

    /// d7: config.go:181 maxAndroidUserID = (2^32-2-(100000-1))/100000; config.go:183-184 refuses a
    /// user below 0 or above it with the user in the text (kite: the core's hyphen key name)
    #[test]
    fn d7_include_android_user_bound_is_sing_box_max_android_user() {
        assert_eq!(MAX_ANDROID_USER, 42948);
        let d = Def::get();
        let k = d.key("EBPF_LOCAL_INCLUDE_ANDROID_USER").unwrap();
        assert!(d.validate(k, "0 42948").is_ok());
        assert_eq!(d.validate(k, "0 42949 10").unwrap_err(), "invalid include-android-user: 42949");
        // the first bad entry is the one named, as the Go loop returns at the first
        assert_eq!(d.validate(k, "50000 -3").unwrap_err(), "invalid include-android-user: 50000");
        // the app lists' `user:package` keep their own bound (§109, apps::MAX_USER 21473)
        let pk = d.key("BYPASS_PACKAGES").unwrap();
        assert!(d.validate(pk, "21473:com.a").is_ok());
        assert!(d.validate(pk, "21474:com.a").is_err());
    }

    /// N1-b (user decision 2026-12-31, option ③): NetProxy inbound/ebpf.go:29-31 only in gen's
    /// check (validate_ebpf_for_gen), with dataPlane's empty = socket_assign (ebpf.go:95-100), and
    /// in its place between the data plane (:25-28) and the DNS mode (:32-34)
    #[test]
    fn n1b_cgroup_path_checked_for_gen_like_netproxy() {
        let with = |pairs: &[(&str, &str)], gen: bool| {
            let text: String = pairs.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
            let ini = Ini::parse(&text);
            let raw = |k: &str| ini.raw(k).map(str::to_string);
            if gen {
                validate_ebpf_for_gen(&raw)
            } else {
                validate_ebpf(&raw)
            }
        };
        let cg = |p: &str, plane: &str| {
            vec![("EBPF_LOCAL_CGROUP_PATH", p.to_string()), ("EBPF_LOCAL_DATA_PLANE", plane.to_string())]
        };
        let run = |v: Vec<(&str, String)>, gen: bool| {
            let pairs: Vec<(&str, &str)> = v.iter().map(|(k, x)| (*k, x.as_str())).collect();
            with(&pairs, gen)
        };
        assert_eq!(CGROUP_PATH_INVALID, "本机 cgroup 路径必须为绝对路径且使用 cgroup 数据平面");
        // absolute with cgroup: taken; empty path: never looked at
        assert_eq!(run(cg("/sys/fs/cgroup/x", "cgroup"), true), Ok(()));
        assert_eq!(run(cg("", "socket_assign"), true), Ok(()));
        // relative path, or the socket_assign plane (also the empty default)
        assert_eq!(run(cg("sys/fs/cgroup", "cgroup"), true).unwrap_err(), CGROUP_PATH_INVALID);
        assert_eq!(run(cg("/sys/fs/cgroup", "socket_assign"), true).unwrap_err(), CGROUP_PATH_INVALID);
        assert_eq!(run(cg("/sys/fs/cgroup", "\"\""), true).unwrap_err(), CGROUP_PATH_INVALID);
        // the panel API's check leaves it alone (the key is not editable there)
        assert_eq!(run(cg("/sys/fs/cgroup", "socket_assign"), false), Ok(()));
        // order: data plane (:25-28) first, then the cgroup path, then the DNS mode (:32-34)
        let mut v = cg("/x", "tc");
        assert_eq!(run(v.clone(), true).unwrap_err(), "本机数据平面只能是 socket_assign 或 cgroup");
        v[1].1 = "socket_assign".into();
        v.push(("EBPF_LOCAL_DNS_MODE", "bad".into()));
        assert_eq!(run(v.clone(), true).unwrap_err(), CGROUP_PATH_INVALID);
        assert_eq!(run(v, false).unwrap_err(), "eBPF DNS 模式只能是 hijack、respect_policy 或 off");
    }

    #[test]
    fn schema_6_udp_timeout_floor_is_5s() {
        // NetProxy inbound/ebpf.go:18: a non-zero udp_timeout below 5s refused, 0 taken (sing-box's
        // 5m default, see udp_timeout_zero_is_the_default); the key is in seconds
        let d = Def::get();
        let k = d.key("EBPF_UDP_TIMEOUT").unwrap();
        assert!(d.validate(k, "5").is_ok() && d.validate(k, "300").is_ok());
        assert!(d.validate(k, "4").is_err() && d.validate(k, "0").is_ok());
        // a file without it gets 5m
        let (t, _) = m6("");
        assert_eq!(vals(&t, "EBPF_UDP_TIMEOUT"), ["300"]);
    }

    #[test]
    fn ini_first_value_wins_and_quotes_go() {
        let i = Ini::parse("A=\"x y\"\nA=2\nB=1\r\n# C=3\n");
        assert_eq!(i.raw("A"), Some("x y"));
        assert_eq!(i.raw("B"), Some("1"));
        assert_eq!(i.raw("C"), None);
    }

    /// NetProxy inbound/ebpf.go:14-17 and :46-48 over the settings after a write (validate_ebpf)
    #[test]
    fn ebpf_cross_key_checks_follow_netproxy() {
        let check = |pairs: &[(&str, &str)]| {
            let text: String = pairs.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
            let ini = Ini::parse(&text);
            validate_ebpf(&|k: &str| ini.raw(k).map(str::to_string))
        };
        // the shipped defaults: local on, shared off
        assert_eq!(check(&[]), Ok(()));
        // ebpf.go:14-17: neither path
        assert_eq!(check(&[("EBPF_LOCAL_ENABLED", "0")]).unwrap_err(), "本机或共享网络至少需要启用一条 eBPF 数据路径");
        assert_eq!(
            check(&[("EBPF_LOCAL_ENABLED", "0"), ("EBPF_SHARED_ENABLED", "0")]).unwrap_err(),
            "本机或共享网络至少需要启用一条 eBPF 数据路径"
        );
        // either path alone is enough (the default shared interface is wlan2)
        assert_eq!(check(&[("EBPF_LOCAL_ENABLED", "0"), ("EBPF_SHARED_ENABLED", "1")]), Ok(()));
        // ebpf.go:46-48: shared on with no downstream interface (blanks only)
        for blank in ["\" \"", "\"  \""] {
            assert_eq!(
                check(&[("EBPF_SHARED_ENABLED", "1"), ("EBPF_SHARED_INTERFACE", blank)]).unwrap_err(),
                "启用共享网络时至少需要一个下游接口",
                "{blank:?}"
            );
        }
        // r14 A4-2: an empty interface list is empty (NetProxy ebpf.go:47-49, `"interface":""` is
        // refused, config_test.go:435); an empty switch is still settings.def's default (1 / 0)
        for empty in ["\"\"", ""] {
            assert_eq!(
                check(&[("EBPF_SHARED_ENABLED", "1"), ("EBPF_SHARED_INTERFACE", empty)]).unwrap_err(),
                "启用共享网络时至少需要一个下游接口",
                "{empty:?}"
            );
            assert_eq!(check(&[("EBPF_SHARED_ENABLED", "0"), ("EBPF_SHARED_INTERFACE", empty)]), Ok(()));
            assert_eq!(check(&[("EBPF_LOCAL_ENABLED", empty)]), Ok(()));
        }
        // a missing interface key is the default wlan2
        assert_eq!(check(&[("EBPF_LOCAL_ENABLED", "0"), ("EBPF_SHARED_ENABLED", "1")]), Ok(()));
        // shared off: the interface list is not looked at (NetProxy checks it only when shared is on)
        assert_eq!(check(&[("EBPF_SHARED_ENABLED", "0"), ("EBPF_SHARED_INTERFACE", "\" \"")]), Ok(()));
        // ebpf.go:14 comes first
        assert_eq!(
            check(&[("EBPF_LOCAL_ENABLED", "0"), ("EBPF_SHARED_ENABLED", "0"), ("EBPF_SHARED_INTERFACE", "\" \"")])
                .unwrap_err(),
            "本机或共享网络至少需要启用一条 eBPF 数据路径"
        );
    }

    /// validate_ebpf is the whole of NetProxy validateEBPF (inbound/ebpf.go:13-71, cgroup path
    /// :29-31 apart): each field in Go's order, a disabled path's fields included
    #[test]
    fn ebpf_section_checks_follow_netproxy_order() {
        let check = |pairs: &[(&str, &str)]| {
            let text: String = pairs.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
            let ini = Ini::parse(&text);
            validate_ebpf(&|k: &str| ini.raw(k).map(str::to_string))
        };
        let udp = "UDP 会话超时不能小于 5 秒";
        // ebpf.go:18-20, a key the panel cannot edit (set by hand)
        assert_eq!(check(&[("EBPF_UDP_TIMEOUT", "3")]).unwrap_err(), udp);
        assert_eq!(check(&[("EBPF_UDP_TIMEOUT", "0")]), Ok(()));
        // ebpf.go:14 before :18
        assert_eq!(
            check(&[("EBPF_LOCAL_ENABLED", "0"), ("EBPF_UDP_TIMEOUT", "3")]).unwrap_err(),
            "本机或共享网络至少需要启用一条 eBPF 数据路径"
        );
        // ebpf.go:18 before :21
        assert_eq!(check(&[("EBPF_UDP_TIMEOUT", "3"), ("EBPF_FAKEIP_ICMP", "x")]).unwrap_err(), udp);
        // ebpf.go:21-23
        assert_eq!(check(&[("EBPF_FAKEIP_ICMP", "x")]).unwrap_err(), "FakeIP ICMP 模式只能是 off 或 reply");
        // ebpf.go:26-28 before :32
        assert_eq!(
            check(&[("EBPF_LOCAL_DATA_PLANE", "tc"), ("EBPF_LOCAL_DNS_MODE", "x")]).unwrap_err(),
            "本机数据平面只能是 socket_assign 或 cgroup"
        );
        // ebpf.go:32-34 before :38; a disabled local path is still checked (shared on)
        let shared_only = [("EBPF_LOCAL_ENABLED", "0"), ("EBPF_SHARED_ENABLED", "1")];
        let mut p = shared_only.to_vec();
        p.extend([("EBPF_LOCAL_DNS_MODE", "x"), ("EBPF_LOCAL_BYPASS_PORT", "0")]);
        assert_eq!(check(&p).unwrap_err(), "eBPF DNS 模式只能是 hijack、respect_policy 或 off");
        // ebpf.go:73-76 before :77-84
        assert_eq!(
            check(&[("EBPF_LOCAL_BYPASS_PORT", "0"), ("EBPF_LOCAL_BYPASS_PORT_RANGE", "9:1")]).unwrap_err(),
            "绕过端口必须是 1 到 65535 之间的整数"
        );
        assert_eq!(
            check(&[("EBPF_LOCAL_BYPASS_PORT_RANGE", "9:1")]).unwrap_err(),
            "绕过端口范围必须是 1 到 65535 之间的 start:end"
        );
        // local (:24-41) before shared (:42-69)
        assert_eq!(
            check(&[("EBPF_LOCAL_BYPASS_PORT_RANGE", "9:1"), ("EBPF_SHARED_DATA_PLANE", "cgroup")]).unwrap_err(),
            "绕过端口范围必须是 1 到 65535 之间的 start:end"
        );
        // ebpf.go:44-46 before :47-49, checked with shared off as well
        assert_eq!(
            check(&[("EBPF_SHARED_DATA_PLANE", "cgroup")]).unwrap_err(),
            "共享网络数据平面只能是 packet_rewrite 或 socket_assign"
        );
        assert_eq!(
            check(&[
                ("EBPF_SHARED_ENABLED", "1"),
                ("EBPF_SHARED_DATA_PLANE", "cgroup"),
                ("EBPF_SHARED_INTERFACE", "\" \"")
            ])
            .unwrap_err(),
            "共享网络数据平面只能是 packet_rewrite 或 socket_assign"
        );
        // ebpf.go:47-49 before :55
        assert_eq!(
            check(&[("EBPF_SHARED_ENABLED", "1"), ("EBPF_SHARED_INTERFACE", "\" \""), ("EBPF_SHARED_DNS_MODE", "x")])
                .unwrap_err(),
            "启用共享网络时至少需要一个下游接口"
        );
        // ebpf.go:55-57, :58-60, :77-84, :61-68 in that order
        assert_eq!(
            check(&[("EBPF_SHARED_DNS_MODE", "x"), ("EBPF_SHARED_BYPASS_PORT", "0")]).unwrap_err(),
            "eBPF DNS 模式只能是 hijack、respect_policy 或 off"
        );
        assert_eq!(
            check(&[("EBPF_SHARED_BYPASS_PORT", "0"), ("EBPF_SHARED_INCLUDE_MAC_ADDRESS", "x")]).unwrap_err(),
            "绕过端口必须是 1 到 65535 之间的整数"
        );
        assert_eq!(
            check(&[("EBPF_SHARED_BYPASS_PORT_RANGE", "1"), ("EBPF_SHARED_INCLUDE_MAC_ADDRESS", "x")]).unwrap_err(),
            "绕过端口范围必须是 1 到 65535 之间的 start:end"
        );
        for k in ["EBPF_SHARED_INCLUDE_MAC_ADDRESS", "EBPF_SHARED_EXCLUDE_MAC_ADDRESS"] {
            assert_eq!(check(&[(k, "aa:bb")]).unwrap_err(), "MAC 筛选必须是 EUI-48 地址", "{k}");
        }
    }
}

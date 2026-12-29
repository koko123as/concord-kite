//! gen: the profile the core runs (`concordd gen OUT`, was scripts/gen.sh + gen.mjs on QuickJS).
//!   current profile in "full" mode  -> the subscription's own config, with our ports /
//!       controller / secret forced and inbounds removed;
//!   current profile in "nodes" mode -> the template (profile.yaml or the built-in one), the
//!       subscription used as a proxy provider only (r7 behaviour);
//!   no profiles at all              -> r7 behaviour exactly (SUB_URL / profile.yaml).
//! Every mode gets the top-level `ebpf:` section the core runs the eBPF data plane from
//! (docs/ebpf-config.md, `ebpf::Eb::core_section`): settings.ini gives the port, marks, table,
//! priorities, bypass list, hotspot and IPv6 options, the per-app selection (`concordd apps`) the
//! uid mode and uids (also written to run/kited/uids); a profile's own `ebpf:` is dropped.
//! Env: NO_SUB_DNS=1 forces the built-in DNS. Messages for the user go to stderr as
//! "WARN: " / "INFO: " / "ERROR: " lines, which `concordd service` shows; exit 1 on an error.
//!
//! YAML is read as data (yaml.rs); the output is JSON (valid YAML 1.2, read by the core as is).
//! The profile's override script still runs on the bundled QuickJS (scripts/override.mjs): it
//! gets the profile as JSON and hands JSON back.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::json::{self, Map, Value};
use crate::paths::Layout;
use crate::settings::Ini;
use crate::util::{self, kv_get, nonempty, read_text};
use crate::yaml;

type R<T> = Result<T, String>;

fn warn(m: &str) {
    eprintln!("{m}");
}

fn is_obj(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Obj(_)))
}

/// CRLF / BOM cleaned text (the shell's `clean`)
fn clean(s: &str) -> std::borrow::Cow<'_, str> {
    let s = s.strip_prefix('\u{feff}').unwrap_or(s);
    if s.contains('\r') {
        std::borrow::Cow::Owned(s.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)).collect::<Vec<_>>().join("\n"))
    } else {
        std::borrow::Cow::Borrowed(s)
    }
}

/// A profile document: our own intermediate files are JSON (fast path), anything else YAML.
pub fn parse(text: &str, what: &str) -> R<Value> {
    let text = clean(text);
    let mut body: &str = &text;
    loop {
        let line_end = body.find('\n').map(|i| i + 1).unwrap_or(body.len());
        let line = &body[..line_end];
        if line_end > 0
            && (line.starts_with('#') || line.trim_matches(|c| c == ' ' || c == '\t' || c == '\n').is_empty())
            && line.ends_with('\n')
        {
            body = &body[line_end..];
        } else {
            break;
        }
    }
    if body.starts_with('{') {
        if let Ok(v) = json::parse(body) {
            return Ok(v);
        }
    }
    yaml::load(&text).map_err(|e| format!("{what}: {}", e.lines().next().unwrap_or("")))
}

fn load(p: &Path, what: &str) -> R<Value> {
    let t = read_text(p).ok_or_else(|| format!("cannot read {}", p.display()))?;
    parse(&t, what)
}

fn write600(p: &Path, s: &str) -> R<()> {
    if let Some(d) = p.parent() {
        let _ = fs::create_dir_all(d);
    }
    util::write_atomic(p, s.as_bytes(), 0o600).map_err(|e| format!("cannot write {}: {e}", p.display()))
}

// ------------------------------------------------------------------ settings

/// The generator's inputs from settings.ini, override/options and the env.
pub struct Params {
    pub mode: String,
    pub log_level: String,
    pub ipv6: bool,
    pub sniffer: bool,
    pub sub_dns: bool,
    pub no_sub_dns: bool,
    pub keepalive: bool,
    pub health_tune: bool,
    pub health_min: f64,
    pub tproxy_port: f64,
    pub dns_port: f64,
    pub controller_port: f64,
    pub probe_port: f64,
    pub routing_mark: f64,
    pub secret: String,
    /// settings.ini EBPF_DIRECT_CN (0 off / 1 strict / 2 loose): the `ebpf:` section sends CN
    /// destinations direct in strict mode when the rule-order gate allows it, in loose mode always
    /// (cngate.rs)
    pub direct_cn: crate::cngate::CnMode,
    /// the top-level `ebpf:` section (ebpf::Eb::core_section; Null: none)
    pub ebpf: Value,
    /// the device's apps, for process rules the data plane can cover by uid (cnx.rs)
    pub cnx: crate::cnx::Ctx,
}

/// settings.ini value (the shell sourced it, so the env stood in for a missing key); empty means
/// unset, like `${KEY:-default}`
fn setting(ini: &Ini, k: &str, d: &str) -> String {
    let v = ini.raw(k).map(str::to_string).or_else(|| std::env::var(k).ok()).unwrap_or_default();
    if v.is_empty() {
        d.to_string()
    } else {
        v
    }
}

fn num_of(s: &str) -> f64 {
    util::digits(s).parse::<f64>().unwrap_or(0.0)
}

/// `$(( ROUTING_MARK | 0x20000 ))`: shell arithmetic reads 0x.. as hex and 0.. as octal
fn routing_mark(s: &str) -> f64 {
    let s = s.trim();
    let v = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).unwrap_or(0)
    } else if s.len() > 1 && s.starts_with('0') {
        u64::from_str_radix(&s[1..], 8).unwrap_or(0)
    } else {
        s.parse().unwrap_or(0)
    };
    (v | 0x20000) as f64
}

pub fn opt_get(lay: &Layout, k: &str) -> String {
    read_text(&lay.options()).and_then(|t| kv_get(&t, k)).unwrap_or_default()
}

fn meta_get(lay: &Layout, id: &str, k: &str) -> String {
    read_text(&lay.profile_file(id, "meta")).and_then(|t| kv_get(&t, k)).unwrap_or_default()
}

// ------------------------------------------------------------------ base profiles

#[derive(Clone, Copy, PartialEq)]
enum BaseKind {
    LegacyUrl,
    LegacyDirect,
    NodesFile,
    NodesUrl,
}

fn base(kind: BaseKind, tpl: &Value, url: &str) -> R<Value> {
    let mut tpl = tpl.clone();
    let m = tpl.as_obj_mut().ok_or("template is not a YAML map")?;
    match kind {
        BaseKind::LegacyUrl | BaseKind::NodesUrl => {
            if let Some(Value::Obj(pp)) = m.get_mut("proxy-providers") {
                for p in pp.values_mut() {
                    if let Value::Obj(p) = p {
                        if p.get("url").and_then(Value::as_str) == Some("__SUB_URL__") {
                            p.insert("url", Value::str(url));
                        }
                    }
                }
            }
        }
        BaseKind::NodesFile => {
            if let Some(Value::Obj(pp)) = m.get_mut("proxy-providers") {
                if let Some(Value::Obj(sub)) = pp.get_mut("sub") {
                    if sub.get("type").and_then(Value::as_str) == Some("http") {
                        sub.insert("type", Value::str("file"));
                    }
                    sub.remove("url");
                }
            }
        }
        BaseKind::LegacyDirect => {
            m.remove("proxy-providers");
            if let Some(Value::Arr(gs)) = m.get_mut("proxy-groups") {
                for g in gs.iter_mut() {
                    if let Value::Obj(g) = g {
                        g.remove("use");
                        if !matches!(g.get("proxies"), Some(Value::Arr(_))) {
                            g.insert("proxies", Value::Arr(vec![Value::str("DIRECT")]));
                        }
                    }
                }
            }
        }
    }
    Ok(tpl)
}

// ------------------------------------------------------------------ build

const DROP: &[&str] = &[
    "port",
    "socks-port",
    "redir-port",
    "mixed-port",
    "tproxy-port",
    "allow-lan",
    "bind-address",
    "routing-mark",
    "external-controller",
    "external-controller-tls",
    "external-controller-unix",
    "external-controller-pipe",
    "external-controller-cors",
    "secret",
    "external-ui",
    "external-ui-url",
    "external-ui-name",
    "external-doh-server",
    "tun",
    "listeners",
    "interface-name",
    "log-level",
    "ipv6",
    "dns",
    "sniffer",
    "lan-allowed-ips",
    "lan-disallowed-ips",
    "tuic-server",
    "ss-config",
    "vmess-config",
    "shadowsocks-config",
    "profile",
    // the eBPF data plane is the module's (concordd writes it from settings.ini and the apps)
    "ebpf",
];
const KEEPALIVE_DROP: &[&str] = &["keep-alive-interval", "keep-alive-idle", "disable-keep-alive", "tcp-concurrent"];
const LEVELS: &[&str] = &["silent", "error", "warning", "info", "debug"];
const TUNED: &[&str] = &["url-test", "fallback", "load-balance", "smart"];
const BUILTIN_TARGETS: &[&str] = &["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL"];

/// rule-set names referenced by a string ("rule-set:a" or "rule-set:a,b")
fn rule_set_refs(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(i) = rest.find("rule-set:") {
        let r = &rest[i + 9..];
        let end = r.find(['"', '\'', ' ', '\t', ']']).unwrap_or(r.len());
        if end == 0 {
            rest = r;
            continue;
        }
        out.extend(r[..end].split(',').filter(|n| !n.is_empty()));
        rest = &r[end..];
    }
    out
}

/// proxy-server-nameserver added to a subscription's dns block that sends its lookups through a
/// proxy and names none: plain DNS (no TLS, no proxy), as the built-in template's first two
/// entries, so the nodes' own names never wait for a lookup through those nodes.
const PROXY_SERVER_NS: &[&str] = &["223.5.5.5", "119.29.29.29"];

/// The outbound a nameserver entry goes through, mihomo style: the URL fragment's first `&` part
/// without `=` (`https://dns.google/dns-query#节点选择`, `tls://1.1.1.1#PROXY&h3=true`); None for
/// none or DIRECT.
fn ns_detour(entry: &str) -> Option<&str> {
    let (_, frag) = entry.split_once('#')?;
    let name = frag.split('&').next()?.trim();
    (!name.is_empty() && !name.contains('=') && !name.eq_ignore_ascii_case("DIRECT")).then_some(name)
}

/// A dns block whose nameservers (nameserver, fallback, nameserver-policy) go through a proxy
/// while it names no proxy-server-nameserver: the core then resolves the nodes' own names with
/// those nameservers, through the nodes (a node given by name never connects). The first such
/// outbound; None when the block is fine.
fn proxied_nameserver_without_server_ns(d: &Map) -> Option<String> {
    let given = |v: Option<&Value>| match v {
        Some(Value::Arr(a)) => !a.is_empty(),
        Some(Value::Str(s)) => !s.trim().is_empty(),
        _ => false,
    };
    if given(d.get("proxy-server-nameserver")) {
        return None;
    }
    fn first(v: &Value) -> Option<String> {
        match v {
            Value::Str(s) => ns_detour(s).map(str::to_string),
            Value::Arr(a) => a.iter().find_map(first),
            Value::Obj(m) => m.iter().find_map(|(_, v)| first(v)),
            _ => None,
        }
    }
    ["nameserver", "fallback", "nameserver-policy"].iter().find_map(|k| d.get(k).and_then(first))
}

/// drop every dns entry that references a rule-set the profile does not define
fn drop_rule_sets(node: &mut Value, keep: &[String]) -> usize {
    let bad = |v: &str| rule_set_refs(v).iter().any(|r| !keep.iter().any(|k| k == r));
    let bad_v = |v: &Value| matches!(v, Value::Str(s) if bad(s));
    let mut n = 0;
    match node {
        Value::Arr(a) => {
            let mut i = a.len();
            while i > 0 {
                i -= 1;
                if bad_v(&a[i]) {
                    a.remove(i);
                    n += 1;
                } else {
                    n += drop_rule_sets(&mut a[i], keep);
                }
            }
        }
        Value::Obj(m) => {
            m.retain(|k, v| {
                if bad(k) || bad_v(v) {
                    n += 1;
                    false
                } else {
                    n += drop_rule_sets(v, keep);
                    true
                }
            });
        }
        _ => {}
    }
    n
}

fn num(v: Option<&Value>) -> Option<f64> {
    match v {
        Some(Value::Num(n)) => Some(*n),
        Some(Value::Str(s)) => {
            let t = s.trim_matches(|c: char| c.is_whitespace());
            if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) {
                t.parse().ok()
            } else {
                None
            }
        }
        _ => None,
    }
}

/// url-test / fallback / load-balance groups and provider health checks: lazy, interval >= min
fn tune_health(cfg: &mut Map, min: f64) {
    if let Some(Value::Arr(gs)) = cfg.get_mut("proxy-groups") {
        for g in gs.iter_mut() {
            let Value::Obj(g) = g else { continue };
            let ty = g.get("type").map(Value::js_string).unwrap_or_else(|| "undefined".into());
            if !TUNED.contains(&ty.as_str()) {
                continue;
            }
            let iv = num(g.get("interval"));
            if !g.contains("interval") {
                g.insert("interval", Value::Num(min));
            } else if let Some(iv) = iv {
                if iv > 0.0 && iv < min {
                    g.insert("interval", Value::Num(min));
                }
            }
            g.insert("lazy", Value::Bool(true));
        }
    }
    if let Some(Value::Obj(pp)) = cfg.get_mut("proxy-providers") {
        for p in pp.values_mut() {
            let Some(Value::Obj(hc)) = p.as_obj_mut().and_then(|p| p.get_mut("health-check")) else { continue };
            if let Some(iv) = num(hc.get("interval")) {
                if iv > 0.0 && iv < min {
                    hc.insert("interval", Value::Num(min));
                }
            }
            hc.insert("lazy", Value::Bool(true));
        }
    }
}

fn target_names(cfg: &Map) -> Vec<String> {
    let mut n: Vec<String> = BUILTIN_TARGETS.iter().map(|s| s.to_string()).collect();
    for k in ["proxies", "proxy-groups"] {
        if let Some(Value::Arr(a)) = cfg.get(k) {
            for x in a {
                if let Some(name) = x.get("name") {
                    if !matches!(name, Value::Null) && name != &Value::str("") {
                        n.push(name.js_string());
                    }
                }
            }
        }
    }
    n
}

/// Inputs of build() besides the parameters.
pub struct Sources<'a> {
    /// consumed: a 50 000-node profile is not copied
    pub base: Value,
    pub tpl: &'a Value,
    /// the subscription the dns block comes from: None = the base itself (full mode)
    pub dns_src: Option<&'a Path>,
    pub rules: Option<String>,
}

/// The profile text, and what the rule-order gate decided for direct-cn (written to
/// run/cn_direct.json by generate)
pub fn build(p: &Params, src: Sources) -> R<(String, crate::cngate::CnState, crate::cnx::Plan)> {
    let b = match src.base {
        Value::Obj(m) if ["proxies", "proxy-providers", "proxy-groups", "rules"].iter().any(|k| m.contains(k)) => m,
        _ => return Err("not a Clash/mihomo YAML profile".into()),
    };
    let tpl = src.tpl.as_obj().cloned().unwrap_or_default();
    let mut level = if !p.log_level.is_empty() {
        p.log_level.clone()
    } else {
        b.get("log-level").and_then(Value::as_str).unwrap_or("").to_string()
    };
    if !LEVELS.contains(&level.as_str()) {
        level = "warning".into();
    }
    let v6 = p.ipv6;

    // DNS block
    let mut dns: Option<Map> = None;
    let mut from_sub = false;
    if p.sub_dns && !p.no_sub_dns {
        let sub: Option<Value> = match src.dns_src {
            None => Some(
                b.get("dns")
                    .cloned()
                    .map(|d| {
                        let mut m = Map::new();
                        m.insert("dns", d);
                        Value::Obj(m)
                    })
                    .unwrap_or(Value::Null),
            ),
            Some(f) => match read_text(f) {
                Some(t) if !t.is_empty() => Some(parse(&t, "subscription")?),
                _ => None,
            },
        };
        match sub {
            Some(s) => {
                let d = s.get("dns").and_then(Value::as_obj).filter(|d| d.keys().any(|k| k.contains("nameserver")));
                if let Some(d) = d {
                    let mut d = Value::Obj(d.clone());
                    let keep: Vec<String> = match (p.mode.as_str(), b.get("rule-providers")) {
                        ("full", Some(Value::Obj(rp))) => rp.keys().cloned().collect(),
                        _ => Vec::new(),
                    };
                    if let Value::Obj(m) = &mut d {
                        m.remove("listen");
                        m.remove("ipv6");
                    }
                    let dropped = drop_rule_sets(&mut d, &keep);
                    let mut nd = Map::new();
                    nd.insert("listen", Value::Str(format!("0.0.0.0:{}", json::num_str(p.dns_port))));
                    nd.insert("ipv6", Value::Bool(v6));
                    if let Value::Obj(m) = d {
                        for (k, v) in m {
                            nd.insert(k, v);
                        }
                    }
                    if !nd.contains("default-nameserver") {
                        nd.insert(
                            "default-nameserver",
                            Value::Arr(vec![Value::str("223.5.5.5"), Value::str("119.29.29.29")]),
                        );
                    }
                    if dropped > 0 {
                        warn(&format!("rule-set entries dropped: {dropped}"));
                    }
                    if let Some(via) = proxied_nameserver_without_server_ns(&nd) {
                        nd.insert(
                            "proxy-server-nameserver",
                            Value::Arr(PROXY_SERVER_NS.iter().map(|s| Value::str(*s)).collect()),
                        );
                        warn(&format!(
                            "INFO: the subscription's DNS goes through \"{via}\" and names no proxy-server-nameserver: node names resolve with {} (no loop through the nodes)",
                            PROXY_SERVER_NS.join(", ")
                        ));
                    }
                    dns = Some(nd);
                    from_sub = true;
                } else {
                    warn("WARN: subscription has no usable dns block, using built-in DNS");
                }
            }
            None => warn("WARN: subscription not downloaded yet, using built-in DNS"),
        }
    }
    let dns = match dns {
        Some(d) => d,
        None => {
            let mut d = match tpl.get("dns") {
                Some(Value::Obj(m)) => m.clone(),
                _ => {
                    let mut m = Map::new();
                    m.insert("enable", Value::Bool(true));
                    m
                }
            };
            d.insert("listen", Value::Str(format!("0.0.0.0:{}", json::num_str(p.dns_port))));
            d.insert("ipv6", Value::Bool(v6));
            d
        }
    };
    let enable = |on: bool| {
        let mut m = Map::new();
        m.insert("enable", Value::Bool(on));
        Value::Obj(m)
    };
    let sniffer = if p.sniffer {
        match tpl.get("sniffer") {
            Some(v @ Value::Obj(_)) => v.clone(),
            _ => enable(true),
        }
    } else {
        enable(false)
    };

    let mut out = Map::new();
    out.insert("mixed-port", Value::Num(0.0));
    out.insert("tproxy-port", Value::Num(p.tproxy_port));
    out.insert("allow-lan", Value::Bool(true));
    out.insert("bind-address", Value::str("*"));
    out.insert("routing-mark", Value::Num(p.routing_mark));
    out.insert("external-controller", Value::Str(format!("127.0.0.1:{}", json::num_str(p.controller_port))));
    out.insert("secret", Value::str(p.secret.clone()));
    out.insert("external-ui", Value::str("ui"));
    out.insert("log-level", Value::str(level));
    out.insert("ipv6", Value::Bool(v6));
    let mut prof = Map::new();
    prof.insert("store-selected", Value::Bool(true));
    prof.insert("store-fake-ip", Value::Bool(true));
    out.insert("profile", Value::Obj(prof));
    // the panel's exit-address lookup (exitip.rs) goes through the core here: HTTP only,
    // 127.0.0.1 only, the panel token as password, routed by the rules like any app
    if p.probe_port > 0.0 {
        let mut user = Map::new();
        user.insert("username", Value::str("probe"));
        user.insert("password", Value::str(p.secret.clone()));
        let mut l = Map::new();
        l.insert("name", Value::str("concord-probe"));
        l.insert("type", Value::str("http"));
        l.insert("port", Value::Num(p.probe_port));
        l.insert("listen", Value::str("127.0.0.1"));
        l.insert("users", Value::Arr(vec![Value::Obj(user)]));
        out.insert("listeners", Value::Arr(vec![Value::Obj(l)]));
    }
    // the core runs the eBPF data plane from this section (docs/ebpf-config.md)
    if p.ebpf != Value::Null {
        out.insert("ebpf", p.ebpf.clone());
    }
    if p.keepalive {
        out.insert("keep-alive-interval", Value::Num(60.0));
        out.insert("keep-alive-idle", Value::Num(600.0));
        out.insert("tcp-concurrent", Value::Bool(false));
    }
    for (k, v) in b {
        if DROP.contains(&k.as_str()) || (p.keepalive && KEEPALIVE_DROP.contains(&k.as_str())) {
            continue;
        }
        out.insert(k, v);
    }
    out.insert("sniffer", sniffer);
    out.insert("dns", Value::Obj(dns));

    if p.health_tune {
        tune_health(&mut out, p.health_min);
    }

    // custom rules go first; a rule whose target does not exist in this profile is skipped
    if let Some(rt) = &src.rules {
        let names = target_names(&out);
        let mut add = Vec::new();
        for r in rt.split('\n') {
            let r = r.strip_suffix('\r').unwrap_or(r);
            if r.chars().all(|c| c == ' ' || c == '\t') || r.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = r.split(',').collect();
            let mut t = f[f.len() - 1];
            if (t == "no-resolve" || t == "src") && f.len() > 1 {
                t = f[f.len() - 2];
            }
            if names.iter().any(|n| n == t) {
                add.push(Value::str(r));
            } else {
                warn(&format!("WARN: custom rule skipped, target not in this profile: {t}"));
            }
        }
        if !add.is_empty() {
            if let Some(Value::Arr(old)) = out.get("rules") {
                add.extend(old.iter().cloned());
            }
            out.insert("rules", Value::Arr(add));
        }
    }
    // direct-cn in the ebpf: section: strict mode only when the final rules pass the rule-order
    // gate, loose mode always (the gate's barriers become warnings); process rules whose apps
    // resolve to uids are covered by uid exclusion in both modes (cnx.rs)
    let (cn, cnx) = crate::cnx::apply(&mut out, p.direct_cn, &p.cnx);
    let head = format!("# generated by Concord TProxy ({}) - edit the profile in the panel, not this file\n", p.mode);
    let text = json::pretty_after(head, &Value::Obj(out));
    if from_sub {
        warn("INFO: using the subscription's dns block");
    }
    Ok((text, cn, cnx))
}

// ------------------------------------------------------------------ sanitize

fn node_name(p: &Value) -> String {
    match p.get("name") {
        Some(Value::Null) | None => "?".into(),
        Some(n) => n.js_string(),
    }
}

/// Remove nodes by original index; with `groups` also take their names out of the proxy-groups
/// (a group left empty gets DIRECT). Returns the removed names in order.
pub fn drop_nodes(doc: &mut Value, idx: &[usize], groups: bool) -> Vec<String> {
    let Some(m) = doc.as_obj_mut() else { return Vec::new() };
    let px = match m.get_mut("proxies") {
        Some(Value::Arr(a)) => std::mem::take(a),
        _ => Vec::new(),
    };
    let mut gone = Vec::new();
    let mut keep = Vec::with_capacity(px.len());
    for (i, p) in px.into_iter().enumerate() {
        if idx.contains(&i) {
            gone.push(node_name(&p));
        } else {
            keep.push(p);
        }
    }
    m.insert("proxies", Value::Arr(keep));
    if groups {
        if let Some(Value::Arr(gs)) = m.get_mut("proxy-groups") {
            for g in gs.iter_mut() {
                let Some(Value::Arr(list)) = g.as_obj_mut().and_then(|g| g.get_mut("proxies")) else { continue };
                let before = list.len();
                list.retain(|n| !gone.contains(&n.js_string()));
                if list.is_empty() && before > 0 {
                    list.push(Value::str("DIRECT"));
                }
            }
        }
    }
    gone
}

fn fnv(s: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("fnv1a64:{h:016x}:{}", s.len())
}

fn proxies_doc(px: &[Value], drop: &[usize]) -> String {
    json::pretty_list_doc("proxies", px.iter().enumerate().filter(|(i, _)| !drop.contains(i)).map(|(_, p)| p))
}

const SAN_CORE_CFG: &str = "mixed-port: 0
log-level: info
ipv6: false
proxy-providers:
  v: {type: file, path: ./p.yaml, health-check: {enable: false}}
proxy-groups:
  - {name: G, type: select, use: [v], proxies: [DIRECT]}
rules:
  - \"MATCH,DIRECT\"
";

/// One throw-away core run on SD/p.yaml: the index of the node it rejects, if any.
fn core_rejects(lay: &Layout, sd: &Path) -> Option<usize> {
    let log = sd.join("log");
    let f = fs::File::create(&log).ok()?;
    let mut c = lay.core_cmd("");
    c.arg("run")
        .arg("-c")
        .arg(sd.join("c.yaml"))
        .arg("-d")
        .arg(sd)
        .stdin(Stdio::null())
        .stdout(Stdio::from(f.try_clone().ok()?))
        .stderr(Stdio::from(f));
    let mut ch = c.spawn().ok()?;
    let t = Instant::now();
    loop {
        let txt = read_text(&log).unwrap_or_default();
        if txt.contains("started") || txt.contains("ERROR") || t.elapsed() >= Duration::from_secs(6) {
            break;
        }
        if let Ok(Some(_)) = ch.try_wait() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    unsafe { libc::kill(ch.id() as i32, libc::SIGTERM) };
    std::thread::sleep(Duration::from_millis(100));
    let _ = ch.kill();
    let _ = ch.wait();
    let txt = read_text(&log).unwrap_or_default();
    let key = "initial proxy provider v error: proxy ";
    txt.lines().find_map(|l| {
        let r = &l[l.find(key)? + key.len()..];
        let d: String = r.chars().take_while(|c| c.is_ascii_digit()).collect();
        if d.is_empty() || !r[d.len()..].starts_with(" error") {
            return None;
        }
        d.parse().ok()
    })
}

/// fix16: drop the nodes the core cannot parse instead of failing the whole profile; the names
/// are returned (run/skipped.txt). Uses the throw-away core on the top-level proxies.
pub fn sanitize(lay: &Layout, doc: &mut Value) -> Vec<String> {
    let drop = match doc.get("proxies") {
        Some(Value::Arr(a)) if !a.is_empty() => rejected(lay, a),
        _ => return Vec::new(),
    };
    if drop.is_empty() {
        return Vec::new();
    }
    drop_nodes(doc, &drop, true)
}

/// original indices of the nodes the core rejects (cached by the proxies' content)
fn rejected(lay: &Layout, px: &[Value]) -> Vec<usize> {
    let sd = lay.scratch("san");
    let _ = fs::remove_dir_all(&sd);
    if fs::create_dir_all(&sd).is_err() {
        return Vec::new();
    }
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&sd, fs::Permissions::from_mode(0o700));
    }
    let all = proxies_doc(px, &[]);
    let sum = fnv(&all);
    let cf = lay.sanitize_cache();
    let mut drop: Vec<usize> = Vec::new();
    let cached = read_text(&cf).filter(|t| t.lines().next() == Some(sum.as_str()));
    let ok = fs::write(sd.join("c.yaml"), SAN_CORE_CFG).is_ok() && fs::write(sd.join("p.yaml"), &all).is_ok();
    if let Some(t) = cached {
        drop = t.lines().nth(1).unwrap_or("").split_whitespace().filter_map(|x| x.parse().ok()).collect();
    } else if ok {
        // indices still in the reduced list, in order: the core reports a position in it
        let mut left: Vec<usize> = (0..px.len()).collect();
        for _ in 0..40 {
            let Some(n) = core_rejects(lay, &sd) else { break };
            let Some(&o) = left.get(n) else { break };
            drop.push(o);
            left.retain(|&x| x != o);
            if fs::write(sd.join("p.yaml"), proxies_doc(px, &drop)).is_err() {
                break;
            }
        }
        let line: Vec<String> = drop.iter().map(|d| d.to_string()).collect();
        let _ = fs::write(&cf, format!("{sum}\n{}\n", line.join(" ")));
    }
    let _ = fs::remove_dir_all(&sd);
    drop
}

// ------------------------------------------------------------------ override script

/// fix17: the profile's FlClash-style override script (const main = (config) => config) on the
/// bundled QuickJS. It runs as uid/gid 9999 (nobody) from a private copy, so it cannot touch the
/// module, the subscriptions or anything else that needs root; 15 s and 128 MB at most.
/// OVERRIDE_NO_DROP=1 (tests) runs it as the caller.
pub fn run_override(lay: &Layout, doc: &Value, script: &Path) -> R<Value> {
    let qjs = lay.bin("qjs");
    if !is_exec(&qjs) {
        return Err("qjs missing".into());
    }
    let no_drop = std::env::var("OVERRIDE_NO_DROP").as_deref() == Ok("1");
    if !no_drop && unsafe { libc::geteuid() } != 0 {
        return Err("cannot drop privileges (not root), script not run".into());
    }
    let base = std::env::var_os("CONCORD_JS_TMP").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/dev"));
    let t = base.join(format!("concord-js.{}", std::process::id()));
    let _ = fs::remove_dir_all(&t);
    let res = (|| -> R<Value> {
        use std::os::unix::fs::PermissionsExt;
        let io = |e: std::io::Error| e.to_string();
        fs::create_dir_all(t.join("o")).map_err(io)?;
        fs::copy(&qjs, t.join("qjs")).map_err(io)?;
        fs::copy(lay.script("override.mjs"), t.join("override.mjs")).map_err(io)?;
        fs::copy(script, t.join("s.js")).map_err(io)?;
        fs::write(t.join("in.json"), json::compact(doc)).map_err(io)?;
        let mode = |p: PathBuf, m: u32| fs::set_permissions(p, fs::Permissions::from_mode(m));
        mode(t.clone(), 0o755).map_err(io)?;
        mode(t.join("qjs"), 0o755).map_err(io)?;
        for f in ["override.mjs", "s.js", "in.json"] {
            mode(t.join(f), 0o644).map_err(io)?;
        }
        mode(t.join("o"), 0o777).map_err(io)?;
        let mut c = Command::new(t.join("qjs"));
        c.args(["--memory-limit", "131072", "--stack-size", "1024", "-m"])
            .arg(t.join("override.mjs"))
            .arg(t.join("in.json"))
            .arg(t.join("s.js"))
            .arg(t.join("o").join("out.json"))
            .env_clear()
            .current_dir(&t);
        if !no_drop {
            use std::os::unix::process::CommandExt;
            unsafe {
                c.pre_exec(|| {
                    let g: libc::gid_t = 9999;
                    if libc::setgroups(1, &g) != 0
                        || libc::setresgid(g, g, g) != 0
                        || libc::setresuid(9999, 9999, 9999) != 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let o = util::run_limited(c, None, Duration::from_secs(15));
        let out = t.join("o").join("out.json");
        if o.code == 0 && nonempty(&out) {
            let v = json::parse(&read_text(&out).unwrap_or_default()).map_err(|e| format!("output: {e}"))?;
            return match v {
                Value::Obj(_) => Ok(v),
                _ => Err("main(config) must return the config object".into()),
            };
        }
        if o.timed_out {
            return Err("timed out after 15 s".into());
        }
        let first = o.stderr.lines().find(|l| !l.trim().is_empty()).unwrap_or("").to_string();
        if first.is_empty() {
            return Err(format!("exit {}", o.code));
        }
        Err(util::redact(&first, &util::token(lay)))
    })();
    let _ = fs::remove_dir_all(&t);
    res
}

fn is_exec(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(p).map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).unwrap_or(false)
}

// ------------------------------------------------------------------ the whole run

/// Build the profile the core runs into `out` (0600). Err is the message of the ERROR line.
pub fn generate(lay: &Layout, out: &Path) -> R<()> {
    let ini = Ini::load(&lay.settings_ini());
    let own = read_text(&lay.profile_yaml()).unwrap_or_default();
    let tpl_path = if own.contains("__SUB_URL__") { lay.profile_yaml() } else { lay.default_template() };
    let _ = fs::create_dir_all(lay.run.join("providers"));

    let cur = util::current_id(lay);
    let mode = if cur.is_empty() {
        "legacy"
    } else if meta_get(lay, &cur, "mode") == "full" {
        "full"
    } else {
        "nodes"
    };
    let src = if cur.is_empty() { None } else { Some(lay.profile_file(&cur, "config.yaml")) };
    let src_ok = src.as_deref().is_some_and(nonempty);
    let tpl = || load(&tpl_path, "template");

    let sub = lay.sub_provider();
    let mut dns_src: Option<PathBuf> = Some(sub.clone());
    let mut base_v = match mode {
        "legacy" => {
            if own.contains("__SUB_URL__") {
                let url = setting(&ini, "SUB_URL", "");
                if !url.is_empty() {
                    base(BaseKind::LegacyUrl, &tpl()?, &url)?
                } else {
                    // fix22: first install, nothing to proxy yet. Start the core DIRECT-only so the
                    // panel (which needs the controller) can be set up and a profile added; that
                    // profile then hot-reloads over this one.
                    let b = base(BaseKind::LegacyDirect, &tpl()?, "")?;
                    warn("WARN: 还没有配置，核心先以直连模式运行；在面板「配置」里添加订阅后自动生效");
                    b
                }
            } else {
                parse(&own, "profile")?
            }
        }
        "nodes" => {
            if let (true, Some(s)) = (src_ok, &src) {
                write600(&sub, &clean(&read_text(s).unwrap_or_default()))?;
                // provider "sub" becomes a local file provider (we download it ourselves)
                base(BaseKind::NodesFile, &tpl()?, "")?
            } else {
                let url = util::cat(&lay.profile_file(&cur, "url"));
                if url.is_empty() {
                    return Err("profile has no downloaded config yet (press update)".into());
                }
                let b = base(BaseKind::NodesUrl, &tpl()?, &url)?;
                warn("WARN: not downloaded yet, the core fetches the subscription itself");
                b
            }
        }
        _ => {
            let Some(s) = src.as_ref().filter(|_| src_ok) else {
                return Err("profile has no downloaded config yet (press update)".into());
            };
            dns_src = None;
            parse(&read_text(s).unwrap_or_default(), "profile")?
        }
    };

    // fix17: the profile's override script
    if !cur.is_empty() {
        let script = lay.profile_file(&cur, "script.js");
        if nonempty(&script) && meta_get(lay, &cur, "script_off") != "1" {
            match run_override(lay, &base_v, &script) {
                Ok(v) => {
                    base_v = v;
                    warn("INFO: override script applied");
                }
                Err(e) => warn(&format!("WARN: 覆写脚本未执行（{e}），配置照常应用")),
            }
        }
    }

    // nodes mode: the provider file as JSON (the core and the dns step read it fast)
    let mut sub_doc: Option<Value> = None;
    if mode == "nodes" && nonempty(&sub) {
        if let Ok(v) = load(&sub, "subscription") {
            let _ = write600(&sub, &json::pretty(&v));
            sub_doc = Some(v);
        }
    }

    // fix16: nodes the core cannot parse are dropped (and taken out of the groups)
    let _ = fs::write(lay.skipped(), "");
    if setting(&ini, "SKIP_BAD_NODES", "1") == "1" {
        let target: Option<&mut Value> = match mode {
            "full" => Some(&mut base_v),
            "nodes" => sub_doc.as_mut(),
            _ => None,
        };
        if let Some(doc) = target {
            let names = sanitize(lay, doc);
            if !names.is_empty() {
                if mode == "nodes" {
                    let _ = write600(&sub, &json::pretty(doc));
                }
                let mut txt = String::new();
                for n in &names {
                    txt.push_str(n);
                    txt.push('\n');
                }
                let _ = fs::write(lay.skipped(), txt);
                let shown: Vec<&str> = names.iter().filter(|n| !n.is_empty()).take(5).map(String::as_str).collect();
                let count = names.iter().filter(|n| !n.is_empty()).count();
                warn(&format!(
                    "WARN: 已跳过 {count} 个核心不支持的节点：{}{}",
                    shown.join("、"),
                    if count > 5 { " 等" } else { "" }
                ));
            }
        }
    }

    // ------------------------------------------------------------ generate
    let ipv6 = opt_get(lay, "IPV6") == "1" || setting(&ini, "IPV6_TPROXY", "0") == "1";
    let sniff = opt_get(lay, "SNIFFER");
    let hm = util::digits(&setting(&ini, "HEALTH_MIN_INTERVAL", "1800"));
    let p = Params {
        mode: mode.to_string(),
        log_level: opt_get(lay, "LOG_LEVEL"),
        ipv6,
        sniffer: sniff.is_empty() || sniff == "1",
        sub_dns: setting(&ini, "SUB_DNS", "") == "1",
        no_sub_dns: std::env::var("NO_SUB_DNS").as_deref() == Ok("1"),
        keepalive: setting(&ini, "KEEPALIVE_TUNE", "1") == "1",
        health_tune: setting(&ini, "HEALTH_TUNE", "1") == "1",
        health_min: if hm.is_empty() { 1800.0 } else { hm.parse().unwrap_or(1800.0) },
        tproxy_port: num_of(&setting(&ini, "TPROXY_PORT", "7893")),
        dns_port: num_of(&setting(&ini, "DNS_PORT", "1153")),
        // the reading concordd dials the controller with (1-65535, else 9090), findings F1-4
        controller_port: f64::from(ini.controller_port()),
        probe_port: num_of(&setting(&ini, "PROBE_PORT", "7894")),
        routing_mark: routing_mark(&setting(&ini, "ROUTING_MARK", "0x2000000")),
        secret: util::token(lay),
        direct_cn: crate::cngate::CnMode::parse(&setting(&ini, "EBPF_DIRECT_CN", "0")),
        // settings.ini (ports, marks, IPv6, hotspot) and the per-app selection (apps)
        ebpf: crate::ebpf::Eb::new(lay).core_section(),
        cnx: crate::cnx::Ctx::from_device(lay, &crate::apps::Sel::from_ini(&ini)),
    };
    let rules_file = if cur.is_empty() { lay.ovr.join("rules") } else { lay.profile_file(&cur, "rules") };
    let rules = if nonempty(&rules_file) { read_text(&rules_file) } else { None };
    let tpl_v = tpl()?;
    let (mut text, mut cn, mut cnx) =
        build(&p, Sources { base: base_v, tpl: &tpl_v, dns_src: dns_src.as_deref(), rules })?;
    // the uids excluded from the CN direct networks (direct-cn-exclude-uid-file), resolved again
    // at every generation; only while direct-cn is active (the core reads it only then). The
    // core takes a missing or unreadable file as "nobody excluded", so when it cannot be written
    // the covered process rules are not covered (X3): strict mode closes the gate on them, loose
    // mode lists them as overridden, instead of letting those apps' CN traffic go direct.
    let xdir = lay.run.join("kited");
    let xf = xdir.join("cn_exclude_uids.txt");
    if cn.active() {
        let w = fs::create_dir_all(&xdir).and_then(|_| util::write_atomic(&xf, cnx.file_text().as_bytes(), 0o644));
        if let Err(e) = w {
            if cnx.uids.is_empty() {
                warn(&format!("WARN: 国内直连排除 uid 未写出：{e}"));
            } else {
                warn(&format!(
                    "WARN: 国内直连排除 uid 未写出：{e}；{} 条进程规则不按 uid 交给核心，按普通规则处理",
                    cnx.rules.len()
                ));
                (text, cn, cnx) = uncover(&text, cn.mode)?;
                let _ = fs::remove_file(&xf);
            }
        }
    }
    if !cn.active() && xf.exists() {
        let _ = fs::remove_file(&xf);
    }
    match cn.mode {
        crate::cngate::CnMode::Strict => {
            if let Err(r) = &cn.gate {
                warn(&format!("WARN: {r}"));
            }
        }
        crate::cngate::CnMode::Loose if !cn.warnings.is_empty() => warn(&format!(
            "WARN: 国内直连（宽松）：国内 IP 在 eBPF 层直连，{} 处规则 / 模式对国内 IP 不再生效：{}",
            cn.warnings.len(),
            cn.warnings[0]
        )),
        _ => {}
    }
    // the core reads the CN lists named in ebpf: (run/kited/cn4.txt, cn6.txt); geo update keeps
    // them fresh, this only writes them when missing (the switch was just turned on)
    if cn.active() {
        let dir = lay.run.join("kited");
        let db = lay.run.join("Country.mmdb");
        if (!dir.join("cn4.txt").is_file() || !dir.join("cn6.txt").is_file()) && db.is_file() {
            if let Err(e) = crate::mmdb::write_cn_lists(&db, &dir) {
                warn(&format!("WARN: 国内直连网段未写出：{e}"));
            }
        }
    }
    if cn.active() && !cnx.rules.is_empty() {
        warn(&format!(
            "INFO: 国内直连：{} 条进程规则按应用 uid 交给核心（{} 个 uid）",
            cnx.rules.len(),
            cnx.uids.len()
        ));
    }
    write600(out, &text)?;
    // the status API's cnDirect (what this profile got; the panel shows the reason)
    let _ = util::write_atomic(
        &lay.run.join(crate::cngate::STATUS_FILE),
        format!("{}\n", cnx.status_json(&cn)).as_bytes(),
        0o644,
    );
    Ok(())
}

/// The generated profile again with no process rule covered by uid exclusion
/// (cnx::apply_uncovered, X3): `text` is build()'s output, its header line kept.
fn uncover(text: &str, mode: crate::cngate::CnMode) -> R<(String, crate::cngate::CnState, crate::cnx::Plan)> {
    let (head, body) = text.split_at(text.find('\n').map_or(0, |i| i + 1));
    let mut m = match json::parse(body) {
        Ok(Value::Obj(m)) => m,
        _ => return Err("generated profile cannot be read back".into()),
    };
    let (cn, cnx) = crate::cnx::apply_uncovered(&mut m, mode);
    Ok((json::pretty_after(head.to_string(), &Value::Obj(m)), cn, cnx))
}

/// `concordd gen OUT`
pub fn main(lay: &Layout, args: &[String]) -> i32 {
    match args {
        [out] => match generate(lay, Path::new(out)) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("ERROR: {e}");
                1
            }
        },
        [cmd, f] if cmd == "check" => match load(Path::new(f), "profile") {
            Ok(v) => {
                let n = v.get("proxies").and_then(Value::as_arr).map(Vec::len).unwrap_or(0);
                println!("{{\"ok\":true,\"proxies\":{n},\"isProfile\":{}}}", is_obj(Some(&v)));
                0
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                1
            }
        },
        [cmd, f] if cmd == "json" => match load(Path::new(f), "profile") {
            Ok(v) => {
                print!("{}", json::pretty(&v));
                0
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                1
            }
        },
        _ => {
            eprintln!("usage: concordd gen OUT | gen check FILE | gen json FILE");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_set_refs_and_drop() {
        assert_eq!(rule_set_refs("rule-set:a,b"), vec!["a", "b"]);
        assert_eq!(rule_set_refs("x rule-set:c] rule-set:d"), vec!["c", "d"]);
        let mut v = yaml::load("nameserver-policy:\n  'rule-set:a': [1.1.1.1]\n  'rule-set:z': [8.8.8.8]\nfallback-filter:\n  geosite: ['rule-set:z', keep]\n").unwrap();
        assert_eq!(drop_rule_sets(&mut v, &["a".into()]), 2);
        assert_eq!(
            json::compact(&v),
            r#"{"nameserver-policy":{"rule-set:a":["1.1.1.1"]},"fallback-filter":{"geosite":["keep"]}}"#
        );
    }

    #[test]
    fn nameserver_detours() {
        assert_eq!(ns_detour("https://dns.google/dns-query#节点选择"), Some("节点选择"));
        assert_eq!(ns_detour("tls://1.1.1.1#PROXY&h3=true"), Some("PROXY"));
        assert_eq!(ns_detour("https://1.1.1.1/dns-query#h3=true"), None);
        assert_eq!(ns_detour("https://1.1.1.1/dns-query#DIRECT"), None);
        assert_eq!(ns_detour("https://1.1.1.1/dns-query#direct&ecs=1.2.3.0/24"), None);
        assert_eq!(ns_detour("223.5.5.5"), None);
        assert_eq!(ns_detour("https://1.1.1.1/dns-query#"), None);
    }

    #[test]
    fn proxied_dns_needs_a_proxy_server_nameserver() {
        let map = |y: &str| yaml::load(y).unwrap().as_obj().unwrap().clone();
        let d = map("nameserver: ['https://dns.google/dns-query#节点选择', 223.5.5.5]\n");
        assert_eq!(proxied_nameserver_without_server_ns(&d).as_deref(), Some("节点选择"));
        let d = map("nameserver: [223.5.5.5]\nfallback: ['tls://8.8.8.8#PROXY']\n");
        assert_eq!(proxied_nameserver_without_server_ns(&d).as_deref(), Some("PROXY"));
        let d = map("nameserver: [223.5.5.5]\nnameserver-policy:\n  'geosite:google': ['https://dns.google/dns-query#谷歌服务']\n");
        assert_eq!(proxied_nameserver_without_server_ns(&d).as_deref(), Some("谷歌服务"));
        let d = map("nameserver-policy:\n  'geosite:google': 'https://dns.google/dns-query#G'\n");
        assert_eq!(proxied_nameserver_without_server_ns(&d).as_deref(), Some("G"));
        // the block names its own: left alone
        let d = map("nameserver: ['https://dns.google/dns-query#节点选择']\nproxy-server-nameserver: [223.5.5.5]\n");
        assert_eq!(proxied_nameserver_without_server_ns(&d), None);
        // nothing through a proxy: nothing to add
        let d = map("nameserver: ['https://223.5.5.5/dns-query', 'https://1.12.12.12/dns-query#DIRECT']\n");
        assert_eq!(proxied_nameserver_without_server_ns(&d), None);
        // an empty list counts as none
        let d = map("nameserver: ['tls://1.1.1.1#P']\nproxy-server-nameserver: []\n");
        assert_eq!(proxied_nameserver_without_server_ns(&d).as_deref(), Some("P"));
        assert!(PROXY_SERVER_NS.iter().all(|s| !s.contains('#') && !s.contains("://")));
    }

    #[test]
    fn marks_and_numbers() {
        assert_eq!(routing_mark("0x2000000"), (0x2000000 | 0x20000) as f64);
        assert_eq!(routing_mark("33554432"), (33554432 | 0x20000) as f64);
        assert_eq!(routing_mark("010"), (8 | 0x20000) as f64);
        assert_eq!(num(Some(&Value::str(" 30 "))), Some(30.0));
        assert_eq!(num(Some(&Value::str("3s"))), None);
    }

    #[test]
    fn drop_nodes_with_groups() {
        let mut v = yaml::load("proxies: [{name: a}, {name: b}, {x: 1}]\nproxy-groups:\n  - {name: G, proxies: [b]}\n  - {name: H, proxies: [a, b, DIRECT]}\n").unwrap();
        assert_eq!(drop_nodes(&mut v, &[1, 2], true), vec!["b", "?"]);
        assert_eq!(
            json::compact(&v),
            r#"{"proxies":[{"name":"a"}],"proxy-groups":[{"name":"G","proxies":["DIRECT"]},{"name":"H","proxies":["a","DIRECT"]}]}"#
        );
    }

    #[test]
    fn json_fast_path_skips_header_comment() {
        let v = parse("# generated\n\n{\"a\": 1}\n", "x").unwrap();
        assert_eq!(json::compact(&v), r#"{"a":1}"#);
        let v = parse("{a: 1, b: [x]}", "x").unwrap();
        assert_eq!(json::compact(&v), r#"{"a":1,"b":["x"]}"#);
    }
}

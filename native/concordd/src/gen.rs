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
use std::process::Command;
use std::time::Duration;

use crate::json::{self, Map, Value};
use crate::paths::Layout;
use crate::settings::{setting, Ini};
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
    pub dns_port: f64,
    pub controller_port: f64,
    pub probe_port: f64,
    pub routing_mark: f64,
    pub secret: String,
    /// the kite-ebpf listener (docs/ebpf-config.md §12; Null: none)
    pub ebpf: Value,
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
    // API-5: a check-only generation for a=options reads the candidate options file
    let f = std::env::var_os(CHECK_OPTIONS_ENV).filter(|v| !v.is_empty()).map(PathBuf::from);
    read_text(&f.unwrap_or_else(|| lay.options())).and_then(|t| kv_get(&t, k)).unwrap_or_default()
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
const LEVELS: &[&str] = &["silent", "error", "warning", "info", "debug"];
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
pub fn build(p: &Params, src: Sources) -> R<String> {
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
    // the eBPF data plane is the `kite-ebpf` listener (docs/ebpf-config.md §2, §12); no top-level
    // `ebpf:` any more, and a profile's own listeners (its `type: ebpf` too) were dropped above
    if let Value::Obj(m) = &p.ebpf {
        if matches!(m.get("type"), Some(Value::Str(t)) if t == "ebpf") {
            let mut ls = match out.get("listeners") {
                Some(Value::Arr(a)) => a.clone(),
                _ => Vec::new(),
            };
            ls.push(p.ebpf.clone());
            out.insert("listeners", Value::Arr(ls));
        }
    }
    for (k, v) in b {
        if DROP.contains(&k.as_str()) {
            continue;
        }
        out.insert(k, v);
    }
    out.insert("sniffer", sniffer);
    out.insert("dns", Value::Obj(dns));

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
    let head = format!("# generated by Concord TProxy ({}) - edit the profile in the panel, not this file\n", p.mode);
    let text = json::pretty_after(head, &Value::Obj(out));
    if from_sub {
        warn("INFO: using the subscription's dns block");
    }
    Ok(text)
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

/// d6: the settings file a check-only generation reads instead of settings.ini (`concordd service
/// check-settings`, run by the panel API before it saves): the settings as the write would leave
/// them. Such a run records nothing for the live profile (mode.rs direct_for_gen, kite-bypass.txt
/// is written only when missing); the profile itself goes to `out`.
pub const CHECK_SETTINGS_ENV: &str = "CONCORD_GEN_CHECK_SETTINGS";

/// API-5: the override/options file a check-only generation reads instead (a=options checks the
/// options as its write would leave them, like settings)
pub const CHECK_OPTIONS_ENV: &str = "CONCORD_GEN_CHECK_OPTIONS";

pub fn check_settings() -> Option<PathBuf> {
    std::env::var_os(CHECK_SETTINGS_ENV).filter(|v| !v.is_empty()).map(PathBuf::from)
}

/// Build the profile the core runs into `out` (0600). Err is the message of the ERROR line.
pub fn generate(lay: &Layout, out: &Path) -> R<()> {
    let check = check_settings();
    let ini = Ini::load(&check.clone().unwrap_or_else(|| lay.settings_ini()));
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
    if mode == "nodes" && nonempty(&sub) {
        if let Ok(v) = load(&sub, "subscription") {
            let _ = write600(&sub, &json::pretty(&v));
        }
    }

    // ------------------------------------------------------------ generate
    // the profile's own mode (subscription / override script; build() keeps it): the default mode
    // when none was chosen in the panel (mode.rs)
    let prof_mode = crate::mode::norm(base_v.get("mode").and_then(Value::as_str).unwrap_or(""));
    // the core speaks IPv6 when the override asks, or when an enabled eBPF path takes IPv6 to it
    // (EBPF_LOCAL_IPV6 / EBPF_SHARED_IPV6; was IPV6_TPROXY, retired in schema 6)
    // (settings::core_ipv6, shared with the options API's IPV6_EFFECTIVE / IPV6_BY_EBPF)
    let ipv6 = crate::settings::core_ipv6(&opt_get(lay, "IPV6"), &ini).0;
    let sniff = opt_get(lay, "SNIFFER");
    let p = Params {
        mode: mode.to_string(),
        log_level: opt_get(lay, "LOG_LEVEL"),
        ipv6,
        sniffer: sniff.is_empty() || sniff == "1",
        sub_dns: setting(&ini, "SUB_DNS", "") == "1",
        no_sub_dns: std::env::var("NO_SUB_DNS").as_deref() == Ok("1"),
        dns_port: num_of(&setting(&ini, "DNS_PORT", "1153")),
        // the reading concordd dials the controller with (1-65535, else 9090), findings F1-4
        controller_port: f64::from(ini.controller_port()),
        probe_port: num_of(&setting(&ini, "PROBE_PORT", "7894")),
        routing_mark: routing_mark(&setting(&ini, "ROUTING_MARK", "0x2000000")),
        secret: util::token(lay),
        // settings.ini (ports, marks, IPv6, hotspot) and the per-app selection (apps)
        ebpf: eb_from_settings(lay, &ini, &prof_mode)?,
    };
    let rules_file = if cur.is_empty() { lay.ovr.join("rules") } else { lay.profile_file(&cur, "rules") };
    let rules = if nonempty(&rules_file) { read_text(&rules_file) } else { None };
    let tpl_v = tpl()?;
    let mut text = build(&p, Sources { base: base_v, tpl: &tpl_v, dns_src: dns_src.as_deref(), rules })?;
    // kite-bypass / kite-cn rule-providers the kite-ebpf listener's bypass-rule-set names (§12)
    if matches!(&p.ebpf, Value::Obj(_)) {
        let ups: Vec<String> = setting(&ini, "DNS_UPSTREAMS", "")
            .split([' ', ','])
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        let (rp, body) = kite_providers(&ups);
        let kb = lay.run.join("providers").join("kite-bypass.txt");
        if check.is_none() || !kb.is_file() {
            if let Err(e) = util::write_atomic(&kb, body.as_bytes(), 0o644) {
                warn(&format!("WARN: kite-bypass 网段未写出：{e}"));
            }
        }
        // kite-cn: MetaCubeX meta-rules-dat geo/geoip/cn.list (NetProxy's geoip/cn), downloaded
        // with the bundled curl by the updater (kitecn.rs; due at once while the file is missing,
        // then daily); gen never waits on the network: until the first download the file is empty
        let cnf = crate::kitecn::file(lay);
        if !cnf.is_file() {
            if let Err(e) = util::write_atomic(&cnf, b"", 0o644) {
                warn(&format!("WARN: kite-cn 网段未写出：{e}"));
            }
        }
        text = with_providers(&text, rp)?;
    }
    write600(out, &text)?;
    Ok(())
}

/// `text` (build()'s output, header line kept) with `rp`'s entries merged into `rule-providers`
fn with_providers(text: &str, rp: Value) -> R<String> {
    let (head, body) = text.split_at(text.find('\n').map_or(0, |i| i + 1));
    let mut m = match json::parse(body) {
        Ok(Value::Obj(m)) => m,
        _ => return Err("generated profile cannot be read back".into()),
    };
    let mut cur = match m.get("rule-providers") {
        Some(Value::Obj(c)) => c.clone(),
        _ => Map::new(),
    };
    if let Value::Obj(add) = rp {
        for (k, v) in add.iter() {
            cur.insert(k.as_str(), v.clone());
        }
    }
    m.insert("rule-providers", Value::Obj(cur));
    Ok(json::pretty_after(head.to_string(), &Value::Obj(m)))
}

/// EbSpec from settings.ini EBPF_* / ROOT_POLICY / APP_MODE / IPV6_FAKE (docs/ebpf-config.md §12;
/// keys missing from settings.ini take settings.def's fresh-install defaults). The per-app lists are
/// resolved by apps.rs::pkg_uids (entries not installed: a WARN line), only when the local path is
/// on (NetProxy: only shared → no uid lookup).
fn eb_spec(lay: &Layout, ini: &Ini) -> EbSpec {
    // gen_value: `setting` with settings.def's default, an empty interface list kept empty (r14 A4-2)
    let sv = |k: &str| crate::settings::gen_value(ini, k);
    let fl = |k: &str| sv(k) == "1";
    let ws =
        |k: &str| -> Vec<String> { sv(k).split([' ', ',']).filter(|s| !s.is_empty()).map(str::to_string).collect() };
    let path = |pre: &str| EbPath {
        enabled: fl(&format!("{pre}_ENABLED")),
        data_plane: sv(&format!("{pre}_DATA_PLANE")),
        dns_mode: sv(&format!("{pre}_DNS_MODE")),
        ipv6: fl(&format!("{pre}_IPV6")),
        bypass_private: fl(&format!("{pre}_BYPASS_PRIVATE_ADDRESS")),
        bypass_cn: fl(&format!("{pre}_BYPASS_CN")),
        bypass_rule_set: ws(&format!("{pre}_BYPASS_RULE_SET")),
        bypass_exclude: ws(&format!("{pre}_BYPASS_EXCLUDE")),
        bypass_port: ws(&format!("{pre}_BYPASS_PORT")).iter().filter_map(|p| p.parse().ok()).collect(),
        bypass_port_range: ws(&format!("{pre}_BYPASS_PORT_RANGE")),
        interface: ws(&format!("{pre}_INTERFACE")),
        cgroup_path: sv(&format!("{pre}_CGROUP_PATH")),
        netns_filter: fl(&format!("{pre}_NETNS_FILTER")),
        bypass_mark: ws(&format!("{pre}_BYPASS_MARK"))
            .iter()
            .filter_map(|w| {
                let (m, k) = w.split_once('/')?;
                Some((hex_or_dec(m)?, hex_or_dec(k)?))
            })
            .collect(),
        allow_default_upstream_interface: fl(&format!("{pre}_ALLOW_DEFAULT_UPSTREAM_INTERFACE")),
        include_source_cidr: ws(&format!("{pre}_INCLUDE_SOURCE_CIDR")),
        exclude_source_cidr: ws(&format!("{pre}_EXCLUDE_SOURCE_CIDR")),
        include_mac_address: ws(&format!("{pre}_INCLUDE_MAC_ADDRESS")),
        exclude_mac_address: ws(&format!("{pre}_EXCLUDE_MAC_ADDRESS")),
    };
    let local = path("EBPF_LOCAL");
    let sel = crate::apps::Sel::from_ini(ini);
    let list = if sel.proxy_mode { &sel.proxy } else { &sel.bypass };
    let mut uids: Vec<u32> = Vec::new();
    let mut pkg_list_err = None;
    if local.enabled {
        // NetProxy resolvePackageUIDs reads the package service only for a non-empty selection and
        // fails the build when it cannot, before any missing-package pass (inbound/applications.go:
        // 113-127,152-164,189-191, runtime.go:168-170): pkg_uids returns that read error (an open
        // that succeeds and a read that fails, EISDIR / EIO, included), with no WARN line
        match crate::apps::pkg_uids(lay, list) {
            Ok((got, missing)) => {
                if !missing.is_empty() {
                    warn(&format!("WARN: 未安装的应用已忽略：{}", missing.join(" ")));
                }
                uids = got.iter().filter_map(|u| u.parse().ok()).collect();
                uids.sort_unstable();
                uids.dedup();
            }
            Err(e) => pkg_list_err = Some(e),
        }
    }
    EbSpec {
        network: ws("EBPF_NETWORK"),
        udp_timeout: num_of(&sv("EBPF_UDP_TIMEOUT")),
        udp_fragment: fl("EBPF_UDP_FRAGMENT"),
        tc_priority: num_of(&sv("EBPF_TC_PRIORITY")),
        fakeip_icmp: sv("EBPF_FAKEIP_ICMP"),
        routing_mark: hex_or_dec(&sv("ROUTING_MARK")).unwrap_or(0x2000000),
        local,
        shared: path("EBPF_SHARED"),
        whitelist: sel.proxy_mode,
        app_list: !list.is_empty(),
        uids,
        pkg_list_err,
        include_android_user: ws("EBPF_LOCAL_INCLUDE_ANDROID_USER").iter().filter_map(|u| u.parse().ok()).collect(),
        root_policy: sv("ROOT_POLICY"),
        fake6: (fl("IPV6_FAKE")).then(|| crate::settings::fake6_configured(ini)),
        direct: false,
    }
}

/// `local.fake6-core-mark`: the mark every core socket carries, the profile's `routing-mark`
/// (`ROUTING_MARK | 0x20000`, see `routing_mark`). Decision (fix/fake6-core-route): the core's own
/// outbound IPv6 never takes concord6; NetProxy dfa0788 has no fake6 and its core egress follows
/// the kernel routes (host/config_validation.go:94-110), so without real IPv6 the core gets
/// ENETUNREACH there as here. Reason: fake6 is for apps (Q6), not for the core.
fn fake6_core_mark(routing_mark: u32) -> u32 {
    routing_mark | 0x20000
}

/// a mark as settings.def writes it: 0x.. hex, else decimal (32 bits)
fn hex_or_dec(s: &str) -> Option<u32> {
    let s = s.trim();
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u32::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

/// p.ebpf: the kite-ebpf listener. A setting it cannot project (Root policy / include-android-user
/// conflicts, fake IPv6 without local IPv6) fails the generation: the core keeps its last profile
/// and the message is the ERROR line (docs/settings-schema-6.md §2.1, §4).
/// `profile_mode`: the profile's own mode; with the panel's saved mode and the Wi-Fi policy it gives
/// the actual mode (mode.rs), and actual mode direct projects dns-mode off (§12.3).
fn eb_from_settings(lay: &Layout, ini: &Ini, profile_mode: &str) -> R<Value> {
    eb_check_settings(ini)?;
    if let Some(w) = fake6_not_projected_warning(ini) {
        warn(w);
    }
    let mut s = eb_spec(lay, ini);
    s.direct = crate::mode::direct_for_gen(&lay.run, ini, profile_mode);
    ebpf_listener(&s)
}

/// B4 (Q11): IPV6_FAKE=1 with the local path off writes no `local.fake6` (ebpf_listener writes local
/// fields only for an enabled path); say so instead of dropping it silently. This is the local-off
/// half of settings::fake6_not_projected_reason (EBPF_LOCAL_IPV6=0 fails the generation instead).
pub const FAKE6_NOT_PROJECTED: &str =
    "WARN: 假 IPv6（IPV6_FAKE=1）未生效：本机路径已关闭（EBPF_LOCAL_ENABLED=0），不写 local.fake6";

fn fake6_not_projected_warning(ini: &Ini) -> Option<&'static str> {
    (crate::settings::gen_value(ini, "IPV6_FAKE") == "1"
        && crate::settings::gen_value(ini, "EBPF_LOCAL_ENABLED") != "1")
        .then_some(FAKE6_NOT_PROJECTED)
}

/// The checks NetProxy BuildWithResolver runs before it builds the inbound (dfa0788
/// src/netproxyd/internal/inbound/runtime.go:150-154), on the settings as gen.rs reads them:
/// validateOuter's root_policy (config.go:156-158) and app mode (:178-180, kite's APP_MODE values
/// and text), then validateSection -> EBPFOptions -> validateEBPF (config.go:273, :225; settings.rs
/// validate_ebpf). The Root user / per-app checks of validateSection (config.go:278-285) follow in
/// ebpf_listener, so a settings error is reported before them, as in NetProxy. A settings.ini edited
/// by hand is caught here; the panel API runs the same checks before it writes.
///
/// §109 package names. Decision: after APP_MODE, PROXY_PACKAGES then BYPASS_PACKAGES are checked
/// entry by entry, both lists whatever the mode, and a bad entry fails generation with the panel
/// API's text. Reference: NetProxy validateOuter's app-list loop (config.go:181-187: ProxyApps,
/// then BypassApps, each `ParsePackageRef`, applications.go:20-51 `validPackageName`). Reason:
/// NetProxy refuses such a config instead of building with it, while gen used to hand the entry to
/// pkg_uids, which only warned "未安装的应用已忽略" and dropped it (a typo silently changed who is
/// proxied). The entry rule stays kite's apps::Entry (bare package allowed, user <= MAX_USER), the
/// one the panel API already enforces (settings.rs Kind::Packages), so a value the panel accepts
/// always generates.
fn eb_check_settings(ini: &Ini) -> R<()> {
    let def = crate::settings::Def::get();
    let value = |k: &str| setting(ini, k, &crate::settings::def_default(crate::settings::DEF, k).unwrap_or_default());
    for k in ["ROOT_POLICY", "APP_MODE", "PROXY_PACKAGES", "BYPASS_PACKAGES"] {
        if let Some(key) = def.key(k) {
            def.validate(key, &value(k))?;
        }
    }
    // a missing key is None (its default), so an empty interface list stays empty (r14 A4-2)
    crate::settings::validate_ebpf_for_gen(&|k: &str| {
        ini.raw(k).map(str::to_string).or_else(|| std::env::var(k).ok())
    })?;
    // d7: the core's include-android-user bound (sing-box config.go:181-185) before the listener
    // is built, so an out-of-range user is not dropped by eb_spec's parse
    if let Some(key) = def.key("EBPF_LOCAL_INCLUDE_ANDROID_USER") {
        def.validate(key, &setting(ini, "EBPF_LOCAL_INCLUDE_ANDROID_USER", ""))?;
    }
    Ok(())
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

/// One eBPF path's saved preferences (settings.ini EBPF_LOCAL_* / EBPF_SHARED_*, docs/ebpf-config.md §12;
/// a field the other path has no key for stays empty)
#[derive(Clone, Debug, Default)]
pub struct EbPath {
    pub enabled: bool,
    pub data_plane: String,
    pub dns_mode: String,
    pub ipv6: bool,
    pub bypass_private: bool,
    pub bypass_cn: bool,
    pub bypass_rule_set: Vec<String>,
    pub bypass_exclude: Vec<String>,
    pub bypass_port: Vec<u16>,
    pub bypass_port_range: Vec<String>,
    /// shared.interface
    pub interface: Vec<String>,
    /// local.cgroup-path (written only with data-plane cgroup)
    pub cgroup_path: String,
    /// local.netns-filter
    pub netns_filter: bool,
    /// local.bypass-mark (EBPF_LOCAL_BYPASS_MARK; ROUTING_MARK is not added)
    pub bypass_mark: Vec<(u32, u32)>,
    /// shared.allow-default-upstream-interface
    pub allow_default_upstream_interface: bool,
    pub include_source_cidr: Vec<String>,
    pub exclude_source_cidr: Vec<String>,
    pub include_mac_address: Vec<String>,
    pub exclude_mac_address: Vec<String>,
}

/// Inputs of the `kite-ebpf` listener projection (§12.1-12.3)
#[derive(Clone, Debug, Default)]
pub struct EbSpec {
    /// EBPF_NETWORK; empty = not written (sing-box: both)
    pub network: Vec<String>,
    pub udp_timeout: f64,
    pub udp_fragment: bool,
    pub tc_priority: f64,
    /// EBPF_FAKEIP_ICMP: off (not written) / reply
    pub fakeip_icmp: String,
    /// ROUTING_MARK as set (the profile's routing-mark; not a bypass-mark)
    pub routing_mark: u32,
    pub local: EbPath,
    pub shared: EbPath,
    /// APP_MODE=proxy (NetProxy whitelist)
    pub whitelist: bool,
    /// the APP_MODE's package list is not empty (with APP_MODE=bypass: per-app selection is on)
    pub app_list: bool,
    /// BYPASS_PACKAGES / PROXY_PACKAGES resolved to uids at start / reload (apps.rs::pkg_uids)
    pub uids: Vec<u32>,
    /// the per-app selection is not empty but packages.list could not be read: generation fails
    /// after the Root / per-app checks (NetProxy validateSection before resolveApplications)
    pub pkg_list_err: Option<String>,
    pub include_android_user: Vec<u32>,
    /// ROOT_POLICY: default / include / exclude
    pub root_policy: String,
    /// IPV6_FAKE=1: the fake IPv6 address (FAKE6, else by FAKE6_PREFER) for local.fake6
    pub fake6: Option<String>,
    /// actual mode is direct: enabled paths project dns-mode off
    pub direct: bool,
}

fn strs(v: &[String]) -> Value {
    Value::Arr(v.iter().map(|s| Value::str(s.clone())).collect())
}

fn uid_list(v: &[u32]) -> Value {
    Value::Arr(v.iter().map(|u| Value::Num(f64::from(*u))).collect())
}

fn eb_path(p: &EbPath, direct: bool, local: bool) -> (Map, bool) {
    let mut m = Map::new();
    if !p.enabled {
        // a disabled path keeps its preferences in settings.ini; runtime writes only this
        m.insert("enabled", Value::Bool(false));
        return (m, false);
    }
    // §12.3: in direct mode the enabled paths take dns-mode off; settings.ini keeps the preference
    let dns = if direct { "off".to_string() } else { p.dns_mode.clone() };
    m.insert("enabled", Value::Bool(true));
    // §12: both paths always name their data plane (socket_assign when unset)
    let dp = if p.data_plane.is_empty() { "socket_assign" } else { p.data_plane.as_str() };
    m.insert("data-plane", Value::str(dp));
    m.insert("dns-mode", Value::str(dns.clone()));
    if local {
        if dp == "cgroup" && !p.cgroup_path.is_empty() {
            m.insert("cgroup-path", Value::str(p.cgroup_path.clone()));
        }
        if p.netns_filter {
            m.insert("netns-filter", Value::Bool(true));
        }
    } else {
        if !p.interface.is_empty() {
            m.insert("interface", strs(&p.interface));
        }
        if p.allow_default_upstream_interface {
            m.insert("allow-default-upstream-interface", Value::Bool(true));
        }
    }
    m.insert("ipv6", Value::Bool(p.ipv6));
    m.insert("bypass-private-address", Value::Bool(p.bypass_private));
    // kite-bypass first, kite-cn with *_BYPASS_CN=1, then the user's rule sets (each once)
    let mut rs = vec!["kite-bypass".to_string()];
    if p.bypass_cn {
        rs.push("kite-cn".into());
    }
    for r in &p.bypass_rule_set {
        if !rs.contains(r) {
            rs.push(r.clone());
        }
    }
    m.insert("bypass-rule-set", strs(&rs));
    if !p.bypass_exclude.is_empty() {
        m.insert("bypass-exclude", strs(&p.bypass_exclude));
    }
    if !local {
        for (k, v) in [
            ("include-source-cidr", &p.include_source_cidr),
            ("exclude-source-cidr", &p.exclude_source_cidr),
            ("include-mac-address", &p.include_mac_address),
            ("exclude-mac-address", &p.exclude_mac_address),
        ] {
            if !v.is_empty() {
                m.insert(k, strs(v));
            }
        }
    }
    if !p.bypass_port.is_empty() {
        m.insert("bypass-port", Value::Arr(p.bypass_port.iter().map(|x| Value::Num(f64::from(*x))).collect()));
    }
    if !p.bypass_port_range.is_empty() {
        m.insert("bypass-port-range", strs(&p.bypass_port_range));
    }
    (m, dns != "off")
}

fn mark_obj(mark: u32, mask: u32) -> Value {
    let mut bm = Map::new();
    bm.insert("mark", Value::Num(f64::from(mark)));
    bm.insert("mask", Value::Num(f64::from(mask)));
    Value::Obj(bm)
}

/// `local.bypass-mark`: only the user's EBPF_LOCAL_BYPASS_MARK; `None` (no key) when empty.
///
/// Decision (fix/cgroup-mark-fallback, both data planes): ROUTING_MARK is never added. Reference:
/// NetProxy dfa0788 never injects a bypass_mark (inbound/ebpf.go validateEBPF / normalizeEBPF,
/// runtime.go BuildWithResolver; its defaults/inbound/android.json, data_plane socket_assign, has
/// none). Reason: the core's own sockets are exempt through the self-bypass on either data plane:
/// every core socket is registered by its cookie (core-patches 0003 → ext socket_hook), and that
/// registry map is the TC backend's `tc_self_sockets` (tc prepare_prod.rs:132-149 =
/// sing-ebpf 57b271b access.go:59-78 PrepareTCWithSelfBypass), which the local egress program
/// checks right after the bypass marks (ebpf-progs tc.rs:1474-1481 = tc.bpf.c:960-963). On the
/// cgroup plane a non-empty mark policy also needs the SO_MARK probe (cgroup_mark_probe.go:22-110,
/// multi-program attach only), which Android 15+ netd refuses with EPERM (cgroup_netd.go:24-31),
/// so the listener could never start.
fn local_bypass_marks(s: &EbSpec) -> Option<Value> {
    let marks: Vec<Value> = s.local.bypass_mark.iter().map(|(m, k)| mark_obj(*m, *k)).collect();
    (!marks.is_empty()).then_some(Value::Arr(marks))
}

/// NetProxy validateRootUsers' text (dfa0788 src/netproxyd/internal/inbound/config.go:303,
/// inbound.root_user_conflict); its `include_android_user` is EBPF_LOCAL_INCLUDE_ANDROID_USER here
const ROOT_USER_CONFLICT: &str = "接管 Root 进程需在原生 include_android_user 中包含 Android 用户 0";

/// `listeners[]` entry `type: ebpf`, `name: kite-ebpf` (docs/ebpf-config.md §12; NetProxy
/// internal/inbound/runtime.go::BuildWithResolver, filters.go::applyRootPolicy, config.go::validateRootUsers)
pub fn ebpf_listener(s: &EbSpec) -> R<Value> {
    let mut l = Map::new();
    l.insert("name", Value::str("kite-ebpf"));
    l.insert("type", Value::str("ebpf"));
    if !s.network.is_empty() {
        l.insert("network", strs(&s.network));
    }
    l.insert("udp-timeout", Value::Num(s.udp_timeout));
    if s.udp_fragment {
        l.insert("udp-fragment", Value::Bool(true));
    }
    l.insert("tc-priority", Value::Num(s.tc_priority));
    if s.fakeip_icmp == "reply" {
        l.insert("fakeip-icmp", Value::str("reply"));
    }
    let (mut local, ldns) = eb_path(&s.local, s.direct, true);
    let (shared, sdns) = eb_path(&s.shared, s.direct, false);
    if s.local.enabled {
        if let Some(marks) = local_bypass_marks(s) {
            local.insert("bypass-mark", marks);
        }
        // NetProxy validateSection (dfa0788 inbound/config.go:278-285): validateRootUsers (:301-305,
        // its text :303) before validateAppFilters (filters.go:12-17), so with both wrong the Root
        // one is reported
        if s.root_policy == "include" && !s.include_android_user.is_empty() && !s.include_android_user.contains(&0) {
            return Err(ROOT_USER_CONFLICT.into());
        }
        // NetProxy validateAppFilters (filters.go:12-17, its text): per-app selection on =
        // APP_MODE=proxy, or bypass with a list
        if !s.include_android_user.is_empty() && (s.whitelist || s.app_list) {
            return Err("共用应用策略与原生 package/user 筛选冲突，请关闭应用策略或清理原生筛选".into());
        }
        if let Some(f6) = &s.fake6 {
            if !s.local.ipv6 {
                return Err("假 IPv6（IPV6_FAKE=1）需要 EBPF_LOCAL_IPV6=1".into());
            }
            local.insert("fake6", Value::str(f6.clone()));
            // fix/fake6-core-route: the core's socket mark (the profile's routing-mark,
            // ROUTING_MARK | 0x20000), so concord6's rule skips the core's own IPv6
            local.insert("fake6-core-mark", Value::Num(f64::from(fake6_core_mark(s.routing_mark))));
        }
        let mut inc: Vec<u32> = Vec::new();
        let mut exc: Vec<u32> = Vec::new();
        let mut exc_range: Vec<String> = Vec::new();
        if s.whitelist {
            inc = s.uids.clone();
            if inc.is_empty() {
                exc_range.push("0:4294967294".into());
            }
        } else {
            exc = s.uids.clone();
        }
        match s.root_policy.as_str() {
            "exclude" => {
                if !exc.contains(&0) {
                    exc.push(0)
                }
            }
            "include" => {
                if (!inc.is_empty() || s.whitelist) && !inc.contains(&0) {
                    inc.push(0);
                }
                exc.retain(|u| *u != 0);
                for r in exc_range.iter_mut() {
                    if let Some(rest) = r.strip_prefix("0:") {
                        *r = format!("1:{rest}");
                    }
                }
            }
            _ => {}
        }
        // NetProxy BuildWithResolver: validateSection (Root users, per-app conflict) runs before
        // resolveApplications, whose package service error fails the build (runtime.go:154,168-170)
        if let Some(e) = &s.pkg_list_err {
            return Err(e.clone());
        }
        if !s.include_android_user.is_empty() {
            local.insert("include-android-user", uid_list(&s.include_android_user));
        }
        if !inc.is_empty() {
            local.insert("include-uid", uid_list(&inc));
        }
        if !exc.is_empty() {
            local.insert("exclude-uid", uid_list(&exc));
        }
        if !exc_range.is_empty() {
            local.insert("exclude-uid-range", strs(&exc_range));
        }
    }
    if ldns || sdns {
        l.insert("dns-hijack", Value::Arr(vec![Value::str("any:53")]));
    }
    l.insert("local", Value::Obj(local));
    l.insert("shared", Value::Obj(shared));
    Ok(Value::Obj(l))
}

/// A RESERVED4 / RESERVED6 entry that lies inside one of sing-box's private destination prefixes
/// (core-ebpf config `EBPF_PRIVATE_DESTINATION_PREFIXES`, e04d310 action_policy.go:102-116): the
/// path's `bypass-private-address` decides it, so it stays out of kite-bypass.
fn in_private_destinations(entry: &str) -> bool {
    let Ok(e) = core_ebpf_config::Prefix::parse(entry) else { return false };
    core_ebpf_config::action_policy::EBPF_PRIVATE_DESTINATION_PREFIXES.iter().any(|p| {
        let p = core_ebpf_config::Prefix::must(p);
        p.bits() <= e.bits() && p.contains(&e.addr())
    })
}

/// `rule-providers` kite-bypass (DNS_UPSTREAMS + settings.def RESERVED4 / RESERVED6 outside the
/// private destinations) and kite-cn, as ipcidr text files.
///
/// Decision (fix/audit-config-bypass-private): the RESERVED4 / RESERVED6 entries inside sing-box's
/// private destination list (all 13 of it: 0/8 10/8 100.64/10 127/8 169.254/16 172.16/12 192.168/16
/// 224/4 ::/128 ::1/128 fc00::/7 fe80::/10 ff00::/8) are left out of kite-bypass; the rest
/// (192.0.0.0/24, 240.0.0.0/4, 100::/64, 2001:db8::/32) and DNS_UPSTREAMS stay. Reference: NetProxy
/// dfa0788 src/defaults/inbound/android.json (bypass_private_address per path, bypass_rule_set only
/// geoip/cn), sing-box e04d310 protocol/ebpf/action_policy.go:102-116, :141-142, :166-167 (the private
/// prefixes are pass decisions only when that path's bypass_private_address is on). Reason:
/// kite-bypass is named by both paths whatever their switch, and RESERVED4 / RESERVED6 held every
/// private prefix, so EBPF_LOCAL_BYPASS_PRIVATE_ADDRESS=0 / EBPF_SHARED_BYPASS_PRIVATE_ADDRESS=0 did
/// nothing: LAN and other private destinations still went direct. The mandatory safety bypass
/// (0/8, 127/8, 224/4, ::, ::1, ::ffff:0:0/104, ff00::/8) is in the data plane itself.
pub fn kite_providers(dns_upstreams: &[String]) -> (Value, String) {
    let mut rp = Map::new();
    for n in ["kite-bypass", "kite-cn"] {
        let mut m = Map::new();
        m.insert("type", Value::str("file"));
        m.insert("behavior", Value::str("ipcidr"));
        m.insert("format", Value::str("text"));
        m.insert("path", Value::str(format!("./providers/{n}.txt")));
        rp.insert(n, Value::Obj(m));
    }
    let mut body: Vec<String> = Vec::new();
    for u in dns_upstreams {
        let h = u.trim().trim_start_matches("udp://").trim_start_matches("tcp://");
        let h = h.split(':').next().unwrap_or("");
        if h.parse::<std::net::IpAddr>().is_ok() {
            body.push(if h.contains(':') { format!("{h}/128") } else { format!("{h}/32") });
        }
    }
    // settings.def @list RESERVED4 / RESERVED6 (docs/settings-schema-6.md §2.2)
    for l in ["RESERVED4", "RESERVED6"] {
        let v = crate::settings::def_list(crate::settings::DEF, l).unwrap_or_default();
        body.extend(v.split_whitespace().filter(|e| !in_private_destinations(e)).map(str::to_string));
    }
    (Value::Obj(rp), body.join("\n") + "\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> EbSpec {
        EbSpec {
            network: vec!["tcp".into(), "udp".into()],
            udp_timeout: 300.0,
            tc_priority: 1.0,
            routing_mark: 0x2000000,
            local: EbPath {
                enabled: true,
                data_plane: "socket_assign".into(),
                dns_mode: "respect_policy".into(),
                ipv6: true,
                bypass_private: true,
                bypass_cn: true,
                ..Default::default()
            },
            shared: EbPath {
                enabled: false,
                dns_mode: "hijack".into(),
                interface: vec!["wlan2".into()],
                ..Default::default()
            },
            root_policy: "default".into(),
            ..Default::default()
        }
    }

    #[test]
    fn gen_ebpf_listener_defaults() {
        let v = json::compact(&ebpf_listener(&spec()).unwrap());
        assert!(v.contains(r#""name":"kite-ebpf","type":"ebpf""#), "{v}");
        assert!(v.contains(r#""shared":{"enabled":false}"#), "{v}");
        assert!(v.contains(r#""data-plane":"socket_assign""#), "{v}");
        assert!(v.contains(r#""bypass-rule-set":["kite-bypass","kite-cn"]"#), "{v}");
        assert!(v.contains(r#""dns-hijack":["any:53"]"#), "{v}");
    }

    /// fix/cgroup-mark-fallback: the cgroup data plane gets no ROUTING_MARK (NetProxy writes no
    /// bypass_mark, so the cgroup SO_MARK probe never runs); the user's marks are still written.
    #[test]
    fn gen_cgroup_plane_has_no_routing_mark() {
        let mut s = spec();
        s.local.data_plane = "cgroup".into();
        let v = json::compact(&ebpf_listener(&s).unwrap());
        assert!(v.contains(r#""data-plane":"cgroup""#), "{v}");
        assert!(!v.contains("bypass-mark"), "{v}");
        s.local.bypass_mark = vec![(0x100, 0x100)];
        let v = json::compact(&ebpf_listener(&s).unwrap());
        assert!(v.contains(r#""bypass-mark":[{"mark":256,"mask":256}]"#), "{v}");
    }

    /// fix/cgroup-mark-fallback: socket_assign gets no ROUTING_MARK either. NetProxy dfa0788
    /// writes no bypass_mark on its default socket_assign plane (defaults/inbound/android.json:18,
    /// inbound/ebpf.go and runtime.go never set one); the core's sockets are exempt through the
    /// cookie self-bypass the TC local egress program checks (tc.bpf.c:960-963, access.go:59-78).
    #[test]
    fn gen_socket_assign_plane_has_no_routing_mark() {
        let mut s = spec();
        assert_eq!(s.local.data_plane, "socket_assign");
        let v = json::compact(&ebpf_listener(&s).unwrap());
        assert!(v.contains(r#""data-plane":"socket_assign""#), "{v}");
        assert!(!v.contains("bypass-mark"), "{v}");
        assert!(!v.contains("33554432"), "{v}");
        s.local.bypass_mark = vec![(0x100, 0x100), (0x10, 0x30)];
        let v = json::compact(&ebpf_listener(&s).unwrap());
        assert!(v.contains(r#""bypass-mark":[{"mark":256,"mask":256},{"mark":16,"mask":48}]"#), "{v}");
    }

    /// B4 (Q11): the warning exactly when IPV6_FAKE=1 is not projected, and the listener then has no
    /// local.fake6 (the local path is off). No upstream counterpart (NetProxy dfa0788 has no fake6).
    #[test]
    fn gen_fake6_with_local_off_warns() {
        let ini = Ini::parse("IPV6_FAKE=1\nEBPF_LOCAL_ENABLED=0\nEBPF_SHARED_ENABLED=1\n");
        assert_eq!(fake6_not_projected_warning(&ini), Some(FAKE6_NOT_PROJECTED));
        assert!(!crate::settings::fake6_projected(&ini));
        assert_eq!(fake6_not_projected_warning(&Ini::parse("IPV6_FAKE=1\n")), None);
        assert_eq!(fake6_not_projected_warning(&Ini::parse("IPV6_FAKE=0\nEBPF_LOCAL_ENABLED=0\n")), None);
        // §261: an empty EBPF_LOCAL_ENABLED is settings.def's default (1) for eb_spec, so it is
        // projected and there is no warning (the predicate reads what gen reads).
        let empty = Ini::parse("IPV6_FAKE=1\nEBPF_LOCAL_ENABLED=\n");
        assert!(crate::settings::fake6_projected(&empty));
        assert_eq!(fake6_not_projected_warning(&empty), None);
        let d = std::env::temp_dir().join(format!("concordd-gen-f6off-{}", std::process::id()));
        let _ = fs::create_dir_all(&d);
        let lay = Layout::at(d.clone(), |_, v| PathBuf::from(v));
        let v = json::compact(&ebpf_listener(&eb_spec(&lay, &ini)).unwrap());
        assert!(!v.contains("fake6"), "{v}");
        let _ = fs::remove_dir_all(&d);
    }

    /// The reported device's settings (EBPF_LOCAL_DATA_PLANE=socket_assign, IPV6_FAKE=1,
    /// EBPF_LOCAL_IPV6=1, quoted as the panel writes them) give a socket_assign local plane with
    /// no bypass-mark, so the core's cgroup SO_MARK probe (only PrepareCgroup runs it) cannot run
    /// from this profile. NetProxy dfa0788 src/defaults/inbound/android.json:18 (data_plane
    /// socket_assign, no bypass_mark).
    #[test]
    fn gen_device_socket_assign_settings_never_reach_cgroup() {
        let d = std::env::temp_dir().join(format!("concordd-gen-dev-{}", std::process::id()));
        let _ = fs::create_dir_all(&d);
        let lay = Layout::at(d.clone(), |_, v| PathBuf::from(v));
        let ini = "EBPF_LOCAL_DATA_PLANE=\"socket_assign\"\nIPV6_FAKE=\"1\"\nEBPF_LOCAL_IPV6=\"1\"\n";
        let s = eb_spec(&lay, &Ini::parse(ini));
        assert_eq!(s.local.data_plane, "socket_assign");
        let v = json::compact(&ebpf_listener(&s).unwrap());
        // shared is off by default, so the one data-plane is local's
        assert!(v.contains(r#""data-plane":"socket_assign""#), "{v}");
        assert!(!v.contains(r#""data-plane":"cgroup""#) && !v.contains("cgroup-path"), "{v}");
        assert!(!v.contains("bypass-mark"), "{v}");
        assert!(v.contains(r#""fake6":"fd00:c0c0::1""#), "{v}");
        // fix/fake6-core-route: the core's mark rides along (default ROUTING_MARK 0x2000000)
        assert!(v.contains(r#""fake6-core-mark":33685504"#), "{v}");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn gen_settings_to_listener_defaults() {
        let d = std::env::temp_dir().join(format!("concordd-gen-eb-{}", std::process::id()));
        let _ = fs::create_dir_all(&d);
        let lay = Layout::at(d.clone(), |_, v| PathBuf::from(v));
        // an empty settings.ini: every EBPF_* key falls back to settings.def
        let s = eb_spec(&lay, &Ini::parse(""));
        assert!(!s.shared.enabled && s.local.enabled, "{s:?}");
        assert!(s.local.ipv6 && s.shared.ipv6 && s.local.bypass_cn && s.shared.bypass_cn, "{s:?}");
        assert!(!s.direct);
        let v = json::compact(&ebpf_listener(&s).unwrap());
        assert!(v.contains(r#""shared":{"enabled":false}"#), "{v}");
        assert!(v.contains(r#""ipv6":true"#) && v.contains(r#""bypass-rule-set":["kite-bypass","kite-cn"]"#), "{v}");
        // a key that is set wins over the default
        assert_eq!(s.root_policy, "include");
        assert_eq!(s.network, vec!["tcp".to_string(), "udp".to_string()]);
        assert_eq!((s.udp_timeout, s.tc_priority, s.routing_mark), (300.0, 1.0, 0x2000000));
        // fix/cgroup-mark-fallback: ROUTING_MARK is no bypass-mark (NetProxy writes none)
        assert!(!v.contains("bypass-mark"), "{v}");
        assert!(s.fake6.is_none());
        // r14 A4-2: a missing interface key is settings.def's wlan2, an empty one an empty list
        assert_eq!(s.shared.interface, vec!["wlan2".to_string()]);
        let e = eb_spec(&lay, &Ini::parse("EBPF_SHARED_INTERFACE=\"\"\n"));
        assert!(e.shared.interface.is_empty(), "{e:?}");
        let f = eb_spec(&lay, &Ini::parse("IPV6_FAKE=1\nFAKE6_PREFER=ipv6\n"));
        assert_eq!(f.fake6.as_deref(), Some("2001:db8:c0c0::1"));
        let m = eb_spec(&lay, &Ini::parse("EBPF_LOCAL_BYPASS_MARK=\"0x100/0x100 16/0xff\"\n"));
        assert_eq!(m.local.bypass_mark, vec![(0x100, 0x100), (16, 0xff)]);
        let s = eb_spec(&lay, &Ini::parse("EBPF_LOCAL_IPV6=0\nEBPF_LOCAL_BYPASS_CN=0\n"));
        let v = json::compact(&ebpf_listener(&s).unwrap());
        assert!(v.contains(r#""ipv6":false"#) && v.contains(r#""bypass-rule-set":["kite-bypass"]"#), "{v}");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn gen_kite_providers_merge() {
        let (rp, bypass) = kite_providers(&["223.5.5.5".into(), "udp://[2400:3200::1]:53".into()]);
        let rp = json::compact(&rp);
        assert!(
            rp.contains(r#""path":"./providers/kite-bypass.txt""#)
                && rp.contains(r#""path":"./providers/kite-cn.txt""#),
            "{rp}"
        );
        // private reserved ranges are left to bypass-private-address (fix/audit-config-bypass-private)
        assert!(bypass.starts_with("223.5.5.5/32\n") && bypass.contains("192.0.0.0/24\n"), "{bypass}");
        assert!(!bypass.contains("10.0.0.0/8\n"), "{bypass}");
    }

    #[test]
    fn gen_direct_projects_dns_off() {
        let mut s = spec();
        s.direct = true;
        let v = json::compact(&ebpf_listener(&s).unwrap());
        assert!(v.contains(r#""dns-mode":"off""#) && !v.contains("dns-hijack"), "{v}");
    }

    #[test]
    fn gen_empty_whitelist_takes_nothing() {
        let mut s = spec();
        s.whitelist = true;
        let v = json::compact(&ebpf_listener(&s).unwrap());
        assert!(v.contains(r#""exclude-uid-range":["0:4294967294"]"#) && !v.contains("include-uid"), "{v}");
    }

    /// N1-d / N1-d2: a per-app selection whose packages.list cannot be read (missing, or a directory:
    /// open succeeds, read fails) fails generation, after the Root / per-app checks (NetProxy
    /// inbound/applications.go:113-127,152-164,189-191 parsePackageUIDCommandResult;
    /// runtime.go:154,168-170 validateSection before resolveApplications)
    #[test]
    fn gen_unreadable_package_list_fails_like_netproxy() {
        let d = std::env::temp_dir().join(format!("concordd-gen-pkgerr-{}", std::process::id()));
        let _ = fs::create_dir_all(&d);
        let gone = d.join("no-packages.list");
        let lay = Layout::at(d.clone(), |k, v| if k == "CONCORD_PKG_LIST" { gone.clone() } else { PathBuf::from(v) });
        // a selection, local on: the error is kept (applications.go:152-159)
        let s = eb_spec(&lay, &Ini::parse("APP_MODE=bypass\nBYPASS_PACKAGES=com.a\n"));
        let e = s.pkg_list_err.clone().expect("unreadable packages.list is an error");
        assert!(e.starts_with("读取 Android 应用 UID 失败: ") && e.contains("no-packages.list"), "{e}");
        assert_eq!(ebpf_listener(&s).unwrap_err(), e);
        // proxy mode too (whitelist would otherwise take nothing and hide the failure)
        let s = eb_spec(&lay, &Ini::parse("APP_MODE=proxy\nPROXY_PACKAGES=com.a\n"));
        assert!(s.pkg_list_err.is_some());
        // no selection: NetProxy resolveApplications skips the package service (runtime.go:240)
        assert!(eb_spec(&lay, &Ini::parse("APP_MODE=proxy\n")).pkg_list_err.is_none());
        assert!(eb_spec(&lay, &Ini::parse("APP_MODE=bypass\n")).pkg_list_err.is_none());
        // only shared: no lookup (runtime.go:166-167)
        let s = eb_spec(&lay, &Ini::parse("EBPF_LOCAL_ENABLED=0\nEBPF_SHARED_ENABLED=1\nBYPASS_PACKAGES=com.a\n"));
        assert!(s.pkg_list_err.is_none());
        // N1-d2: packages.list is a directory: open succeeds, read fails (EISDIR) -> still an error
        fs::create_dir_all(&gone).unwrap();
        let s = eb_spec(&lay, &Ini::parse("APP_MODE=bypass\nBYPASS_PACKAGES=com.a\n"));
        let e = s.pkg_list_err.clone().expect("a packages.list directory is an error");
        assert!(e.starts_with("读取 Android 应用 UID 失败: ") && e.contains("no-packages.list"), "{e}");
        assert!(s.uids.is_empty());
        assert_eq!(ebpf_listener(&s).unwrap_err(), e);
        fs::remove_dir_all(&gone).unwrap();
        // a readable list: no error
        fs::write(&gone, "com.a 10123 0 /data/user/0/com.a default 3003\n").unwrap();
        let s = eb_spec(&lay, &Ini::parse("APP_MODE=bypass\nBYPASS_PACKAGES=com.a\n"));
        assert!(s.pkg_list_err.is_none() && ebpf_listener(&s).is_ok(), "{s:?}");
        let _ = fs::remove_dir_all(&d);
        // the Root user check comes first (config.go:279-281 inside validateSection)
        let mut s = spec();
        s.pkg_list_err = Some("pkg".into());
        s.root_policy = "include".into();
        s.include_android_user = vec![10];
        assert!(ebpf_listener(&s).unwrap_err().contains("Android 用户 0"));
        // so does the per-app conflict (config.go:283-284)
        let mut s = spec();
        s.pkg_list_err = Some("pkg".into());
        s.app_list = true;
        s.include_android_user = vec![0];
        assert_ne!(ebpf_listener(&s).unwrap_err(), "pkg");
    }

    /// gen runs NetProxy BuildWithResolver's settings checks (runtime.go:150-154): validateOuter
    /// root_policy (config.go:156-158), then validateEBPF (config.go:273 -> :225, ebpf.go:13-71),
    /// before the Root user / per-app checks (config.go:278-285) and the package lookup
    #[test]
    fn gen_checks_settings_like_netproxy_build() {
        let ok = |t: &str| eb_check_settings(&Ini::parse(t));
        assert_eq!(ok(""), Ok(()), "the shipped defaults");
        // config.go:156-158
        assert_eq!(ok("ROOT_POLICY=all\n").unwrap_err(), "Root 进程策略只能是 default、include 或 exclude");
        // kite APP_MODE (config.go:178-180 with kite's values)
        assert_eq!(ok("APP_MODE=whitelist\n").unwrap_err(), "APP_MODE 只能是 bypass 或 proxy");
        // validateOuter before validateSection
        assert_eq!(
            ok("ROOT_POLICY=all\nEBPF_LOCAL_ENABLED=0\n").unwrap_err(),
            "Root 进程策略只能是 default、include 或 exclude"
        );
        // ebpf.go:14-17, :47-49 (were only checked by the panel API)
        assert_eq!(ok("EBPF_LOCAL_ENABLED=0\n").unwrap_err(), "本机或共享网络至少需要启用一条 eBPF 数据路径");
        assert_eq!(
            ok("EBPF_SHARED_ENABLED=1\nEBPF_SHARED_INTERFACE=\" \"\n").unwrap_err(),
            "启用共享网络时至少需要一个下游接口"
        );
        // r14 A4-2: an empty interface list is empty, not wlan2 (NetProxy ebpf.go:47-49); a missing
        // key is the default wlan2, and eb_spec reads it the same way
        for empty in ["EBPF_SHARED_INTERFACE=\n", "EBPF_SHARED_INTERFACE=\"\"\n"] {
            assert_eq!(
                ok(&format!("EBPF_SHARED_ENABLED=1\n{empty}")).unwrap_err(),
                "启用共享网络时至少需要一个下游接口",
                "{empty:?}"
            );
        }
        assert_eq!(ok("EBPF_SHARED_ENABLED=1\n"), Ok(()));
        // ebpf.go:18-20: EBPF_UDP_TIMEOUT is not editable, only a hand edit sets it
        assert_eq!(ok("EBPF_UDP_TIMEOUT=2\n").unwrap_err(), "UDP 会话超时不能小于 5 秒");
        assert_eq!(ok("EBPF_UDP_TIMEOUT=0\n"), Ok(()));
        // ebpf.go:25-28, :61-68
        assert_eq!(ok("EBPF_LOCAL_DATA_PLANE=tc\n").unwrap_err(), "本机数据平面只能是 socket_assign 或 cgroup");
        assert_eq!(ok("EBPF_SHARED_EXCLUDE_MAC_ADDRESS=aa\n").unwrap_err(), "MAC 筛选必须是 EUI-48 地址");
        // empty = settings.def's default, as eb_spec reads it
        assert_eq!(ok("EBPF_LOCAL_DATA_PLANE=\"\"\nROOT_POLICY=\n"), Ok(()));
        // the generation stops there: before the Root user check (config.go:279-281) and the
        // package lookup (runtime.go:168-170)
        let d = std::env::temp_dir().join(format!("concordd-gen-check-{}", std::process::id()));
        let _ = fs::create_dir_all(&d);
        let gone = d.join("no-packages.list");
        let lay = Layout::at(d.clone(), |k, v| if k == "CONCORD_PKG_LIST" { gone.clone() } else { PathBuf::from(v) });
        let ini = Ini::parse(
            "EBPF_UDP_TIMEOUT=2\nROOT_POLICY=include\nEBPF_LOCAL_INCLUDE_ANDROID_USER=10\nBYPASS_PACKAGES=com.a\n",
        );
        assert_eq!(eb_from_settings(&lay, &ini, "rule").unwrap_err(), "UDP 会话超时不能小于 5 秒");
        let ini = Ini::parse("ROOT_POLICY=include\nEBPF_LOCAL_INCLUDE_ANDROID_USER=10\n");
        assert!(eb_from_settings(&lay, &ini, "rule").unwrap_err().contains("Android 用户 0"));
        let _ = fs::remove_dir_all(&d);
    }

    /// N1-b: gen refuses a cgroup path NetProxy validateEBPF refuses (inbound/ebpf.go:29-31), with
    /// its text, before the listener is built (runtime.go:150-154 -> config.go:273); the listener
    /// used to drop such a path silently (ebpf_listener writes cgroup-path only with cgroup)
    #[test]
    fn n1b_gen_refuses_netproxy_invalid_cgroup_path() {
        let ok = |t: &str| eb_check_settings(&Ini::parse(t));
        let bad = "本机 cgroup 路径必须为绝对路径且使用 cgroup 数据平面";
        assert_eq!(
            ok("EBPF_LOCAL_CGROUP_PATH=/sys/fs/cgroup\nEBPF_LOCAL_DATA_PLANE=socket_assign\n").unwrap_err(),
            bad
        );
        assert_eq!(ok("EBPF_LOCAL_CGROUP_PATH=/sys/fs/cgroup\n").unwrap_err(), bad);
        assert_eq!(ok("EBPF_LOCAL_CGROUP_PATH=cg\nEBPF_LOCAL_DATA_PLANE=cgroup\n").unwrap_err(), bad);
        assert_eq!(ok("EBPF_LOCAL_CGROUP_PATH=/sys/fs/cgroup\nEBPF_LOCAL_DATA_PLANE=cgroup\n"), Ok(()));
        assert_eq!(ok("EBPF_LOCAL_CGROUP_PATH=\"\"\n"), Ok(()));
    }

    /// d7: an include-android-user above sing-box's maxAndroidUserID (config.go:181-185) fails the
    /// generation with the core's text instead of being dropped by eb_spec's parse
    #[test]
    fn d7_gen_refuses_android_user_above_42948() {
        let ok = |t: &str| eb_check_settings(&Ini::parse(t));
        assert_eq!(ok("EBPF_LOCAL_INCLUDE_ANDROID_USER=\"0 42948\"\n"), Ok(()));
        assert_eq!(
            ok("EBPF_LOCAL_INCLUDE_ANDROID_USER=\"0 42949\"\n").unwrap_err(),
            "invalid include-android-user: 42949"
        );
        assert_eq!(
            ok("EBPF_LOCAL_INCLUDE_ANDROID_USER=4294967295\n").unwrap_err(),
            "invalid include-android-user: 4294967295"
        );
    }

    /// §109: NetProxy validateOuter checks ProxyApps then BypassApps with ParsePackageRef
    /// (config.go:181-187, applications.go:20-51), after the app mode (:178-180) and before
    /// validateSection's eBPF checks (:273); gen refuses a bad entry instead of ignoring it
    #[test]
    fn gen_checks_package_names_like_netproxy_validate_outer() {
        let ok = |t: &str| eb_check_settings(&Ini::parse(t));
        assert_eq!(ok("BYPASS_PACKAGES=\"com.a 0:com.b 10:com.b_c.D9\"\nPROXY_PACKAGES=\n"), Ok(()));
        let bad = "BYPASS_PACKAGES 每项要是 包名 或 用户ID:包名";
        for v in ["x:com.a", ":com.a", "10:", "21474:com.a", "com.a 0:"] {
            assert_eq!(ok(&format!("BYPASS_PACKAGES=\"{v}\"\n")).unwrap_err(), bad, "{v}");
        }
        assert_eq!(ok("BYPASS_PACKAGES=com-a\n").unwrap_err(), "BYPASS_PACKAGES 含不允许的字符");
        // both lists, whatever APP_MODE selects (config.go:181 ranges over both)
        assert_eq!(
            ok("APP_MODE=bypass\nPROXY_PACKAGES=x:com.a\n").unwrap_err(),
            "PROXY_PACKAGES 每项要是 包名 或 用户ID:包名"
        );
        // ProxyApps before BypassApps
        assert_eq!(
            ok("PROXY_PACKAGES=x:a\nBYPASS_PACKAGES=y:b\n").unwrap_err(),
            "PROXY_PACKAGES 每项要是 包名 或 用户ID:包名"
        );
        // after the app mode, before validateEBPF
        assert_eq!(ok("APP_MODE=whitelist\nBYPASS_PACKAGES=x:a\n").unwrap_err(), "APP_MODE 只能是 bypass 或 proxy");
        assert_eq!(ok("BYPASS_PACKAGES=x:a\nEBPF_UDP_TIMEOUT=2\n").unwrap_err(), bad);
        // the generation stops there, before the package lookup that used to drop the entry
        let d = std::env::temp_dir().join(format!("concordd-gen-pkgcheck-{}", std::process::id()));
        let _ = fs::create_dir_all(&d);
        let pl = d.join("packages.list");
        fs::write(&pl, "com.a 10123 0 /data/user/0/com.a default:targetSdkVersion=34 3003 0 1\n").unwrap();
        let lay = Layout::at(d.clone(), |k, v| if k == "CONCORD_PKG_LIST" { pl.clone() } else { PathBuf::from(v) });
        let ini = Ini::parse("APP_MODE=bypass\nBYPASS_PACKAGES=\"com.a x:com.b\"\n");
        assert_eq!(eb_from_settings(&lay, &ini, "rule").unwrap_err(), bad);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn gen_root_policy() {
        // include + empty whitelist: only Root
        let mut s = spec();
        s.whitelist = true;
        s.root_policy = "include".into();
        let v = json::compact(&ebpf_listener(&s).unwrap());
        assert!(v.contains(r#""include-uid":[0]"#) && v.contains(r#""exclude-uid-range":["1:4294967294"]"#), "{v}");
        // include + blacklist: 0 leaves exclude-uid, include stays empty
        let mut s = spec();
        s.uids = vec![0, 10123];
        s.root_policy = "include".into();
        let v = json::compact(&ebpf_listener(&s).unwrap());
        assert!(v.contains(r#""exclude-uid":[10123]"#) && !v.contains("include-uid"), "{v}");
        // exclude
        let mut s = spec();
        s.root_policy = "exclude".into();
        let v = json::compact(&ebpf_listener(&s).unwrap());
        assert!(v.contains(r#""exclude-uid":[0]"#), "{v}");
        // include with include-android-user lacking 0
        let mut s = spec();
        s.root_policy = "include".into();
        s.include_android_user = vec![10];
        assert!(ebpf_listener(&s).unwrap_err().contains("Android 用户 0"));
        // include-android-user mixed with per-app lists
        let mut s = spec();
        s.uids = vec![10123];
        s.app_list = true;
        s.include_android_user = vec![0];
        assert_eq!(
            ebpf_listener(&s).unwrap_err(),
            "共用应用策略与原生 package/user 筛选冲突，请关闭应用策略或清理原生筛选"
        );
        // both wrong: the Root check first (NetProxy inbound/config.go:278-285)
        s.root_policy = "include".into();
        s.include_android_user = vec![10];
        // NetProxy's text word for word (inbound/config.go:303)
        assert_eq!(ebpf_listener(&s).unwrap_err(), "接管 Root 进程需在原生 include_android_user 中包含 Android 用户 0");
        // whitelist (APP_MODE=proxy) counts as per-app selection too
        let mut s = spec();
        s.whitelist = true;
        s.include_android_user = vec![0];
        assert_eq!(
            ebpf_listener(&s).unwrap_err(),
            "共用应用策略与原生 package/user 筛选冲突，请关闭应用策略或清理原生筛选"
        );
        // include-android-user alone (no list, bypass mode) is projected
        let mut s = spec();
        s.include_android_user = vec![0, 10];
        let v = json::compact(&ebpf_listener(&s).unwrap());
        assert!(v.contains(r#""include-android-user":[0,10]"#), "{v}");
    }

    #[test]
    fn gen_listener_projects_every_field() {
        let mut s = spec();
        s.network = vec![];
        s.udp_fragment = true;
        s.fakeip_icmp = "reply".into();
        s.local.data_plane = "cgroup".into();
        s.local.cgroup_path = "/sys/fs/cgroup/x".into();
        s.local.netns_filter = true;
        s.local.bypass_mark = vec![(0x100, 0x100)];
        s.local.bypass_exclude = vec!["10.1.0.0/16".into()];
        s.local.bypass_port = vec![123];
        s.local.bypass_port_range = vec!["1000:2000".into()];
        s.local.bypass_rule_set = vec!["kite-cn".into(), "mine".into()];
        s.fake6 = Some("fd00:c0c0::1".into());
        s.shared = EbPath {
            enabled: true,
            data_plane: String::new(),
            dns_mode: "hijack".into(),
            interface: vec!["wlan2".into()],
            allow_default_upstream_interface: true,
            include_source_cidr: vec!["192.168.43.0/24".into()],
            exclude_mac_address: vec!["aa:bb:cc:dd:ee:ff".into()],
            // local-only fields are not written for shared
            cgroup_path: "/x".into(),
            netns_filter: true,
            ..Default::default()
        };
        let v = json::compact(&ebpf_listener(&s).unwrap());
        assert!(!v.contains(r#""network""#), "{v}");
        for want in [
            r#""udp-fragment":true"#,
            r#""fakeip-icmp":"reply""#,
            r#""data-plane":"cgroup","dns-mode":"respect_policy","cgroup-path":"/sys/fs/cgroup/x","netns-filter":true"#,
            r#""bypass-rule-set":["kite-bypass","kite-cn","mine"]"#,
            r#""bypass-exclude":["10.1.0.0/16"]"#,
            r#""bypass-port":[123]"#,
            r#""bypass-port-range":["1000:2000"]"#,
            // cgroup: no ROUTING_MARK, only EBPF_LOCAL_BYPASS_MARK (fix/cgroup-mark-fallback)
            r#""bypass-mark":[{"mark":256,"mask":256}]"#,
            r#""fake6":"fd00:c0c0::1""#,
            r#""shared":{"enabled":true,"data-plane":"socket_assign","dns-mode":"hijack","interface":["wlan2"],"allow-default-upstream-interface":true"#,
            r#""include-source-cidr":["192.168.43.0/24"]"#,
            r#""exclude-mac-address":["aa:bb:cc:dd:ee:ff"]"#,
        ] {
            assert!(v.contains(want), "{want} not in {v}");
        }
        assert_eq!(v.matches("cgroup-path").count(), 1, "{v}");
        // socket_assign: no cgroup-path even when set
        let mut s2 = spec();
        s2.local.cgroup_path = "/x".into();
        assert!(!json::compact(&ebpf_listener(&s2).unwrap()).contains("cgroup-path"));
        // fake IPv6 needs local IPv6
        s.local.ipv6 = false;
        assert!(ebpf_listener(&s).unwrap_err().contains("EBPF_LOCAL_IPV6=1"));
    }

    /// Every reserved range outside sing-box's private destination list is in kite-bypass; the
    /// private ones are left to the path's bypass-private-address (fix/audit-config-bypass-private,
    /// MIGRATION.md).
    #[test]
    fn gen_kite_bypass_has_every_reserved_range() {
        let (_, body) = kite_providers(&[]);
        for r in ["192.0.0.0/24", "240.0.0.0/4", "100::/64", "2001:db8::/32"] {
            assert!(body.lines().any(|l| l == r), "{r} missing: {body}");
        }
        for r in ["10.0.0.0/8", "::/128", "fc00::/7"] {
            assert!(!body.lines().any(|l| l == r), "{r} is private: {body}");
        }
    }

    /// fix/audit-config-bypass-private. Decision: kite-bypass holds none of sing-box's 13 private
    /// destination prefixes, so `*_BYPASS_PRIVATE_ADDRESS=0` is the only thing deciding them and
    /// private destinations go through the core, as in NetProxy. Reference: NetProxy dfa0788
    /// src/defaults/inbound/android.json (bypass_private_address per path, bypass_rule_set geoip/cn
    /// only); sing-box e04d310 protocol/ebpf/action_policy.go:102-116 (the list), :141-142 and
    /// :166-167 (pass decisions only with that path's bypass_private_address). Reason: both paths
    /// always name kite-bypass, and RESERVED4 / RESERVED6 held every private prefix, so switching
    /// the setting off changed nothing.
    #[test]
    fn gen_bypass_private_off_is_not_undone_by_kite_bypass() {
        let (_, body) = kite_providers(&["223.5.5.5".into()]);
        for p in core_ebpf_config::action_policy::EBPF_PRIVATE_DESTINATION_PREFIXES {
            let p = core_ebpf_config::Prefix::must(p);
            for line in body.lines() {
                let l = core_ebpf_config::Prefix::parse(line).expect(line);
                assert!(!(p.bits() <= l.bits() && p.contains(&l.addr())), "{line} is inside private {p:?}: {body}");
            }
        }
        // the DNS upstreams stay whatever their address
        assert!(kite_providers(&["10.0.0.53".into()]).1.starts_with("10.0.0.53/32\n"));
        // the listener writes the switch as set and still names kite-bypass
        let mut s = spec();
        s.local.bypass_private = false;
        s.shared.enabled = true;
        s.shared.interface = vec!["wlan2".into()];
        s.shared.bypass_private = false;
        let v = json::compact(&ebpf_listener(&s).unwrap());
        assert_eq!(v.matches(r#""bypass-private-address":false"#).count(), 2, "{v}");
        assert_eq!(v.matches(r#""bypass-rule-set":["kite-bypass""#).count(), 2, "{v}");
    }

    /// R6 (r29, emulator run 53156709587: no IPv4 request reached the core while IPv6 did).
    /// Decision: kite-bypass holds no IPv4-mapped (`::ffff:0:0/96`) and no NAT64 (`64:ff9b::/96`)
    /// prefix. Reference: sing-ebpf 57b271b internal/core/policy.go:169-171 (compileCIDRPrefixes
    /// unmaps an Is4In6 prefix of /96 or longer to IPv4: `::ffff:0:0/96` is `0.0.0.0/0`, core-ebpf
    /// config policy.rs compile_cidr_prefixes the same); sing-box e04d310
    /// protocol/ebpf/action_policy.go:102-116 (its private destinations list neither); RFC 6052
    /// (64:ff9b::/96 embeds public IPv4 hosts). Reason: through the bypass-rule-set either prefix
    /// lets public IPv4 traffic skip the core (all of it for the first, NAT64 answers for the
    /// second), on the local and the shared path alike.
    #[test]
    fn gen_kite_bypass_never_covers_public_ipv4() {
        let (_, body) = kite_providers(&["223.5.5.5".into()]);
        for line in body.lines() {
            let (addr, bits) = line.split_once('/').expect(line);
            let bits: u8 = bits.parse().expect(line);
            match addr.parse::<std::net::IpAddr>().expect(line) {
                std::net::IpAddr::V4(a) => {
                    // never a default-sized cover: the widest reserved IPv4 block is a /4
                    assert!(bits >= 4, "{line} covers too much IPv4");
                    assert!(!a.is_unspecified() || bits >= 8, "{line}");
                }
                std::net::IpAddr::V6(a) => {
                    let s = a.segments();
                    let mapped = s[..5].iter().all(|&x| x == 0) && s[5] == 0xffff;
                    let nat64 = s[0] == 0x64 && s[1] == 0xff9b && s[2..6].iter().all(|&x| x == 0);
                    assert!(!(mapped && bits <= 128 && bits >= 80), "IPv4-mapped prefix {line} unmaps to IPv4");
                    assert!(!(nat64 && bits <= 96), "NAT64 prefix {line} would bypass public IPv4 hosts");
                    // nothing that contains either range either (::/0 … ::/80 cover ::ffff:0:0/96)
                    assert!(bits >= 96 || !s.iter().take((bits as usize).div_ceil(16)).all(|&x| x == 0), "{line}");
                }
            }
        }
        assert!(!body.lines().any(|l| l == "::ffff:0:0/96" || l == "64:ff9b::/96"), "{body}");
    }

    #[test]
    fn gen_kite_providers() {
        let (rp, body) = kite_providers(&["223.5.5.5".into(), "udp://1.1.1.1:53".into(), "dns.google".into()]);
        let v = json::compact(&rp);
        assert!(v.contains("kite-bypass") && v.contains("kite-cn"), "{v}");
        // private reserved ranges are left to bypass-private-address (fix/audit-config-bypass-private)
        assert!(body.starts_with("223.5.5.5/32\n1.1.1.1/32\n") && body.contains("192.0.0.0/24"), "{body}");
        assert!(!body.contains("10.0.0.0/8"), "{body}");
    }

    /// P1 (user decision 2027-01-01): DNS_UPSTREAMS may be empty. NetProxy has no such list: its
    /// DNS servers carry no floor (np dfa0788 src/netproxyd/internal/host/config_validation.go:125-137)
    /// and the core's own queries are exempt by self-bypass, not by address; sing-box e04d310
    /// box.go:559-566 / dns/transport_manager.go:45-53 fall back to the local server with none.
    /// Empty here: kite-bypass is still written and named (the listener's bypass-rule-set keeps
    /// its first entry), holding the RESERVED4 + RESERVED6 entries outside the private destinations
    /// only (fix/audit-config-bypass-private); the profile's own dns block is untouched.
    #[test]
    fn gen_kite_providers_empty_upstreams() {
        let (rp, body) = kite_providers(&[]);
        let v = json::compact(&rp);
        assert!(v.contains("kite-bypass") && v.contains("./providers/kite-bypass.txt"), "{v}");
        let mut want: Vec<String> = Vec::new();
        for l in ["RESERVED4", "RESERVED6"] {
            let x = crate::settings::def_list(crate::settings::DEF, l).unwrap();
            want.extend(x.split_whitespace().filter(|e| !in_private_destinations(e)).map(str::to_string));
        }
        assert_eq!(want, ["192.0.0.0/24", "240.0.0.0/4", "100::/64", "2001:db8::/32"]);
        assert_eq!(body, want.join("\n") + "\n");
        // the whitespace-only value concordd reads back from settings.ini
        let ups: Vec<String> = "  ".split([' ', ',']).filter(|s| !s.is_empty()).map(str::to_string).collect();
        assert_eq!(kite_providers(&ups).1, body);
    }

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
    fn json_fast_path_skips_header_comment() {
        let v = parse("# generated\n\n{\"a\": 1}\n", "x").unwrap();
        assert_eq!(json::compact(&v), r#"{"a":1}"#);
        let v = parse("{a: 1, b: [x]}", "x").unwrap();
        assert_eq!(json::compact(&v), r#"{"a":1,"b":["x"]}"#);
    }
}

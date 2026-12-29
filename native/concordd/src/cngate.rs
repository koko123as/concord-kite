//! cngate: when the eBPF data plane may send mainland-China (CN) destinations direct itself,
//! without the core (the core's `ebpf:` section `direct-cn`, docs/ebpf-config.md).
//!
//! The data plane only knows destination addresses. Sending CN addresses direct in the kernel is
//! the same as the core's own decision only when the core would send every CN address direct
//! anyway: the rules must reach `GEOIP,CN,DIRECT` before anything that could pick another target
//! for a CN address. This is the prefix proof of honk's `domain_final` (doc/en/design/routing.md:
//! an ordinary direct result is final when every live rule through its matching rule is
//! domain-independent; earlier block / proxy decisions and unresolved domain / geosite predicates
//! are barriers; dynamic groups are not terminal direct), applied to Clash rules:
//!   - a rule whose target is the built-in DIRECT changes nothing (a CN address it matches goes
//!     direct in the core too);
//!   - GEOIP of another country cannot match a CN address (one country per address, the same
//!     Country.mmdb the CN lists come from), and an IP-CIDR inside the reserved ranges is
//!     bypassed by the data plane already;
//!   - anything else with another target (a domain, GEOSITE, RULE-SET, IP, process, port or
//!     source rule, a logic rule, REJECT, a proxy group, even one that holds only DIRECT) may
//!     route a CN address elsewhere, so the gate stays closed and says which rule it was;
//!   - MATCH before GEOIP,CN,DIRECT (or no GEOIP,CN,DIRECT at all) means the core never decides
//!     "CN is direct", so the gate stays closed too.
//!
//! The generator (gen.rs) runs the gate on the rules of the profile it writes; the outcome goes
//! into run/cn_direct.json, which the status API reports (`cnDirect`) and the panel shows.
//!
//! EBPF_DIRECT_CN picks one of three modes (CnMode): 0 off, 1 strict (the gate above decides),
//! 2 loose. Loose is NetProxy's `bypass_rule_set: ["geoip/cn"]` (docs/config/ebpf.md: matching
//! traffic never enters ordinary routing, and Proxy mode cannot override the early bypass): CN
//! destinations go direct in the kernel whatever the rules and the profile's mode say. The gate
//! is still computed; in loose mode the rules it would have stopped at (every rule before
//! GEOIP,CN,DIRECT that could give a CN address another target) become `warnings`, so the panel
//! can say which rules no longer apply to CN addresses.
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use crate::json::{Map, Value};
use crate::util::json_str;

/// The status file the generator writes (run/cn_direct.json).
pub const STATUS_FILE: &str = "cn_direct.json";
/// The CN lists the core reads (relative to the module directory; see CONTRACT / write_cn_lists).
pub const DIRECT_V4_FILE: &str = "run/kited/cn4.txt";
pub const DIRECT_V6_FILE: &str = "run/kited/cn6.txt";
/// `direct-cn-modes` in strict mode: the core modes in which the gate's proof still holds (in
/// `direct` every destination goes direct anyway). The core turns `direct-cn` off in any other mode
/// it is switched to at run time (`PATCH /configs` to `global`), and on again back in `rule`.
pub const STRICT_CORE_MODES: [&str; 2] = ["rule", "direct"];

/// settings.ini EBPF_DIRECT_CN: 0 off, 1 strict (only when the rule-order gate passes), 2 loose
/// (always, the gate only warns). Anything else is off, as the old bool switch read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CnMode {
    Off,
    Strict,
    Loose,
}

impl CnMode {
    /// a settings.ini value (quotes and blanks around it allowed): "1" strict, "2" loose, else off
    pub fn parse(v: &str) -> CnMode {
        let v = v.trim();
        let v = v.strip_prefix('"').and_then(|x| x.strip_suffix('"')).unwrap_or(v).trim();
        match v {
            "1" => CnMode::Strict,
            "2" => CnMode::Loose,
            _ => CnMode::Off,
        }
    }

    /// run/cn_direct.json `mode`
    pub fn as_str(self) -> &'static str {
        match self {
            CnMode::Off => "off",
            CnMode::Strict => "strict",
            CnMode::Loose => "loose",
        }
    }
}

/// One Clash rule, split into its type, payload, target and options.
#[derive(Clone, Debug, PartialEq)]
pub struct Rule {
    /// the rule as written (shown in the reason)
    pub raw: String,
    /// rule type, upper case (DOMAIN-SUFFIX, GEOIP, MATCH, AND ...); empty for an entry that is
    /// not a string
    pub kind: String,
    pub payload: String,
    pub target: String,
    /// options after the target (no-resolve, src ...), lower case
    pub opts: Vec<String>,
}

impl Rule {
    pub fn parse(raw: &str) -> Rule {
        let s = raw.trim();
        let (kind, rest) = match s.split_once(',') {
            Some((k, r)) => (k.trim().to_ascii_uppercase(), r),
            None => (s.to_ascii_uppercase(), ""),
        };
        let mut r = Rule { raw: s.to_string(), kind, payload: String::new(), target: String::new(), opts: Vec::new() };
        let tail: &str = if r.kind == "MATCH" {
            rest
        } else if matches!(r.kind.as_str(), "AND" | "OR" | "NOT" | "SUB-RULE") && rest.trim_start().starts_with('(') {
            // the payload is one balanced (...) group that holds commas itself
            let t = rest.trim_start();
            let mut depth = 0i32;
            let mut end = t.len();
            for (i, c) in t.char_indices() {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end = i + 1;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            r.payload = t[..end].to_string();
            t[end..].trim_start().strip_prefix(',').unwrap_or("")
        } else {
            match rest.split_once(',') {
                Some((p, t)) => {
                    r.payload = p.trim().to_string();
                    t
                }
                None => {
                    r.payload = rest.trim().to_string();
                    ""
                }
            }
        };
        let mut f = tail.split(',').map(str::trim);
        r.target = f.next().unwrap_or("").to_string();
        r.opts = f.filter(|o| !o.is_empty()).map(str::to_ascii_lowercase).collect();
        r
    }

    /// an entry of the profile's `rules:` list (a non-string entry is kept as an unknown rule)
    pub fn from_value(v: &Value) -> Rule {
        match v.as_str() {
            Some(s) => Rule::parse(s),
            None => Rule {
                raw: "（不是文本的规则）".into(),
                kind: String::new(),
                payload: String::new(),
                target: String::new(),
                opts: Vec::new(),
            },
        }
    }

    fn src(&self) -> bool {
        self.opts.iter().any(|o| o == "src")
    }

    /// GEOIP,CN,DIRECT (no-resolve and other options allowed, but not `src`: that matches the
    /// source address)
    pub fn is_anchor(&self) -> bool {
        self.kind == "GEOIP" && self.payload.eq_ignore_ascii_case("cn") && self.target == "DIRECT" && !self.src()
    }
}

/// Why the gate is closed. `index` is 1-based, as the panel's rule list counts.
#[derive(Clone, Debug, PartialEq)]
pub enum GateReason {
    /// the profile does not run in rule mode (`mode:` global / direct): rules are not consulted
    Mode(String),
    /// the rules have no GEOIP,CN,DIRECT
    NoAnchor,
    /// MATCH comes first: GEOIP,CN,DIRECT (at `anchor`, 1-based; 0 = none) is never reached
    Unreachable { index: usize, rule: String, anchor: usize },
    /// a rule before GEOIP,CN,DIRECT may give a CN address another target
    Barrier { index: usize, rule: String, what: &'static str },
}

impl GateReason {
    /// the rule's position (1-based), 0 when the reason is not one rule
    pub fn index(&self) -> usize {
        match self {
            GateReason::Unreachable { index, .. } | GateReason::Barrier { index, .. } => *index,
            _ => 0,
        }
    }

    pub fn rule(&self) -> &str {
        match self {
            GateReason::Unreachable { rule, .. } | GateReason::Barrier { rule, .. } => rule,
            _ => "",
        }
    }
}

impl fmt::Display for GateReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GateReason::Mode(m) => write!(f, "配置是 {m} 模式，不按规则分流，国内直连不开启"),
            GateReason::NoAnchor => write!(f, "规则里没有 GEOIP,CN,DIRECT，国内直连不开启"),
            GateReason::Unreachable { index, rule, anchor: 0 } => {
                write!(f, "第 {index} 条规则「{rule}」之后的规则不会生效，且没有 GEOIP,CN,DIRECT，国内直连不开启")
            }
            GateReason::Unreachable { index, rule, .. } => {
                write!(f, "第 {index} 条规则「{rule}」在 GEOIP,CN,DIRECT 之前，后者永远不会命中，国内直连不开启")
            }
            GateReason::Barrier { index, rule, what } => write!(
                f,
                "第 {index} 条规则「{rule}」（{what}）在 GEOIP,CN,DIRECT 之前，可能把国内 IP 分到代理，国内直连不开启"
            ),
        }
    }
}

fn v4_net(s: &str) -> Option<(u32, u32)> {
    let (a, l) = s.split_once('/').unwrap_or((s, "32"));
    let (a, l): (Ipv4Addr, u32) = (a.trim().parse().ok()?, l.trim().parse().ok()?);
    (l <= 32).then(|| (u32::from(a), l))
}

fn v6_net(s: &str) -> Option<(u128, u32)> {
    let (a, l) = s.split_once('/').unwrap_or((s, "128"));
    let (a, l): (Ipv6Addr, u32) = (a.trim().parse().ok()?, l.trim().parse().ok()?);
    (l <= 128).then(|| (u128::from(a), l))
}

fn in_v4(outer: (u32, u32), inner: (u32, u32)) -> bool {
    let m = if outer.1 == 0 { 0 } else { u32::MAX << (32 - outer.1) };
    inner.1 >= outer.1 && inner.0 & m == outer.0 & m
}

fn in_v6(outer: (u128, u32), inner: (u128, u32)) -> bool {
    let m = if outer.1 == 0 { 0 } else { u128::MAX << (128 - outer.1) };
    inner.1 >= outer.1 && inner.0 & m == outer.0 & m
}

/// an IP-CIDR / IP-CIDR6 payload wholly inside the reserved ranges (settings.def RESERVED4 /
/// RESERVED6): the data plane never sends those to the core, with or without direct-cn
fn reserved_only(payload: &str) -> bool {
    let def = crate::settings::DEF;
    let list = |n: &str| crate::settings::def_list(def, n).unwrap_or_default();
    if let Some(n) = v4_net(payload) {
        return list("RESERVED4").split_whitespace().filter_map(v4_net).any(|o| in_v4(o, n));
    }
    if let Some(n) = v6_net(payload) {
        return list("RESERVED6").split_whitespace().filter_map(v6_net).any(|o| in_v6(o, n));
    }
    false
}

/// what kind of barrier a rule with a target other than DIRECT is (None: it cannot change where
/// a CN address goes)
fn barrier(r: &Rule) -> Option<&'static str> {
    let reject = r.target.to_ascii_uppercase().starts_with("REJECT");
    let k = r.kind.as_str();
    let what = match k {
        "GEOIP" if !r.src() && !r.payload.eq_ignore_ascii_case("cn") && !reject => return None,
        "IP-CIDR" | "IP-CIDR6" if !r.src() && !reject && reserved_only(&r.payload) => return None,
        _ if reject => "拦截规则",
        "GEOIP" if r.src() => "来源 IP 规则",
        "GEOIP" => "国内 IP 走了别的目标",
        "IP-CIDR" | "IP-CIDR6" | "IP-SUFFIX" | "IP-ASN" if r.src() => "来源 IP 规则",
        "IP-CIDR" | "IP-CIDR6" | "IP-SUFFIX" | "IP-ASN" => "IP 规则，可能包含国内网段",
        _ if k.starts_with("DOMAIN") || k == "GEOSITE" => "域名类规则",
        "RULE-SET" => "规则集，内容可能是域名或国内网段",
        _ if k.starts_with("PROCESS") || k == "UID" => "进程类规则",
        _ if k.starts_with("SRC-") || k.starts_with("IN-") => "来源类规则",
        "DST-PORT" | "NETWORK" | "DSCP" => "端口 / 协议规则",
        "AND" | "OR" | "NOT" | "SUB-RULE" => "组合规则",
        "" => "无法识别的规则",
        _ => "未知类型的规则",
    };
    Some(what)
}

/// The rule-order gate: Ok when GEOIP,CN,DIRECT comes before every rule that could send a CN
/// address anywhere but direct (see the module notes); otherwise the first rule that stops it.
pub fn cn_direct_gate(rules: &[Rule]) -> Result<(), GateReason> {
    cn_direct_gate_with(rules, &|_, _| false)
}

/// `cn_direct_gate` where `covered(index, rule)` (1-based index) marks rules that are not
/// barriers because the data plane handles them itself: process rules whose apps are excluded from
/// the CN direct networks by uid (cnx.rs).
pub fn cn_direct_gate_with(rules: &[Rule], covered: &dyn Fn(usize, &Rule) -> bool) -> Result<(), GateReason> {
    let anchor = rules.iter().position(Rule::is_anchor).map(|i| i + 1).unwrap_or(0);
    for (i, r) in rules.iter().enumerate() {
        if r.is_anchor() {
            return Ok(());
        }
        if r.kind == "MATCH" {
            return Err(GateReason::Unreachable { index: i + 1, rule: r.raw.clone(), anchor });
        }
        if r.target == "DIRECT" && !r.kind.is_empty() {
            continue;
        }
        if covered(i + 1, r) {
            continue;
        }
        if let Some(what) = barrier(r) {
            return Err(GateReason::Barrier { index: i + 1, rule: r.raw.clone(), what });
        }
    }
    Err(GateReason::NoAnchor)
}

/// The gate for a whole generated profile: rule mode (no `mode:` or `mode: rule`), then the rules.
pub fn profile_gate(cfg: &Map) -> Result<(), GateReason> {
    profile_gate_with(cfg, &|_, _| false)
}

/// `profile_gate` with `cn_direct_gate_with`'s `covered`.
pub fn profile_gate_with(cfg: &Map, covered: &dyn Fn(usize, &Rule) -> bool) -> Result<(), GateReason> {
    if let Some(m) = cfg.get("mode").and_then(Value::as_str) {
        if !m.trim().eq_ignore_ascii_case("rule") {
            return Err(GateReason::Mode(m.trim().to_string()));
        }
    }
    let rules: Vec<Rule> = match cfg.get("rules") {
        Some(Value::Arr(a)) => a.iter().map(Rule::from_value).collect(),
        _ => Vec::new(),
    };
    cn_direct_gate_with(&rules, covered)
}

/// at most this many rule warnings are listed; the rest are counted in one more line
pub const MAX_WARNINGS: usize = 20;

/// Loose mode: what no longer applies to CN addresses because the kernel sends them direct before
/// the core sees them. Every rule before the first GEOIP,CN,DIRECT that the gate would stop at
/// (a MATCH ends the list), plus a note when the profile is not in rule mode or has no
/// GEOIP,CN,DIRECT at all. Empty when nothing is overridden.
pub fn loose_warnings(cfg: &Map) -> Vec<String> {
    loose_warnings_with(cfg, &|_, _| false)
}

/// `loose_warnings` where `covered(index, rule)` (1-based) marks rules the data plane still
/// honours for CN addresses: process rules whose apps are excluded by uid (cnx.rs) keep their CN
/// traffic in the core, so they are not overridden and not warned about.
pub fn loose_warnings_with(cfg: &Map, covered: &dyn Fn(usize, &Rule) -> bool) -> Vec<String> {
    let mut w = Vec::new();
    if let Some(m) = cfg.get("mode").and_then(Value::as_str) {
        if !m.trim().eq_ignore_ascii_case("rule") {
            w.push(format!("配置是 {} 模式：国内 IP 仍在 eBPF 层直连，不按这个模式走核心", m.trim()));
        }
    }
    let rules: Vec<Rule> = match cfg.get("rules") {
        Some(Value::Arr(a)) => a.iter().map(Rule::from_value).collect(),
        _ => Vec::new(),
    };
    let mut listed = 0usize;
    let mut more = 0usize;
    let mut push = |w: &mut Vec<String>, s: String| {
        if listed < MAX_WARNINGS {
            w.push(s);
            listed += 1;
        } else {
            more += 1;
        }
    };
    let mut anchored = false;
    let mut ended = false;
    for (i, r) in rules.iter().enumerate() {
        if r.is_anchor() {
            anchored = true;
            break;
        }
        if r.kind == "MATCH" {
            if r.target != "DIRECT" {
                push(&mut w, format!("第 {} 条规则「{}」：国内 IP 不再走它，直接直连", i + 1, r.raw));
            }
            ended = true;
            break;
        }
        if r.target == "DIRECT" && !r.kind.is_empty() {
            continue;
        }
        if covered(i + 1, r) {
            continue;
        }
        if let Some(what) = barrier(r) {
            push(&mut w, format!("第 {} 条规则「{}」（{what}）：对国内 IP 不再生效，国内 IP 直接直连", i + 1, r.raw));
        }
    }
    if more > 0 {
        w.push(format!("另有 {more} 条规则同样对国内 IP 不再生效"));
    }
    if !anchored && !ended {
        w.push("规则里没有 GEOIP,CN,DIRECT：原本不直连的国内 IP 现在也直连".to_string());
    }
    w
}

/// What the generator decided for one profile.
#[derive(Clone, Debug, PartialEq)]
pub struct CnState {
    /// settings.ini EBPF_DIRECT_CN
    pub mode: CnMode,
    /// the rule-order gate (computed in every mode; only strict mode is bound by it)
    pub gate: Result<(), GateReason>,
    /// loose mode: rules (and the profile mode) the early direct overrides for CN addresses
    pub warnings: Vec<String>,
}

impl CnState {
    /// the switch is not off
    pub fn enabled(&self) -> bool {
        self.mode != CnMode::Off
    }

    /// what the `ebpf:` section gets as direct-cn: strict needs the gate, loose does not
    pub fn active(&self) -> bool {
        match self.mode {
            CnMode::Off => false,
            CnMode::Strict => self.gate.is_ok(),
            CnMode::Loose => true,
        }
    }

    /// run/cn_direct.json (the status API's `cnDirect`)
    pub fn to_json(&self) -> String {
        let (reason, index, rule) = match &self.gate {
            Ok(()) => (String::new(), 0, String::new()),
            Err(r) => (r.to_string(), r.index(), r.rule().to_string()),
        };
        // loose mode is active whatever the gate says: its reason is what strict mode would hit,
        // not "国内直连不开启" next to `"active":true`
        let reason = if self.mode == CnMode::Loose && !reason.is_empty() { loose_reason(&reason) } else { reason };
        let warnings: Vec<String> = self.warnings.iter().map(|w| json_str(w)).collect();
        format!(
            "{{\"enabled\":{},\"mode\":{},\"active\":{},\"gateOk\":{},\"reason\":{},\"index\":{},\"rule\":{},\"warnings\":[{}]}}",
            self.enabled(),
            json_str(self.mode.as_str()),
            self.active(),
            self.gate.is_ok(),
            json_str(&reason),
            index,
            json_str(&rule),
            warnings.join(",")
        )
    }
}

/// A strict-gate reason worded for loose mode (which is on regardless).
fn loose_reason(r: &str) -> String {
    let r = r.trim_end_matches('。').trim_end();
    let r = r.strip_suffix("，国内直连不开启").or_else(|| r.strip_suffix("国内直连不开启")).unwrap_or(r);
    format!("宽松档已生效；严格档下：{}，不会开启", r.trim_end_matches('，'))
}

/// The `ebpf:` section's direct-cn fields for this state: `direct-cn: true` with the two list
/// files when active (strict mode adds `direct-cn-modes: [rule, direct]`, loose mode applies in
/// every mode), else `direct-cn: false` and no file fields.
pub fn apply_section(eb: &mut Map, st: &CnState) {
    if st.active() {
        eb.insert("direct-cn", Value::Bool(true));
        eb.insert("direct-v4-file", Value::str(DIRECT_V4_FILE));
        eb.insert("direct-v6-file", Value::str(DIRECT_V6_FILE));
    } else {
        eb.insert("direct-cn", Value::Bool(false));
        eb.remove("direct-v4-file");
        eb.remove("direct-v6-file");
    }
    if st.active() && st.mode == CnMode::Strict {
        eb.insert("direct-cn-modes", Value::Arr(STRICT_CORE_MODES.iter().map(|m| Value::str(*m)).collect()));
    } else {
        eb.remove("direct-cn-modes");
    }
}

/// The gate for this profile (and in loose mode its warnings), applied to its `ebpf:` section
/// when it has one (a profile without one is left alone).
pub fn apply(cfg: &mut Map, mode: CnMode) -> CnState {
    let warnings = if mode == CnMode::Loose { loose_warnings(cfg) } else { Vec::new() };
    let st = CnState { mode, gate: profile_gate(cfg), warnings };
    if let Some(Value::Obj(eb)) = cfg.get_mut("ebpf") {
        apply_section(eb, &st);
    }
    st
}

/// the status API's `cnDirect`: run/cn_direct.json as written by the last generation, or null
/// before the first one (or when it is not a JSON object)
pub fn status_json(run: &Path) -> String {
    let t = crate::util::read_text(&run.join(STATUS_FILE)).unwrap_or_default();
    let t = t.trim();
    if t.starts_with('{') && crate::json::parse(t).is_ok_and(|v| matches!(v, Value::Obj(_))) {
        t.to_string()
    } else {
        "null".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gate(rules: &[&str]) -> Result<(), GateReason> {
        let r: Vec<Rule> = rules.iter().map(|s| Rule::parse(s)).collect();
        cn_direct_gate(&r)
    }

    fn barrier_at(rules: &[&str]) -> (usize, &'static str) {
        match gate(rules) {
            Err(GateReason::Barrier { index, what, .. }) => (index, what),
            o => panic!("expected a barrier, got {o:?}"),
        }
    }

    #[test]
    fn parses_rules() {
        let r = Rule::parse(" geoip , CN , DIRECT , no-resolve ");
        assert_eq!((r.kind.as_str(), r.payload.as_str(), r.target.as_str()), ("GEOIP", "CN", "DIRECT"));
        assert_eq!(r.opts, vec!["no-resolve"]);
        assert!(r.is_anchor());
        let m = Rule::parse("MATCH,Proxy");
        assert_eq!((m.kind.as_str(), m.target.as_str()), ("MATCH", "Proxy"));
        let a = Rule::parse("AND,((DOMAIN,a.com),(NETWORK,UDP)),REJECT");
        assert_eq!((a.payload.as_str(), a.target.as_str()), ("((DOMAIN,a.com),(NETWORK,UDP))", "REJECT"));
        let n = Rule::parse("NOT,((GEOIP,CN)),DIRECT");
        assert_eq!(n.target, "DIRECT");
        assert!(!Rule::parse("GEOIP,CN,DIRECT,src").is_anchor());
        assert!(!Rule::parse("GEOIP,CN,国内").is_anchor());
        assert!(!Rule::parse("GEOIP,CN,direct").is_anchor());
    }

    #[test]
    fn open_when_cn_direct_comes_first() {
        assert_eq!(gate(&["GEOIP,CN,DIRECT", "MATCH,Proxy"]), Ok(()));
        assert_eq!(gate(&["GEOIP,cn,DIRECT,no-resolve", "DOMAIN-SUFFIX,google.com,Proxy", "MATCH,Proxy"]), Ok(()));
        // DIRECT rules of any kind before it change nothing
        assert_eq!(
            gate(&[
                "DOMAIN-SUFFIX,cn,DIRECT",
                "GEOSITE,cn,DIRECT",
                "RULE-SET,cncidr,DIRECT",
                "PROCESS-NAME,com.tencent.mm,DIRECT",
                "IP-CIDR,1.2.3.0/24,DIRECT,no-resolve",
                "AND,((DOMAIN,a.com),(NETWORK,UDP)),DIRECT",
                "GEOIP,CN,DIRECT",
                "MATCH,Proxy",
            ]),
            Ok(())
        );
        // another country, reserved ranges
        assert_eq!(gate(&["GEOIP,US,Proxy", "GEOIP,LAN,DIRECT", "GEOIP,CN,DIRECT", "MATCH,Proxy"]), Ok(()));
        assert_eq!(
            gate(&["IP-CIDR,192.168.0.0/16,Proxy,no-resolve", "IP-CIDR6,fe80::/64,Proxy", "GEOIP,CN,DIRECT"]),
            Ok(())
        );
        // the first GEOIP,CN,DIRECT counts; what follows it does not
        assert_eq!(gate(&["GEOIP,CN,DIRECT", "GEOIP,CN,Proxy", "MATCH,DIRECT"]), Ok(()));
    }

    #[test]
    fn closed_by_domain_rules() {
        assert_eq!(barrier_at(&["DOMAIN-SUFFIX,google.com,Proxy", "GEOIP,CN,DIRECT"]), (1, "域名类规则"));
        assert_eq!(
            barrier_at(&["DOMAIN,a.cn,DIRECT", "DOMAIN-KEYWORD,ggl,Proxy", "GEOIP,CN,DIRECT"]),
            (2, "域名类规则")
        );
        assert_eq!(barrier_at(&["DOMAIN-REGEX,^x,Proxy", "GEOIP,CN,DIRECT"]).1, "域名类规则");
        assert_eq!(barrier_at(&["GEOSITE,geolocation-!cn,Proxy", "GEOIP,CN,DIRECT"]).1, "域名类规则");
        assert_eq!(barrier_at(&["RULE-SET,proxy,Proxy", "GEOIP,CN,DIRECT"]).1, "规则集，内容可能是域名或国内网段");
    }

    #[test]
    fn closed_by_other_rules() {
        assert_eq!(barrier_at(&["GEOSITE,category-ads-all,REJECT", "GEOIP,CN,DIRECT"]).1, "拦截规则");
        assert_eq!(barrier_at(&["GEOIP,US,REJECT", "GEOIP,CN,DIRECT"]).1, "拦截规则");
        assert_eq!(
            barrier_at(&["IP-CIDR,1.0.1.0/24,Proxy,no-resolve", "GEOIP,CN,DIRECT"]).1,
            "IP 规则，可能包含国内网段"
        );
        assert_eq!(barrier_at(&["IP-CIDR6,2400:3200::/32,Proxy", "GEOIP,CN,DIRECT"]).1, "IP 规则，可能包含国内网段");
        assert_eq!(barrier_at(&["IP-ASN,4134,Proxy", "GEOIP,CN,DIRECT"]).1, "IP 规则，可能包含国内网段");
        assert_eq!(barrier_at(&["GEOIP,CN,Proxy", "GEOIP,CN,DIRECT"]).1, "国内 IP 走了别的目标");
        assert_eq!(barrier_at(&["GEOIP,JP,Proxy,src", "GEOIP,CN,DIRECT"]).1, "来源 IP 规则");
        assert_eq!(barrier_at(&["IP-CIDR,10.0.0.0/8,Proxy,src", "GEOIP,CN,DIRECT"]).1, "来源 IP 规则");
        assert_eq!(barrier_at(&["PROCESS-NAME,com.example,Proxy", "GEOIP,CN,DIRECT"]).1, "进程类规则");
        assert_eq!(barrier_at(&["UID,10086,Proxy", "GEOIP,CN,DIRECT"]).1, "进程类规则");
        assert_eq!(barrier_at(&["SRC-IP-CIDR,192.168.43.0/24,Proxy", "GEOIP,CN,DIRECT"]).1, "来源类规则");
        assert_eq!(barrier_at(&["IN-PORT,7890,Proxy", "GEOIP,CN,DIRECT"]).1, "来源类规则");
        assert_eq!(barrier_at(&["DST-PORT,443,Proxy", "GEOIP,CN,DIRECT"]).1, "端口 / 协议规则");
        assert_eq!(barrier_at(&["NETWORK,UDP,Proxy", "GEOIP,CN,DIRECT"]).1, "端口 / 协议规则");
        assert_eq!(barrier_at(&["OR,((DOMAIN,a.com),(GEOIP,JP)),Proxy", "GEOIP,CN,DIRECT"]).1, "组合规则");
        assert_eq!(barrier_at(&["SUB-RULE,(NETWORK,tcp),sub1", "GEOIP,CN,DIRECT"]).1, "组合规则");
        assert_eq!(barrier_at(&["FOO,bar,Proxy", "GEOIP,CN,DIRECT"]).1, "未知类型的规则");
        // an IP rule only partly inside the reserved ranges still counts
        assert_eq!(barrier_at(&["IP-CIDR,0.0.0.0/0,Proxy", "GEOIP,CN,DIRECT"]).0, 1);
        // a group that may hold only DIRECT is still a group (the user can switch it)
        assert_eq!(barrier_at(&["GEOIP,CN,国内直连"]).0, 1);
        // GEOIP,CN,DIRECT with src matches the source address: not the anchor, and DIRECT anyway
        assert_eq!(gate(&["GEOIP,CN,DIRECT,src", "MATCH,Proxy"]).unwrap_err().index(), 2);
    }

    #[test]
    fn closed_by_match_or_missing_anchor() {
        assert_eq!(
            gate(&["DOMAIN,a.cn,DIRECT", "MATCH,Proxy", "GEOIP,CN,DIRECT"]),
            Err(GateReason::Unreachable { index: 2, rule: "MATCH,Proxy".into(), anchor: 3 })
        );
        assert_eq!(gate(&["MATCH,DIRECT", "GEOIP,CN,DIRECT"]).unwrap_err().index(), 1);
        assert_eq!(gate(&["GEOSITE,cn,DIRECT", "MATCH,Proxy"]).unwrap_err().index(), 2);
        assert_eq!(gate(&["GEOSITE,cn,DIRECT"]), Err(GateReason::NoAnchor));
        assert_eq!(gate(&[]), Err(GateReason::NoAnchor));
    }

    #[test]
    fn reasons_name_the_rule() {
        let e = gate(&["GEOSITE,cn,DIRECT", "DOMAIN-SUFFIX,google.com,Proxy", "GEOIP,CN,DIRECT"]).unwrap_err();
        assert_eq!(e.index(), 2);
        assert_eq!(e.rule(), "DOMAIN-SUFFIX,google.com,Proxy");
        assert_eq!(
            e.to_string(),
            "第 2 条规则「DOMAIN-SUFFIX,google.com,Proxy」（域名类规则）在 GEOIP,CN,DIRECT 之前，可能把国内 IP 分到代理，国内直连不开启"
        );
        assert_eq!(GateReason::NoAnchor.to_string(), "规则里没有 GEOIP,CN,DIRECT，国内直连不开启");
        let u = gate(&["MATCH,Proxy"]).unwrap_err();
        assert!(u.to_string().contains("没有 GEOIP,CN,DIRECT"), "{u}");
    }

    fn cfg(mode: Option<&str>, rules: &[&str], ebpf: bool) -> Map {
        let mut m = Map::new();
        if let Some(x) = mode {
            m.insert("mode", Value::str(x));
        }
        m.insert("rules", Value::Arr(rules.iter().map(|r| Value::str(*r)).collect()));
        if ebpf {
            let mut eb = Map::new();
            eb.insert("enable", Value::Bool(true));
            eb.insert("direct-v4-file", Value::str("stale"));
            m.insert("ebpf", Value::Obj(eb));
        }
        m
    }

    fn eb(m: &Map) -> &Map {
        m.get("ebpf").and_then(Value::as_obj).unwrap()
    }

    #[test]
    fn section_follows_setting_and_gate() {
        let rules = ["GEOIP,CN,DIRECT", "MATCH,Proxy"];
        let mut on = cfg(None, &rules, true);
        let st = apply(&mut on, CnMode::Strict);
        assert!(st.active());
        assert_eq!(eb(&on).get("direct-cn"), Some(&Value::Bool(true)));
        assert_eq!(eb(&on).get("direct-v4-file").and_then(Value::as_str), Some(DIRECT_V4_FILE));
        assert_eq!(eb(&on).get("direct-v6-file").and_then(Value::as_str), Some(DIRECT_V6_FILE));
        // strict: only while the core runs in rule (or direct) mode (F3-1: PATCH /configs to global)
        assert_eq!(eb(&on).get("direct-cn-modes"), Some(&Value::Arr(vec![Value::str("rule"), Value::str("direct")])));
        // setting off: false, no file fields, gate still reported
        let mut off = cfg(Some("rule"), &rules, true);
        let st = apply(&mut off, CnMode::Off);
        assert!(!st.active() && st.gate.is_ok());
        assert_eq!(eb(&off).get("direct-cn"), Some(&Value::Bool(false)));
        assert!(eb(&off).get("direct-v4-file").is_none() && eb(&off).get("direct-v6-file").is_none());
        assert!(eb(&off).get("direct-cn-modes").is_none());
        // setting on, gate closed
        let mut bad = cfg(None, &["DOMAIN-SUFFIX,x.com,Proxy", "GEOIP,CN,DIRECT"], true);
        let st = apply(&mut bad, CnMode::Strict);
        assert!(!st.active());
        assert_eq!(eb(&bad).get("direct-cn"), Some(&Value::Bool(false)));
        assert!(eb(&bad).get("direct-cn-modes").is_none());
        // a stale direct-cn-modes (an earlier strict generation) is removed when the gate closes
        let mut stale = cfg(None, &["DOMAIN-SUFFIX,x.com,Proxy", "GEOIP,CN,DIRECT"], true);
        if let Some(Value::Obj(e)) = stale.get_mut("ebpf") {
            e.insert("direct-cn-modes", Value::str("rule"));
        }
        apply(&mut stale, CnMode::Strict);
        assert!(eb(&stale).get("direct-cn-modes").is_none());
        // not rule mode
        let mut g = cfg(Some("Global"), &rules, true);
        assert_eq!(apply(&mut g, CnMode::Strict).gate, Err(GateReason::Mode("Global".into())));
        // no ebpf: section: nothing added
        let mut none = cfg(None, &rules, false);
        assert!(apply(&mut none, CnMode::Strict).active());
        assert!(none.get("ebpf").is_none());
    }

    #[test]
    fn status_file_round_trip() {
        let st = CnState {
            mode: CnMode::Strict,
            gate: gate(&["DOMAIN,a.com,Proxy", "GEOIP,CN,DIRECT"]),
            warnings: Vec::new(),
        };
        let j = crate::json::parse(&st.to_json()).unwrap();
        assert_eq!(j.get("enabled"), Some(&Value::Bool(true)));
        assert_eq!(j.get("active"), Some(&Value::Bool(false)));
        assert_eq!(j.get("gateOk"), Some(&Value::Bool(false)));
        assert_eq!(j.get("index"), Some(&Value::Num(1.0)));
        assert_eq!(j.get("rule").and_then(Value::as_str), Some("DOMAIN,a.com,Proxy"));
        assert!(j.get("reason").and_then(Value::as_str).unwrap().contains("第 1 条规则"));
        let d = std::env::temp_dir().join(format!("cngate-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(status_json(&d), "null");
        std::fs::write(d.join(STATUS_FILE), format!("{}\n", st.to_json())).unwrap();
        assert_eq!(status_json(&d), st.to_json());
        std::fs::write(d.join(STATUS_FILE), "garbage").unwrap();
        assert_eq!(status_json(&d), "null");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn mode_parses_old_and_new_values() {
        assert_eq!(CnMode::parse("0"), CnMode::Off);
        assert_eq!(CnMode::parse("1"), CnMode::Strict);
        assert_eq!(CnMode::parse("\"1\""), CnMode::Strict);
        assert_eq!(CnMode::parse(" 2 "), CnMode::Loose);
        assert_eq!(CnMode::parse("\"2\""), CnMode::Loose);
        // what the old bool switch did not take as on stays off
        for v in ["", "3", "true", "yes", "01", "\"\""] {
            assert_eq!(CnMode::parse(v), CnMode::Off, "{v:?}");
        }
        assert_eq!([CnMode::Off.as_str(), CnMode::Strict.as_str(), CnMode::Loose.as_str()], ["off", "strict", "loose"]);
    }

    #[test]
    fn loose_is_active_whatever_the_gate_says() {
        let rules =
            ["GEOSITE,category-ads-all,REJECT", "DOMAIN-SUFFIX,google.com,Proxy", "GEOIP,CN,DIRECT", "MATCH,Proxy"];
        let mut c = cfg(None, &rules, true);
        let st = apply(&mut c, CnMode::Loose);
        assert!(st.active() && st.enabled());
        assert!(st.gate.is_err(), "the gate is still computed");
        assert_eq!(eb(&c).get("direct-cn"), Some(&Value::Bool(true)));
        assert_eq!(eb(&c).get("direct-v4-file").and_then(Value::as_str), Some(DIRECT_V4_FILE));
        assert_eq!(eb(&c).get("direct-v6-file").and_then(Value::as_str), Some(DIRECT_V6_FILE));
        assert!(eb(&c).get("direct-cn-modes").is_none(), "loose: CN direct in every core mode");
        assert_eq!(st.warnings.len(), 2, "{:?}", st.warnings);
        assert!(
            st.warnings[0].starts_with("第 1 条规则「GEOSITE,category-ads-all,REJECT」（拦截规则）"),
            "{:?}",
            st.warnings
        );
        assert!(st.warnings[1].contains("第 2 条规则「DOMAIN-SUFFIX,google.com,Proxy」（域名类规则）"));
        assert!(st.warnings[1].contains("对国内 IP 不再生效"));
        // the same profile in strict mode: closed, no warnings
        let mut s2 = cfg(None, &rules, true);
        let st = apply(&mut s2, CnMode::Strict);
        assert!(!st.active() && st.warnings.is_empty());
        assert_eq!(eb(&s2).get("direct-cn"), Some(&Value::Bool(false)));
        // off: nothing, whatever the rules
        let mut o = cfg(None, &rules, true);
        let st = apply(&mut o, CnMode::Off);
        assert!(!st.active() && !st.enabled() && st.warnings.is_empty());
    }

    #[test]
    fn loose_overrides_global_mode() {
        // NetProxy: Proxy (global) mode cannot override the early bypass
        let mut g = cfg(Some("global"), &["GEOIP,CN,DIRECT", "MATCH,Proxy"], true);
        let st = apply(&mut g, CnMode::Loose);
        assert!(st.active());
        assert_eq!(st.gate, Err(GateReason::Mode("global".into())));
        assert_eq!(eb(&g).get("direct-cn"), Some(&Value::Bool(true)));
        assert!(eb(&g).get("direct-cn-modes").is_none());
        assert_eq!(st.warnings.len(), 1, "{:?}", st.warnings);
        assert!(st.warnings[0].contains("global 模式") && st.warnings[0].contains("仍在 eBPF 层直连"));
    }

    #[test]
    fn loose_warnings_cover_match_missing_anchor_and_overflow() {
        let w = |mode: Option<&str>, rules: &[&str]| loose_warnings(&cfg(mode, rules, false));
        // a clean profile: nothing overridden
        assert!(
            w(None, &["DOMAIN-SUFFIX,cn,DIRECT", "GEOIP,CN,DIRECT", "DOMAIN,a.com,Proxy", "MATCH,Proxy"]).is_empty()
        );
        assert!(w(Some("rule"), &["GEOIP,US,Proxy", "IP-CIDR,10.0.0.0/8,Proxy", "GEOIP,CN,DIRECT"]).is_empty());
        // MATCH before the anchor: it no longer gets CN addresses; nothing after it is listed
        let m = w(None, &["DOMAIN,a.com,Proxy", "MATCH,Proxy", "GEOIP,CN,DIRECT", "DOMAIN,b.com,Proxy"]);
        assert_eq!(m.len(), 2, "{m:?}");
        assert!(m[1].starts_with("第 2 条规则「MATCH,Proxy」"), "{m:?}");
        // MATCH,DIRECT changes nothing
        assert!(w(None, &["MATCH,DIRECT"]).is_empty());
        // no anchor and no MATCH
        let n = w(None, &["DOMAIN,a.com,Proxy"]);
        assert_eq!(n.len(), 2, "{n:?}");
        assert!(n[1].contains("没有 GEOIP,CN,DIRECT"));
        assert_eq!(w(None, &[]).len(), 1);
        // more than MAX_WARNINGS rules: the rest counted in one line
        let many: Vec<String> = (0..MAX_WARNINGS + 5).map(|i| format!("DOMAIN,d{i}.com,Proxy")).collect();
        let mut rules: Vec<&str> = many.iter().map(String::as_str).collect();
        rules.push("GEOIP,CN,DIRECT");
        let o = w(None, &rules);
        assert_eq!(o.len(), MAX_WARNINGS + 1, "{o:?}");
        assert_eq!(o[MAX_WARNINGS], "另有 5 条规则同样对国内 IP 不再生效");
    }

    #[test]
    fn status_file_has_mode_and_warnings() {
        let mut c = cfg(None, &["DOMAIN,a.com,Proxy", "GEOIP,CN,DIRECT"], true);
        let st = apply(&mut c, CnMode::Loose);
        let j = crate::json::parse(&st.to_json()).unwrap();
        assert_eq!(j.get("mode").and_then(Value::as_str), Some("loose"));
        assert_eq!(j.get("enabled"), Some(&Value::Bool(true)));
        assert_eq!(j.get("active"), Some(&Value::Bool(true)));
        assert_eq!(j.get("gateOk"), Some(&Value::Bool(false)));
        assert!(j.get("reason").and_then(Value::as_str).unwrap().contains("第 1 条规则"));
        match j.get("warnings") {
            Some(Value::Arr(a)) => {
                assert_eq!(a.len(), 1);
                assert!(a[0].as_str().unwrap().contains("DOMAIN,a.com,Proxy"));
            }
            o => panic!("warnings: {o:?}"),
        }
        let off = CnState { mode: CnMode::Off, gate: Ok(()), warnings: Vec::new() };
        let j = crate::json::parse(&off.to_json()).unwrap();
        assert_eq!(j.get("mode").and_then(Value::as_str), Some("off"));
        assert_eq!(j.get("warnings"), Some(&Value::Arr(Vec::new())));
        let strict = CnState { mode: CnMode::Strict, gate: Ok(()), warnings: Vec::new() };
        assert!(strict.to_json().contains("\"mode\":\"strict\""));
    }

    #[test]
    fn loose_reason_does_not_say_off() {
        let rules = ["DOMAIN,a.com,Proxy", "GEOIP,CN,DIRECT"];
        let st = apply(&mut cfg(None, &rules, true), CnMode::Loose);
        assert!(st.active());
        let j = crate::json::parse(&st.to_json()).unwrap();
        let r = j.get("reason").and_then(Value::as_str).unwrap().to_string();
        assert!(!r.contains("不开启") && r.starts_with("宽松档已生效；严格档下：第 1 条规则"), "{r}");
        assert_eq!(j.get("index"), Some(&Value::Num(1.0)));
        // strict keeps the gate's own words
        let st = apply(&mut cfg(None, &rules, true), CnMode::Strict);
        let j = crate::json::parse(&st.to_json()).unwrap();
        assert!(j.get("reason").and_then(Value::as_str).unwrap().contains("国内直连不开启"));
        assert_eq!(loose_reason("x，国内直连不开启"), "宽松档已生效；严格档下：x，不会开启");
        assert_eq!(loose_reason("y"), "宽松档已生效；严格档下：y，不会开启");
    }
}

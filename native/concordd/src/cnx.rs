//! cnx: which apps keep their CN traffic in the core while the data plane sends CN destinations
//! direct (the core's `ebpf:` section `direct-cn-exclude-uid-file`, docs/ebpf-config.md).
//!
//! A process rule before `GEOIP,CN,DIRECT` (`PROCESS-NAME,com.arman.firefoxvpn,前置节点`) gives one
//! app's CN addresses another target. The data plane cannot see rules, but it can see the app: the
//! socket's uid. When every such rule names apps that resolve to uids, those uids are excluded
//! from the CN direct networks (their CN traffic is steered to the core as before, and the core's
//! rule picks the target) and the rule stops being a barrier for everyone else. This is honk's
//! routing (doc/en/design/routing.md): a process predicate is decided first, by the kernel's
//! process / uid identity, before any destination rule; it is not one of the domain / geosite /
//! proxy barriers of the destination-only `domain_final` proof.
//!
//! Resolvable: `PROCESS-NAME,<package>` (a package in /data/system/packages.list; the uids of
//! every Android user that has it, as `apps::resolve_uids`) and `UID,<n>`. Not resolvable (still
//! barriers): `PROCESS-PATH` (an executable path, not an app), the regex forms, a package that is
//! not installed (the rule would match an app the next install brings; resolved again at the next
//! generation), anything with `src`. Apps the per-app selection keeps out of the proxy never reach
//! the core, so they are left out of the file (exclusion first, as NetProxy's uid filters:
//! docs/config/inbound.md "排除优先").
use std::collections::{BTreeMap, BTreeSet};

use crate::cngate::{CnMode, CnState, Rule};
use crate::json::{Map, Value};
use crate::util::Paths;

/// The file the core reads (relative to the module directory, like the CN lists).
pub const EXCLUDE_FILE: &str = "run/kited/cn_exclude_uids.txt";

/// What the generator knows about the device's apps.
#[derive(Clone, Debug, Default)]
pub struct Ctx {
    /// packages.list / /data/user of the device (None: nothing resolves, e.g. the unit tests of
    /// the generator)
    pub paths: Option<Paths>,
    /// fixed package -> uids (tests)
    pub fixed: BTreeMap<String, Vec<u32>>,
    /// per-app selection: APP_MODE=proxy
    pub proxy_mode: bool,
    /// per-app selection in effect at all (`apps::Sel::selecting`)
    pub selecting: bool,
    /// the uids of the selected apps (`apps::selected_uids`)
    pub selected: BTreeSet<u32>,
}

impl Ctx {
    /// From the device: packages.list, /data/user and settings.ini's per-app selection.
    pub fn from_device(p: &Paths, sel: &crate::apps::Sel) -> Ctx {
        Ctx {
            paths: Some(p.clone()),
            fixed: BTreeMap::new(),
            proxy_mode: sel.proxy_mode,
            selecting: sel.selecting(),
            selected: if sel.selecting() {
                crate::apps::resolve_uids(p, sel.packages()).into_iter().collect()
            } else {
                BTreeSet::new()
            },
        }
    }

    fn pkg_uids(&self, pkg: &str) -> Vec<u32> {
        if let Some(v) = self.fixed.get(pkg) {
            return v.clone();
        }
        match &self.paths {
            Some(p) => crate::apps::resolve_uids(p, pkg),
            None => Vec::new(),
        }
    }

    /// never steered anyway: kept out by the per-app selection
    fn kept_out(&self, uid: u32) -> bool {
        self.selecting && (self.selected.contains(&uid) != self.proxy_mode)
    }

    /// The uids a rule names when the data plane can tell its apps apart, else None.
    pub fn rule_uids(&self, r: &Rule) -> Option<Vec<u32>> {
        if r.opts.iter().any(|o| o == "src") {
            return None;
        }
        match r.kind.as_str() {
            "PROCESS-NAME" if crate::apps::valid_pkg(&r.payload) => {
                let v = self.pkg_uids(&r.payload);
                (!v.is_empty()).then_some(v)
            }
            "UID" => r.payload.trim().parse::<u32>().ok().map(|u| vec![u]),
            _ => None,
        }
    }
}

/// The process rules before GEOIP,CN,DIRECT that uid exclusion covers, and the uids to exclude.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Plan {
    /// sorted, unique; the kept-out apps removed
    pub uids: Vec<u32>,
    /// (1-based index, rule) of each covered rule
    pub rules: Vec<(usize, String)>,
}

/// Walk the rules up to GEOIP,CN,DIRECT (or MATCH): every rule with a target other than DIRECT
/// that names resolvable apps is covered.
pub fn plan(rules: &[Rule], ctx: &Ctx) -> Plan {
    let mut uids = BTreeSet::new();
    let mut covered = Vec::new();
    for (i, r) in rules.iter().enumerate() {
        if r.is_anchor() || r.kind == "MATCH" {
            break;
        }
        if r.target == "DIRECT" {
            continue;
        }
        if let Some(v) = ctx.rule_uids(r) {
            uids.extend(v.into_iter().filter(|u| !ctx.kept_out(*u)));
            covered.push((i + 1, r.raw.clone()));
        }
    }
    Plan { uids: uids.into_iter().collect(), rules: covered }
}

impl Plan {
    /// the rule at 1-based `index` is covered
    pub fn covers(&self, index: usize) -> bool {
        self.rules.iter().any(|(i, _)| *i == index)
    }

    /// the exclude file's text
    pub fn file_text(&self) -> String {
        let mut s =
            String::from("# uids excluded from the CN direct networks (process rules before GEOIP,CN,DIRECT)\n");
        for u in &self.uids {
            s.push_str(&format!("{u}\n"));
        }
        s
    }

    /// run/cn_direct.json with `uidRules` / `excludeUids` added when any rule is covered
    pub fn status_json(&self, st: &CnState) -> String {
        let base = st.to_json();
        if self.rules.is_empty() {
            return base;
        }
        let rules: Vec<String> = self
            .rules
            .iter()
            .map(|(i, r)| format!("{{\"index\":{i},\"rule\":{}}}", crate::util::json_str(r)))
            .collect();
        format!(
            "{},\"uidRules\":[{}],\"excludeUids\":{}}}",
            base.trim_end().trim_end_matches('}'),
            rules.join(","),
            self.uids.len()
        )
    }
}

/// The rules of a generated profile (cngate::profile_gate reads the same list).
fn rules_of(cfg: &Map) -> Vec<Rule> {
    match cfg.get("rules") {
        Some(Value::Arr(a)) => a.iter().map(Rule::from_value).collect(),
        _ => Vec::new(),
    }
}

/// cngate::apply with process rules covered by uid exclusion: the gate (strict) and the
/// warnings (loose) skip the covered rules, and an active state also gets
/// `direct-cn-exclude-uid-file` in the `ebpf:` section.
pub fn apply(cfg: &mut Map, mode: CnMode, ctx: &Ctx) -> (CnState, Plan) {
    let pl = plan(&rules_of(cfg), ctx);
    apply_plan(cfg, mode, pl)
}

/// cngate::apply as if no process rule were covered (X3): the exclude file the covered rules
/// rely on could not be written, and the core takes a missing or unreadable file as "nobody
/// excluded", so those apps' CN traffic would go direct past their rules. Their rules are
/// barriers again (strict: the gate closes on the first; loose: they are warnings), and the
/// section no longer names the file.
pub fn apply_uncovered(cfg: &mut Map, mode: CnMode) -> (CnState, Plan) {
    let r = apply_plan(cfg, mode, Plan::default());
    if let Some(Value::Obj(eb)) = cfg.get_mut("ebpf") {
        eb.remove("direct-cn-exclude-uid-file");
    }
    r
}

fn apply_plan(cfg: &mut Map, mode: CnMode, pl: Plan) -> (CnState, Plan) {
    let gate = crate::cngate::profile_gate_with(cfg, &|i, _| pl.covers(i));
    let warnings =
        if mode == CnMode::Loose { crate::cngate::loose_warnings_with(cfg, &|i, _| pl.covers(i)) } else { Vec::new() };
    let st = CnState { mode, gate, warnings };
    if let Some(Value::Obj(eb)) = cfg.get_mut("ebpf") {
        crate::cngate::apply_section(eb, &st);
        if st.active() {
            eb.insert("direct-cn-exclude-uid-file", Value::str(EXCLUDE_FILE));
        } else {
            eb.remove("direct-cn-exclude-uid-file");
        }
    }
    (st, pl)
}

/// The exclude file's text for the covered rules a generation recorded (run/cn_direct.json's
/// `uidRules`), resolved again with `ctx`: None when the status names no covered rule (nothing
/// to keep fresh). Between generations an app may be reinstalled (a new appId) or installed for
/// another user (a clone, the work profile): the rules stay what the generation proved, only
/// their uids move.
pub fn refreshed_text(status: &str, ctx: &Ctx) -> Option<String> {
    let v = crate::json::parse(status.trim()).ok()?;
    let rules: Vec<Rule> = v
        .get("uidRules")
        .and_then(Value::as_arr)?
        .iter()
        .filter_map(|r| r.get("rule").and_then(Value::as_str))
        .map(Rule::parse)
        .collect();
    if rules.is_empty() {
        return None;
    }
    Some(plan(&rules, ctx).file_text())
}

/// The last generation turned direct-cn on with covered process rules (run/cn_direct.json says
/// `"active":true` and lists `uidRules`): the exclude file must exist while that holds.
fn needs_file(status: &str) -> bool {
    crate::json::parse(status.trim()).is_ok_and(|v| {
        v.get("active") == Some(&Value::Bool(true))
            && v.get("uidRules").and_then(Value::as_arr).is_some_and(|a| !a.is_empty())
    })
}

/// The exclude file is missing while the last generation relies on it (X3): the watch writes it
/// again at once instead of waiting for the next change of the device's apps.
pub fn missing(p: &Paths) -> bool {
    let xf = p.run.join("kited").join("cn_exclude_uids.txt");
    !xf.is_file() && needs_file(&crate::util::read_text(&p.run.join(crate::cngate::STATUS_FILE)).unwrap_or_default())
}

/// Re-resolve run/kited/cn_exclude_uids.txt now (the watch, when the device's apps changed or
/// the file went missing): only while the last generation has direct-cn active with covered
/// rules (a missing file is written again: the core would take it as "nobody excluded", X3);
/// true when it was (re)written. The core follows the file by its mtime, so no reload is needed.
pub fn refresh(p: &Paths, ctx: &Ctx) -> bool {
    let dir = p.run.join("kited");
    let xf = dir.join("cn_exclude_uids.txt");
    let st = crate::util::read_text(&p.run.join(crate::cngate::STATUS_FILE)).unwrap_or_default();
    if !needs_file(&st) {
        return false;
    }
    let Some(text) = refreshed_text(&st, ctx) else { return false };
    if crate::util::read_text(&xf).as_deref() == Some(text.as_str()) {
        return false;
    }
    std::fs::create_dir_all(&dir).is_ok() && crate::util::write_atomic(&xf, text.as_bytes(), 0o644).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cngate::GateReason;

    #[test]
    fn refreshed_text_follows_new_uids() {
        let st = r#"{"enabled":true,"mode":"strict","active":true,"uidRules":[{"index":1,"rule":"PROCESS-NAME,com.arman.firefoxvpn,前置节点"}],"excludeUids":2}"#;
        // reinstalled: a new appId, and a clone in user 10
        let mut c = Ctx::default();
        c.fixed.insert("com.arman.firefoxvpn".into(), vec![10300, 1010300]);
        let t = refreshed_text(st, &c).unwrap();
        assert!(t.ends_with("10300\n1010300\n"), "{t}");
        assert!(!t.contains("10234"), "{t}");
        // uninstalled: nothing left to exclude (the file stays, empty)
        let t = refreshed_text(st, &Ctx::default()).unwrap();
        assert_eq!(t.lines().filter(|l| !l.starts_with('#')).count(), 0, "{t}");
        // no covered rule, or not a status: nothing to refresh
        assert_eq!(refreshed_text(r#"{"enabled":true,"active":true}"#, &c), None);
        assert_eq!(refreshed_text("", &c), None);
    }

    #[test]
    fn uncovered_rules_are_barriers_again() {
        // X3: the exclude file could not be written, so the covered rule must not let the gate
        // through (strict) nor drop out of the warnings (loose)
        let r = ["PROCESS-NAME,com.tencent.mm,Proxy", "GEOIP,CN,DIRECT", "MATCH,Proxy"];
        let mut m = cfg(&r);
        let (st, pl) = apply(&mut m, CnMode::Strict, &ctx());
        assert!(st.active() && pl.covers(1));
        let (st, pl) = apply_uncovered(&mut m, CnMode::Strict);
        assert!(!st.active() && pl.rules.is_empty() && pl.uids.is_empty());
        assert_eq!(st.gate.as_ref().err().map(|e| e.index()), Some(1));
        let Some(Value::Obj(eb)) = m.get("ebpf") else { panic!() };
        assert_eq!(eb.get("direct-cn"), Some(&Value::Bool(false)));
        assert!(eb.get("direct-cn-exclude-uid-file").is_none());
        let mut m = cfg(&r);
        let _ = apply(&mut m, CnMode::Loose, &ctx());
        let (st, _) = apply_uncovered(&mut m, CnMode::Loose);
        assert!(st.active());
        assert_eq!(st.warnings.len(), 1, "{:?}", st.warnings);
        assert!(st.warnings[0].starts_with("第 1 条规则"), "{:?}", st.warnings);
        let Some(Value::Obj(eb)) = m.get("ebpf") else { panic!() };
        assert_eq!(eb.get("direct-cn"), Some(&Value::Bool(true)));
        assert!(eb.get("direct-cn-exclude-uid-file").is_none());
    }

    #[test]
    fn a_missing_exclude_file_is_written_again() {
        // X3: the core takes a missing file as "nobody excluded"; while the last generation has
        // direct-cn active with covered rules the watch writes it again
        let d = std::env::temp_dir().join(format!("concordd-cnx-{}-missing", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut p = Paths::from_env();
        p.run = d.join("run");
        std::fs::create_dir_all(&p.run).unwrap();
        let xf = p.run.join("kited").join("cn_exclude_uids.txt");
        let status = p.run.join(crate::cngate::STATUS_FILE);
        let on = r#"{"enabled":true,"mode":"strict","active":true,"uidRules":[{"index":1,"rule":"UID,10500,Proxy"}],"excludeUids":1}"#;
        // no status yet, or direct-cn off: nothing needed, nothing written
        assert!(!missing(&p) && !refresh(&p, &ctx()));
        std::fs::write(&status, on.replace("\"active\":true", "\"active\":false")).unwrap();
        assert!(!missing(&p) && !refresh(&p, &ctx()) && !xf.exists());
        // active with a covered rule and no file (run/kited gone too): written again
        std::fs::write(&status, on).unwrap();
        assert!(missing(&p));
        assert!(refresh(&p, &ctx()));
        assert!(!missing(&p));
        assert!(std::fs::read_to_string(&xf).unwrap().ends_with("\n10500\n"));
        // unchanged: not rewritten
        assert!(!refresh(&p, &ctx()));
        // active without covered rules: no file needed
        std::fs::remove_file(&xf).unwrap();
        std::fs::write(&status, r#"{"enabled":true,"mode":"strict","active":true}"#).unwrap();
        assert!(!missing(&p) && !refresh(&p, &ctx()));
        let _ = std::fs::remove_dir_all(&d);
    }

    fn rules(v: &[&str]) -> Vec<Rule> {
        v.iter().map(|s| Rule::parse(s)).collect()
    }

    fn ctx() -> Ctx {
        let mut c = Ctx::default();
        c.fixed.insert("com.arman.firefoxvpn".into(), vec![10234, 1010234]);
        c.fixed.insert("com.tencent.mm".into(), vec![10111]);
        c
    }

    fn cfg(rules: &[&str]) -> Map {
        let mut m = Map::new();
        m.insert("rules", Value::Arr(rules.iter().map(|r| Value::str(*r)).collect()));
        m.insert("ebpf", Value::Obj(Map::new()));
        m
    }

    #[test]
    fn process_rule_before_geoip_cn_is_covered() {
        // the real case: rule 1 used to close the gate
        let r =
            ["PROCESS-NAME,com.arman.firefoxvpn,前置节点", "DOMAIN-SUFFIX,cn,DIRECT", "GEOIP,CN,DIRECT", "MATCH,Proxy"];
        let pl = plan(&rules(&r), &ctx());
        assert_eq!(pl.uids, vec![10234, 1010234]);
        assert_eq!(pl.rules, vec![(1, r[0].to_string())]);
        assert!(matches!(crate::cngate::cn_direct_gate(&rules(&r)), Err(GateReason::Barrier { index: 1, .. })));
        let mut c = cfg(&r);
        let (st, _) = apply(&mut c, CnMode::Strict, &ctx());
        assert!(st.gate.is_ok() && st.active());
        let Some(Value::Obj(eb)) = c.get("ebpf") else { panic!() };
        assert_eq!(eb.get("direct-cn"), Some(&Value::Bool(true)));
        assert_eq!(eb.get("direct-cn-exclude-uid-file").and_then(Value::as_str), Some(EXCLUDE_FILE));
        assert_eq!(pl.file_text().lines().skip(1).collect::<Vec<_>>(), vec!["10234", "1010234"]);
        let j = pl.status_json(&st);
        assert!(crate::json::parse(&j).is_ok(), "{j}");
        assert!(j.contains("\"uidRules\":[{\"index\":1,") && j.ends_with("\"excludeUids\":2}"), "{j}");
    }

    #[test]
    fn what_stays_a_barrier() {
        let c = ctx();
        for (r, idx) in [
            // not installed: no uid to exclude
            (vec!["PROCESS-NAME,com.gone,Proxy", "GEOIP,CN,DIRECT"], 1),
            // a path is not an app; regex forms are not resolved
            (vec!["PROCESS-PATH,/system/bin/curl,Proxy", "GEOIP,CN,DIRECT"], 1),
            (vec!["PROCESS-NAME-REGEX,.*vpn,Proxy", "GEOIP,CN,DIRECT"], 1),
            // a covered rule does not lift a later barrier
            (vec!["PROCESS-NAME,com.tencent.mm,Proxy", "GEOSITE,google,Proxy", "GEOIP,CN,DIRECT"], 2),
            // not a package name (a native process)
            (vec!["PROCESS-NAME,curl/x,Proxy", "GEOIP,CN,DIRECT"], 1),
        ] {
            let mut m = cfg(&r);
            let (st, _) = apply(&mut m, CnMode::Strict, &c);
            assert_eq!(st.gate.as_ref().err().map(|e| e.index()), Some(idx), "{r:?}");
            let Some(Value::Obj(eb)) = m.get("ebpf") else { panic!() };
            assert_eq!(eb.get("direct-cn"), Some(&Value::Bool(false)));
            assert!(eb.get("direct-cn-exclude-uid-file").is_none());
        }
        // UID rules resolve directly; DIRECT targets and rules after the anchor are ignored
        let pl = plan(
            &rules(&[
                "UID,10500,Proxy",
                "PROCESS-NAME,com.tencent.mm,DIRECT",
                "GEOIP,CN,DIRECT",
                "PROCESS-NAME,com.arman.firefoxvpn,Proxy",
            ]),
            &c,
        );
        assert_eq!((pl.uids, pl.rules.len()), (vec![10500], 1));
        // switch off: the gate still says what it would do, nothing is written to ebpf:
        let mut m = cfg(&["PROCESS-NAME,com.tencent.mm,Proxy", "GEOIP,CN,DIRECT"]);
        let (st, pl) = apply(&mut m, CnMode::Off, &c);
        assert!(st.gate.is_ok() && !st.active() && pl.uids == vec![10111]);
    }

    #[test]
    fn loose_mode_skips_covered_rules_in_warnings() {
        // integrate/r3 (#30 x #31): a covered process rule keeps its CN traffic in the core in
        // loose mode too, so it is not listed as overridden; the uncovered barrier still is
        let r = ["PROCESS-NAME,com.tencent.mm,Proxy", "GEOSITE,google,Proxy", "GEOIP,CN,DIRECT", "MATCH,Proxy"];
        let mut m = cfg(&r);
        let (st, pl) = apply(&mut m, CnMode::Loose, &ctx());
        assert!(st.active() && pl.covers(1));
        assert_eq!(st.warnings.len(), 1, "{:?}", st.warnings);
        assert!(st.warnings[0].starts_with("第 2 条规则"), "{:?}", st.warnings);
        let Some(Value::Obj(eb)) = m.get("ebpf") else { panic!() };
        assert_eq!(eb.get("direct-cn"), Some(&Value::Bool(true)));
        assert_eq!(eb.get("direct-cn-exclude-uid-file").and_then(Value::as_str), Some(EXCLUDE_FILE));
        // without the uid the same rule is a warning
        let mut m = cfg(&r);
        let (st, _) = apply(&mut m, CnMode::Loose, &Ctx::default());
        assert_eq!(st.warnings.len(), 2, "{:?}", st.warnings);
        // the status keeps both #30's mode / warnings and #31's uidRules
        let j = pl.status_json(&apply(&mut cfg(&r), CnMode::Loose, &ctx()).0);
        assert!(j.contains("\"mode\":\"loose\"") && j.contains("\"warnings\":[") && j.contains("\"uidRules\""), "{j}");
    }

    #[test]
    fn kept_out_apps_are_not_excluded() {
        // blacklist mode: firefoxvpn's main-user uid never reaches the core anyway
        let mut c = ctx();
        c.selecting = true;
        c.selected = [10234].into_iter().collect();
        let r = rules(&["PROCESS-NAME,com.arman.firefoxvpn,Proxy", "GEOIP,CN,DIRECT"]);
        assert_eq!(plan(&r, &c).uids, vec![1010234]);
        // whitelist mode: only the selected apps are steered at all
        c.proxy_mode = true;
        assert_eq!(plan(&r, &c).uids, vec![10234]);
        // the covered rule still counts as covered either way
        assert!(plan(&r, &c).covers(1));
        assert_eq!(
            Plan::default()
                .status_json(&CnState { mode: CnMode::Off, gate: Ok(()), warnings: Vec::new() })
                .matches("uidRules")
                .count(),
            0
        );
    }
}

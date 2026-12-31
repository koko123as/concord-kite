//! The core's outbound mode as concordd keeps it (docs/ebpf-config.md §12.3; NetProxy
//! `ARCHITECTURE.md`「出站模式与网络策略」, `internal/inbound/runtime.go::WithDNSBypass`).
//!
//! - default mode: the mode chosen in the panel (`POST ?a=mode&mode=…`, saved in run/mode.json),
//!   else the generated profile's own `mode` (subscription / override);
//! - actual mode: what the core runs. The Wi-Fi policy (wifipolicy.rs, §12.4) only changes the
//!   actual mode (`direct` while it matches), never the default mode;
//! - while the actual mode is `direct`, gen projects the enabled eBPF paths' dns-mode as `off`
//!   (settings.ini keeps the preference), so a switch into or out of `direct` regenerates and
//!   reloads only when that changes the listener (some enabled path has dns-mode ≠ off); otherwise
//!   the mode is switched over the controller (`PATCH /configs`) and read back (`GET /configs`).
//!   A failed controller call is not covered by a reload: the error is returned and logged, the
//!   saved default mode stays.
//!
//! Every change runs under the state lock (the callers hold it). After a start / apply / reload the
//! service calibrates the core to the actual mode (`calibrate`), so a start never reloads twice.
use std::path::Path;
use std::time::Duration;

use crate::json::{self, Value};
use crate::settings::Ini;
use crate::util::{json_str, read_text, Paths};

pub const STATE_FILE: &str = "mode.json";
pub const MODES: [&str; 3] = ["rule", "global", "direct"];

/// run/mode.json
#[derive(Clone, Debug, Default, PartialEq)]
pub struct State {
    /// the default mode chosen in the panel ("" = the profile's own)
    pub saved: String,
    /// the Wi-Fi policy wants `direct` now (wifipolicy.rs)
    pub policy_direct: bool,
    /// what the last pass of the Wi-Fi policy saw (status `wifiPolicy`)
    pub wifi: bool,
    pub ssid: String,
    pub note: String,
    /// the profile the core runs was generated for actual mode `direct` (dns-mode off)
    pub gen_direct: bool,
}

impl State {
    pub fn load(run: &Path) -> State {
        let Some(v) = read_text(&run.join(STATE_FILE)).and_then(|t| json::parse(t.trim()).ok()) else {
            return State::default();
        };
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let b = |k: &str| matches!(v.get(k), Some(Value::Bool(true)));
        let saved = s("saved");
        State {
            saved: if MODES.contains(&saved.as_str()) { saved } else { String::new() },
            policy_direct: b("policyDirect"),
            wifi: b("wifi"),
            ssid: s("ssid"),
            note: s("note"),
            gen_direct: b("genDirect"),
        }
    }

    pub fn to_json(&self) -> String {
        format!(
            "{{\"saved\":{},\"policyDirect\":{},\"wifi\":{},\"ssid\":{},\"note\":{},\"genDirect\":{}}}",
            json_str(&self.saved),
            self.policy_direct,
            self.wifi,
            json_str(&self.ssid),
            json_str(&self.note),
            self.gen_direct
        )
    }

    pub fn save(&self, run: &Path) {
        let _ = crate::util::write_atomic(&run.join(STATE_FILE), format!("{}\n", self.to_json()).as_bytes(), 0o644);
    }
}

/// A mode as the core writes it (`Rule` / `rule`), lowercase; "" for anything else
pub fn norm(m: &str) -> String {
    let m = m.trim().to_ascii_lowercase();
    if MODES.contains(&m.as_str()) {
        m
    } else {
        String::new()
    }
}

/// The `mode` of a generated profile text (concordd's header line, then JSON); "rule" when it has
/// none (the core's default)
pub fn mode_of_profile(text: &str) -> String {
    let body = text.split_once('\n').map_or(text, |(h, b)| if h.trim_start().starts_with('{') { text } else { b });
    let m = json::parse(body.trim()).ok().and_then(|v| v.get("mode").and_then(Value::as_str).map(norm));
    m.filter(|m| !m.is_empty()).unwrap_or_else(|| "rule".into())
}

/// The profile's own mode: run/profile.gen.yaml
pub fn profile_mode(run: &Path) -> String {
    mode_of_profile(&read_text(&run.join("profile.gen.yaml")).unwrap_or_default())
}

/// The default mode for a profile whose own mode is `profile`
pub fn default_mode_for(st: &State, profile: &str) -> String {
    if st.saved.is_empty() {
        let n = norm(profile);
        if n.is_empty() {
            "rule".into()
        } else {
            n
        }
    } else {
        st.saved.clone()
    }
}

/// The Wi-Fi policy is on (WIFI_POLICY_ENABLED=1): its decision counts
pub fn policy_on(ini: &Ini) -> bool {
    ini.get("WIFI_POLICY_ENABLED") == "1"
}

/// The actual mode for a profile whose own mode is `profile`
pub fn actual_for(st: &State, ini: &Ini, profile: &str) -> String {
    if policy_on(ini) && st.policy_direct {
        "direct".into()
    } else {
        default_mode_for(st, profile)
    }
}

/// For gen (§12.3): the profile being generated (own mode `profile`) runs in actual mode direct, so
/// the enabled paths take dns-mode off. Records the answer (run/mode.json genDirect) for the next
/// switch to compare with.
pub fn direct_for_gen(run: &Path, ini: &Ini, profile: &str) -> bool {
    if crate::gen::check_settings().is_some() {
        // d6 check-only generation: the same answer, nothing recorded
        return actual_for(&State::load(run), ini, profile) == "direct";
    }
    let mut st = State::load(run);
    let d = actual_for(&st, ini, profile) == "direct";
    if st.gen_direct != d {
        st.gen_direct = d;
        st.save(run);
    }
    d
}

/// Some enabled eBPF path takes over DNS (its saved dns-mode is not off): only then does
/// `direct` change the listener (keys missing from settings.ini: settings.def's defaults)
pub fn dns_sensitive(ini: &Ini) -> bool {
    let sv = |k: &str| {
        let v = ini.get(k);
        if ini.raw(k).is_some() && !v.is_empty() {
            v
        } else {
            crate::settings::def_default(crate::settings::DEF, k).unwrap_or_default()
        }
    };
    ["EBPF_LOCAL", "EBPF_SHARED"]
        .iter()
        .any(|p| sv(&format!("{p}_ENABLED")) == "1" && sv(&format!("{p}_DNS_MODE")) != "off")
}

fn ctl(p: &Paths, ini: &Ini) -> (u16, String) {
    let tok = read_text(&p.token).map(|t| t.replace(['\r', '\n'], "")).unwrap_or_default();
    (ini.controller_port(), tok)
}

/// The core's mode (`GET /configs`), None when it does not answer
pub fn core_mode(p: &Paths, ini: &Ini) -> Option<String> {
    let (port, tok) = ctl(p, ini);
    let (code, body) = crate::service::clash(port, &tok, "GET", "/configs", "", Duration::from_secs(3))?;
    if code != 200 {
        return None;
    }
    let v = json::parse(body.trim()).ok()?;
    v.get("mode").and_then(Value::as_str).map(norm)
}

/// `PATCH /configs {"mode":…}`, then `GET /configs` must say it
pub fn set_core_mode(p: &Paths, ini: &Ini, mode: &str) -> Result<(), String> {
    let (port, tok) = ctl(p, ini);
    let body = format!("{{\"mode\":{}}}", json_str(mode));
    match crate::service::clash(port, &tok, "PATCH", "/configs", &body, Duration::from_secs(3)) {
        Some((200 | 204, _)) => {}
        Some((c, b)) => {
            return Err(format!("核心拒绝切换模式（HTTP {c}）{}", b.trim().chars().take(200).collect::<String>()))
        }
        None => return Err("核心的控制接口没有响应".into()),
    }
    match core_mode(p, ini) {
        Some(m) if m == mode => Ok(()),
        Some(m) => Err(format!("核心模式回读为 {m}，不是 {mode}")),
        None => Err("切换后读不到核心模式（GET /configs 没有响应）".into()),
    }
}

fn running(p: &Paths) -> bool {
    crate::util::alive(&p.run.join("concord.pid"), "concord").is_some()
}

/// What a switch did
#[derive(Debug, PartialEq)]
pub enum Switched {
    /// the core is not running: the next start uses it
    Saved,
    /// switched over the controller
    Patched(String),
    /// regenerated and reloaded (the listener's DNS changed), then calibrated
    Reloaded(String),
}

/// Bring the core to the actual mode the state and settings give now (caller holds the state
/// lock). `apply` regenerates and reloads (`concordd service apply`, which calibrates after the
/// reload): the API passes its own (the panel's message), the Wi-Fi policy the plain one.
pub fn switch(p: &Paths, ini: &Ini, apply: &dyn Fn() -> Result<(), String>) -> Result<Switched, String> {
    let st = State::load(&p.run);
    let target = actual_for(&st, ini, &profile_mode(&p.run));
    if !running(p) {
        return Ok(Switched::Saved);
    }
    if (target == "direct") != st.gen_direct && dns_sensitive(ini) {
        apply().map_err(|e| {
            crate::util::log(p, "mode", &format!("切换到 {target} 需要重新生成入站，失败：{e}"));
            e
        })?;
        return Ok(Switched::Reloaded(target));
    }
    if core_mode(p, ini).as_deref() == Some(target.as_str()) {
        return Ok(Switched::Patched(target));
    }
    set_core_mode(p, ini, &target).map_err(|e| {
        crate::util::log(p, "mode", &format!("切换核心模式到 {target} 失败：{e}"));
        e
    })?;
    crate::util::log(p, "mode", &format!("核心模式已切换为 {target}"));
    Ok(Switched::Patched(target))
}

/// After a start / apply / reload: the core runs the profile's own mode, bring it to the actual
/// mode (no reload: the profile was generated with the same state). Errors are logged only.
pub fn calibrate(p: &Paths) {
    let ini = Ini::load(&p.settings_ini());
    let st = State::load(&p.run);
    let target = actual_for(&st, &ini, &profile_mode(&p.run));
    match core_mode(p, &ini) {
        Some(m) if m == target => {}
        Some(_) => {
            if let Err(e) = set_core_mode(p, &ini, &target) {
                crate::util::log(p, "mode", &format!("启动后校准核心模式到 {target} 失败：{e}"));
            }
        }
        None => crate::util::log(p, "mode", "启动后读不到核心模式（GET /configs 没有响应），未校准"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_state_round_trip_and_defaults() {
        let st = State {
            saved: "global".into(),
            policy_direct: true,
            wifi: true,
            ssid: "Home 5G".into(),
            note: "n".into(),
            gen_direct: true,
        };
        let d = std::env::temp_dir().join(format!("concordd-mode-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&d);
        st.save(&d);
        assert_eq!(State::load(&d), st);
        // an unknown saved mode is dropped
        std::fs::write(d.join(STATE_FILE), "{\"saved\":\"bogus\"}").unwrap();
        assert_eq!(State::load(&d).saved, "");
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(State::load(Path::new("/nonexistent")), State::default());
    }

    #[test]
    fn mode_actual_follows_policy_then_saved_then_profile() {
        let on = Ini::parse("WIFI_POLICY_ENABLED=1\n");
        let off = Ini::parse("WIFI_POLICY_ENABLED=0\n");
        let mut st = State::default();
        assert_eq!(actual_for(&st, &on, "Global"), "global");
        assert_eq!(actual_for(&st, &on, ""), "rule");
        st.saved = "direct".into();
        // a direct chosen by hand is the default mode: gen projects dns off for it too
        assert_eq!(actual_for(&st, &off, "rule"), "direct");
        st.saved = "rule".into();
        st.policy_direct = true;
        assert_eq!(actual_for(&st, &on, "global"), "direct");
        // the policy switched off: its last decision no longer counts
        assert_eq!(actual_for(&st, &off, "global"), "rule");
    }

    #[test]
    fn mode_of_generated_profile() {
        assert_eq!(mode_of_profile("# generated by concordd\n{\"mode\":\"Global\",\"x\":1}\n"), "global");
        assert_eq!(mode_of_profile("{\"mode\":\"direct\"}"), "direct");
        assert_eq!(mode_of_profile("# h\n{\"x\":1}"), "rule");
        assert_eq!(mode_of_profile(""), "rule");
    }

    #[test]
    fn mode_dns_sensitive_by_enabled_paths() {
        // fresh install: local respect_policy → sensitive
        assert!(dns_sensitive(&Ini::parse("")));
        assert!(!dns_sensitive(&Ini::parse("EBPF_LOCAL_DNS_MODE=off\n")));
        // shared hijack counts only while shared is on
        assert!(!dns_sensitive(&Ini::parse("EBPF_LOCAL_DNS_MODE=off\nEBPF_SHARED_ENABLED=0\n")));
        assert!(dns_sensitive(&Ini::parse("EBPF_LOCAL_DNS_MODE=off\nEBPF_SHARED_ENABLED=1\n")));
        assert!(!dns_sensitive(&Ini::parse("EBPF_LOCAL_ENABLED=0\nEBPF_SHARED_ENABLED=1\nEBPF_SHARED_DNS_MODE=off\n")));
    }
}

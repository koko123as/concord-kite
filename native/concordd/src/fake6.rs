//! Read-only status of IPV6_FAKE for the panel (status API `fake6`): what the settings ask for
//! (`IPV6_FAKE`, `FAKE6_PREFER`, and the address `local.fake6` is projected with). Nothing else.
//!
//! Decision (r30 c2, after r10): the kited-era readers are gone. Until r9 this status also read
//! what kited applied (run/kited/state.json: address, tables, nets), the supervisor's feature line
//! (run/ebpf.features), the probe's dummy_link check (run/ebpf.probe.json) and two counters
//! (REDIRECTED6, FAKE6_DROP) from kited's pinned KITED_STATS map. Since b3 / r30 nothing writes any
//! of them: kited, the supervisor's feature events, `concordd ebpf probe` and the r9 kited library
//! are retired (tests/MIGRATION.md), so those keys were always empty / null.
//! Reference: NetProxy host dfa07887 has no fake6 and its status API reads no data-plane state;
//! data-plane facts come only from the core (`sing-box tools ebpf status`, ported as `a=ebpf_diag`,
//! src/netproxyd/internal/inbound/diagnostic.go). docs/ebpf-config.md §5: fake6 belongs to the
//! core ("concordd 不碰 fake6"), and Q6 keeps no FAKE6_DROP counter in the BPF programs.
//! Reason: there is no data source to rewire to in concordd (the core exposes no fake6 state), so
//! reading dead files would only show "not active" forever; the keys are dropped instead of faked.
use crate::settings::{fake6_configured, fake6_projected, Ini};
use crate::util::json_str;

/// The `fake6` object of the status API (all keys always present).
pub fn status_json(ini: &Ini) -> String {
    let enabled = ini.get("IPV6_FAKE") == "1";
    let prefer = if ini.get("FAKE6_PREFER") == "ipv6" { "ipv6" } else { "ipv4" };
    // projected: whether the profile gen writes carries local.fake6 (the local path can be off)
    format!(
        "{{\"enabled\":{},\"prefer\":\"{}\",\"configured\":{},\"projected\":{}}}",
        enabled,
        prefer,
        json_str(&fake6_configured(ini)),
        fake6_projected(ini)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::{parse, Value};

    fn keys(v: &Value) -> Vec<String> {
        match v {
            Value::Obj(m) => m.keys().map(|k| k.to_string()).collect(),
            _ => panic!("not an object: {v:?}"),
        }
    }

    #[test]
    fn status_from_settings() {
        let s = parse(&status_json(&Ini::parse("IPV6_FAKE=1\n"))).unwrap();
        assert_eq!(keys(&s), ["enabled", "prefer", "configured", "projected"]);
        let Value::Obj(m) = &s else { unreachable!() };
        assert_eq!(m.get("enabled"), Some(&Value::Bool(true)));
        assert_eq!(m.get("prefer"), Some(&Value::Str("ipv4".into())));
        assert_eq!(m.get("configured"), Some(&Value::Str("fd00:c0c0::1".into())));
        let s = parse(&status_json(&Ini::parse("IPV6_FAKE=0\nFAKE6_PREFER=ipv6\n"))).unwrap();
        let Value::Obj(m) = &s else { unreachable!() };
        assert_eq!(m.get("enabled"), Some(&Value::Bool(false)));
        assert_eq!(m.get("prefer"), Some(&Value::Str("ipv6".into())));
        assert_eq!(m.get("configured"), Some(&Value::Str("2001:db8:c0c0::1".into())));
    }

    /// B4 (Q11): `projected` follows gen (IPV6_FAKE=1 and the local path on), not IPV6_FAKE alone.
    /// No upstream counterpart (NetProxy dfa0788 has no fake6).
    #[test]
    fn projected_needs_the_local_path() {
        let m = |ini: &str| match parse(&status_json(&Ini::parse(ini))).unwrap() {
            Value::Obj(m) => (m.get("enabled").cloned(), m.get("projected").cloned()),
            v => panic!("{v:?}"),
        };
        let (t, f) = (Some(Value::Bool(true)), Some(Value::Bool(false)));
        assert_eq!(m("IPV6_FAKE=1\n"), (t.clone(), t.clone()));
        assert_eq!(m("IPV6_FAKE=1\nEBPF_LOCAL_ENABLED=0\n"), (t.clone(), f.clone()));
        assert_eq!(m("IPV6_FAKE=0\nEBPF_LOCAL_ENABLED=1\n"), (f.clone(), f.clone()));
        // §261: an empty EBPF_LOCAL_ENABLED takes settings.def's default (1), as gen's eb_spec does
        assert_eq!(m("IPV6_FAKE=1\nEBPF_LOCAL_ENABLED=\n"), (t.clone(), t.clone()));
        // diag-fake6: without local IPv6 gen refuses local.fake6, so it is not projected either
        assert_eq!(m("IPV6_FAKE=1\nEBPF_LOCAL_IPV6=0\n"), (t.clone(), f.clone()));
    }

    /// The kited-era keys (address, state, dummyLink, tables, nets, fake6Drop, redirected6) had no
    /// writer left; they must not come back as always-empty values.
    #[test]
    fn no_kited_era_keys() {
        let s = status_json(&Ini::parse("IPV6_FAKE=1\nFAKE6=fd00::5\n"));
        for k in ["address", "state", "dummyLink", "tables", "nets", "fake6Drop", "redirected6", "pin_dir"] {
            assert!(!s.contains(&format!("\"{k}\"")), "{k} in {s}");
        }
    }

    /// concordd reads no data-plane file for this status: the retired files are never opened.
    #[test]
    fn reads_no_retired_files() {
        let src = include_str!("fake6.rs");
        let code = src.split("#[cfg(test)]").next().unwrap();
        for f in ["kited/state.json", "KITED_STATS", "ebpf.features", "ebpf.probe.json", "SYS_bpf"] {
            assert!(!code.lines().filter(|l| !l.trim_start().starts_with("//")).any(|l| l.contains(f)), "{f}");
        }
    }
}

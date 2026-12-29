//! The listener factory's parse step (docs/engine-hooks.rs ① `ListenerFactory::parse`, sing-box
//! `inbound.Register(TypeEBPF, NewInbound)`): what the core-ebpf factory runs for one `type: ebpf`
//! listener of the profile, in the contract's order (docs/ebpf-config.md §2, §4):
//!
//! 1. the kite listener rules: name `kite-ebpf`, at most one (`validate_ebpf_listener`);
//! 2. the body without `name` / `type`: `listen` / `port` / `ports`, unknown fields, typed decoding
//!    (`options::decode`);
//! 3. `NewInbound` (`inbound::new_inbound`) with what the profile and the installed extension give.
//!
//! The concord-side types (`concord_common::ext::ParseEnv`) stay in the patch; [`ParseEnv`] carries
//! the same fields as plain data, plus the two extension points `NewInbound` checks.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::inbound::{new_inbound, validate_ebpf_listener, InboundEnv, InboundSpec};
use crate::options::decode;
use crate::prefix::Prefix;
use crate::{Error, Result};

/// The keys concord itself reads from every listener map before handing it to a factory. The
/// generic listener keys `rule` / `proxy` are not among them: the ebpf listener does not carry them
/// (NetProxy, docs/ebpf-config.md §2), so they reach `decode` and are refused as unknown fields.
const LISTENER_META_KEYS: &[&str] = &["name", "type"];

/// What the factory reads besides the listener map (docs/engine-hooks.rs ① `ParseEnv`).
#[derive(Clone, Debug, Default)]
pub struct ParseEnv<'a> {
    /// concord `dns.fake-ip-range`
    pub fake_ip_v4: Option<(Ipv4Addr, u8)>,
    /// concord `dns.fake-ip-range6`
    pub fake_ip_v6: Option<(Ipv6Addr, u8)>,
    /// the profile's `rule-providers` names
    pub rule_provider_names: &'a [String],
    /// `std::env::consts::OS` (sing-box `runtime.GOOS`)
    pub os: &'a str,
    /// how many `type: ebpf` listeners the profile has
    pub same_type_count: usize,
    /// the engine hooks are installed (`missing network manager` otherwise, §4 step 10)
    pub network_manager: bool,
    /// the socket registration hook is installed (`eBPF self-bypass sockets were not prepared`
    /// otherwise when local is enabled, §4 step 11)
    pub self_bypass: bool,
}

fn fakeip_prefix(addr: IpAddr, bits: u8, family: &str) -> Result<Prefix> {
    // sing-box `protocol/ebpf/fakeip.go::normalizeFakeIPPrefixes`: an invalid range is refused with
    // this text; concord validates its own ranges first, so this only guards the conversion.
    Prefix::new(addr, bits)
        .ok_or_else(|| Error::new(format!("invalid {family} FakeIP range for eBPF inbound: {addr}/{bits}")))
}

/// The listener factory's `parse` for one `type: ebpf` listener. `raw` is the listener's map as
/// written, `name` and `type` included (patch 0001 `ListenerFactory::parse`).
pub fn parse_listener(
    name: &str,
    raw: &serde_json::Map<String, serde_json::Value>,
    env: &ParseEnv<'_>,
) -> Result<InboundSpec> {
    validate_ebpf_listener(name, env.same_type_count)?;
    let body: serde_json::Map<String, serde_json::Value> = raw
        .iter()
        .filter(|(k, _)| !LISTENER_META_KEYS.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let options = decode(&serde_json::Value::Object(body))?;
    let fakeip_v4 = env.fake_ip_v4.map(|(a, b)| fakeip_prefix(IpAddr::V4(a), b, "IPv4")).transpose()?;
    let fakeip_v6 = env.fake_ip_v6.map(|(a, b)| fakeip_prefix(IpAddr::V6(a), b, "IPv6")).transpose()?;
    let rule_providers: HashSet<String> = env.rule_provider_names.iter().cloned().collect();
    new_inbound(
        &options,
        &InboundEnv {
            goos: env.os,
            fakeip_v4,
            fakeip_v6,
            rule_providers: &rule_providers,
            network_manager: env.network_manager,
            self_bypass: env.self_bypass,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(v: serde_json::Value) -> serde_json::Map<String, serde_json::Value> {
        match v {
            serde_json::Value::Object(m) => m,
            _ => unreachable!(),
        }
    }

    fn env(providers: &[String]) -> ParseEnv<'_> {
        ParseEnv {
            rule_provider_names: providers,
            os: "android",
            same_type_count: 1,
            network_manager: true,
            self_bypass: true,
            ..Default::default()
        }
    }

    #[test]
    fn parses_the_generated_listener() {
        // docs/ebpf-config.md §12.1 (new install)
        let providers = vec!["kite-bypass".to_string(), "kite-cn".to_string()];
        let raw = map(serde_json::json!({
            "name": "kite-ebpf", "type": "ebpf",
            "network": ["tcp", "udp"], "udp-timeout": 300, "tc-priority": 1, "dns-hijack": ["any:53"],
            "local": {
                "enabled": true, "data-plane": "socket_assign", "dns-mode": "respect_policy", "ipv6": true,
                "bypass-private-address": true, "bypass-mark": [{"mark": 0x2000000, "mask": 0x2000000}],
                "bypass-rule-set": ["kite-bypass", "kite-cn"], "fake6": "fd00:c0c0::1"
            },
            "shared": {"enabled": false}
        }));
        let s = parse_listener("kite-ebpf", &raw, &env(&providers)).unwrap();
        assert_eq!(s.local_bypass_rule_set, providers);
        assert_eq!(s.dns_hijack, vec!["any:53".to_string()]);
        assert_eq!(s.fake6, Some("fd00:c0c0::1".parse().unwrap()));
        assert_eq!(s.udp_timeout, 300 * 1_000_000_000);
    }

    #[test]
    fn listener_rules_come_first() {
        // a wrong name wins over a body error
        let raw = map(serde_json::json!({"name": "x", "type": "ebpf", "port": 1}));
        assert_eq!(parse_listener("x", &raw, &env(&[])).unwrap_err().0, "ebpf listener must be named kite-ebpf");
        let raw = map(serde_json::json!({"name": "kite-ebpf", "type": "ebpf", "port": 1}));
        let e = ParseEnv { same_type_count: 2, ..env(&[]) };
        assert_eq!(parse_listener("kite-ebpf", &raw, &e).unwrap_err().0, "only one ebpf listener is allowed");
        assert_eq!(
            parse_listener("kite-ebpf", &raw, &env(&[])).unwrap_err().0,
            "ebpf listener does not take listen/port"
        );
        let raw = map(serde_json::json!({"name": "kite-ebpf", "type": "ebpf", "bogus": 1}));
        assert_eq!(parse_listener("kite-ebpf", &raw, &env(&[])).unwrap_err().0, "unknown field bogus in ebpf listener");
    }

    #[test]
    fn generic_rule_and_proxy_keys_are_refused() {
        // docs/ebpf-config.md §2 (decided 2026-12-30): like NetProxy, the ebpf listener carries no
        // concord listener `rule` / `proxy`; the patch hands the factory None for both, and the keys
        // are refused as unknown fields.
        for key in ["rule", "proxy"] {
            let mut raw = map(serde_json::json!({"name": "kite-ebpf", "type": "ebpf"}));
            raw.insert(key.to_string(), serde_json::json!("x"));
            assert_eq!(
                parse_listener("kite-ebpf", &raw, &env(&[])).unwrap_err().0,
                format!("unknown field {key} in ebpf listener")
            );
        }
    }

    #[test]
    fn profile_values_reach_new_inbound() {
        let raw = map(serde_json::json!({"name": "kite-ebpf", "type": "ebpf", "local": {"bypass-rule-set": "nope"}}));
        assert_eq!(
            parse_listener("kite-ebpf", &raw, &env(&[])).unwrap_err().0,
            "parse local.bypass-rule-set: rule-provider not found: nope"
        );
        let raw = map(serde_json::json!({"name": "kite-ebpf", "type": "ebpf", "fakeip-icmp": "reply"}));
        assert_eq!(
            parse_listener("kite-ebpf", &raw, &env(&[])).unwrap_err().0,
            "fakeip-icmp=reply requires a FakeIP range to be configured (dns.fake-ip-range)"
        );
        let raw = map(serde_json::json!({
            "name": "kite-ebpf", "type": "ebpf", "fakeip-icmp": "reply", "local": {"data-plane": "socket_assign"}
        }));
        let e = ParseEnv { fake_ip_v4: Some(("198.18.0.0".parse().unwrap(), 15)), ..env(&[]) };
        let s = parse_listener("kite-ebpf", &raw, &e).unwrap();
        assert_eq!(s.fakeip_v4, Some(Prefix::must("198.18.0.0/15")));
        assert!(s.fakeip_icmp_reply);
        let e = ParseEnv { network_manager: false, ..env(&[]) };
        let raw = map(serde_json::json!({"name": "kite-ebpf", "type": "ebpf"}));
        assert_eq!(parse_listener("kite-ebpf", &raw, &e).unwrap_err().0, "missing network manager");
        let e = ParseEnv { os: "linux", ..env(&[]) };
        let raw = map(serde_json::json!({"name": "kite-ebpf", "type": "ebpf", "local": {"include-package": "a.b"}}));
        assert_eq!(
            parse_listener("kite-ebpf", &raw, &e).unwrap_err().0,
            "include-android-user, include-package, and exclude-package are only supported on Android"
        );
    }
}

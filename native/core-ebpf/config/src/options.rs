//! The `type: ebpf` listener as written in the concord profile: sing-box `option/ebpf.go`
//! (`EBPFInboundOptions` / `EBPFLocalOptions` / `EBPFSharedOptions` / `EBPFMarkMatch`) with the field
//! names written kebab-case (docs/ebpf-config.md §3), plus the kite extensions `local.fake6` and
//! `dns-hijack`. Values (`socket_assign`, `respect_policy`, …) keep sing-box's spelling.
//!
//! Decoding is strict like sing-box's: unknown fields are refused. Absent and zero values are kept
//! apart where upstream keeps them apart (`*bool`, empty strings), because validation depends on it.
use serde::de::{self, Deserializer};
use serde::Deserialize;

use crate::duration::parse_duration;
use crate::prefix::Prefix;
use crate::{Error, Result};

/// sing `common/json/badoption.Listable[T]`: a list, or a single value standing for a one-item list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listable<T>(pub Vec<T>);

impl<T> Default for Listable<T> {
    fn default() -> Self {
        Listable(Vec::new())
    }
}

impl<T> std::ops::Deref for Listable<T> {
    type Target = Vec<T>;
    fn deref(&self) -> &Vec<T> {
        &self.0
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Listable<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw<T> {
            Many(Vec<T>),
            One(T),
            Null(()),
        }
        Ok(match Raw::<T>::deserialize(d)? {
            Raw::Many(v) => Listable(v),
            Raw::One(v) => Listable(vec![v]),
            Raw::Null(()) => Listable(Vec::new()),
        })
    }
}

/// Go `strconv.ParseUint(s, 0, bitSize)`: 0x / 0o / 0b / leading-0 octal prefixes, `_` separators
/// only after a prefix.
pub fn parse_uint_base0(s: &str, bits: u32) -> std::result::Result<u64, String> {
    let err = |why: &str| format!("strconv.ParseUint: parsing \"{s}\": {why}");
    if s.is_empty() {
        return Err(err("invalid syntax"));
    }
    let (digits, radix, prefixed) = if let Some(r) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        (r, 16, true)
    } else if let Some(r) = s.strip_prefix("0o").or_else(|| s.strip_prefix("0O")) {
        (r, 8, true)
    } else if let Some(r) = s.strip_prefix("0b").or_else(|| s.strip_prefix("0B")) {
        (r, 2, true)
    } else if s.len() > 1 && s.starts_with('0') {
        (&s[1..], 8, true)
    } else {
        (s, 10, false)
    };
    if digits.is_empty() || (!prefixed && digits.contains('_')) {
        return Err(err("invalid syntax"));
    }
    if digits.starts_with('_') || digits.ends_with('_') || digits.contains("__") {
        return Err(err("invalid syntax"));
    }
    let clean: String = digits.chars().filter(|&c| c != '_').collect();
    let v = u64::from_str_radix(&clean, radix).map_err(|e| {
        if matches!(e.kind(), std::num::IntErrorKind::PosOverflow) {
            err("value out of range")
        } else {
            err("invalid syntax")
        }
    })?;
    if bits < 64 && v >> bits != 0 {
        return Err(err("value out of range"));
    }
    Ok(v)
}

/// sing-box `option/tun.go::FwMark`: integer, or a string parsed with base prefix ("0x2000000").
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FwMark(pub u32);

impl<'de> Deserialize<'de> for FwMark {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Num(u32),
            Str(String),
            Other(serde_json::Value),
        }
        match Raw::deserialize(d)? {
            Raw::Num(n) => Ok(FwMark(n)),
            Raw::Str(s) => parse_uint_base0(&s, 32).map(|v| FwMark(v as u32)).map_err(de::Error::custom),
            Raw::Other(v) => Err(de::Error::custom(format!("invalid number or string mark: {v}"))),
        }
    }
}

/// sing-box `option/inbound.go::UDPTimeoutCompat`: an integer is seconds, a string a duration
/// (`badoption.Duration`). Stored as nanoseconds; 0 = unset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpTimeoutCompat(pub i64);

impl<'de> Deserialize<'de> for UdpTimeoutCompat {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Num(i64),
            Str(String),
            Other(serde_json::Value),
        }
        match Raw::deserialize(d)? {
            // option/inbound.go:160 `time.Second * time.Duration(valueNumber)`: int64 multiplication,
            // which wraps on overflow in Go (not saturates)
            Raw::Num(n) => Ok(UdpTimeoutCompat(n.wrapping_mul(1_000_000_000))),
            Raw::Str(s) => parse_duration(&s).map(UdpTimeoutCompat).map_err(de::Error::custom),
            Raw::Other(v) => Err(de::Error::custom(format!("invalid udp-timeout: {v}"))),
        }
    }
}

/// sing-box `option/types.go::NetworkList`: "tcp" / "udp", a list or one value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkList(pub Vec<String>);

impl<'de> Deserialize<'de> for NetworkList {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let Listable(list) = Listable::<String>::deserialize(d)?;
        for n in &list {
            if n != "tcp" && n != "udp" {
                return Err(de::Error::custom(format!("unknown network: {n}")));
            }
        }
        Ok(NetworkList(list))
    }
}

impl NetworkList {
    /// sing-box `option/types.go::NetworkList.Build`: empty = tcp + udp.
    pub fn build(&self) -> Vec<String> {
        if self.0.is_empty() {
            vec!["tcp".into(), "udp".into()]
        } else {
            self.0.clone()
        }
    }
}

/// `netip.Prefix` as a JSON text: "" decodes to the zero (invalid) prefix, anything else must parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OptPrefix(pub Option<Prefix>);

impl<'de> Deserialize<'de> for OptPrefix {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        if s.is_empty() {
            return Ok(OptPrefix(None));
        }
        Prefix::parse(&s).map(|p| OptPrefix(Some(p))).map_err(|e| de::Error::custom(e.0))
    }
}

/// sing-box `option/ebpf.go::EBPFMarkMatch`
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct EbpfMarkMatch {
    pub mark: FwMark,
    pub mask: FwMark,
}

/// sing-box `option/ebpf.go::EBPFLocalOptions` (+ kite `fake6`)
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default, rename_all = "kebab-case")]
pub struct EbpfLocalOptions {
    pub enabled: Option<bool>,
    pub dns_mode: String,
    pub data_plane: String,
    pub cgroup_path: String,
    pub netns_filter: Option<bool>,
    pub bypass_mark: Listable<EbpfMarkMatch>,
    pub ipv6: Option<bool>,
    pub bypass_private_address: Option<bool>,
    pub bypass_rule_set: Listable<String>,
    pub bypass_exclude: Listable<OptPrefix>,
    pub include_uid: Listable<u32>,
    pub include_uid_range: Listable<String>,
    pub exclude_uid: Listable<u32>,
    pub exclude_uid_range: Listable<String>,
    pub include_android_user: Listable<i64>,
    pub include_package: Listable<String>,
    pub exclude_package: Listable<String>,
    pub bypass_port: Listable<u16>,
    pub bypass_port_range: Listable<String>,
    /// kite extension (docs/ebpf-config.md §5): the fake IPv6 source address; absent = off.
    pub fake6: Option<String>,
    /// kite extension (docs/ebpf-config.md §5, fix/fake6-core-route): the core's own socket
    /// routing mark; its rule `not fwmark <mark>/<mark>` keeps the core's IPv6 off concord6.
    /// Absent = no fwmark selector (the core's IPv6 reaches concord6 too).
    pub fake6_core_mark: Option<FwMark>,
}

/// sing-box `option/ebpf.go::EBPFSharedOptions`
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default, rename_all = "kebab-case")]
pub struct EbpfSharedOptions {
    pub enabled: Option<bool>,
    pub allow_default_upstream_interface: bool,
    pub data_plane: String,
    pub dns_mode: String,
    pub interface: Listable<String>,
    pub ipv6: Option<bool>,
    pub bypass_private_address: Option<bool>,
    pub bypass_rule_set: Listable<String>,
    pub bypass_exclude: Listable<OptPrefix>,
    pub include_source_cidr: Listable<OptPrefix>,
    pub exclude_source_cidr: Listable<OptPrefix>,
    pub include_mac_address: Listable<String>,
    pub exclude_mac_address: Listable<String>,
    pub bypass_port: Listable<u16>,
    pub bypass_port_range: Listable<String>,
}

/// sing-box `option/ebpf.go::EBPFInboundOptions` (+ kite `dns-hijack`)
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default, rename_all = "kebab-case")]
pub struct EbpfListenerOptions {
    pub network: NetworkList,
    pub udp_timeout: UdpTimeoutCompat,
    pub udp_fragment: Option<bool>,
    /// `EBPFTCPriority` (uint16; 0 = default 1)
    pub tc_priority: u16,
    pub local: EbpfLocalOptions,
    pub shared: EbpfSharedOptions,
    pub fakeip_icmp: String,
    /// kite (docs/ebpf-config.md §6): listener-level DNS hijack, same syntax as concord `tun.dns-hijack`.
    pub dns_hijack: Listable<String>,
}

impl EbpfListenerOptions {
    /// sing-box `option/ebpf.go::EBPFInboundOptions.EffectiveEnablement`
    pub fn effective_enablement(&self) -> (bool, bool) {
        if self.local.enabled.is_some() || self.shared.enabled.is_some() {
            return (self.local.enabled == Some(true), self.shared.enabled == Some(true));
        }
        (true, false)
    }
}

const TOP_KEYS: &[&str] =
    &["network", "udp-timeout", "udp-fragment", "tc-priority", "local", "shared", "fakeip-icmp", "dns-hijack"];
const LOCAL_KEYS: &[&str] = &[
    "enabled",
    "dns-mode",
    "data-plane",
    "cgroup-path",
    "netns-filter",
    "bypass-mark",
    "ipv6",
    "bypass-private-address",
    "bypass-rule-set",
    "bypass-exclude",
    "include-uid",
    "include-uid-range",
    "exclude-uid",
    "exclude-uid-range",
    "include-android-user",
    "include-package",
    "exclude-package",
    "bypass-port",
    "bypass-port-range",
    "fake6",
    "fake6-core-mark",
];
const SHARED_KEYS: &[&str] = &[
    "enabled",
    "allow-default-upstream-interface",
    "data-plane",
    "dns-mode",
    "interface",
    "ipv6",
    "bypass-private-address",
    "bypass-rule-set",
    "bypass-exclude",
    "include-source-cidr",
    "exclude-source-cidr",
    "include-mac-address",
    "exclude-mac-address",
    "bypass-port",
    "bypass-port-range",
];

/// Decode the listener body (the YAML mapping without `name` / `type`, as a JSON value tree).
///
/// Order (docs/ebpf-config.md §2): `listen` / `port` / `ports` → unknown fields (top level, then
/// `local`, then `shared`) → typed decoding.
pub fn decode(raw: &serde_json::Value) -> Result<EbpfListenerOptions> {
    let obj = match raw {
        serde_json::Value::Object(m) => m,
        serde_json::Value::Null => return Ok(EbpfListenerOptions::default()),
        other => return Err(Error::new(format!("ebpf listener must be a mapping, got {other}"))),
    };
    if ["listen", "port", "ports"].iter().any(|k| obj.contains_key(*k)) {
        return Err(Error::new("ebpf listener does not take listen/port"));
    }
    let check = |m: &serde_json::Map<String, serde_json::Value>, known: &[&str], scope: &str| -> Result<()> {
        for k in m.keys() {
            if !known.contains(&k.as_str()) {
                return Err(Error::new(format!("unknown field {scope}{k} in ebpf listener")));
            }
        }
        Ok(())
    };
    check(obj, TOP_KEYS, "")?;
    if let Some(serde_json::Value::Object(m)) = obj.get("local") {
        check(m, LOCAL_KEYS, "local.")?;
    }
    if let Some(serde_json::Value::Object(m)) = obj.get("shared") {
        check(m, SHARED_KEYS, "shared.")?;
    }
    serde_json::from_value(raw.clone()).map_err(|e| Error::new(format!("parse ebpf listener: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn yaml(s: &str) -> serde_json::Value {
        serde_yaml::from_str(s).unwrap()
    }

    #[test]
    fn decode_kebab_and_listable() {
        let o = decode(&yaml(
            "network: tcp\nudp-timeout: 300\ntc-priority: 7\nlocal:\n  data-plane: socket_assign\n  include-uid: 1000\n  bypass-mark:\n    - {mark: 0x2000000, mask: \"0x2000000\"}\n  fake6: fd00:c0c0::1\nshared:\n  enabled: false\n",
        ))
        .unwrap();
        assert_eq!(o.network.build(), ["tcp"]);
        assert_eq!(o.udp_timeout.0, 300_000_000_000);
        assert_eq!(o.tc_priority, 7);
        assert_eq!(o.local.data_plane, "socket_assign");
        assert_eq!(o.local.include_uid.0, [1000]);
        assert_eq!(o.local.bypass_mark.0, [EbpfMarkMatch { mark: FwMark(0x2000000), mask: FwMark(0x2000000) }]);
        assert_eq!(o.local.fake6.as_deref(), Some("fd00:c0c0::1"));
        assert_eq!(o.shared.enabled, Some(false));
        assert_eq!(o.effective_enablement(), (false, false));
    }

    // option/inbound.go:157-163 (beta.6-reF1nd.1): an integer udp-timeout is seconds multiplied as
    // Go int64, so a value past ~292 years wraps around like Go's, it does not saturate
    #[test]
    fn udp_timeout_seconds_wrap_like_go() {
        let t: UdpTimeoutCompat = serde_json::from_str("9223372037").unwrap();
        assert_eq!(t.0, 9_223_372_037i64.wrapping_mul(1_000_000_000));
        assert!(t.0 < 0, "wrapped to a negative duration: {}", t.0);
        let t: UdpTimeoutCompat = serde_json::from_str("-1").unwrap();
        assert_eq!(t.0, -1_000_000_000);
        let t: UdpTimeoutCompat = serde_json::from_str("9223372036").unwrap();
        assert_eq!(t.0, 9_223_372_036_000_000_000);
    }

    #[test]
    fn decode_duration_string() {
        let o = decode(&yaml("udp-timeout: 5m")).unwrap();
        assert_eq!(o.udp_timeout.0, 300_000_000_000);
    }

    #[test]
    fn decode_rejects_unknown_and_listen() {
        assert_eq!(decode(&yaml("port: 7890")).unwrap_err().0, "ebpf listener does not take listen/port");
        assert_eq!(decode(&yaml("bogus: 1")).unwrap_err().0, "unknown field bogus in ebpf listener");
        assert_eq!(
            decode(&yaml("local: {data_plane: cgroup}")).unwrap_err().0,
            "unknown field local.data_plane in ebpf listener"
        );
        assert!(decode(&yaml("network: [tcp, icmp]")).unwrap_err().0.contains("unknown network: icmp"));
    }

    // sing-box protocol/ebpf/inbound_test.go::TestNormalizeBypassMarks (decode hex bypass mark part)
    #[test]
    fn test_normalize_bypass_marks_decode_hex() {
        let o = decode(&yaml("local: {bypass-mark: [{mark: \"0x40000000\", mask: \"0xf0000000\"}]}")).unwrap();
        assert_eq!(o.local.bypass_mark.0[0].mark.0, 0x40000000);
        assert_eq!(o.local.bypass_mark.0[0].mask.0, 0xf0000000);
    }

    #[test]
    fn effective_enablement() {
        let mut o = EbpfListenerOptions::default();
        assert_eq!(o.effective_enablement(), (true, false));
        o.shared.enabled = Some(true);
        assert_eq!(o.effective_enablement(), (false, true));
        o.local.enabled = Some(true);
        assert_eq!(o.effective_enablement(), (true, true));
    }

    #[test]
    fn uint_base0() {
        assert_eq!(parse_uint_base0("0x10", 32), Ok(16));
        assert_eq!(parse_uint_base0("010", 32), Ok(8));
        assert_eq!(parse_uint_base0("0b11", 32), Ok(3));
        assert_eq!(parse_uint_base0("0xffffffff", 32), Ok(0xffffffff));
        assert!(parse_uint_base0("0x100000000", 32).is_err());
        assert!(parse_uint_base0("x", 32).is_err());
        assert!(parse_uint_base0("1_000", 32).is_err());
    }
}

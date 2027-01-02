//! sing-box `protocol/ebpf/inbound.go::NewInbound`: the listener factory's normalisation and
//! validation, in the upstream order (docs/ebpf-config.md §4), producing an [`InboundSpec`].
//!
//! Pure data: what upstream reads from its context (the FakeIP ranges, the rule-set registry, the
//! network-manager and self-bypass extension points) is passed in through [`InboundEnv`].

use std::collections::HashSet;
use std::net::{IpAddr, Ipv6Addr};

use crate::android_uid::{new_android_uid_options, AndroidUidOptions};
use crate::config::{
    enabled_by_default, normalize_bypass_marks, normalize_cidrs, normalize_data_planes, normalize_dns_mode,
    normalize_fakeip_icmp, normalize_fakeip_prefixes, normalize_shared_options, parse_port_ranges,
    parse_shared_mac_addresses, parse_uid_ranges, validate_android_uid_options, validate_fakeip_icmp,
    validate_local_fake6_scope, validate_local_options, validate_port_policy_capacity, validate_shared_options,
    warn_bypass_port_conflicts, DataPlanePlan, LocalUidPolicy, NormalizedShared, PortRange,
};
use crate::consts::{DEFAULT_TC_PRIORITY, LISTENER_NAME, LISTENER_TYPE, MIN_UDP_TIMEOUT_NS, UDP_TIMEOUT_NS};
use crate::duration::format_duration;
use crate::options::EbpfListenerOptions;
use crate::policy::{MacAddress, MarkMatch};
use crate::prefix::{prefixes_overlap, Prefix};
use crate::{Error, Result};

/// What `NewInbound` takes from its context instead of the options.
#[derive(Clone, Debug)]
pub struct InboundEnv<'a> {
    /// `runtime.GOOS` (the Android UID options are refused elsewhere)
    pub goos: &'a str,
    /// concord `dns.fake-ip-range` (sing-box: the FakeIP store's `FakeIPRanges`)
    pub fakeip_v4: Option<Prefix>,
    /// concord `dns.fake-ip-range6`
    pub fakeip_v6: Option<Prefix>,
    /// `router.RuleSet(tag)`: the names of the rule providers concord knows
    pub rule_providers: &'a HashSet<String>,
    /// the network-manager extension point is installed (engine hooks, §9)
    pub network_manager: bool,
    /// the self-bypass socket registry is prepared (§9)
    pub self_bypass: bool,
}

/// The normalised listener: the fields sing-box's `Inbound` keeps after `NewInbound`.
#[derive(Clone, Debug, PartialEq)]
pub struct InboundSpec {
    pub data_planes: DataPlanePlan,
    pub enable_tcp: bool,
    pub enable_udp: bool,
    pub local_dns_mode: &'static str,
    pub shared_dns_mode: &'static str,
    pub local_ipv6: bool,
    pub filter_netns: bool,
    pub bypass_marks: Vec<MarkMatch>,
    pub shared_options: NormalizedShared,
    /// `sharedOptions.AllowDefaultUpstreamInterface` (interface_topology.go:34 `activeSharedInterfaces`).
    pub shared_allow_default_upstream_interface: bool,
    pub shared_ipv6: bool,
    pub shared_bypass_private: bool,
    pub local_bypass_port: Vec<PortRange>,
    pub shared_bypass_port: Vec<PortRange>,
    pub local_bypass_exclude: Vec<Prefix>,
    pub shared_bypass_exclude: Vec<Prefix>,
    pub tc_priority: u16,
    pub shared_include_mac: Vec<MacAddress>,
    pub shared_exclude_mac: Vec<MacAddress>,
    pub local_policy: LocalUidPolicy,
    pub android_uid_options: Option<AndroidUidOptions>,
    pub fakeip_icmp_reply: bool,
    pub fakeip_v4: Option<Prefix>,
    pub fakeip_v6: Option<Prefix>,
    /// kite `local.fake6`
    pub fake6: Option<Ipv6Addr>,
    /// kite `local.fake6-core-mark` (0 = absent): the core's socket mark the fake6 rule skips
    pub fake6_core_mark: u32,
    /// rule-set names, deduplicated in order (`localBypassRules.explicitRuleSets`)
    pub local_bypass_rule_set: Vec<String>,
    pub shared_bypass_rule_set: Vec<String>,
    /// nanoseconds
    pub udp_timeout: i64,
    pub udp_fragment: bool,
    /// UDP enabled and (local enabled or shared = socket_assign): the idle UDP NAT service is built
    pub udp_nat: bool,
    pub dns_hijack: Vec<String>,
    /// `warnBypassPortConflicts` lines (WARN, not errors)
    pub warnings: Vec<String>,
}

/// kite contract (docs/ebpf-config.md §2) for one `type: ebpf` listener, as the listener factory sees
/// it (docs/engine-hooks.rs ① `ParseEnv::same_type_count`): the name is checked first, then the count.
pub fn validate_ebpf_listener(name: &str, same_type_count: usize) -> Result<()> {
    if name != LISTENER_NAME {
        return Err(Error::new("ebpf listener must be named kite-ebpf"));
    }
    if same_type_count > 1 {
        return Err(Error::new("only one ebpf listener is allowed"));
    }
    Ok(())
}

/// kite contract (docs/ebpf-config.md §2): at most one `type: ebpf` listener, named `kite-ebpf`.
/// `listeners` is every listener's `(name, type)` in config order. The first error is the one the
/// listener factory reports for the first `type: ebpf` listener (concord parses listeners in order),
/// so both give the same text for the same profile.
pub fn validate_ebpf_listeners<'a>(listeners: impl IntoIterator<Item = (&'a str, &'a str)>) -> Result<()> {
    let ebpf: Vec<&str> = listeners.into_iter().filter(|(_, ty)| *ty == LISTENER_TYPE).map(|(n, _)| n).collect();
    for name in &ebpf {
        validate_ebpf_listener(name, ebpf.len())?;
    }
    Ok(())
}

/// The one fake6 address rule (docs/ebpf-config.md §5): the `local.fake6` listener field and concordd
/// `settings::fake6_ok` call this. Refuses ::/96, ::ffff:0:0/96, link-local, multicast and real global
/// addresses (2000::/3 outside 2001:db8::/32).
pub fn fake6_addr_ok(a: &Ipv6Addr) -> std::result::Result<(), &'static str> {
    let s = a.segments();
    if s[..6].iter().all(|&x| x == 0) {
        return Err("::/96 (unspecified, loopback or IPv4-compatible)");
    }
    if s[..5].iter().all(|&x| x == 0) && s[5] == 0xffff {
        return Err("an IPv4-mapped address");
    }
    if (s[0] & 0xffc0) == 0xfe80 {
        return Err("link-local");
    }
    if (s[0] & 0xff00) == 0xff00 {
        return Err("multicast");
    }
    if (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8) {
        return Err("a real global address (2000::/3 outside 2001:db8::/32)");
    }
    Ok(())
}

/// kite `local.fake6` overlap check against v6 prefixes (the FakeIP v6 range here; the runtime calls it
/// again with the selected v6 redirect prefix, `selectRedirectPrefixes`).
pub fn check_fake6_overlap(fake6: &Ipv6Addr, prefixes: &[Prefix]) -> Result<()> {
    let host = Prefix::new(IpAddr::V6(*fake6), 128).expect("/128");
    for p in prefixes {
        if !p.is_4() && prefixes_overlap(&host, p) {
            return Err(Error::new(format!("local.fake6 overlaps {p}")));
        }
    }
    Ok(())
}

/// kite `local.fake6-core-mark` (docs/ebpf-config.md §5, fix/fake6-core-route): only with a
/// running `local.fake6`, never 0; absent = 0 (no fwmark selector).
pub fn validate_fake6_core_mark(fake6: bool, mark: Option<u32>) -> Result<u32> {
    match (fake6, mark) {
        (_, None) => Ok(0),
        (false, Some(_)) => Err(Error::new("local.fake6-core-mark requires local.fake6")),
        (true, Some(0)) => Err(Error::new("local.fake6-core-mark must not be 0")),
        (true, Some(m)) => Ok(m),
    }
}

/// kite `local.fake6` validation (docs/ebpf-config.md §5, §4 step 14); the scope check is step 2.
pub fn validate_fake6(raw: Option<&str>, local_ipv6: bool, fakeip_v6: Option<Prefix>) -> Result<Option<Ipv6Addr>> {
    let Some(raw) = raw else { return Ok(None) };
    if !local_ipv6 {
        return Err(Error::new("local.fake6 requires local.ipv6"));
    }
    let a: Ipv6Addr = raw.trim().parse().map_err(|_| Error::new(format!("local.fake6 {raw}: not an IPv6 address")))?;
    fake6_addr_ok(&a).map_err(|why| Error::new(format!("local.fake6 {a}: {why}")))?;
    check_fake6_overlap(&a, &fakeip_v6.into_iter().collect::<Vec<_>>())?;
    Ok(Some(a))
}

/// sing-box `protocol/ebpf/inbound.go::NewInbound` `loadRuleSets`: dedup by name, not-found is an error
/// (upstream `rule-set not found`, with `rule-set` written as concord's `rule-provider`,
/// docs/ebpf-config.md §3 / §3.2).
pub fn load_rule_sets(scope: &str, tags: &[String], known: &HashSet<String>) -> Result<Vec<String>> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for tag in tags {
        if !seen.insert(tag.as_str()) {
            continue;
        }
        if !known.contains(tag) {
            return Err(Error::new(format!("parse {scope}.bypass-rule-set: rule-provider not found: {tag}")));
        }
        out.push(tag.clone());
    }
    Ok(out)
}

/// sing-box `protocol/ebpf/inbound.go::NewInbound`
pub fn new_inbound(options: &EbpfListenerOptions, env: &InboundEnv<'_>) -> Result<InboundSpec> {
    // 1
    let selection = normalize_data_planes(options)?;
    let (local_enabled, shared_enabled) = (selection.local_enabled(), selection.shared_enabled());
    // 2
    validate_local_options(local_enabled, &options.local)?;
    validate_shared_options(shared_enabled, &options.shared)?;
    validate_android_uid_options(env.goos, &options.local)?;
    validate_local_fake6_scope(local_enabled, &options.local)?;
    let (local_data_plane, shared_data_plane) = (selection.local.as_str(), selection.shared.as_str());
    let filter_netns = options.local.netns_filter == Some(true);
    // 3
    let bypass_marks = normalize_bypass_marks(&options.local.bypass_mark)?;
    // 4
    let fakeip_icmp_reply = normalize_fakeip_icmp(&options.fakeip_icmp).map_err(|e| e.cause("parse fakeip-icmp"))?;
    // 5
    let local_dns_mode = normalize_dns_mode(&options.local.dns_mode).map_err(|e| e.cause("parse local.dns-mode"))?;
    let shared_dns_mode = normalize_dns_mode(&options.shared.dns_mode).map_err(|e| e.cause("parse shared.dns-mode"))?;
    // 6
    let include_uid = parse_uid_ranges(&options.local.include_uid, &options.local.include_uid_range)
        .map_err(|e| e.cause("parse include-uid-range"))?;
    let exclude_uid = parse_uid_ranges(&options.local.exclude_uid, &options.local.exclude_uid_range)
        .map_err(|e| e.cause("parse exclude-uid-range"))?;
    // 7
    let shared_options =
        if shared_enabled { normalize_shared_options(&options.shared)? } else { NormalizedShared::default() };
    // 8
    let local_bypass_port =
        parse_port_ranges("local.bypass-port", &options.local.bypass_port, &options.local.bypass_port_range)?;
    let shared_bypass_port =
        parse_port_ranges("shared.bypass-port", &options.shared.bypass_port, &options.shared.bypass_port_range)?;
    let local_bypass_exclude = normalize_cidrs("local.bypass-exclude", &options.local.bypass_exclude)?;
    let shared_bypass_exclude = normalize_cidrs("shared.bypass-exclude", &options.shared.bypass_exclude)?;
    // upstream reads the MACs from the normalised shared options, which stay empty when shared is off
    let (inc_mac, exc_mac): (&[String], &[String]) = if shared_enabled {
        (&options.shared.include_mac_address, &options.shared.exclude_mac_address)
    } else {
        (&[], &[])
    };
    let shared_include_mac = parse_shared_mac_addresses("include-mac-address", inc_mac)?;
    let shared_exclude_mac = parse_shared_mac_addresses("exclude-mac-address", exc_mac)?;
    // 9
    let network = options.network.build();
    let enable_tcp = network.iter().any(|n| n == "tcp");
    let enable_udp = network.iter().any(|n| n == "udp");
    validate_port_policy_capacity("local bypass-port", &local_bypass_port, local_dns_mode, enable_tcp, enable_udp)?;
    validate_port_policy_capacity("shared bypass-port", &shared_bypass_port, shared_dns_mode, enable_tcp, enable_udp)?;
    // 10, 11
    if !env.network_manager {
        return Err(Error::new("missing network manager"));
    }
    if local_enabled && !env.self_bypass {
        return Err(Error::new("eBPF self-bypass sockets were not prepared"));
    }
    // 12
    let tc_priority = if options.tc_priority == 0 { DEFAULT_TC_PRIORITY } else { options.tc_priority };
    let local_policy = LocalUidPolicy {
        bypass_private_address: options.local.bypass_private_address != Some(false),
        include_uid_configured: !options.local.include_uid.is_empty()
            || !options.local.include_uid_range.is_empty()
            || !options.local.include_package.is_empty(),
        include_uid,
        exclude_uid,
    };
    // 13
    let (fakeip_v4, fakeip_v6) = normalize_fakeip_prefixes(env.fakeip_v4, env.fakeip_v6)?;
    validate_fakeip_icmp(
        fakeip_icmp_reply,
        fakeip_v4,
        fakeip_v6,
        local_enabled,
        local_data_plane,
        shared_enabled,
        shared_data_plane,
    )?;
    // 14 (kite)
    let local_ipv6 = local_enabled && enabled_by_default(options.local.ipv6);
    let fake6 =
        if local_enabled { validate_fake6(options.local.fake6.as_deref(), local_ipv6, fakeip_v6)? } else { None };
    let fake6_core_mark = validate_fake6_core_mark(fake6.is_some(), options.local.fake6_core_mark.map(|m| m.0))?;
    // 15
    let mut warnings = warn_bypass_port_conflicts("local", local_dns_mode, &local_bypass_port);
    warnings.extend(warn_bypass_port_conflicts("shared", shared_dns_mode, &shared_bypass_port));
    // 16
    let local_bypass_rule_set = load_rule_sets("local", &options.local.bypass_rule_set, env.rule_providers)?;
    let shared_bypass_rule_set = load_rule_sets("shared", &options.shared.bypass_rule_set, env.rule_providers)?;
    // 17
    let udp_timeout = if options.udp_timeout.0 != 0 { options.udp_timeout.0 } else { UDP_TIMEOUT_NS };
    if udp_timeout < MIN_UDP_TIMEOUT_NS {
        return Err(Error::new(format!("eBPF UDP timeout must be at least 5s: {}", format_duration(udp_timeout))));
    }
    let udp_fragment = options.udp_fragment == Some(true);
    // 18: sharedSocketAssignEnabled
    let shared_socket_assign = shared_enabled && shared_data_plane == crate::config::LOCAL_DATA_PLANE_SOCKET_ASSIGN;
    let udp_nat = enable_udp && (local_enabled || shared_socket_assign);
    Ok(InboundSpec {
        android_uid_options: new_android_uid_options(&options.local),
        data_planes: selection,
        enable_tcp,
        enable_udp,
        local_dns_mode,
        shared_dns_mode,
        local_ipv6,
        filter_netns,
        bypass_marks,
        shared_options,
        shared_allow_default_upstream_interface: options.shared.allow_default_upstream_interface,
        shared_ipv6: shared_enabled && enabled_by_default(options.shared.ipv6),
        shared_bypass_private: options.shared.bypass_private_address != Some(false),
        local_bypass_port,
        shared_bypass_port,
        local_bypass_exclude,
        shared_bypass_exclude,
        tc_priority,
        shared_include_mac,
        shared_exclude_mac,
        local_policy,
        fakeip_icmp_reply,
        fakeip_v4,
        fakeip_v6,
        fake6,
        fake6_core_mark,
        local_bypass_rule_set,
        shared_bypass_rule_set,
        udp_timeout,
        udp_fragment,
        udp_nat,
        dns_hijack: options.dns_hijack.0.clone(),
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::{decode, OptPrefix};

    // the address cases of the retired r9 kited library's `fake6::tests::fake_address_rules`
    // (native/core-ebpf/src/fake6.rs, which only forwarded to fake6_addr_ok), moved here unchanged
    // in r30 (native/concordd/tests/MIGRATION.md): both built-in fake addresses (FAKE6_PREFER ipv4
    // fd00:c0c0::1, ipv6 2001:db8:c0c0::1) and the refused ranges
    #[test]
    fn fake6_address_rule_cases() {
        for a in ["fd00:c0c0::1", "2001:db8:c0c0::1", "fd12:3456::1", "2001:db8::1", "100::1"] {
            assert!(fake6_addr_ok(&a.parse().unwrap()).is_ok(), "{a}");
        }
        for a in
            ["::", "::1", "::1.2.3.4", "::ffff:1.2.3.4", "fe80::1", "febf::1", "ff02::1", "2408:8207::5", "3fff::1"]
        {
            assert!(fake6_addr_ok(&a.parse().unwrap()).is_err(), "{a}");
        }
    }

    fn env(known: &HashSet<String>) -> InboundEnv<'_> {
        InboundEnv {
            goos: "android",
            fakeip_v4: None,
            fakeip_v6: None,
            rule_providers: known,
            network_manager: true,
            self_bypass: true,
        }
    }

    fn spec(v: serde_json::Value, known: &[&str]) -> Result<InboundSpec> {
        let known: HashSet<String> = known.iter().map(|s| s.to_string()).collect();
        let o = decode(&v)?;
        new_inbound(&o, &env(&known))
    }

    #[test]
    fn defaults() {
        let s = spec(serde_json::json!({}), &[]).unwrap();
        assert!(s.data_planes.local_enabled() && !s.data_planes.shared_enabled());
        assert_eq!(s.tc_priority, 1);
        assert_eq!(s.udp_timeout, UDP_TIMEOUT_NS);
        assert!(s.local_ipv6 && s.enable_tcp && s.enable_udp && s.udp_nat);
        assert!(s.local_policy.bypass_private_address);
        assert_eq!(s.fake6, None);
    }

    #[test]
    fn shared_allow_default_upstream_interface_is_kept() {
        // interface_topology.go:34 reads the raw `sharedOptions.AllowDefaultUpstreamInterface`
        let s = spec(serde_json::json!({}), &[]).unwrap();
        assert!(!s.shared_allow_default_upstream_interface);
        let s = spec(
            serde_json::json!({"shared": {"enabled": true, "interface": ["wlan0"], "allow-default-upstream-interface": true}}),
            &[],
        )
        .unwrap();
        assert!(s.shared_allow_default_upstream_interface);
        assert_eq!(s.shared_options.interface, vec!["wlan0".to_string()]);
    }

    #[test]
    fn listener_name_and_count() {
        validate_ebpf_listeners([("mixed", "mixed"), ("kite-ebpf", "ebpf")]).unwrap();
        assert_eq!(validate_ebpf_listeners([("x", "ebpf")]).unwrap_err().0, "ebpf listener must be named kite-ebpf");
        assert_eq!(
            validate_ebpf_listeners([("kite-ebpf", "ebpf"), ("kite-ebpf", "ebpf")]).unwrap_err().0,
            "only one ebpf listener is allowed"
        );
        // the factory parses listeners in order: the first ebpf listener's error wins
        assert_eq!(
            validate_ebpf_listeners([("kite-ebpf", "ebpf"), ("x", "ebpf")]).unwrap_err().0,
            "only one ebpf listener is allowed"
        );
        assert_eq!(
            validate_ebpf_listeners([("x", "ebpf"), ("kite-ebpf", "ebpf")]).unwrap_err().0,
            "ebpf listener must be named kite-ebpf"
        );
        validate_ebpf_listener("kite-ebpf", 1).unwrap();
        assert_eq!(validate_ebpf_listener("kite-ebpf", 2).unwrap_err().0, "only one ebpf listener is allowed");
    }

    #[test]
    fn udp_timeout_lower_bound() {
        assert_eq!(
            spec(serde_json::json!({"udp-timeout": "4s"}), &[]).unwrap_err().0,
            "eBPF UDP timeout must be at least 5s: 4s"
        );
        assert_eq!(spec(serde_json::json!({"udp-timeout": "5s"}), &[]).unwrap().udp_timeout, MIN_UDP_TIMEOUT_NS);
    }

    /// sing-box beta.6-reF1nd.1 protocol/ebpf/inbound.go:410-413: udp_timeout 0 (the panel's
    /// EBPF_UDP_TIMEOUT=0, NetProxy ebpf.go:18 takes it) is C.UDPTimeout, 5m
    #[test]
    fn udp_timeout_zero_is_the_default() {
        assert_eq!(spec(serde_json::json!({"udp-timeout": 0}), &[]).unwrap().udp_timeout, UDP_TIMEOUT_NS);
        assert_eq!(spec(serde_json::json!({"udp-timeout": "0s"}), &[]).unwrap().udp_timeout, UDP_TIMEOUT_NS);
        assert_eq!(UDP_TIMEOUT_NS, 300 * 1_000_000_000);
    }

    #[test]
    fn rule_sets_dedup_and_not_found() {
        let s = spec(serde_json::json!({"local": {"bypass-rule-set": ["a", "b", "a"]}}), &["a", "b"]).unwrap();
        assert_eq!(s.local_bypass_rule_set, vec!["a".to_string(), "b".to_string()]);
        assert_eq!(
            spec(serde_json::json!({"local": {"bypass-rule-set": ["a", "zz"]}}), &["a"]).unwrap_err().0,
            "parse local.bypass-rule-set: rule-provider not found: zz"
        );
    }

    #[test]
    fn fake6_rules() {
        let s = spec(serde_json::json!({"local": {"fake6": "fd00:c0c0::1"}}), &[]).unwrap();
        assert_eq!(s.fake6, Some("fd00:c0c0::1".parse().unwrap()));
        assert_eq!(s.fake6_core_mark, 0);
        // fix/fake6-core-route: the core's mark, hex string or number
        let s =
            spec(serde_json::json!({"local": {"fake6": "fd00:c0c0::1", "fake6-core-mark": "0x2020000"}}), &[]).unwrap();
        assert_eq!(s.fake6_core_mark, 0x2020000);
        let s =
            spec(serde_json::json!({"local": {"fake6": "fd00:c0c0::1", "fake6-core-mark": 33685504}}), &[]).unwrap();
        assert_eq!(s.fake6_core_mark, 0x2020000);
        assert_eq!(
            spec(serde_json::json!({"local": {"fake6-core-mark": 33685504}}), &[]).unwrap_err().0,
            "local.fake6-core-mark requires local.fake6"
        );
        assert_eq!(
            spec(serde_json::json!({"local": {"fake6": "fd00:c0c0::1", "fake6-core-mark": 0}}), &[]).unwrap_err().0,
            "local.fake6-core-mark must not be 0"
        );
        assert_eq!(
            spec(serde_json::json!({"local": {"fake6": "fd00:c0c0::1", "ipv6": false}}), &[]).unwrap_err().0,
            "local.fake6 requires local.ipv6"
        );
        for bad in ["::1", "::ffff:1.2.3.4", "fe80::1", "ff02::1", "2400::1"] {
            let e = spec(serde_json::json!({"local": {"fake6": bad}}), &[]).unwrap_err().0;
            assert!(e.starts_with("local.fake6 "), "{bad}: {e}");
        }
        spec(serde_json::json!({"local": {"fake6": "2001:db8:c0c0::1"}}), &[]).unwrap();
        let a: Ipv6Addr = "fd00::5".parse().unwrap();
        assert_eq!(
            check_fake6_overlap(&a, &[Prefix::must("fd00::/48")]).unwrap_err().0,
            "local.fake6 overlaps fd00::/48"
        );
        check_fake6_overlap(&a, &[Prefix::must("fd01::/48"), Prefix::must("10.0.0.0/8")]).unwrap();
        let known = HashSet::new();
        let o = decode(&serde_json::json!({"local": {"fake6": "fd00::5"}})).unwrap();
        let e = InboundEnv { fakeip_v6: Some(Prefix::must("fd00::/18")), ..env(&known) };
        assert_eq!(new_inbound(&o, &e).unwrap_err().0, "local.fake6 overlaps fd00::/18");
    }

    #[test]
    fn extension_points() {
        let known = HashSet::new();
        let o = decode(&serde_json::json!({})).unwrap();
        let e = InboundEnv { network_manager: false, ..env(&known) };
        assert_eq!(new_inbound(&o, &e).unwrap_err().0, "missing network manager");
        let e = InboundEnv { self_bypass: false, ..env(&known) };
        assert_eq!(new_inbound(&o, &e).unwrap_err().0, "eBPF self-bypass sockets were not prepared");
    }

    // sing-box protocol/ebpf/action_policy_test.go::TestNormalizeBypassExclude
    #[test]
    fn test_normalize_bypass_exclude() {
        let p = |s: &str| OptPrefix(Some(Prefix::must(s)));
        let (v4, v6) = (p("100.64.0.0/10"), p("fd7a:115c:a1e0::/48"));
        assert_eq!(normalize_cidrs("local.bypass-exclude", &[v4.clone(), v6.clone()]).unwrap().len(), 2);
        normalize_cidrs("local.bypass-exclude", &[v4, p("10.0.0.0/8")]).unwrap();
        normalize_cidrs("local.bypass-exclude", &[v6, p("fd00::/8")]).unwrap();
        // IPv4-mapped IPv6 is converted to its IPv4 form, not rejected outright.
        let mapped = normalize_cidrs("local.bypass-exclude", &[p("::ffff:100.64.0.0/104")]).unwrap();
        assert_eq!(mapped.len(), 1);
        assert_eq!(mapped[0].to_string(), "100.0.0.0/8");
        assert!(normalize_cidrs("local.bypass-exclude", &[]).unwrap().is_empty());
    }
}

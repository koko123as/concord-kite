//! sing-box `protocol/ebpf/config.go` (+ `policy_types.go`, `fakeip.go`): defaults, normalisation and
//! validation of the eBPF inbound options, one function per upstream function, same error conditions
//! and order. Field names in error texts are kebab-case (docs/ebpf-config.md §3).
use std::collections::HashSet;

use crate::consts::{ANDROID_USER_RANGE, MAX_BYPASS_MARKS, PROTOCOL_TCP, PROTOCOL_UDP, TC_POLICY_PORT_CAPACITY};
use crate::options::{
    parse_uint_base0, EbpfListenerOptions, EbpfLocalOptions, EbpfMarkMatch, EbpfSharedOptions, OptPrefix,
};
use crate::policy::{MacAddress, MarkMatch, UidRange};
use crate::prefix::{prefixes_overlap, Prefix};
use crate::{Error, Result};

pub const LOCAL_DATA_PLANE_SOCKET_ASSIGN: &str = "socket_assign";
pub const LOCAL_DATA_PLANE_CGROUP: &str = "cgroup";
pub const SHARED_DATA_PLANE_SOCKET_ASSIGN: &str = "socket_assign";
pub const SHARED_DATA_PLANE_PACKET_REWRITE: &str = "packet_rewrite";
pub const DNS_MODE_HIJACK: &str = "hijack";
pub const DNS_MODE_RESPECT_POLICY: &str = "respect_policy";
pub const DNS_MODE_OFF: &str = "off";
pub const FAKEIP_ICMP_OFF: &str = "off";
pub const FAKEIP_ICMP_REPLY: &str = "reply";

/// sing-box `protocol/ebpf/policy_types.go::portRange`
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

/// sing-box `protocol/ebpf/policy_types.go::localUIDPolicy`
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct LocalUidPolicy {
    pub bypass_private_address: bool,
    pub include_uid_configured: bool,
    pub include_uid: Vec<UidRange>,
    pub exclude_uid: Vec<UidRange>,
}

/// sing-box `protocol/ebpf/config.go::dataPlaneKind`
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Hash)]
pub enum DataPlaneKind {
    #[default]
    Disabled,
    Cgroup,
    SocketAssign,
    PacketRewrite,
}

impl DataPlaneKind {
    /// sing-box `protocol/ebpf/config.go::dataPlaneKind.String`
    pub fn as_str(self) -> &'static str {
        match self {
            DataPlaneKind::Cgroup => LOCAL_DATA_PLANE_CGROUP,
            DataPlaneKind::SocketAssign => LOCAL_DATA_PLANE_SOCKET_ASSIGN,
            DataPlaneKind::PacketRewrite => SHARED_DATA_PLANE_PACKET_REWRITE,
            DataPlaneKind::Disabled => "off",
        }
    }
}

/// sing-box `protocol/ebpf/config.go::dataPlanePlan`
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct DataPlanePlan {
    pub local: DataPlaneKind,
    pub shared: DataPlaneKind,
    pub cgroup_path: String,
}

impl DataPlanePlan {
    /// sing-box `protocol/ebpf/config.go::dataPlanePlan.localEnabled`
    pub fn local_enabled(&self) -> bool {
        self.local != DataPlaneKind::Disabled
    }
    /// sing-box `protocol/ebpf/config.go::dataPlanePlan.sharedEnabled`
    pub fn shared_enabled(&self) -> bool {
        self.shared != DataPlaneKind::Disabled
    }
}

/// sing-box `protocol/ebpf/config.go::normalizeEnablement`
pub fn normalize_enablement(local: Option<bool>, shared: Option<bool>) -> Result<(bool, bool)> {
    if local.is_some() || shared.is_some() {
        let (l, s) = (local == Some(true), shared == Some(true));
        if !l && !s {
            return Err(Error::new("local.enabled or shared.enabled must be enabled"));
        }
        return Ok((l, s));
    }
    Ok((true, false))
}

/// sing-box `protocol/ebpf/config.go::newDataPlanePlan`
pub fn new_data_plane_plan(local_enabled: bool, local: &str, shared_enabled: bool, shared: &str) -> DataPlanePlan {
    let mut plan = DataPlanePlan::default();
    if local_enabled {
        plan.local = if local == LOCAL_DATA_PLANE_CGROUP { DataPlaneKind::Cgroup } else { DataPlaneKind::SocketAssign };
    }
    if shared_enabled {
        plan.shared = if shared == SHARED_DATA_PLANE_PACKET_REWRITE {
            DataPlaneKind::PacketRewrite
        } else {
            DataPlaneKind::SocketAssign
        };
    }
    plan
}

/// sing-box `protocol/ebpf/config.go::normalizeDataPlanes`
pub fn normalize_data_planes(options: &EbpfListenerOptions) -> Result<DataPlanePlan> {
    let (local_enabled, shared_enabled) = normalize_enablement(options.local.enabled, options.shared.enabled)?;
    let (local_plane, cgroup_path) = normalize_local_data_plane(&options.local)?;
    let shared_plane = normalize_shared_data_plane(&options.shared)?;
    let mut plan = new_data_plane_plan(local_enabled, local_plane, shared_enabled, shared_plane);
    plan.cgroup_path = cgroup_path;
    Ok(plan)
}

/// sing-box `protocol/ebpf/config.go::normalizeSharedDataPlane`
pub fn normalize_shared_data_plane(options: &EbpfSharedOptions) -> Result<&'static str> {
    match options.data_plane.as_str() {
        "" | SHARED_DATA_PLANE_PACKET_REWRITE => Ok(SHARED_DATA_PLANE_PACKET_REWRITE),
        SHARED_DATA_PLANE_SOCKET_ASSIGN => Ok(SHARED_DATA_PLANE_SOCKET_ASSIGN),
        other => Err(Error::new(format!("unknown shared.data-plane: {other}"))),
    }
}

/// sing-box `protocol/ebpf/config.go::normalizeLocalDataPlane`: (data plane, cleaned cgroup path).
pub fn normalize_local_data_plane(options: &EbpfLocalOptions) -> Result<(&'static str, String)> {
    let plane = match options.data_plane.as_str() {
        "" | LOCAL_DATA_PLANE_CGROUP => LOCAL_DATA_PLANE_CGROUP,
        LOCAL_DATA_PLANE_SOCKET_ASSIGN => LOCAL_DATA_PLANE_SOCKET_ASSIGN,
        other => return Err(Error::new(format!("unknown local.data-plane: {other}"))),
    };
    if plane != LOCAL_DATA_PLANE_CGROUP && !options.cgroup_path.is_empty() {
        return Err(Error::new("local.cgroup-path requires local.data-plane=cgroup"));
    }
    if options.cgroup_path.is_empty() {
        return Ok((plane, String::new()));
    }
    if !options.cgroup_path.starts_with('/') {
        return Err(Error::new("local.cgroup-path must be absolute"));
    }
    Ok((plane, clean_path(&options.cgroup_path)))
}

/// Go `path/filepath.Clean` for slash paths.
pub fn clean_path(p: &str) -> String {
    if p.is_empty() {
        return ".".into();
    }
    let rooted = p.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if out.last().is_some_and(|l| *l != "..") {
                    out.pop();
                } else if !rooted {
                    out.push("..");
                }
            }
            x => out.push(x),
        }
    }
    let joined = out.join("/");
    match (rooted, joined.is_empty()) {
        (true, _) => format!("/{joined}"),
        (false, true) => ".".into(),
        (false, false) => joined,
    }
}

/// sing-box `protocol/ebpf/config.go::validateLocalOptions`
pub fn validate_local_options(enabled: bool, o: &EbpfLocalOptions) -> Result<()> {
    if enabled {
        return Ok(());
    }
    let e = |m: &str| Err(Error::new(m));
    if !o.data_plane.is_empty() {
        return e("local.data-plane requires local interception");
    }
    if !o.cgroup_path.is_empty() {
        return e("local.cgroup-path requires local interception");
    }
    if o.netns_filter == Some(true) {
        return e("local.netns-filter requires local interception");
    }
    if !o.bypass_mark.is_empty() {
        return e("local.bypass-mark requires local interception");
    }
    if !o.dns_mode.is_empty() {
        return e("local.dns-mode requires local interception");
    }
    if o.ipv6.is_some() {
        return e("local.ipv6 requires local interception");
    }
    if o.bypass_private_address.is_some() {
        return e("local.bypass-private-address requires local interception");
    }
    if !o.bypass_exclude.is_empty() {
        return e("local.bypass-exclude requires local interception");
    }
    if !o.include_uid.is_empty()
        || !o.include_uid_range.is_empty()
        || !o.exclude_uid.is_empty()
        || !o.exclude_uid_range.is_empty()
        || !o.include_android_user.is_empty()
        || !o.include_package.is_empty()
        || !o.exclude_package.is_empty()
        || !o.bypass_port.is_empty()
        || !o.bypass_port_range.is_empty()
        || !o.bypass_mark.is_empty()
        || !o.bypass_rule_set.is_empty()
    {
        return e("local options require local interception");
    }
    Ok(())
}

/// kite (docs/ebpf-config.md §3.2 / §4 step 2): `local.fake6` needs local interception; checked after
/// the sing-box scope checks.
pub fn validate_local_fake6_scope(enabled: bool, o: &EbpfLocalOptions) -> Result<()> {
    if !enabled && o.fake6.is_some() {
        return Err(Error::new("local.fake6 requires local interception"));
    }
    Ok(())
}

/// sing-box `protocol/ebpf/config.go::validateAndroidUIDOptions`
pub fn validate_android_uid_options(goos: &str, o: &EbpfLocalOptions) -> Result<()> {
    if !has_android_uid_options(o) {
        return Ok(());
    }
    if goos != "android" {
        return Err(Error::new(
            "include-android-user, include-package, and exclude-package are only supported on Android",
        ));
    }
    let max_android_user: u64 = ((u32::MAX - 1) as u64 - (ANDROID_USER_RANGE as u64 - 1)) / ANDROID_USER_RANGE as u64;
    for &user in o.include_android_user.iter() {
        if user < 0 || user as u64 > max_android_user {
            return Err(Error::new(format!("invalid include-android-user: {user}")));
        }
    }
    Ok(())
}

/// sing-box `protocol/ebpf/config.go::hasAndroidUIDOptions`
pub fn has_android_uid_options(o: &EbpfLocalOptions) -> bool {
    !o.include_android_user.is_empty() || !o.include_package.is_empty() || !o.exclude_package.is_empty()
}

/// sing-box `protocol/ebpf/config.go::normalizeFakeIPICMP`
pub fn normalize_fakeip_icmp(mode: &str) -> Result<bool> {
    match mode {
        "" | FAKEIP_ICMP_OFF => Ok(false),
        FAKEIP_ICMP_REPLY => Ok(true),
        other => Err(Error::new(format!("unknown fakeip-icmp: {other}"))),
    }
}

/// sing-box `protocol/ebpf/config.go::validateFakeIPICMP` (the FakeIP source is concord's
/// `dns.fake-ip-range` / `dns.fake-ip-range6`).
pub fn validate_fakeip_icmp(
    enabled: bool,
    fakeip_v4: Option<Prefix>,
    fakeip_v6: Option<Prefix>,
    local_enabled: bool,
    local_data_plane: &str,
    shared_enabled: bool,
    shared_data_plane: &str,
) -> Result<()> {
    if !enabled {
        return Ok(());
    }
    if fakeip_v4.is_none() && fakeip_v6.is_none() {
        return Err(Error::new("fakeip-icmp=reply requires a FakeIP range to be configured (dns.fake-ip-range)"));
    }
    let has_local_tc = local_enabled && local_data_plane == LOCAL_DATA_PLANE_SOCKET_ASSIGN;
    let has_shared = shared_enabled
        && (shared_data_plane == SHARED_DATA_PLANE_SOCKET_ASSIGN
            || shared_data_plane == SHARED_DATA_PLANE_PACKET_REWRITE);
    if has_local_tc || has_shared {
        return Ok(());
    }
    if local_enabled && local_data_plane == LOCAL_DATA_PLANE_CGROUP && !shared_enabled {
        return Err(Error::new(
            "fakeip-icmp=reply is not supported with local.data-plane=cgroup and no shared interception enabled: \
             cgroup's connect()/sendmsg() hooks cannot see or answer ICMP; switch to local.data-plane=socket_assign, or enable shared interception",
        ));
    }
    Err(Error::new(
        "fakeip-icmp=reply requires local.data-plane=socket_assign or shared interception (either shared.data-plane) to be enabled",
    ))
}

/// sing-box `protocol/ebpf/config.go::normalizeDNSMode`
pub fn normalize_dns_mode(mode: &str) -> Result<&'static str> {
    match mode {
        "" | DNS_MODE_RESPECT_POLICY => Ok(DNS_MODE_RESPECT_POLICY),
        DNS_MODE_HIJACK => Ok(DNS_MODE_HIJACK),
        DNS_MODE_OFF => Ok(DNS_MODE_OFF),
        other => Err(Error::new(format!("unknown eBPF dns_mode: {other}"))),
    }
}

/// sing-box `protocol/ebpf/config.go::enabledByDefault`
pub fn enabled_by_default(v: Option<bool>) -> bool {
    v != Some(false)
}

/// sing-box `protocol/ebpf/config.go::parseUIDRanges`
pub fn parse_uid_ranges(uids: &[u32], ranges: &[String]) -> Result<Vec<UidRange>> {
    let mut out: Vec<UidRange> = uids.iter().map(|&u| UidRange { start: u, end: u }).collect();
    for value in ranges {
        let sep = value.find(':').ok_or_else(|| Error::new(format!("missing ':' in range: {value}")))?;
        if sep == 0 {
            return Err(Error::new(format!("missing range start: {value}")));
        }
        if sep == value.len() - 1 {
            return Err(Error::new(format!("missing range end: {value}")));
        }
        let start = parse_uint_base0(&value[..sep], 32).map_err(|e| Error::new(e).cause("parse range start"))?;
        let end = parse_uint_base0(&value[sep + 1..], 32).map_err(|e| Error::new(e).cause("parse range end"))?;
        if start > end {
            return Err(Error::new(format!("range start is greater than range end: {value}")));
        }
        out.push(UidRange { start: start as u32, end: end as u32 });
    }
    Ok(out)
}

/// sing-box `protocol/ebpf/config.go::validateSharedOptions`
pub fn validate_shared_options(enabled: bool, o: &EbpfSharedOptions) -> Result<()> {
    if enabled {
        return Ok(());
    }
    if o.allow_default_upstream_interface
        || !o.data_plane.is_empty()
        || !o.dns_mode.is_empty()
        || !o.interface.is_empty()
        || o.ipv6.is_some()
        || o.bypass_private_address.is_some()
        || !o.bypass_exclude.is_empty()
        || !o.include_source_cidr.is_empty()
        || !o.exclude_source_cidr.is_empty()
        || !o.include_mac_address.is_empty()
        || !o.exclude_mac_address.is_empty()
        || !o.bypass_port.is_empty()
        || !o.bypass_port_range.is_empty()
        || !o.bypass_rule_set.is_empty()
    {
        return Err(Error::new("shared options require shared interception"));
    }
    Ok(())
}

/// sing-box `protocol/ebpf/config.go::validatePortPolicyCapacity`
pub fn validate_port_policy_capacity(
    name: &str,
    ranges: &[PortRange],
    dns_mode: &str,
    enable_tcp: bool,
    enable_udp: bool,
) -> Result<()> {
    let mut entries: HashSet<u32> = HashSet::new();
    let mut add = |proto: u8, port: u16| {
        entries.insert((proto as u32) << 16 | port as u32);
    };
    for r in ranges {
        for port in r.start..=r.end {
            if port == 53 && dns_mode != DNS_MODE_OFF {
                continue;
            }
            if enable_tcp {
                add(PROTOCOL_TCP, port);
            }
            if enable_udp {
                add(PROTOCOL_UDP, port);
            }
        }
    }
    if dns_mode == DNS_MODE_HIJACK || dns_mode == DNS_MODE_RESPECT_POLICY || dns_mode == DNS_MODE_OFF {
        if enable_tcp {
            add(PROTOCOL_TCP, 53);
        }
        if enable_udp {
            add(PROTOCOL_UDP, 53);
        }
    }
    if entries.len() > TC_POLICY_PORT_CAPACITY {
        return Err(Error::new(format!(
            "{name} expands to {} port policy entries, exceeding eBPF TC port policy capacity {TC_POLICY_PORT_CAPACITY}",
            entries.len()
        )));
    }
    Ok(())
}

/// sing-box `protocol/ebpf/config.go::parsePortRanges`: sorted, overlapping and adjacent merged.
pub fn parse_port_ranges(name: &str, ports: &[u16], ranges: &[String]) -> Result<Vec<PortRange>> {
    let mut result = Vec::with_capacity(ports.len() + ranges.len());
    for &port in ports {
        if port == 0 {
            return Err(Error::new(format!("{name} contains port 0")));
        }
        result.push(PortRange { start: port, end: port });
    }
    let dec16 = |s: &str| -> Option<u64> {
        // strconv.ParseUint(s, 10, 16): digits only (an optional '+' is not accepted by ParseUint)
        if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        s.parse::<u64>().ok().filter(|v| *v <= u16::MAX as u64)
    };
    for value in ranges {
        let sep = value.find(':');
        let sep = match sep {
            Some(i) if i > 0 && i != value.len() - 1 => i,
            _ => return Err(Error::new(format!("{name} invalid range: {value}"))),
        };
        let start = match dec16(&value[..sep]) {
            Some(v) if v != 0 => v,
            _ => return Err(Error::new(format!("{name} invalid range start: {value}"))),
        };
        let end = match dec16(&value[sep + 1..]) {
            Some(v) if v != 0 && start <= v => v,
            _ => return Err(Error::new(format!("{name} invalid range end: {value}"))),
        };
        result.push(PortRange { start: start as u16, end: end as u16 });
    }
    result.sort();
    let mut merged: Vec<PortRange> = Vec::with_capacity(result.len());
    for cur in result {
        match merged.last_mut() {
            Some(last) if (cur.start as u32) <= last.end as u32 + 1 => {
                if cur.end > last.end {
                    last.end = cur.end;
                }
            }
            _ => merged.push(cur),
        }
    }
    Ok(merged)
}

/// The normalised shared options sing-box keeps (`option.EBPFSharedOptions` after
/// `normalizeSharedOptions`): trimmed, deduplicated interfaces and normalised source CIDRs.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct NormalizedShared {
    pub interface: Vec<String>,
    pub include_source_cidr: Vec<Prefix>,
    pub exclude_source_cidr: Vec<Prefix>,
}

/// sing-box `protocol/ebpf/config.go::normalizeSharedOptions`
pub fn normalize_shared_options(o: &EbpfSharedOptions) -> Result<NormalizedShared> {
    if o.interface.is_empty() {
        return Err(Error::new("shared.interface must not be empty"));
    }
    let mut seen = HashSet::new();
    let mut interfaces = Vec::new();
    for name in o.interface.iter() {
        let name = name.trim();
        if name.is_empty() {
            return Err(Error::new("shared.interface contains an empty interface name"));
        }
        if name == "lo" {
            return Err(Error::new("shared.interface must not contain lo"));
        }
        if seen.insert(name.to_string()) {
            interfaces.push(name.to_string());
        }
    }
    Ok(NormalizedShared {
        interface: interfaces,
        include_source_cidr: normalize_cidrs("shared.include-source-cidr", &o.include_source_cidr)?,
        exclude_source_cidr: normalize_cidrs("shared.exclude-source-cidr", &o.exclude_source_cidr)?,
    })
}

/// sing-box `protocol/ebpf/config.go::normalizeBypassMarks`
pub fn normalize_bypass_marks(rules: &[EbpfMarkMatch]) -> Result<Vec<MarkMatch>> {
    let mut out: Vec<MarkMatch> = Vec::with_capacity(rules.len());
    let mut seen = HashSet::new();
    for r in rules {
        let m = MarkMatch { mark: r.mark.0, mask: r.mask.0 };
        if m.mask == 0 {
            return Err(Error::new("invalid local.bypass-mark: mask must be non-zero"));
        }
        if m.mark & !m.mask != 0 {
            return Err(Error::new("invalid local.bypass-mark: mark has bits outside mask"));
        }
        if seen.insert(m) {
            out.push(m);
        }
    }
    if out.len() > MAX_BYPASS_MARKS {
        return Err(Error::new(format!(
            "local.bypass-mark exceeds maximum entries: {} > {MAX_BYPASS_MARKS}",
            out.len()
        )));
    }
    Ok(out)
}

/// sing-box `protocol/ebpf/config.go::normalizeCIDRs`: masked, IPv4-mapped (/≥96) → IPv4,
/// deduplicated keeping order.
pub fn normalize_cidrs(name: &str, prefixes: &[OptPrefix]) -> Result<Vec<Prefix>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for p in prefixes {
        let Some(p) = p.0 else {
            return Err(Error::new(format!("invalid {name} prefix")));
        };
        let mut p = p.masked();
        if let Some(u) = p.unmap_4in6() {
            p = u.masked();
        }
        if seen.insert(p) {
            out.push(p);
        }
    }
    Ok(out)
}

/// Go `net.ParseMAC`: `xx:xx:…`, `xx-xx-…` or `xxxx.xxxx.xxxx` forms of 6, 8 or 20 octets.
pub fn parse_mac(s: &str) -> std::result::Result<Vec<u8>, String> {
    let err = || format!("address {s}: invalid MAC address");
    let hex2 = |b: &[u8]| -> Option<u8> {
        let h = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
        Some(h(b[0])? << 4 | h(b[1])?)
    };
    let b = s.as_bytes();
    if b.len() < 14 {
        return Err(err());
    }
    if b[2] == b':' || b[2] == b'-' {
        if (b.len() + 1) % 3 != 0 {
            return Err(err());
        }
        let n = (b.len() + 1) / 3;
        if n != 6 && n != 8 && n != 20 {
            return Err(err());
        }
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let x = i * 3;
            if i < n - 1 && b[x + 2] != b[2] {
                return Err(err());
            }
            out.push(hex2(&b[x..x + 2]).ok_or_else(err)?);
        }
        return Ok(out);
    }
    if b[4] == b'.' {
        if (b.len() + 1) % 5 != 0 {
            return Err(err());
        }
        let n = 2 * (b.len() + 1) / 5;
        if n != 6 && n != 8 && n != 20 {
            return Err(err());
        }
        let mut out = Vec::with_capacity(n);
        for i in (0..n).step_by(2) {
            let x = (i / 2) * 5;
            if i < n - 2 && b[x + 4] != b'.' {
                return Err(err());
            }
            out.push(hex2(&b[x..x + 2]).ok_or_else(err)?);
            out.push(hex2(&b[x + 2..x + 4]).ok_or_else(err)?);
        }
        return Ok(out);
    }
    Err(err())
}

/// sing-box `protocol/ebpf/config.go::parseSharedMACAddresses` (`name` is the kebab field name,
/// e.g. `include-mac-address`).
pub fn parse_shared_mac_addresses(name: &str, addresses: &[String]) -> Result<Vec<MacAddress>> {
    let mut out = Vec::with_capacity(addresses.len());
    let mut seen = HashSet::new();
    for (i, a) in addresses.iter().enumerate() {
        let hw = parse_mac(a).map_err(|e| Error::new(e).cause(format!("parse shared.{name}[{i}]")))?;
        if hw.len() != 6 {
            return Err(Error::new(format!("shared.{name}[{i}] must be a 48-bit MAC address")));
        }
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&hw);
        if seen.insert(mac) {
            out.push(mac);
        }
    }
    Ok(out)
}

/// sing-box `protocol/ebpf/inbound.go::warnBypassPortConflicts`: the WARN lines (at most one per scope).
pub fn warn_bypass_port_conflicts(scope: &str, dns_mode: &str, ports: &[PortRange]) -> Vec<String> {
    for r in ports {
        if r.start > 53 || r.end < 53 {
            continue;
        }
        let w = match dns_mode {
            DNS_MODE_HIJACK => {
                format!("eBPF {scope}.bypass-port includes DNS port 53, but dns-mode=hijack always intercepts it")
            }
            DNS_MODE_RESPECT_POLICY => format!(
                "eBPF {scope}.bypass-port includes DNS port 53; dns-mode=respect_policy applies UID/source policy before DNS interception"
            ),
            DNS_MODE_OFF => format!("eBPF {scope}.bypass-port includes DNS port 53, but dns-mode=off already bypasses DNS"),
            _ => return Vec::new(),
        };
        return vec![w];
    }
    Vec::new()
}

/// sing-box `protocol/ebpf/fakeip.go::fakeIPSafetyIPv4Prefixes`
pub const FAKEIP_SAFETY_IPV4: &[&str] = &["0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/4"];
/// sing-box `protocol/ebpf/fakeip.go::fakeIPSafetyIPv6Prefixes`
pub const FAKEIP_SAFETY_IPV6: &[&str] = &["::/128", "::1/128", "::ff00:0:0/104", "ff00::/8"];

/// sing-box `protocol/ebpf/fakeip.go::Inbound.normalizeFakeIPPrefixes`: masks each configured range and
/// refuses a wrong family, an IPv4-mapped range or an overlap with the mandatory safety bypasses.
/// (Upstream iterates a Go map, so with both ranges bad either error may come first; here IPv4 is
/// checked first.)
pub fn normalize_fakeip_prefixes(v4: Option<Prefix>, v6: Option<Prefix>) -> Result<(Option<Prefix>, Option<Prefix>)> {
    let check = |p: Option<Prefix>, name: &str, ipv4: bool, safety: &[&str]| -> Result<Option<Prefix>> {
        let Some(p) = p else { return Ok(None) };
        let p = p.masked();
        if p.is_4() != ipv4 || p.is_4in6() {
            return Err(Error::new(format!("invalid {name} FakeIP range for eBPF inbound: {p}")));
        }
        for s in safety {
            let s = Prefix::must(s);
            if prefixes_overlap(&p, &s) {
                return Err(Error::new(format!("{name} FakeIP range {p} overlaps mandatory eBPF safety bypass {s}")));
            }
        }
        Ok(Some(p))
    };
    Ok((check(v4, "IPv4", true, FAKEIP_SAFETY_IPV4)?, check(v6, "IPv6", false, FAKEIP_SAFETY_IPV6)?))
}

/// sing-box `protocol/ebpf/inbound.go::redirectIPv4Candidates`
pub const REDIRECT_IPV4_CANDIDATES: &[&str] = &["127.128.0.0/9", "127.64.0.0/10"];
/// sing-box `protocol/ebpf/inbound.go::redirectIPv6Candidates`
pub const REDIRECT_IPV6_CANDIDATES: &[&str] = &["fd53:696e:672d:626f::/64", "fd53:696e:672d:6270::/64"];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::{FwMark, Listable};

    fn s(v: &[&str]) -> Listable<String> {
        Listable(v.iter().map(|x| x.to_string()).collect())
    }

    // sing-box protocol/ebpf/inbound_test.go::TestValidateScopedOptions
    #[test]
    fn test_validate_scoped_options() {
        validate_local_options(false, &EbpfLocalOptions::default()).unwrap();
        validate_local_options(false, &EbpfLocalOptions { netns_filter: Some(false), ..Default::default() }).unwrap();
        let d = EbpfLocalOptions::default;
        for o in [
            EbpfLocalOptions { ipv6: Some(false), ..d() },
            EbpfLocalOptions { bypass_private_address: Some(false), ..d() },
            EbpfLocalOptions { include_uid: Listable(vec![1000]), ..d() },
            EbpfLocalOptions { include_uid_range: s(&["1000:2000"]), ..d() },
            EbpfLocalOptions { exclude_uid: Listable(vec![1000]), ..d() },
            EbpfLocalOptions { exclude_uid_range: s(&["1000:2000"]), ..d() },
            EbpfLocalOptions { include_android_user: Listable(vec![0]), ..d() },
            EbpfLocalOptions { include_package: s(&["com.example.include"]), ..d() },
            EbpfLocalOptions { exclude_package: s(&["com.example.exclude"]), ..d() },
            EbpfLocalOptions { bypass_port: Listable(vec![443]), ..d() },
            EbpfLocalOptions { bypass_port_range: s(&["8000:8080"]), ..d() },
            EbpfLocalOptions {
                bypass_mark: Listable(vec![EbpfMarkMatch { mark: FwMark(0x40000000), mask: FwMark(0xf0000000) }]),
                ..d()
            },
            EbpfLocalOptions { netns_filter: Some(true), ..d() },
        ] {
            assert!(validate_local_options(false, &o).is_err(), "{o:?}");
        }
        let sd = EbpfSharedOptions::default;
        assert!(validate_shared_options(false, &EbpfSharedOptions { interface: s(&["ap0"]), ..sd() }).is_err());
        assert!(validate_local_options(false, &EbpfLocalOptions { data_plane: "cgroup".into(), ..d() }).is_err());
        assert!(
            validate_shared_options(false, &EbpfSharedOptions { data_plane: "packet_rewrite".into(), ..sd() }).is_err()
        );
        assert!(validate_shared_options(false, &EbpfSharedOptions { ipv6: Some(false), ..sd() }).is_err());
        assert!(
            validate_shared_options(false, &EbpfSharedOptions { bypass_private_address: Some(false), ..sd() }).is_err()
        );
        assert!(validate_shared_options(false, &EbpfSharedOptions { allow_default_upstream_interface: true, ..sd() })
            .is_err());
        assert!(validate_shared_options(false, &EbpfSharedOptions { bypass_rule_set: s(&["rules"]), ..sd() }).is_err());
        // kite: local.fake6 in the same scope rule
        assert_eq!(
            validate_local_fake6_scope(false, &EbpfLocalOptions { fake6: Some("fd00:c0c0::1".into()), ..d() })
                .unwrap_err()
                .0,
            "local.fake6 requires local interception"
        );
        // error order: the first matching upstream check wins
        assert_eq!(
            validate_local_options(false, &EbpfLocalOptions { cgroup_path: "/x".into(), ipv6: Some(true), ..d() })
                .unwrap_err()
                .0,
            "local.cgroup-path requires local interception"
        );
    }

    // sing-box protocol/ebpf/inbound_test.go::TestValidatePortPolicyCapacity
    #[test]
    fn test_validate_port_policy_capacity() {
        let half = (TC_POLICY_PORT_CAPACITY / 2) as u16;
        validate_port_policy_capacity(
            "local bypass-port",
            &[PortRange { start: 1, end: half }],
            DNS_MODE_OFF,
            true,
            true,
        )
        .unwrap();
        let e = validate_port_policy_capacity(
            "local bypass-port",
            &[PortRange { start: 1, end: half + 1 }],
            DNS_MODE_OFF,
            true,
            true,
        )
        .unwrap_err();
        assert_eq!(
            e.0,
            "local bypass-port expands to 4098 port policy entries, exceeding eBPF TC port policy capacity 4096"
        );
    }

    // sing-box protocol/ebpf/inbound_test.go::TestNormalizeBypassMarks
    #[test]
    fn test_normalize_bypass_marks() {
        let m = |mark, mask| EbpfMarkMatch { mark: FwMark(mark), mask: FwMark(mask) };
        let rules =
            normalize_bypass_marks(&[m(0x40000000, 0xf0000000), m(0x42, 0xffffffff), m(0x40000000, 0xf0000000)])
                .unwrap();
        assert_eq!(
            rules,
            vec![MarkMatch { mark: 0x40000000, mask: 0xf0000000 }, MarkMatch { mark: 0x42, mask: 0xffffffff }]
        );
        assert_eq!(
            normalize_bypass_marks(&[m(1, 0)]).unwrap_err().0,
            "invalid local.bypass-mark: mask must be non-zero"
        );
        assert_eq!(
            normalize_bypass_marks(&[m(0x10, 0x0f)]).unwrap_err().0,
            "invalid local.bypass-mark: mark has bits outside mask"
        );
        let too_many: Vec<_> = (0..=MAX_BYPASS_MARKS as u32).map(|i| m(i, 0xffffffff)).collect();
        assert_eq!(
            normalize_bypass_marks(&too_many).unwrap_err().0,
            "local.bypass-mark exceeds maximum entries: 17 > 16"
        );
    }

    // sing-box protocol/ebpf/inbound_test.go::TestNormalizeLocalDataPlane
    #[test]
    fn test_normalize_local_data_plane() {
        let d = EbpfLocalOptions::default;
        for (o, plane, path) in [
            (d(), "cgroup", ""),
            (EbpfLocalOptions { data_plane: "socket_assign".into(), ..d() }, "socket_assign", ""),
            (EbpfLocalOptions { data_plane: "cgroup".into(), ..d() }, "cgroup", ""),
            (
                EbpfLocalOptions { data_plane: "cgroup".into(), cgroup_path: "/sys/fs/cgroup/sing-box".into(), ..d() },
                "cgroup",
                "/sys/fs/cgroup/sing-box",
            ),
            (
                EbpfLocalOptions { cgroup_path: "/sys/fs/cgroup/sing-box".into(), ..d() },
                "cgroup",
                "/sys/fs/cgroup/sing-box",
            ),
            (EbpfLocalOptions { cgroup_path: "/sys/fs/cgroup//a/../b/".into(), ..d() }, "cgroup", "/sys/fs/cgroup/b"),
            (EbpfLocalOptions { netns_filter: Some(false), ..d() }, "cgroup", ""),
            (
                EbpfLocalOptions { data_plane: "socket_assign".into(), netns_filter: Some(false), ..d() },
                "socket_assign",
                "",
            ),
            (EbpfLocalOptions { netns_filter: Some(true), ..d() }, "cgroup", ""),
            (
                EbpfLocalOptions { data_plane: "socket_assign".into(), netns_filter: Some(true), ..d() },
                "socket_assign",
                "",
            ),
        ] {
            let (p, c) = normalize_local_data_plane(&o).unwrap();
            assert_eq!((p, c.as_str()), (plane, path), "{o:?}");
        }
        for o in [
            EbpfLocalOptions { data_plane: "invalid".into(), ..d() },
            EbpfLocalOptions { data_plane: "tc".into(), cgroup_path: "/sys/fs/cgroup/sing-box".into(), ..d() },
            EbpfLocalOptions { data_plane: "cgroup".into(), cgroup_path: "relative".into(), ..d() },
        ] {
            assert!(normalize_local_data_plane(&o).is_err(), "{o:?}");
        }
        assert_eq!(
            normalize_local_data_plane(&EbpfLocalOptions {
                data_plane: "socket_assign".into(),
                cgroup_path: "/a".into(),
                ..d()
            })
            .unwrap_err()
            .0,
            "local.cgroup-path requires local.data-plane=cgroup"
        );
    }

    // sing-box protocol/ebpf/selection_test.go::TestLegacyTCNameRequiresMigration
    #[test]
    fn test_legacy_tc_name_requires_migration() {
        let e = normalize_local_data_plane(&EbpfLocalOptions { data_plane: "tc".into(), ..Default::default() })
            .unwrap_err();
        assert_eq!(e.0, "unknown local.data-plane: tc");
    }

    // sing-box protocol/ebpf/inbound_test.go::TestEnabledByDefault
    #[test]
    fn test_enabled_by_default() {
        assert!(enabled_by_default(None) && enabled_by_default(Some(true)) && !enabled_by_default(Some(false)));
    }

    // sing-box protocol/ebpf/inbound_test.go::TestParsePortRanges
    #[test]
    fn test_parse_port_ranges() {
        let r =
            parse_port_ranges("local.bypass-port", &[443, 80], &["8000:8002".into(), "81:82".into(), "82:83".into()])
                .unwrap();
        assert_eq!(
            r,
            vec![
                PortRange { start: 80, end: 83 },
                PortRange { start: 443, end: 443 },
                PortRange { start: 8000, end: 8002 }
            ]
        );
        for bad in ["0:1", "2:1", "1", "1:65536"] {
            assert!(parse_port_ranges("local.bypass-port", &[], &[bad.into()]).is_err(), "{bad}");
        }
        assert_eq!(
            parse_port_ranges("local.bypass-port", &[0], &[]).unwrap_err().0,
            "local.bypass-port contains port 0"
        );
        assert_eq!(parse_port_ranges("x", &[], &["1".into()]).unwrap_err().0, "x invalid range: 1");
        assert_eq!(parse_port_ranges("x", &[], &["0:1".into()]).unwrap_err().0, "x invalid range start: 0:1");
        assert_eq!(parse_port_ranges("x", &[], &["2:1".into()]).unwrap_err().0, "x invalid range end: 2:1");
        assert_eq!(parse_port_ranges("x", &[], &["0x10:20".into()]).unwrap_err().0, "x invalid range start: 0x10:20");
        // 65535 adjacency must not overflow
        assert_eq!(
            parse_port_ranges("x", &[65535], &["65534:65535".into()]).unwrap(),
            vec![PortRange { start: 65534, end: 65535 }]
        );
    }

    // sing-box protocol/ebpf/inbound_test.go::TestNormalizeEnablement
    #[test]
    fn test_normalize_enablement() {
        assert_eq!(normalize_enablement(None, None).unwrap(), (true, false));
        assert_eq!(normalize_enablement(Some(true), None).unwrap(), (true, false));
        assert_eq!(normalize_enablement(None, Some(true)).unwrap(), (false, true));
        assert_eq!(normalize_enablement(Some(true), Some(true)).unwrap(), (true, true));
        assert_eq!(
            normalize_enablement(Some(false), None).unwrap_err().0,
            "local.enabled or shared.enabled must be enabled"
        );
        assert!(normalize_enablement(None, Some(false)).is_err());
    }

    // sing-box protocol/ebpf/inbound_test.go::TestNormalizeSharedDataPlane
    #[test]
    fn test_normalize_shared_data_plane() {
        for (i, o) in [("", "packet_rewrite"), ("socket_assign", "socket_assign"), ("packet_rewrite", "packet_rewrite")]
        {
            assert_eq!(
                normalize_shared_data_plane(&EbpfSharedOptions { data_plane: i.into(), ..Default::default() }).unwrap(),
                o
            );
        }
        assert_eq!(
            normalize_shared_data_plane(&EbpfSharedOptions { data_plane: "invalid".into(), ..Default::default() })
                .unwrap_err()
                .0,
            "unknown shared.data-plane: invalid"
        );
    }

    // sing-box protocol/ebpf/inbound_test.go::TestParseSharedMACAddresses
    #[test]
    fn test_parse_shared_mac_addresses() {
        let a = parse_shared_mac_addresses(
            "include-mac-address",
            &["02:00:00:00:00:01".into(), "02-00-00-00-00-01".into(), "02:00:00:00:00:02".into()],
        )
        .unwrap();
        assert_eq!(a, vec![[2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]]);
        assert_eq!(
            parse_shared_mac_addresses("include-mac-address", &["invalid".into()]).unwrap_err().0,
            "parse shared.include-mac-address[0]: address invalid: invalid MAC address"
        );
        assert_eq!(
            parse_shared_mac_addresses("include-mac-address", &["02:00:00:00:00:00:00:01".into()]).unwrap_err().0,
            "shared.include-mac-address[0] must be a 48-bit MAC address"
        );
        assert_eq!(parse_mac("0200.0000.0001").unwrap(), vec![2, 0, 0, 0, 0, 1]);
    }

    // sing-box protocol/ebpf/inbound_test.go::TestNormalizeDNSMode
    #[test]
    fn test_normalize_dns_mode() {
        for (i, o) in
            [("", "respect_policy"), ("hijack", "hijack"), ("respect_policy", "respect_policy"), ("off", "off")]
        {
            assert_eq!(normalize_dns_mode(i).unwrap(), o);
        }
        for bad in ["disabled", "respect_bypass", "respect_bypass_hijack"] {
            assert_eq!(normalize_dns_mode(bad).unwrap_err().0, format!("unknown eBPF dns_mode: {bad}"));
        }
    }

    // sing-box protocol/ebpf/inbound_test.go::TestParseUIDRanges
    #[test]
    fn test_parse_uid_ranges() {
        let r = parse_uid_ranges(&[0, 1000], &["1001:99999".into(), "0xffffffff:0xffffffff".into()]).unwrap();
        let got: Vec<(u32, u32)> = r.iter().map(|u| (u.start, u.end)).collect();
        assert_eq!(got, [(0, 0), (1000, 1000), (1001, 99999), (0xffffffff, 0xffffffff)]);
    }

    // sing-box protocol/ebpf/inbound_test.go::TestParseUIDRangesRejectsInvalid
    #[test]
    fn test_parse_uid_ranges_rejects_invalid() {
        for bad in ["1000", ":1000", "1000:", "1001:1000", "x:1000"] {
            assert!(parse_uid_ranges(&[], &[bad.into()]).is_err(), "{bad}");
        }
        assert_eq!(parse_uid_ranges(&[], &["1000".into()]).unwrap_err().0, "missing ':' in range: 1000");
        assert_eq!(parse_uid_ranges(&[], &[":1000".into()]).unwrap_err().0, "missing range start: :1000");
        assert_eq!(parse_uid_ranges(&[], &["1000:".into()]).unwrap_err().0, "missing range end: 1000:");
        assert_eq!(
            parse_uid_ranges(&[], &["1001:1000".into()]).unwrap_err().0,
            "range start is greater than range end: 1001:1000"
        );
        assert!(parse_uid_ranges(&[], &["x:1000".into()]).unwrap_err().0.starts_with("parse range start: "));
    }

    // sing-box protocol/ebpf/fakeip_icmp_config_test.go::TestNormalizeFakeIPICMP
    #[test]
    fn test_normalize_fakeip_icmp() {
        for (mode, enabled, err) in [
            ("", false, false),
            ("off", false, false),
            ("reply", true, false),
            ("REPLY", false, true),
            ("on", false, true),
        ] {
            let r = normalize_fakeip_icmp(mode);
            assert_eq!(r.is_err(), err, "{mode}");
            if let Ok(v) = r {
                assert_eq!(v, enabled);
            }
        }
    }

    // sing-box protocol/ebpf/fakeip_icmp_config_test.go::TestValidateFakeIPICMP
    #[test]
    fn test_validate_fakeip_icmp() {
        let v4 = Some(Prefix::must("198.18.0.0/15"));
        let cases: &[(bool, Option<Prefix>, bool, &str, bool, &str, Option<&str>)] = &[
            (false, v4, false, "", false, "", None),
            (false, None, false, "", false, "", None),
            (true, None, true, "socket_assign", false, "", Some("requires a FakeIP range")),
            (true, v4, true, "socket_assign", false, "", None),
            (true, v4, true, "socket_assign", true, "packet_rewrite", None),
            (true, v4, false, "", true, "socket_assign", None),
            (true, v4, false, "", true, "packet_rewrite", None),
            (true, v4, true, "cgroup", false, "", Some("local.data-plane=cgroup")),
            (true, v4, true, "cgroup", true, "socket_assign", None),
            (true, v4, true, "cgroup", true, "packet_rewrite", None),
            (true, v4, false, "", false, "", Some("requires local.data-plane=socket_assign or shared interception")),
        ];
        for (enabled, fv4, le, lp, se, sp, want) in cases {
            let r = validate_fakeip_icmp(*enabled, *fv4, None, *le, lp, *se, sp);
            match want {
                None => r.unwrap(),
                Some(w) => assert!(r.unwrap_err().0.contains(w), "{w}"),
            }
        }
    }

    // sing-box protocol/ebpf/fakeip_test.go::TestNormalizeFakeIPPrefixes
    #[test]
    fn test_normalize_fakeip_prefixes() {
        let (v4, v6) =
            normalize_fakeip_prefixes(Some(Prefix::must("198.18.1.1/15")), Some(Prefix::must("fc00::1/18"))).unwrap();
        assert_eq!(v4, Some(Prefix::must("198.18.0.0/15")));
        assert_eq!(v6, Some(Prefix::must("fc00::/18")));
    }

    // sing-box protocol/ebpf/fakeip_test.go::TestNormalizeFakeIPPrefixesRejectsSafetyOverlap
    #[test]
    fn test_normalize_fakeip_prefixes_rejects_safety_overlap() {
        for (v4, v6) in [
            (Some("0.0.0.0/8"), None),
            (Some("127.128.0.0/9"), None),
            (Some("239.0.0.0/8"), None),
            (None, Some("::/128")),
            (None, Some("::1/128")),
            (None, Some("::ff00:0:0/104")),
            (None, Some("ff02::/16")),
        ] {
            assert!(normalize_fakeip_prefixes(v4.map(Prefix::must), v6.map(Prefix::must)).is_err(), "{v4:?} {v6:?}");
        }
        assert_eq!(
            normalize_fakeip_prefixes(Some(Prefix::must("127.128.0.0/9")), None).unwrap_err().0,
            "IPv4 FakeIP range 127.128.0.0/9 overlaps mandatory eBPF safety bypass 127.0.0.0/8"
        );
        assert!(normalize_fakeip_prefixes(Some(Prefix::must("::ffff:198.18.0.0/111")), None).is_err());
    }

    // sing-box protocol/ebpf/android_uid_test.go::TestValidateAndroidUIDOptions
    #[test]
    fn test_validate_android_uid_options() {
        let mut o = EbpfLocalOptions {
            include_android_user: Listable(vec![0, 10]),
            include_package: s(&["com.example.include"]),
            exclude_package: s(&["com.example.exclude"]),
            ..Default::default()
        };
        validate_android_uid_options("android", &o).unwrap();
        assert!(validate_android_uid_options("linux", &o).is_err());
        o.include_android_user = Listable(vec![-1]);
        assert_eq!(validate_android_uid_options("android", &o).unwrap_err().0, "invalid include-android-user: -1");
        o.include_android_user = Listable(vec![42949]);
        assert!(validate_android_uid_options("android", &o).is_err());
        o.include_android_user = Listable(vec![42948]);
        validate_android_uid_options("android", &o).unwrap();
    }

    #[test]
    fn test_warn_bypass_port_conflicts() {
        let r = [PortRange { start: 50, end: 60 }];
        assert_eq!(warn_bypass_port_conflicts("local", "hijack", &r).len(), 1);
        assert!(warn_bypass_port_conflicts("local", "off", &[PortRange { start: 54, end: 60 }]).is_empty());
        assert!(warn_bypass_port_conflicts("shared", "off", &r)[0].contains("dns-mode=off already bypasses DNS"));
    }

    // sing-box protocol/ebpf/selection_test.go::TestConfiguredDataPlaneCombinationsRemainIndependent
    #[test]
    fn test_configured_data_plane_combinations_remain_independent() {
        for local in ["cgroup", "socket_assign"] {
            for shared in ["packet_rewrite", "socket_assign"] {
                let mut o = EbpfListenerOptions::default();
                o.local.enabled = Some(true);
                o.local.data_plane = local.into();
                o.local.dns_mode = "respect_policy".into();
                o.shared.enabled = Some(true);
                o.shared.data_plane = shared.into();
                o.shared.dns_mode = "hijack".into();
                o.shared.interface = s(&["eth1"]);
                let p = normalize_data_planes(&o).unwrap();
                assert!(p.local_enabled() && p.shared_enabled());
                assert_eq!((p.local.as_str(), p.shared.as_str()), (local, shared));
                for mode in ["", "respect_policy", "hijack", "off"] {
                    normalize_dns_mode(mode).unwrap();
                }
            }
        }
    }
}

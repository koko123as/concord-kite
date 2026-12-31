//! The shared packet-rewrite backend's userspace records (B1b b.6, first part): the control's UDP
//! timeout, the listener key a redirected connection is looked up by, the original-destination
//! decode, the flow handle that names one generation of a flow, the policy flag groups and the
//! host prefixes of the shared policy.
//!
//! sing-ebpf @57b271b `internal/core/shared_network_abi.go` (the map layouts themselves are
//! [`core_ebpf_abi::shared_network`], `native/shared_network.h`) and
//! `internal/core/shared_network_policy.go::compileHostPrefixes`. The backend that uses these
//! (`shared_network_backend.go`, `shared_network_flow*.go`, `shared_network_policy_runtime.go`)
//! and the runtime (`runtime/shared_rewrite_dataplane.go`) follow in later parts.
//!
//! Behaviour list (one test each, in `shared_network_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | SN1 | the flow release grace is one second | shared_network_abi.go:15-17 |
//! | SN2 | the UDP timeout below the 5s minimum is `invalid shared packet-rewrite UDP timeout: <Duration.String>` | shared_network_abi.go:53-55, redirect_address.go:16 |
//! | SN3 | the UDP timeout is whole seconds rounded up | shared_network_abi.go:56-59 |
//! | SN4 | more seconds than `u32::MAX` is `shared packet-rewrite UDP timeout is too large: <Duration.String>` | shared_network_abi.go:60-62 |
//! | SN5 | the flag bits (bit 4 and bit 15 unused) equal `native/shared_network.h` | shared_network_abi.go:157-176 |
//! | SN6 | the policy flag group and the bypass-flow group; the bypass flow cache is required exactly when a bypass-flow flag is set (DEFAULT_BYPASS, FORCE_INTERCEPT and BYPASS_FLOW_CACHE alone do not) | shared_network_abi.go:178-199 |
//! | SN7 | the listener key: protocol, listener port = the token destination's port, client port; family and token from the token address, client address encoded beside it | shared_network_abi.go:201-213 |
//! | SN8 | addresses are unmapped before encoding (an IPv4-mapped IPv6 address is IPv4, the rest of the 16 bytes zero) | shared_network_abi.go:206-211, cgroup_abi.go:307-322 |
//! | SN9 | a client of the other family is `shared-network client and redirect address families do not match` | shared_network_abi.go:214-216 |
//! | SN10 | the original address decodes by family (IPv4 from the first 4 bytes, IPv6 all 16); any other family is `invalid shared-network address family: <n>` | shared_network_abi.go:220-235 |
//! | SN11 | the original source MAC is the value's 6 bytes, copied | shared_network_abi.go:237-239 |
//! | SN12 | a handle from a listener key and its original value: the original key from the value's ifindex / port / address and the key's family / protocol / client; token, listener port and generation kept; its listener key round-trips | shared_network_abi.go:241-256, 115-124 |
//! | SN13 | a handle from an original key keeps the key, token, port and generation as given | shared_network_abi.go:258-270 |
//! | SN14 | a handle's interface index is its original key's; no handle (Go nil) is 0 | shared_network_abi.go:126-131 |
//! | SN15 | the sweep failure phases `closed` / `scan` / `lookup` / `delete` | shared_network_abi.go:150-155 |
//! | SN16 | host prefixes: unmapped, deduplicated, /32 and /128, each family sorted by address | shared_network_policy.go:8-35 |
//!
//! Divergences (推断):
//! - SN7/SN8: Go takes `netip.AddrPort`, whose zero (invalid) address is `invalid IP address`
//!   (cgroup_abi.go:321) caused by `invalid shared-network redirect address` / `... client address`.
//!   A `SocketAddr` is always a valid address, so those two errors cannot occur here.
//! - SN16: a zoned IPv6 address keeps its zone in Go's prefix (`netip.PrefixFrom` drops it, so the
//!   set would key it without the zone as well); `IpAddr` has no zone, the result is the same.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use core_ebpf_abi::shared_network::{flag, SharedListenerKey, SharedOriginalKey, SharedOriginalValue};
use core_ebpf_config::consts::MIN_UDP_TIMEOUT_NS;
use core_ebpf_config::duration::format_duration;
use core_ebpf_config::Prefix;

use crate::assignment::{ADDRESS_FAMILY_IPV4, ADDRESS_FAMILY_IPV6};

/// shared_network_abi.go:15-17 `sharedNetworkFlowReleaseGrace`: how long a released flow keeps
/// its kernel state.
pub const FLOW_RELEASE_GRACE: Duration = Duration::from_secs(1);

/// shared_network_abi.go:178-186 `sharedNetworkPolicyFlags`.
pub const POLICY_FLAGS: u32 = flag::HOST_IPV4
    | flag::HOST_IPV6
    | flag::BYPASS_IPV4
    | flag::BYPASS_IPV6
    | flag::INCLUDE_SOURCE
    | flag::EXCLUDE_SOURCE
    | flag::INCLUDE_SOURCE_MAC
    | flag::EXCLUDE_SOURCE_MAC
    | flag::BYPASS_FLOW_CACHE;

/// shared_network_abi.go:188-193 `sharedNetworkBypassFlowPolicyFlags`.
pub const BYPASS_FLOW_POLICY_FLAGS: u32 = flag::BYPASS_IPV4
    | flag::BYPASS_IPV6
    | flag::INCLUDE_SOURCE
    | flag::EXCLUDE_SOURCE
    | flag::INCLUDE_SOURCE_MAC
    | flag::EXCLUDE_SOURCE_MAC;

/// shared_network_abi.go:150-155 `SharedPacketRewriteSweepFailure*`.
pub mod sweep_failure {
    pub const CLOSED: &str = "closed";
    pub const SCAN: &str = "scan";
    pub const LOOKUP: &str = "lookup";
    pub const DELETE: &str = "delete";
}

/// shared_network_abi.go:195-197 `sharedNetworkBypassFlowCacheRequired`.
pub fn bypass_flow_cache_required(flags: u32) -> bool {
    flags & BYPASS_FLOW_POLICY_FLAGS != 0
}

/// shared_network_abi.go:52-64 `sharedNetworkUDPTimeoutSeconds` (`timeout_ns` is a Go
/// `time.Duration`).
pub fn udp_timeout_seconds(timeout_ns: i64) -> Result<u32, String> {
    if timeout_ns < MIN_UDP_TIMEOUT_NS {
        return Err(format!("invalid shared packet-rewrite UDP timeout: {}", format_duration(timeout_ns)));
    }
    let mut seconds = (timeout_ns / 1_000_000_000) as u64;
    if timeout_ns % 1_000_000_000 != 0 {
        seconds += 1;
    }
    u32::try_from(seconds)
        .map_err(|_| format!("shared packet-rewrite UDP timeout is too large: {}", format_duration(timeout_ns)))
}

/// cgroup_abi.go:307-322 `encodeAddress`, unmapped first.
fn encode_address(address: IpAddr) -> (u8, [u8; 16]) {
    let mut out = [0u8; 16];
    match unmap(address) {
        IpAddr::V4(a) => {
            out[..4].copy_from_slice(&a.octets());
            (ADDRESS_FAMILY_IPV4, out)
        }
        IpAddr::V6(a) => (ADDRESS_FAMILY_IPV6, a.octets()),
    }
}

/// `netip.Addr.Unmap`.
fn unmap(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(a),
        },
        a => a,
    }
}

/// shared_network_abi.go:199-218 `makeSharedNetworkListenerKey`.
pub fn make_listener_key(
    protocol: u8,
    client: SocketAddr,
    token_destination: SocketAddr,
) -> Result<SharedListenerKey, String> {
    let (family, token_addr) = encode_address(token_destination.ip());
    let (client_family, client_addr) = encode_address(client.ip());
    if client_family != family {
        return Err("shared-network client and redirect address families do not match".into());
    }
    Ok(SharedListenerKey {
        family,
        protocol,
        listener_port: token_destination.port(),
        token_addr,
        client_port: client.port(),
        reserved: 0,
        client_addr,
    })
}

/// shared_network_abi.go:224-235 `sharedNetworkAddress`.
pub fn address(family: u8, address: [u8; 16]) -> Result<IpAddr, String> {
    match family {
        ADDRESS_FAMILY_IPV4 => Ok(IpAddr::V4(Ipv4Addr::new(address[0], address[1], address[2], address[3]))),
        ADDRESS_FAMILY_IPV6 => Ok(IpAddr::V6(Ipv6Addr::from(address))),
        _ => Err(format!("invalid shared-network address family: {family}")),
    }
}

/// shared_network_abi.go:220-222 `sharedNetworkOriginalAddress`.
pub fn original_address(value: &SharedOriginalValue) -> Result<IpAddr, String> {
    address(value.family, value.addr)
}

/// shared_network_abi.go:237-239 `sharedNetworkOriginalMAC`.
pub fn original_mac(value: &SharedOriginalValue) -> Vec<u8> {
    value.source_mac.to_vec()
}

/// shared_network_abi.go:100-109 `SharedPacketRewriteFlowHandle`: one generation of a flow, by
/// its original key, token and listener port.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FlowHandle {
    pub original_key: OriginalKey,
    pub token_addr: [u8; 16],
    pub listener_port: u16,
    pub generation: u64,
}

/// [`SharedOriginalKey`] as a map / set key (the ABI struct does not derive `Hash`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct OriginalKey {
    pub ifindex: u32,
    pub family: u8,
    pub protocol: u8,
    pub client_port: u16,
    pub original_port: u16,
    pub client_addr: [u8; 16],
    pub original_addr: [u8; 16],
}

impl OriginalKey {
    pub fn abi(&self) -> SharedOriginalKey {
        SharedOriginalKey {
            ifindex: self.ifindex,
            family: self.family,
            protocol: self.protocol,
            client_port: self.client_port,
            original_port: self.original_port,
            reserved: 0,
            client_addr: self.client_addr,
            original_addr: self.original_addr,
        }
    }

    pub fn from_abi(key: &SharedOriginalKey) -> Self {
        OriginalKey {
            ifindex: key.ifindex,
            family: key.family,
            protocol: key.protocol,
            client_port: key.client_port,
            original_port: key.original_port,
            client_addr: key.client_addr,
            original_addr: key.original_addr,
        }
    }
}

impl FlowHandle {
    /// shared_network_abi.go:241-256 `makeSharedPacketRewriteFlowHandle`.
    pub fn from_listener(key: &SharedListenerKey, value: &SharedOriginalValue) -> Self {
        FlowHandle {
            original_key: OriginalKey {
                ifindex: value.ifindex,
                family: key.family,
                protocol: key.protocol,
                client_port: key.client_port,
                original_port: value.port,
                client_addr: key.client_addr,
                original_addr: value.addr,
            },
            token_addr: key.token_addr,
            listener_port: key.listener_port,
            generation: value.generation,
        }
    }

    /// shared_network_abi.go:258-270 `makeSharedPacketRewriteFlowHandleFromOriginal`.
    pub fn from_original(key: OriginalKey, token: [u8; 16], listener_port: u16, generation: u64) -> Self {
        FlowHandle { original_key: key, token_addr: token, listener_port, generation }
    }

    /// shared_network_abi.go:115-124 `listenerKey`.
    pub fn listener_key(&self) -> SharedListenerKey {
        SharedListenerKey {
            family: self.original_key.family,
            protocol: self.original_key.protocol,
            listener_port: self.listener_port,
            token_addr: self.token_addr,
            client_port: self.original_key.client_port,
            reserved: 0,
            client_addr: self.original_key.client_addr,
        }
    }
}

/// shared_network_abi.go:126-131 `InterfaceIndex`: 0 for no handle (Go's nil receiver).
pub fn interface_index(handle: Option<&FlowHandle>) -> u32 {
    handle.map_or(0, |h| h.original_key.ifindex)
}

/// shared_network_policy.go:8-35 `compileHostPrefixes`: unmapped, deduplicated host prefixes,
/// each family sorted by address.
pub fn compile_host_prefixes(addresses: &[IpAddr]) -> (Vec<Prefix>, Vec<Prefix>) {
    let mut v4 = std::collections::BTreeSet::new();
    let mut v6 = std::collections::BTreeSet::new();
    for a in addresses {
        match unmap(*a) {
            IpAddr::V4(a) => {
                v4.insert(a);
            }
            IpAddr::V6(a) => {
                v6.insert(a);
            }
        }
    }
    let v4 = v4.into_iter().filter_map(|a| Prefix::new(IpAddr::V4(a), 32)).collect();
    let v6 = v6.into_iter().filter_map(|a| Prefix::new(IpAddr::V6(a), 128)).collect();
    (v4, v6)
}

#[cfg(test)]
#[path = "shared_network_tests.rs"]
mod tests;

//! The shared packet-rewrite backend's flow maps (B1b b.6, fourth part): the original destination
//! of a redirected connection, the UDP reply flow reservation, the generation check and the
//! generation-guarded deletes.
//!
//! sing-ebpf @57b271b `internal/core/shared_network_flow.go::{LookupFlow (17-57),
//! ReserveUDPReplyFlow (59-183), lookupUDPReplyFlowLocked (185-217), udpReplyTokenPrefix
//! (219-239), validateFlowGenerationLocked (241-254), deleteReleasedFlowLocked (256-274),
//! deleteFlowGenerationLocked (276-297), deleteTokenGenerationLocked (299-320), deleteMapIfExists
//! (501-510)}` and `redirect_address.go::userspaceReplyToken` (14-43). The two maps
//! (`flow_by_token`, `flow_by_original`) sit behind [`SharedFlowMaps`]; the backend's locks and
//! nil / closed checks wrap these calls there. Map errors are bare errnos (`lookupMap`,
//! `updateMapWithFlags`, map.go) and keep their errno through `E.Cause` (Go `errors.Is`).
//!
//! Behaviour list (one test each, in `shared_flow_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | F1 | lookup: the listener key's error first; a failed token-map lookup is caused `lookup shared-network original destination`; a bad family is the address error | shared_network_flow.go:25-45 |
//! | F2 | lookup: the handle's generation is validated, then retained; the result is the original address:port and the source MAC | :47-56 |
//! | F3 | validate: a failed original-map lookup is caused `validate shared-network flow generation`; another generation or token is ENOENT caused `shared-network flow generation changed` | :241-254 |
//! | F4 | delete token generation: gone (ENOENT) is fine, another lookup error returned, another generation left alone, else deleted (ENOENT on delete is fine) | :299-320, 501-510 |
//! | F5 | delete flow generation: a lookup error other than ENOENT is returned; the original entry is deleted only for the same generation and token (removed = true); the token entry is then deleted by generation, and its error comes back together with removed (SF-1, review §154.3/§156.2) | :276-297, :296 |
//! | F6 | delete released: kept (not removed, no delete) when the same generation was seen after a non-zero release time; a lookup error other than ENOENT is returned; else delete flow generation (removed and error together) | :256-274 |
//! | F7 | reply token: an invalid prefix or sequence 0 is none; IPv4 needs 1-31 host bits, the host part is the sequence's low bits and neither all-zero nor all-one; IPv6 needs a /64 and takes the whole sequence as its low 64 bits | redirect_address.go:18-43 |
//! | F8 | reply token prefix: the family's control prefix, masked, when its family flag is set; else `shared-network UDP reply address family is not enabled: <n>` | :219-239 |
//! | F9 | reserve: no base or a non-UDP base is `missing shared-network UDP base flow`; port 0 or an unspecified address `invalid shared-network UDP reply source: <addr:port>`; another family `shared-network UDP reply source family changed: <addr:port>` | :64-81 |
//! | F10 | reserve: an existing reply flow of the same original key (valid generation) is retained and returned; a stale one (generation changed) is ignored | :89-91, 185-217 |
//! | F11 | reserve: tokens from the sequence (invalid ones skipped and not counted), generation = now ^ sequence; the token entry is inserted with NOEXIST (EEXIST tries the next token, another error caused `reserve shared-network UDP reply token`), then the original entry (value: family, UDP, port, address, ifindex, the MAC's first 6 bytes; token value: token, generation, now) | :97-158 |
//! | F12 | reserve: the original insert failing deletes the token generation; EEXIST then returns the flow that won the race (or tries again when there is none); another error is `(reserve shared-network UDP reply flow: <e> | <cleanup>)` | :159-178 |
//! | F13 | reserve: success retains the new flow; 32 counted attempts without one is `reserve shared-network UDP reply flow: token attempts exhausted` | :179-183, redirect_address.go:14 |
//!
//! Divergences (推断):
//! - F11: Go reads CLOCK_MONOTONIC itself and can fail with `read monotonic clock for
//!   shared-network UDP reply`; here the caller passes `now_ns` (the backend reads the clock).
//! - F11/F13: Go skips an invalid token without counting it, so a prefix that can never give a
//!   token (an IPv4 /0, /31 or /32, an IPv6 prefix other than /64, prefix bits past the family's
//!   length) loops forever. Decision: such a
//!   prefix is the exhausted error at once. Reference: NetProxy ships the beta.6 core, whose
//!   `redirect-ipv4` / `redirect-ipv6` selection (config `redirect::select_redirect_prefixes`)
//!   never gives such a prefix, so its observable behaviour is unchanged; the guard only keeps a
//!   hang out of a state NetProxy never reaches.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use core_ebpf_abi::shared_network::{flag, SharedControl, SharedListenerKey, SharedOriginalValue, SharedTokenValue};
use core_ebpf_config::Prefix;

use crate::assignment::{ADDRESS_FAMILY_IPV4, ADDRESS_FAMILY_IPV6};
use crate::error::KernelError;
use crate::shared_flow_release::FlowBook;
use crate::shared_network::{address, make_listener_key, original_address, original_mac, FlowHandle, OriginalKey};

/// redirect_address.go:14 `userspaceReplyTokenAttempts`.
pub const USERSPACE_REPLY_TOKEN_ATTEMPTS: u32 = 32;
/// `ProtocolUDP`.
pub const PROTOCOL_UDP: u8 = 17;

/// The `flow_by_token` (listener key → original value) and `flow_by_original` (original key →
/// token value) maps. Errors carry the errno (`lookupMap` / `updateMapWithFlags`).
pub trait SharedFlowMaps {
    fn lookup_token(&self, key: &SharedListenerKey) -> Result<SharedOriginalValue, KernelError>;
    /// `BPF_NOEXIST`.
    fn insert_token(&mut self, key: &SharedListenerKey, value: &SharedOriginalValue) -> Result<(), KernelError>;
    fn delete_token(&mut self, key: &SharedListenerKey) -> Result<(), KernelError>;
    fn lookup_original(&self, key: &OriginalKey) -> Result<SharedTokenValue, KernelError>;
    /// `BPF_NOEXIST`.
    fn insert_original(&mut self, key: &OriginalKey, value: &SharedTokenValue) -> Result<(), KernelError>;
    fn delete_original(&mut self, key: &OriginalKey) -> Result<(), KernelError>;
}

/// sing `E.Cause(err, context)`, keeping the errno (`errors.Is` sees through a cause).
fn cause(e: KernelError, context: &str) -> KernelError {
    KernelError { errno: e.errno, message: format!("{context}: {}", e.message) }
}

/// sing `E.Errors(a, b)` of two errors (de-duplicated by text).
fn join(a: Option<KernelError>, b: Option<KernelError>) -> Option<KernelError> {
    match (a, b) {
        (Some(a), Some(b)) if a.message != b.message => {
            Some(KernelError { errno: None, message: format!("({} | {})", a.message, b.message) })
        }
        (Some(a), _) => Some(a),
        (None, b) => b,
    }
}

fn is(e: &KernelError, errno: i32) -> bool {
    e.errno == Some(errno)
}

/// shared_network_flow.go:501-510 `deleteMapIfExists`: ENOENT is not an error.
fn ignore_enoent(r: Result<(), KernelError>) -> Result<(), KernelError> {
    match r {
        Err(e) if is(&e, libc::ENOENT) => Ok(()),
        r => r,
    }
}

/// F3: shared_network_flow.go:241-254 `validateFlowGenerationLocked`.
pub fn validate_generation(maps: &impl SharedFlowMaps, flow: &FlowHandle) -> Result<(), KernelError> {
    let current =
        maps.lookup_original(&flow.original_key).map_err(|e| cause(e, "validate shared-network flow generation"))?;
    if current.generation != flow.generation || current.token_addr != flow.token_addr {
        return Err(cause(KernelError::errno(libc::ENOENT), "shared-network flow generation changed"));
    }
    Ok(())
}

/// F4: shared_network_flow.go:299-320 `deleteTokenGenerationLocked`.
pub fn delete_token_generation(maps: &mut impl SharedFlowMaps, flow: &FlowHandle) -> Result<(), KernelError> {
    let key = flow.listener_key();
    let current = match maps.lookup_token(&key) {
        Err(e) if is(&e, libc::ENOENT) => return Ok(()),
        Err(e) => return Err(e),
        Ok(v) => v,
    };
    if current.generation != flow.generation {
        return Ok(());
    }
    ignore_enoent(maps.delete_token(&key))
}

/// F5: shared_network_flow.go:276-297 `deleteFlowGenerationLocked`: whether the original entry
/// was removed **and** the error, both at once (Go `return removed, b.deleteTokenGenerationLocked(flow)`,
/// :296): the original entry can be gone while the token delete failed.
pub fn delete_flow_generation(maps: &mut impl SharedFlowMaps, flow: &FlowHandle) -> (bool, Option<KernelError>) {
    let mut removed = false;
    match maps.lookup_original(&flow.original_key) {
        Err(e) if !is(&e, libc::ENOENT) => return (false, Some(e)),
        Err(_) => {}
        Ok(current) => {
            if current.generation == flow.generation && current.token_addr == flow.token_addr {
                if let Err(e) = ignore_enoent(maps.delete_original(&flow.original_key)) {
                    return (false, Some(e));
                }
                removed = true;
            }
        }
    }
    (removed, delete_token_generation(maps, flow).err())
}

/// F6: shared_network_flow.go:256-274 `deleteReleasedFlowLocked` (removed and error together, as
/// [`delete_flow_generation`]).
pub fn delete_released(
    maps: &mut impl SharedFlowMaps,
    flow: &FlowHandle,
    released_ns: u64,
) -> (bool, Option<KernelError>) {
    match maps.lookup_original(&flow.original_key) {
        Ok(current)
            if current.generation == flow.generation && released_ns != 0 && current.last_seen_ns > released_ns =>
        {
            return (false, None)
        }
        Err(e) if !is(&e, libc::ENOENT) => return (false, Some(e)),
        _ => {}
    }
    delete_flow_generation(maps, flow)
}

/// F1/F2: shared_network_flow.go:17-57 `LookupFlow` past the backend checks: the original
/// destination, its source MAC and the retained handle.
pub fn lookup_flow(
    maps: &impl SharedFlowMaps,
    book: &mut FlowBook,
    protocol: u8,
    client: SocketAddr,
    token_destination: SocketAddr,
) -> Result<(SocketAddr, Vec<u8>, FlowHandle), KernelError> {
    let key = make_listener_key(protocol, client, token_destination).map_err(KernelError::other)?;
    let value = maps.lookup_token(&key).map_err(|e| cause(e, "lookup shared-network original destination"))?;
    let addr = original_address(&value).map_err(KernelError::other)?;
    let flow = FlowHandle::from_listener(&key, &value);
    validate_generation(maps, &flow)?;
    book.retain(flow);
    Ok((SocketAddr::new(addr, value.port), original_mac(&value), flow))
}

/// F10: shared_network_flow.go:185-217 `lookupUDPReplyFlowLocked`: `None` when there is no reply
/// flow of this original key or its generation changed.
pub fn lookup_udp_reply_flow(
    maps: &impl SharedFlowMaps,
    book: &mut FlowBook,
    listener_port: u16,
    original_key: &OriginalKey,
) -> Result<Option<(IpAddr, FlowHandle)>, KernelError> {
    let value = match maps.lookup_original(original_key) {
        Err(e) if is(&e, libc::ENOENT) => return Ok(None),
        Err(e) => return Err(cause(e, "lookup shared-network UDP reply flow")),
        Ok(v) => v,
    };
    let token = address(original_key.family, value.token_addr).map_err(KernelError::other)?;
    let flow = FlowHandle::from_original(*original_key, value.token_addr, listener_port, value.generation);
    match validate_generation(maps, &flow) {
        Err(e) if is(&e, libc::ENOENT) => return Ok(None),
        Err(e) => return Err(e),
        Ok(()) => {}
    }
    book.retain(flow);
    Ok(Some((token, flow)))
}

/// F8: shared_network_flow.go:219-239 `udpReplyTokenPrefix`. `Ok(None)` is Go's invalid prefix
/// (prefix bits past the family's length), from which no token comes.
pub fn udp_reply_token_prefix(control: &SharedControl, family: u8) -> Result<Option<Prefix>, String> {
    let prefix = match family {
        ADDRESS_FAMILY_IPV4 if control.flags & flag::IPV4 != 0 => {
            Prefix::new(IpAddr::V4(Ipv4Addr::from(control.token_ipv4_prefix)), control.token_ipv4_prefix_bits)
        }
        ADDRESS_FAMILY_IPV6 if control.flags & flag::IPV6 != 0 => {
            Prefix::new(IpAddr::V6(Ipv6Addr::from(control.token_ipv6_prefix)), control.token_ipv6_prefix_bits)
        }
        _ => return Err(format!("shared-network UDP reply address family is not enabled: {family}")),
    };
    Ok(prefix.map(|p| p.masked()))
}

/// Whether [`userspace_reply_token`] can give a token from `prefix` at all (F11/F13 guard).
fn prefix_gives_tokens(prefix: &Prefix) -> bool {
    match prefix.addr() {
        IpAddr::V4(_) => (1..=30).contains(&prefix.bits()),
        IpAddr::V6(_) => prefix.bits() == 64,
    }
}

/// F7: redirect_address.go:18-43 `userspaceReplyToken`.
pub fn userspace_reply_token(prefix: &Prefix, sequence: u64) -> Option<IpAddr> {
    let prefix = prefix.masked();
    if sequence == 0 {
        return None;
    }
    match prefix.addr() {
        IpAddr::V4(a) => {
            let host_bits = 32 - prefix.bits() as i32;
            if host_bits <= 0 || host_bits >= 32 {
                return None;
            }
            let host_mask = (1u32 << host_bits) - 1;
            let host = sequence as u32 & host_mask;
            if host == 0 || host == host_mask {
                return None;
            }
            Some(IpAddr::V4(Ipv4Addr::from(u32::from(a) | host)))
        }
        IpAddr::V6(a) => {
            if prefix.bits() != 64 {
                return None;
            }
            let mut octets = a.octets();
            octets[8..].copy_from_slice(&sequence.to_be_bytes());
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
    }
}

/// `encodeAddress` of the reply source (unmapped).
fn encode(addr: IpAddr) -> (u8, [u8; 16]) {
    let mut out = [0u8; 16];
    let addr = match addr {
        IpAddr::V6(a) => a.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(a)),
        a => a,
    };
    match addr {
        IpAddr::V4(a) => {
            out[..4].copy_from_slice(&a.octets());
            (ADDRESS_FAMILY_IPV4, out)
        }
        IpAddr::V6(a) => (ADDRESS_FAMILY_IPV6, a.octets()),
    }
}

/// F9: shared_network_flow.go:64-81, the checks `ReserveUDPReplyFlow` makes before the backend's
/// lock: the reply flow's original key (the base flow's with `destination` as the original).
pub fn udp_reply_original_key(base: Option<&FlowHandle>, destination: SocketAddr) -> Result<OriginalKey, KernelError> {
    let base = match base {
        Some(b) if b.original_key.protocol == PROTOCOL_UDP => b,
        _ => return Err(KernelError::other("missing shared-network UDP base flow")),
    };
    if destination.port() == 0 || destination.ip().is_unspecified() {
        return Err(KernelError::other(format!("invalid shared-network UDP reply source: {destination}")));
    }
    let mut original_key = base.original_key;
    original_key.original_port = destination.port();
    let (family, original_addr) = encode(destination.ip());
    original_key.original_addr = original_addr;
    if family != original_key.family {
        return Err(KernelError::other(format!("shared-network UDP reply source family changed: {destination}")));
    }
    Ok(original_key)
}

/// F9-F13: shared_network_flow.go:59-183 `ReserveUDPReplyFlow` past the backend checks.
/// `sequence` is the backend's `replyTokenSequence`, `now_ns` CLOCK_MONOTONIC.
#[allow(clippy::too_many_arguments)]
pub fn reserve_udp_reply_flow(
    maps: &mut impl SharedFlowMaps,
    book: &mut FlowBook,
    control: &SharedControl,
    sequence: &mut u64,
    now_ns: u64,
    base: Option<&FlowHandle>,
    destination: SocketAddr,
    source_mac: &[u8],
) -> Result<(IpAddr, FlowHandle), KernelError> {
    let original_key = udp_reply_original_key(base, destination)?;
    if let Some(found) = lookup_udp_reply_flow(maps, book, control.listener_port, &original_key)? {
        return Ok(found);
    }
    let prefix = udp_reply_token_prefix(control, original_key.family).map_err(KernelError::other)?;
    let exhausted = || KernelError::other("reserve shared-network UDP reply flow: token attempts exhausted");
    let prefix = match prefix {
        Some(p) if prefix_gives_tokens(&p) => p,
        _ => return Err(exhausted()),
    };
    let mut original_value = SharedOriginalValue {
        family: original_key.family,
        protocol: PROTOCOL_UDP,
        port: destination.port(),
        addr: original_key.original_addr,
        ifindex: original_key.ifindex,
        ..Default::default()
    };
    let n = source_mac.len().min(6);
    original_value.source_mac[..n].copy_from_slice(&source_mac[..n]);

    let mut attempt = 0;
    while attempt < USERSPACE_REPLY_TOKEN_ATTEMPTS {
        *sequence = sequence.wrapping_add(1);
        let seq = *sequence;
        let Some(token) = userspace_reply_token(&prefix, seq) else {
            continue;
        };
        attempt += 1;
        let (token_family, token_addr) = encode(token);
        if token_family != original_key.family {
            return Err(KernelError::other("shared-network UDP reply token family mismatch"));
        }
        let generation = now_ns ^ seq;
        original_value.generation = generation;
        let flow = FlowHandle::from_original(original_key, token_addr, control.listener_port, generation);
        match maps.insert_token(&flow.listener_key(), &original_value) {
            Err(e) if is(&e, libc::EEXIST) => continue,
            Err(e) => return Err(cause(e, "reserve shared-network UDP reply token")),
            Ok(()) => {}
        }
        let token_value = SharedTokenValue { token_addr, generation, last_seen_ns: now_ns, reserved: 0 };
        if let Err(err) = maps.insert_original(&flow.original_key, &token_value) {
            let cleanup = delete_token_generation(maps, &flow).err();
            if is(&err, libc::EEXIST) {
                let existing = match lookup_udp_reply_flow(maps, book, control.listener_port, &original_key) {
                    Err(lookup) => return Err(join(Some(lookup), cleanup).unwrap()),
                    Ok(existing) => existing,
                };
                if let Some(cleanup) = cleanup {
                    if let Some((_, existing)) = existing {
                        book.release_reference(&existing);
                    }
                    return Err(cleanup);
                }
                if let Some(found) = existing {
                    return Ok(found);
                }
                continue;
            }
            return Err(join(Some(cause(err, "reserve shared-network UDP reply flow")), cleanup).unwrap());
        }
        book.retain(flow);
        return Ok((token, flow));
    }
    Err(exhausted())
}

#[cfg(test)]
#[path = "shared_flow_tests.rs"]
mod tests;

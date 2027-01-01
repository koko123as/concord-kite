//! The shared packet-rewrite UDP path (B6 shared UDP, part 2): sing-box reF1nd @e04d310
//! `protocol/ebpf/shared_rewrite_connection.go:70-266` past the OOB read — the binding of a
//! datagram to its session (`handlePacket`), the session's generation and close
//! (`preparePacketConnection`), the release of flows (`releaseFlows` / `releaseFlow`) and the
//! session's reply path (`sharedPacketWriter`, with the token recovery `reserveReplyBinding`) over
//! the listeners' send (`listener.go::writeUDP (339-351)`, `writeUDPBatch (353-410)`).
//! (Baseline: the cited files — shared_rewrite_udp_state.go, shared_rewrite_connection.go,
//! listener.go, diagnostics_snapshot.go — are byte-identical at reF1nd-testing-next @8fcc403, so
//! the line numbers hold there too; review §193.)
//!
//! The backend (`*ECommon.SharedPacketRewriteBackend` as `sharedBackendInstance()` returns it) is
//! [`SharedUdpBackend`]; the listeners' send is [`SharedListenerSend`]. ext reads the token address
//! from the datagram's control message and joins these to the NAT service and the core.
//!
//! Behaviour list (one test each, in `shared_packet_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | SH1 | a datagram on a token the table knows takes its session key and original from the table (no backend lookup) | shared_rewrite_connection.go:84-88 |
//! | SH2 | otherwise the flow is looked up as UDP from the client to the token at the selected port; a failure is warned `lookup shared-network UDP original destination: <e>` (original-destination limiter) and the datagram dropped; found, the key is the client, the shared-rewrite scope and the flow's interface index | :89-102 |
//! | SH3 | a binding that is not ready is installed (`setSharedBinding`); a looked-up flow the table did not take is released; the bindings it replaced release their flows | :103-109 |
//! | SH4 | the datagram goes to the NAT under the key, from the client, to the original destination | :110-115 |
//! | SH5 | a released flow goes back to the backend current at that moment (none: nothing); a failed release is warned `release shared-network flow: <e>` (cleanup limiter) | :153-170 |
//! | SH6 | a new session claims its own generation (`claimNATState`) and writes through the shared writer; its close deletes that generation and releases its flows | :139-151 |
//! | SH7 | a reply whose binding cannot be made is a rejected drop, nothing sent | :178-187; udp_nat.go:687-707 |
//! | SH8 | the reply goes to the session's client from the listener of the token's family with the token's packet info; no listener: `eBPF UDP redirect listener is unavailable for <token>` (fatal); the send's result: EMSGSIZE too large, ENOBUFS / ENOMEM busy, anything else fatal | :188; listener.go:339-351; common/udpio |
//! | SH9 | an empty batch is `os.ErrInvalid`; each packet's binding is made, the failures rejected; nothing left is the rejections alone; the kept packets go out grouped by token family (IPv4 first), a family without a listener fails its group (`eBPF UDP redirect listener is unavailable for batch address family`), each group is one `send_batch` (the listener's batch writer with GSO in ext, else per packet), a fatal send stops its group, drops add up | :191-222; listener.go:353-410 |
//! | SH10 | ensureReplyBinding: an existing (or connected) binding is used, else reserveReplyBinding | :224-230 |
//! | SH11 | reserveReplyBinding: a same-family template with a shared flow, else any same-family one; none: `shared-network UDP reply alias limit reached or base flow unavailable`; no backend: `shared-network eBPF backend is closed`; the backend reserves a reply flow from the template's flow, the destination and the session's source MAC (its error returned); the alias is installed into the session's generation (not installed: the new flow released) with the replaced bindings' flows released; read back, or `shared-network UDP session closed or reply alias was rejected` | :234-266 |
//!
//! Decisions (推断):
//! - `lifecycleAccess.RLock` around a write (:180-181, :196-197) keeps the listeners from closing
//!   mid-send in Go; here the send takes the listener set's lock itself, so a write racing the
//!   close finds no listener and fails as `writeUDP` does on a closed set.
//! - `udpReplyRejected` keeps only its count here (`WriteDrops::rejected`), as the TC writer does
//!   (W1): the NAT counts rejected replies and never logs their cause.
//! - the batch's drops (of both families and the rejections) are one count joined after the
//!   fatal errors, as the TC writer's (W-1, review §158); the NAT sums them the same either way.
//! - `NewOOBPacketBatch` (`takeOwnership = true`, :118-128) is not reached: the read loops hand
//!   one datagram at a time (as the TC listeners', B1d D6).

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use core_ebpf_config::udp::{UdpSessionKey, UdpSessionScope};

use crate::service::{UdpNatWriter, WriteDrops, WriteError};
use crate::shared_udp_state::{
    RedirectRelease, SharedOriginal, SharedRedirectBinding, SharedUdpClientState, SharedUdpClientTable,
};
use crate::tc_packet_writer::datagram_write_result;

/// SH11 error texts.
pub const ERR_TEMPLATE: &str = "shared-network UDP reply alias limit reached or base flow unavailable";
pub const ERR_BACKEND_CLOSED: &str = "shared-network eBPF backend is closed";
pub const ERR_ALIAS_REJECTED: &str = "shared-network UDP session closed or reply alias was rejected";
/// SH9: listener.go:383
pub const ERR_BATCH_FAMILY_UNAVAILABLE: &str = "eBPF UDP redirect listener is unavailable for batch address family";

/// What a flow lookup gives (`OriginalDestination` with the handle): the original destination,
/// the source MAC, the handle and its interface index (`flow.InterfaceIndex()`).
pub struct LookedUpFlow<F> {
    pub destination: SocketAddr,
    pub source_mac: Vec<u8>,
    pub flow: F,
    pub interface_index: u32,
}

/// The backend calls of the shared UDP path (`LookupFlow(ProtocolUDP, …)`, `ReleaseFlow`,
/// `ReserveUDPReplyFlow`).
pub trait SharedUdpBackend<F>: Send + Sync {
    fn lookup_flow(&self, client: SocketAddr, token_destination: SocketAddr) -> Result<LookedUpFlow<F>, String>;
    fn release_flow(&self, flow: &F) -> Result<(), String>;
    fn reserve_udp_reply_flow(
        &self,
        base: Option<&F>,
        destination: SocketAddr,
        source_mac: &[u8],
    ) -> Result<(IpAddr, F), String>;
}

/// `sharedBackendInstance()`, read each time it is called.
pub type SharedUdpBackendSource<F> = Arc<dyn Fn() -> Option<Arc<dyn SharedUdpBackend<F>>> + Send + Sync>;

/// The listeners' send (`internalListenerSet.writeUDP` without the drop mapping): the payload to
/// `client` from the listener of `source`'s family with `packet_info` as its control message.
/// `None` when that family has no listener.
pub trait SharedListenerSend: Send + Sync {
    fn send_msg(
        &self,
        payload: &[u8],
        packet_info: &[u8],
        client: SocketAddr,
        source: IpAddr,
    ) -> Option<io::Result<()>>;

    /// SH9: listener.go:372-397 `writeGroup` for one family's group (all `sources` of one
    /// family): the listener's batch writer `WriteOOBPacketBatch` (sendmmsg with the UDP_SEGMENT
    /// offload, listener.go:161-169, :386-388) where ext has one; this default is the per-packet
    /// branch (:389-396, [`write_group_per_packet`]).
    fn send_batch(
        &self,
        payloads: &[&[u8]],
        packet_infos: &[&[u8]],
        client: SocketAddr,
        sources: &[IpAddr],
    ) -> (WriteDrops, Option<WriteError>) {
        write_group_per_packet(&mut |p, i, s| self.send_msg(p, i, client, s), payloads, packet_infos, sources)
    }
}

/// listener.go:389-396 `writeGroup`'s per-packet branch: each datagram `WriteMsgUDPAddrPort`,
/// drops (`drops.Add`) skip only their datagram, a fatal error stops the group; no listener for
/// the family (`send` answers `None`) is :382-384's error. The group's drops and its fatal error.
pub fn write_group_per_packet(
    send: &mut dyn FnMut(&[u8], &[u8], IpAddr) -> Option<io::Result<()>>,
    payloads: &[&[u8]],
    packet_infos: &[&[u8]],
    sources: &[IpAddr],
) -> (WriteDrops, Option<WriteError>) {
    let mut drops = WriteDrops::default();
    for ((data, info), source) in payloads.iter().zip(packet_infos).zip(sources) {
        match send(data, info, *source) {
            None => return (drops, Some(WriteError::Fatal(io::Error::other(ERR_BATCH_FAMILY_UNAVAILABLE)))),
            Some(r) => match datagram_write_result(r) {
                Ok(()) => {}
                Err(WriteError::Drops(d)) => {
                    drops.busy += d.busy;
                    drops.too_large += d.too_large;
                }
                Err(e) => return (drops, Some(e)),
            },
        }
    }
    (drops, None)
}

/// SH5: `releaseFlows` / `releaseFlow`.
pub fn release_flows<F>(
    backend: &SharedUdpBackendSource<F>,
    releases: Vec<RedirectRelease<F>>,
    warn_cleanup: &(dyn Fn(String) + Send + Sync),
) {
    for release in releases {
        let Some(flow) = release.shared_flow else { continue };
        let Some(backend) = backend() else { continue };
        if let Err(e) = backend.release_flow(&flow) {
            warn_cleanup(format!("release shared-network flow: {e}"));
        }
    }
}

/// SH1–SH3: `handlePacket` (shared_rewrite_connection.go:74-109) after the token address is read:
/// the session key and the original destination the datagram goes to (SH4), or `None` to drop it.
#[allow(clippy::too_many_arguments)]
pub fn shared_packet_binding<F: Clone + Send + Sync>(
    backend: &dyn SharedUdpBackend<F>,
    source: &SharedUdpBackendSource<F>,
    table: &SharedUdpClientTable<F>,
    client: SocketAddr,
    token: IpAddr,
    selected_port: u16,
    warn_original: &(dyn Fn(String) + Send + Sync),
    warn_cleanup: &(dyn Fn(String) + Send + Sync),
) -> Option<(UdpSessionKey, SocketAddr)> {
    let (key, original, flow, binding_ready, retained) = match table.cached_packet_state(client, token) {
        Some(c) => (c.key, c.original.original, c.original.shared_flow, c.binding_ready, false),
        None => {
            let found = match backend.lookup_flow(client, SocketAddr::new(token, selected_port)) {
                Ok(f) => f,
                Err(e) => {
                    warn_original(format!("lookup shared-network UDP original destination: {e}"));
                    return None;
                }
            };
            let key = UdpSessionKey {
                source: client,
                scope: UdpSessionScope::SharedRewrite,
                socket_cookie: 0,
                interface_index: found.interface_index,
            };
            let original = SharedOriginal {
                destination: Some(found.destination),
                connected_udp: false,
                source_mac: found.source_mac,
            };
            (key, original, Some(found.flow), false, true)
        }
    };
    let destination = original.destination?;
    if !binding_ready {
        let (mut released, installed) = table.set_shared_binding(&key, original, token, flow.clone());
        if retained && !installed {
            released.insert(0, RedirectRelease { reference: None, shared_flow: flow });
        }
        release_flows(source, released, warn_cleanup);
    }
    Some((key, destination))
}

/// SH6: the close of a session (`preparePacketConnection`'s close handler).
pub fn close_shared_session<F: Clone + Send + Sync>(
    table: &SharedUdpClientTable<F>,
    key: &UdpSessionKey,
    state: &Arc<SharedUdpClientState<F>>,
    backend: &SharedUdpBackendSource<F>,
    warn_cleanup: &(dyn Fn(String) + Send + Sync),
) {
    release_flows(backend, table.delete_shared(key, state), warn_cleanup);
}

/// `sharedPacketWriter`
pub struct SharedPacketWriter<F> {
    pub key: UdpSessionKey,
    pub client_state: Arc<SharedUdpClientState<F>>,
    pub table: Arc<SharedUdpClientTable<F>>,
    pub backend: SharedUdpBackendSource<F>,
    /// `w.sharedRewrite.listeners`
    pub send: Arc<dyn SharedListenerSend>,
    /// `udpWarnings.cleanup` (SH5)
    pub warn_cleanup: Arc<dyn Fn(String) + Send + Sync>,
}

fn rejected(n: usize) -> WriteError {
    WriteError::Drops(WriteDrops { rejected: n, ..Default::default() })
}

fn join(mut errs: Vec<WriteError>) -> Result<(), WriteError> {
    match errs.len() {
        0 => Ok(()),
        1 => Err(errs.pop().expect("one")),
        _ => Err(WriteError::Joined(errs)),
    }
}

/// SH8: listener.go:339-351 `writeUDP`.
pub fn write_udp(
    send: &dyn SharedListenerSend,
    payload: &[u8],
    packet_info: &[u8],
    client: SocketAddr,
    source: IpAddr,
) -> Result<(), WriteError> {
    match send.send_msg(payload, packet_info, client, source) {
        None => {
            Err(WriteError::Fatal(io::Error::other(format!("eBPF UDP redirect listener is unavailable for {source}"))))
        }
        Some(r) => datagram_write_result(r),
    }
}

impl<F: Clone + Send + Sync> SharedPacketWriter<F> {
    /// SH10: shared_rewrite_connection.go:224-230 `ensureReplyBinding`.
    pub fn ensure_reply_binding(&self, destination: SocketAddr) -> Result<SharedRedirectBinding<F>, String> {
        if let Some(b) = self.client_state.redirect_binding(destination) {
            return Ok(b);
        }
        self.reserve_reply_binding(destination)
    }

    /// SH11: :234-266 `reserveReplyBinding`.
    pub fn reserve_reply_binding(&self, destination: SocketAddr) -> Result<SharedRedirectBinding<F>, String> {
        let template = self
            .client_state
            .reply_template(destination, true)
            .or_else(|| self.client_state.reply_template(destination, false))
            .ok_or_else(|| ERR_TEMPLATE.to_string())?;
        let Some(backend) = (self.backend)() else { return Err(ERR_BACKEND_CLOSED.into()) };
        let source_mac = self.client_state.source_mac_address();
        let (redirect, flow) =
            backend.reserve_udp_reply_flow(template.shared_flow.as_ref(), destination, &source_mac)?;
        let original = SharedOriginal { destination: Some(destination), connected_udp: false, source_mac };
        let (mut released, installed) =
            self.table.set_shared_reply_binding(&self.key, &self.client_state, original, redirect, Some(flow.clone()));
        if !installed {
            released.push(RedirectRelease { reference: None, shared_flow: Some(flow) });
        }
        release_flows(&self.backend, released, &*self.warn_cleanup);
        self.client_state.redirect_binding(destination).ok_or_else(|| ERR_ALIAS_REJECTED.to_string())
    }

    /// SH7/SH8: :178-189 `WritePacket`.
    pub fn write(&self, data: &[u8], destination: SocketAddr) -> Result<(), WriteError> {
        let Ok(binding) = self.ensure_reply_binding(destination) else {
            return Err(rejected(1));
        };
        write_udp(&*self.send, data, &binding.packet_info, self.key.source, binding.address)
    }

    /// SH9: :191-222 `WritePacketBatch` over listener.go:353-410 `writeUDPBatch`: one
    /// [`SharedListenerSend::send_batch`] per family (IPv4 first).
    pub fn write_batch(&self, packets: &[(&[u8], SocketAddr)]) -> Result<(), WriteError> {
        if packets.is_empty() {
            return Err(WriteError::Fatal(io::Error::from(io::ErrorKind::InvalidInput)));
        }
        let mut drops = WriteDrops::default();
        let mut v4: Vec<(&[u8], Vec<u8>, IpAddr)> = Vec::new();
        let mut v6: Vec<(&[u8], Vec<u8>, IpAddr)> = Vec::new();
        for &(data, destination) in packets {
            match self.ensure_reply_binding(destination) {
                Ok(b) if b.address.is_ipv6() => v6.push((data, b.packet_info, b.address)),
                Ok(b) => v4.push((data, b.packet_info, b.address)),
                Err(_) => drops.rejected += 1,
            }
        }
        if v4.is_empty() && v6.is_empty() {
            return Err(rejected(drops.rejected));
        }
        let mut fatal = Vec::new();
        for group in [v4, v6] {
            if group.is_empty() {
                continue;
            }
            // listener.go:372-397 `writeGroup`: one batch write per family
            let payloads: Vec<&[u8]> = group.iter().map(|g| g.0).collect();
            let infos: Vec<&[u8]> = group.iter().map(|g| g.1.as_slice()).collect();
            let sources: Vec<IpAddr> = group.iter().map(|g| g.2).collect();
            let (d, f) = self.send.send_batch(&payloads, &infos, self.key.source, &sources);
            drops.busy += d.busy;
            drops.too_large += d.too_large;
            if let Some(f) = f {
                fatal.push(f);
            }
        }
        if drops.busy + drops.too_large + drops.rejected > 0 {
            fatal.push(WriteError::Drops(drops));
        }
        join(fatal)
    }
}

impl<F: Clone + Send + Sync> UdpNatWriter for SharedPacketWriter<F> {
    fn write_packet(&self, data: &[u8], destination: SocketAddr) -> Result<(), WriteError> {
        self.write(data, destination)
    }
    fn write_packets(&self, packets: &[(&[u8], SocketAddr)]) -> Result<(), WriteError> {
        self.write_batch(packets)
    }
}

#[cfg(test)]
#[path = "shared_packet_tests.rs"]
mod tests;

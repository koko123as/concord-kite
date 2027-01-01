//! A3 CU: a datagram on a cgroup redirect address and its session's reply path, sing-box e04d310
//! `protocol/ebpf/inbound_connection.go::{newCgroupPacket (125-169),
//! shouldRecoverConnectedUDPOriginal (171-173)}`, `cgroup_packet_writer.go::cgroupPacketWriter`
//! (`ensureReplyBinding` 24-47, `WritePacket` 49-58, `WritePacketBatch` 60-91),
//! `tc_connection.go::{prepareTCPacketConnection's cgroup branch (171-192),
//! deleteCgroupUDPRedirectsWith (355-379)}` and `listener.go::writeUDP (339-351)`.
//!
//! The cgroup backend's queries (sing-ebpf `cgroup_socket.go`, ported in
//! `core_ebpf_tc::cgroup_socket`) are behind [`CgroupUdpOriginals`]; the listener's send with a
//! packet-info control message behind [`CgroupListenerSend`]. ext joins them to the production
//! backend and the cgroup listeners.
//!
//! Behaviour list (one test each, in `cgroup_packet_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | CU1 | the redirect address cannot be read from the control messages: warned through the packet-info limiter `read cgroup eBPF UDP redirect address: <err>`, dropped | inbound_connection.go:126-130 |
//! | CU2 | no backend, or an address outside the redirect prefixes: warned through the original-destination limiter `cgroup eBPF UDP redirect address is not owned: <addr>`, dropped | :131-135 |
//! | CU3 | a cached original of the client and address (current generation) is used without a backend query | :136-138 |
//! | CU4 | otherwise `LookupOriginal(UDP, <addr>:<listener port>)`; ENOENT → `RecoverUDPOriginal`; still ENOENT and the cleanup / storage modes allow it → `RecoverConnectedUDPOriginal`; ENOENT at the end drops quietly, another error warns `lookup cgroup eBPF UDP original destination: <err>` (original-destination limiter) and drops | :139-153 |
//! | CU5 | a found original binds the session key (client, local cgroup scope, the original's socket cookie, interface 0) with `setCgroupBinding` and the datagram goes to the NAT with the original as its destination | :154-168 |
//! | CU6 | `shouldRecoverConnectedUDPOriginal`: only when the cleanup mode is not `socket_release` and the storage mode not `socket_storage` | :171-173 |
//! | CU7 | `ensureReplyBinding`: an existing binding is used; no backend is `cgroup eBPF backend is closed`; a reserve failure is its error; a rejected `setCgroupReplyBinding` deletes the reserved redirect (`DeleteRedirect(UDP, <addr>:<port>)`, result ignored), requests an expiry sweep and is `cgroup eBPF UDP reply binding was rejected`; a binding not read back is `cgroup eBPF UDP reply binding is unavailable` | cgroup_packet_writer.go:24-47 |
//! | CU8 | `WritePacket`: a binding failure is one rejected reply; else the listener of the redirect address' family sends the payload to the session's client with the binding's packet info; no listener of that family is the error `eBPF UDP redirect listener is unavailable for <addr>`; the send result as `udpio.DatagramWriteResult` | cgroup_packet_writer.go:49-58, listener.go:339-351 |
//! | CU9 | `WritePacketBatch`: empty is `os.ErrInvalid`; binding failures are rejected replies; nothing kept returns the rejections; the kept ones go out per family (IPv4 then IPv6), a drop counted and the loop going on, a fatal error ending that family's loop; everything joined with the rejections | cgroup_packet_writer.go:60-91, listener.go:353-410 |
//! | CU10 | the session's close releases its cgroup redirects: per address, a missing original (ENOENT) is skipped; a failed delete (not ENOENT) warns `delete cgroup eBPF UDP redirect: <err>` (cleanup limiter) and still asks for the expiry sweep when the original was found and the backend is open; a deleted (or already gone) one asks for it; the sweep is requested once | tc_connection.go:347-379 |
//!
//! Decisions (推断):
//! - The NAT's `takeOwnership` branch (`NewPacketBuffer`, :162-165) is reached only from the
//!   main listener's batch read, which this build does not have (as `crate::tc_packet_writer`'s
//!   caller in ext); [`new_cgroup_packet`] answers the key and destination and the caller hands
//!   the datagram to `NewPacket`.
//! - `udpio.DatagramWriteResult` on the listener's send is [`crate::tc_packet_writer::datagram_write_result`].

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use core_ebpf_config::udp::{UdpSessionKey, UdpSessionScope};

use crate::client_state::{OriginalDestination, TcAssignment, UdpClientState, UdpClientTable};
use crate::service::{UdpNatWriter, WriteDrops, WriteError};
use crate::tc_packet_writer::datagram_write_result;

/// Linux ENOENT (no libc in this crate).
const ENOENT: i32 = 2;

/// A backend query's error: its errno when the kernel (or the closed backend) gave one, and its text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CgroupQueryError {
    pub errno: Option<i32>,
    pub message: String,
}

impl CgroupQueryError {
    pub fn new(errno: Option<i32>, message: impl Into<String>) -> Self {
        CgroupQueryError { errno, message: message.into() }
    }
    /// `errors.Is(err, unix.ENOENT)`
    pub fn is_enoent(&self) -> bool {
        self.errno == Some(ENOENT)
    }
}

impl std::fmt::Display for CgroupQueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// The cgroup backend's UDP calls (sing-ebpf `CgroupBackend`), each on the redirect address with
/// the listener's port.
pub trait CgroupUdpOriginals: Send + Sync {
    /// `LookupOriginal(ProtocolUDP, redirect)`
    fn lookup_original(&self, redirect: SocketAddr) -> Result<OriginalDestination, CgroupQueryError>;
    /// `RecoverUDPOriginal(redirect)`
    fn recover_udp_original(&self, redirect: SocketAddr) -> Result<OriginalDestination, CgroupQueryError>;
    /// `RecoverConnectedUDPOriginal(redirect)`
    fn recover_connected_udp_original(&self, redirect: SocketAddr) -> Result<OriginalDestination, CgroupQueryError>;
    /// `UDPCleanupMode()`
    fn udp_cleanup_mode(&self) -> String;
    /// `UDPStorageMode()`
    fn udp_storage_mode(&self) -> String;
    /// `ReserveUDPReplyRedirect(destination, listenerPort)`
    fn reserve_udp_reply_redirect(
        &self,
        destination: SocketAddr,
        listener_port: u16,
    ) -> Result<IpAddr, CgroupQueryError>;
    /// `DeleteRedirect(ProtocolUDP, redirect)`
    fn delete_redirect(&self, redirect: SocketAddr) -> Result<(), CgroupQueryError>;
    /// `IsClosed()`
    fn is_closed(&self) -> bool;
}

/// Which of `i.udpWarnings` a line goes through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CgroupUdpWarning {
    /// `udpWarnings.packetInfo`
    PacketInfo,
    /// `udpWarnings.originalDestination`
    OriginalDestination,
    /// `udpWarnings.cleanup`
    Cleanup,
}

/// CU6: inbound_connection.go:171-173.
pub fn should_recover_connected_udp_original(cleanup_mode: &str, storage_mode: &str) -> bool {
    cleanup_mode != "socket_release" && storage_mode != "socket_storage"
}

/// CU1–CU5: inbound_connection.go:125-169 `newCgroupPacket`. `redirect_address` is
/// `packetDestinationsFromOOB(oob)`'s packet address (or its error); `is_owned` is
/// `isCgroupRedirectAddress`; `listener_port` `i.listeners.selectedPort()`. The answer is the
/// session key and the datagram's destination for the NAT, `None` for a dropped datagram.
pub fn new_cgroup_packet<A: TcAssignment, R: Send + Sync, B: CgroupUdpOriginals + ?Sized>(
    table: &UdpClientTable<A, R>,
    backend: Option<&B>,
    is_owned: impl Fn(IpAddr) -> bool,
    listener_port: u16,
    redirect_address: Result<IpAddr, String>,
    source: SocketAddr,
    warn: &mut dyn FnMut(CgroupUdpWarning, String),
) -> Option<(UdpSessionKey, SocketAddr)> {
    let redirect_address = match redirect_address {
        Ok(a) => a,
        Err(e) => {
            warn(CgroupUdpWarning::PacketInfo, format!("read cgroup eBPF UDP redirect address: {e}"));
            return None;
        }
    };
    let backend = match backend {
        Some(b) if is_owned(redirect_address) => b,
        _ => {
            warn(
                CgroupUdpWarning::OriginalDestination,
                format!("cgroup eBPF UDP redirect address is not owned: {redirect_address}"),
            );
            return None;
        }
    };
    let client = source;
    let redirect_destination = SocketAddr::new(redirect_address, listener_port);
    if let Some((key, original)) = table.cached_cgroup_original(client, redirect_address) {
        return Some((key, original.destination));
    }
    let mut result = backend.lookup_original(redirect_destination);
    if matches!(&result, Err(e) if e.is_enoent()) {
        result = backend.recover_udp_original(redirect_destination);
    }
    if matches!(&result, Err(e) if e.is_enoent())
        && should_recover_connected_udp_original(&backend.udp_cleanup_mode(), &backend.udp_storage_mode())
    {
        result = backend.recover_connected_udp_original(redirect_destination);
    }
    let original = match result {
        Ok(o) => o,
        Err(e) => {
            if !e.is_enoent() {
                warn(
                    CgroupUdpWarning::OriginalDestination,
                    format!("lookup cgroup eBPF UDP original destination: {e}"),
                );
            }
            return None;
        }
    };
    let key = UdpSessionKey {
        source: client,
        scope: UdpSessionScope::LocalCgroup,
        socket_cookie: original.socket_cookie,
        interface_index: 0,
    };
    table.set_cgroup_binding(&key, original, redirect_address);
    Some((key, original.destination))
}

/// The cgroup listeners' send (`internalListenerSet.writeUDP` without the drop mapping): the
/// payload to `client` from the listener of `source`'s family with `packet_info` as its control
/// message. `None` when that family has no listener.
pub trait CgroupListenerSend: Send + Sync {
    fn send_msg(
        &self,
        payload: &[u8],
        packet_info: &[u8],
        client: SocketAddr,
        source: IpAddr,
    ) -> Option<io::Result<()>>;

    /// CU9: listener.go:372-397 `writeGroup` for one family's group: the listener's batch writer
    /// (sendmmsg with the UDP_SEGMENT offload, listener.go:161-169, :386-388) where ext has one;
    /// this default is the per-packet branch (:389-396).
    fn send_batch(
        &self,
        payloads: &[&[u8]],
        packet_infos: &[&[u8]],
        client: SocketAddr,
        sources: &[IpAddr],
    ) -> (WriteDrops, Option<WriteError>) {
        crate::shared_packet::write_group_per_packet(
            &mut |p, i, s| self.send_msg(p, i, client, s),
            payloads,
            packet_infos,
            sources,
        )
    }
}

/// CU7 error texts.
pub const ERR_CGROUP_BACKEND_CLOSED: &str = "cgroup eBPF backend is closed";
pub const ERR_CGROUP_REPLY_REJECTED: &str = "cgroup eBPF UDP reply binding was rejected";
pub const ERR_CGROUP_REPLY_UNAVAILABLE: &str = "cgroup eBPF UDP reply binding is unavailable";
/// CU9: listener.go:383
pub const ERR_BATCH_FAMILY_UNAVAILABLE: &str = "eBPF UDP redirect listener is unavailable for batch address family";

/// CU8: listener.go:339-351 `writeUDP`.
pub fn write_udp(
    send: &dyn CgroupListenerSend,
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

/// `cgroupPacketWriter`
pub struct CgroupPacketWriter<A, R, B: ?Sized> {
    pub key: UdpSessionKey,
    pub client_state: Arc<UdpClientState<A, R>>,
    pub table: Arc<UdpClientTable<A, R>>,
    /// `w.inbound.cgroupBackendInstance()`
    pub backend: Arc<dyn Fn() -> Option<Arc<B>> + Send + Sync>,
    /// `w.inbound.listeners.selectedPort()`
    pub listener_port: Arc<dyn Fn() -> u16 + Send + Sync>,
    /// `w.inbound.listeners`
    pub send: Arc<dyn CgroupListenerSend>,
    /// `w.inbound.requestCgroupRecoveryExpirySweep()`
    pub request_expiry_sweep: Arc<dyn Fn() + Send + Sync>,
}

/// One reply's binding: the packet info and the redirect address it goes out from.
type ReplyBinding = (Vec<u8>, IpAddr);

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

impl<A, R, B> CgroupPacketWriter<A, R, B>
where
    A: TcAssignment,
    R: Send + Sync,
    B: CgroupUdpOriginals + ?Sized,
{
    fn view(&self, destination: &SocketAddr) -> Option<ReplyBinding> {
        let b = self.client_state.redirect_binding(destination)?;
        // a cgroup binding always has its redirect address (setCgroupBinding / setCgroupReplyBinding)
        let address = b.redirect_address?;
        Some((b.packet_info, address))
    }

    /// CU7: cgroup_packet_writer.go:24-47 `ensureReplyBinding`.
    pub fn ensure_reply_binding(&self, destination: SocketAddr) -> Result<ReplyBinding, String> {
        if let Some(b) = self.view(&destination) {
            return Ok(b);
        }
        let Some(backend) = (self.backend)() else { return Err(ERR_CGROUP_BACKEND_CLOSED.into()) };
        let port = (self.listener_port)();
        let redirect = backend.reserve_udp_reply_redirect(destination, port).map_err(|e| e.to_string())?;
        if !self.table.set_cgroup_reply_binding(&self.key, &self.client_state, destination, redirect) {
            let _ = backend.delete_redirect(SocketAddr::new(redirect, port));
            (self.request_expiry_sweep)();
            return Err(ERR_CGROUP_REPLY_REJECTED.into());
        }
        self.view(&destination).ok_or_else(|| ERR_CGROUP_REPLY_UNAVAILABLE.to_string())
    }

    /// CU8: cgroup_packet_writer.go:49-58 `WritePacket`.
    pub fn write(&self, data: &[u8], destination: SocketAddr) -> Result<(), WriteError> {
        let Ok((packet_info, source)) = self.ensure_reply_binding(destination) else {
            return Err(rejected(1));
        };
        write_udp(&*self.send, data, &packet_info, self.key.source, source)
    }

    /// CU9: cgroup_packet_writer.go:60-91 `WritePacketBatch` over listener.go:353-410
    /// `writeUDPBatch`: one [`CgroupListenerSend::send_batch`] per family (IPv4 first).
    pub fn write_batch(&self, packets: &[(&[u8], SocketAddr)]) -> Result<(), WriteError> {
        if packets.is_empty() {
            return Err(WriteError::Fatal(io::Error::from(io::ErrorKind::InvalidInput)));
        }
        let mut rejected_n = 0usize;
        let mut v4: Vec<(&[u8], Vec<u8>, IpAddr)> = Vec::new();
        let mut v6: Vec<(&[u8], Vec<u8>, IpAddr)> = Vec::new();
        for (data, destination) in packets {
            match self.ensure_reply_binding(*destination) {
                Ok((info, source)) => {
                    if source.is_ipv6() {
                        v6.push((data, info, source));
                    } else {
                        v4.push((data, info, source));
                    }
                }
                Err(_) => rejected_n += 1,
            }
        }
        if v4.is_empty() && v6.is_empty() {
            return Err(rejected(rejected_n));
        }
        let mut errs = Vec::new();
        for group in [v4, v6] {
            if group.is_empty() {
                continue;
            }
            // listener.go:372-397 `writeGroup`: one batch write per family
            let payloads: Vec<&[u8]> = group.iter().map(|g| g.0).collect();
            let infos: Vec<&[u8]> = group.iter().map(|g| g.1.as_slice()).collect();
            let sources: Vec<IpAddr> = group.iter().map(|g| g.2).collect();
            let (drops, fatal) = self.send.send_batch(&payloads, &infos, self.key.source, &sources);
            if drops != WriteDrops::default() {
                errs.push(WriteError::Drops(drops));
            }
            if let Some(f) = fatal {
                errs.push(f);
            }
        }
        if rejected_n > 0 {
            errs.push(rejected(rejected_n));
        }
        join(errs)
    }
}

impl<A, R, B> UdpNatWriter for CgroupPacketWriter<A, R, B>
where
    A: TcAssignment,
    R: Send + Sync,
    B: CgroupUdpOriginals + ?Sized,
{
    fn write_packet(&self, data: &[u8], destination: SocketAddr) -> Result<(), WriteError> {
        self.write(data, destination)
    }
    fn write_packets(&self, packets: &[(&[u8], SocketAddr)]) -> Result<(), WriteError> {
        self.write_batch(packets)
    }
}

/// CU10: tc_connection.go:355-379 `deleteCgroupUDPRedirectsWith`.
pub fn delete_cgroup_udp_redirects<B: CgroupUdpOriginals + ?Sized>(
    backend: Option<&B>,
    addresses: &[IpAddr],
    listener_port: u16,
    warn: &mut dyn FnMut(CgroupUdpWarning, String),
    request_expiry_sweep: &dyn Fn(),
) {
    let Some(backend) = backend else { return };
    if addresses.is_empty() {
        return;
    }
    let mut retained = false;
    for address in addresses {
        let destination = SocketAddr::new(*address, listener_port);
        let lookup = backend.lookup_original(destination);
        if matches!(&lookup, Err(e) if e.is_enoent()) {
            continue;
        }
        if let Err(e) = backend.delete_redirect(destination) {
            if !e.is_enoent() {
                warn(CgroupUdpWarning::Cleanup, format!("delete cgroup eBPF UDP redirect: {e}"));
                if lookup.is_ok() && !backend.is_closed() {
                    retained = true;
                }
                continue;
            }
        }
        retained = true;
    }
    if retained {
        request_expiry_sweep();
    }
}

#[cfg(test)]
#[path = "cgroup_packet_tests.rs"]
mod tests;

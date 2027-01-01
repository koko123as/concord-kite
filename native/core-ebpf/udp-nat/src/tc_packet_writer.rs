//! B1d: a TC UDP session's reply path, sing-box e04d310 `protocol/ebpf/tc_connection.go::
//! tcPacketWriter` (:221-327). A reply from `destination` (the address the client sent to, or a
//! reply alias) goes out of the shared reply socket bound to that address inside the TC network
//! namespace (`udpReplySockets.get`, [`UdpReplySocketPool`]) to the session's client
//! (`key.Source`). The binding of the address is made first (`ensureReplyBinding`): an address
//! the client never sent to becomes a reply alias, which borrows a return route from a
//! same-family original (`retainTCReplyReturn`).
//!
//! The socket itself (`newTCUDPReplySocket`, :373-447: transparent bind in the namespace, the
//! fragment and buffer options, the self-bypass registration) is the caller's factory; the TC
//! backend is read per write through `backend` (`w.inbound.tcBackend()`).
//!
//! Behaviour list (tc_connection.go unless named; one test each in `tc_packet_writer_tests.rs`):
//! | id | behaviour | upstream |
//! |----|-----------|----------|
//! | W1 | a reply whose binding cannot be made is a rejected drop (`udpReplyRejected`), nothing sent | :228-235; udp_nat.go:687-707 |
//! | W2 | a full reply socket pool: the capacity warning (rate-limited) and a rejected drop; any other socket error is fatal and not warned | :236-245, 316-323 |
//! | W3 | the datagram is sent to the session's client from the socket of `destination`; the send's result: EMSGSIZE a too-large drop, ENOBUFS / ENOMEM a busy drop, anything else fatal | :246-248; common/udpio/write_error.go:25-53 |
//! | W4 | `ensureReplyBinding`: an existing binding is used; otherwise the client must have a binding of the address's family with alias budget left, the alias is installed (`setDirectReplyBinding`) and read back; each failure has its error text | :251-270 |
//! | W5 | without a caller-supplied socket factory (`newReplySocket == nil`) and no retained return route on the binding, the return route is retained from a same-family original over the current backend; no backend is "TC eBPF backend is closed" | :271-279 |
//! | W6 | an empty batch is `os.ErrInvalid`, nothing sent (a slice of pairs cannot have differing lengths) | :282-286 |
//! | W7 | a batch is grouped by `destination` in first-seen order (udp_batch_scratch.go:128-142); per group: binding failure or full pool rejects each of its packets and the next group goes on, another pool error joins the result; each group is one `ReplySend::send_batch` (`entry.writer.WritePacketBatch`, sendmmsg + UDP_SEGMENT offload in ext); a fatal send stops its group (W-1, review §158: the sendmmsg writer returns at the first fatal error); all drops (busy, too large, rejected) are one count joined after the fatal errors | :287-312; common/udpio sendmmsg writer |

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use core_ebpf_config::udp::UdpSessionKey;
use core_ebpf_config::warning_limiter::WarningLimiter;

use crate::client_state::{TcAssignment, TcBackend, UdpClientState, UdpClientTable};
use crate::reply_socket_pool::{is_reply_socket_capacity, Cleanup, UdpReplySocketPool};
use crate::service::{collect_write_drops, UdpNatWriter, WriteDrops, WriteError};

/// The reply socket's send (`WriteToUDPAddrPort`; the batch is `entry.writer.WritePacketBatch`).
pub trait ReplySend: Send + Sync {
    /// W3: tc_connection.go:246 `entry.conn.WriteToUDPAddrPort`.
    fn send_to(&self, data: &[u8], destination: SocketAddr) -> io::Result<()>;

    /// W7: tc_connection.go:310 `entry.writer.WritePacketBatch(group.buffers, group.destinations)`,
    /// every datagram to `destination`. The error is the writer's: drops (busy / too large) and
    /// at most one fatal error, after which the rest of the batch is not sent (the sendmmsg
    /// writer, common/udpio/oob_batch_linux.go:430-484). The pooled sockets of ext send the batch
    /// with sendmmsg and the UDP_SEGMENT offload (udp_reply_socket_pool.go:81, 108-116); this
    /// default sends one datagram at a time with the same result.
    fn send_batch(&self, data: &[&[u8]], destination: SocketAddr) -> Result<(), WriteError> {
        let mut drops = WriteDrops::default();
        let mut errs = Vec::new();
        for d in data {
            match datagram_write_result(self.send_to(d, destination)) {
                Ok(()) => {}
                Err(WriteError::Drops(x)) => {
                    drops.busy += x.busy;
                    drops.too_large += x.too_large;
                }
                Err(e) => {
                    errs.push(e);
                    break;
                }
            }
        }
        if drops.busy + drops.too_large > 0 {
            errs.insert(0, WriteError::Drops(drops));
        }
        join(errs)
    }
}

impl ReplySend for std::net::UdpSocket {
    fn send_to(&self, data: &[u8], destination: SocketAddr) -> io::Result<()> {
        std::net::UdpSocket::send_to(self, data, destination).map(|_| ())
    }
}

/// `newTCUDPReplySocket`: the socket bound to the reply's source address, with its cleanup.
pub type ReplySocketFactory<S> = dyn Fn(SocketAddr) -> io::Result<(S, Option<Cleanup>)> + Send + Sync;

/// W4/W5 error texts.
pub const ERR_ALIAS_FAMILY: &str = "TC eBPF UDP reply alias limit reached or address family unavailable";
pub const ERR_ALIAS_REJECTED: &str = "TC eBPF UDP session closed or reply alias was rejected";
pub const ERR_BINDING_UNAVAILABLE: &str = "TC eBPF UDP reply binding is unavailable";
pub const ERR_BACKEND_CLOSED: &str = "TC eBPF backend is closed";
/// W2 warning text.
pub const WARN_REPLY_SOCKET_CAPACITY: &str =
    "UDP eBPF reply socket pool reached its global capacity; all sockets are currently in use";

/// Linux errnos (all architectures the module ships for; no libc dependency in this crate).
const EMSGSIZE: i32 = 90;
const ENOBUFS: i32 = 105;
const ENOMEM: i32 = 12;

/// W3: `udpio.DatagramWriteResult`.
pub fn datagram_write_result(result: io::Result<()>) -> Result<(), WriteError> {
    let Err(err) = result else { return Ok(()) };
    match err.raw_os_error() {
        Some(EMSGSIZE) => Err(WriteError::Drops(WriteDrops { too_large: 1, ..Default::default() })),
        Some(ENOBUFS) | Some(ENOMEM) => Err(WriteError::Drops(WriteDrops { busy: 1, ..Default::default() })),
        _ => Err(WriteError::Fatal(err)),
    }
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

/// `tcPacketWriter`
pub struct TcPacketWriter<A, R, B, S> {
    pub key: UdpSessionKey,
    pub client_state: Arc<UdpClientState<A, R>>,
    pub table: Arc<UdpClientTable<A, R>>,
    pub sockets: Arc<UdpReplySocketPool<S>>,
    pub factory: Arc<ReplySocketFactory<S>>,
    /// `newReplySocket != nil`: a caller-supplied factory, which skips W5.
    pub custom_factory: bool,
    /// `w.inbound.tcBackend()`
    pub backend: Arc<dyn Fn() -> Option<B> + Send + Sync>,
    /// `udpWarnings.replySocketCapacity` and the logger it writes to.
    pub capacity_warning: Arc<WarningLimiter>,
    pub warn: Arc<dyn Fn(String) + Send + Sync>,
}

impl<A, R, B, S> TcPacketWriter<A, R, B, S>
where
    A: TcAssignment,
    R: Send + Sync,
    B: TcBackend<Assignment = A, Return = R>,
    S: ReplySend + 'static,
{
    /// W4/W5: `ensureReplyBinding`.
    pub fn ensure_reply_binding(&self, destination: SocketAddr) -> Result<(), String> {
        let binding = match self.client_state.redirect_binding(&destination) {
            Some(b) => b,
            None => {
                if !self.client_state.has_address_family(destination.is_ipv4()) {
                    return Err(ERR_ALIAS_FAMILY.into());
                }
                if !self.table.set_direct_reply_binding(&self.key, &self.client_state, destination) {
                    return Err(ERR_ALIAS_REJECTED.into());
                }
                self.client_state.redirect_binding(&destination).ok_or_else(|| ERR_BINDING_UNAVAILABLE.to_string())?
            }
        };
        if !self.custom_factory && !binding.has_tc_return {
            let Some(backend) = (self.backend)() else { return Err(ERR_BACKEND_CLOSED.into()) };
            self.client_state.retain_tc_reply_return(&backend, destination).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn log_reply_socket_error(&self, err: &io::Error) {
        if is_reply_socket_capacity(err) {
            self.capacity_warning.warn(WARN_REPLY_SOCKET_CAPACITY, |l| (self.warn)(l));
        }
    }

    /// W1-W3: `WritePacket`.
    pub fn write(&self, data: &[u8], destination: SocketAddr) -> Result<(), WriteError> {
        if self.ensure_reply_binding(destination).is_err() {
            return Err(rejected(1));
        }
        let factory = self.factory.clone();
        let lease = match self.sockets.get(destination, |a| factory(a)) {
            Ok(l) => l,
            Err(err) => {
                self.log_reply_socket_error(&err);
                if is_reply_socket_capacity(&err) {
                    return Err(rejected(1));
                }
                return Err(WriteError::Fatal(err));
            }
        };
        let Some(socket) = lease.value().socket() else {
            return Err(WriteError::Fatal(io::Error::new(
                io::ErrorKind::NotConnected,
                "use of closed network connection",
            )));
        };
        datagram_write_result(socket.send_to(data, self.key.source))
    }

    /// W6/W7: `WritePacketBatch`.
    pub fn write_batch(&self, packets: &[(&[u8], SocketAddr)]) -> Result<(), WriteError> {
        if packets.is_empty() {
            return Err(WriteError::Fatal(io::Error::from(io::ErrorKind::InvalidInput)));
        }
        let mut groups: Vec<(SocketAddr, Vec<&[u8]>)> = Vec::new();
        for (data, destination) in packets {
            match groups.iter_mut().find(|(d, _)| d == destination) {
                Some((_, g)) => g.push(data),
                None => groups.push((*destination, vec![data])),
            }
        }
        // W-1 (review §158): the drops of every group add up to one count; a fatal send stops its
        // group (the sendmmsg writer returns at the first fatal error) and is joined with them
        let mut fatal = Vec::new();
        let mut drops = WriteDrops::default();
        for (source, group) in groups {
            if self.ensure_reply_binding(source).is_err() {
                drops.rejected += group.len();
                continue;
            }
            let factory = self.factory.clone();
            let lease = match self.sockets.get(source, |a| factory(a)) {
                Ok(l) => l,
                Err(err) => {
                    self.log_reply_socket_error(&err);
                    if is_reply_socket_capacity(&err) {
                        drops.rejected += group.len();
                    } else {
                        fatal.push(WriteError::Fatal(err));
                    }
                    continue;
                }
            };
            let Some(socket) = lease.value().socket() else {
                fatal.push(WriteError::Fatal(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "use of closed network connection",
                )));
                continue;
            };
            // tc_connection.go:310: one batch write per group
            if let Some(err) = collect_write_drops(socket.send_batch(&group, self.key.source).err(), &mut drops) {
                fatal.push(WriteError::Fatal(err));
            }
        }
        if drops.busy + drops.too_large + drops.rejected > 0 {
            fatal.push(WriteError::Drops(drops));
        }
        join(fatal)
    }
}

impl<A, R, B, S> UdpNatWriter for TcPacketWriter<A, R, B, S>
where
    A: TcAssignment,
    R: Send + Sync,
    B: TcBackend<Assignment = A, Return = R>,
    S: ReplySend + 'static,
{
    fn write_packet(&self, data: &[u8], destination: SocketAddr) -> Result<(), WriteError> {
        self.write(data, destination)
    }
    fn write_packets(&self, packets: &[(&[u8], SocketAddr)]) -> Result<(), WriteError> {
        self.write_batch(packets)
    }
}

#[cfg(test)]
#[path = "tc_packet_writer_tests.rs"]
mod tests;

//! The original destination of a TC-steered flow, in the shape concord's flow handler takes.
//!
//! concord @7305c41 `crates/common/src/flow.rs`: `FlowHandler::handle_tcp(&self, meta: FlowMeta,
//! stream: BoxStream)` and `handle_udp(&self, flow: UdpFlow<'_>, payload: UdpPayload<'_>,
//! reply: &Arc<dyn UdpReply>)`; `meta.rs`: `FlowMeta { network, inbound, src, dst: Address, dscp }`
//! and `UdpFlow { inbound, src, conn, dst, dscp }`. This crate does not depend on the core
//! (concord-common is only built inside it), so it hands ext a plain record and ext's `tc_conn`
//! (b.4) fills the core types:
//!
//! ```text
//! // ext/src/tc_conn.rs (TODO(b.4), needs ext's listener deps)
//! let t: TcFlowTarget = backend.lookup_assignment(..)?;
//! let meta = FlowMeta { network: Network::Tcp, inbound: deps.inbound.clone(),
//!                       src: t.src, dst: Address::from(t.dst), dscp: t.dscp };
//! deps.handler.handle_tcp(meta, Box::new(stream));
//! // UDP: UdpFlow { inbound: &deps.inbound, src: t.src, conn: 0, dst: Address::from(t.dst),
//! //                dscp: t.dscp } -> handle_udp / UdpAssoc via B1d's NAT service
//! ```
//!
//! `conn` is 0: the TC path keys UDP flows by source, as tproxy does (meta.rs: "0 where the
//! source alone keys the flow").

use std::net::SocketAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcNetwork {
    Tcp,
    Udp,
}

/// tc_connection.go: what `lookupAssignment` / the UDP OOB original destination resolve to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcFlowTarget {
    pub network: TcNetwork,
    /// The client's address as the accepted socket sees it.
    pub src: SocketAddr,
    /// The destination before any fake-ip reversal (`FlowMeta::dst`).
    pub dst: SocketAddr,
    /// DSCP of the packet that opened the flow (`FlowMeta::dscp`); 0 when unknown.
    pub dscp: u8,
}

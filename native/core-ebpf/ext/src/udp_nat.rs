//! The UDP NAT service (`core_ebpf_udp_nat`, sing-box `protocol/ebpf/udp_nat.go`) on the core's
//! UDP types: a session's replies go out through the core's [`UdpReply`] of the flow that created
//! it, and its end is reported to that reply (`session_ended`). The listener creates the service
//! when its UDP data plane starts (B1d); this module only adapts the types.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use concord_common::addr::Address;
use concord_common::flow::UdpReply;
use core_ebpf_udp_nat::service::{CloseCause, OnClose, UdpNatWriter, WriteDrops, WriteError};

/// `EMSGSIZE` on Linux (all architectures the module ships for).
const EMSGSIZE: i32 = 90;

/// A session's reply path over the core's [`UdpReply`]. A reply the writer cannot take now
/// (`Pending`, `WouldBlock`) is a congestion drop and an oversized one a too-large drop, as
/// sing-box's OOB sender reports them (`udpio.DatagramWriteDrops`); any other error is fatal.
pub struct CoreReplyWriter {
    reply: Arc<dyn UdpReply>,
}

impl CoreReplyWriter {
    pub fn for_reply(reply: &Arc<dyn UdpReply>) -> Arc<dyn UdpNatWriter> {
        Arc::new(CoreReplyWriter { reply: reply.open_session().unwrap_or_else(|| reply.clone()) })
    }
}

fn classify(err: io::Error) -> WriteError {
    if err.kind() == io::ErrorKind::WouldBlock {
        WriteError::Drops(WriteDrops { busy: 1, ..Default::default() })
    } else if err.raw_os_error() == Some(EMSGSIZE) {
        WriteError::Drops(WriteDrops { too_large: 1, ..Default::default() })
    } else {
        WriteError::Fatal(err)
    }
}

impl UdpNatWriter for CoreReplyWriter {
    fn write_packet(&self, data: &[u8], destination: SocketAddr) -> Result<(), WriteError> {
        let mut cx = Context::from_waker(Waker::noop());
        match self.reply.poll_write_back(&mut cx, data, &Address::from(destination)) {
            Poll::Ready(Ok(())) => Ok(()),
            Poll::Ready(Err(e)) => Err(classify(e)),
            Poll::Pending => Err(WriteError::Drops(WriteDrops { busy: 1, ..Default::default() })),
        }
    }
}

/// The session's close callback: retires the inbound's client state (`retire`, sing-box
/// `prepare`'s `onClose`), then tells the core reply the session ended.
pub fn on_close(reply: &Arc<dyn UdpReply>, retire: impl FnOnce(CloseCause) + Send + 'static) -> OnClose {
    let reply = reply.clone();
    Box::new(move |cause| {
        retire(cause);
        reply.session_ended();
    })
}

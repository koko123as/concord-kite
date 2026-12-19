//! `handshake-only`: Cloudflare picks the exit by where the QUIC handshake came from, so the
//! handshake and CONNECT-IP go through the `dialer-proxy` and the connection then migrates to
//! a direct socket. The carrier forwards UDP for that (VLESS with XUDP, say); UDP 443 is often
//! blocked, so the endpoint's 8443 (4443 in the UK) is the usual port.

use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use concord_common::{SockOpts, SocketFactory};
use concord_quic::ObfsSpec;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::sync::Notify;

use super::h3::Client;
use crate::quic::{HANDSHAKE_IDLE, bind_udp_socket};
use crate::util::lock;

pub(super) struct Handoff {
    /// The `dialer-proxy` socket the handshake ran on, kept until the direct path answers.
    pub(super) carrier: Arc<dyn AsyncUdpSocket>,
    pub(super) sockets: Arc<dyn SocketFactory>,
    pub(super) opts: SockOpts,
    pub(super) delay: Duration,
}

/// Starts the hand-off the client was built with, once; a later CONNECT-IP on it does nothing.
pub(super) fn start(client: &Arc<Client>) {
    let Some(handoff) = lock(&client.handoff).take() else {
        return;
    };
    let conn = client.quic.conn.clone();
    let weak = Arc::downgrade(client);
    let tasks = client.tasks.clone();
    client.tasks.spawn(async move {
        tokio::select! {
            _ = conn.closed() => return,
            () = tokio::time::sleep(handoff.delay) => {}
        }
        let remote = conn.remote_address();
        let direct = match handoff.bind_direct(remote) {
            Ok(raw) => concord_quic::wrap_socket(raw, &ObfsSpec::None, None, &tasks),
            Err(err) => {
                tracing::warn!(
                    "MASQUE handshake-only: no direct socket ({err}); staying on dialer-proxy"
                );
                return;
            }
        };
        let rebind = |socket| match weak.upgrade() {
            Some(client) => client.quic.rebind_abstract(socket),
            None => Err(io::ErrorKind::NotConnected.into()),
        };
        tokio::select! {
            _ = conn.closed() => {}
            moved = migrate(rebind, handoff.carrier, direct, HANDSHAKE_IDLE) => match moved {
                Ok(true) => tracing::debug!("MASQUE handshake-only: moved to the direct path"),
                Ok(false) => tracing::warn!(
                    "MASQUE handshake-only: the direct path did not answer; staying on dialer-proxy"
                ),
                Err(err) => tracing::debug!("MASQUE handshake-only: hand-off stopped ({err})"),
            },
        }
    });
}

impl Handoff {
    fn bind_direct(&self, remote: SocketAddr) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        bind_udp_socket(&self.sockets, remote.ip(), &self.opts)
    }
}

/// Moves the connection onto `direct`, and back onto `carrier` when nothing arrives on
/// `direct` within `verify`. quinn pings the peer from the new socket at once; `start` gives
/// the answer as long as a QUIC handshake has to hear from the peer. `true` when it stayed on `direct`; `carrier` is released then.
async fn migrate(
    rebind: impl Fn(Arc<dyn AsyncUdpSocket>) -> io::Result<()>,
    carrier: Arc<dyn AsyncUdpSocket>,
    direct: Arc<dyn AsyncUdpSocket>,
    verify: Duration,
) -> io::Result<bool> {
    let heard = Arc::new(Heard::default());
    rebind(Arc::new(Watched {
        inner: direct,
        heard: heard.clone(),
    }))?;
    if tokio::time::timeout(verify, heard.notify.notified())
        .await
        .is_ok()
    {
        return Ok(true);
    }
    rebind(carrier)?;
    Ok(false)
}

#[derive(Debug, Default)]
struct Heard {
    seen: AtomicBool,
    notify: Notify,
}

/// A socket that tells [`Heard`] when its first datagram arrives.
#[derive(Debug)]
struct Watched {
    inner: Arc<dyn AsyncUdpSocket>,
    heard: Arc<Heard>,
}

impl AsyncUdpSocket for Watched {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let polled = self.inner.poll_recv(cx, bufs, meta);
        if matches!(polled, Poll::Ready(Ok(n)) if n > 0)
            && !self.heard.seen.swap(true, Ordering::Relaxed)
        {
            self.heard.notify.notify_one();
        }
        polled
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    reason = "the tests talk to a loopback endpoint directly"
)]
mod tests {
    use quinn::crypto::rustls::QuicClientConfig;
    use quinn::{Endpoint, EndpointConfig, Runtime, TokioRuntime};

    use concord_quic::QuicConn;
    use concord_tls::{TlsOptions, TrustStore};

    use super::*;
    use crate::testing::{quic_server, test_tasks};

    fn loopback() -> (Arc<dyn AsyncUdpSocket>, u16) {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        (TokioRuntime.wrap_udp_socket(socket).unwrap(), port)
    }

    /// Takes datagrams and sends none, as a path that is blocked on the way out.
    #[derive(Debug)]
    struct Blackhole(Arc<dyn AsyncUdpSocket>);

    impl AsyncUdpSocket for Blackhole {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            self.0.clone().create_io_poller()
        }
        fn try_send(&self, _: &Transmit<'_>) -> io::Result<()> {
            Ok(())
        }
        fn poll_recv(
            &self,
            cx: &mut Context<'_>,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            self.0.poll_recv(cx, bufs, meta)
        }
        fn local_addr(&self) -> io::Result<SocketAddr> {
            self.0.local_addr()
        }
    }

    /// A client connection on `carrier` to an echo server, and the server's side of it.
    async fn connected(carrier: Arc<dyn AsyncUdpSocket>) -> (QuicConn, quinn::Connection) {
        let (server, port) = quic_server(b"h3", |socket| socket);
        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            carrier,
            Arc::new(TokioRuntime),
        )
        .unwrap();
        let options = TlsOptions {
            server_name: Some("localhost".to_string()),
            alpn: vec!["h3".to_string()],
            skip_cert_verify: true,
            ..TlsOptions::default()
        };
        let tls =
            concord_tls::quic_client_config(&options, TrustStore::new(b"", Vec::new()), &["h3"])
                .unwrap();
        let config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
        let connecting = endpoint
            .connect_with(config, ([127, 0, 0, 1], port).into(), "localhost")
            .unwrap();
        let (client, accepted) = tokio::join!(connecting, async {
            server.accept().await.unwrap().await.unwrap()
        });
        let peer = accepted.clone();
        tokio::spawn(async move {
            let _server = server;
            while let Ok((mut send, mut recv)) = accepted.accept_bi().await {
                let data = recv.read_to_end(64).await.unwrap();
                send.write_all(&data).await.unwrap();
                send.finish().unwrap();
            }
        });
        (QuicConn::new(client.unwrap(), endpoint, test_tasks()), peer)
    }

    async fn echo(conn: &quinn::Connection) -> Vec<u8> {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(b"ping").await.unwrap();
        send.finish().unwrap();
        tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(64))
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn the_connection_moves_to_a_direct_path_that_answers_and_releases_the_carrier() {
        let (carrier, _) = loopback();
        let witness = Arc::downgrade(&carrier);
        let (quic, peer) = connected(carrier.clone()).await;
        let (direct, direct_port) = loopback();
        let moved = migrate(
            |socket| quic.rebind_abstract(socket),
            carrier,
            direct,
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        assert!(moved);
        assert_eq!(echo(&quic.conn).await, b"ping");
        assert_eq!(peer.remote_address().port(), direct_port);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            witness.strong_count(),
            0,
            "the carrier socket is still held"
        );
    }

    #[tokio::test]
    async fn a_direct_path_that_stays_silent_falls_back_to_the_carrier() {
        let (carrier, _) = loopback();
        let carrier_port = carrier.local_addr().unwrap().port();
        let (quic, peer) = connected(carrier.clone()).await;
        let (direct, _) = loopback();
        let moved = migrate(
            |socket| quic.rebind_abstract(socket),
            carrier,
            Arc::new(Blackhole(direct)),
            Duration::from_millis(300),
        )
        .await
        .unwrap();
        assert!(!moved);
        assert_eq!(echo(&quic.conn).await, b"ping");
        assert_eq!(peer.remote_address().port(), carrier_port);
    }
}

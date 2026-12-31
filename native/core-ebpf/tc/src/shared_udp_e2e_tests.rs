//! B6 SE: the shared packet-rewrite UDP path on the runner's kernel (privileged-tc job): the
//! shared listener set started as the shared rewrite starts it (IP_TRANSPARENT, the packet-info
//! options, the unspecified address), a datagram to a token address read by the listener's loop
//! with that token in its packet info, the session bound by
//! `core_ebpf_udp_nat::shared_packet::shared_packet_binding` over a scripted backend, and the
//! replies sent by `SharedPacketWriter` through `crate::udp_send::send_msg` from the token the
//! packet info names. The TC programs (the token ↔ original rewrite) are not attached here: the
//! client reads the reply from the token, which the egress program would rewrite back.
//!
//! Upstream: sing-box reF1nd @8fcc403 (= e04d310 for these files)
//! `protocol/ebpf/shared_rewrite.go:151-164` (the listeners' start), `inbound_connection.go:207-247`
//! (`socketControl`), `shared_rewrite_connection.go::{handlePacket (74-116),
//! preparePacketConnection (139-151), WritePacket (178-189), reserveReplyBinding (234-266)}`,
//! `listener.go::writeUDP (339-351)`, `common/listener/listener_udp.go::loopUDPIn (140-167)`.
//!
//! Behaviour list (one privileged test runs SE1–SE5 in order):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | SE1 | the shared set's UDP listener starts on 0.0.0.0 at the selected port with IP_TRANSPARENT, IP_PKTINFO and IP_RECVORIGDSTADDR set | shared_rewrite.go:151-164; inbound_connection.go:207-247 |
//! | SE2 | a datagram the client sends to a token address (127.0.0.3 here) reaches the listener's read loop with the client as source and the token as the packet-info address | listener_udp.go:140-161; shared_rewrite_connection.go:79-85 |
//! | SE3 | the first datagram on the token looks the flow up (UDP, client → token:selected port) and binds the session (client, shared-rewrite scope, the flow's interface) to the original; the next one is bound from the table without a lookup | shared_rewrite_connection.go:86-109 |
//! | SE4 | the session's reply to the original goes out from the token (IP_PKTINFO) to the client | :178-189; listener.go:339-351 |
//! | SE5 | a reply from another destination reserves a reply token from the session's flow (127.0.0.4 here) and goes out from it; the session's close releases both flows | :234-266, :148-150 |

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use core_ebpf_config::udp::UdpSessionScope;
use core_ebpf_udp_nat::shared_packet::{
    close_shared_session, shared_packet_binding, LookedUpFlow, SharedListenerSend, SharedPacketWriter,
    SharedUdpBackend, SharedUdpBackendSource,
};
use core_ebpf_udp_nat::shared_udp_state::SharedUdpClientTable;

use crate::tc_conn::packet_destinations_from_oob;
use crate::tc_listeners::{host_listen_address, InternalListenerSet, ListenerNetwork, ListenerPlan, ProdListener};
use crate::tc_udp_loop::spawn_udp_read_loop;

const ORIGINAL: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 53);
const OTHER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8)), 53);
const TOKEN: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3));
const REPLY_TOKEN: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 4));

/// The backend calls the path makes, scripted: flow 1 for the lookup, flow 2 for the reply token.
#[derive(Default)]
struct Backend {
    lookups: Mutex<Vec<(SocketAddr, SocketAddr)>>,
    reserved: Mutex<Vec<(Option<u32>, SocketAddr)>>,
    released: Mutex<Vec<u32>>,
}

impl SharedUdpBackend<u32> for Backend {
    fn lookup_flow(&self, client: SocketAddr, token: SocketAddr) -> Result<LookedUpFlow<u32>, String> {
        self.lookups.lock().unwrap().push((client, token));
        Ok(LookedUpFlow { destination: ORIGINAL, source_mac: Vec::new(), flow: 1, interface_index: 7 })
    }
    fn release_flow(&self, flow: &u32) -> Result<(), String> {
        self.released.lock().unwrap().push(*flow);
        Ok(())
    }
    fn reserve_udp_reply_flow(
        &self,
        base: Option<&u32>,
        destination: SocketAddr,
        _source_mac: &[u8],
    ) -> Result<(IpAddr, u32), String> {
        self.reserved.lock().unwrap().push((base.copied(), destination));
        Ok((REPLY_TOKEN, 2))
    }
}

type Listeners = Arc<Mutex<InternalListenerSet<ProdListener>>>;

/// The shared set as the writers' send (as ext `shared_udp::ListenerSend`, SU-E6).
struct ListenerSend(Listeners);

impl SharedListenerSend for ListenerSend {
    fn send_msg(
        &self,
        payload: &[u8],
        packet_info: &[u8],
        client: SocketAddr,
        source: IpAddr,
    ) -> Option<std::io::Result<()>> {
        let set = self.0.lock().unwrap();
        let listener = if source.is_ipv6() { set.udp6.as_ref() } else { set.udp4.as_ref() }?;
        let fd = listener.socket()?.as_raw_fd();
        Some(crate::udp_send::send_msg(fd, payload, packet_info, client))
    }
}

fn int_option(fd: i32, level: i32, option: i32) -> i32 {
    let mut v: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `v` and `len` outlive the call and have the sizes given.
    let rc = unsafe { libc::getsockopt(fd, level, option, (&mut v as *mut libc::c_int).cast(), &mut len) };
    assert_eq!(rc, 0, "getsockopt({level}, {option}): {}", std::io::Error::last_os_error());
    v
}

fn local_address(fd: i32) -> SocketAddr {
    // SAFETY: a zeroed sockaddr_in filled by getsockname.
    let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    // SAFETY: `sin` and `len` outlive the call.
    let rc = unsafe { libc::getsockname(fd, (&mut sin as *mut libc::sockaddr_in).cast(), &mut len) };
    assert_eq!(rc, 0, "getsockname: {}", std::io::Error::last_os_error());
    SocketAddr::new(IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr))), u16::from_be(sin.sin_port))
}

fn read(client: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buf = [0u8; 64];
    let (n, from) = client.recv_from(&mut buf).expect("the reply");
    (buf[..n].to_vec(), from)
}

/// SE1–SE5 in order (privileged: IP_TRANSPARENT needs CAP_NET_ADMIN).
#[test]
#[ignore]
fn se_shared_udp_listener_token_and_replies_over_the_kernel() {
    if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
        eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs root)");
        return;
    }
    // SE1: shared_rewrite.go:151-164 with the plan's UDP over IPv4 only
    let listeners: Listeners = Arc::default();
    let plan = ListenerPlan { enable_tcp: false, enable_udp: true, enable_ipv4: true, enable_ipv6: false };
    let mut new = |network, ipv6, port| ProdListener::open_at(network, ipv6, port, host_listen_address(ipv6));
    listeners.lock().unwrap().start(plan, &mut new, None).unwrap();
    let (port, fd, receiver) = {
        let set = listeners.lock().unwrap();
        let udp4 = set.udp4.as_ref().expect("udp4 listener");
        assert_eq!(udp4.network, ListenerNetwork::Udp);
        (set.selected_port(), udp4.socket().unwrap().as_raw_fd(), udp4.udp_receiver().expect("receiver"))
    };
    assert_ne!(port, 0);
    assert_eq!(local_address(fd), SocketAddr::new(host_listen_address(false), port));
    assert_eq!(int_option(fd, libc::SOL_IP, libc::IP_TRANSPARENT), 1);
    assert_eq!(int_option(fd, libc::IPPROTO_IP, libc::IP_PKTINFO), 1);
    assert_eq!(int_option(fd, libc::IPPROTO_IP, libc::IP_RECVORIGDSTADDR), 1);

    // SE2: loopUDPIn hands each datagram, its control messages and source on
    let (tx, rx) = mpsc::channel::<(Vec<u8>, Vec<u8>, SocketAddr)>();
    let logs = Arc::new(Mutex::new(Vec::new()));
    let logs2 = logs.clone();
    let reader = spawn_udp_read_loop(
        receiver,
        move |line| logs2.lock().unwrap().push(line),
        move |payload, oob, source| {
            let _ = tx.send((payload.to_vec(), oob.to_vec(), source));
        },
    )
    .unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let client_addr = client.local_addr().unwrap();
    client.send_to(b"ping", SocketAddr::new(TOKEN, port)).unwrap();
    let (payload, oob, source) = rx.recv_timeout(Duration::from_secs(5)).expect("the datagram");
    assert_eq!((payload.as_slice(), source), (&b"ping"[..], client_addr));
    let token = packet_destinations_from_oob(&oob).expect("packet info").packet_address;
    assert_eq!(token, TOKEN);

    // SE3: handlePacket's binding
    let backend = Arc::new(Backend::default());
    let b = backend.clone();
    let source_fn: SharedUdpBackendSource<u32> = Arc::new(move || Some(b.clone() as Arc<dyn SharedUdpBackend<u32>>));
    let table: Arc<SharedUdpClientTable<u32>> = Arc::default();
    let warnings = Arc::new(Mutex::new(Vec::<String>::new()));
    let w = warnings.clone();
    let warn = move |line: String| w.lock().unwrap().push(line);
    let (key, destination) =
        shared_packet_binding(&*backend, &source_fn, &table, client_addr, token, port, &warn, &warn).expect("bound");
    assert_eq!(destination, ORIGINAL);
    assert_eq!((key.source, key.scope, key.interface_index), (client_addr, UdpSessionScope::SharedRewrite, 7));
    assert_eq!(*backend.lookups.lock().unwrap(), [(client_addr, SocketAddr::new(TOKEN, port))]);
    client.send_to(b"ping2", SocketAddr::new(TOKEN, port)).unwrap();
    let (_, oob, source) = rx.recv_timeout(Duration::from_secs(5)).expect("the second datagram");
    let token2 = packet_destinations_from_oob(&oob).unwrap().packet_address;
    let again = shared_packet_binding(&*backend, &source_fn, &table, source, token2, port, &warn, &warn);
    assert_eq!(again, Some((key, ORIGINAL)));
    assert_eq!(backend.lookups.lock().unwrap().len(), 1, "the second datagram is bound from the table");

    // SE4: preparePacketConnection's writer; the reply leaves from the token
    let state = table.claim_nat_state(&key);
    let w = warnings.clone();
    let writer = SharedPacketWriter {
        key,
        client_state: state.clone(),
        table: table.clone(),
        backend: source_fn.clone(),
        send: Arc::new(ListenerSend(listeners.clone())),
        warn_cleanup: Arc::new(move |line: String| w.lock().unwrap().push(line)),
    };
    writer.write(b"pong", ORIGINAL).expect("sent");
    assert_eq!(read(&client), (b"pong".to_vec(), SocketAddr::new(TOKEN, port)));

    // SE5: a reply from another destination reserves a reply token from the session's flow
    writer.write(b"alias", OTHER).expect("sent");
    assert_eq!(read(&client), (b"alias".to_vec(), SocketAddr::new(REPLY_TOKEN, port)));
    assert_eq!(*backend.reserved.lock().unwrap(), [(Some(1), OTHER)]);
    writer.write(b"alias2", OTHER).expect("sent");
    assert_eq!(read(&client), (b"alias2".to_vec(), SocketAddr::new(REPLY_TOKEN, port)));
    assert_eq!(backend.reserved.lock().unwrap().len(), 1, "the alias is kept");
    close_shared_session(&table, &key, &state, &source_fn, &warn);
    let mut released = backend.released.lock().unwrap().clone();
    released.sort_unstable();
    assert_eq!(released, [1, 2]);
    assert_eq!(table.count(), 0);
    assert!(warnings.lock().unwrap().is_empty(), "{:?}", warnings.lock().unwrap());

    listeners.lock().unwrap().close().unwrap();
    reader.join().unwrap();
    assert!(logs.lock().unwrap().is_empty(), "{:?}", logs.lock().unwrap());
}

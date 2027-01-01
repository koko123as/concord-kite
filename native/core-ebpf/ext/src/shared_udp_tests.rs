//! SU-E1–SU-E7 of [`super`] (sing-box reF1nd @e04d310 `protocol/ebpf/shared_rewrite_connection.go`,
//! `shared_rewrite.go`, `listener.go`, `diagnostics_snapshot.go`).

use core_ebpf_tc::shared_backend_ops::SharedFlowBackend;
use core_ebpf_tc::shared_network::OriginalKey;
use core_ebpf_tc::TcError;
use core_ebpf_udp_nat::shared_udp_state::SharedOriginal;

use super::*;

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn flow(ifindex: u32) -> FlowHandle {
    FlowHandle {
        original_key: OriginalKey { ifindex, family: 2, protocol: 17, client_port: 5353, ..Default::default() },
        token_addr: [0; 16],
        listener_port: 40000,
        generation: 3,
    }
}

/// A backend answering lookups with `answer`, recording lookups, releases and reservations.
#[derive(Default)]
struct Backend {
    answer: Mutex<Option<Result<(SocketAddr, Vec<u8>, FlowHandle), TcError>>>,
    lookups: Mutex<Vec<(u8, SocketAddr, SocketAddr)>>,
    released: Mutex<Vec<FlowHandle>>,
    reserved: Mutex<Vec<(Option<FlowHandle>, SocketAddr, Vec<u8>)>>,
}

impl SharedFlowBackend for Backend {
    fn lookup_flow(
        &self,
        protocol: u8,
        client: SocketAddr,
        token: SocketAddr,
    ) -> Result<(SocketAddr, Vec<u8>, FlowHandle), TcError> {
        self.lookups.lock().unwrap().push((protocol, client, token));
        self.answer.lock().unwrap().clone().unwrap_or_else(|| Err(TcError::kernel("no flow")))
    }
    fn release_flow(&self, flow: &FlowHandle) {
        self.released.lock().unwrap().push(*flow);
    }
    fn reserve_udp_reply_flow(
        &self,
        base: Option<&FlowHandle>,
        destination: SocketAddr,
        source_mac: &[u8],
    ) -> Result<(IpAddr, FlowHandle), TcError> {
        self.reserved.lock().unwrap().push((base.copied(), destination, source_mac.to_vec()));
        Ok(("198.19.0.9".parse().unwrap(), flow(8)))
    }
}

/// SU-E1 — shared_rewrite_connection.go:91, :167, :247; shared_network_abi.go:129-134
#[test]
fn sue1_backend_calls_as_udp() {
    let b = Arc::new(Backend::default());
    *b.answer.lock().unwrap() = Some(Ok((addr("1.1.1.1:53"), vec![2, 0, 0, 0, 0, 1], flow(7))));
    let source: FlowBackendSource = {
        let b = b.clone();
        Arc::new(move || Some(b.clone() as Arc<dyn SharedFlowBackend>))
    };
    let udp = udp_backend_source(source)().expect("backend");
    let found = udp.lookup_flow(addr("10.0.0.2:5353"), addr("198.18.0.1:40000")).expect("found");
    assert_eq!((found.destination, found.interface_index, found.flow), (addr("1.1.1.1:53"), 7, flow(7)));
    assert_eq!(found.source_mac, vec![2, 0, 0, 0, 0, 1]);
    assert_eq!(*b.lookups.lock().unwrap(), vec![(17, addr("10.0.0.2:5353"), addr("198.18.0.1:40000"))]);
    *b.answer.lock().unwrap() = Some(Err(TcError::kernel("lookup shared-network original destination: gone")));
    assert_eq!(
        udp.lookup_flow(addr("10.0.0.2:5353"), addr("198.18.0.1:40000")).err(),
        Some("lookup shared-network original destination: gone".to_string())
    );
    udp.release_flow(&flow(7)).expect("never fails");
    assert_eq!(*b.released.lock().unwrap(), vec![flow(7)]);
    let (token, reply) = udp.reserve_udp_reply_flow(Some(&flow(7)), addr("8.8.8.8:53"), &[1]).expect("reserved");
    assert_eq!((token, reply), ("198.19.0.9".parse().unwrap(), flow(8)));
    assert_eq!(*b.reserved.lock().unwrap(), vec![(Some(flow(7)), addr("8.8.8.8:53"), vec![1])]);
    // no backend
    let none: FlowBackendSource = Arc::new(|| None);
    assert!(udp_backend_source(none)().is_none());
}

/// One `IP_PKTINFO` control message whose `ipi_addr` is `token` (as `recvmsg` gives it).
fn pktinfo(token: [u8; 4]) -> Vec<u8> {
    let word = std::mem::size_of::<usize>();
    let align = |n: usize| n.div_ceil(word) * word;
    let header = align(word + 8);
    let len = header + 12;
    let mut out = vec![0u8; align(len)];
    out[..word].copy_from_slice(&len.to_ne_bytes());
    out[word..word + 4].copy_from_slice(&libc::IPPROTO_IP.to_ne_bytes());
    out[word + 4..word + 8].copy_from_slice(&libc::IP_PKTINFO.to_ne_bytes());
    out[header + 8..header + 12].copy_from_slice(&token);
    out
}

struct NoHandler;

impl FlowHandler for NoHandler {
    fn handle_tcp(&self, _: concord_common::meta::FlowMeta, _: concord_common::BoxStream) {}
    fn handle_udp(&self, _: UdpFlow<'_>, _: UdpPayload<'_>, _: &Arc<dyn UdpReply>) {}
}

fn deps(rt: &tokio::runtime::Runtime, b: &Arc<Backend>, with_backend: bool) -> Arc<SharedUdpDeps> {
    let source: FlowBackendSource = if with_backend {
        let b = b.clone();
        Arc::new(move || Some(b.clone() as Arc<dyn SharedFlowBackend>))
    } else {
        Arc::new(|| None)
    };
    Arc::new(SharedUdpDeps {
        handler: Arc::new(NoHandler),
        inbound: crate::tc_conn::TcConnDeps::inbound_info("kite-ebpf"),
        backend: udp_backend_source(source),
        listeners: SharedListeners::default(),
        table: Arc::default(),
        packet_info_warning: WarningLimiter::default(),
        original_destination_warning: WarningLimiter::default(),
        cleanup_warning: Arc::default(),
        runtime: rt.handle().clone(),
    })
}

/// SU-E2 — shared_rewrite_connection.go:74-83, :114: no backend drops quietly (no lookup); an
/// unreadable control message drops; a bound datagram gives the session key and the original
/// destination (the lookup at the selected port of the token)
#[test]
fn sue2_datagram_binding() {
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let b = Arc::new(Backend::default());
    *b.answer.lock().unwrap() = Some(Ok((addr("1.1.1.1:53"), Vec::new(), flow(7))));
    let quiet = deps(&rt, &b, false);
    assert!(quiet.bind_packet(&pktinfo([198, 18, 0, 1]), addr("10.0.0.2:5353")).is_none());
    assert!(b.lookups.lock().unwrap().is_empty());
    let d = deps(&rt, &b, true);
    assert!(d.bind_packet(&[1, 2, 3], addr("10.0.0.2:5353")).is_none());
    assert!(b.lookups.lock().unwrap().is_empty());
    let (key, destination) = d.bind_packet(&pktinfo([198, 18, 0, 1]), addr("10.0.0.2:5353")).expect("bound");
    assert_eq!(destination, addr("1.1.1.1:53"));
    assert_eq!(key.interface_index, 7);
    assert_eq!(key.scope, core_ebpf_config::udp::UdpSessionScope::SharedRewrite);
    // the listeners never started: selected port 0
    assert_eq!(*b.lookups.lock().unwrap(), vec![(17, addr("10.0.0.2:5353"), addr("198.18.0.1:0"))]);
    assert!(d.table.load(&key).is_some());
}

/// SU-E3 — shared_rewrite.go:64-66; shared_rewrite_connection.go:139-151: a session claims its own
/// generation; its close deletes it and releases its flows
#[test]
fn sue3_prepare_and_close() {
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let b = Arc::new(Backend::default());
    let d = deps(&rt, &b, true);
    let key = UdpSessionKey {
        source: addr("10.0.0.2:5353"),
        scope: core_ebpf_config::udp::UdpSessionScope::SharedRewrite,
        socket_cookie: 0,
        interface_index: 7,
    };
    d.table.set_shared_binding(
        &key,
        SharedOriginal { destination: Some(addr("1.1.1.1:53")), ..Default::default() },
        "198.18.0.1".parse().unwrap(),
        Some(flow(7)),
    );
    let prepared = d.prepare(&key).expect("prepared");
    let state = d.table.load(&key).expect("session");
    assert!(state.is_nat_owned());
    (prepared.on_close.expect("close handler"))(None);
    assert_eq!(d.table.count(), 0);
    assert_eq!(*b.released.lock().unwrap(), vec![flow(7)]);
    // the service builds and closes
    let nat = d.nat(std::time::Duration::from_secs(60));
    assert!(!nat.is_closed());
    nat.close();
    assert!(nat.is_closed());
}

/// SU-E6 — listener.go:339-351: no started listener of the token's family is `None` (the
/// `sendmsg` half of this test moved with the function: core_ebpf_tc::udp_send
/// `us1_sue6_send_without_control`)
#[test]
fn sue6_send() {
    let send = ListenerSend(SharedListeners::default());
    assert!(send.send_msg(b"x", &[], addr("127.0.0.1:9"), "198.18.0.1".parse().unwrap()).is_none());
    assert!(send.send_msg(b"x", &[], addr("[::1]:9"), "fd00::1".parse().unwrap()).is_none());
}

/// SU-E7 — diagnostics_snapshot.go:329-333; diagnostics_model.go:68-92
#[test]
fn sue7_stats_add_the_shared_path() {
    let stats = SharedUdpStats::default();
    let (mut count, mut nat) = (2i64, EbpfUdpNatDiagnostics::default());
    stats.add_to(&mut count, &mut nat);
    assert_eq!((count, nat.clone()), (2, EbpfUdpNatDiagnostics::default()));
    let service: Arc<SharedUdpNat> = Arc::new(UdpNatService::new_idle(
        |_s: NewSession<()>| {},
        |_: &UdpSessionKey, _, _, _: &()| None,
        std::time::Duration::from_secs(60),
    ));
    let table: Arc<SharedTable> = Arc::default();
    let key = UdpSessionKey {
        source: addr("10.0.0.2:5353"),
        scope: core_ebpf_config::udp::UdpSessionScope::SharedRewrite,
        socket_cookie: 0,
        interface_index: 7,
    };
    let _state = table.load_or_create(&key);
    stats.set(&service, &table);
    stats.add_to(&mut count, &mut nat);
    assert_eq!(count, 3);
    assert_eq!(nat, service.diagnostics());
    assert!(nat.queue_byte_capacity > 0);
    // the NAT gone: the table still counts, the NAT adds nothing
    drop(service);
    let (mut count, mut nat) = (0i64, EbpfUdpNatDiagnostics::default());
    stats.add_to(&mut count, &mut nat);
    assert_eq!((count, nat), (1, EbpfUdpNatDiagnostics::default()));
}

/// The core's side, recorded: each `handle_udp` (inbound name, source, connection id, socket
/// destination, payload) and the reply handle it was given.
#[derive(Default)]
struct Recording {
    udp: Mutex<Vec<(String, SocketAddr, u64, Option<SocketAddr>, Vec<u8>)>>,
    replies: Mutex<Vec<Arc<dyn UdpReply>>>,
}

impl FlowHandler for Recording {
    fn handle_tcp(&self, _: concord_common::meta::FlowMeta, _: concord_common::BoxStream) {}
    fn handle_udp(&self, flow: UdpFlow<'_>, payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
        let dst = match flow.dst {
            Address::Socket(a) => Some(a),
            _ => None,
        };
        self.udp.lock().unwrap().push((
            flow.inbound.name.to_string(),
            flow.src,
            flow.conn,
            dst,
            payload.as_slice().to_vec(),
        ));
        self.replies.lock().unwrap().push(reply.clone());
    }
}

fn recording_deps(rt: &tokio::runtime::Runtime, b: &Arc<Backend>, h: &Arc<Recording>) -> Arc<SharedUdpDeps> {
    let b = b.clone();
    let source: FlowBackendSource = Arc::new(move || Some(b.clone() as Arc<dyn SharedFlowBackend>));
    Arc::new(SharedUdpDeps {
        handler: h.clone(),
        inbound: crate::tc_conn::TcConnDeps::inbound_info("kite-ebpf"),
        backend: udp_backend_source(source),
        listeners: SharedListeners::default(),
        table: Arc::default(),
        packet_info_warning: WarningLimiter::default(),
        original_destination_warning: WarningLimiter::default(),
        cleanup_warning: Arc::default(),
        runtime: rt.handle().clone(),
    })
}

/// SU-E2/SU-E4 — shared_rewrite_connection.go:70-72 `NewPacket`, :114 (`udpNat.NewPacket`),
/// :130-137 `NewPacketConnectionEx` (`router.RoutePacketConnectionEx`); udp_nat.go:258: each
/// datagram `SharedUdpDeps::new_packet` binds goes through the NAT to `new_session`, whose
/// `SharedForward` hands it to the core with the inbound's name, the client as source and the
/// original destination; one NAT session is one core flow (the same connection id), and the
/// second datagram is bound from the table (one lookup).
#[test]
fn sue4_new_packet_reaches_the_core_through_new_session() {
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let b = Arc::new(Backend::default());
    *b.answer.lock().unwrap() = Some(Ok((addr("1.1.1.1:53"), Vec::new(), flow(7))));
    let h = Arc::new(Recording::default());
    let d = recording_deps(&rt, &b, &h);
    let nat = d.nat(std::time::Duration::from_secs(60));
    let client = addr("10.0.0.2:5353");
    d.new_packet(&nat, b"q1", &pktinfo([198, 18, 0, 1]), client);
    d.new_packet(&nat, b"q2", &pktinfo([198, 18, 0, 1]), client);
    // an unreadable control message never reaches the core (SU-E2)
    d.new_packet(&nat, b"q3", &[1, 2, 3], client);
    let got = h.udp.lock().unwrap().clone();
    assert_eq!(got.len(), 2, "{got:?}");
    for (i, payload) in [b"q1", b"q2"].iter().enumerate() {
        assert_eq!(got[i].0, "kite-ebpf");
        assert_eq!(got[i].1, client);
        assert_eq!(got[i].3, Some(addr("1.1.1.1:53")));
        assert_eq!(got[i].4, payload.to_vec());
    }
    assert_eq!(got[0].2, got[1].2, "one NAT session is one core flow");
    assert_eq!(b.lookups.lock().unwrap().len(), 1);
    assert_eq!(d.table.count(), 1);
    nat.close();
}

/// SU-E4 — shared_rewrite_connection.go:178-189 (`WritePacket` through the session's writer),
/// :234-266 (`reserveReplyBinding`), :148-150 (the close handler); udp_nat.go:258: the core's
/// reply goes through `SharedReply::poll_write_back` to the session's writer (the original from
/// its binding; another source reserves a reply token from the session's flow); with no started
/// listener the send fails as `writeUDP` does; `session_ended` closes the session, which deletes
/// its generation and releases both flows.
#[test]
fn sue4_shared_reply_writes_through_the_session_and_ends_it() {
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let b = Arc::new(Backend::default());
    *b.answer.lock().unwrap() = Some(Ok((addr("1.1.1.1:53"), Vec::new(), flow(7))));
    let h = Arc::new(Recording::default());
    let d = recording_deps(&rt, &b, &h);
    let nat = d.nat(std::time::Duration::from_secs(60));
    d.new_packet(&nat, b"q", &pktinfo([198, 18, 0, 1]), addr("10.0.0.2:5353"));
    let reply = h.replies.lock().unwrap().first().cloned().expect("the session's reply");
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let sent = reply.poll_write_back(&mut cx, b"a", &Address::Socket(addr("1.1.1.1:53")));
    let Poll::Ready(Err(e)) = sent else { panic!("{sent:?}") };
    assert_eq!(e.to_string(), "eBPF UDP redirect listener is unavailable for 198.18.0.1");
    assert!(b.reserved.lock().unwrap().is_empty(), "the original's binding is used");
    let sent = reply.poll_write_back(&mut cx, b"b", &Address::Socket(addr("8.8.8.8:53")));
    let Poll::Ready(Err(e)) = sent else { panic!("{sent:?}") };
    assert_eq!(e.to_string(), "eBPF UDP redirect listener is unavailable for 198.19.0.9");
    assert_eq!(*b.reserved.lock().unwrap(), vec![(Some(flow(7)), addr("8.8.8.8:53"), Vec::new())]);
    reply.session_ended();
    assert_eq!(d.table.count(), 0);
    let mut released = b.released.lock().unwrap().clone();
    released.sort_by_key(|f| f.original_key.ifindex);
    assert_eq!(released, vec![flow(7), flow(8)]);
    nat.close();
}

/// SU-E4 — shared_rewrite_connection.go @8fcc403:178-189 (`WritePacket`: `destination.AddrPort()`
/// at :182 is invalid for an FQDN, so `ensureReplyBinding` fails and the write is rejected): a reply
/// from a domain is `InvalidInput` before the writer; nothing is reserved or sent, and the session
/// stays open (its flow is released only when the session ends).
#[test]
fn sue4_shared_reply_from_a_domain_is_invalid_input() {
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let b = Arc::new(Backend::default());
    *b.answer.lock().unwrap() = Some(Ok((addr("1.1.1.1:53"), Vec::new(), flow(7))));
    let h = Arc::new(Recording::default());
    let d = recording_deps(&rt, &b, &h);
    let nat = d.nat(std::time::Duration::from_secs(60));
    d.new_packet(&nat, b"q", &pktinfo([198, 18, 0, 1]), addr("10.0.0.2:5353"));
    let reply = h.replies.lock().unwrap().first().cloned().expect("the session's reply");
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let domain = Address::new("dns.example", 53);
    assert!(matches!(domain, Address::Domain(..)), "{domain:?}");
    let sent = reply.poll_write_back(&mut cx, b"a", &domain);
    let Poll::Ready(Err(e)) = sent else { panic!("{sent:?}") };
    assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(e.to_string(), "shared eBPF UDP reply from a domain");
    assert!(b.reserved.lock().unwrap().is_empty(), "no reply token for a domain");
    assert!(b.released.lock().unwrap().is_empty(), "the session is not closed");
    assert_eq!(d.table.count(), 1);
    reply.session_ended();
    assert_eq!(d.table.count(), 0);
    nat.close();
}

/// SU-E5 — shared_rewrite.go @e04d310:151-160 (@8fcc403:178-191), listener.go (loopUDPIn): only
/// started UDP listeners get a read loop; a set with none starts nothing and is not an error
/// (the started path binds with IP_TRANSPARENT: core-ebpf-tc `shared_udp_e2e_tests` SE1-SE2).
#[test]
fn sue5_no_started_udp_listener_starts_no_loop() {
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let b = Arc::new(Backend::default());
    let h = Arc::new(Recording::default());
    let deps = recording_deps(&rt, &b, &h);
    let nat = deps.nat(std::time::Duration::from_secs(60));
    let start = SharedUdpStart { deps, nat: nat.clone() };
    assert_eq!(start_shared_udp_loops(&start), Ok(()));
    nat.close();
}

/// SU-E8 — sing-box 8fcc403 shared_rewrite_connection.go:118-128 (`NewOOBPacketBatch`), :110-112
/// (`udpNat.NewPacketBuffer`, takeOwnership): a batch's bound datagrams reach the core through one
/// NAT session, the unreadable one is dropped; a batch of mismatched lengths is dropped whole.
#[test]
fn sue8_oob_batch_takes_ownership_per_datagram() {
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let b = Arc::new(Backend::default());
    *b.answer.lock().unwrap() = Some(Ok((addr("1.1.1.1:53"), Vec::new(), flow(7))));
    let h = Arc::new(Recording::default());
    let d = recording_deps(&rt, &b, &h);
    let nat = d.nat(std::time::Duration::from_secs(60));
    let client = addr("10.0.0.2:5353");
    let token = pktinfo([198, 18, 0, 1]);
    let batch = OobPacketBatch {
        buffers: vec![b"q1".to_vec(), b"bad".to_vec(), b"q2".to_vec()],
        oobs: vec![token.clone(), vec![1, 2, 3], token.clone()],
        sources: vec![client; 3],
    };
    d.new_oob_packet_batch(&nat, batch);
    let mismatched = OobPacketBatch { buffers: vec![b"q3".to_vec()], oobs: vec![token], sources: vec![] };
    d.new_oob_packet_batch(&nat, mismatched);
    let got = h.udp.lock().unwrap().clone();
    assert_eq!(got.len(), 2, "{got:?}");
    assert_eq!((got[0].4.as_slice(), got[1].4.as_slice()), (&b"q1"[..], &b"q2"[..]));
    assert_eq!((got[0].1, got[0].3), (client, Some(addr("1.1.1.1:53"))));
    assert_eq!(got[0].2, got[1].2, "one NAT session is one core flow");
    assert_eq!(b.lookups.lock().unwrap().len(), 1);
    assert_eq!(d.table.count(), 1);
    nat.close();
}

/// A started UDP listener for SU-E9: a loopback socket, with or without its batch writer.
struct BatchListener {
    fd: Option<std::sync::Arc<std::os::fd::OwnedFd>>,
    writer: Option<OobPacketBatchWriter>,
}

impl BatchListener {
    fn open(with_writer: bool) -> (Self, SocketAddr) {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let local = socket.local_addr().unwrap();
        let fd = std::sync::Arc::new(std::os::fd::OwnedFd::from(socket));
        let writer = with_writer.then(|| OobPacketBatchWriter::new(fd.clone(), false, false));
        (BatchListener { fd: Some(fd), writer }, local)
    }
}

impl UdpBatchListener for BatchListener {
    fn batch_writer(&self) -> Option<&OobPacketBatchWriter> {
        self.writer.as_ref()
    }
    fn socket_fd(&self) -> Option<i32> {
        self.fd.as_ref().map(|f| f.as_raw_fd())
    }
}

fn client_receiver() -> (std::net::UdpSocket, SocketAddr) {
    let r = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    r.set_read_timeout(Some(std::time::Duration::from_secs(1))).unwrap();
    let a = r.local_addr().unwrap();
    (r, a)
}

/// SU-E9 — listener.go:372-397, :386-388 (batch writer) and :389-396 (per packet): the group
/// reaches the client from the listener's socket in order, equal segments then a short tail
/// (the shape the UDP_SEGMENT offload merges), with either branch.
#[test]
fn su_e9_listener_set_send_batch_both_branches() {
    let (receiver, client) = client_receiver();
    for with_writer in [true, false] {
        let (listener, from) = BatchListener::open(with_writer);
        let mut set: InternalListenerSet<BatchListener> = InternalListenerSet::default();
        set.udp4 = Some(listener);
        let (a, b, tail) = (vec![1u8; 100], vec![2u8; 100], vec![3u8; 30]);
        let payloads: [&[u8]; 3] = [&a, &b, &tail];
        let infos: [&[u8]; 3] = [&[]; 3];
        let sources = [addr("127.0.0.1:0").ip(); 3];
        let (drops, fatal) = listener_set_send_batch(&set, &payloads, &infos, client, &sources);
        assert_eq!(drops, WriteDrops::default());
        assert!(fatal.is_none(), "{fatal:?}");
        let mut buf = [0u8; 256];
        for want in payloads {
            let (n, src) = receiver.recv_from(&mut buf).unwrap();
            assert_eq!((&buf[..n], src), (want, from), "with_writer={with_writer}");
        }
    }
}

/// SU-E9 — listener.go:382-384: no open listener of the group's family fails the group; an
/// empty group sends nothing.
#[test]
fn su_e9_listener_set_send_batch_family_unavailable() {
    let (_receiver, client) = client_receiver();
    let (listener, _) = BatchListener::open(true);
    let mut set: InternalListenerSet<BatchListener> = InternalListenerSet::default();
    set.udp4 = Some(listener);
    let v6 = [addr("[fd00::1]:0").ip()];
    let (d, f) = listener_set_send_batch(&set, &[b"x"], &[&[]], client, &v6);
    assert_eq!(d, WriteDrops::default());
    assert!(matches!(f, Some(WriteError::Fatal(e)) if e.to_string() == ERR_BATCH_FAMILY_UNAVAILABLE));
    // a closed listener (no socket) is unavailable too
    set.udp4.as_mut().unwrap().fd = None;
    let v4 = [addr("127.0.0.1:0").ip()];
    let (_, f) = listener_set_send_batch(&set, &[b"x"], &[&[]], client, &v4);
    assert!(matches!(f, Some(WriteError::Fatal(e)) if e.to_string() == ERR_BATCH_FAMILY_UNAVAILABLE));
    let (d, f) = listener_set_send_batch(&set, &[], &[], client, &[]);
    assert!(d == WriteDrops::default() && f.is_none());
}

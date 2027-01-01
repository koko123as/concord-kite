//! B6 M4 (E2E): shared packet-rewrite UDP end to end on the runner's kernel (privileged-tc job):
//! a veth pair between a router network namespace and a client one; the production shared
//! runtime (`new_prod_shared_runtime`, the backend prepared by `prepare_prod_shared_backend` from
//! [`privileged_shared_network_object`]) attaches the shared ingress / egress classifiers to the
//! router end; a client datagram to an original destination is rewritten by ingress to a token
//! on the shared UDP listener, bound through the real backend's `LookupFlow`, and the reply the
//! listener sends from the token is rewritten by egress so the client receives it from the
//! original destination. Run twice: with transmit checksum offload disabled on both veth ends
//! (the receiving kernels verify the rewritten checksums in software) and enabled
//! (CHECKSUM_PARTIAL packets).
//!
//! Upstream: sing-ebpf @c897f17 `runtime/shared_rewrite_traffic_netns_test.go` (the test this
//! follows), `native/shared_network.bpf.c::{ingress_ipv4 (150-247), egress_ipv4 (249-301)}`
//! (ported in `ebpf-progs/src/bin/shared_network.rs::{ingress_ipv4, egress_ipv4}`),
//! `internal/core/shared_network_flow.go::{LookupFlow (17-57), ReserveUDPReplyFlow (59-183),
//! TokenReservationFailures (521-527), RewriteFailures (529-533)}`,
//! `runtime/shared_rewrite_dataplane.go::{reconcile (225-416), Close (562-609),
//! attachSharedRewriteInterfaceWithOptions (627-729), ensureSharedRewriteLocalnet (808-824)}`;
//! sing-box reF1nd @8fcc403 `protocol/ebpf/shared_rewrite_connection.go::{handlePacket (74-116),
//! WritePacket (178-189), reserveReplyBinding (234-266)}`.
//!
//! Behaviour list (the UDP test runs E2E1–E2E8 in order, once per checksum mode; the TCP test runs
//! E2E1, T1–T6, then E2E2–E2E8 on one plane with both listeners, as the Go test exchanges TCP then
//! UDP):
//!
//! | # | behaviour | upstream |
//! |---|---|---|
//! | E2E1 | the production runtime's reconcile of the router veth end prepares the backend, claims route_localnet ("1"), attaches the shared ingress and egress classifiers (clsact, direct-action) and enables the plane; its flow backend is the listeners' | shared_rewrite_dataplane.go:225-416, 627-729, 808-824; shared_rewrite_traffic_netns_test.go:48-98 |
//! | E2E2 | a datagram the client sends to the original 203.0.113.20:4433 reaches the shared UDP listener's read loop from the client, to a token in 127.128.0.0/9 (packet info) received on the router end | shared_network.bpf.c:150-247; shared_rewrite_traffic_netns_test.go:215-247 |
//! | E2E3 | the first datagram's binding looks the UDP flow up in the real backend and gets the original destination and the router end's index; the next ones are bound from the table to the same session | shared_network_flow.go:17-57; shared_rewrite_connection.go:74-116; (TCP counterpart) shared_rewrite_traffic_netns_test.go:164-171 |
//! | E2E4 | the session's reply to the original leaves the listener from the token and egress rewrites it: the client receives the payload from 203.0.113.20:4433 (8 datagrams of 64–764 bytes) | shared_network.bpf.c:249-301; shared_rewrite_connection.go:178-189; shared_rewrite_traffic_netns_test.go:244-266 |
//! | E2E5 | a datagram sent without a UDP checksum (SO_NO_CHECK) is rewritten and delivered intact, its own session bound by a new lookup, and its reply received from the original | shared_rewrite_traffic_netns_test.go:268-297 ("no checksum") |
//! | E2E6 | a reply from another destination (203.0.113.21:5353) reserves a reply token from the session's flow; egress rewrites it so the client receives it from that destination | shared_network_flow.go:59-183; shared_rewrite_connection.go:234-266 (no upstream traffic test) |
//! | E2E7 | after the exchange the backend's rewrite failures and token reservation failures are 0; the sessions close with no cleanup warning | shared_network_flow.go:521-533; shared_rewrite_traffic_netns_test.go:100-113 |
//! | E2E8 | the runtime's close detaches the classifiers and restores route_localnet ("0") | shared_rewrite_dataplane.go:562-609, 774-798 |
//! | T1 | with TCP enabled the client connects to the original 203.0.113.20:443 and sees that peer: the SYN is rewritten by ingress to a token, the SYN-ACK back by egress | shared_network.bpf.c:150-247 (ingress_ipv4, initial_tcp_syn at :201), :249-301; shared_network_flow.h:175-199; shared_network_rewrite.h:35-75 (TCP checksum offset :49); shared_rewrite_traffic_netns_test.go:144-158 |
//! | T2 | the shared TCP listener's accept loop accepts it from the client's address and port, its local address a token in 127.128.0.0/9 on the listener port | shared_rewrite_traffic_netns_test.go:159-167; sing-box 8fcc403 shared_rewrite_connection.go:23-45 |
//! | T3 | the real backend's TCP `LookupFlow(client, token)` gives the original 203.0.113.20:443 and the router end's index | shared_network_flow.go:17-57; shared_rewrite_traffic_netns_test.go:168-174; shared_rewrite_connection.go:30-38 |
//! | T4 | a 1 MiB payload written by the client is echoed back byte for byte through both rewrites (segmentation as well as small segments) | shared_rewrite_traffic_netns_test.go:176-202 |
//! | T5 | the client's write shutdown ends the echo without error (FIN through ingress); the echo side's close reaches the client as end of stream (FIN through egress) | shared_rewrite_traffic_netns_test.go:203-212 |
//! | T6 | the flow is released once the connection is done; rewrite and token reservation failures stay 0 (E2E7) | shared_rewrite_connection.go:159-170 (releaseFlow); shared_rewrite_traffic_netns_test.go:100-113 |
//!
//! Divergences (推断):
//! - Go's "no checksum" case sends a raw frame from the client; here a socket with SO_NO_CHECK
//!   (the kernel sends UDP checksum 0), which exercises the same ingress branch.
//! - Not covered here: the raw frame whose headers sit in page fragments (:270-282,
//!   `sendPagedFrame`), and TCX (not done).
//! - TCP: the accepted connection is bound as ext `SharedConnDeps::route` binds it (the backend's
//!   `lookup_flow(PROTOCOL_TCP, …)`, then `release_flow` when done), called here directly because
//!   the tc crate cannot depend on ext; the payload is pseudo-random (xorshift) instead of
//!   crypto/rand.
//! - Under KITE_EBPF_PRIV=1 nothing is skipped: the object always exists (the built-in one or the
//!   loader fixture), and the job checks clsact on a veth first; any failure panics.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use core_ebpf_config::policy::CompiledPolicy;
use core_ebpf_config::Prefix;
use core_ebpf_udp_nat::shared_packet::{
    close_shared_session, shared_packet_binding, LookedUpFlow, SharedListenerSend, SharedPacketWriter,
    SharedUdpBackend, SharedUdpBackendSource,
};
use core_ebpf_udp_nat::shared_udp_state::SharedUdpClientTable;

use crate::cgroup_socket::PROTOCOL_TCP;
use crate::delivery_hook_prod::tests::isolated;
use crate::shared_backend_ops::{SharedFlowBackend, SharedFlowRuntime};
use crate::shared_backend_prod::{privileged_shared_network_object, SharedRewriteConfig};
use crate::shared_dataplane_prod::{shared_map_capacity, PrepareBackendFn};
use crate::shared_flow::PROTOCOL_UDP;
use crate::shared_flow_sweep::STAT_REWRITE_FAILURE;
use crate::shared_network::FlowHandle;
use crate::shared_rewrite::SharedKernelRuntime;
use crate::shared_rewrite_prod::{new_prod_shared_runtime, prepare_prod_shared_backend, ProdSharedBackend};
use crate::tc_conn::packet_destinations_from_oob;
use crate::tc_listeners::{
    host_listen_address, spawn_accept_loop, AcceptedConn, InternalListenerSet, ListenerPlan, ProdListener,
};
use crate::tc_udp_loop::spawn_udp_read_loop;

const ROUTER: &str = "sbe2e0";
const CLIENT: &str = "sbe2e1";
const ROUTER_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 253, 0, 1);
const CLIENT_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 253, 0, 2);
const ORIGINAL: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20)), 4433);
/// `sharedRewriteTrafficTCPDestination` (shared_rewrite_traffic_netns_test.go:26)
const ORIGINAL_TCP: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20)), 443);
/// the Go test's TCP payload, `1<<20` (shared_rewrite_traffic_netns_test.go:177)
const TCP_PAYLOAD: usize = 1 << 20;
const OTHER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 21)), 5353);
const TIMEOUT: Duration = Duration::from_secs(5);
/// `SO_NO_CHECK` (asm-generic/socket.h; the libc crate has it only for l4re)
const SO_NO_CHECK: libc::c_int = 11;

/// 127.128.0.0/9, the token prefix of the Go test.
fn is_token(address: IpAddr) -> bool {
    matches!(address, IpAddr::V4(v) if v.octets()[0] == 127 && v.octets()[1] >= 128)
}

/// Test support: `len` bytes of xorshift64 output from `seed` (nonzero), in place of the Go test's
/// crypto/rand payload (shared_rewrite_traffic_netns_test.go:177-181).
fn pseudo_random_payload(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn sh(args: &[&str]) -> String {
    let out = std::process::Command::new(args[0]).args(&args[1..]).output().unwrap();
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Go `setTransmitChecksumOffload` (shared_rewrite_traffic_netns_test.go:300-323): NETIF_F_HW_CSUM
/// through the legacy ethtool ioctl in the calling thread's network namespace.
fn set_transmit_checksum_offload(name: &str, enabled: bool) {
    #[repr(C)]
    struct EthtoolValue {
        cmd: u32,
        data: u32,
    }
    #[repr(C)]
    struct IfReq {
        name: [u8; 16],
        data: *mut EthtoolValue,
        pad: [u8; 16],
    }
    const SIOCETHTOOL: u32 = 0x8946;
    const ETHTOOL_STXCSUM: u32 = 0x17;
    let mut value = EthtoolValue { cmd: ETHTOOL_STXCSUM, data: enabled as u32 };
    let mut request = IfReq { name: [0; 16], data: &mut value, pad: [0; 16] };
    request.name[..name.len()].copy_from_slice(name.as_bytes());
    // SAFETY: plain socket(2), closed below.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    assert!(fd >= 0, "socket: {}", std::io::Error::last_os_error());
    // SAFETY: `request` and the `value` it points at outlive the call.
    let rc = unsafe { libc::ioctl(fd, SIOCETHTOOL as _, &mut request as *mut IfReq) };
    let error = std::io::Error::last_os_error();
    // SAFETY: `fd` is ours.
    unsafe { libc::close(fd) };
    assert_eq!(rc, 0, "ETHTOOL_STXCSUM {name} {enabled}: {error}");
}

fn if_index(name: &str) -> u32 {
    let c = std::ffi::CString::new(name).unwrap();
    // SAFETY: a NUL-terminated name.
    let index = unsafe { libc::if_nametoindex(c.as_ptr()) };
    assert_ne!(index, 0, "if_nametoindex {name}: {}", std::io::Error::last_os_error());
    index
}

/// `tc filter show dev <name> <direction>`; a missing clsact qdisc lists nothing.
fn filters(name: &str, direction: &str) -> String {
    let out = std::process::Command::new("tc").args(["filter", "show", "dev", name, direction]).output().unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn route_localnet(name: &str) -> String {
    std::fs::read_to_string(format!("/proc/sys/net/ipv4/conf/{name}/route_localnet")).unwrap().trim().to_string()
}

/// The real backend as the shared UDP path calls it (as ext `shared_udp::UdpFlows`, SU-E1).
struct Flows(Arc<dyn SharedFlowBackend>);

impl SharedUdpBackend<FlowHandle> for Flows {
    fn lookup_flow(&self, client: SocketAddr, token: SocketAddr) -> Result<LookedUpFlow<FlowHandle>, String> {
        let (destination, source_mac, flow) =
            self.0.lookup_flow(PROTOCOL_UDP, client, token).map_err(|e| e.to_string())?;
        Ok(LookedUpFlow { destination, source_mac, interface_index: flow.original_key.ifindex, flow })
    }
    fn release_flow(&self, flow: &FlowHandle) -> Result<(), String> {
        self.0.release_flow(flow);
        Ok(())
    }
    fn reserve_udp_reply_flow(
        &self,
        base: Option<&FlowHandle>,
        destination: SocketAddr,
        source_mac: &[u8],
    ) -> Result<(IpAddr, FlowHandle), String> {
        self.0.reserve_udp_reply_flow(base, destination, source_mac).map_err(|e| e.to_string())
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

/// A datagram the listener's loop read: payload, token (packet info), receiving index, source.
type Received = (Vec<u8>, IpAddr, u32, SocketAddr);

fn receive(rx: &mpsc::Receiver<(Vec<u8>, Vec<u8>, SocketAddr)>, what: &str) -> Received {
    let (payload, oob, source) = rx.recv_timeout(TIMEOUT).unwrap_or_else(|e| panic!("{what}: {e}"));
    let destinations = packet_destinations_from_oob(&oob).expect("packet info");
    (payload, destinations.packet_address, destinations.interface_index, source)
}

fn reply(client: &UdpSocket, what: &str) -> (Vec<u8>, SocketAddr) {
    let mut buf = [0u8; 2048];
    let (n, from) = client.recv_from(&mut buf).unwrap_or_else(|e| panic!("{what}: {e}"));
    (buf[..n].to_vec(), from)
}

/// The client namespace (run on a thread of its own): unshares the thread's network namespace,
/// reports its thread id, waits for the router to move the client veth end in, configures it
/// (10.253.0.2/24, default via 10.253.0.1) and hands back two UDP sockets made there (the second
/// sends without UDP checksums); then it makes a TCP connection for each request (a socket's
/// namespace is its creator's) until the request channel closes, so the namespace outlives the test.
fn client_namespace(
    offload: bool,
    tid: mpsc::Sender<libc::c_long>,
    moved: mpsc::Receiver<()>,
    sockets: mpsc::Sender<(UdpSocket, UdpSocket)>,
    connects: mpsc::Receiver<ConnectRequest>,
) {
    // SAFETY: unshare(2) of this thread's network namespace.
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0, "{}", std::io::Error::last_os_error());
    // SAFETY: gettid(2).
    tid.send(unsafe { libc::syscall(libc::SYS_gettid) }).unwrap();
    moved.recv().expect("the client end moved");
    sh(&["ip", "link", "set", "lo", "up"]);
    sh(&["ip", "link", "set", CLIENT, "up"]);
    sh(&["ip", "addr", "add", "10.253.0.2/24", "dev", CLIENT]);
    sh(&["ip", "route", "add", "default", "via", "10.253.0.1", "dev", CLIENT]);
    if !offload {
        set_transmit_checksum_offload(CLIENT, false);
    }
    let client = UdpSocket::bind("0.0.0.0:0").unwrap();
    let no_check = UdpSocket::bind("0.0.0.0:0").unwrap();
    let on: libc::c_int = 1;
    // SAFETY: an int option of the size given.
    let rc = unsafe {
        libc::setsockopt(
            no_check.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_NO_CHECK,
            (&on as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "SO_NO_CHECK: {}", std::io::Error::last_os_error());
    for socket in [&client, &no_check] {
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
    }
    sockets.send((client, no_check)).unwrap();
    while let Ok((destination, reply)) = connects.recv() {
        let _ = reply.send(TcpStream::connect_timeout(&destination, TIMEOUT));
    }
}

/// A TCP connection the client namespace makes: the destination, where to send the stream.
type ConnectRequest = (SocketAddr, mpsc::Sender<std::io::Result<TcpStream>>);

/// E2E1–E2E8 for one checksum mode; with `tcp`, T1–T6 first on the same plane.
fn shared_end_to_end(offload: bool, tcp: bool) {
    isolated(|| {
        sh(&["ip", "link", "set", "lo", "up"]);
        sh(&["ip", "link", "add", ROUTER, "type", "veth", "peer", "name", CLIENT]);
        sh(&["ip", "addr", "add", "10.253.0.1/24", "dev", ROUTER]);
        sh(&["ip", "link", "set", ROUTER, "up"]);
        if !offload {
            set_transmit_checksum_offload(ROUTER, false);
        }
        let (tid_tx, tid_rx) = mpsc::channel();
        let (moved_tx, moved_rx) = mpsc::channel();
        let (sockets_tx, sockets_rx) = mpsc::channel();
        let (connect_tx, connect_rx) = mpsc::channel::<ConnectRequest>();
        std::thread::scope(|s| {
            let client_thread = s.spawn(move || client_namespace(offload, tid_tx, moved_rx, sockets_tx, connect_rx));
            let tid = tid_rx.recv_timeout(TIMEOUT).expect("the client namespace");
            let path = format!("/proc/{}/task/{tid}/ns/net", std::process::id());
            sh(&["ip", "link", "set", CLIENT, "netns", &path]);
            moved_tx.send(()).unwrap();
            let (client, no_check) = sockets_rx.recv_timeout(Duration::from_secs(10)).expect("the client sockets");
            let connect = move |destination: SocketAddr| {
                let (tx, rx) = mpsc::channel();
                connect_tx.send((destination, tx)).unwrap();
                rx.recv_timeout(Duration::from_secs(10))
                    .expect("the client namespace")
                    .unwrap_or_else(|e| panic!("connect to {destination}: {e}"))
            };
            exchange(&client, &no_check, tcp.then_some(&connect as &dyn Fn(SocketAddr) -> TcpStream));
            drop(connect);
            client_thread.join().unwrap();
        });
    });
}

/// T1–T6 for one connection the client made to [`ORIGINAL_TCP`]; returns after the flow is
/// released.
fn exchange_tcp(
    conn: TcpStream,
    accepted: &mpsc::Receiver<AcceptedConn>,
    flows: &dyn SharedFlowBackend,
    port: u16,
    router_index: u32,
) {
    // T1: the client sees the original as its peer
    assert_eq!(conn.peer_addr().unwrap(), ORIGINAL_TCP, "client remote address");
    // T2: accepted on the shared TCP listener at a token
    let accepted = accepted.recv_timeout(TIMEOUT).expect("accept the rewritten connection");
    let token = accepted.origin_destination;
    assert!(is_token(token.ip()) && token.port() == port, "accepted local address {token}, want a token on {port}");
    assert_eq!(accepted.source, SocketAddr::new(IpAddr::V4(CLIENT_ADDRESS), conn.local_addr().unwrap().port()));
    // T3: the real backend's TCP lookup
    let (original, _source_mac, flow) =
        flows.lookup_flow(PROTOCOL_TCP, accepted.source, token).expect("look up the rewritten flow");
    assert_eq!(original, ORIGINAL_TCP, "original destination");
    assert_eq!(flow.original_key.ifindex, router_index, "flow interface");
    // T4: 1 MiB echoed through both rewrites
    let payload = pseudo_random_payload(TCP_PAYLOAD, 0x5eed_0f_c0ffee);
    let server = TcpStream::from(accepted.fd);
    for stream in [&conn, &server] {
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        stream.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    }
    std::thread::scope(|s| {
        let echo = s.spawn(move || {
            let mut read = server.try_clone()?;
            let mut write = server;
            let copied = std::io::copy(&mut read, &mut write)?;
            drop(write);
            drop(read);
            Ok::<u64, std::io::Error>(copied)
        });
        let mut writer = conn.try_clone().unwrap();
        let payload_ref = &payload;
        let write = s.spawn(move || writer.write_all(payload_ref));
        let mut reply = vec![0u8; TCP_PAYLOAD];
        (&conn).read_exact(&mut reply).expect("read the echoed stream");
        write.join().unwrap().expect("write the stream");
        assert!(reply == payload, "echoed stream differs from the payload");
        // T5: FIN each way
        conn.shutdown(Shutdown::Write).unwrap();
        assert_eq!(echo.join().unwrap().expect("echo the stream"), TCP_PAYLOAD as u64);
        let mut rest = [0u8; 16];
        assert_eq!((&conn).read(&mut rest).expect("the end of the echoed stream"), 0, "end of stream");
    });
    drop(conn);
    // T6: release when the connection is done (SharedFlowRelease in ext)
    flows.release_flow(&flow);
}

/// The router side of E2E1–E2E8 (and T1–T6 first when `connect` is given).
fn exchange(client: &UdpSocket, no_check: &UdpSocket, connect: Option<&dyn Fn(SocketAddr) -> TcpStream>) {
    let tcp = connect.is_some();
    let router_index = if_index(ROUTER);
    let client_ip = IpAddr::V4(CLIENT_ADDRESS);

    // the shared set's UDP listener, as the shared rewrite starts it (SE1)
    let listeners: Listeners = Arc::default();
    let plan = ListenerPlan { enable_tcp: tcp, enable_udp: true, enable_ipv4: true, enable_ipv6: false };
    let mut new = |network, ipv6, port| ProdListener::open_at(network, ipv6, port, host_listen_address(ipv6));
    listeners.lock().unwrap().start(plan, &mut new, None).unwrap();
    let (port, receiver) = {
        let set = listeners.lock().unwrap();
        (set.selected_port(), set.udp4.as_ref().expect("udp4 listener").udp_receiver().expect("receiver"))
    };

    // E2E1: the production runtime attaches the shared classifiers on the router end
    let config = SharedRewriteConfig {
        listener_port: port,
        enable_tcp: tcp,
        enable_udp: true,
        redirect_ipv4: Some(Prefix::parse("127.128.0.0/9").unwrap()),
        redirect_ipv6: None,
        policy: CompiledPolicy::default(),
        map_capacity: shared_map_capacity(false, false),
        udp_timeout_ns: 60_000_000_000,
        icmp_echo_reply: false,
    };
    let object = privileged_shared_network_object();
    let prepare: PrepareBackendFn<ProdSharedBackend> =
        Box::new(move || prepare_prod_shared_backend(&config, Some(object), || Ok(Vec::new())));
    let (events_tx, events) = mpsc::channel();
    let mut runtime = new_prod_shared_runtime(prepare, events_tx, 0);
    assert_eq!(route_localnet(ROUTER), "0");
    SharedKernelRuntime::reconcile(&mut runtime, &[ROUTER.to_string()], &[IpAddr::V4(ROUTER_ADDRESS)])
        .expect("attach the shared rewrite to the router end");
    assert!(SharedKernelRuntime::enabled(&runtime));
    assert_eq!(route_localnet(ROUTER), "1");
    for direction in ["ingress", "egress"] {
        let listed = filters(ROUTER, direction);
        assert!(listed.contains("direct-action"), "{direction} filters: {listed}");
    }
    let flows = SharedKernelRuntime::flow_backend(&runtime).expect("the flow backend");

    let (datagrams_tx, datagrams) = mpsc::channel::<(Vec<u8>, Vec<u8>, SocketAddr)>();
    let logs = Arc::new(Mutex::new(Vec::<String>::new()));
    let logs2 = logs.clone();
    let reader = spawn_udp_read_loop(
        receiver,
        move |line| logs2.lock().unwrap().push(line),
        move |payload, oob, source| {
            let _ = datagrams_tx.send((payload.to_vec(), oob.to_vec(), source));
        },
    )
    .unwrap();
    // T1–T6: the shared TCP listener's accept loop, one connection
    let (accepted_tx, accepted) = mpsc::channel::<AcceptedConn>();
    let acceptor = tcp.then(|| listeners.lock().unwrap().tcp4.as_ref().expect("tcp4 listener").acceptor().unwrap());
    let accept_loop = acceptor.map(|acceptor| {
        let logs = logs.clone();
        spawn_accept_loop(
            acceptor,
            move |line| logs.lock().unwrap().push(line),
            move |conn| {
                let _ = accepted_tx.send(conn);
            },
        )
        .unwrap()
    });
    if let Some(connect) = connect {
        exchange_tcp(connect(ORIGINAL_TCP), &accepted, &*flows, port, router_index);
    }

    let backend = Arc::new(Flows(flows.clone()));
    let b = backend.clone();
    let source_fn: SharedUdpBackendSource<FlowHandle> =
        Arc::new(move || Some(b.clone() as Arc<dyn SharedUdpBackend<FlowHandle>>));
    let table: Arc<SharedUdpClientTable<FlowHandle>> = Arc::default();
    let warnings = Arc::new(Mutex::new(Vec::<String>::new()));
    let w = warnings.clone();
    let warn = move |line: String| w.lock().unwrap().push(line);
    let send: Arc<dyn SharedListenerSend> = Arc::new(ListenerSend(listeners.clone()));
    let writer_for = |key, state| {
        let w = warnings.clone();
        SharedPacketWriter {
            key,
            client_state: state,
            table: table.clone(),
            backend: source_fn.clone(),
            send: send.clone(),
            warn_cleanup: Arc::new(move |line: String| w.lock().unwrap().push(line)),
        }
    };

    // E2E2–E2E4: 8 datagrams of one session, each answered from the original
    let mut session = None;
    for index in 0..8usize {
        let message = vec![b'a' + index as u8; 64 + index * 100];
        client.send_to(&message, ORIGINAL).unwrap();
        let (payload, token, received_on, source) = receive(&datagrams, &format!("datagram {index}"));
        assert_eq!(payload, message, "datagram {index} payload");
        assert!(is_token(token), "datagram {index} destination {token}, want a token in 127.128.0.0/9");
        assert_eq!(received_on, router_index, "datagram {index} interface");
        assert_eq!(source.ip(), client_ip, "datagram {index} source");
        let (key, destination) =
            shared_packet_binding(&*backend, &source_fn, &table, source, token, port, &warn, &warn).expect("bound");
        assert_eq!(destination, ORIGINAL, "datagram {index} original");
        assert_eq!((key.source, key.interface_index), (source, router_index));
        let (first, writer) = session.get_or_insert_with(|| {
            let state = table.claim_nat_state(&key);
            (key, (writer_for(key, state.clone()), state))
        });
        assert_eq!(*first, key, "datagram {index} joins the session");
        writer.0.write(&payload, ORIGINAL).expect("the reply");
        assert_eq!(reply(client, &format!("reply {index}")), (message, ORIGINAL), "reply {index}");
    }
    let (key, (writer, state)) = session.take().unwrap();

    // E2E5: a datagram without a UDP checksum, its own session
    let message = vec![b'n'; 512];
    no_check.send_to(&message, ORIGINAL).unwrap();
    let (payload, token, received_on, source) = receive(&datagrams, "the datagram without a checksum");
    assert_eq!((payload.as_slice(), received_on, source.ip()), (message.as_slice(), router_index, client_ip));
    assert!(is_token(token), "destination {token}");
    assert_ne!(source, key.source);
    let (no_check_key, destination) =
        shared_packet_binding(&*backend, &source_fn, &table, source, token, port, &warn, &warn).expect("bound");
    assert_eq!(destination, ORIGINAL);
    let no_check_state = table.claim_nat_state(&no_check_key);
    writer_for(no_check_key, no_check_state.clone()).write(&message, ORIGINAL).expect("the reply");
    assert_eq!(reply(no_check, "the reply without a checksum"), (message, ORIGINAL));
    close_shared_session(&table, &no_check_key, &no_check_state, &source_fn, &warn);

    // E2E6: a reply from another destination goes out from a reply token, seen from that destination
    writer.write(b"alias", OTHER).expect("the reply from another destination");
    assert_eq!(reply(client, "the reply from another destination"), (b"alias".to_vec(), OTHER));
    writer.write(b"alias2", OTHER).expect("the second reply from another destination");
    assert_eq!(reply(client, "the second reply from another destination"), (b"alias2".to_vec(), OTHER));

    // E2E7: no rewrite or reservation failure; the sessions close cleanly
    assert_eq!(flows.token_reservation_failures().unwrap(), 0, "token reservation failures");
    {
        let shared = runtime.backend().expect("the backend");
        let mut guard = shared.0.lock().unwrap();
        let loaded = guard.runtime().expect("the loaded runtime");
        assert_eq!(loaded.shared_stat(STAT_REWRITE_FAILURE).unwrap(), 0, "rewrite failures");
    }
    close_shared_session(&table, &key, &state, &source_fn, &warn);
    drop(writer);
    assert_eq!(table.count(), 0);
    assert!(warnings.lock().unwrap().is_empty(), "{:?}", warnings.lock().unwrap());

    // E2E8: close detaches the classifiers and restores route_localnet
    listeners.lock().unwrap().close().unwrap();
    reader.join().unwrap();
    if let Some(accept_loop) = accept_loop {
        accept_loop.join().unwrap();
    }
    assert!(accepted.try_recv().is_err(), "an unexpected TCP connection");
    assert!(logs.lock().unwrap().is_empty(), "{:?}", logs.lock().unwrap());
    drop(flows);
    SharedKernelRuntime::close(&mut runtime).expect("close the runtime");
    assert!(SharedKernelRuntime::is_closed(&runtime));
    for direction in ["ingress", "egress"] {
        let listed = filters(ROUTER, direction);
        assert!(!listed.contains("direct-action"), "{direction} filters left: {listed}");
    }
    assert_eq!(route_localnet(ROUTER), "0");
    drop(runtime);
    let _queued = events.try_iter().count();
}

/// E2E1–E2E8 with transmit checksum offload disabled on both veth ends, then enabled
/// (shared_rewrite_traffic_netns_test.go:36-46, the clsact cases).
#[test]
#[ignore]
fn e2e_shared_udp_through_the_tc_rewrite_over_the_kernel() {
    if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
        eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs root)");
        return;
    }
    shared_end_to_end(false, false);
    shared_end_to_end(true, false);
}

/// T1–T6 then E2E2–E2E8 on one plane with the TCP and UDP listeners, with transmit checksum
/// offload disabled on both veth ends, then enabled (shared_rewrite_traffic_netns_test.go:36-114,
/// the clsact cases).
#[test]
#[ignore]
fn e2e_shared_tcp_through_the_tc_rewrite_over_the_kernel() {
    if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
        eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs root)");
        return;
    }
    shared_end_to_end(false, true);
    shared_end_to_end(true, true);
}

/// Test support `pseudo_random_payload`: the length asked for, the same bytes for a seed, other
/// bytes for another seed, and not a repeated byte.
#[test]
fn pseudo_random_payload_is_deterministic_and_varied() {
    let a = pseudo_random_payload(1003, 7);
    assert_eq!(a.len(), 1003);
    assert_eq!(a, pseudo_random_payload(1003, 7));
    assert_ne!(a, pseudo_random_payload(1003, 8));
    assert!(a.iter().any(|&b| b != a[0]));
    assert!(pseudo_random_payload(0, 7).is_empty());
}

/// Test support `is_token`: only 127.128.0.0/9 (the Go test's token prefix).
#[test]
fn is_token_is_the_upper_half_of_loopback() {
    assert!(is_token(IpAddr::V4(Ipv4Addr::new(127, 128, 0, 1))));
    assert!(is_token(IpAddr::V4(Ipv4Addr::new(127, 255, 255, 254))));
    assert!(!is_token(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
    assert!(!is_token(ORIGINAL.ip()));
}

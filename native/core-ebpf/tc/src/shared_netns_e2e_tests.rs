//! B6 M4 (E2E): shared packet-rewrite UDP and TCP end to end on the runner's kernel (privileged-tc job):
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
//! Behaviour list (the UDP test runs E2E1–E2E9 in order, once per checksum mode; the TCP test runs
//! E2E1, T1–T6, then E2E2–E2E9 on one plane with both listeners, as the Go test exchanges TCP then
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
//! | E2E9 | raw frames from the client (AF_PACKET, MTU 9000 on both ends): a checksummed 6000-byte datagram whose IP and UDP headers sit in page fragments (only the link-layer header is linear) and a 512-byte one without a checksum each reach the listener from their source (10.253.0.2:40001 / :40002) to a token on the router end | shared_network.bpf.c:150-247 with the pull in :529-554 (`skb_pull_data` :553; shared_network.rs `bpf_skb_pull_data`); paged_frame_netns_test.go:15-123; shared_rewrite_traffic_netns_test.go:268-297 |
//! | T1 | with TCP enabled the client connects to the original 203.0.113.20:443 and sees that peer: the SYN is rewritten by ingress to a token, the SYN-ACK back by egress | shared_network.bpf.c:150-247 (ingress_ipv4, initial_tcp_syn at :201), :249-301; shared_network_flow.h:175-199; shared_network_rewrite.h:35-75 (TCP checksum offset :49); shared_rewrite_traffic_netns_test.go:144-158 |
//! | T2 | the shared TCP listener's accept loop accepts it from the client's address and port, its local address a token in 127.128.0.0/9 on the listener port | shared_rewrite_traffic_netns_test.go:159-167; sing-box 8fcc403 shared_rewrite_connection.go:23-45 |
//! | T3 | the real backend's TCP `LookupFlow(client, token)` gives the original 203.0.113.20:443 and the router end's index | shared_network_flow.go:17-57; shared_rewrite_traffic_netns_test.go:168-174; shared_rewrite_connection.go:30-38 |
//! | T4 | a 1 MiB payload written by the client is echoed back byte for byte through both rewrites (segmentation as well as small segments) | shared_rewrite_traffic_netns_test.go:176-202 |
//! | T5 | the client's write shutdown ends the echo without error (FIN through ingress); the echo side's close reaches the client as end of stream (FIN through egress) | shared_rewrite_traffic_netns_test.go:203-212 |
//! | T6 | the flow is released once the connection is done; rewrite and token reservation failures stay 0 (E2E7) | shared_rewrite_connection.go:159-170 (releaseFlow); shared_rewrite_traffic_netns_test.go:100-113 |
//!
//! BP1–BP3 (E1-B1, shared bypass-private-address alone: the bypass flow cache has its full capacity
//! and private destinations are cached, then hit) are listed at `exchange_bypass_private`.
//!
//! Divergences (推断):
//! - Go's "no checksum" case is a raw frame from the client (E2E9 sends it too); E2E5 adds a socket
//!   with SO_NO_CHECK (the kernel sends UDP checksum 0) whose session is bound and answered.
//! - E2E9 runs after the E2E5 reply, not at the end of the UDP exchange; the raw frames are not
//!   bound or answered (as in Go). Not covered: TCX (not done).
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

use core_ebpf_abi::shared_network::{SharedBypassFlowValue, ACTIVITY_UPDATE_INTERVAL_NS};
use core_ebpf_config::action_policy::PolicyInputs;
use core_ebpf_config::config::DNS_MODE_HIJACK;
use core_ebpf_config::policy::CompiledPolicy;
use core_ebpf_config::Prefix;
use core_ebpf_maps::{MapFd, Plain};
use core_ebpf_udp_nat::shared_packet::{
    close_shared_session, shared_packet_binding, LookedUpFlow, SharedListenerSend, SharedPacketWriter,
    SharedUdpBackend, SharedUdpBackendSource,
};
use core_ebpf_udp_nat::shared_udp_state::SharedUdpClientTable;

use crate::cgroup_socket::PROTOCOL_TCP;
use crate::delivery_hook_prod::tests::isolated;
use crate::shared_backend_ops::{OriginalKeyRaw, SharedFlowBackend, SharedFlowRuntime};
use crate::shared_backend_prod::{privileged_shared_network_object, SharedRewriteConfig};
use crate::shared_dataplane_prod::{shared_map_capacity, PrepareBackendFn, SHARED_BYPASS_CAPACITY};
use crate::shared_flow::PROTOCOL_UDP;
use crate::shared_flow_sweep::STAT_REWRITE_FAILURE;
use crate::shared_network::{FlowHandle, OriginalKey};
use crate::shared_rewrite::{SharedKernelRuntime, SharedRewriteOptions};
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

/// `pagedFramePayloadLength` (paged_frame_netns_test.go:23): at MTU 9000 (:22) an AF_PACKET send
/// of the frame keeps only the link-layer header in the skb's linear area.
const PAGED_FRAME_PAYLOAD: usize = 6000;

/// Go `internetChecksum` (tc_icmp_echo_reply_shared_netns_test.go:30-45): the one's complement sum
/// of 16-bit words, skipping the word at `checksum_offset`.
fn internet_checksum(data: &[u8], checksum_offset: usize) -> u16 {
    let mut sum: u32 = 0;
    let mut index = 0;
    while index + 1 < data.len() {
        if index != checksum_offset {
            sum += u32::from(data[index]) << 8 | u32::from(data[index + 1]);
        }
        index += 2;
    }
    if data.len() % 2 == 1 {
        sum += u32::from(data[data.len() - 1]) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Go `buildEthernetIPv4UDP` with `putEthernetIPv4Header` and `ipv4TransportChecksum`
/// (paged_frame_netns_test.go:58-95, :113-123): Ethernet + IPv4 (TTL 64, header checksum) + UDP;
/// without `checksummed` the UDP checksum is 0 (absent), with it a computed 0 is sent as 0xffff.
fn build_ethernet_ipv4_udp(
    destination_mac: [u8; 6],
    source_mac: [u8; 6],
    source: SocketAddr,
    destination: SocketAddr,
    payload: &[u8],
    checksummed: bool,
) -> Vec<u8> {
    let (IpAddr::V4(source_ip), IpAddr::V4(destination_ip)) = (source.ip(), destination.ip()) else {
        panic!("IPv4 only");
    };
    let mut frame = vec![0u8; 14 + 20 + 8 + payload.len()];
    frame[0..6].copy_from_slice(&destination_mac);
    frame[6..12].copy_from_slice(&source_mac);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let ip_length = (frame.len() - 14) as u16;
    {
        let ip = &mut frame[14..34];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&ip_length.to_be_bytes());
        ip[8] = 64;
        ip[9] = libc::IPPROTO_UDP as u8;
        ip[12..16].copy_from_slice(&source_ip.octets());
        ip[16..20].copy_from_slice(&destination_ip.octets());
        let checksum = internet_checksum(ip, 10);
        ip[10..12].copy_from_slice(&checksum.to_be_bytes());
    }
    let udp_length = (8 + payload.len()) as u16;
    {
        let udp = &mut frame[34..];
        udp[0..2].copy_from_slice(&source.port().to_be_bytes());
        udp[2..4].copy_from_slice(&destination.port().to_be_bytes());
        udp[4..6].copy_from_slice(&udp_length.to_be_bytes());
        udp[8..].copy_from_slice(payload);
    }
    if checksummed {
        let mut pseudo = Vec::with_capacity(12 + usize::from(udp_length));
        pseudo.extend_from_slice(&source_ip.octets());
        pseudo.extend_from_slice(&destination_ip.octets());
        pseudo.extend_from_slice(&[0, libc::IPPROTO_UDP as u8]);
        pseudo.extend_from_slice(&udp_length.to_be_bytes());
        pseudo.extend_from_slice(&frame[34..]);
        let mut checksum = internet_checksum(&pseudo, 12 + 6);
        if checksum == 0 {
            checksum = 0xffff;
        }
        frame[40..42].copy_from_slice(&checksum.to_be_bytes());
    }
    frame
}

/// The interface's MAC address (SIOCGIFHWADDR) in the calling thread's network namespace.
fn hardware_address(name: &str) -> std::io::Result<[u8; 6]> {
    // SAFETY: ifreq is plain data.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    if name.len() >= request.ifr_name.len() {
        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
    }
    for (slot, byte) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *slot = byte as libc::c_char;
    }
    // SAFETY: plain socket(2), closed below.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `request` outlives the call.
    let rc = unsafe { libc::ioctl(fd, libc::SIOCGIFHWADDR as _, &mut request as *mut libc::ifreq) };
    let error = std::io::Error::last_os_error();
    // SAFETY: `fd` is ours.
    unsafe { libc::close(fd) };
    if rc != 0 {
        return Err(error);
    }
    // SAFETY: SIOCGIFHWADDR fills the hardware address member.
    let data = unsafe { request.ifr_ifru.ifru_hwaddr.sa_data };
    let mut mac = [0u8; 6];
    for (slot, byte) in mac.iter_mut().zip(data.iter()) {
        *slot = *byte as u8;
    }
    Ok(mac)
}

/// The send half of Go `sendPagedFrame` (paged_frame_netns_test.go:47-54): `frame` out of the
/// interface `name` (in the calling thread's namespace) through an AF_PACKET raw socket, to
/// `destination_mac`.
fn send_raw_frame(name: &str, destination_mac: [u8; 6], frame: &[u8]) -> std::io::Result<()> {
    let c = std::ffi::CString::new(name).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: a NUL-terminated name.
    let index = unsafe { libc::if_nametoindex(c.as_ptr()) };
    if index == 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: plain socket(2), closed below.
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: sockaddr_ll is plain data.
    let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    address.sll_family = libc::AF_PACKET as u16;
    address.sll_ifindex = index as i32;
    address.sll_halen = 6;
    address.sll_addr[..6].copy_from_slice(&destination_mac);
    // SAFETY: `frame` and `address` outlive the call.
    let sent = unsafe {
        libc::sendto(
            fd,
            frame.as_ptr().cast(),
            frame.len(),
            0,
            (&address as *const libc::sockaddr_ll).cast(),
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    let error = std::io::Error::last_os_error();
    // SAFETY: `fd` is ours.
    unsafe { libc::close(fd) };
    match sent {
        n if n < 0 => Err(error),
        n if n as usize != frame.len() => Err(std::io::Error::other(format!("sent {n} of {} bytes", frame.len()))),
        _ => Ok(()),
    }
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
/// sends without UDP checksums); then it runs each job sent to it there (a socket's namespace is
/// its creator's) until the job channel closes, so the namespace outlives the test.
fn client_namespace(
    offload: bool,
    tid: mpsc::Sender<libc::c_long>,
    moved: mpsc::Receiver<()>,
    sockets: mpsc::Sender<(UdpSocket, UdpSocket)>,
    jobs: mpsc::Receiver<ClientJob>,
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
    while let Ok(job) = jobs.recv() {
        job();
    }
}

/// Work the client namespace's thread runs.
type ClientJob = Box<dyn FnOnce() + Send>;

/// The client namespace as the router side uses it: runs `job` on the client thread (so the
/// sockets it makes are in the client namespace) and returns its result.
struct ClientNamespace(mpsc::Sender<ClientJob>);

impl ClientNamespace {
    fn run<T: Send + 'static>(&self, what: &str, job: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = mpsc::channel();
        self.0
            .send(Box::new(move || {
                let _ = tx.send(job());
            }))
            .unwrap_or_else(|_| panic!("{what}: the client namespace is gone"));
        rx.recv_timeout(Duration::from_secs(10)).unwrap_or_else(|e| panic!("{what}: {e}"))
    }

    /// T1: a TCP connection from the client namespace.
    fn connect(&self, destination: SocketAddr) -> TcpStream {
        self.run("connect", move || TcpStream::connect_timeout(&destination, TIMEOUT))
            .unwrap_or_else(|e| panic!("connect to {destination}: {e}"))
    }
}

/// E2E1–E2E9 for one checksum mode; with `tcp`, T1–T6 first on the same plane.
fn shared_end_to_end(offload: bool, tcp: bool) {
    over_veth(offload, |client, no_check, namespace, client_mac| {
        exchange(client, no_check, namespace, client_mac, tcp)
    });
}

/// Test support: the router / client veth pair of the Go test (10.253.0.1 ↔ 10.253.0.2 in its own
/// network namespace, shared_rewrite_traffic_netns_test.go:48-98), then `body` on the router side
/// with the client's two sockets, its namespace and its MAC address.
fn over_veth(offload: bool, body: impl FnOnce(&UdpSocket, &UdpSocket, &ClientNamespace, [u8; 6]) + Send) {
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
        let (jobs_tx, jobs_rx) = mpsc::channel::<ClientJob>();
        // a veth end keeps its MAC address when it moves to another namespace
        let client_mac = hardware_address(CLIENT).expect("the client end's MAC address");
        std::thread::scope(|s| {
            let client_thread = s.spawn(move || client_namespace(offload, tid_tx, moved_rx, sockets_tx, jobs_rx));
            let tid = tid_rx.recv_timeout(TIMEOUT).expect("the client namespace");
            let path = format!("/proc/{}/task/{tid}/ns/net", std::process::id());
            sh(&["ip", "link", "set", CLIENT, "netns", &path]);
            moved_tx.send(()).unwrap();
            let (client, no_check) = sockets_rx.recv_timeout(Duration::from_secs(10)).expect("the client sockets");
            let namespace = ClientNamespace(jobs_tx);
            body(&client, &no_check, &namespace, client_mac);
            drop(namespace);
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

/// The router side of E2E1–E2E9 (and T1–T6 first with `tcp`).
fn exchange(client: &UdpSocket, no_check: &UdpSocket, namespace: &ClientNamespace, client_mac: [u8; 6], tcp: bool) {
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
    if tcp {
        exchange_tcp(namespace.connect(ORIGINAL_TCP), &accepted, &*flows, port, router_index);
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

    // E2E9: raw frames from the client at MTU 9000: one whose headers sit in page fragments, one
    // without a checksum; each reaches the listener from its source to a token
    sh(&["ip", "link", "set", "dev", ROUTER, "mtu", "9000"]);
    let router_mac = hardware_address(ROUTER).expect("the router end's MAC address");
    for (name, source, length, checksummed) in [
        ("headers in page fragments", "10.253.0.2:40001", PAGED_FRAME_PAYLOAD, true),
        ("no checksum", "10.253.0.2:40002", 512, false),
    ] {
        let source: SocketAddr = source.parse().unwrap();
        let message = vec![b'r'; length];
        let frame = build_ethernet_ipv4_udp(router_mac, client_mac, source, ORIGINAL, &message, checksummed);
        namespace
            .run("send a raw frame", move || {
                sh(&["ip", "link", "set", "dev", CLIENT, "mtu", "9000"]);
                send_raw_frame(CLIENT, router_mac, &frame)
            })
            .unwrap_or_else(|e| panic!("send the frame with {name}: {e}"));
        let (payload, token, received_on, from) = receive(&datagrams, &format!("the datagram with {name}"));
        assert!(payload == message, "the datagram with {name}: {} bytes, want {length}", payload.len());
        assert!(is_token(token), "the datagram with {name}: destination {token}");
        assert_eq!((received_on, from), (router_index, source), "the datagram with {name}");
    }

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

/// Private destinations outside the client's subnet (routed through the router end), each in one
/// of `EBPF_PRIVATE_DESTINATION_PREFIXES` and none in the safety bypass (BP1–BP3).
const PRIVATE_DESTINATIONS: [&str; 3] = ["192.168.77.7:5000", "10.99.0.9:5001", "172.20.0.3:5002"];
/// A value the kernel never writes in `reserved` (`cache_bypass` zeroes the whole value).
const BYPASS_SENTINEL: u32 = 0x5eed_b1a5;

/// `struct sb_shared_bypass_flow_value` as a map value (16 bytes, no padding).
#[repr(transparent)]
#[derive(Clone, Copy, Default)]
struct BypassValueRaw(SharedBypassFlowValue);
// SAFETY: a repr(C) struct of a u64 and two u32s (size 16 asserted in core-ebpf-abi).
unsafe impl Plain for BypassValueRaw {}

/// Test support: `bpf_map_info.max_entries` (offset 16) of a map descriptor
/// (BPF_OBJ_GET_INFO_BY_FD).
fn map_max_entries(fd: std::os::fd::RawFd) -> std::io::Result<u32> {
    let mut info = [0u8; 256];
    let mut attr = [0u8; 16];
    attr[..4].copy_from_slice(&(fd as u32).to_ne_bytes());
    attr[4..8].copy_from_slice(&(info.len() as u32).to_ne_bytes());
    attr[8..16].copy_from_slice(&(info.as_mut_ptr() as u64).to_ne_bytes());
    // SAFETY: attr points at `info`, which outlives the call.
    let r = unsafe { libc::syscall(libc::SYS_bpf, 15i64, attr.as_mut_ptr(), attr.len() as u32) };
    if r < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(u32::from_ne_bytes(info[16..20].try_into().unwrap()))
}

/// Test support: CLOCK_MONOTONIC in nanoseconds, the clock of `bpf_ktime_get_ns`.
fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock_gettime(2) into a local timespec.
    assert_eq!(unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) }, 0);
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// The shared ingress's bypass flow key of a UDP datagram from `client` to `original` on
/// `ifindex` (shared_network.rs `ingress_ipv4`: host-order ports, IPv4 in the first 4 bytes).
fn bypass_key(ifindex: u32, client: SocketAddr, original: SocketAddr) -> OriginalKeyRaw {
    let v4 = |a: SocketAddr| match a.ip() {
        IpAddr::V4(v) => {
            let mut b = [0u8; 16];
            b[..4].copy_from_slice(&v.octets());
            b
        }
        IpAddr::V6(_) => panic!("IPv4 only: {a}"),
    };
    OriginalKeyRaw(
        OriginalKey {
            ifindex,
            family: libc::AF_INET as u8,
            protocol: PROTOCOL_UDP,
            client_port: client.port(),
            original_port: original.port(),
            client_addr: v4(client),
            original_addr: v4(original),
        }
        .abi(),
    )
}

/// Polls `shared_bypass_flow` for `key` until [`TIMEOUT`].
fn wait_bypass_entry(map: &MapFd, key: &OriginalKeyRaw, what: &str) -> SharedBypassFlowValue {
    let deadline = std::time::Instant::now() + TIMEOUT;
    loop {
        let mut value = BypassValueRaw::default();
        match map.lookup(key, &mut value) {
            Ok(()) => return value.0,
            Err(e) if std::time::Instant::now() >= deadline => panic!("{what}: no bypass flow entry: {e:?}"),
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

/// BP1–BP3 (E1-B1): shared bypass-private-address alone through the real shared ingress.
///
/// | # | behaviour | upstream |
/// |---|---|---|
/// | BP1 | the capacity `newSharedRewrite` picks with bypass-private-address only is the full bypass capacity, and the loaded `shared_bypass_flow` has that many entries (not 1) | sing-box 8fcc403 shared_rewrite.go:52-56, :69-75; cgroup_abi.go:23 |
/// | BP2 | datagrams to three private destinations are bypassed (no token, never on the listener) and each flow is cached in `shared_bypass_flow` at once | shared_network.bpf.c ingress_ipv4 (`ipv4_policy` CACHE_BYPASS → `cache_bypass`); shared_network_flow.h::cache_bypass |
/// | BP3 | the next datagram of a cached flow hits the cache: the entry is kept (a sentinel in `reserved` survives, a miss would rewrite the value) and only its activity time is refreshed | shared_network_flow.h::load_cached_bypass, refresh_activity_timestamp |
fn exchange_bypass_private(client: &UdpSocket) {
    let router_index = if_index(ROUTER);
    let listeners: Listeners = Arc::default();
    let plan = ListenerPlan { enable_tcp: false, enable_udp: true, enable_ipv4: true, enable_ipv6: false };
    let mut new = |network, ipv6, port| ProdListener::open_at(network, ipv6, port, host_listen_address(ipv6));
    listeners.lock().unwrap().start(plan, &mut new, None).unwrap();
    let (port, receiver) = {
        let set = listeners.lock().unwrap();
        (set.selected_port(), set.udp4.as_ref().expect("udp4 listener").udp_receiver().expect("receiver"))
    };
    // the policy and capacity the shared rewrite starts with for bypass-private-address only
    let inputs = PolicyInputs {
        enable_udp: true,
        shared_bypass_private: true,
        shared_dns_mode: DNS_MODE_HIJACK.into(),
        ..Default::default()
    };
    let compiled = inputs.compile_action_policy().expect("compile the bypass-private policy");
    assert!(!compiled.compiled.shared_initial_bypass.ipv4.is_empty(), "private prefixes in the bypass policy");
    // K2-1 / K2-1a: what `SharedRewrite::new` picks for these options
    let options = SharedRewriteOptions { bypass_private: true, enable_udp: true, ..Default::default() };
    let capacity = shared_map_capacity(false, options.bypass_flow_cache_possible());
    // BP1
    assert_eq!(capacity.bypass, SHARED_BYPASS_CAPACITY, "bypass-private-address alone keeps the bypass flow cache");
    let config = SharedRewriteConfig {
        listener_port: port,
        enable_tcp: false,
        enable_udp: true,
        redirect_ipv4: Some(Prefix::parse("127.128.0.0/9").unwrap()),
        redirect_ipv6: None,
        policy: compiled.compiled.clone(),
        map_capacity: capacity,
        udp_timeout_ns: 60_000_000_000,
        icmp_echo_reply: false,
    };
    let initial = compiled.shared_initial_destinations.clone();
    let object = privileged_shared_network_object();
    let prepare: PrepareBackendFn<ProdSharedBackend> =
        Box::new(move || prepare_prod_shared_backend(&config, Some(object), || Ok(initial.clone())));
    let (events_tx, events) = mpsc::channel();
    let mut runtime = new_prod_shared_runtime(prepare, events_tx, 0);
    SharedKernelRuntime::reconcile(&mut runtime, &[ROUTER.to_string()], &[IpAddr::V4(ROUTER_ADDRESS)])
        .expect("attach the shared rewrite to the router end");
    assert!(SharedKernelRuntime::enabled(&runtime));
    let map = {
        let shared = runtime.backend().expect("the backend");
        let mut guard = shared.0.lock().unwrap();
        let loaded = guard.runtime().expect("the loaded runtime");
        loaded.map_fd("shared_bypass_flow").expect("shared_bypass_flow").expect("dup shared_bypass_flow")
    };
    assert_eq!(map_max_entries(map.raw()).expect("map info"), SHARED_BYPASS_CAPACITY, "loaded bypass flow map");

    let (datagrams_tx, datagrams) = mpsc::channel::<SocketAddr>();
    let logs = Arc::new(Mutex::new(Vec::<String>::new()));
    let logs2 = logs.clone();
    let reader = spawn_udp_read_loop(
        receiver,
        move |line| logs2.lock().unwrap().push(line),
        move |_payload, _oob, source| {
            let _ = datagrams_tx.send(source);
        },
    )
    .unwrap();

    // BP2: every private destination is bypassed and cached
    let source = SocketAddr::new(IpAddr::V4(CLIENT_ADDRESS), client.local_addr().unwrap().port());
    let keys: Vec<(SocketAddr, OriginalKeyRaw)> = PRIVATE_DESTINATIONS
        .iter()
        .map(|d| {
            let d: SocketAddr = d.parse().unwrap();
            (d, bypass_key(router_index, source, d))
        })
        .collect();
    for (destination, key) in &keys {
        client.send_to(b"private", destination).unwrap();
        wait_bypass_entry(&map, key, &format!("first datagram to {destination}"));
    }
    for (destination, key) in &keys {
        wait_bypass_entry(&map, key, &format!("{destination} after all three"));
    }

    // BP3: a cached flow's next datagram hits the entry
    let (destination, key) = &keys[0];
    let stale = monotonic_ns() - 2 * ACTIVITY_UPDATE_INTERVAL_NS;
    let marked = SharedBypassFlowValue { last_seen_ns: stale, tcp_sequence: 0, reserved: BYPASS_SENTINEL };
    map.update(key, &BypassValueRaw(marked), 0).expect("mark the cached flow");
    client.send_to(b"private again", destination).unwrap();
    let deadline = std::time::Instant::now() + TIMEOUT;
    let hit = loop {
        let value = wait_bypass_entry(&map, key, "the marked flow");
        if value.last_seen_ns != stale || std::time::Instant::now() >= deadline {
            break value;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(hit.last_seen_ns > stale, "the hit refreshes the activity time: {} <= {stale}", hit.last_seen_ns);
    assert_eq!(hit.reserved, BYPASS_SENTINEL, "a cache hit keeps the entry (a miss rewrites it)");

    // nothing was rewritten to the listener
    assert!(datagrams.recv_timeout(Duration::from_millis(300)).is_err(), "a bypassed datagram reached the listener");
    let flows = SharedKernelRuntime::flow_backend(&runtime).expect("the flow backend");
    assert_eq!(flows.token_reservation_failures().unwrap(), 0, "token reservation failures");
    drop(flows);
    listeners.lock().unwrap().close().unwrap();
    reader.join().unwrap();
    assert!(logs.lock().unwrap().is_empty(), "{:?}", logs.lock().unwrap());
    drop(map);
    SharedKernelRuntime::close(&mut runtime).expect("close the runtime");
    assert!(SharedKernelRuntime::is_closed(&runtime));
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

/// BP1–BP3 (E1-B1): with bypass-private-address alone the shared bypass flow cache has its full
/// capacity, and private destinations are cached and then hit (sing-box 8fcc403
/// shared_rewrite.go:55, :69-75; sing-ebpf c897f17 shared_network_flow.h::{load_cached_bypass,
/// cache_bypass}).
#[test]
#[ignore]
fn e2e_shared_bypass_private_caches_private_destinations_over_the_kernel() {
    if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
        eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs root)");
        return;
    }
    over_veth(false, |client, _no_check, _namespace, _client_mac| exchange_bypass_private(client));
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

/// Test support `internet_checksum`: the RFC 1071 §3 example words sum to 0xddf2, so the checksum
/// is its complement; the skipped word does not count; an odd trailing byte is the high half.
#[test]
fn internet_checksum_follows_rfc_1071() {
    let words = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
    assert_eq!(internet_checksum(&words, usize::MAX), !0xddf2);
    let mut with_field = words.to_vec();
    with_field.extend_from_slice(&[0xab, 0xcd]);
    assert_eq!(internet_checksum(&with_field, 8), !0xddf2);
    assert_eq!(internet_checksum(&[0x01], usize::MAX), !0x0100);
}

/// Test support `build_ethernet_ipv4_udp`: the layout of the Go builder, a valid IPv4 header
/// checksum, a UDP checksum that verifies over the pseudo-header, and 0 when not checksummed.
#[test]
fn build_ethernet_ipv4_udp_is_a_valid_frame() {
    let source: SocketAddr = "10.253.0.2:40001".parse().unwrap();
    let frame = build_ethernet_ipv4_udp([1; 6], [2; 6], source, ORIGINAL, b"hello", true);
    assert_eq!(frame.len(), 14 + 20 + 8 + 5);
    assert_eq!((&frame[0..6], &frame[6..12], &frame[12..14]), (&[1u8; 6][..], &[2u8; 6][..], &[8u8, 0][..]));
    let ip = &frame[14..34];
    assert_eq!((ip[0], ip[8], ip[9], u16::from_be_bytes([ip[2], ip[3]])), (0x45, 64, 17, 33));
    assert_eq!(internet_checksum(ip, usize::MAX), 0, "IPv4 header checksum");
    assert_eq!((&ip[12..16], &ip[16..20]), (&[10u8, 253, 0, 2][..], &[203u8, 0, 113, 20][..]));
    let udp = &frame[34..];
    assert_eq!(u16::from_be_bytes([udp[0], udp[1]]), 40001);
    assert_eq!(u16::from_be_bytes([udp[2], udp[3]]), 4433);
    assert_eq!(u16::from_be_bytes([udp[4], udp[5]]), 13);
    let mut pseudo = vec![10, 253, 0, 2, 203, 0, 113, 20, 0, 17, 0, 13];
    pseudo.extend_from_slice(udp);
    assert_eq!(internet_checksum(&pseudo, usize::MAX), 0, "UDP checksum");
    let unchecked = build_ethernet_ipv4_udp([1; 6], [2; 6], source, ORIGINAL, b"hello", false);
    assert_eq!(&unchecked[40..42], &[0, 0]);
    assert_eq!(&unchecked[42..], b"hello");
}

/// Test support `hardware_address`: loopback's is all zeros; an unknown name is an error.
#[test]
fn hardware_address_reads_loopback_and_rejects_unknown_names() {
    assert_eq!(hardware_address("lo").unwrap(), [0; 6]);
    assert!(hardware_address("sbe2e-nonexistent").is_err());
    assert!(hardware_address("no-such-if9").is_err());
}

/// Test support `send_raw_frame`: an unknown interface is an error before any socket is opened.
#[test]
fn send_raw_frame_rejects_unknown_interfaces() {
    assert!(send_raw_frame("no-such-if9", [0; 6], &[0; 60]).is_err());
}

/// Test support `map_max_entries`: a descriptor that is not a BPF object is an error (the
/// success path runs in BP1).
#[test]
fn map_max_entries_rejects_non_bpf_descriptors() {
    let file = std::fs::File::open("/proc/self/stat").unwrap();
    assert!(map_max_entries(file.as_raw_fd()).is_err());
    assert!(map_max_entries(-1).is_err());
}

/// Test support `monotonic_ns`: CLOCK_MONOTONIC never goes back and advances with a sleep.
#[test]
fn monotonic_ns_advances() {
    let a = monotonic_ns();
    std::thread::sleep(Duration::from_millis(5));
    let b = monotonic_ns();
    assert!(b >= a + 5_000_000, "{a} -> {b}");
}

/// Test support `bypass_key`: the key `ingress_ipv4` writes (shared_network.rs, sing-ebpf c897f17
/// shared_network.bpf.c:150-247): AF_INET, UDP, host-order ports, IPv4 in the first 4 bytes.
#[test]
fn bypass_key_is_the_ingress_original_key() {
    let client: SocketAddr = "10.253.0.2:40000".parse().unwrap();
    let original: SocketAddr = PRIVATE_DESTINATIONS[0].parse().unwrap();
    let k = bypass_key(7, client, original).0;
    assert_eq!((k.ifindex, k.family, k.protocol), (7, libc::AF_INET as u8, PROTOCOL_UDP));
    assert_eq!((k.client_port, k.original_port, k.reserved), (40000, 5000, 0));
    assert_eq!(&k.client_addr[..4], &[10, 253, 0, 2]);
    assert_eq!(&k.original_addr[..4], &[192, 168, 77, 7]);
    assert!(k.client_addr[4..].iter().chain(&k.original_addr[4..]).all(|b| *b == 0));
    for d in PRIVATE_DESTINATIONS {
        let d: SocketAddr = d.parse().unwrap();
        let IpAddr::V4(v4) = d.ip() else { panic!("{d}") };
        assert!(v4.is_private() && !core_ebpf_abi::private_address::ipv4_safety_bypass(&v4.octets()), "{d}");
    }
}

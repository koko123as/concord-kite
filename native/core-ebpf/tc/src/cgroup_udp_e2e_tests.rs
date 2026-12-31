//! A3 CE: the cgroup UDP path end to end on the runner's kernel (privileged-tc job): the
//! production backend (`prepare_cgroup_runtime` → `prod_cgroup_backend` → load / attach) on a
//! child cgroup with this test process moved into it, the forward datagram redirected by the
//! sendmsg4 program to a token address the listener sees in its packet info, the session bound by
//! `core_ebpf_udp_nat::cgroup_packet::new_cgroup_packet` over the backend's queries, the replies
//! sent by `CgroupPacketWriter` and rewritten back by the recvmsg4 program, the session's close
//! releasing its redirects (CU10), and the socket-release ring.
//!
//! Upstream: sing-ebpf c897f17 `internal/core/cgroup_integration_test.go`
//! (`TestCgroupUDPFlowCacheRevalidatesRedirect` 480-555,
//! `TestCgroupUDPReleaseNotificationDropsCountOnlyLostEvents` 560-623,
//! `startCgroupUDPIntegrationBackend` 628-661, `moveCurrentProcessToCgroup` 663-672,
//! `prepareCgroupIntegrationBackend` 740-772), `native/cgroup.bpf.c::recv_v4` (987-1011); sing-box
//! e04d310 `protocol/ebpf/inbound_connection.go::newCgroupPacket` (125-169),
//! `cgroup_packet_writer.go::{ensureReplyBinding (24-47), WritePacket (49-58)}`,
//! `tc_connection.go::deleteCgroupUDPRedirectsWith` (355-379).
//!
//! Behaviour list (the privileged test runs CE1–CE5 in order on one backend; CE0 runs anywhere):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | CE0 | the adapter keeps the ENOENT / EBADF / EINVAL / EEXIST / EOPNOTSUPP errno of a backend error and its text (as ext `cgroup_udp_packet::query_error`, G1) | inbound_connection.go:139-153 |
//! | CE1 | an unconnected socket in the cgroup sending to 198.51.100.7:9 reaches the listener at a token address of the redirect prefix (packet info), and `LookupOriginal(UDP, token:port)` names that destination and the socket's cookie | cgroup_integration_test.go:480-529 |
//! | CE2 | the redirect entry deleted (as after an LRU eviction), the next datagram claims a token whose entry again records this socket's destination; a token another flow claimed is not reused and its entry is left alone | :531-555 |
//! | CE3 | `newCgroupPacket` binds the session (client, local cgroup scope, the socket's cookie, interface 0) with the original as the NAT destination; the reply to the original goes out from the bound token and the client reads it from 198.51.100.7:9 (recvmsg4) | inbound_connection.go:125-169, cgroup_packet_writer.go:49-58, cgroup.bpf.c:987-1011 |
//! | CE4 | a reply to another destination reserves a reply token (`ReserveUDPReplyRedirect`) and the client reads it from that destination | cgroup_packet_writer.go:24-47 |
//! | CE5 | the session's close deletes its cgroup redirects (the originals move to the recovery map) and asks for one expiry sweep | tc_connection.go:355-379 |
//! | CE6 | in the `ringbuf` cleanup mode a connected socket's close is one release event with its cookie and no notification drop; an unconnected socket has none | cgroup_integration_test.go:560-623 |
//!
//! Decisions (推断): the listener socket is made before the process moves into the cgroup, so its
//! own sends are not hooked (a socket's cgroup is fixed at its creation); upstream's listener is
//! made after the move and relies on the loopback safety bypass, which also holds here. The
//! fixtures carry only the `cgroup` / `cgroup_storage` objects, so the coarse-time variants are
//! turned off as in `cgroup_prepare_prod_tests::pk_privileged_prepare_load_attach_close`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use core_ebpf_abi::abi::OriginalDst;
use core_ebpf_config::udp::{UdpSessionKey, UdpSessionScope};
use core_ebpf_config::udp_release::UdpReleaseSource;
use core_ebpf_udp_nat::cgroup_packet::{
    delete_cgroup_udp_redirects, new_cgroup_packet, CgroupListenerSend, CgroupPacketWriter, CgroupQueryError,
    CgroupUdpOriginals,
};
use core_ebpf_udp_nat::client_state::{OriginalDestination as NatOriginal, TcAssignment, UdpClientTable};

use crate::cgroup_lifecycle::CgroupBackend;
use crate::cgroup_runtime_prod::ProdCgroupRuntime;
use crate::cgroup_socket::{encode_address, make_listener_lookup_key, CgroupSocketMaps, SocketMap, PROTOCOL_UDP};
use crate::TcError;

/// CE0: the errnos the cgroup UDP rules read.
const KEPT_ERRNOS: [i32; 5] = [libc::ENOENT, libc::EBADF, libc::EINVAL, libc::EEXIST, libc::EOPNOTSUPP];

/// CE0: a backend error for the rules (ext `cgroup_udp_packet::query_error`).
fn query_error(e: TcError) -> CgroupQueryError {
    let errno = KEPT_ERRNOS.into_iter().find(|n| e.is_errno(*n));
    CgroupQueryError::new(errno, e.to_string())
}

fn nat_original(o: crate::cgroup_socket::OriginalDestination) -> NatOriginal {
    NatOriginal { destination: o.destination, socket_cookie: o.socket_cookie, connected_udp: o.connected_udp }
}

/// The production backend's UDP calls for the rules (ext `cgroup_udp_packet::ProdOriginals`).
struct Originals(Arc<CgroupBackend<ProdCgroupRuntime>>);

impl CgroupUdpOriginals for Originals {
    fn lookup_original(&self, redirect: SocketAddr) -> Result<NatOriginal, CgroupQueryError> {
        self.0.lookup_original(PROTOCOL_UDP, redirect).map(nat_original).map_err(query_error)
    }
    fn recover_udp_original(&self, redirect: SocketAddr) -> Result<NatOriginal, CgroupQueryError> {
        self.0.recover_udp_original(redirect).map(nat_original).map_err(query_error)
    }
    fn recover_connected_udp_original(&self, redirect: SocketAddr) -> Result<NatOriginal, CgroupQueryError> {
        self.0.recover_connected_udp_original(redirect).map(nat_original).map_err(query_error)
    }
    fn udp_cleanup_mode(&self) -> String {
        self.0.udp_cleanup_mode()
    }
    fn udp_storage_mode(&self) -> String {
        self.0.udp_storage_mode()
    }
    fn reserve_udp_reply_redirect(&self, destination: SocketAddr, port: u16) -> Result<IpAddr, CgroupQueryError> {
        self.0.reserve_udp_reply_redirect(destination, port).map_err(query_error)
    }
    fn delete_redirect(&self, redirect: SocketAddr) -> Result<(), CgroupQueryError> {
        self.0.delete_redirect(PROTOCOL_UDP, redirect).map_err(query_error)
    }
    fn is_closed(&self) -> bool {
        self.0.closed()
    }
}

/// CE0 — inbound_connection.go:139-153 reads ENOENT off the query error; the other kept errnos
/// survive too and an unlisted one is dropped, the text staying the error's.
#[test]
fn ce0_query_error_keeps_the_rules_errnos() {
    let e = query_error(
        TcError::kernel("lookup original destination: no such file or directory").with_errno(Some(libc::ENOENT)),
    );
    assert!(e.is_enoent());
    assert_eq!(e.to_string(), "lookup original destination: no such file or directory");
    for n in KEPT_ERRNOS {
        assert_eq!(query_error(TcError::kernel("x").with_errno(Some(n))).errno, Some(n));
    }
    let other = query_error(TcError::kernel("busy").with_errno(Some(libc::EBUSY)));
    assert_eq!((other.errno, other.message.as_str()), (None, "busy"));
}

/// No TC assignment ever: the cgroup sessions carry none.
#[derive(Clone, Debug, PartialEq)]
struct NoTc;

impl TcAssignment for NoTc {
    fn last_seen_ns(&self) -> u64 {
        0
    }
    fn set_last_seen_ns(&mut self, _: u64) {}
    fn is_shared_path(&self) -> bool {
        false
    }
    fn source_mac(&self) -> Option<[u8; 6]> {
        None
    }
    fn socket_cookie(&self) -> u64 {
        0
    }
}

fn privileged() -> bool {
    std::env::var("KITE_EBPF_PRIV").as_deref() == Ok("1")
}

const CGROUP_OBJ: &[u8] = include_bytes!("../../loader/tests/fixtures/cgroup.o");
const CGROUP_STORAGE_OBJ: &[u8] = include_bytes!("../../loader/tests/fixtures/cgroup_storage.o");

fn fixtures(name: &str) -> Option<&'static [u8]> {
    match name {
        "cgroup" => Some(CGROUP_OBJ),
        "cgroup_storage" => Some(CGROUP_STORAGE_OBJ),
        _ => None,
    }
}

/// `SO_COOKIE`
const SO_COOKIE: libc::c_int = 57;

/// `udpSocketCookie` (cgroup_integration_test.go:674-688).
fn socket_cookie(fd: RawFd) -> u64 {
    let mut cookie = 0u64;
    let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
    // SAFETY: getsockopt into a u64 with its size.
    let r = unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, SO_COOKIE, (&mut cookie as *mut u64).cast(), &mut len) };
    assert_eq!(r, 0, "SO_COOKIE: {}", io::Error::last_os_error());
    cookie
}

/// The listener's read with its `IP_PKTINFO` control message: payload, packet address, source.
fn recv_with_packet_info(fd: RawFd) -> io::Result<(Vec<u8>, IpAddr, SocketAddr)> {
    let mut buffer = [0u8; 256];
    let mut oob = [0u8; 128];
    // SAFETY: a zeroed sockaddr for recvmsg to fill.
    let mut from: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec { iov_base: buffer.as_mut_ptr().cast(), iov_len: buffer.len() };
    // SAFETY: a zeroed msghdr pointing at the buffers above.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = (&mut from as *mut libc::sockaddr_in).cast();
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = oob.as_mut_ptr().cast();
    msg.msg_controllen = oob.len() as _;
    // SAFETY: every pointer in msg is valid for the call.
    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let oob_len = msg.msg_controllen as usize;
    let destinations = crate::tc_conn::packet_destinations_from_oob(&oob[..oob_len]).map_err(io::Error::other)?;
    let source =
        SocketAddr::new(IpAddr::V4(Ipv4Addr::from(u32::from_be(from.sin_addr.s_addr))), u16::from_be(from.sin_port));
    Ok((buffer[..n as usize].to_vec(), destinations.packet_address, source))
}

/// The listener's send with the binding's packet info (ext `cgroup_udp_packet::send_msg`, G6).
struct ListenerSend {
    fd: RawFd,
}

impl CgroupListenerSend for ListenerSend {
    fn send_msg(
        &self,
        payload: &[u8],
        packet_info: &[u8],
        client: SocketAddr,
        source: IpAddr,
    ) -> Option<io::Result<()>> {
        let SocketAddr::V4(client) = client else { return None };
        if source.is_ipv6() {
            return None;
        }
        // SAFETY: a zeroed sockaddr_in filled below.
        let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sin.sin_family = libc::AF_INET as libc::sa_family_t;
        sin.sin_port = client.port().to_be();
        sin.sin_addr = libc::in_addr { s_addr: u32::from_ne_bytes(client.ip().octets()) };
        let mut iov = libc::iovec { iov_base: payload.as_ptr() as *mut libc::c_void, iov_len: payload.len() };
        let mut control = packet_info.to_vec();
        // SAFETY: a zeroed msghdr pointing at the buffers above.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = (&mut sin as *mut libc::sockaddr_in).cast();
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        if !control.is_empty() {
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = control.len() as _;
        }
        // SAFETY: every pointer in msg is valid for the call.
        let r = unsafe { libc::sendmsg(self.fd, &msg, 0) };
        Some(if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) })
    }
}

/// `moveCurrentProcessToCgroup` (cgroup_integration_test.go:663-672): the process goes back to
/// the root cgroup and the child cgroup is removed when this is dropped.
struct ProcessInCgroup {
    root: String,
    path: String,
}

impl ProcessInCgroup {
    fn enter(root: &str, path: &str) -> Self {
        std::fs::write(format!("{path}/cgroup.procs"), std::process::id().to_string()).expect("move into the cgroup");
        ProcessInCgroup { root: root.to_owned(), path: path.to_owned() }
    }
}

impl Drop for ProcessInCgroup {
    fn drop(&mut self) {
        let _ = std::fs::write(format!("{}/cgroup.procs", self.root), std::process::id().to_string());
        let _ = std::fs::remove_dir(&self.path);
    }
}

fn read_from(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buffer = [0u8; 256];
    let (n, from) = socket.recv_from(&mut buffer).expect("reply to the client");
    (buffer[..n].to_vec(), from)
}

fn token_key(token: IpAddr, port: u16) -> core_ebpf_abi::abi::ListenerKey {
    make_listener_lookup_key(PROTOCOL_UDP, SocketAddr::new(token, port))
}

/// CE1–CE6 on the runner's kernel.
#[test]
#[ignore = "privileged: KITE_EBPF_PRIV=1, root, cgroup v2, bpffs"]
fn ce_privileged_cgroup_udp_end_to_end() {
    use crate::cgroup_aya::CgroupObjects;
    use crate::cgroup_maps::CgroupMapRequest;
    use crate::cgroup_prepare::CgroupPrepared;
    use crate::cgroup_prepare_open::CgroupOpenConfig;
    use crate::cgroup_prepare_prod::{prepare_cgroup_runtime, prod_cgroup_backend, ProdCgroupPrepareKernel};
    use core_ebpf_config::policy::CompiledPolicy;
    use core_ebpf_loader::plan::CgroupMapCapacity;
    if !privileged() {
        return;
    }
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    let root = core_ebpf_config::cgroup_mount::detect_cgroup2_root(&mountinfo).expect("cgroup2");
    let path = format!("{root}/kite-cg-ce-{}", std::process::id());
    std::fs::create_dir(&path).unwrap();
    let pins = crate::pin_dir::ReplacementPinDir::create().expect("bpffs");
    // the self-bypass socket map the cgroup objects reuse (as pk_privileged_prepare_load_attach_close)
    let mut attr = [0u32; 30];
    attr[0] = 1;
    attr[1] = 8;
    attr[2] = 4;
    attr[3] = 16384;
    attr[4] = 1;
    // SAFETY: BPF_MAP_CREATE with a zero-padded attr.
    let fd = unsafe { libc::syscall(libc::SYS_bpf, 0, attr.as_mut_ptr(), std::mem::size_of_val(&attr)) };
    assert!(fd >= 0);
    // SAFETY: the new map is ours.
    let bypass = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
    // prepareCgroupIntegrationBackend: every destination intercepted (the default policy),
    // UDP only, IPv4, the 127.128.0.0/9 redirect prefix, a one-minute UDP timeout
    let policy = CompiledPolicy::default();
    let lpm = |_: &str, _: usize| Ok(());
    let objects: CgroupObjects<'_> = &fixtures;
    let mut kernel = ProdCgroupPrepareKernel::new(
        objects,
        Some(bypass.as_fd()),
        pins.path().to_owned(),
        CgroupMapRequest {
            capacity: CgroupMapCapacity::COMPACT,
            uid_entries: 0,
            local_port_entries: 0,
            force_ipv4: 0,
            force_ipv6: 0,
            self_bypass: true,
        },
        &policy,
        &lpm,
    );
    let checked = CgroupPrepared {
        path: path.clone(),
        netns_cookie: 0,
        bypass_marks: Vec::new(),
        redirect_ipv4: Some("127.128.0.0/9".parse().unwrap()),
        redirect_ipv6: None,
        udp_timeout_seconds: 60,
    };
    let config = CgroupOpenConfig { enable_udp: true, ..Default::default() };
    let (mut rt, _) = prepare_cgroup_runtime(&mut kernel, &checked, &config).expect("prepare");
    rt.load.coarse_time_supported = false;
    let backend = Arc::new(prod_cgroup_backend(rt, Box::new(|| {})));

    // the listener, made before the move (see the decision above), on the published port
    let listener = UdpSocket::bind("0.0.0.0:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let on: libc::c_int = 1;
    // SAFETY: setsockopt(IP_PKTINFO) with an int.
    let r = unsafe {
        libc::setsockopt(
            listener.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_PKTINFO,
            (&on as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(r, 0);
    listener.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

    backend.load_programs(port, objects, pins.path().to_owned(), 0, None).expect("load");
    backend.attach().expect("attach");
    let udp = crate::cgroup_udp_prod::ProdCgroupUdp::new(backend.clone());
    let in_cgroup = ProcessInCgroup::enter(&root, &path);

    // CE1: the forward datagram and its original
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let cookie = socket_cookie(sender.as_raw_fd());
    let client = sender.local_addr().unwrap();
    let destination: SocketAddr = "198.51.100.7:9".parse().unwrap();
    let prefix_owned = |a: IpAddr| matches!(a, IpAddr::V4(v) if v.octets()[0] == 127 && v.octets()[1] & 0x80 != 0);
    let send = |payload: &str| -> IpAddr {
        sender.send_to(payload.as_bytes(), destination).expect("send");
        let (data, token, source) = recv_with_packet_info(listener.as_raw_fd()).expect("redirected datagram");
        assert_eq!((data.as_slice(), source), (payload.as_bytes(), client));
        assert!(prefix_owned(token), "token {token} outside 127.128.0.0/9");
        let original = backend.lookup_original(PROTOCOL_UDP, SocketAddr::new(token, port)).expect("original");
        assert_eq!((original.destination, original.socket_cookie), (destination, cookie), "after {payload:?}");
        token
    };
    let token = send("first");

    // CE2: an evicted redirect entry, then a token another flow claimed
    backend.with_state(|s| {
        let maps = s.network.runtime.as_ref().unwrap().socket_maps().unwrap();
        maps.delete(SocketMap::UdpRedirect, &token_key(token, port)).unwrap();
    });
    let token = send("after eviction");
    let (family, addr) = encode_address("192.0.2.53".parse().unwrap());
    let claimed =
        OriginalDst { family, protocol: PROTOCOL_UDP, port: 53, addr, socket_cookie: cookie + 1, ..Default::default() };
    // BPF_EXIST
    backend.with_state(|s| {
        let maps = s.network.runtime.as_ref().unwrap().socket_maps().unwrap();
        maps.update(SocketMap::UdpRedirect, &token_key(token, port), &claimed, 2).unwrap();
    });
    let replacement = send("after reuse");
    assert_ne!(replacement, token, "the UDP flow cache kept a token another flow claimed");
    let current = backend.with_state(|s| {
        let maps = s.network.runtime.as_ref().unwrap().socket_maps().unwrap();
        maps.lookup(SocketMap::UdpRedirect, &token_key(token, port)).unwrap()
    });
    assert_eq!(current, claimed, "the other flow's redirect entry is left alone");

    // CE3: newCgroupPacket binds the session; the reply comes back from the original
    let table: Arc<UdpClientTable<NoTc, ()>> = Arc::new(UdpClientTable::default());
    let originals = Arc::new(Originals(backend.clone()));
    sender.send_to(b"session", destination).unwrap();
    let (_, packet_address, source) = recv_with_packet_info(listener.as_raw_fd()).unwrap();
    let mut warnings = Vec::new();
    let bound =
        new_cgroup_packet(&*table, Some(&*originals), prefix_owned, port, Ok(packet_address), source, &mut |w, l| {
            warnings.push((w, l))
        });
    assert!(warnings.is_empty(), "{warnings:?}");
    let (key, nat_destination) = bound.expect("bound session");
    assert_eq!(nat_destination, destination);
    assert_eq!(
        key,
        UdpSessionKey {
            source: client,
            scope: UdpSessionScope::LocalCgroup,
            socket_cookie: cookie,
            interface_index: 0
        }
    );
    let sweeps = Arc::new(AtomicUsize::new(0));
    let state = table.claim_nat_state(&key);
    let (b, s) = (originals.clone(), sweeps.clone());
    let writer = CgroupPacketWriter::<NoTc, (), Originals> {
        key,
        client_state: state.clone(),
        table: table.clone(),
        backend: Arc::new(move || Some(b.clone())),
        listener_port: Arc::new(move || port),
        send: Arc::new(ListenerSend { fd: listener.as_raw_fd() }),
        request_expiry_sweep: Arc::new(move || {
            s.fetch_add(1, Ordering::SeqCst);
        }),
    };
    assert!(writer.write(b"reply", destination).is_ok());
    assert_eq!(read_from(&sender), (b"reply".to_vec(), destination));

    // CE4: a reply from another destination reserves its own token
    let other: SocketAddr = "192.0.2.80:5353".parse().unwrap();
    let (_, reply_token) = writer.ensure_reply_binding(other).expect("reply binding");
    assert!(prefix_owned(reply_token) && reply_token != packet_address);
    assert!(writer.write(b"other", other).is_ok());
    assert_eq!(read_from(&sender), (b"other".to_vec(), other));

    // CE5: the session's close releases both redirects and asks for one sweep
    let cleanup = table.delete_with_cleanup(&key, &state);
    assert_eq!(cleanup.cgroup_redirects.len(), 2, "{:?}", cleanup.cgroup_redirects);
    let mut warnings = Vec::new();
    delete_cgroup_udp_redirects(
        Some(&*originals),
        &cleanup.cgroup_redirects,
        port,
        &mut |w, l| warnings.push((w, l)),
        &|| {
            sweeps.fetch_add(1, Ordering::SeqCst);
        },
    );
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(sweeps.load(Ordering::SeqCst), 1);
    for address in &cleanup.cgroup_redirects {
        let e = backend.lookup_original(PROTOCOL_UDP, SocketAddr::new(*address, port)).unwrap_err();
        assert!(e.is_errno(libc::ENOENT), "{address}: {e}");
    }

    // CE6: the socket-release ring
    if udp.udp_userspace_cleanup_mode() == crate::cgroup_udp_prod::CLEANUP_RINGBUF {
        let unconnected = UdpSocket::bind("127.0.0.1:0").unwrap();
        unconnected.send_to(b"unconnected", "198.51.100.8:9").unwrap();
        let (data, _, _) = recv_with_packet_info(listener.as_raw_fd()).unwrap();
        assert_eq!(data, b"unconnected");
        drop(unconnected);
        let connected = UdpSocket::bind("127.0.0.1:0").unwrap();
        connected.connect("198.51.100.8:9").unwrap();
        let connected_cookie = socket_cookie(connected.as_raw_fd());
        drop(connected);
        let udp = Arc::new(udp);
        let reader = udp.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(reader.read_udp_release());
        });
        let event = rx.recv_timeout(Duration::from_secs(5)).expect("a UDP release event").expect("read");
        assert_eq!(event.socket_cookie, connected_cookie, "the connected socket's release");
        use core_ebpf_config::udp_recovery::UdpRecoveryBackend;
        assert_eq!(udp.udp_release_notification_drops(), Ok(0));
    } else {
        eprintln!("CE6: socket-release notification unavailable on this kernel; skipped");
    }

    // close while still in the cgroup (the detach), then back to the root cgroup and rmdir
    backend.close_backend().expect("close");
    assert!(backend.closed());
    drop(in_cgroup);
    drop(bypass);
}

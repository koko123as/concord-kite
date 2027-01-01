use std::cell::RefCell;
use std::collections::VecDeque;
use std::sync::Mutex;

use super::*;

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

type Table = UdpClientTable<NoTc, ()>;

fn sa(s: &str) -> SocketAddr {
    s.parse().unwrap()
}
fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}
fn enoent() -> CgroupQueryError {
    CgroupQueryError::new(Some(ENOENT), "lookup original destination: no such file or directory")
}
fn orig(dst: &str, cookie: u64) -> OriginalDestination {
    OriginalDestination { destination: sa(dst), socket_cookie: cookie, connected_udp: false }
}

type Answer = Result<OriginalDestination, CgroupQueryError>;

/// A scripted cgroup backend: each query pops its next answer (ENOENT once empty) and is logged.
#[derive(Default)]
struct Fake {
    lookup: Mutex<VecDeque<Answer>>,
    recover: Mutex<VecDeque<Answer>>,
    connected: Mutex<VecDeque<Answer>>,
    reserve: Mutex<VecDeque<Result<IpAddr, CgroupQueryError>>>,
    delete: Mutex<VecDeque<Result<(), CgroupQueryError>>>,
    cleanup_mode: &'static str,
    storage_mode: &'static str,
    closed: bool,
    calls: Mutex<Vec<String>>,
}

impl Fake {
    fn new(cleanup_mode: &'static str, storage_mode: &'static str) -> Self {
        Fake { cleanup_mode, storage_mode, ..Default::default() }
    }
    fn log(&self, s: String) {
        self.calls.lock().unwrap().push(s);
    }
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

fn pop(q: &Mutex<VecDeque<Answer>>) -> Answer {
    q.lock().unwrap().pop_front().unwrap_or_else(|| Err(enoent()))
}

impl CgroupUdpOriginals for Fake {
    fn lookup_original(&self, redirect: SocketAddr) -> Answer {
        self.log(format!("lookup {redirect}"));
        pop(&self.lookup)
    }
    fn recover_udp_original(&self, redirect: SocketAddr) -> Answer {
        self.log(format!("recover {redirect}"));
        pop(&self.recover)
    }
    fn recover_connected_udp_original(&self, redirect: SocketAddr) -> Answer {
        self.log(format!("connected {redirect}"));
        pop(&self.connected)
    }
    fn udp_cleanup_mode(&self) -> String {
        self.cleanup_mode.into()
    }
    fn udp_storage_mode(&self) -> String {
        self.storage_mode.into()
    }
    fn reserve_udp_reply_redirect(&self, destination: SocketAddr, port: u16) -> Result<IpAddr, CgroupQueryError> {
        self.log(format!("reserve {destination} {port}"));
        self.reserve.lock().unwrap().pop_front().unwrap_or_else(|| Err(CgroupQueryError::new(None, "no token")))
    }
    fn delete_redirect(&self, redirect: SocketAddr) -> Result<(), CgroupQueryError> {
        self.log(format!("delete {redirect}"));
        self.delete.lock().unwrap().pop_front().unwrap_or(Ok(()))
    }
    fn is_closed(&self) -> bool {
        self.closed
    }
}

fn owned(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(v) => v.octets()[0] == 198 && v.octets()[1] == 18,
        IpAddr::V6(v) => v.segments()[0] == 0xfd00,
    }
}

fn run(
    table: &Table,
    backend: Option<&Fake>,
    redirect: Result<IpAddr, String>,
) -> (Option<(UdpSessionKey, SocketAddr)>, Vec<(CgroupUdpWarning, String)>) {
    let warnings = RefCell::new(Vec::new());
    let out = new_cgroup_packet(table, backend, owned, 7890, redirect, sa("10.0.0.2:5000"), &mut |w, l| {
        warnings.borrow_mut().push((w, l))
    });
    (out, warnings.into_inner())
}

/// CU1 — inbound_connection.go:126-130
#[test]
fn cu1_unreadable_redirect_address() {
    let table = Table::default();
    let fake = Fake::new("socket_release", "lru");
    let (out, w) = run(&table, Some(&fake), Err("IP packet info is missing".into()));
    assert!(out.is_none());
    assert_eq!(
        w,
        [(CgroupUdpWarning::PacketInfo, "read cgroup eBPF UDP redirect address: IP packet info is missing".into())]
    );
    assert!(fake.calls().is_empty());
}

/// CU2 — inbound_connection.go:131-135
#[test]
fn cu2_not_owned_or_no_backend() {
    let table = Table::default();
    let fake = Fake::new("socket_release", "lru");
    let (out, w) = run(&table, Some(&fake), Ok(ip("10.1.1.1")));
    assert!(out.is_none());
    assert_eq!(
        w,
        [(CgroupUdpWarning::OriginalDestination, "cgroup eBPF UDP redirect address is not owned: 10.1.1.1".into())]
    );
    let (out, w) = run(&table, None, Ok(ip("198.18.0.5")));
    assert!(out.is_none());
    assert_eq!(w[0].1, "cgroup eBPF UDP redirect address is not owned: 198.18.0.5");
    assert!(fake.calls().is_empty());
}

/// CU3, CU5 — inbound_connection.go:136-138, 154-168: the first datagram binds, the next one is
/// answered from the cache without a backend query.
#[test]
fn cu3_cu5_bind_then_cache() {
    let table = Table::default();
    let fake = Fake::new("socket_release", "lru");
    fake.lookup.lock().unwrap().push_back(Ok(orig("1.1.1.1:53", 42)));
    let (out, w) = run(&table, Some(&fake), Ok(ip("198.18.0.5")));
    let (key, dst) = out.unwrap();
    assert!(w.is_empty());
    assert_eq!(dst, sa("1.1.1.1:53"));
    assert_eq!(
        key,
        UdpSessionKey {
            source: sa("10.0.0.2:5000"),
            scope: UdpSessionScope::LocalCgroup,
            socket_cookie: 42,
            interface_index: 0
        }
    );
    assert_eq!(fake.calls(), ["lookup 198.18.0.5:7890"]);
    let state = table.load(&key).unwrap();
    assert!(state.is_cgroup_data_plane());
    assert_eq!(state.process_socket_cookie(), 42);
    let b = state.redirect_binding(&sa("1.1.1.1:53")).unwrap();
    assert_eq!(b.redirect_address, Some(ip("198.18.0.5")));
    let (again, _) = run(&table, Some(&fake), Ok(ip("198.18.0.5")));
    assert_eq!(again, Some((key, sa("1.1.1.1:53"))));
    assert_eq!(fake.calls().len(), 1, "cached");
}

/// CU4 — inbound_connection.go:139-153: ENOENT falls through to the recovery map, then (LRU
/// storage, no socket release) to the connected recovery.
#[test]
fn cu4_recovery_chain() {
    let table = Table::default();
    let fake = Fake::new("lru_fallback", "lru");
    fake.connected.lock().unwrap().push_back(Ok(orig("8.8.8.8:443", 7)));
    let (out, w) = run(&table, Some(&fake), Ok(ip("198.18.0.9")));
    assert_eq!(out.unwrap().1, sa("8.8.8.8:443"));
    assert!(w.is_empty());
    assert_eq!(fake.calls(), ["lookup 198.18.0.9:7890", "recover 198.18.0.9:7890", "connected 198.18.0.9:7890"]);

    // recovered from the recovery map: no connected recovery
    let table = Table::default();
    let fake = Fake::new("lru_fallback", "lru");
    fake.recover.lock().unwrap().push_back(Ok(orig("8.8.4.4:53", 8)));
    assert_eq!(run(&table, Some(&fake), Ok(ip("198.18.0.9"))).0.unwrap().1, sa("8.8.4.4:53"));
    assert_eq!(fake.calls().len(), 2);

    // socket release cleanup: ENOENT after the recovery map drops quietly
    let table = Table::default();
    let fake = Fake::new("socket_release", "lru");
    let (out, w) = run(&table, Some(&fake), Ok(ip("198.18.0.9")));
    assert!(out.is_none() && w.is_empty());
    assert_eq!(fake.calls().len(), 2);
}

/// CU4 — inbound_connection.go:146-153: another error warns and drops, without recovery.
#[test]
fn cu4_other_error_warns() {
    let table = Table::default();
    let fake = Fake::new("lru_fallback", "lru");
    fake.lookup
        .lock()
        .unwrap()
        .push_back(Err(CgroupQueryError::new(Some(9), "lookup original destination: bad file descriptor")));
    let (out, w) = run(&table, Some(&fake), Ok(ip("198.18.0.9")));
    assert!(out.is_none());
    assert_eq!(
        w,
        [(
            CgroupUdpWarning::OriginalDestination,
            "lookup cgroup eBPF UDP original destination: lookup original destination: bad file descriptor".into()
        )]
    );
    assert_eq!(fake.calls().len(), 1);
    assert_eq!(table.count(), 0);
}

/// CU6 — inbound_connection.go:171-173
#[test]
fn cu6_should_recover_connected() {
    assert!(should_recover_connected_udp_original("lru_fallback", "lru"));
    assert!(should_recover_connected_udp_original("disabled", "disabled"));
    assert!(!should_recover_connected_udp_original("socket_release", "lru"));
    assert!(!should_recover_connected_udp_original("lru_fallback", "socket_storage"));
}

/// The listener's sends, scripted per call.
#[derive(Default)]
struct Send {
    v4: bool,
    v6: bool,
    results: Mutex<VecDeque<io::Result<()>>>,
    sent: Mutex<Vec<(Vec<u8>, Vec<u8>, SocketAddr, IpAddr)>>,
    /// answer `send_batch` itself (the ext batch writer): record the group, report one too-large drop
    batch_writer: bool,
    batches: Mutex<Vec<(usize, SocketAddr, Vec<Vec<u8>>)>>,
}

impl CgroupListenerSend for Send {
    fn send_batch(
        &self,
        payloads: &[&[u8]],
        packet_infos: &[&[u8]],
        client: SocketAddr,
        sources: &[IpAddr],
    ) -> (WriteDrops, Option<WriteError>) {
        if !self.batch_writer {
            return crate::shared_packet::write_group_per_packet(
                &mut |p, i, s| self.send_msg(p, i, client, s),
                payloads,
                packet_infos,
                sources,
            );
        }
        self.batches.lock().unwrap().push((payloads.len(), client, packet_infos.iter().map(|i| i.to_vec()).collect()));
        (WriteDrops { too_large: 1, ..Default::default() }, None)
    }
    fn send_msg(&self, payload: &[u8], info: &[u8], client: SocketAddr, source: IpAddr) -> Option<io::Result<()>> {
        if (source.is_ipv4() && !self.v4) || (source.is_ipv6() && !self.v6) {
            return None;
        }
        self.sent.lock().unwrap().push((payload.to_vec(), info.to_vec(), client, source));
        Some(self.results.lock().unwrap().pop_front().unwrap_or(Ok(())))
    }
}

struct Writer {
    w: CgroupPacketWriter<NoTc, (), Fake>,
    fake: Arc<Fake>,
    send: Arc<Send>,
    sweeps: Arc<Mutex<u32>>,
}

fn writer(fake: Fake, send: Send, with_backend: bool) -> Writer {
    let table = Arc::new(Table::default());
    let key = UdpSessionKey {
        source: sa("10.0.0.2:5000"),
        scope: UdpSessionScope::LocalCgroup,
        socket_cookie: 42,
        interface_index: 0,
    };
    table.set_cgroup_binding(&key, orig("1.1.1.1:53", 42), ip("198.18.0.5"));
    let state = table.claim_nat_state(&key);
    let fake = Arc::new(fake);
    let send = Arc::new(send);
    let sweeps = Arc::new(Mutex::new(0));
    let b = fake.clone();
    let s = sweeps.clone();
    let w = CgroupPacketWriter {
        key,
        client_state: state,
        table,
        backend: Arc::new(move || with_backend.then(|| b.clone())),
        listener_port: Arc::new(|| 7890),
        send: send.clone(),
        request_expiry_sweep: Arc::new(move || *s.lock().unwrap() += 1),
    };
    Writer { w, fake, send, sweeps }
}

fn drops(e: Result<(), WriteError>) -> WriteDrops {
    let mut d = WriteDrops::default();
    assert!(crate::service::collect_write_drops(e.err(), &mut d).is_none());
    d
}

/// CU7, CU8 — cgroup_packet_writer.go:24-28, 49-58: the session's own binding answers from its
/// redirect address with its packet info.
#[test]
fn cu7_cu8_existing_binding() {
    let t = writer(Fake::new("socket_release", "lru"), Send { v4: true, ..Default::default() }, true);
    assert!(t.w.write(b"hi", sa("1.1.1.1:53")).is_ok());
    let sent = t.send.sent.lock().unwrap().clone();
    assert_eq!(
        sent,
        [(
            b"hi".to_vec(),
            crate::client_state::source_packet_info(ip("198.18.0.5")),
            sa("10.0.0.2:5000"),
            ip("198.18.0.5")
        )]
    );
    assert!(t.fake.calls().is_empty());
}

/// CU7 — cgroup_packet_writer.go:29-46: an alias is reserved and bound; closed backend, a reserve
/// failure and a rejected binding (deleted again, sweep requested) are rejected replies.
#[test]
fn cu7_reply_alias() {
    let t = writer(Fake::new("socket_release", "lru"), Send { v4: true, ..Default::default() }, true);
    t.fake.reserve.lock().unwrap().push_back(Ok(ip("198.18.3.3")));
    assert!(t.w.write(b"x", sa("9.9.9.9:53")).is_ok());
    assert_eq!(t.fake.calls(), ["reserve 9.9.9.9:53 7890"]);
    assert_eq!(t.send.sent.lock().unwrap()[0].3, ip("198.18.3.3"));
    // reserve failure
    assert_eq!(t.w.ensure_reply_binding(sa("9.9.9.8:53")).unwrap_err(), "no token");
    assert_eq!(drops(t.w.write(b"x", sa("9.9.9.8:53"))).rejected, 1);

    let t = writer(Fake::new("socket_release", "lru"), Send { v4: true, ..Default::default() }, false);
    assert_eq!(t.w.ensure_reply_binding(sa("9.9.9.9:53")).unwrap_err(), ERR_CGROUP_BACKEND_CLOSED);

    // a retired session rejects the alias
    let t = writer(Fake::new("socket_release", "lru"), Send { v4: true, ..Default::default() }, true);
    let _ = t.w.table.delete_with_cleanup(&t.w.key, &t.w.client_state);
    t.fake.reserve.lock().unwrap().push_back(Ok(ip("198.18.3.4")));
    assert_eq!(t.w.ensure_reply_binding(sa("9.9.9.9:53")).unwrap_err(), ERR_CGROUP_REPLY_REJECTED);
    assert_eq!(t.fake.calls(), ["reserve 9.9.9.9:53 7890", "delete 198.18.3.4:7890"]);
    assert_eq!(*t.sweeps.lock().unwrap(), 1);
}

/// CU8 — listener.go:339-351: no listener of the family is fatal; EMSGSIZE / ENOBUFS are drops.
#[test]
fn cu8_listener_send() {
    let t = writer(Fake::new("socket_release", "lru"), Send::default(), true);
    match t.w.write(b"x", sa("1.1.1.1:53")) {
        Err(WriteError::Fatal(e)) => {
            assert_eq!(e.to_string(), "eBPF UDP redirect listener is unavailable for 198.18.0.5")
        }
        other => panic!("{other:?}"),
    }
    let t = writer(Fake::new("socket_release", "lru"), Send { v4: true, ..Default::default() }, true);
    t.send.results.lock().unwrap().push_back(Err(io::Error::from_raw_os_error(90)));
    assert_eq!(drops(t.w.write(b"x", sa("1.1.1.1:53"))).too_large, 1);
    t.send.results.lock().unwrap().push_back(Err(io::Error::from_raw_os_error(105)));
    assert_eq!(drops(t.w.write(b"x", sa("1.1.1.1:53"))).busy, 1);
    t.send.results.lock().unwrap().push_back(Err(io::Error::from_raw_os_error(1)));
    assert!(matches!(t.w.write(b"x", sa("1.1.1.1:53")), Err(WriteError::Fatal(_))));
}

/// CU9 — cgroup_packet_writer.go:60-91, listener.go:353-410
#[test]
fn cu9_batch() {
    let t = writer(Fake::new("socket_release", "lru"), Send { v4: true, ..Default::default() }, true);
    assert!(matches!(t.w.write_batch(&[]), Err(WriteError::Fatal(_))));
    // all rejected (no token for the alias)
    assert_eq!(drops(t.w.write_batch(&[(b"a", sa("9.9.9.9:1")), (b"b", sa("9.9.9.9:2"))])).rejected, 2);
    // kept ones sent, a busy one counted, the rejection joined
    t.send.results.lock().unwrap().extend([Ok(()), Err(io::Error::from_raw_os_error(105)), Ok(())]);
    let d = drops(t.w.write_batch(&[
        (b"a", sa("1.1.1.1:53")),
        (b"b", sa("9.9.9.9:1")),
        (b"c", sa("1.1.1.1:53")),
        (b"d", sa("1.1.1.1:53")),
    ]));
    assert_eq!((d.busy, d.rejected), (1, 1));
    assert_eq!(t.send.sent.lock().unwrap().len(), 3);
    // a fatal send ends the family's loop
    t.send.sent.lock().unwrap().clear();
    t.send.results.lock().unwrap().extend([Err(io::Error::from_raw_os_error(1))]);
    let r = t.w.write_batch(&[(b"a", sa("1.1.1.1:53")), (b"b", sa("1.1.1.1:53"))]);
    assert!(matches!(r, Err(WriteError::Fatal(_))));
    assert_eq!(t.send.sent.lock().unwrap().len(), 1);
    // no listener of the family
    let t = writer(Fake::new("socket_release", "lru"), Send::default(), true);
    match t.w.write_batch(&[(b"a", sa("1.1.1.1:53"))]) {
        Err(WriteError::Fatal(e)) => assert_eq!(e.to_string(), ERR_BATCH_FAMILY_UNAVAILABLE),
        other => panic!("{other:?}"),
    }
}

/// CU10 — tc_connection.go:355-379
#[test]
fn cu10_delete_redirects() {
    let fake = Fake::new("socket_release", "lru");
    let sweeps = std::cell::Cell::new(0);
    let mut warnings = Vec::new();
    // nothing to do without a backend or addresses
    delete_cgroup_udp_redirects::<Fake>(None, &[ip("198.18.0.5")], 7890, &mut |_, _| {}, &|| {
        sweeps.set(sweeps.get() + 1)
    });
    delete_cgroup_udp_redirects(Some(&fake), &[], 7890, &mut |_, _| {}, &|| sweeps.set(sweeps.get() + 1));
    assert!(fake.calls().is_empty());
    // missing original: skipped, no sweep
    delete_cgroup_udp_redirects(Some(&fake), &[ip("198.18.0.5")], 7890, &mut |_, _| {}, &|| {
        sweeps.set(sweeps.get() + 1)
    });
    assert_eq!(fake.calls(), ["lookup 198.18.0.5:7890"]);
    assert_eq!(sweeps.get(), 0);
    // found and deleted, then a failed delete of a found one: warned, one sweep for both
    fake.calls.lock().unwrap().clear();
    fake.lookup.lock().unwrap().extend([Ok(orig("1.1.1.1:53", 1)), Ok(orig("1.1.1.2:53", 1))]);
    fake.delete.lock().unwrap().extend([Ok(()), Err(CgroupQueryError::new(Some(1), "operation not permitted"))]);
    delete_cgroup_udp_redirects(
        Some(&fake),
        &[ip("198.18.0.5"), ip("198.18.0.6")],
        7890,
        &mut |w, l| warnings.push((w, l)),
        &|| sweeps.set(sweeps.get() + 1),
    );
    assert_eq!(
        warnings,
        [(CgroupUdpWarning::Cleanup, "delete cgroup eBPF UDP redirect: operation not permitted".into())]
    );
    assert_eq!(sweeps.get(), 1);
    // a failed delete after a failed lookup (not ENOENT) does not ask for the sweep; nor on a closed backend
    let mut closed = Fake::new("socket_release", "lru");
    closed.closed = true;
    closed.lookup.lock().unwrap().push_back(Ok(orig("1.1.1.1:53", 1)));
    closed.delete.lock().unwrap().push_back(Err(CgroupQueryError::new(Some(9), "bad file descriptor")));
    delete_cgroup_udp_redirects(Some(&closed), &[ip("198.18.0.5")], 7890, &mut |_, _| {}, &|| {
        sweeps.set(sweeps.get() + 1)
    });
    assert_eq!(sweeps.get(), 1);
    let other = Fake::new("socket_release", "lru");
    other.lookup.lock().unwrap().push_back(Err(CgroupQueryError::new(Some(9), "bad file descriptor")));
    other.delete.lock().unwrap().push_back(Err(CgroupQueryError::new(Some(9), "bad file descriptor")));
    delete_cgroup_udp_redirects(Some(&other), &[ip("198.18.0.5")], 7890, &mut |_, _| {}, &|| {
        sweeps.set(sweeps.get() + 1)
    });
    assert_eq!(sweeps.get(), 1);
    // ENOENT on delete counts as deleted
    let gone = Fake::new("socket_release", "lru");
    gone.lookup.lock().unwrap().push_back(Ok(orig("1.1.1.1:53", 1)));
    gone.delete.lock().unwrap().push_back(Err(enoent()));
    delete_cgroup_udp_redirects(Some(&gone), &[ip("198.18.0.5")], 7890, &mut |_, _| {}, &|| {
        sweeps.set(sweeps.get() + 1)
    });
    assert_eq!(sweeps.get(), 2);
}

/// CU9 — cgroup_packet_writer.go:60-91; listener.go:372-397, :386-388: the family's group is one
/// `send_batch` (the listener's batch writer) with each packet's packet info; its drops come
/// before the rejection.
#[test]
fn cu9_each_family_is_one_send_batch() {
    let t =
        writer(Fake::new("socket_release", "lru"), Send { v4: true, batch_writer: true, ..Default::default() }, true);
    let d = drops(t.w.write_batch(&[(b"a", sa("1.1.1.1:53")), (b"b", sa("9.9.9.9:1")), (b"c", sa("1.1.1.1:53"))]));
    assert_eq!((d.too_large, d.rejected), (1, 1));
    let batches = t.send.batches.lock().unwrap();
    assert_eq!(batches.len(), 1);
    assert_eq!((batches[0].0, batches[0].1), (2, sa("10.0.0.2:5000")));
    assert_eq!(batches[0].2[0], batches[0].2[1], "same token, same packet info");
    assert!(t.send.sent.lock().unwrap().is_empty());
}

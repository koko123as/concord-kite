//! W1-W7 of `tc_packet_writer.rs` (sing-box e04d310 protocol/ebpf/tc_connection.go:221-327).

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use super::*;
use crate::client_state::ClientStateError;
use crate::UdpSessionScope;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Asg(u64);

impl TcAssignment for Asg {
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
        self.0
    }
}

#[derive(Default)]
struct Backend {
    next: AtomicU32,
    reply_routes: Mutex<Vec<(u32, SocketAddr)>>,
}

impl TcBackend for Arc<Backend> {
    type Assignment = Asg;
    type Return = u32;
    fn lookup_assignment(&self, _: SocketAddr, _: SocketAddr, _: u32) -> Result<Asg, ClientStateError> {
        Ok(Asg(7))
    }
    fn acquire_return_route(&self, _: SocketAddr, _: SocketAddr) -> Result<u32, ClientStateError> {
        Ok(self.next.fetch_add(1, Ordering::SeqCst) + 1)
    }
    fn acquire_reply_route(&self, original: &u32, destination: SocketAddr) -> Result<u32, ClientStateError> {
        self.reply_routes.lock().unwrap().push((*original, destination));
        Ok(100 + *original)
    }
    fn release_return(&self, _: u32) {}
}

type Log = Arc<Mutex<Vec<(SocketAddr, Vec<u8>, SocketAddr)>>>;

struct Sock {
    source: SocketAddr,
    log: Log,
    errno: Option<i32>,
}

impl ReplySend for Sock {
    fn send_to(&self, data: &[u8], destination: SocketAddr) -> io::Result<()> {
        if let Some(e) = self.errno {
            return Err(io::Error::from_raw_os_error(e));
        }
        self.log.lock().unwrap().push((self.source, data.to_vec(), destination));
        Ok(())
    }
}

fn a(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

const CLIENT: &str = "10.0.0.2:5000";
const DEST: &str = "1.1.1.1:53";

struct Fixture {
    writer: TcPacketWriter<Asg, u32, Arc<Backend>, Sock>,
    backend: Arc<Backend>,
    log: Log,
    warnings: Arc<Mutex<Vec<String>>>,
}

/// A NAT-owned session of `CLIENT` with a TC binding of `DEST` (return route 1).
fn fixture(capacity: i64, errno: Option<i32>, with_backend: bool, custom_factory: bool) -> Fixture {
    let key =
        UdpSessionKey { source: a(CLIENT), scope: UdpSessionScope::LocalTc, socket_cookie: 7, interface_index: 0 };
    let table: Arc<UdpClientTable<Asg, u32>> = Arc::new(UdpClientTable::default());
    let state = table.claim_nat_state(&key);
    let backend = Arc::new(Backend::default());
    state.bind_tc_assignment(&backend, a(CLIENT), a(DEST), 0, &Asg(7)).unwrap();
    let log: Log = Arc::default();
    let warnings: Arc<Mutex<Vec<String>>> = Arc::default();
    let (l, w, b) = (log.clone(), warnings.clone(), backend.clone());
    let writer = TcPacketWriter {
        key,
        client_state: state,
        table,
        sockets: Arc::new(UdpReplySocketPool::new(capacity, Duration::from_secs(60))),
        factory: Arc::new(move |source| Ok((Sock { source, log: l.clone(), errno }, None))),
        custom_factory,
        backend: Arc::new(move || with_backend.then(|| b.clone())),
        capacity_warning: Arc::new(WarningLimiter::default()),
        warn: Arc::new(move |line| w.lock().unwrap().push(line)),
    };
    Fixture { writer, backend, log, warnings }
}

fn drops(r: Result<(), WriteError>) -> WriteDrops {
    match r {
        Err(WriteError::Drops(d)) => d,
        other => panic!("not a drop: {other:?}"),
    }
}

/// W3 — tc_connection.go:246-248: from the socket of DEST to the client.
#[test]
fn w3_reply_goes_from_destination_socket_to_client() {
    let f = fixture(0, None, true, false);
    f.writer.write(b"hi", a(DEST)).unwrap();
    assert_eq!(*f.log.lock().unwrap(), vec![(a(DEST), b"hi".to_vec(), a(CLIENT))]);
}

/// W3 — common/udpio/write_error.go:25-53
#[test]
fn w3_send_errors_are_classified() {
    assert!(datagram_write_result(Ok(())).is_ok());
    let r = |e| datagram_write_result(Err(io::Error::from_raw_os_error(e)));
    assert_eq!(drops(r(EMSGSIZE)), WriteDrops { too_large: 1, ..Default::default() });
    assert_eq!(drops(r(ENOBUFS)), WriteDrops { busy: 1, ..Default::default() });
    assert_eq!(drops(r(ENOMEM)), WriteDrops { busy: 1, ..Default::default() });
    assert!(matches!(r(111), Err(WriteError::Fatal(_))));
    let f = fixture(0, Some(EMSGSIZE), true, false);
    assert_eq!(drops(f.writer.write(b"x", a(DEST))).too_large, 1);
}

/// W1 + W4 — tc_connection.go:228-235, 251-258: no binding of the family → rejected, nothing sent.
#[test]
fn w1_w4_unbindable_reply_is_rejected() {
    let f = fixture(0, None, true, false);
    assert_eq!(f.writer.ensure_reply_binding(a("[2001:db8::1]:53")).unwrap_err(), ERR_ALIAS_FAMILY);
    assert_eq!(drops(f.writer.write(b"x", a("[2001:db8::1]:53"))), WriteDrops { rejected: 1, ..Default::default() });
    assert!(f.log.lock().unwrap().is_empty());
    // a closed session refuses the alias
    let f = fixture(0, None, true, false);
    f.writer.table.delete(&f.writer.key, &f.writer.client_state);
    assert!(f.writer.ensure_reply_binding(a("8.8.8.8:53")).is_err());
}

/// W4 + W5 — tc_connection.go:259-279: a new same-family address becomes an alias and borrows a
/// reply route from the original's return route; sent from the alias's own socket.
#[test]
fn w4_w5_alias_retains_reply_route() {
    let f = fixture(0, None, true, false);
    f.writer.write(b"a", a("8.8.8.8:53")).unwrap();
    let view = f.writer.client_state.redirect_binding(&a("8.8.8.8:53")).unwrap();
    assert!(view.reply_alias && view.has_tc_return);
    assert_eq!(*f.backend.reply_routes.lock().unwrap(), vec![(1, a("8.8.8.8:53"))]);
    assert_eq!(f.log.lock().unwrap()[0].0, a("8.8.8.8:53"));
    // the existing binding is reused: no second reply route
    f.writer.write(b"b", a("8.8.8.8:53")).unwrap();
    assert_eq!(f.backend.reply_routes.lock().unwrap().len(), 1);
}

/// W5 — tc_connection.go:271-279: no backend → closed; a caller factory skips the retain.
#[test]
fn w5_backend_closed_and_custom_factory() {
    let f = fixture(0, None, false, false);
    assert_eq!(f.writer.ensure_reply_binding(a("8.8.8.8:53")).unwrap_err(), ERR_BACKEND_CLOSED);
    // the original binding already holds its return route: no backend needed
    f.writer.ensure_reply_binding(a(DEST)).unwrap();
    let f = fixture(0, None, false, true);
    f.writer.ensure_reply_binding(a("8.8.8.8:53")).unwrap();
    assert!(!f.writer.client_state.redirect_binding(&a("8.8.8.8:53")).unwrap().has_tc_return);
}

/// W2 — tc_connection.go:236-245, 316-323: a full pool warns and rejects; another socket error is
/// fatal without the warning.
#[test]
fn w2_reply_socket_errors() {
    let f = fixture(1, None, true, false);
    let held =
        f.writer.sockets.get(a("9.9.9.9:53"), |s| Ok((Sock { source: s, log: f.log.clone(), errno: None }, None)));
    let _held = held.unwrap();
    assert_eq!(drops(f.writer.write(b"x", a(DEST))).rejected, 1);
    assert_eq!(*f.warnings.lock().unwrap(), vec![WARN_REPLY_SOCKET_CAPACITY.to_string()]);
    let mut f = fixture(0, None, true, false);
    f.writer.factory = Arc::new(|_| Err(io::Error::other("bind failed")));
    assert!(matches!(f.writer.write(b"x", a(DEST)), Err(WriteError::Fatal(e)) if e.to_string() == "bind failed"));
    assert!(f.warnings.lock().unwrap().is_empty());
}

/// W6 — tc_connection.go:282-286
#[test]
fn w6_empty_batch_is_invalid() {
    let f = fixture(0, None, true, false);
    assert!(matches!(f.writer.write_batch(&[]), Err(WriteError::Fatal(e)) if e.kind() == io::ErrorKind::InvalidInput));
}

/// W7 — tc_connection.go:287-312, udp_batch_scratch.go:128-142
#[test]
fn w7_batch_groups_and_joins() {
    let f = fixture(0, None, true, false);
    let v6 = a("[2001:db8::1]:53");
    let r = f.writer.write_batch(&[(b"1", a(DEST)), (b"2", a("8.8.8.8:53")), (b"3", v6), (b"4", a(DEST)), (b"5", v6)]);
    // the IPv6 group is rejected per packet; the rest is sent grouped in first-seen order
    assert_eq!(drops(r), WriteDrops { rejected: 2, ..Default::default() });
    let sent: Vec<_> = f.log.lock().unwrap().iter().map(|(s, d, c)| (*s, d.clone(), *c)).collect();
    assert_eq!(
        sent,
        vec![
            (a(DEST), b"1".to_vec(), a(CLIENT)),
            (a(DEST), b"4".to_vec(), a(CLIENT)),
            (a("8.8.8.8:53"), b"2".to_vec(), a(CLIENT)),
        ]
    );
    // a busy drop and the rejections are one count
    let f = fixture(0, Some(ENOBUFS), true, false);
    assert_eq!(
        drops(f.writer.write_batch(&[(b"1", a(DEST)), (b"2", v6)])),
        WriteDrops { busy: 1, rejected: 1, ..Default::default() }
    );
}

/// W7 / W-1 (review §158): a fatal send stops its group; the drops of all groups are one count
/// joined after the fatal error.
#[test]
fn w7_fatal_send_stops_group_and_drops_are_one_count() {
    let f = fixture(0, Some(111), true, false);
    let v6 = a("[2001:db8::1]:53");
    match f.writer.write_batch(&[(b"1", a(DEST)), (b"2", a(DEST)), (b"3", v6), (b"4", v6)]) {
        Err(WriteError::Joined(errs)) => {
            assert_eq!(errs.len(), 2, "{errs:?}");
            assert!(matches!(&errs[0], WriteError::Fatal(e) if e.raw_os_error() == Some(111)));
            assert!(matches!(errs[1], WriteError::Drops(WriteDrops { rejected: 2, busy: 0, too_large: 0 })));
        }
        other => panic!("{other:?}"),
    }
    // busy drops of several packets are one count, not one error each
    let f = fixture(0, Some(ENOBUFS), true, false);
    assert_eq!(
        drops(f.writer.write_batch(&[(b"1", a(DEST)), (b"2", a(DEST))])),
        WriteDrops { busy: 2, ..Default::default() }
    );
}

/// The writer is the session's [`UdpNatWriter`].
#[test]
fn writer_is_a_nat_writer() {
    let f = fixture(0, None, true, false);
    let w: &dyn UdpNatWriter = &f.writer;
    w.write_packet(b"z", a(DEST)).unwrap();
    w.write_packets(&[(b"y", a(DEST))]).unwrap();
    assert_eq!(f.log.lock().unwrap().len(), 2);
}

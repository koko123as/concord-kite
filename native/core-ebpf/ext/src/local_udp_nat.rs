//! The inbound's one local UDP NAT, sing-box 8fcc403 `inbound.go:81, :422-424` (`i.udpClientTable`,
//! `i.udpNat = newIdleUDPNATService(inbound, inbound.preparePacketConnection, udpTimeout)` when
//! `enableUDP && (localEnabled || sharedSocketAssignEnabled)`) with the scope split of
//! `tc_connection.go:170-192` (`prepareTCPacketConnection`).
//!
//! Behaviour list (one test each below):
//! - LN1 one NAT service and one client table per inbound start, shared by the local TC, shared
//!   TC (socket_assign) and local cgroup paths: a second path asking while the first one's NAT
//!   lives gets the same service and table (inbound.go:81, :422-424), so the NAT's session
//!   capacity (udp_nat.go:101, 1024) and service queue limit (udp_nat.go:75, 32 MiB) are the
//!   inbound's once.
//! - LN2 a NAT whose holders all ended, or that was closed, is not reused: the next start gets a
//!   fresh service and table, and the paths registered for the old one are forgotten.
//! - LN3 `preparePacketConnection` → `prepareTCPacketConnection` (inbound_connection.go:194-202,
//!   tc_connection.go:177-181): a `LocalCgroup` key is prepared by the cgroup path, every other
//!   scope by the TC path; a scope whose path is not registered prepares nothing.
//! - LN4 `NewPacketConnectionEx` (inbound_connection.go:176-192): the new session goes to the path
//!   of its key's scope; one whose path is gone is closed.
//! - LN5 `closeUDPResources` (lifecycle_close.go:129-135, the NAT at :131; udp_nat.go:582-602):
//!   the listener's close closes the inbound's NAT explicitly, not only when its last holder
//!   drops it: the cleanup task stops, every session is closed, the pending releases are
//!   forgotten. The closed NAT, its client table and the paths registered for it are dropped
//!   here, so the next start gets a fresh service and table (LN2). Closing with no NAT, or a
//!   second time, does nothing (`Close` on a nil / closed service, udp_nat.go:583-586).
//!
//! - RW1 `startSweeper` (lifecycle_start.go:258-260 → udp_reply_socket_pool.go:125-128 →
//!   sing-ebpf runtime/deadline_pool.go:278-293): the start's last runtime stage runs the
//!   inbound's reply-socket pool sweeper, which closes sockets idle past the pool's idle timeout
//!   with nothing else calling the pool; without it an idle socket stays until pressure eviction
//!   or close. Starting twice runs one sweeper (deadline_pool.go:279-283).
//! - RW2 one reply-socket pool per inbound (inbound.go:82 `udpReplySockets`): the TC UDP path's
//!   pool (tc_connection.go:236, :305) is the one the sweeper runs, the network change resets
//!   (interface_events.go:58) and GET /ebpf reads (diagnostics_snapshot.go:376); asking again
//!   while it lives gets the same pool, and `startSweeper` with no pool yet builds it
//!   (udp_reply_socket_pool.go:126 `p.initialize()`).
//! - RW3 `closeUDPResources` (lifecycle_close.go:129-135): the NAT closes first (:131), then the
//!   sweeper stops and is waited for (:132, deadline_pool.go:295-307), then the pool closes
//!   (:133): every entry's cleanup runs, then its socket is dropped (udp_reply_socket_pool.go:
//!   58-63), and a later `get` answers the closed error (:88-90). The close error Go joins
//!   (deadline_pool.go:411-416) does not exist here (docs/port-review-udp-nat-2.md DP-E).
//! - RW4 the close with no pool, or a second close, does nothing (Close once, deadline_pool.go:
//!   411-416).
//! - RW5 the start failure's cleanup (lifecycle_start.go:64-66 → lifecycle_close.go:23-30 → :41)
//!   closes the pool as Close does: `crate::listener` calls the same close on both.
//! - RW6 after the close the next start gets a fresh pool (the LN2 decision for the NAT, as the
//!   listener here is started again where sing-box builds a new inbound).
//!
//! Decisions (推断): the NAT is held weakly here (its read loops and the cgroup start hold it),
//! as the reset and stats slots hold it ([`crate::tc_udp::TcUdpResets`]), so a stopped listener
//! does not keep it alive; the scope routes never hold the NAT, so there is no cycle. The shared
//! packet-rewrite NAT stays its own (shared_rewrite.go:64), as upstream.

use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use core_ebpf_config::udp::{UdpSessionKey, UdpSessionScope};
use core_ebpf_udp_nat::service::{NewSession, Prepared, UdpNatService};

use core_ebpf_udp_nat::reply_socket_pool::UdpReplySocketPool;

use crate::tc_udp::{Table, TcReplySocket, TcUdpNat};

/// `udpReplySocketPool` of the TC UDP path.
pub type ReplySockets = UdpReplySocketPool<TcReplySocket>;

/// One local path's side of the NAT (`prepareTCPacketConnection`'s branch, the routed session).
pub trait LocalUdpPath: Send + Sync {
    fn prepare(&self, key: &UdpSessionKey) -> Option<Prepared<()>>;
    fn new_session(&self, session: NewSession<()>);
}

/// LN3/LN4: the scope routes the NAT's callbacks go through.
#[derive(Default)]
struct Routes {
    tc: Mutex<Option<Arc<dyn LocalUdpPath>>>,
    cgroup: Mutex<Option<Arc<dyn LocalUdpPath>>>,
}

impl Routes {
    fn path(&self, scope: UdpSessionScope) -> Option<Arc<dyn LocalUdpPath>> {
        let slot = if scope == UdpSessionScope::LocalCgroup { &self.cgroup } else { &self.tc };
        slot.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn clear(&self) {
        *self.tc.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *self.cgroup.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// LN3: tc_connection.go:177-181.
    fn prepare(&self, key: &UdpSessionKey) -> Option<Prepared<()>> {
        self.path(key.scope)?.prepare(key)
    }

    /// LN4: inbound_connection.go:176-192.
    fn new_session(&self, session: NewSession<()>) {
        match self.path(session.conn.key().scope) {
            Some(path) => path.new_session(session),
            None => session.conn.close(),
        }
    }
}

struct Current {
    nat: Weak<TcUdpNat>,
    table: Arc<Table>,
}

/// LN1/LN2: `i.udpNat` and `i.udpClientTable` of the listener.
#[derive(Clone, Default)]
pub struct LocalUdpNat {
    routes: Arc<Routes>,
    current: Arc<Mutex<Option<Current>>>,
    /// RW2: `i.udpReplySockets`, held until the close (RW3) as the inbound's field is.
    sockets: Arc<Mutex<Option<Arc<ReplySockets>>>>,
}

impl LocalUdpNat {
    /// LN1/LN2: the live NAT and its table, or a fresh pair (inbound.go:422-424).
    pub fn acquire(&self, timeout: Duration) -> (Arc<TcUdpNat>, Arc<Table>) {
        let mut current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = current.as_ref() {
            if let Some(nat) = c.nat.upgrade().filter(|n| !n.is_closed()) {
                return (nat, c.table.clone());
            }
        }
        self.routes.clear();
        let (a, b) = (self.routes.clone(), self.routes.clone());
        let nat: Arc<TcUdpNat> =
            Arc::new(UdpNatService::new(move |s| a.new_session(s), move |key, _, _, _: &()| b.prepare(key), timeout));
        let table: Arc<Table> = Arc::default();
        *current = Some(Current { nat: Arc::downgrade(&nat), table: table.clone() });
        (nat, table)
    }

    /// LN3: the TC path (local and shared socket_assign scopes).
    pub fn set_tc(&self, path: Arc<dyn LocalUdpPath>) {
        *self.routes.tc.lock().unwrap_or_else(|e| e.into_inner()) = Some(path);
    }

    /// LN3: the local cgroup path.
    pub fn set_cgroup(&self, path: Arc<dyn LocalUdpPath>) {
        *self.routes.cgroup.lock().unwrap_or_else(|e| e.into_inner()) = Some(path);
    }

    /// RW2: `i.udpReplySockets` (inbound.go:82), built on first use
    /// (udp_reply_socket_pool.go:40-66 `initialize`, zero values → 4096 sockets, 5 minutes idle).
    pub fn reply_sockets(&self) -> Arc<ReplySockets> {
        self.sockets.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(Arc::default).clone()
    }

    /// RW1: lifecycle_start.go:258-260 `i.udpReplySockets.startSweeper(i.ctx)`.
    pub fn start_reply_sweeper(&self) {
        self.reply_sockets().start_sweeper();
    }

    /// A pool with its own capacity and idle timeout, for the tests of RW1-RW6
    /// (udp_reply_socket_pool_test.go:59 builds `udpReplySocketPool{capacity: 2}` the same way).
    #[cfg(test)]
    pub(crate) fn install_reply_sockets(&self, pool: Arc<ReplySockets>) {
        *self.sockets.lock().unwrap_or_else(|e| e.into_inner()) = Some(pool);
    }

    /// LN5 + RW3: lifecycle_close.go:129-135 `closeUDPResources` after the listeners (:130):
    /// `i.udpNat.Close()` (:131, udp_nat.go:582-602), `i.udpReplySockets.stopSweeper()` (:132),
    /// `i.udpReplySockets.close()` (:133).
    pub fn close(&self) {
        let current = self.current.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(nat) = current.and_then(|c| c.nat.upgrade()) {
            nat.close();
        }
        self.routes.clear();
        let sockets = self.sockets.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(sockets) = sockets {
            sockets.stop_sweeper();
            sockets.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ebpf_udp_nat::service::{UdpNatWriter, WriteError};
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct NullWriter;
    impl UdpNatWriter for NullWriter {
        fn write_packet(&self, _: &[u8], _: SocketAddr) -> Result<(), WriteError> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct Path {
        prepared: AtomicUsize,
        sessions: AtomicUsize,
    }
    impl LocalUdpPath for Path {
        fn prepare(&self, _: &UdpSessionKey) -> Option<Prepared<()>> {
            self.prepared.fetch_add(1, Ordering::SeqCst);
            Some(Prepared { context: (), writer: Arc::new(NullWriter), on_close: None })
        }
        fn new_session(&self, _: NewSession<()>) {
            self.sessions.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn key(scope: UdpSessionScope, port: u16) -> UdpSessionKey {
        UdpSessionKey { source: SocketAddr::from(([10, 0, 0, 2], port)), scope, socket_cookie: 1, interface_index: 0 }
    }

    const T: Duration = Duration::from_secs(60);

    /// LN1 — inbound.go:81, :422-424; udp_nat.go:75, :101: the second path gets the same NAT and
    /// table, so the queue limit and the session count are the inbound's once.
    #[test]
    fn ln1_one_nat_and_table_per_inbound() {
        let local = LocalUdpNat::default();
        let (tc_nat, tc_table) = local.acquire(T);
        let (cg_nat, cg_table) = local.acquire(T);
        assert!(Arc::ptr_eq(&tc_nat, &cg_nat));
        assert!(Arc::ptr_eq(&tc_table, &cg_table));
        let single = UdpNatService::<(), ()>::new_idle(|_| {}, |_: &UdpSessionKey, _, _, _: &()| None, T);
        assert_eq!(cg_nat.diagnostics().queue_byte_capacity, single.diagnostics().queue_byte_capacity);
    }

    /// LN2 — a dropped or closed NAT is not reused, and its routes are forgotten.
    #[test]
    fn ln2_fresh_after_drop_or_close() {
        let local = LocalUdpNat::default();
        let (nat, table) = local.acquire(T);
        let path = Arc::new(Path::default());
        local.set_tc(path.clone());
        let weak = Arc::downgrade(&nat);
        drop(nat);
        assert!(weak.upgrade().is_none());
        let (nat2, table2) = local.acquire(T);
        assert!(!Arc::ptr_eq(&table, &table2));
        nat2.new_packet(
            key(UdpSessionScope::LocalTc, 5000),
            &[b"x"],
            key(UdpSessionScope::LocalTc, 5000).source,
            "1.1.1.1:53".parse().unwrap(),
            &(),
        );
        assert_eq!(path.prepared.load(Ordering::SeqCst), 0, "the old start's path is gone");
        nat2.close();
        let (nat3, _) = local.acquire(T);
        assert!(!Arc::ptr_eq(&nat2, &nat3));
    }

    /// LN3, LN4 — tc_connection.go:177-181, inbound_connection.go:176-202: a cgroup key goes to
    /// the cgroup path, local and shared TC keys to the TC path; an unregistered scope prepares
    /// nothing.
    #[test]
    fn ln3_ln4_scope_routes() {
        let local = LocalUdpNat::default();
        let (nat, _table) = local.acquire(T);
        let dst: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let cg_key = key(UdpSessionScope::LocalCgroup, 5000);
        nat.new_packet(cg_key, &[b"x"], cg_key.source, dst, &());
        assert_eq!(nat.diagnostics().created_sessions, 0, "no cgroup path, no session");
        let (tc, cg) = (Arc::new(Path::default()), Arc::new(Path::default()));
        local.set_tc(tc.clone());
        local.set_cgroup(cg.clone());
        nat.new_packet(cg_key, &[b"x"], cg_key.source, dst, &());
        for (scope, port) in [(UdpSessionScope::LocalTc, 5001), (UdpSessionScope::SharedTc, 5002)] {
            let k = key(scope, port);
            nat.new_packet(k, &[b"x"], k.source, dst, &());
        }
        assert_eq!((cg.prepared.load(Ordering::SeqCst), cg.sessions.load(Ordering::SeqCst)), (1, 1));
        assert_eq!((tc.prepared.load(Ordering::SeqCst), tc.sessions.load(Ordering::SeqCst)), (2, 2));
        assert_eq!(nat.diagnostics().created_sessions, 3);
    }

    /// LN5 — lifecycle_close.go:131, udp_nat.go:582-602: the close closes the live NAT and its
    /// sessions; the next start does not reuse it, its table or its paths.
    #[test]
    fn ln5_close_closes_the_nat_and_the_next_start_is_fresh() {
        let local = LocalUdpNat::default();
        local.close();
        let (nat, table) = local.acquire(T);
        let path = Arc::new(Path::default());
        local.set_tc(path.clone());
        let dst: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let k = key(UdpSessionScope::LocalTc, 5000);
        nat.new_packet(k, &[b"x"], k.source, dst, &());
        assert_eq!(nat.diagnostics().active_sessions, 1);
        local.close();
        assert!(nat.is_closed(), "closed explicitly while still held");
        assert_eq!(nat.diagnostics().active_sessions, 0);
        nat.new_packet(k, &[b"x"], k.source, dst, &());
        assert_eq!(nat.diagnostics().created_sessions, 1, "a closed NAT admits nothing");
        local.close();
        let (nat2, table2) = local.acquire(T);
        assert!(!Arc::ptr_eq(&nat, &nat2));
        assert!(!Arc::ptr_eq(&table, &table2));
        assert!(!nat2.is_closed());
        nat2.new_packet(k, &[b"x"], k.source, dst, &());
        assert_eq!(path.prepared.load(Ordering::SeqCst), 1, "the closed start's path is gone");
    }

    fn lease_socket(
        pool: &ReplySockets,
        cleanups: &Arc<AtomicUsize>,
    ) -> core_ebpf_udp_nat::reply_socket_pool::UdpReplySocketLease<TcReplySocket> {
        let c = cleanups.clone();
        pool.get("127.0.0.1:0".parse().unwrap(), move |a| {
            let cleanup: core_ebpf_udp_nat::reply_socket_pool::Cleanup = Box::new(move || {
                c.fetch_add(1, Ordering::SeqCst);
            });
            Ok((TcReplySocket::for_source(std::net::UdpSocket::bind("127.0.0.1:0")?, a), Some(cleanup)))
        })
        .expect("reply socket")
    }

    fn wait_until(what: &str, f: impl Fn() -> bool) {
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while !f() {
            assert!(std::time::Instant::now() < end, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    const IDLE: Duration = Duration::from_millis(30);

    /// RW1 — lifecycle_start.go:258-260, udp_reply_socket_pool.go:125-128,
    /// deadline_pool.go:278-293, :387-391: without the sweeper an idle socket stays; once it runs
    /// the idle socket is closed (cleanup ran, count 0, evicted 1). A second start is one sweeper.
    #[test]
    fn rw1_sweeper_closes_idle_reply_sockets() {
        let local = LocalUdpNat::default();
        local.install_reply_sockets(Arc::new(ReplySockets::new(0, IDLE)));
        let pool = local.reply_sockets();
        let cleanups = Arc::new(AtomicUsize::new(0));
        lease_socket(&pool, &cleanups).release();
        std::thread::sleep(IDLE * 4);
        assert_eq!((pool.snapshot().count, cleanups.load(Ordering::SeqCst)), (1, 0), "no sweeper, no idle close");
        local.start_reply_sweeper();
        local.start_reply_sweeper();
        wait_until("the idle close", || pool.snapshot().count == 0);
        assert_eq!((cleanups.load(Ordering::SeqCst), pool.snapshot().evicted), (1, 1));
        local.close();
    }

    /// RW2 — inbound.go:82, tc_connection.go:236, interface_events.go:58,
    /// diagnostics_snapshot.go:376, udp_reply_socket_pool.go:40-66, :126: one pool while it
    /// lives; `startSweeper` with no pool builds the default one (4096 sockets).
    #[test]
    fn rw2_one_reply_socket_pool_per_inbound() {
        let local = LocalUdpNat::default();
        local.start_reply_sweeper();
        let pool = local.reply_sockets();
        assert!(Arc::ptr_eq(&pool, &local.reply_sockets()));
        assert_eq!(pool.socket_capacity(), core_ebpf_udp_nat::reply_socket_pool::UDP_REPLY_SOCKET_CAPACITY);
        let (_nat, _table) = local.acquire(T);
        assert!(Arc::ptr_eq(&pool, &local.reply_sockets()), "the NAT does not own the pool");
        local.close();
    }

    /// RW3 — lifecycle_close.go:129-135, udp_reply_socket_pool.go:58-63, :88-90: the NAT is
    /// closed before the pool's entries are; the leased entry's cleanup runs, its socket goes, and
    /// the pool answers the closed error. The running sweeper is stopped and joined (the close
    /// returns).
    #[test]
    fn rw3_close_order_nat_then_sweeper_then_pool() {
        let local = LocalUdpNat::default();
        let (nat, _table) = local.acquire(T);
        let pool = local.reply_sockets();
        let weak = Arc::downgrade(&nat);
        let nat_closed_first = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = nat_closed_first.clone();
        let lease = pool
            .get("127.0.0.1:0".parse().unwrap(), move |a| {
                let cleanup: core_ebpf_udp_nat::reply_socket_pool::Cleanup = Box::new(move || {
                    seen.store(weak.upgrade().is_some_and(|n| n.is_closed()), Ordering::SeqCst);
                });
                Ok((TcReplySocket::for_source(std::net::UdpSocket::bind("127.0.0.1:0")?, a), Some(cleanup)))
            })
            .expect("reply socket");
        local.start_reply_sweeper();
        local.close();
        assert!(nat.is_closed());
        assert!(nat_closed_first.load(Ordering::SeqCst), "udpNat.Close (:131) before udpReplySockets.close (:133)");
        assert!(lease.value().socket().is_none(), "the leased entry is closed too (deadline_pool.go:418-439)");
        let err = pool
            .get("127.0.0.2:0".parse().unwrap(), |_| -> std::io::Result<_> {
                unreachable!("closed pool creates nothing")
            })
            .err()
            .expect("closed");
        assert_eq!(err.to_string(), "use of closed network connection");
        assert_eq!(pool.snapshot().count, 0);
    }

    /// RW4 — deadline_pool.go:411-416: no pool, or a second close, does nothing.
    #[test]
    fn rw4_close_without_pool_or_twice() {
        let local = LocalUdpNat::default();
        local.close();
        let pool = local.reply_sockets();
        let cleanups = Arc::new(AtomicUsize::new(0));
        let _lease = lease_socket(&pool, &cleanups);
        local.close();
        local.close();
        assert_eq!(cleanups.load(Ordering::SeqCst), 1, "each entry closed once");
    }

    /// RW6 — after the close the next start gets a fresh, usable pool.
    #[test]
    fn rw6_next_start_gets_a_fresh_pool() {
        let local = LocalUdpNat::default();
        let pool = local.reply_sockets();
        local.close();
        let pool2 = local.reply_sockets();
        assert!(!Arc::ptr_eq(&pool, &pool2));
        let cleanups = Arc::new(AtomicUsize::new(0));
        lease_socket(&pool2, &cleanups).release();
        assert_eq!(pool2.snapshot().count, 1);
        local.close();
        assert_eq!(cleanups.load(Ordering::SeqCst), 1);
    }
}

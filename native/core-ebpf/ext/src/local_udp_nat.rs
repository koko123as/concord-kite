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
//! Decisions (推断): the NAT is held weakly here (its read loops and the cgroup start hold it),
//! as the reset and stats slots hold it ([`crate::tc_udp::TcUdpResets`]), so a stopped listener
//! does not keep it alive; the scope routes never hold the NAT, so there is no cycle. The shared
//! packet-rewrite NAT stays its own (shared_rewrite.go:64), as upstream.

use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use core_ebpf_config::udp::{UdpSessionKey, UdpSessionScope};
use core_ebpf_udp_nat::service::{NewSession, Prepared, UdpNatService};

use crate::tc_udp::{Table, TcUdpNat};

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

    /// LN5: lifecycle_close.go:131 `i.udpNat.Close()` (udp_nat.go:582-602).
    pub fn close(&self) {
        let current = self.current.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(nat) = current.and_then(|c| c.nat.upgrade()) {
            nat.close();
        }
        self.routes.clear();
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
}

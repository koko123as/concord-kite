//! sing-box `protocol/ebpf/udp_state_test.go` (the `udpClientTable` cases; the shared-rewrite
//! table `sharedUDPClientTable` is `shared_rewrite_udp_state.go`, not ported here), plus the TC
//! binding paths against a fake backend.

use super::*;
use core_ebpf_config::udp::UdpSessionScope;
use core_ebpf_config::udp_session::shard_index_for_addr_port;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::Mutex;

#[derive(Clone, Debug, PartialEq, Eq, Default)]
struct Assignment {
    socket_cookie: u64,
    interface_index: u32,
    shared: bool,
    mac: Option<[u8; 6]>,
    generation: u32,
    last_seen: u64,
}

impl TcAssignment for Assignment {
    fn last_seen_ns(&self) -> u64 {
        self.last_seen
    }
    fn set_last_seen_ns(&mut self, ns: u64) {
        self.last_seen = ns;
    }
    fn is_shared_path(&self) -> bool {
        self.shared
    }
    fn source_mac(&self) -> Option<[u8; 6]> {
        self.mac
    }
    fn socket_cookie(&self) -> u64 {
        self.socket_cookie
    }
}

/// Route handles are numbers; `closed` fails every pin (Go: a zero `TCBackend`).
#[derive(Default)]
struct Backend {
    closed: bool,
    next: AtomicU32,
    released: Mutex<Vec<u32>>,
    map: Mutex<Option<Assignment>>,
    acquired: AtomicUsize,
}

impl TcBackend for Backend {
    type Assignment = Assignment;
    type Return = u32;
    fn lookup_assignment(&self, _: SocketAddr, _: SocketAddr, _: u32) -> Result<Assignment, ClientStateError> {
        self.map.lock().unwrap().clone().ok_or(ClientStateError::Backend("no assignment".into()))
    }
    fn acquire_return_route(&self, _: SocketAddr, _: SocketAddr) -> Result<u32, ClientStateError> {
        if self.closed {
            return Err(ClientStateError::Backend("TC backend is closed".into()));
        }
        self.acquired.fetch_add(1, Ordering::SeqCst);
        Ok(self.next.fetch_add(1, Ordering::SeqCst) + 1)
    }
    fn acquire_reply_route(&self, original: &u32, _: SocketAddr) -> Result<u32, ClientStateError> {
        Ok(original + 1000)
    }
    fn release_return(&self, h: u32) {
        self.released.lock().unwrap().push(h);
    }
}

type Table = UdpClientTable<Assignment, u32>;

fn a(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn key(scope: UdpSessionScope, cookie: u64, index: u32) -> UdpSessionKey {
    UdpSessionKey { source: a("192.0.2.10:53000"), scope, socket_cookie: cookie, interface_index: index }
}

#[test]
fn test_udp_direct_binding() {
    let t = Table::default();
    let k = key(UdpSessionScope::LocalTc, 42, 0);
    let mac = [2, 0, 0, 0, 0, 1];
    t.set_direct_binding(&k, a("1.1.1.1:53"), &mac, 42);
    let s = t.load(&k).expect("client state was not created");
    assert!(s.redirect_binding(&a("1.1.1.1:53")).is_some());
    assert_eq!((s.source_mac_address(), s.process_socket_cookie()), (mac.to_vec(), 42));
}

#[test]
fn test_udp_direct_binding_cleanup_retains_assignment_identity() {
    let t = Table::default();
    let k = key(UdpSessionScope::SharedTc, 42, 17);
    let dest = a("[2001:db8::53]:443");
    let expected =
        Assignment { socket_cookie: 42, interface_index: 17, shared: true, mac: Some([0; 6]), ..Default::default() };
    let s = t.load_or_create(&k);
    s.write().bindings.set(
        dest,
        UdpRedirectBinding {
            tc_key_interface_index: 17,
            tc_key_valid: true,
            tc_assignment: Some(expected.clone()),
            ..Default::default()
        },
    );
    let c = t.delete_with_cleanup(&k, &s);
    assert_eq!(
        c.tc_assignments,
        vec![TcAssignmentCleanup { destination: dest, key_interface_index: 17, assignment: expected }]
    );
    assert!(s.is_closed() && t.load(&k).is_none());
}

#[test]
fn test_udp_client_state_replacement_keeps_new_bindings() {
    let t = Table::default();
    let k = key(UdpSessionScope::LocalTc, 0, 0);
    t.set_direct_binding(&k, a("1.1.1.1:53"), &[], 1);
    let old = t.load(&k).unwrap();
    old.write().nat_owned = true;
    let claimed = t.claim_nat_state(&k);
    assert!(!Arc::ptr_eq(&claimed, &old), "claim reused the previous generation");
    assert!(old.is_closed() && old.binding_count() == 0);
    assert!(claimed.redirect_binding(&a("1.1.1.1:53")).is_some(), "bindings moved to the new generation");
    t.set_direct_binding(&k, a("8.8.8.8:53"), &[], 2);
    let c = t.delete_with_cleanup(&k, &old);
    assert!(c.tc_assignments.is_empty());
    let current = t.load(&k).unwrap();
    assert!(Arc::ptr_eq(&current, &claimed), "stale cleanup removed the new NAT state");
    assert!(current.redirect_binding(&a("8.8.8.8:53")).is_some());
    // an unowned state is taken over in place
    let k2 = key(UdpSessionScope::LocalTc, 9, 0);
    t.set_direct_binding(&k2, a("1.1.1.1:53"), &[], 9);
    let unowned = t.load(&k2).unwrap();
    assert!(Arc::ptr_eq(&t.claim_nat_state(&k2), &unowned) && unowned.is_nat_owned());
}

#[test]
fn test_udp_client_table_separates_socket_cookies() {
    let t = Table::default();
    let (k1, k2) = (key(UdpSessionScope::LocalTc, 1, 0), key(UdpSessionScope::LocalTc, 2, 0));
    t.set_direct_binding(&k1, a("1.1.1.1:53"), &[], 1);
    t.set_direct_binding(&k2, a("1.1.1.1:53"), &[], 2);
    let (s1, s2) = (t.load(&k1).unwrap(), t.load(&k2).unwrap());
    assert!(!Arc::ptr_eq(&s1, &s2));
    assert_eq!((s1.process_socket_cookie(), s2.process_socket_cookie()), (1, 2));
}

#[test]
fn test_udp_cgroup_binding_lifecycle() {
    let t = Table::default();
    let k = key(UdpSessionScope::LocalCgroup, 42, 0);
    let dest = a("1.1.1.1:53");
    let redirect: IpAddr = "127.128.0.7".parse().unwrap();
    t.set_cgroup_binding(
        &k,
        OriginalDestination { destination: dest, connected_udp: true, socket_cookie: 42 },
        redirect,
    );
    let s = t.load(&k).unwrap();
    assert!(s.is_cgroup_data_plane());
    let (ck, orig) = t.cached_cgroup_original(k.source, redirect).unwrap();
    assert_eq!((ck, orig.socket_cookie), (k, 42));
    let b = s.redirect_binding(&dest).unwrap();
    assert_eq!((b.redirect_address, b.connected), (Some(redirect), true));
    assert_eq!(b.packet_info, source_packet_info(redirect));
    assert_eq!(t.delete(&k, &s), vec![redirect]);
    assert!(t.cached_cgroup_original(k.source, redirect).is_none());
}

#[test]
fn cgroup_reply_aliases_follow_the_claimed_generation_and_limit() {
    let t = Table::default();
    let k = key(UdpSessionScope::LocalCgroup, 42, 0);
    let redirect: IpAddr = "127.128.0.7".parse().unwrap();
    t.set_cgroup_binding(
        &k,
        OriginalDestination { destination: a("1.1.1.1:53"), connected_udp: false, socket_cookie: 42 },
        redirect,
    );
    let old = t.load(&k).unwrap();
    old.write().nat_owned = true;
    let claimed = t.claim_nat_state(&k);
    // the redirect index now points at the new generation
    assert!(t.cached_cgroup_original(k.source, redirect).is_some());
    assert!(!t.set_cgroup_reply_binding(&k, &old, a("8.8.8.8:53"), "127.128.0.8".parse().unwrap()));
    for i in 0..UDP_REPLY_ALIAS_LIMIT {
        let r: IpAddr = format!("127.129.0.{}", i + 1).parse().unwrap();
        assert!(t.set_cgroup_reply_binding(&k, &claimed, SocketAddr::new(r, 53), r));
    }
    assert!(!t.set_cgroup_reply_binding(&k, &claimed, a("9.9.9.9:53"), "127.130.0.1".parse().unwrap()));
    assert!(!claimed.has_address_family(true), "a spent alias budget offers no family");
    assert_eq!(t.delete(&k, &claimed).len(), 1 + UDP_REPLY_ALIAS_LIMIT as usize);
    assert!(t.cached_cgroup_original(k.source, redirect).is_none());
}

#[test]
fn test_udp_direct_reply_binding_checks_generation() {
    let t = Table::default();
    let k = key(UdpSessionScope::LocalTc, 0, 0);
    t.set_direct_binding(&k, a("1.1.1.1:53"), &[], 0);
    let s = t.load(&k).unwrap();
    assert!(t.set_direct_reply_binding(&k, &s, a("8.8.8.8:53")));
    assert!(s.redirect_binding(&a("8.8.8.8:53")).unwrap().reply_alias);
    assert!(t.set_direct_reply_binding(&k, &s, a("1.1.1.1:53")), "an existing binding counts");
    assert_eq!(s.reply_alias_count(), 1);
    t.delete(&k, &s);
    assert!(!t.set_direct_reply_binding(&k, &s, a("9.9.9.9:53")), "closed session was resurrected");
}

#[test]
fn test_udp_client_table_shards_spread_across_client_address() {
    let shards: std::collections::HashSet<usize> = (0..256u32)
        .map(|i| {
            let c = SocketAddr::new(std::net::Ipv4Addr::new(192, 168, (i >> 8) as u8, i as u8).into(), 51413);
            shard_index_for_addr_port(c, UDP_CLIENT_SHARD_COUNT)
        })
        .collect();
    assert!(shards.len() >= 2);
}

#[test]
fn test_udp_client_table_initial_bind_failure_cleans_up_unowned_state() {
    let t = Table::default();
    let closed = Backend { closed: true, ..Default::default() };
    let k = key(UdpSessionScope::LocalTc, 9001, 2);
    let client = a("192.0.2.25:53001");
    let dest = a("1.1.1.1:53");
    let asg = Assignment { socket_cookie: 9001, interface_index: 2, ..Default::default() };
    // 1. a failed first bind leaves no unowned empty state
    assert!(t.bind_tc_assignment(&k, &closed, client, dest, 0, &asg).is_err());
    assert!(t.load(&k).is_none() && t.count() == 0);
    // 2. an existing binding survives a failed bind of another destination
    t.set_direct_binding(&k, dest, &[], 9001);
    let existing = t.load(&k).unwrap();
    assert!(t.bind_tc_assignment(&k, &closed, client, a("8.8.8.8:53"), 0, &asg).is_err());
    let current = t.load(&k).unwrap();
    assert!(Arc::ptr_eq(&current, &existing) && t.count() == 1);
    assert!(current.redirect_binding(&dest).is_some());
    t.delete_with_cleanup(&k, &current);
    // 3. a NAT-claimed session without bindings is not evicted either
    let claimed = t.claim_nat_state(&k);
    assert!(t.bind_tc_assignment(&k, &closed, client, dest, 0, &asg).is_err());
    assert!(Arc::ptr_eq(&t.load(&k).unwrap(), &claimed));
    t.delete_with_cleanup(&k, &claimed);
}

#[test]
fn tc_assignment_binding_reuses_republishes_and_rejects_stale() {
    let t = Table::default();
    let be = Backend::default();
    let k = key(UdpSessionScope::LocalTc, 7, 3);
    let (client, dest) = (a("192.0.2.10:53000"), a("1.1.1.1:443"));
    let asg = Assignment { socket_cookie: 7, interface_index: 3, generation: 1, last_seen: 10, ..Default::default() };
    t.bind_tc_assignment(&k, &be, client, dest, 3, &asg).unwrap();
    let s = t.load(&k).unwrap();
    assert_eq!((be.acquired.load(Ordering::SeqCst), s.process_socket_cookie()), (1, 7));
    // a kernel activity refresh (LastSeenNS only) pins nothing again
    let seen = Assignment { last_seen: 99, ..asg.clone() };
    t.bind_tc_assignment(&k, &be, client, dest, 3, &seen).unwrap();
    assert_eq!(be.acquired.load(Ordering::SeqCst), 1);
    // a delayed batch carrying an older publication than the map's is stale
    *be.map.lock().unwrap() = Some(Assignment { generation: 3, ..asg.clone() });
    let old = Assignment { generation: 2, ..asg.clone() };
    assert_eq!(t.bind_tc_assignment(&k, &be, client, dest, 3, &old), Err(ClientStateError::AssignmentStale));
    assert!(t.load(&k).is_some(), "a stale batch keeps the bound session");
    // the map's own publication replaces the binding: new route first, then the old one released
    let newer = Assignment { generation: 3, last_seen: 5, ..asg.clone() };
    t.bind_tc_assignment(&k, &be, client, dest, 3, &newer).unwrap();
    assert_eq!((be.acquired.load(Ordering::SeqCst), be.released.lock().unwrap().clone()), (2, vec![1]));
    assert_eq!(s.redirect_binding(&dest).unwrap().tc_assignment, Some(newer.clone()));
    // a reply alias borrows a same-family return route
    assert!(t.set_direct_reply_binding(&k, &s, a("8.8.8.8:443")));
    s.retain_tc_reply_return(&be, a("8.8.8.8:443")).unwrap();
    assert!(s.redirect_binding(&a("8.8.8.8:443")).unwrap().has_tc_return);
    assert_eq!(s.retain_tc_reply_return(&be, a("9.9.9.9:443")), Err(ClientStateError::ReplyBindingMissing));
    assert!(t.set_direct_reply_binding(&k, &s, a("[2001:db8::1]:443")));
    assert_eq!(s.retain_tc_reply_return(&be, a("[2001:db8::1]:443")), Err(ClientStateError::NoRetainedReturn));
    // retiring hands back every pinned route and the keyed assignment
    let c = t.delete_with_cleanup(&k, &s);
    let mut returns = c.tc_returns.clone();
    returns.sort();
    assert_eq!(returns, vec![2, 1002]);
    assert_eq!(c.tc_assignments.len(), 1);
    assert_eq!(s.bind_tc_assignment(&be, client, dest, 3, &newer), Err(ClientStateError::SessionClosed));
}

#[test]
fn shared_path_tracks_the_source_mac() {
    let t = Table::default();
    let be = Backend::default();
    let k = key(UdpSessionScope::SharedTc, 0, 4);
    let (client, dest) = (a("192.0.2.10:53000"), a("1.1.1.1:443"));
    let asg = Assignment { shared: true, mac: Some([2, 0, 0, 0, 0, 9]), interface_index: 4, ..Default::default() };
    t.bind_tc_assignment(&k, &be, client, dest, 4, &asg).unwrap();
    let s = t.load(&k).unwrap();
    assert_eq!(s.source_mac_address(), vec![2, 0, 0, 0, 0, 9]);
    // a MAC change is a new publication: checked against the map, then pinned again
    let moved = Assignment { mac: Some([2, 0, 0, 0, 0, 10]), ..asg.clone() };
    *be.map.lock().unwrap() = Some(moved.clone());
    t.bind_tc_assignment(&k, &be, client, dest, 4, &moved).unwrap();
    assert_eq!(s.source_mac_address(), vec![2, 0, 0, 0, 0, 10]);
    assert_eq!(be.acquired.load(Ordering::SeqCst), 2, "a changed publication pins a new route");
}

#[test]
fn source_packet_info_matches_the_kernel_layout() {
    let v4 = source_packet_info("127.128.0.7".parse().unwrap());
    let v6 = source_packet_info("2001:db8::7".parse().unwrap());
    let w = std::mem::size_of::<usize>();
    if w == 8 {
        // CMSG_SPACE(12) = 32, CMSG_LEN(12) = 28; CMSG_SPACE(20) = 40, CMSG_LEN(20) = 36
        assert_eq!((v4.len(), v6.len()), (32, 40));
        assert_eq!(&v4[..8], &28u64.to_ne_bytes());
        assert_eq!(&v6[..8], &36u64.to_ne_bytes());
        assert_eq!(&v4[8..16], &[0i32.to_ne_bytes(), 8i32.to_ne_bytes()].concat()[..]);
        assert_eq!(&v4[16..32], &[0, 0, 0, 0, 127, 128, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&v6[12..16], &50i32.to_ne_bytes());
        assert_eq!(v6[16..32], "2001:db8::7".parse::<std::net::Ipv6Addr>().unwrap().octets());
    }
}

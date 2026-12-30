//! Behaviour inventory of the client state's TC binding paths against reF1nd/sing-box @ 8fcc403
//! `protocol/ebpf/udp_client_state.go` (docs/port-review-udp-nat-2.md, items C*), one test per
//! item with the Go lines it checks. The backend records every call so ordering (pin before
//! release) and "no call at all" are asserted, not inferred.

use super::*;
use core_ebpf_config::udp::UdpSessionScope;
use std::cell::{Cell, RefCell};

#[derive(Clone, Debug, PartialEq, Eq, Default)]
struct Asg {
    cookie: u64,
    gen: u64,
    shared: bool,
    mac: Option<[u8; 6]>,
    last_seen: u64,
}

impl TcAssignment for Asg {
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
        self.cookie
    }
}

#[derive(Default)]
struct Log {
    calls: RefCell<Vec<String>>,
    next: Cell<u32>,
    map: RefCell<Option<Asg>>,
    acquire_fails: Cell<bool>,
    reply_fails: Cell<bool>,
}

impl Log {
    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.calls.borrow_mut())
    }
}

impl TcBackend for Log {
    type Assignment = Asg;
    type Return = u32;
    fn lookup_assignment(&self, _: SocketAddr, d: SocketAddr, i: u32) -> Result<Asg, ClientStateError> {
        self.calls.borrow_mut().push(format!("lookup {d} {i}"));
        self.map.borrow().clone().ok_or(ClientStateError::Backend("lookup failed".into()))
    }
    fn acquire_return_route(&self, _: SocketAddr, d: SocketAddr) -> Result<u32, ClientStateError> {
        if self.acquire_fails.get() {
            self.calls.borrow_mut().push(format!("acquire {d} err"));
            return Err(ClientStateError::Backend("acquire failed".into()));
        }
        self.next.set(self.next.get() + 1);
        self.calls.borrow_mut().push(format!("acquire {d} {}", self.next.get()));
        Ok(self.next.get())
    }
    fn acquire_reply_route(&self, original: &u32, d: SocketAddr) -> Result<u32, ClientStateError> {
        if self.reply_fails.get() {
            return Err(ClientStateError::Backend("reply failed".into()));
        }
        self.next.set(self.next.get() + 1);
        self.calls.borrow_mut().push(format!("reply {original} {d} {}", self.next.get()));
        Ok(self.next.get())
    }
    fn release_return(&self, h: u32) {
        self.calls.borrow_mut().push(format!("release {h}"));
    }
}

type Table = UdpClientTable<Asg, u32>;

fn a(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn k() -> UdpSessionKey {
    UdpSessionKey {
        source: a("192.0.2.10:5000"),
        scope: UdpSessionScope::LocalTc,
        socket_cookie: 0,
        interface_index: 0,
    }
}

const CLIENT: &str = "192.0.2.10:5000";
const D1: &str = "1.1.1.1:53";

fn asg(gen: u64) -> Asg {
    Asg { cookie: 7, gen, ..Default::default() }
}

/// A table whose key has D1 bound to `asg(1)` at index 3 with return route 1.
fn bound() -> (Table, Log) {
    let t = Table::default();
    let b = Log::default();
    t.bind_tc_assignment(&k(), &b, a(CLIENT), a(D1), 3, &asg(1)).unwrap();
    assert_eq!(b.take(), vec!["acquire 1.1.1.1:53 1"]);
    (t, b)
}

// C1 — udp_client_state.go:306-316, 288-295: a bind of the current publication (same index,
// equal except LastSeenNS) on a binding holding a return route touches no backend.
#[test]
fn c1_current_publication_hits_without_backend() {
    let (t, b) = bound();
    let mut refreshed = asg(1);
    refreshed.last_seen = 99;
    t.bind_tc_assignment(&k(), &b, a(CLIENT), a(D1), 3, &refreshed).unwrap();
    assert!(b.take().is_empty());
    // another interface index is not the same publication (:289)
    *b.map.borrow_mut() = Some(asg(1));
    t.bind_tc_assignment(&k(), &b, a(CLIENT), a(D1), 4, &asg(1)).unwrap();
    assert_eq!(b.take(), vec!["lookup 1.1.1.1:53 4", "acquire 1.1.1.1:53 2", "release 1"]);
}

// C2 — udp_client_state.go:309-311: on the shared path with a valid source MAC the hit also
// needs the state's MAC to equal it; a MAC-less or non-shared assignment ignores the MAC.
#[test]
fn c2_shared_path_hit_needs_equal_mac() {
    let t = Table::default();
    let b = Log::default();
    let mut s1 = asg(1);
    s1.shared = true;
    s1.mac = Some([2, 0, 0, 0, 0, 1]);
    t.bind_tc_assignment(&k(), &b, a(CLIENT), a(D1), 0, &s1).unwrap();
    b.take();
    t.bind_tc_assignment(&k(), &b, a(CLIENT), a(D1), 0, &s1).unwrap();
    assert!(b.take().is_empty(), "same MAC: hit");
    // the state's MAC changed under it (a direct binding with another MAC, :278-280)
    t.set_direct_binding(&k(), a("8.8.8.8:53"), &[2, 0, 0, 0, 0, 9], 7);
    // the read-locked check misses; the write-locked recheck (:369-373) matches the publication
    // and only takes the assignment's MAC back, still without a backend call
    t.bind_tc_assignment(&k(), &b, a(CLIENT), a(D1), 0, &s1).unwrap();
    assert!(b.take().is_empty());
    assert_eq!(t.load(&k()).unwrap().source_mac_address(), vec![2, 0, 0, 0, 0, 1]);
}

// C3 — udp_client_state.go:363-367: the replace path on a closed state answers
// errTCUDPSessionClosed before any backend call.
#[test]
fn c3_closed_state_rejects_before_backend() {
    let (t, b) = bound();
    let s = t.load(&k()).unwrap();
    t.delete_with_cleanup(&k(), &s);
    assert_eq!(s.bind_tc_assignment(&b, a(CLIENT), a(D1), 3, &asg(2)), Err(ClientStateError::SessionClosed));
    assert!(b.take().is_empty());
}

// C4 — udp_client_state.go:377-386: a binding keyed by an earlier publication is checked against
// the map first: LastSeenNS is ignored, any other difference is ErrTCAssignmentStale, a lookup
// error is returned as is; none of them pins or releases.
#[test]
fn c4_stale_check_against_the_map() {
    let (t, b) = bound();
    let mut newer_in_map = asg(3);
    newer_in_map.last_seen = 5;
    *b.map.borrow_mut() = Some(newer_in_map);
    assert_eq!(t.bind_tc_assignment(&k(), &b, a(CLIENT), a(D1), 3, &asg(2)), Err(ClientStateError::AssignmentStale));
    assert_eq!(b.take(), vec!["lookup 1.1.1.1:53 3"]);
    *b.map.borrow_mut() = None;
    assert_eq!(
        t.bind_tc_assignment(&k(), &b, a(CLIENT), a(D1), 3, &asg(2)),
        Err(ClientStateError::Backend("lookup failed".into()))
    );
    assert_eq!(b.take(), vec!["lookup 1.1.1.1:53 3"]);
    // a failed bind keeps an owned / non-empty state (:335, :350)
    assert!(t.load(&k()).is_some());
    // the map's publication (LastSeenNS aside) goes through
    let mut in_map = asg(2);
    in_map.last_seen = 777;
    *b.map.borrow_mut() = Some(in_map);
    t.bind_tc_assignment(&k(), &b, a(CLIENT), a(D1), 3, &asg(2)).unwrap();
    assert_eq!(b.take(), vec!["lookup 1.1.1.1:53 3", "acquire 1.1.1.1:53 2", "release 1"]);
}

// C5 — udp_client_state.go:387-395: the new route is pinned before the old one is released; a
// failed pin releases nothing; replacing a reply alias gives its alias slot back.
#[test]
fn c5_pin_before_release_and_alias_slot() {
    let t = Table::default();
    let b = Log::default();
    t.set_direct_binding(&k(), a("8.8.8.8:53"), &[], 0);
    let s = t.load(&k()).unwrap();
    assert!(t.set_direct_reply_binding(&k(), &s, a(D1)));
    assert_eq!(s.reply_alias_count(), 1);
    b.acquire_fails.set(true);
    assert!(t.bind_tc_assignment(&k(), &b, a(CLIENT), a(D1), 0, &asg(1)).is_err());
    assert_eq!(b.take(), vec!["acquire 1.1.1.1:53 err"]);
    assert_eq!(s.reply_alias_count(), 1, "a failed pin changes nothing");
    b.acquire_fails.set(false);
    t.bind_tc_assignment(&k(), &b, a(CLIENT), a(D1), 0, &asg(1)).unwrap();
    assert_eq!(s.reply_alias_count(), 0);
    let v = s.redirect_binding(&a(D1)).unwrap();
    assert!(!v.reply_alias && v.tc_key_valid && v.has_tc_return);
}

// C6 — udp_client_state.go:396-405: the binding is replaced whole (redirect address, packet info
// and connected flag go), the cookie follows the assignment, the MAC only on the shared path.
#[test]
fn c6_replace_writes_cookie_mac_and_whole_binding() {
    let t = Table::default();
    let b = Log::default();
    t.set_cgroup_binding(
        &k(),
        OriginalDestination { destination: a(D1), socket_cookie: 5, connected_udp: true },
        "10.0.0.1".parse().unwrap(),
    );
    let mut x = asg(1);
    x.mac = Some([2, 0, 0, 0, 0, 4]);
    t.bind_tc_assignment(&k(), &b, a(CLIENT), a(D1), 0, &x).unwrap();
    let s = t.load(&k()).unwrap();
    let v = s.redirect_binding(&a(D1)).unwrap();
    assert_eq!((v.redirect_address, v.packet_info.len(), v.connected), (None, 0, false));
    assert_eq!(s.process_socket_cookie(), 7);
    assert!(s.source_mac_address().is_empty(), "not the shared path: MAC untouched");
}

// C7 — udp_client_state.go:326-338: the table half retries once when the state closed under it
// and answers errTCUDPSessionClosed after the second.
#[test]
fn c7_table_bind_retries_then_reports_closed() {
    let t = Table::default();
    let b = Log::default();
    // a closed state still registered (forced here; Go reaches it when a bind races a close)
    t.set_direct_binding(&k(), a(D1), &[], 0);
    let s = t.load(&k()).unwrap();
    s.write().closed = true;
    assert_eq!(t.bind_tc_assignment(&k(), &b, a(CLIENT), a(D1), 0, &asg(1)), Err(ClientStateError::SessionClosed));
    assert!(b.take().is_empty(), "both attempts stop at the closed check");
    assert!(t.load(&k()).is_some(), "SessionClosed does not run deleteIfUnownedEmpty (:332-334)");
}

// C8 — udp_client_state.go:335, 341-355: any other bind error removes the state only when it is
// still current, not NAT-owned, not closed and has no bindings or cgroup originals.
#[test]
fn c8_failed_bind_removes_only_unowned_empty_state() {
    let t = Table::default();
    let b = Log::default();
    b.acquire_fails.set(true);
    assert!(t.bind_tc_assignment(&k(), &b, a(CLIENT), a(D1), 0, &asg(1)).is_err());
    assert_eq!(t.count(), 0);
    let claimed = t.claim_nat_state(&k());
    assert!(t.bind_tc_assignment(&k(), &b, a(CLIENT), a(D1), 0, &asg(1)).is_err());
    assert!(Arc::ptr_eq(&t.load(&k()).unwrap(), &claimed), "NAT-owned survives");
    // a stale generation is never removed
    let other = Arc::new(UdpClientState::<Asg, u32>::default());
    assert!(!t.delete_if_unowned_empty(&k(), &other));
}

// C9 — udp_client_state.go:481-507: retainTCReplyReturn — closed, missing binding, already
// retained (no call), borrowed from a same-family original (netip Is4: an IPv4-mapped address is
// IPv6), or no such original.
#[test]
fn c9_retain_reply_return() {
    let (t, b) = bound();
    let s = t.load(&k()).unwrap();
    assert_eq!(s.retain_tc_reply_return(&b, a("9.9.9.9:53")), Err(ClientStateError::ReplyBindingMissing));
    assert!(t.set_direct_reply_binding(&k(), &s, a("9.9.9.9:53")));
    assert!(t.set_direct_reply_binding(&k(), &s, a("[::ffff:9.9.9.9]:53")));
    s.retain_tc_reply_return(&b, a("9.9.9.9:53")).unwrap();
    assert_eq!(b.take(), vec!["reply 1 9.9.9.9:53 2"]);
    s.retain_tc_reply_return(&b, a("9.9.9.9:53")).unwrap();
    assert!(b.take().is_empty(), "already retained");
    assert_eq!(
        s.retain_tc_reply_return(&b, a("[::ffff:9.9.9.9]:53")),
        Err(ClientStateError::NoRetainedReturn),
        "a mapped destination needs an IPv6 original"
    );
    b.reply_fails.set(true);
    assert!(t.set_direct_reply_binding(&k(), &s, a("8.8.4.4:53")));
    assert_eq!(s.retain_tc_reply_return(&b, a("8.8.4.4:53")), Err(ClientStateError::Backend("reply failed".into())));
    assert!(!s.redirect_binding(&a("8.8.4.4:53")).unwrap().has_tc_return);
    t.delete_with_cleanup(&k(), &s);
    assert_eq!(s.retain_tc_reply_return(&b, a("9.9.9.9:53")), Err(ClientStateError::SessionClosed));
}

// C10 — udp_client_state.go:494 (inferred difference, not observable): with several same-family
// originals Go borrows from whichever its map yields first after the inline first key; the port
// takes the earliest inserted. Both borrow from a retained original; only which one differs.
#[test]
fn c10_retain_picks_earliest_inserted_original() {
    let (t, b) = bound();
    t.bind_tc_assignment(&k(), &b, a(CLIENT), a("8.8.8.8:53"), 3, &asg(1)).unwrap();
    let s = t.load(&k()).unwrap();
    assert!(t.set_direct_reply_binding(&k(), &s, a("9.9.9.9:53")));
    b.take();
    s.retain_tc_reply_return(&b, a("9.9.9.9:53")).unwrap();
    assert_eq!(b.take(), vec!["reply 1 9.9.9.9:53 3"]);
}

// C11 — udp_client_state.go:515-520 + x/net v0.63.0 ipv6/control.go:89: IPv4-mapped redirect
// address -> no control message; IPv4 -> IP_PKTINFO; other IPv6 -> IPV6_PKTINFO.
#[test]
fn c11_source_packet_info_families() {
    assert!(source_packet_info("::ffff:10.0.0.2".parse().unwrap()).is_empty());
    let v4 = source_packet_info("10.0.0.2".parse().unwrap());
    let v6 = source_packet_info("fd00::1".parse().unwrap());
    let w = std::mem::size_of::<usize>();
    assert_eq!(i32::from_ne_bytes(v4[w + 4..w + 8].try_into().unwrap()), 8);
    assert_eq!(i32::from_ne_bytes(v6[w + 4..w + 8].try_into().unwrap()), 50);
    // the IPv4-compatible form (::a.b.c.d) is not mapped: To4() is nil for it
    assert!(!source_packet_info("::10.0.0.2".parse().unwrap()).is_empty());
}

// C12 — udp_client_state.go:444-479: retirement returns every pinned route and every keyed
// assignment, closes and empties the state, clears the cgroup data plane and alias count, and
// drops only redirect references that still point at this generation.
#[test]
fn c12_retire_returns_routes_and_assignments() {
    let (t, b) = bound();
    let s = t.load(&k()).unwrap();
    assert!(t.set_direct_reply_binding(&k(), &s, a("9.9.9.9:53")));
    s.retain_tc_reply_return(&b, a("9.9.9.9:53")).unwrap();
    assert!(t.set_cgroup_reply_binding(&k(), &s, a("8.8.8.8:53"), "10.0.0.1".parse().unwrap()));
    let c = t.delete_with_cleanup(&k(), &s);
    let mut returns = c.tc_returns.clone();
    returns.sort();
    assert_eq!(returns, vec![1, 2]);
    assert_eq!(c.tc_assignments.len(), 1);
    assert_eq!((c.tc_assignments[0].destination, c.tc_assignments[0].key_interface_index), (a(D1), 3));
    assert_eq!(c.cgroup_redirects, vec!["10.0.0.1".parse::<IpAddr>().unwrap()]);
    assert!(s.is_closed() && s.binding_count() == 0 && !s.is_cgroup_data_plane() && s.reply_alias_count() == 0);
    assert!(t.cached_cgroup_original(a(CLIENT), "10.0.0.1".parse().unwrap()).is_none());
    assert!(b.take().iter().all(|c| !c.starts_with("release")), "the inbound releases, not retireState");
}

// C13 — udp_client_state.go:162-169, 400-405 (Go quirk, mirrored): a cgroup reply alias written
// over a TC binding replaces it without releasing its pinned route — the handle is dropped with
// the old binding (Go overwrites the struct). The differential test checks the pin stays counted.
#[test]
fn c13_alias_over_tc_binding_drops_handle_unreleased() {
    let (t, b) = bound();
    let s = t.load(&k()).unwrap();
    assert!(t.set_cgroup_reply_binding(&k(), &s, a(D1), "10.0.0.1".parse().unwrap()));
    assert!(b.take().is_empty());
    let v = s.redirect_binding(&a(D1)).unwrap();
    assert!(v.reply_alias && !v.has_tc_return && !v.tc_key_valid);
    assert!(t.delete_with_cleanup(&k(), &s).tc_returns.is_empty());
}

// C14 — udp_client_state.go:155-178, 409-430: reply aliases stop at udpReplyAliasLimit (64); a
// cgroup alias counts even when written over an existing alias, a direct one only when new.
#[test]
fn c14_alias_limit() {
    let t = Table::default();
    t.set_direct_binding(&k(), a(D1), &[], 0);
    let s = t.load(&k()).unwrap();
    let r: IpAddr = "10.0.0.1".parse().unwrap();
    let n = (0..70).filter(|_| t.set_cgroup_reply_binding(&k(), &s, a("8.8.8.8:53"), r)).count();
    assert_eq!((n, s.reply_alias_count()), (64, 64));
    assert!(t.set_direct_reply_binding(&k(), &s, a(D1)), "an existing binding still answers true");
    assert!(!t.set_direct_reply_binding(&k(), &s, a("9.9.9.9:53")));
    assert!(!s.has_address_family(true), "hasAddressFamily is false once the budget is spent (:532)");
}

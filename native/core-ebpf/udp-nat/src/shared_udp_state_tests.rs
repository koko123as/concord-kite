//! SU1–SU10 of [`super`] (sing-box reF1nd @e04d310 `protocol/ebpf/shared_rewrite_udp_state.go`).

use super::*;
use core_ebpf_config::udp::UdpSessionScope;

/// A stand-in flow handle (`*ECommon.SharedPacketRewriteFlowHandle`).
type Flow = u32;
type Table = SharedUdpClientTable<Flow>;

fn a(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn key(port: u16) -> UdpSessionKey {
    UdpSessionKey {
        source: SocketAddr::from(([10, 0, 0, 2], port)),
        scope: UdpSessionScope::SharedRewrite,
        socket_cookie: 0,
        interface_index: 4,
    }
}

fn original(destination: &str, connected: bool) -> SharedOriginal {
    SharedOriginal { destination: Some(a(destination)), connected_udp: connected, source_mac: Vec::new() }
}

fn reference(k: &UdpSessionKey, token: &str) -> RedirectReference {
    RedirectReference { client: k.source, address: ip(token) }
}

/// SU1 — shared_rewrite_udp_state.go:65-84
#[test]
fn su1_registry_access() {
    let t = Table::default();
    let k = key(5000);
    assert_eq!(t.count(), 0);
    assert!(t.load(&k).is_none());
    let s = t.load_or_create(&k);
    assert!(!s.is_nat_owned());
    assert!(s.read().bindings.is_empty() && s.read().originals.is_empty());
    assert!(Arc::ptr_eq(&t.load_or_create(&k), &s));
    assert!(t.current(&k, &s));
    assert_eq!(t.count(), 1);
}

/// SU2 — :86-126
#[test]
fn su2_claim_nat_state_generations() {
    let t = Table::default();
    let k = key(5001);
    // missing: a NAT-owned state
    let first = t.claim_nat_state(&k);
    assert!(first.is_nat_owned());
    // a state the datagram path created is claimed in place
    let k2 = key(5002);
    let created = t.load_or_create(&k2);
    let claimed = t.claim_nat_state(&k2);
    assert!(Arc::ptr_eq(&created, &claimed) && claimed.is_nat_owned());
    // a NAT-owned state is replaced; the new generation takes what the old one held
    let mut o = original("1.1.1.1:53", false);
    o.source_mac = vec![2, 0, 0, 0, 0, 1];
    let (_, installed) = t.set_shared_binding(&k, o, ip("198.18.0.1"), Some(7));
    assert!(installed);
    first.set_connected(true, a("1.1.1.1:53"));
    t.set_shared_reply_binding(&k, &first, original("8.8.8.8:53", false), ip("198.19.0.2"), Some(8));
    let next = t.claim_nat_state(&k);
    assert!(!Arc::ptr_eq(&first, &next) && next.is_nat_owned());
    assert!(t.current(&k, &next));
    {
        let n = next.read();
        assert_eq!((n.bindings.len(), n.originals.len(), n.reply_alias_count), (2, 2, 1));
        assert!(n.connected && n.connected_destination == Some(a("1.1.1.1:53")));
        assert_eq!(n.source_mac, vec![2, 0, 0, 0, 0, 1]);
        assert_eq!(n.connected_binding.as_ref().map(|b| b.address), Some(ip("198.18.0.1")));
        let o = first.read();
        assert!(o.bindings.is_empty() && o.originals.is_empty() && o.connected_binding.is_none());
        assert_eq!(o.reply_alias_count, 0);
    }
    // the token index follows the new generation
    assert!(t.indexes(&reference(&k, "198.18.0.1"), &k, &next));
    assert!(t.indexes(&reference(&k, "198.19.0.2"), &k, &next));
    assert_eq!(t.cached_packet_state(k.source, ip("198.18.0.1")).map(|c| c.key), Some(k));
}

/// SU3 — :128-160
#[test]
fn su3_cached_packet_state() {
    let t = Table::default();
    let k = key(5003);
    assert!(t.cached_packet_state(k.source, ip("198.18.0.1")).is_none());
    t.set_shared_binding(&k, original("1.1.1.1:53", false), ip("198.18.0.1"), Some(1));
    let c = t.cached_packet_state(k.source, ip("198.18.0.1")).expect("loaded");
    assert_eq!(c.key, k);
    assert_eq!(c.original.shared_flow, Some(1));
    assert_eq!(c.original.original.destination, Some(a("1.1.1.1:53")));
    assert!(c.binding_ready);
    assert_eq!(t.cached_original(k.source, ip("198.18.0.1")).map(|o| o.shared_flow), Some(Some(1)));
    // another client's token is not this session's
    assert!(t.cached_packet_state(a("10.0.0.3:5003"), ip("198.18.0.1")).is_none());
    // the destination rebound to another token: the old token's original is gone with it
    t.set_shared_binding(&k, original("1.1.1.1:53", false), ip("198.18.0.9"), Some(2));
    assert!(t.cached_packet_state(k.source, ip("198.18.0.1")).is_none());
    // the binding's connectedness differs from the original's: loaded, not ready
    let state = t.load(&k).unwrap();
    {
        let mut s = state.write();
        let o = s.originals.get(&ip("198.18.0.9")).cloned().unwrap();
        let mut o2 = o.clone();
        o2.original.connected_udp = true;
        s.originals.set(ip("198.18.0.9"), o2);
    }
    let c = t.cached_packet_state(k.source, ip("198.18.0.9")).expect("loaded");
    assert!(!c.binding_ready);
    // a removed generation is not loaded
    t.delete(&k, &state);
    assert!(t.cached_packet_state(k.source, ip("198.18.0.9")).is_none());
}

/// SU4 — :275-323, :63
#[test]
fn su4_set_client_binding_installs() {
    let t = Table::default();
    let k = key(5004);
    let mut o = original("1.1.1.1:53", false);
    o.source_mac = vec![2, 0, 0, 0, 0, 2];
    assert_eq!(t.set_shared_binding(&k, o.clone(), ip("198.18.0.1"), Some(1)), (Vec::new(), true));
    // the same token, connectedness and kind: no change
    assert_eq!(t.set_shared_binding(&k, o, ip("198.18.0.1"), Some(1)), (Vec::new(), false));
    let s = t.load(&k).unwrap();
    let b = s.read().bindings.get(&a("1.1.1.1:53")).cloned().unwrap();
    assert_eq!(b.packet_info, source_packet_info(ip("198.18.0.1")));
    assert_eq!((b.connected, b.reply_alias, b.shared_flow), (false, false, Some(1)));
    assert_eq!(b.reference, reference(&k, "198.18.0.1"));
    assert_eq!(s.source_mac_address(), vec![2, 0, 0, 0, 0, 2]);
    // an empty source MAC keeps the recorded one
    t.set_shared_binding(&k, original("1.0.0.1:53", false), ip("198.18.0.2"), None);
    assert_eq!(s.source_mac_address(), vec![2, 0, 0, 0, 0, 2]);
    // the connected destination's binding is refreshed
    s.set_connected(true, a("1.1.1.1:53"));
    t.set_shared_binding(&k, original("1.1.1.1:53", true), ip("198.18.0.3"), Some(3));
    assert_eq!(s.read().connected_binding.as_ref().map(|b| (b.address, b.connected)), Some((ip("198.18.0.3"), true)));
    // aliases are counted up to the limit; a 65th new alias is refused; an alias made a plain
    // binding gives its slot back
    for n in 0..SHARED_UDP_REPLY_ALIAS_LIMIT {
        let dest = format!("9.9.{}.{}:53", n / 200, n % 200 + 1);
        let (_, installed) = t.set_shared_reply_binding(&k, &s, original(&dest, false), ip("198.19.0.1"), None);
        assert!(installed, "alias {n}");
    }
    assert_eq!(s.read().reply_alias_count, SHARED_UDP_REPLY_ALIAS_LIMIT);
    assert!(!t.set_shared_reply_binding(&k, &s, original("7.7.7.7:53", false), ip("198.19.0.1"), None).1);
    assert!(s.read().bindings.get(&a("7.7.7.7:53")).is_none());
    let (_, installed) = t.set_shared_binding(&k, original("9.9.0.1:53", false), ip("198.19.0.1"), None);
    assert!(installed);
    assert_eq!(s.read().reply_alias_count, SHARED_UDP_REPLY_ALIAS_LIMIT - 1);
}

/// SU5 — :324-351, :411-429
#[test]
fn su5_token_references_and_releases() {
    let t = Table::default();
    let (k, k2) = (key(5005), key(5006));
    t.set_shared_binding(&k, original("1.1.1.1:53", false), ip("198.18.0.1"), Some(1));
    t.set_shared_binding(&k, original("1.0.0.1:53", false), ip("198.18.0.1"), Some(1));
    let r1 = reference(&k, "198.18.0.1");
    assert_eq!(t.redirect_references(&r1), 2);
    // a connected binding retains nothing
    t.set_shared_binding(&k2, original("1.1.1.1:53", true), ip("198.18.0.5"), Some(5));
    assert_eq!(t.redirect_references(&reference(&k2, "198.18.0.5")), 0);
    // rebinding one destination: one reference released, not the last, nothing handed back; the
    // old token is still used by the other binding, so its original and index stay
    let (released, installed) = t.set_shared_binding(&k, original("1.1.1.1:53", false), ip("198.18.0.2"), Some(2));
    assert!(installed && released.is_empty());
    assert_eq!(t.redirect_references(&r1), 1);
    let s = t.load(&k).unwrap();
    assert!(s.read().originals.get(&ip("198.18.0.1")).is_some());
    assert!(t.indexes(&r1, &k, &s));
    assert!(t.indexes(&reference(&k, "198.18.0.2"), &k, &s));
    // rebinding the other: the last reference goes, its flow comes back; the unused token loses
    // its original and its index entry
    let (released, _) = t.set_shared_binding(&k, original("1.0.0.1:53", false), ip("198.18.0.3"), Some(3));
    assert_eq!(released, vec![RedirectRelease { reference: Some(r1), shared_flow: Some(1) }]);
    assert_eq!(t.redirect_references(&r1), 0);
    assert!(s.read().originals.get(&ip("198.18.0.1")).is_none());
    assert!(!t.indexes(&r1, &k, &s));
    // the plain form reports only the released address
    assert_eq!(t.set_binding(&k, a("1.0.0.1:53"), ip("198.18.0.4"), false), vec![ip("198.18.0.3")]);
    // a connected binding replaced by another releases nothing
    assert!(t.set_binding(&k2, a("1.1.1.1:53"), ip("198.18.0.6"), true).is_empty());
}

/// SU6 — :162-273
#[test]
fn su6_binding_entry_points() {
    let t = Table::default();
    let k = key(5007);
    // the plain and shared forms create the session
    assert!(t.set_binding(&k, a("1.1.1.1:53"), ip("198.18.0.1"), false).is_empty());
    assert_eq!(t.count(), 1);
    let s = t.load(&k).unwrap();
    assert_eq!(s.read().originals.get(&ip("198.18.0.1")).map(|o| o.shared_flow), Some(None));
    // a reply alias goes only into the current generation
    let stale = Arc::new(SharedUdpClientState::default());
    assert_eq!(t.set_reply_binding(&k, &stale, a("8.8.8.8:53"), ip("198.19.0.1")), (Vec::new(), false));
    assert!(!t.set_shared_reply_binding(&k, &stale, original("8.8.8.8:53", false), ip("198.19.0.1"), Some(9)).1);
    assert!(s.read().bindings.get(&a("8.8.8.8:53")).is_none());
    assert_eq!(t.set_reply_binding(&k, &s, a("8.8.8.8:53"), ip("198.19.0.1")), (Vec::new(), true));
    let b = s.read().bindings.get(&a("8.8.8.8:53")).cloned().unwrap();
    assert!(b.reply_alias && !b.connected && b.shared_flow.is_none());
    let (_, installed) = t.set_shared_reply_binding(&k, &s, original("8.8.4.4:53", false), ip("198.19.0.2"), Some(9));
    assert!(installed);
    assert_eq!(s.read().bindings.get(&a("8.8.4.4:53")).and_then(|b| b.shared_flow), Some(9));
    // no session for a reply alias: nothing is created
    assert_eq!(t.set_reply_binding(&key(5008), &s, a("8.8.8.8:53"), ip("198.19.0.1")), (Vec::new(), false));
    assert_eq!(t.count(), 1);
}

/// SU7 — :363-409
#[test]
fn su7_delete_retires_the_state() {
    let t = Table::default();
    let k = key(5009);
    let s = t.claim_nat_state(&k);
    t.set_shared_binding(&k, original("1.1.1.1:53", false), ip("198.18.0.1"), Some(1));
    t.set_shared_binding(&k, original("1.0.0.1:53", true), ip("198.18.0.2"), Some(2));
    t.set_shared_reply_binding(&k, &s, original("8.8.8.8:53", false), ip("198.19.0.1"), Some(3));
    s.set_connected(true, a("1.1.1.1:53"));
    let released = t.delete_shared(&k, &s);
    // the unconnected bindings' last references come back with their flows
    assert_eq!(
        released,
        vec![
            RedirectRelease { reference: Some(reference(&k, "198.18.0.1")), shared_flow: Some(1) },
            RedirectRelease { reference: Some(reference(&k, "198.19.0.1")), shared_flow: Some(3) },
        ]
    );
    assert_eq!(t.count(), 0);
    assert!(!t.indexes(&reference(&k, "198.18.0.1"), &k, &s));
    assert!(!t.indexes(&reference(&k, "198.18.0.2"), &k, &s));
    {
        let r = s.read();
        assert!(r.bindings.is_empty() && r.originals.is_empty() && r.connected_binding.is_none());
        assert_eq!(r.reply_alias_count, 0);
    }
    // a generation that is no longer current is still retired, and the current one stays
    let current = t.claim_nat_state(&k);
    let old = Arc::new(SharedUdpClientState::default());
    {
        let mut w = old.write();
        let b = SharedRedirectBinding {
            address: ip("198.18.0.7"),
            packet_info: Vec::new(),
            connected: false,
            reference: reference(&k, "198.18.0.7"),
            shared_flow: Some(7),
            reply_alias: false,
        };
        w.bindings.set(a("2.2.2.2:53"), b);
    }
    t.set_binding(&key(5010), a("2.2.2.2:53"), ip("198.18.0.7"), false);
    assert!(t.delete(&k, &old).is_empty(), "another client's reference is not this one's");
    assert!(old.read().bindings.is_empty());
    assert!(t.current(&k, &current));
}

/// SU8 — :431-442
#[test]
fn su8_redirect_binding() {
    let t = Table::default();
    let k = key(5011);
    let s = t.claim_nat_state(&k);
    assert!(s.redirect_binding(a("1.1.1.1:53")).is_none());
    t.set_shared_binding(&k, original("1.1.1.1:53", true), ip("198.18.0.1"), Some(1));
    t.set_shared_binding(&k, original("1.0.0.1:53", false), ip("198.18.0.2"), Some(2));
    assert_eq!(s.redirect_binding(a("1.0.0.1:53")).map(|b| b.address), Some(ip("198.18.0.2")));
    // connected: the connected binding answers every destination
    s.set_connected(true, a("1.1.1.1:53"));
    assert_eq!(s.redirect_binding(a("1.0.0.1:53")).map(|b| b.address), Some(ip("198.18.0.1")));
    // connected without a cached binding: the connected destination's binding
    s.write().connected_binding = None;
    assert_eq!(s.redirect_binding(a("9.9.9.9:53")).map(|b| b.address), Some(ip("198.18.0.1")));
}

/// SU9 — :444-456
#[test]
fn su9_reply_template() {
    let t = Table::default();
    let k = key(5012);
    let s = t.claim_nat_state(&k);
    assert!(s.reply_template(a("8.8.8.8:53"), false).is_none());
    t.set_shared_binding(&k, original("1.1.1.1:53", false), ip("198.18.0.1"), None);
    t.set_shared_binding(&k, original("1.0.0.1:53", false), ip("198.18.0.2"), Some(2));
    t.set_shared_binding(&k, original("[2001:db8::1]:53", false), ip("fd00::1"), Some(6));
    assert_eq!(s.reply_template(a("8.8.8.8:53"), false).map(|b| b.address), Some(ip("198.18.0.1")));
    assert_eq!(s.reply_template(a("8.8.8.8:53"), true).map(|b| b.address), Some(ip("198.18.0.2")));
    assert_eq!(s.reply_template(a("[2001:db8::8]:53"), true).map(|b| b.address), Some(ip("fd00::1")));
    s.write().reply_alias_count = SHARED_UDP_REPLY_ALIAS_LIMIT;
    assert!(s.reply_template(a("8.8.8.8:53"), false).is_none());
}

/// SU10 — :458-487
#[test]
fn su10_connection_and_source_mac() {
    let t = Table::default();
    let k = key(5013);
    let s = t.claim_nat_state(&k);
    assert!(!s.is_connected() && s.source_mac_address().is_empty());
    // connected to an unbound destination: no connected binding
    s.set_connected(true, a("1.1.1.1:53"));
    assert!(s.is_connected() && s.read().connected_binding.is_none());
    t.set_shared_binding(&k, original("1.1.1.1:53", true), ip("198.18.0.1"), Some(1));
    s.set_connected(true, a("1.1.1.1:53"));
    assert_eq!(s.read().connected_binding.as_ref().map(|b| b.address), Some(ip("198.18.0.1")));
    s.set_connected(false, a("1.1.1.1:53"));
    let r = s.read();
    assert!(!r.connected && r.connected_destination.is_none() && r.connected_binding.is_none());
    drop(r);
    let mut o = original("1.1.1.1:53", false);
    o.source_mac = vec![1, 2, 3, 4, 5, 6];
    t.set_shared_binding(&k, o, ip("198.18.0.2"), None);
    let mut mac = s.source_mac_address();
    mac[0] = 9;
    assert_eq!(s.source_mac_address(), vec![1, 2, 3, 4, 5, 6]);
}

/// Upstream `TestSharedUDPClientTableSeparatesIngressInterfaces` (udp_state_test.go:138-158):
/// one client on two ingress interfaces is two sessions, and the token index names the session
/// of the interface the token was bound on.
#[test]
fn go_shared_udp_client_table_separates_ingress_interfaces() {
    let t = Table::default();
    let client = a("192.0.2.10:53000");
    let destination = a("1.1.1.1:53");
    let (first_token, second_token) = (ip("127.128.0.1"), ip("127.128.0.2"));
    let on = |interface_index| UdpSessionKey {
        source: client,
        scope: UdpSessionScope::SharedRewrite,
        socket_cookie: 0,
        interface_index,
    };
    let (first, second) = (on(10), on(20));
    t.set_binding(&first, destination, first_token, false);
    t.set_binding(&second, destination, second_token, false);
    assert!(t.load(&first).is_some(), "first ingress session is missing");
    assert!(t.load(&second).is_some(), "second ingress session is missing");
    assert_eq!(t.count(), 2);
    let cached = t.cached_packet_state(client, second_token).expect("loaded");
    assert_eq!(cached.key, second, "the token index selected the wrong ingress session");
    assert_eq!(t.cached_packet_state(client, first_token).expect("loaded").key, first);
}

/// Upstream `TestSharedUDPClientStateReplacementKeepsNewBindings` (udp_state_test.go:160-182):
/// a NAT-owned generation replaced by `claimNATState` and then cleaned up late (`deleteShared`
/// with the old generation) leaves the new generation and its new binding in place.
#[test]
fn go_shared_udp_client_state_replacement_keeps_new_bindings() {
    let t = Table::default();
    let k = UdpSessionKey {
        source: a("192.0.2.10:53000"),
        scope: UdpSessionScope::SharedRewrite,
        socket_cookie: 0,
        interface_index: 10,
    };
    let destination = a("1.1.1.1:53");
    t.set_binding(&k, destination, ip("127.0.0.1"), false);
    let old = t.load(&k).expect("the first generation");
    old.write().nat_owned = true;
    let claimed = t.claim_nat_state(&k);
    assert!(!Arc::ptr_eq(&claimed, &old), "the claim reused the previous generation");
    let new_token = ip("127.0.0.2");
    t.set_binding(&k, destination, new_token, false);
    t.delete_shared(&k, &old);
    let current = t.load(&k).expect("the stale cleanup removed the new NAT state");
    assert!(Arc::ptr_eq(&current, &claimed), "the stale cleanup removed the new NAT state");
    let binding = current.redirect_binding(destination).expect("the stale cleanup removed the new binding");
    assert_eq!(binding.address, new_token);
}

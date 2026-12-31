//! Tests of `cgroup_socket.rs` (S1–S8) against sing-ebpf 57b271b `internal/core/cgroup_socket.go`,
//! `cgroup_abi.go` and `redirect_address.go`, over an in-memory map set.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};

use super::*;

#[derive(Default)]
struct Fake {
    maps: RefCell<HashMap<(u8, ListenerKey), OriginalDst>>,
    flows: RefCell<Vec<UdpFlowKey>>,
    tokens: RefCell<HashMap<u64, ListenerKey>>,
    reverse: RefCell<HashMap<ListenerKey, UdpTokenReverseValue>>,
    peers: RefCell<HashMap<u64, UdpPeerValue>>,
    peer_map: bool,
    flow_map: bool,
    /// fail the n-th update (1-based) of this map with this errno
    fail_update: RefCell<Vec<(SocketMap, i32)>>,
    fail_lookup: RefCell<Vec<(SocketMap, i32)>>,
    /// atomic lookup-and-delete unsupported
    no_consume: bool,
    /// run when a token is verified (to change it between the two checks)
    on_token: RefCell<Option<Box<dyn FnMut(&Fake)>>>,
    token_calls: RefCell<u32>,
}

fn id(m: SocketMap) -> u8 {
    m as u8
}

impl Fake {
    fn put(&self, m: SocketMap, k: ListenerKey, v: OriginalDst) {
        self.maps.borrow_mut().insert((id(m), k), v);
    }
    fn get(&self, m: SocketMap, k: &ListenerKey) -> Option<OriginalDst> {
        self.maps.borrow().get(&(id(m), *k)).copied()
    }
    fn take_fail(list: &RefCell<Vec<(SocketMap, i32)>>, m: SocketMap) -> Option<Errno> {
        let mut l = list.borrow_mut();
        let i = l.iter().position(|(x, _)| *x == m)?;
        Some(Errno(l.remove(i).1))
    }
}

impl CgroupSocketMaps for Fake {
    fn lookup(&self, map: SocketMap, key: &ListenerKey) -> Result<OriginalDst, Errno> {
        if let Some(e) = Self::take_fail(&self.fail_lookup, map) {
            return Err(e);
        }
        self.get(map, key).ok_or(Errno(libc::ENOENT))
    }
    fn consume(
        &self,
        map: SocketMap,
        key: &ListenerKey,
        support: &CommandSupport,
    ) -> Result<(bool, OriginalDst), Errno> {
        let mut v = OriginalDst::default();
        let consumed = core_ebpf_maps::consume_map_element_with(support, |cmd| {
            if cmd == core_ebpf_maps::sys::BPF_MAP_LOOKUP_AND_DELETE_ELEM {
                if self.no_consume {
                    return Err(Errno(libc::EINVAL));
                }
                v = self.maps.borrow_mut().remove(&(id(map), *key)).ok_or(Errno(libc::ENOENT))?;
                return Ok(());
            }
            v = CgroupSocketMaps::lookup(self, map, key)?;
            Ok(())
        })?;
        Ok((consumed, v))
    }
    fn update(&self, map: SocketMap, key: &ListenerKey, value: &OriginalDst, flags: u64) -> Result<(), Errno> {
        if let Some(e) = Self::take_fail(&self.fail_update, map) {
            return Err(e);
        }
        if flags == BPF_NOEXIST && self.get(map, key).is_some() {
            return Err(Errno(libc::EEXIST));
        }
        self.put(map, *key, *value);
        Ok(())
    }
    fn delete(&self, map: SocketMap, key: &ListenerKey) -> Result<(), Errno> {
        self.maps.borrow_mut().remove(&(id(map), *key)).map(|_| ()).ok_or(Errno(libc::ENOENT))
    }
    fn has_flow_map(&self) -> bool {
        self.flow_map
    }
    fn delete_flow(&self, key: &UdpFlowKey) -> Result<(), Errno> {
        self.flows.borrow_mut().push(*key);
        Ok(())
    }
    fn has_peer_map(&self) -> bool {
        self.peer_map
    }
    fn token_reverse(&self, key: &ListenerKey) -> Result<UdpTokenReverseValue, Errno> {
        self.reverse.borrow().get(key).copied().ok_or(Errno(libc::ENOENT))
    }
    fn token(&self, cookie: u64) -> Result<ListenerKey, Errno> {
        *self.token_calls.borrow_mut() += 1;
        if let Some(f) = self.on_token.borrow_mut().as_mut() {
            f(self);
        }
        self.tokens.borrow().get(&cookie).copied().ok_or(Errno(libc::ENOENT))
    }
    fn peer(&self, cookie: u64) -> Result<UdpPeerValue, Errno> {
        self.peers.borrow().get(&cookie).copied().ok_or(Errno(libc::ENOENT))
    }
    fn recovery_source(&self) -> Option<&dyn ScanSource<ListenerKey, OriginalDst>> {
        Some(self)
    }
}

/// The recovery map as a scan source (batch unsupported: the per-key iterator in key order).
impl ScanSource<ListenerKey, OriginalDst> for Fake {
    fn batch_lookup(
        &self,
        _: &mut core_ebpf_maps::BatchCursor,
        _: &mut [ListenerKey],
        _: &mut [OriginalDst],
    ) -> (u32, Result<(), Errno>) {
        (0, Err(Errno(libc::EINVAL)))
    }
    fn next_key(&self, current: Option<&ListenerKey>, next: &mut ListenerKey) -> Result<(), Errno> {
        let ordered: BTreeMap<[u8; 20], ListenerKey> = self
            .maps
            .borrow()
            .keys()
            .filter(|(m, _)| *m == id(SocketMap::UdpRecovery))
            .map(|(_, k)| (bytes(k), *k))
            .collect();
        let found = match current {
            None => ordered.values().next(),
            Some(c) => ordered.range(bytes(c)..).map(|(_, v)| v).find(|k| *k != c),
        };
        *next = *found.ok_or(Errno(libc::ENOENT))?;
        Ok(())
    }
    fn lookup(&self, key: &ListenerKey, value: &mut OriginalDst) -> Result<(), Errno> {
        *value = self.get(SocketMap::UdpRecovery, key).ok_or(Errno(libc::ENOENT))?;
        Ok(())
    }
}

fn bytes(k: &ListenerKey) -> [u8; 20] {
    let mut b = [0u8; 20];
    b[0] = k.family;
    b[1] = k.protocol;
    b[2..4].copy_from_slice(&k.listener_port.to_be_bytes());
    b[4..].copy_from_slice(&k.token_addr);
    b
}

fn sa(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn dst(addr: &str, cookie: u64) -> OriginalDst {
    let a = sa(addr);
    let (family, addr) = encode_address(a.ip());
    OriginalDst { family, protocol: PROTOCOL_UDP, port: a.port(), addr, socket_cookie: cookie, ..Default::default() }
}

fn state() -> CgroupSocketState {
    CgroupSocketState {
        redirect_ipv4: Some((Ipv4Addr::new(127, 128, 0, 0), 10)),
        redirect_ipv6: Some("fd00:1::".parse().unwrap()),
        udp_redirect_capacity: 65536,
        ..Default::default()
    }
}

// ---- S8 helpers (cgroup_abi.go) ----

/// cgroup_abi.go:281-289 / :307-321: an IPv4-mapped listener is keyed as IPv4.
#[test]
fn s8_listener_key_unmaps_and_keeps_host_order_port() {
    let k = make_listener_lookup_key(PROTOCOL_TCP, sa("[::ffff:127.1.2.3]:7890"));
    assert_eq!((k.family, k.protocol, k.listener_port), (FAMILY_IPV4, PROTOCOL_TCP, 7890));
    assert_eq!(&k.token_addr[..4], &[127, 1, 2, 3]);
    assert_eq!(&k.token_addr[4..], &[0; 12]);
    let k6 = make_listener_lookup_key(PROTOCOL_UDP, sa("[fd00::5]:53"));
    assert_eq!(k6.family, FAMILY_IPV6);
}

/// cgroup_abi.go:239-254: family check, unmap, connected flag, cookie.
#[test]
fn s8_original_destination_from_value() {
    let mut v = dst("[::ffff:1.2.3.4]:443", 9);
    v.family = FAMILY_IPV6;
    v.addr = "::ffff:1.2.3.4".parse::<Ipv6Addr>().unwrap().octets();
    v.flags = ORIGINAL_DST_FLAG_CONNECTED_UDP;
    let o = original_destination_from_value(&v).unwrap();
    assert_eq!(o, OriginalDestination { destination: sa("1.2.3.4:443"), connected_udp: true, socket_cookie: 9 });
    v.family = 7;
    assert_eq!(original_destination_from_value(&v).unwrap_err().message, "invalid original destination family: 7");
}

/// cgroup_abi.go:256-279
#[test]
fn s8_original_from_udp_peer_validates() {
    let peer = UdpPeerValue { family: FAMILY_IPV4, protocol: PROTOCOL_UDP, port: 53, addr: dst("8.8.8.8:53", 0).addr };
    let v = original_destination_from_udp_peer(5, &peer).unwrap();
    assert_eq!((v.flags, v.socket_cookie, v.protocol), (ORIGINAL_DST_FLAG_CONNECTED_UDP, 5, PROTOCOL_UDP));
    assert_eq!(
        original_destination_from_udp_peer(0, &peer).unwrap_err().message,
        "invalid connected UDP socket cookie"
    );
    let tcp = UdpPeerValue { protocol: PROTOCOL_TCP, ..peer };
    assert_eq!(
        original_destination_from_udp_peer(5, &tcp).unwrap_err().message,
        "invalid connected UDP peer protocol: 6"
    );
    let zero = UdpPeerValue { port: 0, ..peer };
    assert_eq!(
        original_destination_from_udp_peer(5, &zero).unwrap_err().message,
        "invalid connected UDP peer destination: 8.8.8.8:0"
    );
}

/// cgroup_abi.go:229-237
#[test]
fn s8_udp_flow_key_from_original() {
    let v = dst("9.9.9.9:53", 11);
    let k = make_udp_flow_key(&v);
    assert_eq!((k.cookie, k.family, k.protocol, k.port, k.addr), (11, FAMILY_IPV4, PROTOCOL_UDP, 53, v.addr));
}

/// redirect_address.go:18-44: host bits from the sequence, never network/broadcast; IPv6 /64 only.
#[test]
fn s5_userspace_reply_token() {
    let p4 = IpAddr::V4(Ipv4Addr::new(127, 128, 0, 0));
    assert_eq!(userspace_reply_token(p4, 10, 1), Some(sa("127.128.0.1:0").ip()));
    assert_eq!(userspace_reply_token(p4, 10, 0), None);
    assert_eq!(userspace_reply_token(p4, 10, (1 << 22) - 1), None);
    assert_eq!(userspace_reply_token(p4, 10, 1 << 22), None);
    assert_eq!(userspace_reply_token(p4, 32, 1), None);
    let p6 = IpAddr::V6("fd00:1::".parse().unwrap());
    assert_eq!(userspace_reply_token(p6, 64, 0x0102), Some("fd00:1::102".parse().unwrap()));
    assert_eq!(userspace_reply_token(p6, 48, 1), None);
}

// ---- S1 lookup / take (cgroup_socket.go:16-55, :498-507) ----

#[test]
fn s1_lookup_keeps_and_take_consumes() {
    let f = Fake::default();
    let st = state();
    let l = sa("127.128.0.9:7890");
    f.put(SocketMap::TcpRedirect, make_listener_lookup_key(PROTOCOL_TCP, l), dst("1.1.1.1:443", 3));
    let o = lookup_original(&st, Some(&f), PROTOCOL_TCP, l, false).unwrap();
    assert_eq!(o.destination, sa("1.1.1.1:443"));
    assert!(f.get(SocketMap::TcpRedirect, &make_listener_lookup_key(PROTOCOL_TCP, l)).is_some());
    lookup_original(&st, Some(&f), PROTOCOL_TCP, l, true).unwrap();
    assert!(f.get(SocketMap::TcpRedirect, &make_listener_lookup_key(PROTOCOL_TCP, l)).is_none());
    let e = lookup_original(&st, Some(&f), PROTOCOL_TCP, l, false).unwrap_err();
    assert_eq!(e.message, "lookup original destination: no such file or directory");
    assert!(e.is_errno(libc::ENOENT));
}

/// map.go:69-99: without LOOKUP_AND_DELETE the take is a plain lookup and the entry stays.
#[test]
fn s1_take_falls_back_to_lookup() {
    let f = Fake { no_consume: true, ..Default::default() };
    let st = state();
    let l = sa("127.128.0.9:7890");
    let k = make_listener_lookup_key(PROTOCOL_UDP, l);
    f.put(SocketMap::UdpRedirect, k, dst("1.1.1.1:53", 3));
    lookup_original(&st, Some(&f), PROTOCOL_UDP, l, true).unwrap();
    assert!(f.get(SocketMap::UdpRedirect, &k).is_some());
    assert_eq!(st.lookup_and_delete.mode(), core_ebpf_maps::SupportMode::Unsupported);
}

#[test]
fn s1_closed_and_bad_protocol() {
    let st = state();
    let e = lookup_original::<Fake>(&st, None, PROTOCOL_TCP, sa("127.0.0.2:1"), false).unwrap_err();
    assert!(e.is_errno(libc::EBADF));
    let e = lookup_original(&st, Some(&Fake::default()), 1, sa("127.0.0.2:1"), false).unwrap_err();
    assert_eq!(e.message, "unsupported eBPF redirect protocol: 1");
}

// ---- S2 recover (cgroup_socket.go:57-107, :166-185) ----

#[test]
fn s2_recover_moves_recovery_back_without_created_at() {
    let f = Fake::default();
    let st = state();
    let l = sa("127.128.0.9:7890");
    let k = make_listener_lookup_key(PROTOCOL_UDP, l);
    let mut v = dst("1.1.1.1:53", 3);
    v.created_at_ns = 77;
    f.put(SocketMap::UdpRecovery, k, v);
    let o = recover_udp_original(&st, Some(&f), l).unwrap();
    assert_eq!(o.socket_cookie, 3);
    assert!(f.get(SocketMap::UdpRecovery, &k).is_none());
    // the redirect map holds the value as it was in the recovery map (only the answer drops the stamp)
    assert_eq!(f.get(SocketMap::UdpRedirect, &k).unwrap().created_at_ns, 77);
}

/// :84-101: EEXIST answers the concurrently restored value.
#[test]
fn s2_recover_eexist_answers_existing() {
    let f = Fake::default();
    let st = state();
    let l = sa("127.128.0.9:7890");
    let k = make_listener_lookup_key(PROTOCOL_UDP, l);
    f.put(SocketMap::UdpRecovery, k, dst("1.1.1.1:53", 3));
    f.put(SocketMap::UdpRedirect, k, dst("2.2.2.2:53", 4));
    assert_eq!(recover_udp_original(&st, Some(&f), l).unwrap().destination, sa("2.2.2.2:53"));
}

/// :85-90, :166-185: another restore failure puts the consumed entry back.
#[test]
fn s2_recover_failure_rolls_back() {
    let f = Fake::default();
    let st = state();
    let l = sa("127.128.0.9:7890");
    let k = make_listener_lookup_key(PROTOCOL_UDP, l);
    f.put(SocketMap::UdpRecovery, k, dst("1.1.1.1:53", 3));
    f.fail_update.borrow_mut().push((SocketMap::UdpRedirect, libc::ENOMEM));
    let e = recover_udp_original(&st, Some(&f), l).unwrap_err();
    assert_eq!(e.message, "restore UDP original destination: cannot allocate memory");
    assert_eq!(f.get(SocketMap::UdpRecovery, &k).unwrap().socket_cookie, 3);
    // a failed rollback joins both errors
    f.fail_update.borrow_mut().push((SocketMap::UdpRedirect, libc::ENOMEM));
    f.fail_update.borrow_mut().push((SocketMap::UdpRecovery, libc::E2BIG));
    let e = recover_udp_original(&st, Some(&f), l).unwrap_err();
    assert!(e.message.contains("restore consumed UDP recovery state: argument list too long"), "{}", e.message);
}

#[test]
fn s2_recover_missing_entry() {
    let e = recover_udp_original(&state(), Some(&Fake::default()), sa("127.128.0.9:1")).unwrap_err();
    assert_eq!(e.message, "lookup recoverable UDP original destination: no such file or directory");
}

// ---- S3 delete recovery (cgroup_socket.go:113-156) ----

#[test]
fn s3_delete_recovery_checks_cookie_generation_and_stamp() {
    let f = Fake::default();
    let l = sa("127.128.0.9:7890");
    let k = make_listener_lookup_key(PROTOCOL_UDP, l);
    let mut v = dst("1.1.1.1:53", 3);
    v.created_at_ns = 100;
    f.put(SocketMap::UdpRecovery, k, v);
    assert!(delete_udp_recovery(Some(&f), 2, l, 0, 0, 0).unwrap_err().is_errno(libc::EINVAL));
    assert!(!delete_udp_recovery(Some(&f), 2, l, 3, 1, 100).unwrap(), "stale generation");
    assert!(!delete_udp_recovery(Some(&f), 2, l, 4, 2, 100).unwrap(), "other cookie");
    assert!(!delete_udp_recovery(Some(&f), 2, l, 3, 2, 99).unwrap(), "newer release");
    assert!(delete_udp_recovery(Some(&f), 2, l, 3, 0, 0).unwrap());
    assert!(!delete_udp_recovery(Some(&f), 2, l, 3, 0, 0).unwrap(), "gone");
    assert!(delete_udp_recovery::<Fake>(None, 2, l, 3, 0, 0).unwrap_err().is_errno(libc::EBADF));
}

// ---- S4 connected UDP recovery (cgroup_socket.go:187-284) ----

fn connected_fixture() -> (Fake, SocketAddr, ListenerKey) {
    let f = Fake { peer_map: true, ..Default::default() };
    let l = sa("127.128.0.9:7890");
    let k = make_listener_lookup_key(PROTOCOL_UDP, l);
    f.reverse.borrow_mut().insert(k, UdpTokenReverseValue { socket_cookie: 8, network_generation: 2, reserved: 0 });
    f.tokens.borrow_mut().insert(8, k);
    f.peers.borrow_mut().insert(
        8,
        UdpPeerValue { family: FAMILY_IPV4, protocol: PROTOCOL_UDP, port: 53, addr: dst("8.8.4.4:53", 0).addr },
    );
    (f, l, k)
}

#[test]
fn s4_connected_recovery_restores_redirect() {
    let (f, l, k) = connected_fixture();
    let o = recover_connected_udp_original(&state(), Some(&f), 2, l).unwrap();
    assert_eq!(o, OriginalDestination { destination: sa("8.8.4.4:53"), connected_udp: true, socket_cookie: 8 });
    assert_eq!(f.get(SocketMap::UdpRedirect, &k).unwrap().flags, ORIGINAL_DST_FLAG_CONNECTED_UDP);
    assert_eq!(*f.token_calls.borrow(), 2, "verified and revalidated");
    // EEXIST with the same value is accepted, a different one is a claim
    recover_connected_udp_original(&state(), Some(&f), 2, l).unwrap();
    f.put(SocketMap::UdpRedirect, k, dst("1.1.1.1:53", 1));
    assert_eq!(
        recover_connected_udp_original(&state(), Some(&f), 2, l).unwrap_err().message,
        "connected UDP redirect token was concurrently claimed"
    );
}

#[test]
fn s4_connected_recovery_disabled_and_stale() {
    let (f, l, k) = connected_fixture();
    let mut st = state();
    st.socket_release_supported = true;
    let e = recover_connected_udp_original(&st, Some(&f), 2, l).unwrap_err();
    assert_eq!(e.message, "connected UDP LRU recovery is disabled: no such file or directory");
    assert!(e.is_errno(libc::ENOENT));
    assert_eq!(
        recover_connected_udp_original(&state(), Some(&f), 3, l).unwrap_err().message,
        "connected UDP token belongs to stale network generation"
    );
    f.reverse.borrow_mut().insert(k, UdpTokenReverseValue::default());
    assert_eq!(
        recover_connected_udp_original(&state(), Some(&f), 0, l).unwrap_err().message,
        "invalid connected UDP token reverse index: no such file or directory"
    );
    let no_peer = Fake::default();
    assert!(recover_connected_udp_original(&state(), Some(&no_peer), 2, l).is_err());
}

/// :250-259: a token that changed between the checks is refused.
#[test]
fn s4_connected_recovery_token_changed() {
    let (f, l, _) = connected_fixture();
    *f.on_token.borrow_mut() = Some(Box::new(|f: &Fake| {
        if *f.token_calls.borrow() == 2 {
            f.tokens.borrow_mut().insert(8, ListenerKey::default());
        }
    }));
    let e = recover_connected_udp_original(&state(), Some(&f), 2, l).unwrap_err();
    assert_eq!(e.message, "connected UDP token changed during recovery: no such file or directory");
}

#[test]
fn s4_connected_recovery_family_mismatch() {
    let (f, _, _) = connected_fixture();
    let l6 = sa("[fd00:1::9]:7890");
    let k6 = make_listener_lookup_key(PROTOCOL_UDP, l6);
    f.reverse.borrow_mut().insert(k6, UdpTokenReverseValue { socket_cookie: 8, network_generation: 2, reserved: 0 });
    f.tokens.borrow_mut().insert(8, k6);
    assert_eq!(
        recover_connected_udp_original(&state(), Some(&f), 2, l6).unwrap_err().message,
        "connected UDP token and peer family mismatch: token=10, peer=2"
    );
}

// ---- S5 reserve (cgroup_socket.go:286-343) ----

#[test]
fn s5_reserve_skips_taken_tokens() {
    let f = Fake::default();
    let st = state();
    f.put(SocketMap::UdpRedirect, make_listener_lookup_key(PROTOCOL_UDP, sa("127.128.0.1:7890")), dst("1.1.1.1:1", 0));
    let t = reserve_udp_reply_redirect(&st, Some(&f), sa("8.8.8.8:53"), 7890).unwrap();
    assert_eq!(t, sa("127.128.0.2:0").ip());
    let v = f.get(SocketMap::UdpRedirect, &make_listener_lookup_key(PROTOCOL_UDP, SocketAddr::new(t, 7890))).unwrap();
    assert_eq!((v.port, v.protocol, v.socket_cookie), (53, PROTOCOL_UDP, 0));
}

#[test]
fn s5_reserve_validation_and_exhaustion() {
    let f = Fake::default();
    let mut st = state();
    assert_eq!(
        reserve_udp_reply_redirect(&st, Some(&f), sa("0.0.0.0:53"), 1).unwrap_err().message,
        "invalid UDP reply source: 0.0.0.0:53"
    );
    assert_eq!(
        reserve_udp_reply_redirect(&st, Some(&f), sa("8.8.8.8:53"), 0).unwrap_err().message,
        "invalid UDP redirect listener port"
    );
    st.redirect_ipv6 = None;
    assert_eq!(
        reserve_udp_reply_redirect(&st, Some(&f), sa("[2001:db8::1]:53"), 1).unwrap_err().message,
        "UDP reply source address family is not enabled: [2001:db8::1]:53"
    );
    for _ in 0..USERSPACE_REPLY_TOKEN_ATTEMPTS {
        f.fail_update.borrow_mut().push((SocketMap::UdpRedirect, libc::EEXIST));
    }
    assert_eq!(
        reserve_udp_reply_redirect(&st, Some(&f), sa("8.8.8.8:53"), 1).unwrap_err().message,
        "reserve UDP reply redirect: token attempts exhausted"
    );
}

// ---- S6 delete redirect (cgroup_socket.go:350-401) ----

#[test]
fn s6_delete_udp_redirect_retains_recovery_and_drops_flow() {
    let f = Fake { flow_map: true, ..Default::default() };
    let l = sa("127.128.0.9:7890");
    let k = make_listener_lookup_key(PROTOCOL_UDP, l);
    f.put(SocketMap::UdpRedirect, k, dst("1.1.1.1:53", 3));
    delete_redirect(Some(&f), PROTOCOL_UDP, l, || 555).unwrap();
    assert!(f.get(SocketMap::UdpRedirect, &k).is_none());
    assert_eq!(f.get(SocketMap::UdpRecovery, &k).unwrap().created_at_ns, 555);
    assert_eq!(f.flows.borrow().as_slice(), &[make_udp_flow_key(&dst("1.1.1.1:53", 3))]);
    // missing is fine; TCP never touches recovery
    delete_redirect(Some(&f), PROTOCOL_UDP, l, || 1).unwrap();
    let kt = make_listener_lookup_key(PROTOCOL_TCP, l);
    f.put(SocketMap::TcpRedirect, kt, dst("1.1.1.1:443", 3));
    delete_redirect(Some(&f), PROTOCOL_TCP, l, || 1).unwrap();
    assert!(f.get(SocketMap::TcpRedirect, &kt).is_none());
    assert_eq!(f.flows.borrow().len(), 1);
}

#[test]
fn s6_delete_redirect_errors() {
    let f = Fake { flow_map: true, ..Default::default() };
    let l = sa("127.128.0.9:7890");
    f.fail_lookup.borrow_mut().push((SocketMap::UdpRedirect, libc::EPERM));
    assert_eq!(
        delete_redirect(Some(&f), PROTOCOL_UDP, l, || 1).unwrap_err().message,
        "lookup UDP flow cache key: operation not permitted"
    );
    let k = make_listener_lookup_key(PROTOCOL_UDP, l);
    f.put(SocketMap::UdpRedirect, k, dst("1.1.1.1:53", 3));
    f.fail_update.borrow_mut().push((SocketMap::UdpRecovery, libc::ENOMEM));
    assert_eq!(
        delete_redirect(Some(&f), PROTOCOL_UDP, l, || 1).unwrap_err().message,
        "retain recoverable UDP original destination: cannot allocate memory"
    );
}

// ---- S7 sweep (cgroup_socket.go:415-488) ----

#[test]
fn s7_sweep_removes_idle_entries_only() {
    let f = Fake::default();
    let mut st = state();
    for (i, stamp) in [(1u8, 100u64), (2, 900), (3, 0)] {
        let mut v = dst("1.1.1.1:53", u64::from(i));
        v.created_at_ns = stamp;
        f.put(
            SocketMap::UdpRecovery,
            make_listener_lookup_key(PROTOCOL_UDP, SocketAddr::new(sa("127.128.0.0:1").ip(), u16::from(i))),
            v,
        );
    }
    // map.go:120-138: the batch command is refused, so this call only switches to the per-key
    // iterator (nothing scanned) and the next one restarts the traversal
    let r = sweep_udp_recovery(&mut st, Some(&f), Duration::from_nanos(500), 64, 1000).unwrap();
    assert_eq!((r.scanned, r.removed, r.complete), (0, 0, false));
    let r = sweep_udp_recovery(&mut st, Some(&f), Duration::from_nanos(500), 64, 1000).unwrap();
    assert_eq!((r.removed, r.complete), (1, true));
    assert_eq!(f.maps.borrow().len(), 2);
    // :475-478 usage on a complete scan: the entries seen minus those removed
    assert_eq!(r.usage, MapUsage { entries: 2, capacity: UDP_RECOVERY_MAP_CAPACITY });
}

#[test]
fn s7_sweep_arguments_and_early_clock() {
    let f = Fake::default();
    let mut st = state();
    st.udp_redirect_capacity = 100;
    assert!(sweep_udp_recovery(&mut st, Some(&f), Duration::ZERO, 1, 10).unwrap_err().is_errno(libc::EINVAL));
    assert!(sweep_udp_recovery(&mut st, Some(&f), Duration::from_secs(1), 0, 10).unwrap_err().is_errno(libc::EINVAL));
    let r = sweep_udp_recovery(&mut st, Some(&f), Duration::from_secs(1), 1, 10).unwrap();
    assert_eq!(
        r,
        UdpRecoverySweepResult { usage: MapUsage { entries: 0, capacity: 100 }, complete: true, ..Default::default() }
    );
    assert!(sweep_udp_recovery::<Fake>(&mut st, None, Duration::from_secs(1), 1, 10)
        .unwrap_err()
        .is_errno(libc::EBADF));
}

#[test]
fn s7_recovery_capacity_cap() {
    assert_eq!(recovery_capacity(100), 100);
    assert_eq!(recovery_capacity(1 << 20), UDP_RECOVERY_MAP_CAPACITY);
}

#[test]
fn monotonic_clock_moves() {
    let a = monotonic_now_ns();
    assert!(a > 0);
    assert!(monotonic_now_ns() >= a);
}

/// S1/S2/S6/S7 over real kernel hash maps: the ABI layouts through raw bpf(2) (`Raw<T>`), the
/// LOOKUP_AND_DELETE take, and the batch scan of the recovery map.
#[test]
#[ignore = "privileged: KITE_EBPF_PRIV=1, root"]
fn s_privileged_queries_over_kernel_maps() {
    if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
        return;
    }
    use core_ebpf_maps::sys::BPF_MAP_TYPE_HASH;
    let hash = |k: usize, v: usize| MapFd::create(BPF_MAP_TYPE_HASH, k as u32, v as u32, 64, 0).expect("map");
    let lk = std::mem::size_of::<ListenerKey>();
    let od = std::mem::size_of::<OriginalDst>();
    let maps = ProdSocketMaps {
        tcp_redirect: hash(lk, od),
        udp_redirect: hash(lk, od),
        udp_recovery: RecoveryScan(hash(lk, od)),
        udp_flow: Some(hash(std::mem::size_of::<UdpFlowKey>(), 32)),
        udp_token: hash(8, lk),
        udp_token_reverse: hash(lk, std::mem::size_of::<UdpTokenReverseValue>()),
        udp_peer: Some(hash(8, std::mem::size_of::<UdpPeerValue>())),
    };
    let mut st = state();
    st.udp_redirect_capacity = 64;
    let l = sa("127.128.0.9:7890");
    let k = make_listener_lookup_key(PROTOCOL_TCP, l);
    maps.update(SocketMap::TcpRedirect, &k, &dst("1.1.1.1:443", 3), 0).unwrap();
    assert_eq!(lookup_original(&st, Some(&maps), PROTOCOL_TCP, l, true).unwrap().destination, sa("1.1.1.1:443"));
    assert!(lookup_original(&st, Some(&maps), PROTOCOL_TCP, l, false).unwrap_err().is_errno(libc::ENOENT));
    // UDP: delete retains recovery, recover restores the redirect
    let ku = make_listener_lookup_key(PROTOCOL_UDP, l);
    maps.update(SocketMap::UdpRedirect, &ku, &dst("8.8.8.8:53", 4), 0).unwrap();
    delete_redirect(Some(&maps), PROTOCOL_UDP, l, || 10).unwrap();
    assert_eq!(recover_udp_original(&st, Some(&maps), l).unwrap().socket_cookie, 4);
    assert_eq!(maps.lookup(SocketMap::UdpRedirect, &ku).unwrap().port, 53);
    // a kernel without LOOKUP_AND_DELETE leaves the recovery entry; the sweep below counts only its own
    let _ = maps.delete(SocketMap::UdpRecovery, &ku);
    // the sweep sees stale recovery entries through the batch command (or its fallback)
    for i in 1..=5u16 {
        let mut v = dst("8.8.8.8:53", u64::from(i));
        v.created_at_ns = u64::from(i) * 100;
        let key = make_listener_lookup_key(PROTOCOL_UDP, SocketAddr::new(l.ip(), i));
        maps.update(SocketMap::UdpRecovery, &key, &v, 0).unwrap();
    }
    let mut removed = 0;
    for _ in 0..4 {
        let r = sweep_udp_recovery(&mut st, Some(&maps), Duration::from_nanos(250), 64, 1000).unwrap();
        removed += r.removed;
        if r.complete {
            break;
        }
    }
    // stale before 1000 - 250 = 750 ns: every entry (stamped 100..=500)
    assert_eq!(removed, 5);
    let t = reserve_udp_reply_redirect(&st, Some(&maps), sa("9.9.9.9:53"), 7890).unwrap();
    assert!(maps
        .lookup(SocketMap::UdpRedirect, &make_listener_lookup_key(PROTOCOL_UDP, SocketAddr::new(t, 7890)))
        .is_ok());
}

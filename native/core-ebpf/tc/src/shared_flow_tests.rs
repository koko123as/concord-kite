//! Behaviour list of [`super`] (F1-F13), sing-ebpf @57b271b `internal/core/shared_network_flow.go`
//! and `redirect_address.go::userspaceReplyToken`.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};

use core_ebpf_abi::shared_network::{flag, SharedControl, SharedListenerKey, SharedOriginalValue, SharedTokenValue};
use core_ebpf_config::Prefix;

use super::*;
use crate::error::KernelError;
use crate::shared_flow_release::FlowBook;
use crate::shared_network::{make_listener_key, FlowHandle, OriginalKey};

#[derive(Default)]
struct Maps {
    token: HashMap<[u8; 40], SharedOriginalValue>,
    original: HashMap<OriginalKey, SharedTokenValue>,
    /// errnos the next calls of each operation return, in order
    fail: HashMap<&'static str, VecDeque<i32>>,
    /// a value inserted into `original` just before the next `insert_original` (a racing peer)
    race: Option<(OriginalKey, SharedTokenValue)>,
    log: Vec<&'static str>,
}

fn lk(k: &SharedListenerKey) -> [u8; 40] {
    let mut out = [0u8; 40];
    out[0] = k.family;
    out[1] = k.protocol;
    out[2..4].copy_from_slice(&k.listener_port.to_ne_bytes());
    out[4..20].copy_from_slice(&k.token_addr);
    out[20..22].copy_from_slice(&k.client_port.to_ne_bytes());
    out[24..40].copy_from_slice(&k.client_addr);
    out
}

impl Maps {
    fn failing(&mut self, op: &'static str) -> Result<(), KernelError> {
        self.log.push(op);
        match self.fail.get_mut(op).and_then(|q| q.pop_front()) {
            Some(errno) => Err(KernelError::errno(errno)),
            None => Ok(()),
        }
    }
    fn fail(&mut self, op: &'static str, errnos: &[i32]) {
        self.fail.entry(op).or_default().extend(errnos);
    }
}

impl SharedFlowMaps for Maps {
    fn lookup_token(&self, key: &SharedListenerKey) -> Result<SharedOriginalValue, KernelError> {
        if let Some(errno) = self.fail.get("lookup_token").and_then(|q| q.front()) {
            return Err(KernelError::errno(*errno));
        }
        self.token.get(&lk(key)).copied().ok_or_else(|| KernelError::errno(libc::ENOENT))
    }
    fn insert_token(&mut self, key: &SharedListenerKey, value: &SharedOriginalValue) -> Result<(), KernelError> {
        self.failing("insert_token")?;
        if self.token.contains_key(&lk(key)) {
            return Err(KernelError::errno(libc::EEXIST));
        }
        self.token.insert(lk(key), *value);
        Ok(())
    }
    fn delete_token(&mut self, key: &SharedListenerKey) -> Result<(), KernelError> {
        self.failing("delete_token")?;
        self.token.remove(&lk(key)).map(|_| ()).ok_or_else(|| KernelError::errno(libc::ENOENT))
    }
    fn lookup_original(&self, key: &OriginalKey) -> Result<SharedTokenValue, KernelError> {
        if let Some(errno) = self.fail.get("lookup_original").and_then(|q| q.front()) {
            return Err(KernelError::errno(*errno));
        }
        self.original.get(key).copied().ok_or_else(|| KernelError::errno(libc::ENOENT))
    }
    fn insert_original(&mut self, key: &OriginalKey, value: &SharedTokenValue) -> Result<(), KernelError> {
        if let Some((k, v)) = self.race.take() {
            self.original.insert(k, v);
        }
        self.failing("insert_original")?;
        if self.original.contains_key(key) {
            return Err(KernelError::errno(libc::EEXIST));
        }
        self.original.insert(*key, *value);
        Ok(())
    }
    fn delete_original(&mut self, key: &OriginalKey) -> Result<(), KernelError> {
        self.failing("delete_original")?;
        self.original.remove(key).map(|_| ()).ok_or_else(|| KernelError::errno(libc::ENOENT))
    }
}

fn sa(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn book() -> FlowBook {
    FlowBook::new(1 << 20, Box::new(|| {}))
}

/// A redirected TCP flow 192.168.1.20:40000 → 93.184.216.34:443 on ifindex 12 with token
/// 198.18.0.7:7895, generation 77, in both maps.
fn seeded(protocol: u8) -> (Maps, SharedListenerKey, SharedOriginalValue, FlowHandle) {
    let key = make_listener_key(protocol, sa("192.168.1.20:40000"), sa("198.18.0.7:7895")).unwrap();
    let mut value = SharedOriginalValue {
        family: 2,
        protocol,
        port: 443,
        ifindex: 12,
        generation: 77,
        source_mac: [2, 0, 0, 0xaa, 0xbb, 0xcc],
        ..Default::default()
    };
    value.addr[..4].copy_from_slice(&[93, 184, 216, 34]);
    let flow = FlowHandle::from_listener(&key, &value);
    let mut maps = Maps::default();
    maps.token.insert(lk(&key), value);
    maps.original.insert(
        flow.original_key,
        SharedTokenValue { token_addr: key.token_addr, generation: 77, last_seen_ns: 1000, reserved: 0 },
    );
    (maps, key, value, flow)
}

fn control() -> SharedControl {
    SharedControl {
        flags: flag::IPV4 | flag::IPV6 | flag::UDP,
        listener_port: 7895,
        token_ipv4_prefix: [198, 18, 0, 0],
        token_ipv4_prefix_bits: 16,
        token_ipv6_prefix: "fdfe:dcba:9876::".parse::<std::net::Ipv6Addr>().unwrap().octets(),
        token_ipv6_prefix_bits: 64,
        ..Default::default()
    }
}

/// F1 — shared_network_flow.go:25-45
#[test]
fn f1_lookup_errors() {
    let (mut maps, _, _, _) = seeded(6);
    let mut b = book();
    let e = lookup_flow(&maps, &mut b, 6, sa("[fd00::1]:1"), sa("198.18.0.7:7895")).unwrap_err();
    assert_eq!(e.message, "shared-network client and redirect address families do not match");
    let e = lookup_flow(&maps, &mut b, 6, sa("192.168.1.20:40001"), sa("198.18.0.7:7895")).unwrap_err();
    assert_eq!(
        (e.errno, e.message.as_str()),
        (Some(libc::ENOENT), "lookup shared-network original destination: no such file or directory")
    );
    maps.token.values_mut().for_each(|v| v.family = 3);
    let e = lookup_flow(&maps, &mut b, 6, sa("192.168.1.20:40000"), sa("198.18.0.7:7895")).unwrap_err();
    assert_eq!(e.message, "invalid shared-network address family: 3");
    assert!(b.is_empty());
}

/// F2 — shared_network_flow.go:47-56
#[test]
fn f2_lookup_validates_and_retains() {
    let (mut maps, _, _, flow) = seeded(6);
    let mut b = book();
    let (dest, mac, got) = lookup_flow(&maps, &mut b, 6, sa("192.168.1.20:40000"), sa("198.18.0.7:7895")).unwrap();
    assert_eq!((dest, mac, got), (sa("93.184.216.34:443"), vec![2, 0, 0, 0xaa, 0xbb, 0xcc], flow));
    assert_eq!(b.state(&flow).unwrap().references, 1);
    maps.original.get_mut(&flow.original_key).unwrap().generation = 78;
    let e = lookup_flow(&maps, &mut b, 6, sa("192.168.1.20:40000"), sa("198.18.0.7:7895")).unwrap_err();
    assert_eq!(e.message, "shared-network flow generation changed: no such file or directory");
    assert_eq!(b.state(&flow).unwrap().references, 1);
}

/// F3 — shared_network_flow.go:241-254
#[test]
fn f3_validate_generation() {
    let (mut maps, _, _, flow) = seeded(6);
    assert!(validate_generation(&maps, &flow).is_ok());
    let mut other_token = flow;
    other_token.token_addr[3] = 8;
    let e = validate_generation(&maps, &other_token).unwrap_err();
    assert_eq!(
        (e.errno, e.message.as_str()),
        (Some(libc::ENOENT), "shared-network flow generation changed: no such file or directory")
    );
    maps.fail("lookup_original", &[libc::EPERM]);
    let e = validate_generation(&maps, &flow).unwrap_err();
    assert_eq!(
        (e.errno, e.message.as_str()),
        (Some(libc::EPERM), "validate shared-network flow generation: operation not permitted")
    );
}

/// F4 — shared_network_flow.go:299-320, 501-510
#[test]
fn f4_delete_token_generation() {
    let (mut maps, key, _, flow) = seeded(6);
    let mut stale = flow;
    stale.generation = 1;
    assert!(delete_token_generation(&mut maps, &stale).is_ok());
    assert!(maps.token.contains_key(&lk(&key)), "another generation is left alone");
    assert!(delete_token_generation(&mut maps, &flow).is_ok());
    assert!(!maps.token.contains_key(&lk(&key)));
    assert!(delete_token_generation(&mut maps, &flow).is_ok(), "gone is fine");
    let (mut maps, _, _, flow) = seeded(6);
    maps.fail("delete_token", &[libc::ENOENT]);
    assert!(delete_token_generation(&mut maps, &flow).is_ok());
    maps.fail("delete_token", &[libc::EPERM]);
    assert_eq!(delete_token_generation(&mut maps, &flow).unwrap_err().errno, Some(libc::EPERM));
    maps.fail("lookup_token", &[libc::EBADF]);
    assert_eq!(delete_token_generation(&mut maps, &flow).unwrap_err().errno, Some(libc::EBADF));
}

/// F5 — shared_network_flow.go:276-297
#[test]
fn f5_delete_flow_generation() {
    let (mut maps, key, _, flow) = seeded(6);
    let mut other = flow;
    other.token_addr[3] = 9;
    // another token: the original entry is kept and the token lookup (by that token) finds nothing
    assert_eq!(delete_flow_generation(&mut maps, &other), (false, None));
    assert!(maps.original.contains_key(&flow.original_key));
    let (mut maps, key2, _, flow) = seeded(6);
    assert_eq!(delete_flow_generation(&mut maps, &flow), (true, None));
    assert!(maps.original.is_empty() && maps.token.is_empty());
    assert_eq!(delete_flow_generation(&mut maps, &flow), (false, None), "both gone");
    let (mut maps, _, _, flow) = seeded(6);
    maps.fail("lookup_original", &[libc::EPERM]);
    assert_eq!(delete_flow_generation(&mut maps, &flow).1.unwrap().errno, Some(libc::EPERM));
    assert!(maps.log.is_empty());
    let _ = (key, key2);
}

/// F6 — shared_network_flow.go:256-274
#[test]
fn f6_delete_released() {
    let (mut maps, _, _, flow) = seeded(6); // last_seen 1000
    assert_eq!(delete_released(&mut maps, &flow, 999), (false, None), "reused after the release");
    assert!(maps.log.is_empty());
    assert_eq!(delete_released(&mut maps, &flow, 1000), (true, None));
    let (mut maps, _, _, flow) = seeded(6);
    assert_eq!(delete_released(&mut maps, &flow, 0), (true, None), "no release time: deleted");
    let (mut maps, _, _, flow) = seeded(6);
    let mut older = flow;
    older.generation = 5;
    assert_eq!(delete_released(&mut maps, &older, 1), (false, None), "another generation: not removed");
    assert!(maps.original.contains_key(&flow.original_key));
    maps.fail("lookup_original", &[libc::EPERM]);
    assert_eq!(delete_released(&mut maps, &flow, 1).1.unwrap().errno, Some(libc::EPERM));
}

/// F7 — redirect_address.go:18-43
#[test]
fn f7_userspace_reply_token() {
    let p4 = Prefix::must("198.18.0.0/16");
    assert_eq!(userspace_reply_token(&p4, 0), None);
    assert_eq!(userspace_reply_token(&p4, 1), Some("198.18.0.1".parse().unwrap()));
    assert_eq!(userspace_reply_token(&p4, 0x1_0203), Some("198.18.2.3".parse().unwrap()));
    assert_eq!(userspace_reply_token(&p4, 0x1_0000), None, "host all-zero");
    assert_eq!(userspace_reply_token(&p4, 0xffff), None, "host all-one");
    assert_eq!(userspace_reply_token(&Prefix::must("198.18.5.5/16"), 2), Some("198.18.0.2".parse().unwrap()), "masked");
    assert_eq!(userspace_reply_token(&Prefix::must("10.0.0.0/32"), 1), None);
    assert_eq!(userspace_reply_token(&Prefix::must("0.0.0.0/0"), 1), None);
    assert_eq!(userspace_reply_token(&Prefix::must("10.0.0.0/31"), 1), None);
    assert_eq!(userspace_reply_token(&Prefix::must("10.0.0.0/30"), 2), Some("10.0.0.2".parse().unwrap()));
    let p6 = Prefix::must("fdfe:dcba:9876::/64");
    assert_eq!(
        userspace_reply_token(&p6, 0x0102_0304_0506_0708),
        Some("fdfe:dcba:9876:0:102:304:506:708".parse().unwrap())
    );
    assert_eq!(userspace_reply_token(&p6, u64::MAX), Some("fdfe:dcba:9876:0:ffff:ffff:ffff:ffff".parse().unwrap()));
    assert_eq!(userspace_reply_token(&Prefix::must("fdfe::/48"), 1), None);
}

/// F8 — shared_network_flow.go:219-239
#[test]
fn f8_reply_token_prefix() {
    let mut c = control();
    c.token_ipv4_prefix = [198, 18, 3, 4];
    assert_eq!(udp_reply_token_prefix(&c, 2), Ok(Some(Prefix::must("198.18.0.0/16"))));
    assert_eq!(udp_reply_token_prefix(&c, 10), Ok(Some(Prefix::must("fdfe:dcba:9876::/64"))));
    c.flags = flag::IPV6;
    assert_eq!(udp_reply_token_prefix(&c, 2).unwrap_err(), "shared-network UDP reply address family is not enabled: 2");
    assert_eq!(udp_reply_token_prefix(&c, 0).unwrap_err(), "shared-network UDP reply address family is not enabled: 0");
    c.token_ipv6_prefix_bits = 129;
    assert_eq!(udp_reply_token_prefix(&c, 10), Ok(None));
}

/// F9 — shared_network_flow.go:64-81
#[test]
fn f9_reserve_argument_errors() {
    let (mut maps, _, _, tcp) = seeded(6);
    let (_, _, _, udp) = seeded(17);
    let mut b = book();
    let mut seq = 0;
    let c = control();
    let mut call = |base: Option<&FlowHandle>, dest: &str| {
        reserve_udp_reply_flow(&mut maps, &mut b, &c, &mut seq, 1, base, sa(dest), &[]).unwrap_err().message
    };
    assert_eq!(call(None, "8.8.8.8:53"), "missing shared-network UDP base flow");
    assert_eq!(call(Some(&tcp), "8.8.8.8:53"), "missing shared-network UDP base flow");
    assert_eq!(call(Some(&udp), "8.8.8.8:0"), "invalid shared-network UDP reply source: 8.8.8.8:0");
    assert_eq!(call(Some(&udp), "0.0.0.0:53"), "invalid shared-network UDP reply source: 0.0.0.0:53");
    assert_eq!(call(Some(&udp), "[::]:53"), "invalid shared-network UDP reply source: [::]:53");
    assert_eq!(
        call(Some(&udp), "[2001:db8::1]:53"),
        "shared-network UDP reply source family changed: [2001:db8::1]:53"
    );
}

/// F10 — shared_network_flow.go:89-91, 185-217
#[test]
fn f10_reserve_returns_an_existing_reply_flow() {
    let (mut maps, _, _, base) = seeded(17);
    let mut b = book();
    let mut seq = 0;
    let mut key = base.original_key;
    key.original_port = 53;
    key.original_addr = [8, 8, 8, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut token = [0u8; 16];
    token[..4].copy_from_slice(&[198, 18, 0, 9]);
    maps.original.insert(key, SharedTokenValue { token_addr: token, generation: 5, last_seen_ns: 0, reserved: 0 });
    let (addr, flow) =
        reserve_udp_reply_flow(&mut maps, &mut b, &control(), &mut seq, 1, Some(&base), sa("8.8.8.8:53"), &[]).unwrap();
    assert_eq!(addr, "198.18.0.9".parse::<IpAddr>().unwrap());
    assert_eq!(flow, FlowHandle::from_original(key, token, 7895, 5));
    assert_eq!(b.state(&flow).unwrap().references, 1);
    assert_eq!(seq, 0, "no new token");
    let e = lookup_udp_reply_flow(
        &Maps { fail: HashMap::from([("lookup_original", VecDeque::from([libc::EPERM]))]), ..Default::default() },
        &mut b,
        7895,
        &key,
    )
    .unwrap_err();
    assert_eq!(e.message, "lookup shared-network UDP reply flow: operation not permitted");
}

/// F11 — shared_network_flow.go:97-158
#[test]
fn f11_reserve_inserts_both_entries() {
    let (mut maps, _, _, base) = seeded(17);
    let mut b = book();
    let mut seq = 0xfffe; // 0xffff is an all-one host: skipped, not counted
                          // the token of sequence 0x10000 is all-zero host (skipped); 0x10001 is taken by another flow
    let taken = make_listener_key(17, sa("192.168.1.20:40000"), sa("198.18.0.1:7895")).unwrap();
    maps.token.insert(lk(&taken), SharedOriginalValue::default());
    let now = 0xabc0_0000;
    let (addr, flow) = reserve_udp_reply_flow(
        &mut maps,
        &mut b,
        &control(),
        &mut seq,
        now,
        Some(&base),
        sa("[::ffff:8.8.4.4]:53"),
        &[2, 0, 0, 1, 2, 3, 4, 5],
    )
    .unwrap();
    assert_eq!(seq, 0x10002);
    assert_eq!(addr, "198.18.0.2".parse::<IpAddr>().unwrap());
    assert_eq!(flow.generation, now ^ 0x10002);
    assert_eq!(flow.listener_port, 7895);
    assert_eq!((flow.original_key.original_port, &flow.original_key.original_addr[..4]), (53, &[8u8, 8, 4, 4][..]));
    let v = maps.token[&lk(&flow.listener_key())];
    assert_eq!(
        v,
        SharedOriginalValue {
            family: 2,
            protocol: 17,
            port: 53,
            addr: flow.original_key.original_addr,
            ifindex: 12,
            generation: flow.generation,
            source_mac: [2, 0, 0, 1, 2, 3],
            reserved2: [0; 2],
        }
    );
    assert_eq!(
        maps.original[&flow.original_key],
        SharedTokenValue { token_addr: flow.token_addr, generation: flow.generation, last_seen_ns: now, reserved: 0 }
    );
    let (mut maps, _, _, base) = seeded(17);
    maps.fail("insert_token", &[libc::ENOSPC]);
    let e = reserve_udp_reply_flow(&mut maps, &mut b, &control(), &mut 0, 1, Some(&base), sa("8.8.8.8:53"), &[])
        .unwrap_err();
    assert_eq!(
        (e.errno, e.message.as_str()),
        (Some(libc::ENOSPC), "reserve shared-network UDP reply token: no space left on device")
    );
}

/// F12 — shared_network_flow.go:159-178
#[test]
fn f12_reserve_original_insert_failures() {
    let c = control();
    // a racing peer won: its flow is returned and our token entry removed
    let (mut maps, _, _, base) = seeded(17);
    let mut b = book();
    let mut key = base.original_key;
    key.original_port = 53;
    key.original_addr[..4].copy_from_slice(&[8, 8, 8, 8]);
    let mut peer_token = [0u8; 16];
    peer_token[..4].copy_from_slice(&[198, 18, 7, 7]);
    maps.race = Some((key, SharedTokenValue { token_addr: peer_token, generation: 9, last_seen_ns: 0, reserved: 0 }));
    let tokens_before = maps.token.len();
    let (addr, flow) =
        reserve_udp_reply_flow(&mut maps, &mut b, &c, &mut 0, 100, Some(&base), sa("8.8.8.8:53"), &[]).unwrap();
    assert_eq!((addr, flow.generation), ("198.18.7.7".parse::<IpAddr>().unwrap(), 9));
    assert_eq!(maps.token.len(), tokens_before);
    // EEXIST with nothing found: the next token is tried
    let (mut maps, _, _, base) = seeded(17);
    maps.fail("insert_original", &[libc::EEXIST]);
    let mut seq = 0;
    let (addr, _) =
        reserve_udp_reply_flow(&mut maps, &mut b, &c, &mut seq, 100, Some(&base), sa("8.8.8.8:53"), &[]).unwrap();
    assert_eq!((addr, seq), ("198.18.0.2".parse::<IpAddr>().unwrap(), 2));
    // another error: caused and joined with the cleanup's
    let (mut maps, _, _, base) = seeded(17);
    maps.fail("insert_original", &[libc::ENOSPC]);
    maps.fail("delete_token", &[libc::EPERM]);
    let e = reserve_udp_reply_flow(&mut maps, &mut b, &c, &mut 0, 100, Some(&base), sa("8.8.8.8:53"), &[]).unwrap_err();
    assert_eq!(e.message, "(reserve shared-network UDP reply flow: no space left on device | operation not permitted)");
    // EEXIST, a peer found, but the cleanup failed: the peer's reference is dropped again
    let (mut maps, _, _, base) = seeded(17);
    let mut b = book();
    maps.race = Some((key, SharedTokenValue { token_addr: peer_token, generation: 9, last_seen_ns: 0, reserved: 0 }));
    maps.fail("delete_token", &[libc::EPERM]);
    let e = reserve_udp_reply_flow(&mut maps, &mut b, &c, &mut 0, 100, Some(&base), sa("8.8.8.8:53"), &[]).unwrap_err();
    assert_eq!(e.message, "operation not permitted");
    let peer = FlowHandle::from_original(key, peer_token, 7895, 9);
    assert_eq!(b.state(&peer).unwrap().references, 0);
}

/// F13 — shared_network_flow.go:179-183, redirect_address.go:14
#[test]
fn f13_reserve_retains_or_exhausts() {
    let c = control();
    let (mut maps, _, _, base) = seeded(17);
    let mut b = book();
    let (_, flow) =
        reserve_udp_reply_flow(&mut maps, &mut b, &c, &mut 0, 1, Some(&base), sa("8.8.8.8:53"), &[]).unwrap();
    assert_eq!(b.state(&flow).unwrap().references, 1);
    let (mut maps, _, _, base) = seeded(17);
    maps.fail("insert_token", &[libc::EEXIST; 32]);
    let mut seq = 0;
    let e = reserve_udp_reply_flow(&mut maps, &mut b, &c, &mut seq, 1, Some(&base), sa("8.8.8.8:53"), &[]).unwrap_err();
    assert_eq!(e.message, "reserve shared-network UDP reply flow: token attempts exhausted");
    assert_eq!(seq, 32);
    // a prefix that gives no token is exhausted at once (divergence: Go loops)
    let (mut maps, _, _, base) = seeded(17);
    let mut narrow = c;
    narrow.token_ipv4_prefix_bits = 31;
    let mut seq = 0;
    let e = reserve_udp_reply_flow(&mut maps, &mut b, &narrow, &mut seq, 1, Some(&base), sa("8.8.8.8:53"), &[])
        .unwrap_err();
    assert_eq!((e.message.as_str(), seq), ("reserve shared-network UDP reply flow: token attempts exhausted", 0));
}

/// F5/F6, SF-1 — shared_network_flow.go:296: the original entry removed while the token delete
/// failed gives removed = true and the error together.
#[test]
fn f5_f6_removed_and_error_together() {
    let (mut maps, key, _, flow) = seeded(6);
    maps.fail("delete_token", &[libc::EPERM]);
    let (removed, err) = delete_flow_generation(&mut maps, &flow);
    assert!(removed);
    assert_eq!(err.unwrap().message, "operation not permitted");
    assert!(maps.original.is_empty() && maps.token.contains_key(&lk(&key)));
    let (mut maps, _, _, flow) = seeded(6);
    maps.fail("delete_token", &[libc::EIO]);
    let (removed, err) = delete_released(&mut maps, &flow, 2_000);
    assert_eq!((removed, err.unwrap().errno), (true, Some(libc::EIO)));
}

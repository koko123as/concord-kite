use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};

use super::*;

fn key(n: u8) -> ListenerKey {
    let mut token_addr = [0u8; 16];
    token_addr[..4].copy_from_slice(&[198, 18, 0, n]);
    ListenerKey { family: 2, protocol: 17, listener_port: 7890, token_addr }
}

fn original(cookie: u64) -> OriginalDst {
    OriginalDst { family: 2, protocol: 17, port: 53, addr: [1; 16], socket_cookie: cookie, ..Default::default() }
}

type Scan<K, V> = RefCell<VecDeque<(Vec<(K, V)>, Result<MapScanResult, Errno>)>>;

/// In-memory reclaim maps with scripted scans and injectable failures.
#[derive(Default)]
struct Fake {
    tokens: RefCell<HashMap<u64, ListenerKey>>,
    reverse: RefCell<HashMap<ListenerKey, UdpTokenReverseValue>>,
    redirects: RefCell<HashMap<ListenerKey, OriginalDst>>,
    recovery: RefCell<HashMap<ListenerKey, OriginalDst>>,
    flows: RefCell<Vec<UdpFlowKey>>,
    flow_map: bool,
    no_scan_maps: bool,
    fail: RefCell<HashMap<&'static str, i32>>,
    redirect_scans: Scan<ListenerKey, OriginalDst>,
    token_scans: Scan<u64, ListenerKey>,
    scan_budgets: RefCell<Vec<(&'static str, u32)>>,
}

impl Fake {
    fn fail(&self, op: &'static str) -> Result<(), Errno> {
        match self.fail.borrow().get(op) {
            Some(e) => Err(Errno(*e)),
            None => Ok(()),
        }
    }
    fn with_socket(&self, n: u8, cookie: u64) {
        self.tokens.borrow_mut().insert(cookie, key(n));
        self.reverse
            .borrow_mut()
            .insert(key(n), UdpTokenReverseValue { socket_cookie: cookie, network_generation: 1, reserved: 0 });
        self.redirects.borrow_mut().insert(key(n), original(cookie));
    }
}

fn scan_result(n: u32, complete: bool) -> MapScanResult {
    MapScanResult { restarted: false, scanned: n, entries: n, complete }
}

impl ReclaimMaps for Fake {
    fn token(&self, cookie: u64) -> Result<ListenerKey, Errno> {
        self.fail("token")?;
        self.tokens.borrow().get(&cookie).copied().ok_or(Errno(libc::ENOENT))
    }
    fn delete_token(&self, cookie: u64) -> Result<(), Errno> {
        self.fail("delete_token")?;
        self.tokens.borrow_mut().remove(&cookie).map(|_| ()).ok_or(Errno(libc::ENOENT))
    }
    fn token_reverse(&self, key: &ListenerKey) -> Result<UdpTokenReverseValue, Errno> {
        self.fail("token_reverse")?;
        self.reverse.borrow().get(key).copied().ok_or(Errno(libc::ENOENT))
    }
    fn delete_token_reverse(&self, key: &ListenerKey) -> Result<(), Errno> {
        self.fail("delete_token_reverse")?;
        self.reverse.borrow_mut().remove(key).map(|_| ()).ok_or(Errno(libc::ENOENT))
    }
    fn redirect(&self, key: &ListenerKey) -> Result<OriginalDst, Errno> {
        self.fail("redirect")?;
        self.redirects.borrow().get(key).copied().ok_or(Errno(libc::ENOENT))
    }
    fn delete_redirect(&self, key: &ListenerKey) -> Result<(), Errno> {
        self.fail("delete_redirect")?;
        self.redirects.borrow_mut().remove(key).map(|_| ()).ok_or(Errno(libc::ENOENT))
    }
    fn put_recovery(&self, key: &ListenerKey, value: &OriginalDst) -> Result<(), Errno> {
        self.fail("put_recovery")?;
        self.recovery.borrow_mut().insert(*key, *value);
        Ok(())
    }
    fn has_flow_map(&self) -> bool {
        self.flow_map
    }
    fn delete_flow(&self, key: &UdpFlowKey) -> Result<(), Errno> {
        self.fail("delete_flow")?;
        self.flows.borrow_mut().push(*key);
        Ok(())
    }
    fn has_scan_maps(&self) -> bool {
        !self.no_scan_maps
    }
    fn scan_redirects(
        &self,
        _: &mut MapScanScratch<ListenerKey, OriginalDst>,
        _capacity: u32,
        budget: u32,
        visit: &mut dyn FnMut(ListenerKey, OriginalDst),
    ) -> Result<MapScanResult, (MapScanResult, Errno)> {
        self.scan_budgets.borrow_mut().push(("redirect", budget));
        let (entries, r) = self.redirect_scans.borrow_mut().pop_front().unwrap_or((vec![], Ok(scan_result(0, true))));
        for (k, v) in entries {
            visit(k, v);
        }
        r.map_err(|e| (MapScanResult::default(), e))
    }
    fn scan_tokens(
        &self,
        _: &mut MapScanScratch<u64, ListenerKey>,
        _capacity: u32,
        budget: u32,
        visit: &mut dyn FnMut(u64, ListenerKey),
    ) -> Result<MapScanResult, (MapScanResult, Errno)> {
        self.scan_budgets.borrow_mut().push(("token", budget));
        let (entries, r) = self.token_scans.borrow_mut().pop_front().unwrap_or((vec![], Ok(scan_result(0, true))));
        for (k, v) in entries {
            visit(k, v);
        }
        r.map_err(|e| (MapScanResult::default(), e))
    }
}

fn load(enable_udp: bool, socket_release: bool, sk_storage: bool) -> CgroupLoadState {
    CgroupLoadState { enable_udp, socket_release_supported: socket_release, sk_storage, ..Default::default() }
}

/// RC1 — cgroup_runtime.go:470-482
#[test]
fn rc1_cleanup_mode() {
    assert_eq!(cgroup_udp_cleanup_mode(None, true), "disabled");
    assert_eq!(cgroup_udp_cleanup_mode(Some(&load(false, true, false)), true), "disabled");
    assert_eq!(cgroup_udp_cleanup_mode(Some(&load(true, false, false)), false), "lru_fallback");
    assert_eq!(cgroup_udp_cleanup_mode(Some(&load(true, true, false)), false), "invalid");
    assert_eq!(cgroup_udp_cleanup_mode(Some(&load(true, true, false)), true), "socket_release");
}

/// RC2 — cgroup_runtime.go:307-320
#[test]
fn rc2_storage_mode() {
    assert_eq!(cgroup_udp_storage_mode(None), "disabled");
    assert_eq!(cgroup_udp_storage_mode(Some(&load(false, false, true))), "disabled");
    assert_eq!(cgroup_udp_storage_mode(Some(&load(true, false, true))), "socket_storage");
    assert_eq!(cgroup_udp_storage_mode(Some(&load(true, false, false))), "lru");
}

/// RC3 — cgroup_udp_reclaim.go:40-66
#[test]
fn rc3_reclaim_destroyed() {
    let mut store = ReclaimStore::default();
    let fake = Fake::default();
    for cookie in [0, u64::MAX] {
        assert!(reclaim_destroyed_udp_socket(Some(&fake), &mut store, "lru_fallback", cookie)
            .unwrap_err()
            .is_errno(libc::EINVAL));
    }
    assert!(reclaim_destroyed_udp_socket::<Fake>(None, &mut store, "lru_fallback", 5)
        .unwrap_err()
        .is_errno(libc::EBADF));
    assert!(reclaim_destroyed_udp_socket(Some(&fake), &mut store, "socket_release", 5)
        .unwrap_err()
        .is_errno(libc::EOPNOTSUPP));
    assert_eq!(reclaim_destroyed_udp_socket(Some(&fake), &mut store, "lru_fallback", 5).unwrap(), false);
    fake.with_socket(1, 5);
    assert!(reclaim_destroyed_udp_socket(Some(&fake), &mut store, "lru_fallback", 5).unwrap());
    assert!(fake.tokens.borrow().is_empty() && fake.reverse.borrow().is_empty() && fake.redirects.borrow().is_empty());
    assert_eq!(fake.recovery.borrow()[&key(1)].socket_cookie, 5);
    fake.fail.borrow_mut().insert("token", libc::EPERM);
    let e = reclaim_destroyed_udp_socket(Some(&fake), &mut store, "lru_fallback", 5).unwrap_err();
    assert!(e.to_string().starts_with("lookup destroyed UDP socket token: "), "{e}");
}

/// RC6 — cgroup_udp_reclaim.go:179-226
#[test]
fn rc6_reclaim_one_socket() {
    // everything still names the socket: all three removed, the recovery stamped, the flow dropped
    let mut store = ReclaimStore::default();
    let fake = Fake { flow_map: true, ..Default::default() };
    fake.with_socket(1, 5);
    assert!(reclaim_released_udp_socket(&fake, &mut store, &key(1), 5, || 77).unwrap());
    assert_eq!(fake.recovery.borrow()[&key(1)].created_at_ns, 77);
    assert_eq!(fake.flows.borrow().len(), 1);
    assert_eq!(fake.flows.borrow()[0].cookie, 5);
    assert_eq!((store.token_reclaimed, store.redirect_reclaimed), (1, 1));

    // a token of another key, an owner of another cookie, a redirect of another cookie: kept
    let mut store = ReclaimStore::default();
    let fake = Fake::default();
    fake.tokens.borrow_mut().insert(5, key(2));
    fake.reverse.borrow_mut().insert(key(1), UdpTokenReverseValue { socket_cookie: 6, ..Default::default() });
    fake.redirects.borrow_mut().insert(key(1), original(6));
    assert!(!reclaim_released_udp_socket(&fake, &mut store, &key(1), 5, || 1).unwrap());
    assert_eq!((fake.tokens.borrow().len(), fake.reverse.borrow().len(), fake.redirects.borrow().len()), (1, 1, 1));
    assert!(fake.recovery.borrow().is_empty());

    // only the owner left: reclaimed without the token count; no redirect: no recovery
    let mut store = ReclaimStore::default();
    let fake = Fake::default();
    fake.reverse.borrow_mut().insert(key(1), UdpTokenReverseValue { socket_cookie: 5, ..Default::default() });
    assert!(reclaim_released_udp_socket(&fake, &mut store, &key(1), 5, || 1).unwrap());
    assert_eq!((store.token_reclaimed, store.redirect_reclaimed), (0, 0));

    // the cause texts
    for (op, text) in [
        ("token", "lookup released UDP token"),
        ("delete_token", "delete released UDP token"),
        ("token_reverse", "lookup released UDP token owner"),
        ("delete_token_reverse", "delete released UDP token owner"),
        ("redirect", "lookup released UDP redirect"),
        ("put_recovery", "retain recoverable UDP original destination"),
        ("delete_flow", "delete released UDP flow cache"),
        ("delete_redirect", "delete released UDP redirect"),
    ] {
        let fake = Fake { flow_map: true, ..Default::default() };
        fake.with_socket(1, 5);
        fake.fail.borrow_mut().insert(op, libc::EPERM);
        let e = reclaim_released_udp_socket(&fake, &mut ReclaimStore::default(), &key(1), 5, || 1).unwrap_err();
        assert!(e.to_string().starts_with(&format!("{text}: ")), "{op}: {e}");
        assert!(e.is_errno(libc::EPERM));
    }
    // ENOENT on the deletes is fine
    for op in ["delete_token", "delete_token_reverse", "delete_flow", "delete_redirect"] {
        let fake = Fake { flow_map: true, ..Default::default() };
        fake.with_socket(1, 5);
        fake.fail.borrow_mut().insert(op, libc::ENOENT);
        assert!(reclaim_released_udp_socket(&fake, &mut ReclaimStore::default(), &key(1), 5, || 1).unwrap(), "{op}");
    }
}

fn reclaim(
    fake: &Fake,
    store: &mut ReclaimStore,
    mode: &str,
    budget: u32,
    live: &[u64],
    skip: &str,
) -> (UdpSocketReclaimResult, Result<(), TcError>, u32) {
    let mut collects = 0;
    let (r, e) = reclaim_released_udp_sockets(
        Some(fake),
        store,
        mode,
        100,
        budget,
        &mut |set| {
            collects += 1;
            set.clear();
            set.extend(live.iter().copied());
            Ok(skip.to_string())
        },
        &|| 9,
    );
    (r, e, collects)
}

/// RC4 — cgroup_udp_reclaim.go:77-108: the early answers.
#[test]
fn rc4_early_answers() {
    let fake = Fake::default();
    let mut store = ReclaimStore::default();
    let (_, e, _) = reclaim(&fake, &mut store, "lru_fallback", 0, &[], "");
    assert!(e.unwrap_err().is_errno(libc::EINVAL));
    let (r, e) =
        reclaim_released_udp_sockets::<Fake>(None, &mut store, "lru_fallback", 1, 1, &mut |_| Ok(String::new()), &|| 0);
    assert!(e.unwrap_err().is_errno(libc::EBADF));
    assert_eq!(r, UdpSocketReclaimResult::default());
    let (r, e, _) = reclaim(&fake, &mut store, "socket_release", 8, &[], "");
    assert!(e.is_ok());
    assert_eq!((r.complete, r.skipped.as_str()), (true, "not_required"));
    let no_maps = Fake { no_scan_maps: true, ..Default::default() };
    assert!(reclaim(&no_maps, &mut store, "lru_fallback", 8, &[], "").1.unwrap_err().is_errno(libc::EBADF));
    // no candidates: no liveness collection
    let (r, e, collects) = reclaim(&fake, &mut store, "lru_fallback", 8, &[], "");
    assert!(e.is_ok() && r.complete && collects == 0);
}

/// RC4, RC5 — cgroup_udp_reclaim.go:109-176, cgroup_recovery_store.go:50-70: both scans collect
/// deduplicated candidates (cookie 0 skipped), the token scan gets the budget left, live cookies
/// are kept, the rest reclaimed.
#[test]
fn rc4_scan_and_reclaim() {
    let fake = Fake::default();
    fake.with_socket(1, 5);
    fake.with_socket(2, 6);
    fake.redirect_scans.borrow_mut().push_back((
        vec![(key(1), original(5)), (key(2), original(6)), (key(3), original(0))],
        Ok(scan_result(3, true)),
    ));
    fake.token_scans.borrow_mut().push_back((vec![(5, key(1)), (6, key(2))], Ok(scan_result(2, true))));
    let mut store = ReclaimStore::default();
    let (r, e, collects) = reclaim(&fake, &mut store, "lru_fallback", 8, &[6], "");
    assert!(e.is_ok());
    assert_eq!(collects, 1);
    assert_eq!((r.scanned, r.duplicates, r.reclaimed, r.complete), (5, 2, 1, true));
    assert_eq!(*fake.scan_budgets.borrow(), [("redirect", 8), ("token", 5)]);
    assert!(fake.redirects.borrow().contains_key(&key(2)) && !fake.redirects.borrow().contains_key(&key(1)));
    // complete re-arms both scans; the usage: max(redirect 3 - 1, token 2 - 1)
    assert!(!store.redirect_scan_done && !store.token_scan_done);
    assert_eq!(r.usage, MapUsage { entries: 2, capacity: 100 });
}

/// RC4 — :112-136: an incomplete redirect scan is resumed next time without rescanning tokens
/// first; a budget used up by it leaves the token scan for later; scan errors have their cause.
#[test]
fn rc4_resumed_scans_and_errors() {
    let fake = Fake::default();
    fake.redirect_scans.borrow_mut().push_back((vec![], Ok(scan_result(4, false))));
    let mut store = ReclaimStore::default();
    let (r, _, _) = reclaim(&fake, &mut store, "lru_fallback", 4, &[], "");
    assert!(!r.complete);
    assert_eq!(*fake.scan_budgets.borrow(), [("redirect", 4)]);
    assert_eq!(r.usage, MapUsage::default());
    fake.scan_budgets.borrow_mut().clear();
    fake.redirect_scans.borrow_mut().push_back((vec![], Ok(scan_result(1, true))));
    fake.token_scans.borrow_mut().push_back((vec![], Ok(scan_result(1, false))));
    let (r, _, _) = reclaim(&fake, &mut store, "lru_fallback", 4, &[], "");
    assert!(!r.complete && store.redirect_scan_done && !store.token_scan_done);
    fake.scan_budgets.borrow_mut().clear();
    let _ = reclaim(&fake, &mut store, "lru_fallback", 4, &[], "");
    assert_eq!(*fake.scan_budgets.borrow(), [("token", 4)], "the done redirect scan is not repeated");

    let fake = Fake::default();
    fake.redirect_scans.borrow_mut().push_back((vec![], Err(Errno(libc::EPERM))));
    let (r, e, _) = reclaim(&fake, &mut ReclaimStore::default(), "lru_fallback", 4, &[], "");
    assert!(e.unwrap_err().to_string().starts_with("scan UDP redirect state: "));
    assert_eq!(r, UdpSocketReclaimResult::default());
    let fake = Fake::default();
    fake.token_scans.borrow_mut().push_back((vec![], Err(Errno(libc::EPERM))));
    let (_, e, _) = reclaim(&fake, &mut ReclaimStore::default(), "lru_fallback", 4, &[], "");
    assert!(e.unwrap_err().to_string().starts_with("scan UDP token state: "));
}

/// RC4 — :151-160: a skip reason from the liveness ends it complete without reclaiming; a
/// collection failure is `collect live UDP sockets: …`; a reclaim failure ends it.
#[test]
fn rc4_liveness_skip_and_failures() {
    let fake = Fake::default();
    fake.with_socket(1, 5);
    fake.redirect_scans.borrow_mut().push_back((vec![(key(1), original(5))], Ok(scan_result(1, false))));
    let mut store = ReclaimStore::default();
    let (r, e, _) = reclaim(&fake, &mut store, "lru_fallback", 4, &[], "foreign_network_namespace");
    assert!(e.is_ok());
    assert_eq!((r.complete, r.skipped.as_str(), r.reclaimed), (true, "foreign_network_namespace", 0));
    assert!(fake.redirects.borrow().contains_key(&key(1)));

    fake.redirect_scans.borrow_mut().push_back((vec![(key(1), original(5))], Ok(scan_result(1, false))));
    let (_, e) = reclaim_released_udp_sockets(
        Some(&fake),
        &mut ReclaimStore::default(),
        "lru_fallback",
        10,
        4,
        &mut |_| Err("dump UDP sockets: operation not permitted".into()),
        &|| 0,
    );
    assert_eq!(e.unwrap_err().to_string(), "collect live UDP sockets: dump UDP sockets: operation not permitted");

    fake.redirect_scans.borrow_mut().push_back((vec![(key(1), original(5))], Ok(scan_result(1, false))));
    fake.fail.borrow_mut().insert("put_recovery", libc::EPERM);
    let (_, e, _) = reclaim(&fake, &mut ReclaimStore::default(), "lru_fallback", 4, &[], "");
    assert!(e.unwrap_err().to_string().starts_with("retain recoverable UDP original destination: "));
}

/// RC5 — cgroup_recovery_store.go:72-85
#[test]
fn rc5_finish_traversal() {
    let mut store = ReclaimStore { redirect_reclaimed: 2, token_reclaimed: 1, ..Default::default() };
    let none = MapScanResult::default();
    assert_eq!(store.finish_traversal(&scan_result(10, true), &none, 50), MapUsage::default());
    assert_eq!(store.redirect_reclaimed, 0);
    let usage = store.finish_traversal(&none, &scan_result(4, true), 50);
    assert_eq!(usage, MapUsage { entries: 8, capacity: 50 });
    assert_eq!(store.token_reclaimed, 0);
    assert_eq!(store.finish_traversal(&none, &scan_result(4, true), 50), MapUsage { entries: 4, capacity: 50 });
    // reclaimed more than counted never underflows
    let mut store = ReclaimStore { redirect_reclaimed: 9, ..Default::default() };
    store.finish_traversal(&scan_result(3, true), &none, 50);
    assert_eq!(store.finish_traversal(&none, &scan_result(0, true), 50).entries, 0);
}

fn nlmsg(kind: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let len = 16 + payload.len();
    let mut m = Vec::new();
    m.extend((len as u32).to_ne_bytes());
    m.extend(kind.to_ne_bytes());
    m.extend(flags.to_ne_bytes());
    m.extend(seq.to_ne_bytes());
    m.extend(0u32.to_ne_bytes());
    m.extend(payload);
    while m.len() % 4 != 0 {
        m.push(0);
    }
    m
}

fn diag(cookie: u64) -> Vec<u8> {
    let mut p = vec![0u8; 72];
    p[44..48].copy_from_slice(&(cookie as u32).to_ne_bytes());
    p[48..52].copy_from_slice(&((cookie >> 32) as u32).to_ne_bytes());
    p
}

/// RC8 — socket_diag.go:166-177
#[test]
fn rc8_encode_request() {
    let m = encode_inet_diag_dump_request(3, libc::AF_INET6 as u8, libc::IPPROTO_UDP as u8);
    assert_eq!(m.len(), 72);
    assert_eq!(u32::from_ne_bytes(m[0..4].try_into().unwrap()), 72);
    assert_eq!(u16::from_ne_bytes(m[4..6].try_into().unwrap()), 20);
    assert_eq!(u16::from_ne_bytes(m[6..8].try_into().unwrap()), 0x301);
    assert_eq!(u32::from_ne_bytes(m[8..12].try_into().unwrap()), 3);
    assert_eq!((m[16], m[17]), (libc::AF_INET6 as u8, libc::IPPROTO_UDP as u8));
    assert_eq!(u32::from_ne_bytes(m[20..24].try_into().unwrap()), u32::MAX);
}

/// RC8 — socket_diag.go:179-230
#[test]
fn rc8_parse_replies() {
    let mut live = HashSet::new();
    let mut data = nlmsg(20, 0, 7, &diag(0x1_0000_0002));
    data.extend(nlmsg(20, 0, 6, &diag(9))); // another sequence: skipped
    assert_eq!(parse_inet_diag_messages(&data, 7, &mut live), (false, None));
    assert_eq!(live, HashSet::from([0x1_0000_0002]));
    assert_eq!(parse_inet_diag_messages(&nlmsg(3, 0, 7, &0i32.to_ne_bytes()), 7, &mut live), (true, None));
    assert_eq!(parse_inet_diag_messages(&nlmsg(3, 0, 7, &(-2i32).to_ne_bytes()), 7, &mut live), (true, Some(2)));
    assert_eq!(parse_inet_diag_messages(&nlmsg(2, 0, 7, &(-1i32).to_ne_bytes()), 7, &mut live), (true, Some(1)));
    assert_eq!(parse_inet_diag_messages(&nlmsg(2, 0, 7, &[]), 7, &mut live), (true, Some(libc::EBADMSG)));
    // an ERROR with status 0 (an ack) goes on
    assert_eq!(parse_inet_diag_messages(&nlmsg(2, 0, 7, &0i32.to_ne_bytes()), 7, &mut live), (false, None));
    assert_eq!(parse_inet_diag_messages(&nlmsg(4, 0, 0, &[]), 7, &mut live), (false, Some(libc::ENOBUFS)));
    assert_eq!(parse_inet_diag_messages(&nlmsg(20, 0x10, 7, &diag(1)), 7, &mut live), (false, Some(libc::EINTR)));
    assert_eq!(parse_inet_diag_messages(&nlmsg(20, 0, 7, &[0; 10]), 7, &mut live), (false, Some(libc::EBADMSG)));
    let mut bad = nlmsg(20, 0, 7, &diag(1));
    bad[0..4].copy_from_slice(&8u32.to_ne_bytes());
    assert_eq!(parse_inet_diag_messages(&bad, 7, &mut live), (false, Some(libc::EBADMSG)));
    assert_eq!(parse_inet_diag_messages(&[0; 5], 7, &mut live), (false, Some(libc::EBADMSG)));
}

/// RC7 — socket_diag.go:69-101
#[test]
fn rc7_namespaces_and_unavailable() {
    use std::os::unix::fs::MetadataExt;
    assert!(udp_socket_diag_unavailable(Some(libc::ENOENT)));
    assert!(udp_socket_diag_unavailable(Some(libc::EPROTONOSUPPORT)));
    assert!(!udp_socket_diag_unavailable(Some(libc::EPERM)) && !udp_socket_diag_unavailable(None));

    let root = std::env::temp_dir().join(format!("ck-rc7-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for pid in ["1", "2", "self", "3"] {
        std::fs::create_dir_all(root.join(pid).join("ns")).unwrap();
    }
    std::fs::write(root.join("1/ns/net"), b"a").unwrap();
    std::fs::write(root.join("self/ns/net"), b"b").unwrap();
    // pid 3 has no namespace entry (a process that exited): skipped
    let m = std::fs::metadata(root.join("1/ns/net")).unwrap();
    let reference = (m.dev(), m.ino());
    let mut checks = 0;
    assert!(!inspect_network_namespaces(&root, reference, &mut checks).unwrap());
    assert_eq!(checks, 3, "pids 1, 2 and 3; not self");
    std::fs::write(root.join("2/ns/net"), b"c").unwrap();
    assert!(inspect_network_namespaces(&root, reference, &mut 0).unwrap());
    assert!(inspect_network_namespaces(&root.join("missing"), reference, &mut 0)
        .unwrap_err()
        .starts_with("enumerate processes: "));
    let _ = std::fs::remove_dir_all(&root);
}

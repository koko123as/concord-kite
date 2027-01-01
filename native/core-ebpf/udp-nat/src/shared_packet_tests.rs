//! SH1–SH11 of [`super`] (sing-box reF1nd @e04d310 `protocol/ebpf/shared_rewrite_connection.go`,
//! `listener.go`).

use std::sync::Mutex;

use super::*;
use crate::client_state::source_packet_info;

type Flow = u32;

fn a(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[derive(Default)]
struct Backend {
    /// what the next lookup gives: (destination, mac, flow, index) or an error
    lookup: Mutex<Option<Result<(SocketAddr, Vec<u8>, Flow, u32), String>>>,
    lookups: Mutex<Vec<(SocketAddr, SocketAddr)>>,
    released: Mutex<Vec<Flow>>,
    release_error: Mutex<Option<String>>,
    reserve: Mutex<Option<Result<(IpAddr, Flow), String>>>,
    reserves: Mutex<Vec<(Option<Flow>, SocketAddr, Vec<u8>)>>,
}

impl SharedUdpBackend<Flow> for Backend {
    fn lookup_flow(&self, client: SocketAddr, token: SocketAddr) -> Result<LookedUpFlow<Flow>, String> {
        self.lookups.lock().unwrap().push((client, token));
        let (destination, source_mac, flow, interface_index) =
            self.lookup.lock().unwrap().clone().unwrap_or_else(|| Err("no such flow".into()))?;
        Ok(LookedUpFlow { destination, source_mac, flow, interface_index })
    }
    fn release_flow(&self, flow: &Flow) -> Result<(), String> {
        self.released.lock().unwrap().push(*flow);
        match self.release_error.lock().unwrap().clone() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
    fn reserve_udp_reply_flow(
        &self,
        base: Option<&Flow>,
        destination: SocketAddr,
        source_mac: &[u8],
    ) -> Result<(IpAddr, Flow), String> {
        self.reserves.lock().unwrap().push((base.copied(), destination, source_mac.to_vec()));
        self.reserve.lock().unwrap().clone().unwrap_or_else(|| Err("no reply flow".into()))
    }
}

fn source(b: &Arc<Backend>) -> SharedUdpBackendSource<Flow> {
    let b = b.clone();
    Arc::new(move || Some(b.clone() as Arc<dyn SharedUdpBackend<Flow>>))
}

fn none_source() -> SharedUdpBackendSource<Flow> {
    Arc::new(|| None)
}

#[derive(Default)]
struct FakeSend {
    sent: Mutex<Vec<(Vec<u8>, Vec<u8>, SocketAddr, IpAddr)>>,
    no_v4: bool,
    no_v6: bool,
    /// errnos the next sends return, in order
    errors: Mutex<Vec<i32>>,
    /// answer `send_batch` itself (the ext batch writer): record the group, report one busy drop
    batch_writer: bool,
    batches: Mutex<Vec<(usize, SocketAddr, Vec<IpAddr>)>>,
}

impl SharedListenerSend for FakeSend {
    fn send_msg(
        &self,
        payload: &[u8],
        packet_info: &[u8],
        client: SocketAddr,
        source: IpAddr,
    ) -> Option<io::Result<()>> {
        if (source.is_ipv4() && self.no_v4) || (source.is_ipv6() && self.no_v6) {
            return None;
        }
        let mut errors = self.errors.lock().unwrap();
        if !errors.is_empty() {
            return Some(Err(io::Error::from_raw_os_error(errors.remove(0))));
        }
        self.sent.lock().unwrap().push((payload.to_vec(), packet_info.to_vec(), client, source));
        Some(Ok(()))
    }
    fn send_batch(
        &self,
        payloads: &[&[u8]],
        packet_infos: &[&[u8]],
        client: SocketAddr,
        sources: &[IpAddr],
    ) -> (WriteDrops, Option<WriteError>) {
        if !self.batch_writer {
            return write_group_per_packet(
                &mut |p, i, s| self.send_msg(p, i, client, s),
                payloads,
                packet_infos,
                sources,
            );
        }
        self.batches.lock().unwrap().push((payloads.len(), client, sources.to_vec()));
        (WriteDrops { busy: 1, ..Default::default() }, None)
    }
}

type Lines = Arc<Mutex<Vec<String>>>;

fn lines() -> (Lines, impl Fn(String) + Send + Sync) {
    let l: Lines = Arc::default();
    let w = l.clone();
    (l, move |s: String| w.lock().unwrap().push(s))
}

const CLIENT: &str = "10.0.0.2:5000";

fn p(d: &'static [u8]) -> &'static [u8] {
    d
}

/// SH2, SH3, SH4 — shared_rewrite_connection.go:89-115
#[test]
fn sh2_sh4_lookup_binds_and_routes() {
    let b = Arc::new(Backend::default());
    let table = SharedUdpClientTable::<Flow>::default();
    let (orig, warn_original) = lines();
    let (cleanup, warn_cleanup) = lines();
    // a failed lookup: warned and dropped
    let r = shared_packet_binding(
        &*b,
        &source(&b),
        &table,
        a(CLIENT),
        ip("198.18.0.1"),
        7895,
        &warn_original,
        &warn_cleanup,
    );
    assert!(r.is_none());
    assert_eq!(*orig.lock().unwrap(), vec!["lookup shared-network UDP original destination: no such flow"]);
    assert_eq!(*b.lookups.lock().unwrap(), vec![(a(CLIENT), a("198.18.0.1:7895"))]);
    // found: the key and the original destination; the binding installed with the flow
    *b.lookup.lock().unwrap() = Some(Ok((a("1.1.1.1:53"), vec![2, 0, 0, 0, 0, 1], 11, 4)));
    let (key, destination) = shared_packet_binding(
        &*b,
        &source(&b),
        &table,
        a(CLIENT),
        ip("198.18.0.1"),
        7895,
        &warn_original,
        &warn_cleanup,
    )
    .expect("bound");
    assert_eq!(
        key,
        UdpSessionKey {
            source: a(CLIENT),
            scope: UdpSessionScope::SharedRewrite,
            socket_cookie: 0,
            interface_index: 4
        }
    );
    assert_eq!(destination, a("1.1.1.1:53"));
    let state = table.load(&key).expect("session");
    let binding = state.redirect_binding(a("1.1.1.1:53")).expect("binding");
    assert_eq!((binding.address, binding.shared_flow), (ip("198.18.0.1"), Some(11)));
    assert_eq!(state.source_mac_address(), vec![2, 0, 0, 0, 0, 1]);
    assert!(b.released.lock().unwrap().is_empty() && cleanup.lock().unwrap().is_empty());
}

/// SH1 — :84-88: a known token skips the lookup
#[test]
fn sh1_cached_token_skips_the_lookup() {
    let b = Arc::new(Backend::default());
    let table = SharedUdpClientTable::<Flow>::default();
    let (_, w) = lines();
    *b.lookup.lock().unwrap() = Some(Ok((a("1.1.1.1:53"), Vec::new(), 11, 4)));
    let first = shared_packet_binding(&*b, &source(&b), &table, a(CLIENT), ip("198.18.0.1"), 7895, &w, &w);
    *b.lookup.lock().unwrap() = None;
    let again = shared_packet_binding(&*b, &source(&b), &table, a(CLIENT), ip("198.18.0.1"), 7895, &w, &w);
    assert_eq!(first, again);
    assert_eq!(b.lookups.lock().unwrap().len(), 1);
    assert!(b.released.lock().unwrap().is_empty());
}

/// SH3 — :103-109: a looked-up flow the table did not take is released; replaced bindings release
/// theirs
#[test]
fn sh3_untaken_and_replaced_flows_are_released() {
    let b = Arc::new(Backend::default());
    let table = SharedUdpClientTable::<Flow>::default();
    let (_, w) = lines();
    let key = UdpSessionKey {
        source: a(CLIENT),
        scope: UdpSessionScope::SharedRewrite,
        socket_cookie: 0,
        interface_index: 4,
    };
    // the same binding already in the table under another token index entry: not installed
    table.set_shared_binding(
        &key,
        SharedOriginal { destination: Some(a("1.1.1.1:53")), ..Default::default() },
        ip("198.18.0.1"),
        Some(10),
    );
    // a token the index does not know (another client's), same destination and token for this one
    *b.lookup.lock().unwrap() = Some(Ok((a("1.1.1.1:53"), Vec::new(), 12, 4)));
    // the token's original gone (the index misses), the binding itself unchanged
    let state = table.load(&key).unwrap();
    state.write().originals.remove(&ip("198.18.0.1"));
    let r = shared_packet_binding(&*b, &source(&b), &table, a(CLIENT), ip("198.18.0.1"), 7895, &w, &w);
    assert_eq!(r.map(|(_, d)| d), Some(a("1.1.1.1:53")));
    assert_eq!(*b.released.lock().unwrap(), vec![12], "the untaken lookup is released");
    // a rebinding to another token releases the replaced binding's flow (the last reference)
    *b.lookup.lock().unwrap() = Some(Ok((a("1.1.1.1:53"), Vec::new(), 13, 4)));
    shared_packet_binding(&*b, &source(&b), &table, a(CLIENT), ip("198.18.0.2"), 7895, &w, &w).expect("bound");
    assert_eq!(*b.released.lock().unwrap(), vec![12, 10]);
}

/// SH5 — :153-170
#[test]
fn sh5_release_flows() {
    let b = Arc::new(Backend::default());
    let (cleanup, warn) = lines();
    let releases = vec![
        RedirectRelease { reference: None, shared_flow: Some(1) },
        RedirectRelease { reference: None, shared_flow: None },
        RedirectRelease { reference: None, shared_flow: Some(2) },
    ];
    release_flows(&none_source(), releases.clone(), &warn);
    assert!(b.released.lock().unwrap().is_empty());
    release_flows(&source(&b), releases.clone(), &warn);
    assert_eq!(*b.released.lock().unwrap(), vec![1, 2]);
    assert!(cleanup.lock().unwrap().is_empty());
    *b.release_error.lock().unwrap() = Some("EBADF".into());
    release_flows(&source(&b), releases[..1].to_vec(), &warn);
    assert_eq!(*cleanup.lock().unwrap(), vec!["release shared-network flow: EBADF"]);
}

fn writer(b: &Arc<Backend>, send: Arc<FakeSend>) -> (SharedPacketWriter<Flow>, Arc<SharedUdpClientTable<Flow>>) {
    let table: Arc<SharedUdpClientTable<Flow>> = Arc::default();
    let key = UdpSessionKey {
        source: a(CLIENT),
        scope: UdpSessionScope::SharedRewrite,
        socket_cookie: 0,
        interface_index: 4,
    };
    let state = table.claim_nat_state(&key);
    let (_, warn) = lines();
    let w = SharedPacketWriter {
        key,
        client_state: state,
        table: table.clone(),
        backend: source(b),
        send,
        warn_cleanup: Arc::new(warn),
    };
    (w, table)
}

fn bind(w: &SharedPacketWriter<Flow>, destination: &str, token: &str, flow: Option<Flow>) {
    let original =
        SharedOriginal { destination: Some(a(destination)), source_mac: vec![2, 0, 0, 0, 0, 3], ..Default::default() };
    w.table.set_shared_binding(&w.key, original, ip(token), flow);
}

/// SH6 — :139-151: the close deletes the session's generation and releases its flows
#[test]
fn sh6_session_close() {
    let b = Arc::new(Backend::default());
    let (w, table) = writer(&b, Arc::default());
    bind(&w, "1.1.1.1:53", "198.18.0.1", Some(21));
    assert!(w.client_state.is_nat_owned());
    let (_, warn) = lines();
    close_shared_session(&table, &w.key, &w.client_state, &w.backend, &warn);
    assert_eq!(table.count(), 0);
    assert_eq!(*b.released.lock().unwrap(), vec![21]);
}

/// SH7, SH8 — :178-189; listener.go:339-351
#[test]
fn sh7_sh8_write_packet() {
    let b = Arc::new(Backend::default());
    let send = Arc::new(FakeSend::default());
    let (w, _) = writer(&b, send.clone());
    // no binding and no template: a rejected drop, nothing sent
    match w.write(p(b"x"), a("1.1.1.1:53")) {
        Err(WriteError::Drops(d)) => assert_eq!(d.rejected, 1),
        other => panic!("{other:?}"),
    }
    assert!(send.sent.lock().unwrap().is_empty());
    bind(&w, "1.1.1.1:53", "198.18.0.1", Some(21));
    w.write(p(b"reply"), a("1.1.1.1:53")).expect("sent");
    assert_eq!(
        *send.sent.lock().unwrap(),
        vec![(b"reply".to_vec(), source_packet_info(ip("198.18.0.1")), a(CLIENT), ip("198.18.0.1"))]
    );
    // the send's result
    send.errors.lock().unwrap().extend([90, 105, 12, 1]);
    assert!(matches!(w.write(p(b"x"), a("1.1.1.1:53")), Err(WriteError::Drops(d)) if d.too_large == 1));
    assert!(matches!(w.write(p(b"x"), a("1.1.1.1:53")), Err(WriteError::Drops(d)) if d.busy == 1));
    assert!(matches!(w.write(p(b"x"), a("1.1.1.1:53")), Err(WriteError::Drops(d)) if d.busy == 1));
    assert!(matches!(w.write(p(b"x"), a("1.1.1.1:53")), Err(WriteError::Fatal(_))));
    // no listener of the token's family
    let (w6, _) = writer(&b, Arc::new(FakeSend { no_v4: true, ..Default::default() }));
    bind(&w6, "1.1.1.1:53", "198.18.0.1", Some(21));
    match w6.write(p(b"x"), a("1.1.1.1:53")) {
        Err(WriteError::Fatal(e)) => {
            assert_eq!(e.to_string(), "eBPF UDP redirect listener is unavailable for 198.18.0.1")
        }
        other => panic!("{other:?}"),
    }
}

/// SH9 — :191-222; listener.go:353-410
#[test]
fn sh9_write_batch() {
    let b = Arc::new(Backend::default());
    let send = Arc::new(FakeSend::default());
    let (w, _) = writer(&b, send.clone());
    assert!(matches!(w.write_batch(&[]), Err(WriteError::Fatal(e)) if e.kind() == io::ErrorKind::InvalidInput));
    // every binding fails: the rejections alone
    match w.write_batch(&[(p(b"a"), a("1.1.1.1:53")), (p(b"b"), a("1.0.0.1:53"))]) {
        Err(WriteError::Drops(d)) => assert_eq!(d, WriteDrops { rejected: 2, ..Default::default() }),
        other => panic!("{other:?}"),
    }
    bind(&w, "[2001:db8::1]:53", "fd00::1", Some(26));
    bind(&w, "1.1.1.1:53", "198.18.0.1", Some(24));
    // IPv4 first, then IPv6; the unbound packet is rejected (no same-family template: IPv4 has a
    // template, but the backend gives no reply flow)
    let r = w.write_batch(&[(p(b"6"), a("[2001:db8::1]:53")), (p(b"4"), a("1.1.1.1:53")), (p(b"x"), a("8.8.8.8:53"))]);
    match r {
        Err(WriteError::Drops(d)) => assert_eq!(d, WriteDrops { rejected: 1, ..Default::default() }),
        other => panic!("{other:?}"),
    }
    let sent: Vec<IpAddr> = send.sent.lock().unwrap().iter().map(|s| s.3).collect();
    assert_eq!(sent, vec![ip("198.18.0.1"), ip("fd00::1")]);
    // a fatal send stops its group; drops add up; the other family still goes
    send.sent.lock().unwrap().clear();
    send.errors.lock().unwrap().extend([105, 1]);
    let r = w.write_batch(&[
        (p(b"1"), a("1.1.1.1:53")),
        (p(b"2"), a("1.1.1.1:53")),
        (p(b"3"), a("1.1.1.1:53")),
        (p(b"6"), a("[2001:db8::1]:53")),
    ]);
    let mut drops = WriteDrops::default();
    let fatal = crate::service::collect_write_drops(r.err(), &mut drops);
    assert!(fatal.is_some());
    assert_eq!(drops, WriteDrops { busy: 1, ..Default::default() });
    let sent: Vec<Vec<u8>> = send.sent.lock().unwrap().iter().map(|s| s.0.clone()).collect();
    assert_eq!(sent, vec![b"6".to_vec()]);
    // a family without a listener fails its group
    let (w4, _) = writer(&b, Arc::new(FakeSend { no_v6: true, ..Default::default() }));
    bind(&w4, "[2001:db8::1]:53", "fd00::1", Some(26));
    match w4.write_batch(&[(p(b"6"), a("[2001:db8::1]:53"))]) {
        Err(WriteError::Fatal(e)) => assert_eq!(e.to_string(), ERR_BATCH_FAMILY_UNAVAILABLE),
        other => panic!("{other:?}"),
    }
}

/// SH10, SH11 — :224-266
#[test]
fn sh10_sh11_reply_binding_recovery() {
    let b = Arc::new(Backend::default());
    let (w, table) = writer(&b, Arc::default());
    // no template
    assert_eq!(w.ensure_reply_binding(a("8.8.8.8:53")).unwrap_err(), ERR_TEMPLATE);
    // a template without a shared flow is used when no shared one exists
    bind(&w, "1.1.1.1:53", "198.18.0.1", None);
    assert_eq!(w.ensure_reply_binding(a("8.8.8.8:53")).unwrap_err(), "no reply flow");
    assert_eq!(*b.reserves.lock().unwrap(), vec![(None, a("8.8.8.8:53"), vec![2, 0, 0, 0, 0, 3])]);
    // the shared template is preferred; the reserved alias is installed and read back
    bind(&w, "1.0.0.1:53", "198.18.0.2", Some(22));
    *b.reserve.lock().unwrap() = Some(Ok((ip("198.19.0.5"), 31)));
    let binding = w.ensure_reply_binding(a("8.8.8.8:53")).expect("alias");
    assert_eq!((binding.address, binding.shared_flow, binding.reply_alias), (ip("198.19.0.5"), Some(31), true));
    assert_eq!(b.reserves.lock().unwrap()[1].0, Some(22));
    // an existing binding is used without reserving
    let n = b.reserves.lock().unwrap().len();
    assert_eq!(w.ensure_reply_binding(a("8.8.8.8:53")).unwrap().address, ip("198.19.0.5"));
    assert_eq!(b.reserves.lock().unwrap().len(), n);
    // a closed session: the alias is not installed, the new flow released, the error returned
    let (_, warn) = lines();
    close_shared_session(&table, &w.key, &w.client_state, &w.backend, &warn);
    b.released.lock().unwrap().clear();
    let state = table.claim_nat_state(&w.key);
    assert!(!Arc::ptr_eq(&state, &w.client_state));
    // the old generation has no binding left to template from
    assert_eq!(w.ensure_reply_binding(a("9.9.9.9:53")).unwrap_err(), ERR_TEMPLATE);
    // a template present in a generation that is no longer current
    {
        let stale = SharedPacketWriter {
            key: w.key,
            client_state: Arc::new(SharedUdpClientState::default()),
            table: table.clone(),
            backend: w.backend.clone(),
            send: w.send.clone(),
            warn_cleanup: w.warn_cleanup.clone(),
        };
        let binding = SharedRedirectBinding {
            address: ip("198.18.0.1"),
            packet_info: Vec::new(),
            connected: false,
            reference: crate::shared_udp_state::RedirectReference { client: a(CLIENT), address: ip("198.18.0.1") },
            shared_flow: Some(22),
            reply_alias: false,
        };
        stale.client_state.write().bindings.set(a("1.1.1.1:53"), binding);
        *b.reserve.lock().unwrap() = Some(Ok((ip("198.19.0.6"), 32)));
        assert_eq!(stale.ensure_reply_binding(a("9.9.9.9:53")).unwrap_err(), ERR_ALIAS_REJECTED);
        assert_eq!(*b.released.lock().unwrap(), vec![32]);
    }
    // no backend
    let (mut w2, _) = writer(&b, Arc::default());
    bind(&w2, "1.1.1.1:53", "198.18.0.1", Some(1));
    w2.backend = none_source();
    assert_eq!(w2.ensure_reply_binding(a("8.8.8.8:53")).unwrap_err(), ERR_BACKEND_CLOSED);
}

/// SH9 — listener.go:389-396 `writeGroup`'s per-packet branch: drops skip their datagram, a fatal
/// error or a missing listener stops the group.
#[test]
fn sh9_write_group_per_packet() {
    let results = Mutex::new(vec![Some(105), Some(90), None, Some(1), None]);
    let sent = Mutex::new(Vec::new());
    let mut send = |d: &[u8], _i: &[u8], _s: IpAddr| {
        let r = results.lock().unwrap().remove(0);
        sent.lock().unwrap().push(d.to_vec());
        Some(r.map_or(Ok(()), |e| Err(io::Error::from_raw_os_error(e))))
    };
    let src = [ip("198.18.0.1"); 5];
    let infos: [&[u8]; 5] = [&[]; 5];
    let (d, f) = write_group_per_packet(&mut send, &[p(b"1"), p(b"2"), p(b"3"), p(b"4"), p(b"5")], &infos, &src);
    assert_eq!(d, WriteDrops { busy: 1, too_large: 1, ..Default::default() });
    assert!(matches!(f, Some(WriteError::Fatal(e)) if e.raw_os_error() == Some(1)));
    assert_eq!(sent.lock().unwrap().len(), 4, "nothing after the fatal error");
    let (d, f) = write_group_per_packet(&mut |_, _, _| None, &[p(b"1")], &infos[..1], &src[..1]);
    assert_eq!(d, WriteDrops::default());
    assert!(matches!(f, Some(WriteError::Fatal(e)) if e.to_string() == ERR_BATCH_FAMILY_UNAVAILABLE));
}

/// SH9 — :191-222; listener.go:372-397, :386-388: each family's group is one
/// `send_batch` (the listener's batch writer), IPv4 first, with every packet's token packet
/// info; the writer's drops add to the batch's count.
#[test]
fn sh9_each_family_is_one_send_batch() {
    let b = Arc::new(Backend::default());
    let send = Arc::new(FakeSend { batch_writer: true, ..Default::default() });
    let (w, _) = writer(&b, send.clone());
    bind(&w, "[2001:db8::1]:53", "fd00::1", Some(26));
    bind(&w, "1.1.1.1:53", "198.18.0.1", Some(24));
    let r = w.write_batch(&[
        (p(b"6"), a("[2001:db8::1]:53")),
        (p(b"4"), a("1.1.1.1:53")),
        (p(b"5"), a("1.1.1.1:53")),
        (p(b"x"), a("8.8.8.8:53")),
    ]);
    match r {
        Err(WriteError::Drops(d)) => assert_eq!(d, WriteDrops { busy: 2, rejected: 1, ..Default::default() }),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        *send.batches.lock().unwrap(),
        vec![(2, a(CLIENT), vec![ip("198.18.0.1"), ip("198.18.0.1")]), (1, a(CLIENT), vec![ip("fd00::1")]),]
    );
    assert!(send.sent.lock().unwrap().is_empty());
}

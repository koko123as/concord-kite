//! Behaviour list of [`super`] (sing-tun @561a769), one test per item.
//!
//! | # | behaviour | Go source | test |
//! |---|---|---|---|
//! | 1 | groups: link, v4/v6 addr, v4/v6 route; Android adds v4/v6 rule | monitor_linux.go:21-25, 74-76 | `groups` |
//! | 2 | non-route messages are updates | monitor_linux.go:133-135 | `filter_cases` |
//! | 3 | default routes (dst_len 0) are updates | monitor_linux.go:136-138 | `filter_cases` |
//! | 4 | a prefix route is an update only with OIF and no gateway/via | monitor_linux.go:139-153 | `filter_cases` |
//! | 5 | unparsable buffers are updates; an empty one is not | monitor_linux.go:129-132 | `filter_cases` |
//! | 6 | several messages: any qualifying one makes the buffer an update | monitor_linux.go:133 (ContainsFunc) | `filter_cases` |
//! | 7 | debounce: first emits at once, a burst collapses into one at window end, quiet window ends | monitor_linux.go:157-188 | `debounce_sequence`, `debounce_thread_collapses_bursts` |
//! | 8 | callbacks: copied under the lock, called outside; unregister removes | monitor_shared.go:17-36 | `callbacks_register_and_unregister` |
//! | 9 | default monitor: start checks at once and emits the first interface | monitor_shared.go:68-72 | `default_monitor_transitions` |
//! | 10 | unchanged default: no emit; changed index or name: emit | monitor_linux_default.go:48-52 | `default_monitor_transitions` |
//! | 11 | no route: emit None once, current cleared | monitor_shared.go:101-106 | `default_monitor_transitions` |
//! | 12 | lookup error: logged, check re-armed one second later | monitor_shared.go:107-109, 74-85 | `default_monitor_retries_after_error` |
//! | 13 | network update re-arms the delayed check; close stops it and unsubscribes | monitor_shared.go:74-85, 117-128 | `default_monitor_follows_network_updates` |
//! | 14 | close twice is ErrClosed | monitor_linux.go:190-199 | `close_twice_is_closed` |
//! | 15 | real kernel: a link event reaches the callback (privileged) | monitor_linux_test.go:18 (subscription half) | `privileged_link_event_reaches_callback` |
//! | 16 | currentDefaultInterfaceName: the held default through hostDefaultInterfaceName; error keeps it, no route clears it (check first: inferred, no core monitor) | interface_events.go:274-288, monitor_shared.go:102-114 | `current_default_interface_name_reads_the_held_default` |
//!
//! Not ported: monitor_linux_test.go's receive-overrun CPU budget (needs 4096 route adds and a
//! socket-drop counter from /proc/net/netlink); the ENOBUFS branch is covered by reading it as an
//! update in `read_loop` (monitor_linux.go:110) — 推断 equivalent, to be exercised by CI.

use super::*;
use std::sync::atomic::AtomicUsize;

fn nlmsg(ty: u16, payload: &[u8]) -> Vec<u8> {
    let len = NLMSG_HDRLEN + payload.len();
    let mut v = (len as u32).to_ne_bytes().to_vec();
    v.extend_from_slice(&ty.to_ne_bytes());
    v.extend_from_slice(&[0; 10]);
    v.extend_from_slice(payload);
    v.resize((v.len() + 3) & !3, 0);
    v
}

fn route(dst_len: u8, attrs: &[u16]) -> Vec<u8> {
    let mut p = vec![0u8; RTMSG_LEN];
    p[0] = libc::AF_INET as u8;
    p[1] = dst_len;
    for &a in attrs {
        p.extend_from_slice(&8u16.to_ne_bytes());
        p.extend_from_slice(&a.to_ne_bytes());
        p.extend_from_slice(&[0; 4]);
    }
    p
}

#[test]
fn groups() {
    assert_eq!(network_groups(false), 0x1 | 0x10 | 0x100 | 0x40 | 0x400);
    assert_eq!(network_groups(true), network_groups(false) | 0x80 | 0x40000);
}

#[test]
fn filter_cases() {
    const RTM_NEWLINK: u16 = 16;
    const RTM_NEWADDR: u16 = 20;
    assert!(is_network_update(&nlmsg(RTM_NEWLINK, &[0; 16])));
    assert!(is_network_update(&nlmsg(RTM_NEWADDR, &[0; 8])));
    assert!(is_network_update(&nlmsg(RTM_NEWROUTE, &route(0, &[RTA_GATEWAY, RTA_OIF]))));
    assert!(is_network_update(&nlmsg(RTM_DELROUTE, &route(0, &[]))));
    assert!(is_network_update(&nlmsg(RTM_NEWROUTE, &route(24, &[RTA_OIF]))));
    assert!(!is_network_update(&nlmsg(RTM_NEWROUTE, &route(24, &[RTA_OIF, RTA_GATEWAY]))));
    assert!(!is_network_update(&nlmsg(RTM_DELROUTE, &route(64, &[RTA_OIF, RTA_VIA]))));
    assert!(!is_network_update(&nlmsg(RTM_NEWROUTE, &route(24, &[]))));
    // unparsable
    assert!(is_network_update(&[1, 2, 3]));
    let mut bad = nlmsg(RTM_NEWROUTE, &route(24, &[]));
    bad[0..4].copy_from_slice(&999u32.to_ne_bytes());
    assert!(is_network_update(&bad));
    assert!(is_network_update(&nlmsg(RTM_NEWROUTE, &[0, 24])), "short rtmsg");
    assert!(!is_network_update(&[]));
    // a batch with one qualifying message
    let mut batch = nlmsg(RTM_NEWROUTE, &route(24, &[]));
    assert!(!is_network_update(&batch));
    batch.extend(nlmsg(RTM_NEWLINK, &[0; 16]));
    assert!(is_network_update(&batch));
}

#[test]
fn debounce_sequence() {
    let mut d = UpdateDebounce::default();
    assert!(d.on_update(), "first update emits at once");
    assert!(d.window_open());
    assert!(!d.on_update());
    assert!(!d.on_update());
    assert!(d.on_timer(), "the burst collapses into one at window end");
    assert!(d.window_open(), "and opens the next window");
    assert!(!d.on_timer(), "a quiet window ends");
    assert!(!d.window_open());
    assert!(d.on_update());
}

#[test]
fn debounce_thread_collapses_bursts() {
    let (tx, rx) = mpsc::sync_channel(1);
    let closed = Arc::new(AtomicBool::new(false));
    let emitted = Arc::new(AtomicUsize::new(0));
    let h = {
        let (c, e) = (closed.clone(), emitted.clone());
        std::thread::spawn(move || {
            update_loop(rx, c, Duration::from_millis(100), move || {
                e.fetch_add(1, Ordering::SeqCst);
            })
        })
    };
    tx.send(()).unwrap();
    std::thread::sleep(Duration::from_millis(30));
    assert_eq!(emitted.load(Ordering::SeqCst), 1);
    for _ in 0..5 {
        let _ = tx.try_send(());
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(emitted.load(Ordering::SeqCst), 2);
    closed.store(true, Ordering::SeqCst);
    h.join().unwrap();
}

#[test]
fn callbacks_register_and_unregister() {
    let cbs = Callbacks::default();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let id = cbs.register(Arc::new(move || {
        h.fetch_add(1, Ordering::SeqCst);
    }));
    let h2 = hits.clone();
    let id2 = cbs.register(Arc::new(move || {
        h2.fetch_add(10, Ordering::SeqCst);
    }));
    cbs.emit();
    assert_eq!(hits.load(Ordering::SeqCst), 11);
    cbs.unregister(id);
    cbs.emit();
    assert_eq!(hits.load(Ordering::SeqCst), 21);
    cbs.unregister(id2);
    assert_eq!(cbs.len(), 0);
}

struct FakeNetwork(Callbacks);
impl NetworkUpdates for FakeNetwork {
    fn register(&self, callback: Arc<dyn Fn() + Send + Sync>) -> CallbackId {
        self.0.register(callback)
    }
    fn unregister(&self, id: CallbackId) {
        self.0.unregister(id)
    }
}

type Seen = Arc<Mutex<Vec<Option<String>>>>;

fn scripted(
    script: Vec<Result<Option<(u32, &'static str)>, &'static str>>,
) -> (Arc<DefaultInterfaceMonitor>, Seen, Arc<Mutex<Vec<String>>>) {
    let script = Arc::new(Mutex::new(script));
    let last = Arc::new(Mutex::new(Ok(None)));
    let lookup: DefaultLookup = Arc::new(move || {
        let mut s = script.lock().unwrap();
        let next = if s.is_empty() { *last.lock().unwrap() } else { s.remove(0) };
        *last.lock().unwrap() = next;
        next.map(|o| o.map(|(index, name)| DefaultInterface { index, name: name.into() })).map_err(String::from)
    });
    let logs = Arc::new(Mutex::new(vec![]));
    let l = logs.clone();
    let m = DefaultInterfaceMonitor::new(lookup, Arc::new(move |_, s: &str| l.lock().unwrap().push(s.to_string())));
    let seen: Seen = Arc::default();
    let s = seen.clone();
    m.register(Arc::new(move |i| s.lock().unwrap().push(i.map(|i| i.name.clone()))));
    (m, seen, logs)
}

#[test]
fn default_monitor_transitions() {
    let (m, seen, _) = scripted(vec![
        Ok(Some((8, "wlan0"))),
        Ok(Some((8, "wlan0"))),
        Ok(None),
        Ok(None),
        Ok(Some((19, "rmnet_data0"))),
        Ok(Some((21, "rmnet_data0"))),
    ]);
    let net = FakeNetwork(Callbacks::default());
    m.start(&net);
    assert_eq!(net.0.len(), 1);
    for _ in 0..5 {
        m.post_check_update();
    }
    assert_eq!(
        *seen.lock().unwrap(),
        vec![Some("wlan0".into()), None, Some("rmnet_data0".into()), Some("rmnet_data0".into())]
    );
    assert_eq!(m.default_interface(), Some(DefaultInterface { index: 21, name: "rmnet_data0".into() }));
    m.close(&net);
    assert_eq!(net.0.len(), 0);
}

#[test]
fn default_monitor_retries_after_error() {
    let (m, seen, logs) = scripted(vec![Err("EINTR"), Ok(Some((8, "wlan0")))]);
    let net = FakeNetwork(Callbacks::default());
    let t0 = Instant::now();
    m.start(&net);
    assert_eq!(*logs.lock().unwrap(), vec!["check interface: EINTR".to_string()]);
    let due = m.pending_check().expect("re-armed");
    assert!(due >= t0 + DEFAULT_CHECK_DELAY);
    // the timer thread runs the check about a second later
    let deadline = Instant::now() + Duration::from_secs(3);
    while seen.lock().unwrap().is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(*seen.lock().unwrap(), vec![Some("wlan0".to_string())]);
    assert!(Instant::now() - t0 >= DEFAULT_CHECK_DELAY);
    m.close(&net);
}

#[test]
fn default_monitor_follows_network_updates() {
    let (m, seen, _) = scripted(vec![Ok(Some((8, "wlan0"))), Ok(Some((9, "eth0")))]);
    let net = FakeNetwork(Callbacks::default());
    m.start(&net);
    assert_eq!(m.pending_check(), None);
    net.0.emit();
    assert!(m.pending_check().is_some(), "a network update arms the delayed check");
    let deadline = Instant::now() + Duration::from_secs(3);
    while seen.lock().unwrap().len() < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(*seen.lock().unwrap(), vec![Some("wlan0".to_string()), Some("eth0".to_string())]);
    m.close(&net);
    net.0.emit();
    assert_eq!(m.pending_check(), None, "closed monitor ignores updates");
    assert_eq!(net.0.len(), 0);
}

// interface_events.go:274-288 over monitor_shared.go:102-114: the executor reads the monitor's
// held default; a failed check keeps the previous interface, ErrNoRoute clears it, and a delivery
// pair's host end reads as "" (review O3).
#[test]
fn current_default_interface_name_reads_the_held_default() {
    let (m, _, logs) = scripted(vec![
        Ok(Some((8, "wlan0"))),
        Err("list rules: operation not permitted"),
        Ok(None),
        Err("find link by index: invalid argument"),
        Ok(Some((30, "sbt0123abcd"))),
        Ok(Some((9, "rmnet_data1"))),
    ]);
    assert_eq!(current_default_interface_name(&m), "wlan0");
    assert_eq!(current_default_interface_name(&m), "wlan0");
    assert_eq!(*logs.lock().unwrap(), vec!["check interface: list rules: operation not permitted".to_string()]);
    assert_eq!(current_default_interface_name(&m), "");
    assert_eq!(current_default_interface_name(&m), "");
    assert_eq!(current_default_interface_name(&m), "");
    assert_eq!(m.default_interface(), Some(DefaultInterface { index: 30, name: "sbt0123abcd".into() }));
    assert_eq!(current_default_interface_name(&m), "rmnet_data1");
}

#[test]
fn close_twice_is_closed() {
    let m = NetworkUpdateMonitor::new(false, Arc::new(|_, _| {})).unwrap();
    assert_eq!(m.close(), Ok(()));
    assert_eq!(m.close(), Err(MonitorError::Closed));
    assert_eq!(m.start(), Err(MonitorError::Closed));
}

fn privileged() -> bool {
    if std::env::var("KITE_EBPF_PRIV").as_deref() == Ok("1") {
        return true;
    }
    eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs CAP_NET_ADMIN)");
    false
}

/// `KITE_EBPF_PRIV=1 cargo test -p core-ebpf-tc -- --ignored --test-threads=1` (root).
#[test]
#[ignore]
fn privileged_link_event_reaches_callback() {
    if !privileged() {
        return;
    }
    let m = NetworkUpdateMonitor::new(false, Arc::new(|_, e: &str| eprintln!("{e}"))).unwrap();
    let (tx, rx) = mpsc::channel();
    let tx = Mutex::new(tx);
    m.register(Arc::new(move || {
        let _ = tx.lock().unwrap().send(());
    }));
    m.start().unwrap();
    let name = format!("kbm{}", std::process::id() % 100000);
    let peer = format!("{name}p");
    let ip = |args: &[&str]| std::process::Command::new("ip").args(args).status().map(|s| s.success()).unwrap_or(false);
    assert!(ip(&["link", "add", &name, "type", "veth", "peer", "name", &peer]), "ip link add veth");
    let got = rx.recv_timeout(Duration::from_secs(3));
    ip(&["link", "del", &name]);
    got.expect("link event did not reach the callback");
    m.close().unwrap();
}

// sing-tun monitor_shared.go:102-110 with monitor_android.go:48-51 (review D2): an Android default
// table whose first route has no output interface fails in LinkByIndex(0); the error is logged,
// the check re-armed for a second later and the previous default kept, with no callback.
#[test]
fn default_monitor_lookup_error_keeps_the_previous_default() {
    let (m, seen, logs) =
        scripted(vec![Ok(Some((8, "wlan0"))), Err("find link by index: invalid argument"), Ok(Some((8, "wlan0")))]);
    let net = FakeNetwork(Callbacks::default());
    m.start(&net);
    m.post_check_update();
    assert_eq!(*logs.lock().unwrap(), vec!["check interface: find link by index: invalid argument".to_string()]);
    assert!(m.pending_check().is_some());
    assert_eq!(m.default_interface(), Some(DefaultInterface { index: 8, name: "wlan0".into() }));
    assert_eq!(*seen.lock().unwrap(), vec![Some("wlan0".to_string())]);
    m.close(&net);
}

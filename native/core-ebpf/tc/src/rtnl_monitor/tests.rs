//! Behaviour list of [`super`] (sing-tun @6aa3075; line numbers from it — monitor_linux.go is
//! identical to @561a769, monitor_shared.go to @302c492), one test per item.
//!
//! | # | behaviour | Go source | test |
//! |---|---|---|---|
//! | 1 | groups: link, v4/v6 addr, v4/v6 route; Android adds v4/v6 rule | monitor_linux.go:21-25, 74-76 | `groups` |
//! | 2 | non-route messages are updates | monitor_linux.go:133-135 | `filter_cases` |
//! | 3 | default routes (dst_len 0) are updates | monitor_linux.go:136-138 | `filter_cases` |
//! | 4 | a prefix route is an update only with OIF and no gateway/via | monitor_linux.go:139-153 | `filter_cases` |
//! | 5 | unparsable buffers are updates; an empty one is not | monitor_linux.go:129-132 | `filter_cases` |
//! | 5a | N1: fewer than 16 trailing bytes end the split without an error | syscall/netlink_linux.go:127 | `n1_trailing_bytes_are_ignored` |
//! | 5b | N2: the 4-aligned message length is checked against the buffer (EINVAL → update) | syscall/netlink_linux.go:141-143 | `n2_aligned_length_is_checked` |
//! | 5c | N3: an attribute shorter than 4 or longer than what remains is EINVAL (update); the attribute type is compared raw, flag bits included; an aligned length past the end is an update (decision: NetProxy, GOOS=android, never parses — every read is an update; Go linux panics) | syscall/netlink_linux.go:157-188, monitor_linux.go:118 | `n3_attribute_errors_and_raw_types`, `android_reads_skip_the_filter` |
//! | 5d | the whole filter equals a literal transcription of the Go code over random (mostly malformed) buffers | monitor_linux.go:128-155 + syscall | `prop_matches_go_transcription` |
//! | 6 | several messages: any qualifying one makes the buffer an update | monitor_linux.go:133 (ContainsFunc) | `filter_cases` |
//! | 7 | debounce: first emits at once, a burst collapses into one at window end, quiet window ends | monitor_linux.go:157-188 | `debounce_sequence`, `debounce_thread_collapses_bursts` |
//! | 8 | callbacks: copied under the lock, called outside; unregister removes | monitor_shared.go:17-36 | `callbacks_register_and_unregister` |
//! | 9 | default monitor: start registers, then checks at once and emits the first interface | monitor_shared.go:65-69 (@6aa3075) | `default_monitor_transitions` |
//! | 10 | unchanged default: no emit; changed index or name: emit | monitor_linux_default.go:44-48 | `default_monitor_transitions` |
//! | 11 | no route: emit None once, current cleared | monitor_shared.go:91-96 (@6aa3075) | `default_monitor_transitions` |
//! | 12 | lookup error: logged, check re-armed one second later | monitor_shared.go:97-99, 71-79 (@6aa3075) | `default_monitor_retries_after_error` |
//! | 13 | network update arms the delayed check; after close the network callback is gone, so updates no longer arm it | monitor_shared.go:66, 71-79, 105-110 (@6aa3075) | `default_monitor_follows_network_updates` |
//! | 13a | a second update resets the armed check to one second from now (Timer.Reset) | monitor_shared.go:74-78 (@6aa3075) | `default_monitor_update_resets_deadline` |
//! | 13b | close only unregisters the network callback: an armed check still runs and still calls back | monitor_shared.go:105-110 (@6aa3075) | `default_monitor_close_keeps_armed_check` |
//! | 13c | after close a failing check still re-arms every second until one succeeds | monitor_shared.go:81-103, 105-110 (@6aa3075) | `default_monitor_close_keeps_retrying` |
//! | 13d | close before start (no element) unregisters nothing; closing twice is harmless and returns nothing | monitor_shared.go:105-110 (@6aa3075) | `default_monitor_close_without_start` |
//! | 13e | delayCheckUpdate has no closed check: called after close it arms the check | monitor_shared.go:71-79 (@6aa3075) | `default_monitor_close_keeps_delay_check` |
//! | 13g | a monitor that was never started (no timer thread) does not hold itself when a check is armed, so it is freed when its owner drops it | monitor_shared.go:75 (@6aa3075; review §8) | `default_monitor_unstarted_is_not_self_held` |
//! | 13f | an armed check keeps the monitor alive (AfterFunc holds it) and runs after the owner drops it; an idle monitor is freed | monitor_shared.go:75 (@6aa3075) | `default_monitor_armed_check_outlives_owner` |
//! | 14 | close twice is ErrClosed | monitor_linux.go:190-199 | `close_twice_is_closed` |
//! | 14b | Android also joins RTNLGRP_TC after the bind groups; Linux joins only the bind groups | monitor_linux.go:73-95 | `android_subscription_joins_tc_group` |
//! | 14c | a refused TC membership only logs Debug "TC notifications unavailable: <err>" and is not an error; nothing is tried off Android | monitor_linux.go:89-95 | `tc_membership_refusal_only_logs_debug` |
//! | 15 | real kernel: a link event reaches the callback (privileged) | monitor_linux_test.go:18 (subscription half) | `privileged_link_event_reaches_callback` |
//! | 15b | N5a: a failed read logs `read netlink socket: read netlink: <errno>` (os.NewFile name "netlink", *os.PathError); a 0-byte read is io.EOF, logs `read netlink socket: EOF` and ends the loop; ENOBUFS is an unfiltered update; EAGAIN/EINTR retry | monitor_linux.go:100, 108-116 | `read_step_texts_and_eof` |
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
    // fewer than a header's bytes: no message at all (N1)
    assert!(!is_network_update(&[1, 2, 3]));
    // unparsable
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
fn n1_trailing_bytes_are_ignored() {
    let mut buf = nlmsg(RTM_NEWROUTE, &route(24, &[RTA_OIF, RTA_GATEWAY]));
    assert!(!is_network_update(&buf));
    for extra in 1..NLMSG_HDRLEN {
        let mut b = buf.clone();
        b.extend(std::iter::repeat_n(0xffu8, extra));
        assert!(!is_network_update(&b), "{extra} trailing bytes");
    }
    // a 16th byte makes a header: then it is judged (a 0xffffffff length is EINVAL)
    buf.extend([0xffu8; NLMSG_HDRLEN]);
    assert!(is_network_update(&buf));
}

#[test]
fn n2_aligned_length_is_checked() {
    // a last message of length 33 in a 33-byte buffer: aligned to 36 > 33 → EINVAL
    let mut payload = route(24, &[RTA_OIF, RTA_GATEWAY]);
    payload.push(0);
    let len = NLMSG_HDRLEN + payload.len();
    assert_eq!(len % 4, 1);
    let mut buf = (len as u32).to_ne_bytes().to_vec();
    buf.extend_from_slice(&RTM_NEWROUTE.to_ne_bytes());
    buf.extend_from_slice(&[0; 10]);
    buf.extend_from_slice(&payload);
    assert!(is_network_update(&buf), "unpadded last message");
    buf.resize((buf.len() + 3) & !3, 0);
    assert!(!is_network_update(&buf), "padded, it is a gateway route");
}

#[test]
fn n3_attribute_errors_and_raw_types() {
    let with_attrs = |raw: &[u8]| {
        let mut p = route(24, &[RTA_OIF, RTA_GATEWAY]);
        p.extend_from_slice(raw);
        nlmsg(RTM_NEWROUTE, &p)
    };
    // a well-formed trailing attribute keeps the answer
    assert!(!is_network_update(&with_attrs(&[8, 0, 99, 0, 0, 0, 0, 0])));
    // length < 4: EINVAL → update (Rust used to stop and answer from what it had)
    assert!(is_network_update(&with_attrs(&[2, 0, 99, 0])));
    // length past the end
    assert!(is_network_update(&with_attrs(&[12, 0, 99, 0, 0, 0, 0, 0])));
    // raw types: OIF with NLA_F_NESTED is not OIF, so a lone flagged OIF is no update
    let flagged = |ty: u16| {
        let mut p = route(24, &[]);
        p.extend_from_slice(&8u16.to_ne_bytes());
        p.extend_from_slice(&ty.to_ne_bytes());
        p.extend_from_slice(&[0; 4]);
        nlmsg(RTM_NEWROUTE, &p)
    };
    assert!(is_network_update(&flagged(RTA_OIF)));
    assert!(!is_network_update(&flagged(RTA_OIF | 0x8000)));
    assert!(!is_network_update(&flagged(RTA_OIF | 0x4000)));
    // an unaligned last attribute that ends exactly at the message end, aligned past it
    let mut p = route(24, &[RTA_OIF]);
    p.extend_from_slice(&[5, 0, 99, 0, 0]);
    let len = NLMSG_HDRLEN + p.len();
    let mut buf = (len as u32).to_ne_bytes().to_vec();
    buf.extend_from_slice(&RTM_NEWROUTE.to_ne_bytes());
    buf.extend_from_slice(&[0; 10]);
    buf.extend_from_slice(&p);
    buf.resize((buf.len() + 3) & !3, 0);
    assert!(is_network_update(&buf), "decision: as NetProxy on android, where this read is an update unparsed");
    assert!(read_is_update(true, false, &buf));
}

/// A literal transcription of sing-tun monitor_linux.go:128-155 with Go's `syscall` parsers
/// (netlink_linux.go:125-188), written apart from the implementation: `None` where Go panics.
fn go_is_network_update(buffer: &[u8]) -> Option<bool> {
    let mut msgs: Vec<(u16, &[u8])> = Vec::new();
    let mut b = buffer;
    while b.len() >= 16 {
        let h_len = u32::from_ne_bytes(b[0..4].try_into().unwrap()) as usize;
        let l = (h_len + 3) & !3; // nlmAlignOf
        if h_len < 16 || l > b.len() {
            return Some(true); // err != nil
        }
        msgs.push((u16::from_ne_bytes(b[4..6].try_into().unwrap()), &b[16..h_len]));
        b = &b[l..];
    }
    for (ty, data) in msgs {
        if ty != RTM_NEWROUTE && ty != RTM_DELROUTE {
            return Some(true);
        }
        // DeserializeRtMsg reads 12 bytes through the slice's capacity; past the buffer it panics
        if data.len() < 12 {
            if data.len() >= 2 && data[1] == 0 {
                return Some(true);
            }
            return None;
        }
        if data[1] == 0 {
            return Some(true);
        }
        let mut a = &data[12..];
        let (mut has_interface, mut has_next_hop) = (false, false);
        let mut parse_err = false;
        while a.len() >= 4 {
            let a_len = u16::from_ne_bytes(a[0..2].try_into().unwrap()) as usize;
            let a_type = u16::from_ne_bytes(a[2..4].try_into().unwrap());
            if a_len < 4 || a_len > a.len() {
                parse_err = true;
                break;
            }
            match a_type {
                4 => has_interface = true,
                5 | 18 => has_next_hop = true,
                _ => {}
            }
            let alen = (a_len + 3) & !3; // rtaAlignOf
            if alen > a.len() {
                return None; // b[alen:] panics
            }
            a = &a[alen..];
        }
        if parse_err || (has_interface && !has_next_hop) {
            return Some(true);
        }
    }
    Some(false)
}

/// Buffers built from route-like messages, then mutated byte by byte.
fn arb_buffer() -> impl proptest::strategy::Strategy<Value = Vec<u8>> {
    use proptest::prelude::*;
    let attr = (prop_oneof![Just(4u16), Just(5), Just(18), Just(1), any::<u16>()], 0usize..12, 0u16..24);
    let msg = (
        prop_oneof![Just(RTM_NEWROUTE), Just(RTM_DELROUTE), Just(16u16), any::<u16>()],
        prop_oneof![Just(0u8), Just(24), any::<u8>()],
        proptest::collection::vec(attr, 0..4),
        any::<bool>(),
    )
        .prop_map(|(ty, dst_len, attrs, pad)| {
            let mut p = vec![0u8; RTMSG_LEN];
            p[1] = dst_len;
            for (t, value_len, len_skew) in attrs {
                let len = (4 + value_len) as u16;
                // mostly right lengths, sometimes off
                let len = if len_skew < 20 { len } else { len_skew.wrapping_sub(18) };
                p.extend_from_slice(&len.to_ne_bytes());
                p.extend_from_slice(&t.to_ne_bytes());
                p.extend(std::iter::repeat_n(0u8, value_len));
                p.resize((p.len() + 3) & !3, 0);
            }
            let mut m = nlmsg(ty, &p);
            if !pad {
                m.truncate(NLMSG_HDRLEN + p.len());
            }
            m
        });
    (
        proptest::collection::vec(msg, 0..4),
        proptest::collection::vec((any::<usize>(), any::<u8>()), 0..3),
        proptest::collection::vec(any::<u8>(), 0..20),
    )
        .prop_map(|(msgs, flips, tail)| {
            let mut b: Vec<u8> = msgs.concat();
            for (at, byte) in flips {
                if !b.is_empty() {
                    let i = at % b.len();
                    b[i] = byte;
                }
            }
            if tail.len() % 3 == 0 {
                b.extend(tail);
            }
            b
        })
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(4096))]
    #[test]
    fn prop_matches_go_transcription(buffer in arb_buffer()) {
        let ours = is_network_update(&buffer);
        match go_is_network_update(&buffer) {
            Some(go) => proptest::prop_assert_eq!(ours, go, "buffer {:?}", buffer),
            // Go panics: the decision (N4, N3) counts it as an update
            None => proptest::prop_assert!(ours, "buffer {:?}", buffer),
        }
    }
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
    assert_eq!(m.pending_check(), None, "the network callback is unregistered");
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

fn wait_until(mut f: impl FnMut() -> bool, secs: u64) -> bool {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !f() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

/// monitor_shared.go:74-78 (@6aa3075): the second delayCheckUpdate is `Timer.Reset(time.Second)`.
#[test]
fn default_monitor_update_resets_deadline() {
    let (m, _, _) = scripted(vec![Ok(Some((8, "wlan0")))]);
    let net = FakeNetwork(Callbacks::default());
    m.start(&net);
    net.0.emit();
    let first = m.pending_check().expect("armed");
    std::thread::sleep(Duration::from_millis(200));
    net.0.emit();
    let second = m.pending_check().expect("still armed");
    assert!(second >= first + Duration::from_millis(150), "reset to one second from the second update");
    m.close(&net);
}

/// monitor_shared.go:105-110 (@6aa3075): Close leaves the AfterFunc timer alone, so a check armed
/// before close still runs, and the default-interface callbacks still see its result.
#[test]
fn default_monitor_close_keeps_armed_check() {
    let (m, seen, _) = scripted(vec![Ok(Some((8, "wlan0"))), Ok(Some((9, "eth0")))]);
    let net = FakeNetwork(Callbacks::default());
    m.start(&net);
    net.0.emit();
    assert!(m.pending_check().is_some());
    m.close(&net);
    assert_eq!(net.0.len(), 0, "close unregisters the network callback");
    assert!(m.pending_check().is_some(), "close does not disarm the check");
    assert!(wait_until(|| seen.lock().unwrap().len() == 2, 3));
    assert_eq!(*seen.lock().unwrap(), vec![Some("wlan0".to_string()), Some("eth0".to_string())]);
    assert_eq!(m.callback_count(), 1, "close keeps the default-interface callbacks");
}

/// monitor_shared.go:97-99 + 105-110 (@6aa3075): after Close a failing check still logs and
/// re-arms itself every second until a check succeeds; then nothing is armed.
#[test]
fn default_monitor_close_keeps_retrying() {
    let (m, seen, logs) = scripted(vec![Err("EINTR"), Err("EAGAIN"), Ok(Some((8, "wlan0")))]);
    let net = FakeNetwork(Callbacks::default());
    let t0 = Instant::now();
    m.start(&net);
    m.close(&net);
    assert!(m.pending_check().is_some(), "the failed first check re-armed before close");
    assert!(wait_until(|| !seen.lock().unwrap().is_empty(), 5));
    assert!(Instant::now() - t0 >= 2 * DEFAULT_CHECK_DELAY, "two one-second retries");
    assert_eq!(
        *logs.lock().unwrap(),
        vec!["check interface: EINTR".to_string(), "check interface: EAGAIN".to_string()]
    );
    assert_eq!(*seen.lock().unwrap(), vec![Some("wlan0".to_string())]);
    assert_eq!(m.pending_check(), None, "success does not re-arm");
}

/// monitor_shared.go:105-110 (@6aa3075): `if m.element != nil` — close before Start unregisters
/// nothing; a second close finds no element either. Close returns nil (no ErrClosed here, unlike
/// the network monitor's, monitor_linux.go).
#[test]
fn default_monitor_close_without_start() {
    let (m, _, _) = scripted(vec![]);
    let net = FakeNetwork(Callbacks::default());
    let other = net.0.register(Arc::new(|| {}));
    m.close(&net);
    assert_eq!(net.0.len(), 1, "nothing of anyone else's is unregistered");
    m.start(&net);
    assert_eq!(net.0.len(), 2);
    m.close(&net);
    m.close(&net);
    assert_eq!(net.0.len(), 1);
    net.0.unregister(other);
}

/// monitor_shared.go:71-79 (@6aa3075): delayCheckUpdate has no closed check.
#[test]
fn default_monitor_close_keeps_delay_check() {
    let (m, seen, _) = scripted(vec![Ok(Some((8, "wlan0"))), Ok(Some((9, "eth0")))]);
    let net = FakeNetwork(Callbacks::default());
    m.start(&net);
    m.close(&net);
    m.delay_check_update();
    assert!(m.pending_check().is_some());
    assert!(wait_until(|| seen.lock().unwrap().len() == 2, 3));
}

/// monitor_shared.go:75 (@6aa3075): `time.AfterFunc(time.Second, m.postCheckUpdate)` holds the
/// monitor until it fires, so a check armed when the owner lets go still runs; with nothing armed
/// the monitor is freed at once (the idle timer thread does not hold it).
#[test]
fn default_monitor_armed_check_outlives_owner() {
    let (m, seen, _) = scripted(vec![Ok(Some((8, "wlan0"))), Ok(Some((9, "eth0")))]);
    let net = FakeNetwork(Callbacks::default());
    m.start(&net);
    net.0.emit();
    m.close(&net);
    let weak = Arc::downgrade(&m);
    drop(m);
    assert!(weak.upgrade().is_some(), "the armed check holds the monitor");
    assert!(wait_until(|| seen.lock().unwrap().len() == 2, 3));
    assert!(wait_until(|| weak.upgrade().is_none(), 3), "freed once nothing is armed");

    let (idle, _, _) = scripted(vec![Ok(Some((8, "wlan0")))]);
    idle.start(&net);
    idle.close(&net);
    let weak = Arc::downgrade(&idle);
    drop(idle);
    assert!(weak.upgrade().is_none(), "an idle monitor is not held by its timer thread");
}

/// monitor_shared.go:75 (@6aa3075): what holds the monitor is the AfterFunc closure; with no
/// timer thread (never started, the owner runs `post_check_update` itself) nothing will run the
/// armed check, so arming must not make the monitor hold itself (review §8).
#[test]
fn default_monitor_unstarted_is_not_self_held() {
    let (m, _, logs) = scripted(vec![Err("EINTR")]);
    m.post_check_update();
    assert_eq!(*logs.lock().unwrap(), vec!["check interface: EINTR".to_string()]);
    assert!(m.pending_check().is_some(), "the failed check is still armed");
    let weak = Arc::downgrade(&m);
    drop(m);
    assert!(weak.upgrade().is_none(), "freed with its owner");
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

/// monitor_linux.go:118: on Android (NetProxy's GOOS=android build) every read is an update
/// without parsing, including one the filter would drop; elsewhere only an ENOBUFS read skips it.
#[test]
fn android_reads_skip_the_filter() {
    let mut p = vec![0u8; RTMSG_LEN];
    p[1] = 24;
    p.extend_from_slice(&8u16.to_ne_bytes());
    p.extend_from_slice(&RTA_GATEWAY.to_ne_bytes());
    p.extend_from_slice(&[0; 4]);
    let dropped = nlmsg(RTM_NEWROUTE, &p);
    assert!(!is_network_update(&dropped));
    assert!(!read_is_update(true, true, &dropped), "linux: a gateway prefix route is filtered");
    assert!(read_is_update(true, false, &dropped), "android: no filter");
    assert!(read_is_update(false, true, &dropped), "ENOBUFS: an update whatever the buffer");
    assert!(read_is_update(true, false, &[]), "android: even an empty read");
    assert!(!read_is_update(true, true, &[]), "linux: an empty buffer holds no update");
}

fn memberships(fd: &OwnedFd) -> [u32; 2] {
    let mut groups = [0u32; 2];
    let mut len = std::mem::size_of_val(&groups) as libc::socklen_t;
    // SAFETY: the buffer and its length outlive the call.
    let r = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_NETLINK,
            libc::NETLINK_LIST_MEMBERSHIPS,
            groups.as_mut_ptr() as *mut libc::c_void,
            &mut len,
        )
    };
    assert_eq!(r, 0);
    groups
}

type Lines = Arc<Mutex<Vec<(MonitorLevel, String)>>>;

fn capture_log() -> (MonitorLog, Lines) {
    let lines: Lines = Arc::default();
    let sink = lines.clone();
    let log: MonitorLog = Arc::new(move |level, msg: &str| sink.lock().unwrap().push((level, msg.to_owned())));
    (log, lines)
}

/// monitor_linux.go:73-95 (@6aa3075): after Start's subscription the socket's memberships are the
/// bind groups, and on Android RTNLGRP_TC (group 4) as well. Joining rtnetlink groups needs no
/// privilege; a kernel that refuses netlink entirely skips the test.
#[test]
fn android_subscription_joins_tc_group() {
    for android in [false, true] {
        let fd = match netlink_socket(libc::SOCK_RAW | libc::SOCK_CLOEXEC) {
            Ok(fd) => fd,
            Err(_) => return,
        };
        if subscribe(&fd, android).is_err() {
            return;
        }
        let (log, lines) = capture_log();
        join_tc_notifications(&fd, android, &log);
        assert!(lines.lock().unwrap().is_empty(), "android={android}: the membership was refused");
        let groups = memberships(&fd);
        let tc = 1u32 << (RTNLGRP_TC - 1);
        let want = if android { network_groups(true) | tc } else { network_groups(false) };
        assert_eq!(groups[0], want, "android={android}");
        assert_eq!(groups[0] & tc != 0, android, "RTNLGRP_TC membership, android={android}");
        assert_eq!(groups[1], 0);
    }
}

/// monitor_linux.go:89-95 (@6aa3075): `SetsockoptInt(NETLINK_ADD_MEMBERSHIP, RTNLGRP_TC)` failing is
/// `logger.Debug("TC notifications unavailable: ", err)` and Start continues. A UDP socket refuses
/// SOL_NETLINK options, standing in for a kernel/SELinux refusal; off Android nothing is attempted.
#[test]
fn tc_membership_refusal_only_logs_debug() {
    // SAFETY: plain socket(2); the fd is owned below.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    assert!(raw >= 0);
    // SAFETY: raw is a fresh descriptor nobody else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let (log, lines) = capture_log();
    join_tc_notifications(&fd, false, &log);
    assert!(lines.lock().unwrap().is_empty(), "linux: no TC membership attempt");
    join_tc_notifications(&fd, true, &log);
    let lines = lines.lock().unwrap();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].0, MonitorLevel::Debug);
    // Go `unix.Errno(ENOPROTOOPT).Error()` (x/sys zerrors_linux.go): "protocol not available".
    assert_eq!(lines[0].1, "TC notifications unavailable: protocol not available");
}

/// monitor_linux.go:100 `os.NewFile(uintptr(netlinkSocket), "netlink")`, :108-116 `n, err :=
/// m.socket.Read(buffer)`; `m.logger.Error("read netlink socket: ", err)`.
#[test]
fn read_step_texts_and_eof() {
    assert_eq!(
        read_step(-1, Some(libc::EBADF)),
        ReadStep::Fail("read netlink socket: read netlink: bad file descriptor".to_owned())
    );
    assert_eq!(read_step(0, None), ReadStep::Fail("read netlink socket: EOF".to_owned()));
    assert_eq!(read_step(-1, Some(libc::ENOBUFS)), ReadStep::Process { read_ok: false });
    assert_eq!(read_step(-1, Some(libc::EAGAIN)), ReadStep::Retry);
    assert_eq!(read_step(-1, Some(libc::EINTR)), ReadStep::Retry);
    assert_eq!(read_step(16, None), ReadStep::Process { read_ok: true });
}

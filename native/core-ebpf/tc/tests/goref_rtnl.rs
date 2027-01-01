//! Differential test: [`is_network_update`] (N1-N3) against reF1nd/sing-tun @6aa3075 (the
//! version reF1nd/sing-box e04d310's go.mod replaces sing-tun with, i.e. what NetProxy ships;
//! monitor_linux.go:128 isNetworkUpdate is the same code as in @302c492)
//! `monitor_linux.go:128 isNetworkUpdate` itself, run on Go's `syscall.ParseNetlinkMessage`,
//! sagernet/netlink@b006b90 `nl.DeserializeRtMsg` and `syscall.ParseNetlinkRouteAttr`.
//! Random netlink buffers (proptest: well-formed route messages, wrong lengths, flagged attribute
//! types, truncations, raw bytes) go to both; the answers must match.
//!
//! The Go side is a test-only driver (`goref-rtnl`) that hands the buffer to `isNetworkUpdate`
//! as `loopRead` does (monitor_linux.go:106-118: `buffer[:n]` of a page-sized read buffer, zero
//! past `n` on a first read) and reports `panic` when Go panics. Go reference drivers are
//! maintained outside this repository; the repository contains no Go code. A Go `panic` must be
//! an update on the Rust side (decisions N4 / N3 in `rtnl_monitor.rs`: a panic cannot be ported,
//! malformed kernel input counts as an update). Without `CK_GOREF_BIN` the test skips;
//! `CK_GOREF_REQUIRED=1` turns a missing driver into a failure.
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;

use core_ebpf_tc::rtnl_monitor::is_network_update;
use proptest::prelude::*;

struct Oracle {
    _child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Oracle {
    fn call(&mut self, buffer: &[u8]) -> String {
        let hex: String = buffer.iter().map(|b| format!("{b:02x}")).collect();
        writeln!(self.stdin, "{hex}").unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        line.trim().to_string()
    }
}

fn oracle() -> Option<&'static Mutex<Oracle>> {
    static ORACLE: std::sync::OnceLock<Option<Mutex<Oracle>>> = std::sync::OnceLock::new();
    ORACLE
        .get_or_init(|| {
            let Ok(dir) = std::env::var("CK_GOREF_BIN") else {
                assert!(
                    std::env::var("CK_GOREF_REQUIRED").as_deref() != Ok("1"),
                    "CK_GOREF_REQUIRED=1 but CK_GOREF_BIN is unset"
                );
                return None;
            };
            let mut child = Command::new(format!("{dir}/goref-rtnl"))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("start goref-rtnl");
            let stdin = child.stdin.take().unwrap();
            let stdout = BufReader::new(child.stdout.take().unwrap());
            Some(Mutex::new(Oracle { _child: child, stdin, stdout }))
        })
        .as_ref()
}

#[derive(Clone, Debug)]
struct Attr {
    kind: u16,
    payload: usize,
    len_delta: i8,
}

#[derive(Clone, Debug)]
struct Msg {
    kind: u16,
    rtmsg: Option<(u8, usize)>, // (dst_len, bytes of the 12-byte rtmsg kept)
    attrs: Vec<Attr>,
    len_delta: i8,
    pad: usize,
}

fn attr() -> impl Strategy<Value = Attr> {
    let kind = prop_oneof![
        4 => Just(4u16), 3 => Just(5u16), 2 => Just(18u16), 2 => Just(1u16),
        1 => Just(4u16 | 0x8000), 1 => Just(5u16 | 0x4000), 1 => any::<u16>(),
    ];
    let delta = prop_oneof![8 => Just(0i8), 1 => -6i8..=6];
    (kind, 0usize..9, delta).prop_map(|(kind, payload, len_delta)| Attr { kind, payload, len_delta })
}

fn msg() -> impl Strategy<Value = Msg> {
    let kind = prop_oneof![6 => Just(24u16), 3 => Just(25u16), 1 => Just(16u16), 1 => Just(20u16), 1 => any::<u16>()];
    let rtmsg = prop_oneof![
        6 => (prop_oneof![Just(0u8), Just(24u8), Just(64u8), any::<u8>()]).prop_map(|d| Some((d, 12))),
        1 => (any::<u8>(), 0usize..12).prop_map(|(d, n)| Some((d, n))),
        1 => Just(None),
    ];
    let delta = prop_oneof![8 => Just(0i8), 1 => -18i8..=18];
    (kind, rtmsg, prop::collection::vec(attr(), 0..5), delta, 0usize..4)
        .prop_map(|(kind, rtmsg, attrs, len_delta, pad)| Msg { kind, rtmsg, attrs, len_delta, pad })
}

fn encode(msgs: &[Msg], trailing: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for m in msgs {
        let mut body = Vec::new();
        if let Some((dst_len, keep)) = m.rtmsg {
            let mut rt = [0u8; 12];
            rt[0] = 2;
            rt[1] = dst_len;
            body.extend_from_slice(&rt[..keep]);
        }
        for a in &m.attrs {
            let len = (4 + a.payload) as i32 + a.len_delta as i32;
            body.extend_from_slice(&(len.clamp(0, 0xffff) as u16).to_ne_bytes());
            body.extend_from_slice(&a.kind.to_ne_bytes());
            body.extend(std::iter::repeat_n(0xa5, a.payload));
            body.extend(std::iter::repeat_n(0, (4 - a.payload % 4) % 4));
        }
        let len = (16 + body.len()) as i64 + m.len_delta as i64;
        out.extend_from_slice(&(len.max(0) as u32).to_ne_bytes());
        out.extend_from_slice(&m.kind.to_ne_bytes());
        out.extend_from_slice(&[0u8; 10]);
        out.extend_from_slice(&body);
        out.extend(std::iter::repeat_n(0, m.pad));
    }
    out.extend_from_slice(trailing);
    out
}

fn buffer() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        8 => (prop::collection::vec(msg(), 0..4), prop::collection::vec(any::<u8>(), 0..20))
            .prop_map(|(m, t)| encode(&m, &t)),
        1 => (prop::collection::vec(msg(), 1..4), any::<prop::sample::Index>()).prop_map(|(m, cut)| {
            let mut b = encode(&m, &[]);
            b.truncate(cut.index(b.len() + 1));
            b
        }),
        1 => prop::collection::vec(any::<u8>(), 0..64),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 20_000, ..ProptestConfig::default() })]
    #[test]
    fn is_network_update_matches_go(b in buffer()) {
        let Some(oracle) = oracle() else { return Ok(()) };
        let go = oracle.lock().unwrap().call(&b);
        let rust = is_network_update(&b);
        match go.as_str() {
            "panic" => prop_assert!(rust, "Go panics (decision: update) but Rust says false: {b:02x?}"),
            "true" | "false" => prop_assert_eq!(rust.to_string(), go, "buffer {:02x?}", b),
            other => panic!("oracle answer {other:?}"),
        }
    }
}

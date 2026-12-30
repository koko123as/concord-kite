//! Differential test (Q-J): the rule and route dump decoding of [`default_iface`] against
//! sagernet/netlink @b006b90 (the version reF1nd/sing-box e04d310 and sing-tun 6aa3075 resolve,
//! i.e. what NetProxy ships): `RuleList(FAMILY_ALL)` (rule_linux.go:201-276) and
//! `RouteListFiltered(FAMILY_ALL, {Table: T}, RT_FILTER_TABLE)` (route_linux.go:1049-1112,
//! `deserializeRoute` :1115-1310, `nl.ParseRouteAttr` nl/nl_linux.go:900-920), the two calls of
//! sing-tun's Android default-interface lookup (monitor_android.go:9, :39).
//!
//! Random dumps (a seeded generator: rule / route messages with every attribute type, short,
//! long and unaligned attribute lengths, multipath next hops, metrics, cloned routes, truncated
//! headers) are split over one or two datagrams that end with NLMSG_DONE; the Go driver answers
//! them as the kernel's reply to the real netlink call (its socket's send, receive and getsockname
//! replaced, nothing else), the Rust side decodes them with [`default_iface::decode_dump`], the
//! datagram decoding of `rule_list` / `route_list`. They must agree on the entries (rule: table,
//! FRA_FWMASK, UID range; route of table T: table, type, RTA_DST, RTA_OIF, multipath hops), or on
//! the error text, and a Go panic must be `Malformed::GoPanic` (decision Q-J: the dump fails
//! instead of the process).
//!
//! Out of scope (docs/open-questions.md Q-J / N5): the message framing itself. Every datagram
//! here is well framed (message lengths cover their payload, messages 4-aligned, NLM_F_MULTI,
//! a final NLMSG_DONE), and route dumps carry only RTM_NEWROUTE (Go decodes every message type of
//! a route dump, the kernel sends no other); rule dumps may carry other types, which both drop.
//! Route messages are AF_INET / AF_INET6 only: the port dumps each family on its own
//! (`route_list`), so the kernel never hands it the AF_MPLS routes (and their MPLS RTA_DST /
//! RTA_NEWDST decoding) Go's FAMILY_ALL dump can see (docs/port-review-round5.md §10, registered).
//! RTA_ENCAP_TYPE values whose `Encap.Decode` the port has not ported (MPLS, SEG6, BPF,
//! SEG6_LOCAL; route_linux.go:1300-1330, registered with Q-J, N5) are replaced by others unless
//! `CK_QJ_ENCAP=1`.
//! Go's `Rule.Mask` defaults to -1 where the port's `fwmask` is 0 (only 0xFFFF / 0x20000 are
//! compared, docs/port-review-round5.md §10); the driver reports -1 as 0.
//!
//! The Go side is a test-only driver (`goref-qj`, built outside this repository from a
//! sagernet/netlink b006b90 checkout; the repository contains no Go code). Without `CK_GOREF_BIN`
//! the test skips; `CK_GOREF_REQUIRED=1` turns a missing driver into a failure. `CK_QJ_CASES`
//! (default 4000) and `CK_QJ_SEED` set the run; `CK_QJ_KEEP_GOING=1` lists every
//! mismatch before failing.
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use core_ebpf_probe::default_iface::{self, parse_route_message, parse_rule_message, RouteEntry, RuleEntry};
use core_ebpf_probe::netlink::NlError;

const RTM_NEWROUTE: u16 = 24;
const RTM_NEWRULE: u16 = 32;
const NLMSG_DONE: u16 = 3;
const NLM_F_MULTI: u16 = 2;
const SEQ: u32 = 7;
const PORTID: u32 = 4242;

/// xorshift64*: the cases are reproducible from the seed printed on failure.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize]
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn pad4(b: &mut Vec<u8>) {
    while b.len() % 4 != 0 {
        b.push(0);
    }
}

/// One attribute: usually the width its type is read with, sometimes shorter or longer; the
/// length field sometimes off; the last one sometimes left unaligned (no padding after it).
fn attr(rng: &mut Rng, t: u16, value: Vec<u8>, last: bool) -> Vec<u8> {
    let mut len = 4 + value.len() as i32;
    if rng.chance(6) {
        len += rng.below(13) as i32 - 6;
    }
    let mut b = Vec::new();
    b.extend_from_slice(&(len.clamp(0, 0xffff) as u16).to_ne_bytes());
    b.extend_from_slice(&t.to_ne_bytes());
    b.extend_from_slice(&value);
    if !(last && rng.chance(15)) {
        pad4(&mut b);
    }
    b
}

fn value(rng: &mut Rng, width: usize) -> Vec<u8> {
    let n = match rng.below(10) {
        0 => rng.below(width as u64 + 1) as usize,
        1 => width + 1 + rng.below(6) as usize,
        _ => width,
    };
    rng.bytes(n)
}

fn small_u32(rng: &mut Rng, items: &[u32]) -> Vec<u8> {
    let v = if rng.chance(70) { rng.pick(items) } else { rng.next() as u32 };
    v.to_ne_bytes().to_vec()
}

fn rule_message(rng: &mut Rng) -> Vec<u8> {
    let mut hdr = vec![0u8; 12];
    hdr[0] = rng.pick(&[2u8, 10, 2, 10, 0, 7]);
    hdr[4] = rng.pick(&[0u8, 254, 255, 100]);
    if rng.chance(3) {
        hdr.truncate(rng.below(12) as usize);
        return hdr;
    }
    let n = rng.below(6) as usize;
    for i in 0..n {
        let t = rng.pick(&[15u16, 16, 20, 10, 11, 4, 6, 12, 13, 14, 3, 17, 22, 23, 24, 1, 2, 7, 21, 15 | 0x8000]);
        let t = if rng.chance(5) { rng.next() as u16 } else { t };
        let v = match t {
            15 => {
                if rng.chance(80) {
                    small_u32(rng, &[254, 255, 100, 1000, 0])
                } else {
                    value(rng, 4)
                }
            }
            16 => {
                if rng.chance(80) {
                    small_u32(rng, &[0xffff, 0x20000, 0, 0x1ffff])
                } else {
                    value(rng, 4)
                }
            }
            20 | 12 => value(rng, 8),
            3 | 17 => {
                let n = rng.below(6) as usize;
                let mut v = b"wlan0\0".to_vec();
                v.truncate(n);
                v
            }
            22 => value(rng, 1),
            _ => value(rng, 4),
        };
        hdr.extend(attr(rng, t, v, i + 1 == n));
    }
    hdr
}

fn nexthops(rng: &mut Rng) -> Vec<u8> {
    let mut b = Vec::new();
    for _ in 0..rng.below(4) {
        let mut inner = Vec::new();
        for _ in 0..rng.below(3) {
            let t = rng.pick(&[5u16, 18, 19, 22, 21, 1]);
            let v = match t {
                5 => value(rng, 4),
                18 => {
                    let mut v = vec![rng.pick(&[2u8, 10, 0]), 0];
                    v.extend(value(rng, 4));
                    v
                }
                _ => value(rng, 4),
            };
            inner.extend(attr(rng, t, v, false));
        }
        let mut len = 8 + inner.len() as i32;
        if rng.chance(10) {
            len += rng.below(17) as i32 - 8;
        }
        b.extend_from_slice(&(len.clamp(0, 0xffff) as u16).to_ne_bytes());
        b.push(rng.next() as u8); // rtnh_flags
        b.push(rng.below(3) as u8); // rtnh_hops
        let ifindex = if rng.chance(85) { rng.below(40) as i32 } else { rng.next() as i32 };
        b.extend_from_slice(&ifindex.to_ne_bytes());
        b.extend(inner);
    }
    if rng.chance(10) {
        b.truncate(rng.below(b.len() as u64 + 1) as usize);
    }
    b
}

fn route_message(rng: &mut Rng, table: u32) -> Vec<u8> {
    let mut hdr = vec![0u8; 12];
    let family = rng.pick(&[2u8, 10]);
    hdr[0] = family;
    hdr[1] = rng.pick(&[0u8, 0, 24, 64, 32, 128]);
    hdr[4] = if rng.chance(60) { table as u8 } else { rng.pick(&[254u8, 255, 0, 252]) };
    hdr[7] = rng.pick(&[1u8, 1, 2, 3, 6, 7]);
    let flags: u32 = if rng.chance(10) { 0x200 } else { 0 };
    hdr[8..12].copy_from_slice(&flags.to_ne_bytes());
    if rng.chance(3) {
        hdr.truncate(rng.below(12) as usize);
        return hdr;
    }
    let n = rng.below(6) as usize;
    for i in 0..n {
        let t = if rng.chance(8) { rng.next() as u16 } else { rng.below(31) as u16 };
        let v = match t {
            1 | 2 | 5 | 7 => {
                let w = if family == 10 { 16 } else { 4 };
                value(rng, w)
            }
            4 => {
                if rng.chance(85) {
                    small_u32(rng, &[3, 5, 21, 0])
                } else {
                    value(rng, 4)
                }
            }
            15 => {
                if rng.chance(70) {
                    small_u32(rng, &[table, 254, 1000])
                } else {
                    value(rng, 4)
                }
            }
            8 => {
                let mut m = Vec::new();
                for _ in 0..rng.below(3) {
                    let mt = rng.below(19) as u16;
                    let mv = value(rng, 4);
                    m.extend(attr(rng, mt, mv, false));
                }
                m
            }
            9 => nexthops(rng),
            18 => {
                let mut v = vec![rng.pick(&[2u8, 10, 0]), 0];
                v.extend(value(rng, 4));
                v
            }
            21 => {
                let mut v = value(rng, 2);
                // LWTUNNEL_ENCAP_MPLS 1 / SEG6 5 / BPF 6 / SEG6_LOCAL 7 have decoders the port has
                // not ported (registered, N5); left out unless CK_QJ_ENCAP=1
                if v.len() >= 2 && !encap_decoders() && [1u16, 5, 6, 7].contains(&u16::from_ne_bytes([v[0], v[1]])) {
                    v[..2].copy_from_slice(&rng.pick(&[0u16, 2, 3, 4, 8, 9, 10]).to_ne_bytes());
                }
                v
            }
            _ => value(rng, 4),
        };
        hdr.extend(attr(rng, t, v, i + 1 == n));
    }
    hdr
}

fn encap_decoders() -> bool {
    std::env::var("CK_QJ_ENCAP").as_deref() == Ok("1")
}

fn nlmsg(t: u16, payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&(16 + payload.len() as u32).to_ne_bytes());
    b.extend_from_slice(&t.to_ne_bytes());
    b.extend_from_slice(&NLM_F_MULTI.to_ne_bytes());
    b.extend_from_slice(&SEQ.to_ne_bytes());
    b.extend_from_slice(&PORTID.to_ne_bytes());
    b.extend_from_slice(payload);
    pad4(&mut b);
    b
}

/// The dump's messages over one or two datagrams, NLMSG_DONE (error 0) last.
fn datagrams(rng: &mut Rng, messages: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let split = if rng.chance(30) { rng.below(messages.len() as u64 + 1) as usize } else { messages.len() };
    let mut first = Vec::new();
    let mut second = Vec::new();
    for (i, m) in messages.into_iter().enumerate() {
        if i < split {
            first.extend(m);
        } else {
            second.extend(m);
        }
    }
    let done = nlmsg(NLMSG_DONE, &0i32.to_ne_bytes());
    if second.is_empty() {
        first.extend(done);
        vec![first]
    } else {
        second.extend(done);
        if first.is_empty() {
            vec![second]
        } else {
            vec![first, second]
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn rule_line(r: &RuleEntry) -> String {
    format!("{},{},{}", r.table, r.fwmask, r.uid_range)
}

fn route_line(r: &RouteEntry) -> String {
    let hops: Vec<String> = r.multipath.iter().map(|(i, f)| format!("{}/{}", *i as i32, f)).collect();
    format!("{},{},{},{},[{}]", r.table, r.route_type, r.has_dst, r.link_index, hops.join(" "))
}

/// The Rust answer in the driver's format: "OK <entries>", "ERR <text>", or "PANIC" for a decode
/// that Go panics on.
fn rust_answer<T>(result: Result<Vec<T>, NlError>, line: impl Fn(&T) -> String) -> String {
    match result {
        Ok(v) => format!("OK {}", v.iter().map(line).collect::<Vec<_>>().join(";")),
        // Malformed::GoPanic's text (default_iface.rs `into_nl`)
        Err(e) if e.errno.is_none() && e.message.starts_with("malformed netlink message: ") => "PANIC".into(),
        Err(e) => format!("ERR {}", e.message),
    }
}

#[test]
fn rule_and_route_dumps_decode_like_go() {
    let Ok(dir) = std::env::var("CK_GOREF_BIN") else {
        assert!(
            std::env::var("CK_GOREF_REQUIRED").as_deref() != Ok("1"),
            "CK_GOREF_REQUIRED=1 but CK_GOREF_BIN is unset"
        );
        return;
    };
    let cases: u64 = std::env::var("CK_QJ_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(4000);
    let seed: u64 = std::env::var("CK_QJ_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0x9e37_79b9_7f4a_7c15);
    let mut child = Command::new(format!("{dir}/goref-qj"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start goref-qj");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut rng = Rng(seed | 1);
    let (mut panics, mut errors, mut mismatches) = (0, 0, 0);
    // CK_QJ_KEEP_GOING=1 lists every mismatching case before failing
    let keep_going = std::env::var("CK_QJ_KEEP_GOING").as_deref() == Ok("1");
    for case in 0..cases {
        let rule = rng.chance(40);
        let table = rng.pick(&[254u32, 100, 1000 % 256, 21]);
        let n = rng.below(5) as usize;
        let messages: Vec<Vec<u8>> = (0..n)
            .map(|_| {
                if rule {
                    let t = if rng.chance(8) { RTM_NEWROUTE } else { RTM_NEWRULE };
                    nlmsg(t, &rule_message(&mut rng))
                } else {
                    nlmsg(RTM_NEWROUTE, &route_message(&mut rng, table))
                }
            })
            .collect();
        let grams = datagrams(&mut rng, messages);
        let json = format!(
            r#"{{"kind":"{}","table":{},"datagrams":[{}]}}"#,
            if rule { "rule" } else { "route" },
            table,
            grams.iter().map(|g| format!("\"{}\"", hex(g))).collect::<Vec<_>>().join(",")
        );
        writeln!(stdin, "{json}").unwrap();
        stdin.flush().unwrap();
        let mut go = String::new();
        stdout.read_line(&mut go).unwrap();
        let go = go.trim_end();
        assert!(!go.is_empty(), "goref-qj closed its output");
        let rust = if rule {
            rust_answer(
                default_iface::decode_dump(&grams, default_iface::DumpCall::Collect(RTM_NEWRULE), |m| {
                    parse_rule_message(m).map(Some)
                }),
                rule_line,
            )
        } else {
            let all = default_iface::decode_dump(&grams, default_iface::DumpCall::Iter, parse_route_message);
            rust_answer(all.map(|v| v.into_iter().filter(|r| r.table == table).collect()), route_line)
        };
        if rust.trim_end() != go {
            mismatches += 1;
            eprintln!("MISMATCH case {case} (seed {seed}): rust {:?} go {go:?}: {json}", rust.trim_end());
            assert!(keep_going, "case {case} (seed {seed}): Rust {:?}, Go {go:?}: {json}", rust.trim_end());
        }
        panics += usize::from(go == "PANIC");
        errors += usize::from(go.starts_with("ERR"));
    }
    drop(stdin);
    let _ = child.wait();
    eprintln!("goref q-j: {cases} dumps compared ({panics} Go panics, {errors} errors), seed {seed}");
    assert_eq!(mismatches, 0, "{mismatches} of {cases} dumps decode differently");
}

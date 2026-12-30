//! Differential test: the batch scratch ([`ScratchPool`] of [`UdpPacketGroups`],
//! [`UdpBatchMetadata`], [`UdpListenerBatch`]) against sing-box `protocol/ebpf/udp_batch_scratch.go`
//! (reF1nd/sing-box @ 8fcc403). Random sequences of batches (some past the 256-slot retain limit,
//! scratch reused across batches through the pools) go to both; per batch the groups in order
//! with their buffers, destination counts and created flags, the metadata slot counts and
//! emptiness (reuse never leaks a previous batch), and the listener's family split must match.
//! Capacities are not compared (Go append growth vs Vec, port-review-udp-nat-2.md BS7).
//!
//! The Go side is a test-only driver (`batchscratch/`, maintained outside this repository; the
//! repository contains no Go code); without `CK_GOREF_BIN` the test skips, `CK_GOREF_REQUIRED=1`
//! makes a missing driver a failure.
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;

use core_ebpf_udp_nat::batch_scratch::{ScratchPool, UdpBatchMetadata, UdpListenerBatch, UdpPacketGroups};
use proptest::prelude::*;
use serde_json::{json, Value};

struct Oracle {
    _child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Oracle {
    fn call(&mut self, op: &Value) -> Value {
        writeln!(self.stdin, "{op}").unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("oracle answer {line:?}: {e}"))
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
            let mut child = Command::new(format!("{dir}/goref-batch-scratch"))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("start goref-batch-scratch");
            let stdin = child.stdin.take().unwrap();
            let stdout = BufReader::new(child.stdout.take().unwrap());
            Some(Mutex::new(Oracle { _child: child, stdin, stdout }))
        })
        .as_ref()
}

fn sources() -> [SocketAddr; 4] {
    ["10.0.0.1:1000", "10.0.0.2:1000", "[fd00::1]:1000", "[::ffff:10.0.0.1]:1000"].map(|s| s.parse().unwrap())
}

#[derive(Clone, Debug)]
enum Op {
    Groups(Vec<(usize, u32)>),
    /// a long batch over the 4 sources: crosses the per-group buffer / destination retain limit
    WideGroups(u16),
    Metadata {
        len: usize,
        set: Vec<usize>,
    },
    Listener(Vec<(usize, u32)>),
}

fn items() -> impl Strategy<Value = Vec<(usize, u32)>> {
    prop::collection::vec((0usize..4, 0u32..1000), 0..12)
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => items().prop_map(Op::Groups),
        1 => prop_oneof![Just(256u16), Just(257), 1u16..300].prop_map(Op::WideGroups),
        3 => (prop_oneof![Just(0usize), Just(1), Just(256), Just(257), 0usize..300], prop::collection::vec(0usize..300, 0..4))
            .prop_map(|(len, set)| Op::Metadata { len, set }),
        3 => items().prop_map(Op::Listener),
    ]
}

fn run(ops: &[Op]) -> Result<(), TestCaseError> {
    let Some(oracle) = oracle() else { return Ok(()) };
    let mut go = oracle.lock().unwrap_or_else(|e| e.into_inner());
    let src = sources();
    let client: SocketAddr = "198.51.100.1:20000".parse().unwrap();
    let groups = ScratchPool::<UdpPacketGroups<u32>>::default();
    let metas = ScratchPool::<UdpBatchMetadata>::default();
    let listeners = ScratchPool::<UdpListenerBatch<u32>>::default();
    for (step, o) in ops.iter().enumerate() {
        let mut mine = json!({"created": [], "groups": [], "infos": 0, "srcs": 0, "empty": false, "v4": [], "v6": []});
        let push_groups = |its: &[(usize, u32)], addr: &dyn Fn(usize) -> SocketAddr, mine: &mut Value| {
            let mut g = groups.acquire();
            let mut created = Vec::new();
            for (s, id) in its {
                let (grp, c) = g.group(addr(*s));
                grp.buffers.push(*id);
                grp.destinations.push(client);
                created.push(c);
            }
            mine["created"] = json!(created);
            mine["groups"] = json!(g
                .groups()
                .iter()
                .map(|x| json!({"source": x.source.unwrap().to_string(), "buffers": x.buffers, "dests": x.destinations.len()}))
                .collect::<Vec<_>>());
            groups.release(g);
        };
        let req = match o {
            Op::Groups(its) => {
                push_groups(its, &|s| src[s % 4], &mut mine);
                json!({"op": "groups", "items": its.iter().map(|(s, i)| [*s as i64, *i as i64]).collect::<Vec<_>>()})
            }
            Op::WideGroups(n) => {
                let its: Vec<(usize, u32)> = (0..*n as usize).map(|i| (i % 4, i as u32)).collect();
                push_groups(&its, &|s| src[s % 4], &mut mine);
                json!({"op": "groups", "items": its.iter().map(|(s, i)| [*s as i64, *i as i64]).collect::<Vec<_>>()})
            }
            Op::Metadata { len, set } => {
                let mut m = metas.acquire();
                m.sized(*len);
                mine["infos"] = json!(m.packet_infos.len());
                mine["srcs"] = json!(m.sources.len());
                mine["empty"] =
                    json!(m.packet_infos.iter().all(Vec::is_empty) && m.sources.iter().all(Option::is_none));
                for i in set {
                    if *len > 0 {
                        m.packet_infos[i % len] = vec![1];
                        m.sources[i % len] = Some("10.0.0.9".parse().unwrap());
                    }
                }
                metas.release(m);
                json!({"op": "metadata", "len": len, "set": set})
            }
            Op::Listener(its) => {
                let mut b = listeners.acquire();
                for (s, id) in its {
                    let g = b.group(&src[s % 4]);
                    g.buffers.push(*id);
                    g.packet_infos.push(Vec::new());
                    g.destinations.push(client);
                }
                mine["v4"] = json!(b.ipv4.buffers);
                mine["v6"] = json!(b.ipv6.buffers);
                listeners.release(b);
                json!({"op": "listener", "items": its.iter().map(|(s, i)| [*s as i64, *i as i64]).collect::<Vec<_>>()})
            }
        };
        let theirs = go.call(&req);
        let ctx = format!("step {step} {o:?}\nops {ops:?}");
        prop_assert_eq!(&mine, &theirs, "batch at {}", ctx);
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn batch_scratch_matches_go(ops in prop::collection::vec(op(), 1..30)) {
        run(&ops)?;
    }
}

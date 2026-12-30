//! Differential test: [`UdpClientTable`] / [`UdpClientState`] against sing-box
//! `protocol/ebpf/udp_client_state.go` (with `inline_map.go` and `udp_session_registry.go`,
//! reF1nd/sing-box @ 8fcc403): direct, cgroup and reply-alias bindings, NAT generation claims,
//! TC assignment binding (table and state halves) with its stale check and return-route pins,
//! reply-route retention, retirement and the unowned-empty delete.
//!
//! Random operation sequences (proptest) go to both with the same scripted TC backend answers
//! (lookup: same publication / newer publication / error; acquire and reply-route failures).
//! After every step the call's result, the backend calls it made (in order), which generation
//! each session key maps to, the observable state of every generation seen so far (closed, NAT
//! ownership, cgroup data plane, alias count, cookie, MAC, address families, every binding with
//! its packet info and TC assignment), the table count and the pinned routes must match.
//!
//! Not compared, by construction: which same-family original a reply route borrows from (Go
//! walks a map, udp_client_state.go:494; the fake backend logs only the new route) and the order
//! of a retirement's cleanup lists (sorted on both sides; Go map order, :447/:452).
//!
//! The Go side is a test-only driver (`clientstate/`, Go reference drivers are maintained outside
//! this repository and built from an external sing-box checkout; the repository contains no Go
//! code). Without `CK_GOREF_BIN` the test skips; `CK_GOREF_REQUIRED=1` turns a missing driver into
//! a failure.
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, SocketAddr};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};

use core_ebpf_udp_nat::client_state::{
    ClientStateError, OriginalDestination, TcAssignment, TcBackend, UdpClientState, UdpClientTable,
};
use core_ebpf_udp_nat::{UdpSessionKey, UdpSessionScope};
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
            let mut child = Command::new(format!("{dir}/goref-client-state"))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("start goref-client-state");
            let stdin = child.stdin.take().unwrap();
            let stdout = BufReader::new(child.stdout.take().unwrap());
            Some(Mutex::new(Oracle { _child: child, stdin, stdout }))
        })
        .as_ref()
}

/// The driver's `commonEBPF.TCAssignment` (fakeebpf): `Path` is shared or not, `SourceMAC` is
/// 02:00:00:00:00:`mac`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Asg {
    cookie: u64,
    last_seen: u64,
    gen: u64,
    ifindex: u32,
    mac: u8,
    shared: bool,
    mac_valid: bool,
    net_gen: u32,
}

impl Asg {
    fn json(&self) -> Value {
        json!({"cookie": self.cookie, "last_seen": self.last_seen, "gen": self.gen, "ifindex": self.ifindex,
               "mac": self.mac, "shared": self.shared, "mac_valid": self.mac_valid, "net_gen": self.net_gen})
    }

    /// Go's json.Marshal field order, for the joined cleanup string.
    fn go_string(&self) -> String {
        format!(
            r#"{{"cookie":{},"last_seen":{},"gen":{},"ifindex":{},"mac":{},"shared":{},"mac_valid":{},"net_gen":{}}}"#,
            self.cookie, self.last_seen, self.gen, self.ifindex, self.mac, self.shared, self.mac_valid, self.net_gen
        )
    }
}

impl TcAssignment for Asg {
    fn last_seen_ns(&self) -> u64 {
        self.last_seen
    }
    fn set_last_seen_ns(&mut self, ns: u64) {
        self.last_seen = ns;
    }
    fn is_shared_path(&self) -> bool {
        self.shared
    }
    fn source_mac(&self) -> Option<[u8; 6]> {
        self.mac_valid.then_some([2, 0, 0, 0, 0, self.mac])
    }
    fn socket_cookie(&self) -> u64 {
        self.cookie
    }
}

/// fakeebpf.TCBackend, call for call.
#[derive(Default)]
struct Fake {
    next_id: Cell<u64>,
    refs: RefCell<BTreeMap<u64, i64>>,
    log: RefCell<Vec<String>>,
    lookup: String,
    answer: Option<Asg>,
    acq_err: bool,
    reply_err: bool,
}

impl Fake {
    fn pin(&self) -> u64 {
        let id = self.next_id.get() + 1;
        self.next_id.set(id);
        *self.refs.borrow_mut().entry(id).or_default() += 1;
        id
    }
}

impl TcBackend for Fake {
    type Assignment = Asg;
    type Return = u64;

    fn lookup_assignment(
        &self,
        client: SocketAddr,
        destination: SocketAddr,
        index: u32,
    ) -> Result<Asg, ClientStateError> {
        self.log.borrow_mut().push(format!("lookup 17 {client} {destination} {index}"));
        let mut a = self.answer.clone().unwrap();
        match self.lookup.as_str() {
            "match" => {
                a.last_seen += 12345;
                Ok(a)
            }
            "other" => {
                a.gen += 1000;
                Ok(a)
            }
            _ => Err(ClientStateError::Backend("lookup failed".into())),
        }
    }

    fn acquire_return_route(&self, client: SocketAddr, destination: SocketAddr) -> Result<u64, ClientStateError> {
        if self.acq_err {
            self.log.borrow_mut().push(format!("acquire 17 {client} {destination} err"));
            return Err(ClientStateError::Backend("acquire failed".into()));
        }
        let id = self.pin();
        self.log.borrow_mut().push(format!("acquire 17 {client} {destination} {id}"));
        Ok(id)
    }

    fn acquire_reply_route(&self, original: &u64, destination: SocketAddr) -> Result<u64, ClientStateError> {
        if self.reply_err || self.refs.borrow().get(original).copied().unwrap_or(0) == 0 {
            self.log.borrow_mut().push(format!("reply {destination} err"));
            return Err(ClientStateError::Backend("TC return route is not retained".into()));
        }
        let id = self.pin();
        self.log.borrow_mut().push(format!("reply {destination} {id}"));
        Ok(id)
    }

    fn release_return(&self, h: u64) {
        if h == 0 {
            return;
        }
        self.log.borrow_mut().push(format!("release {h}"));
        let mut refs = self.refs.borrow_mut();
        match refs.get(&h).copied() {
            Some(c) if c > 1 => {
                refs.insert(h, c - 1);
            }
            Some(1) => {
                refs.remove(&h);
            }
            _ => {}
        }
    }
}

fn keys() -> [UdpSessionKey; 2] {
    [
        UdpSessionKey {
            source: "192.0.2.10:5000".parse().unwrap(),
            scope: UdpSessionScope::LocalTc,
            socket_cookie: 0,
            interface_index: 0,
        },
        UdpSessionKey {
            source: "[2001:db8::10]:5000".parse().unwrap(),
            scope: UdpSessionScope::SharedTc,
            socket_cookie: 9,
            interface_index: 2,
        },
    ]
}

fn destinations() -> [SocketAddr; 4] {
    ["1.1.1.1:53", "8.8.8.8:53", "[2001:db8::1]:53", "[::ffff:9.9.9.9]:53"].map(|s| s.parse().unwrap())
}

fn redirects() -> [IpAddr; 3] {
    ["10.0.0.1", "fd00::1", "::ffff:10.0.0.2"].map(|s| s.parse().unwrap())
}

#[derive(Clone, Debug)]
enum Op {
    Direct { key: usize, dest: usize, mac: u8, cookie: u64 },
    Cgroup { key: usize, dest: usize, redir: usize, cookie: u64, connected: bool },
    Claim { key: usize },
    CgroupReply { key: usize, pick: usize, dest: usize, redir: usize },
    Burst { key: usize, pick: usize, dest: usize, redir: usize },
    DirectReply { key: usize, pick: usize, dest: usize },
    Bind { key: usize, dest: usize, index: u32, asg: Asg, lookup: &'static str, acq_err: bool },
    StateBind { key: usize, pick: usize, dest: usize, index: u32, asg: Asg, lookup: &'static str, acq_err: bool },
    Retain { pick: usize, dest: usize, reply_err: bool },
    Delete { key: usize, pick: usize },
    DeleteUnowned { key: usize, pick: usize },
    Cached { key: usize, redir: usize },
}

fn asg() -> impl Strategy<Value = Asg> {
    (prop_oneof![Just(0u64), Just(7)], 0u64..3, 1u64..3, 0u32..2, 1u8..3, any::<bool>(), any::<bool>(), 0u32..2)
        .prop_map(|(cookie, last_seen, gen, ifindex, mac, shared, mac_valid, net_gen)| Asg {
            cookie,
            last_seen,
            gen,
            ifindex,
            mac,
            shared,
            mac_valid,
            net_gen,
        })
}

fn lookup() -> impl Strategy<Value = &'static str> {
    prop_oneof![4 => Just("match"), 2 => Just("other"), 1 => Just("err")]
}

fn op() -> impl Strategy<Value = Op> {
    let k = 0usize..2;
    let d = 0usize..4;
    let r = 0usize..3;
    let p = 0usize..8;
    prop_oneof![
        3 => (k.clone(), d.clone(), 0u8..3, prop_oneof![Just(0u64), Just(7)])
            .prop_map(|(key, dest, mac, cookie)| Op::Direct { key, dest, mac, cookie }),
        2 => (k.clone(), d.clone(), r.clone(), prop_oneof![Just(0u64), Just(5)], any::<bool>())
            .prop_map(|(key, dest, redir, cookie, connected)| Op::Cgroup { key, dest, redir, cookie, connected }),
        2 => k.clone().prop_map(|key| Op::Claim { key }),
        2 => (k.clone(), p.clone(), d.clone(), r.clone())
            .prop_map(|(key, pick, dest, redir)| Op::CgroupReply { key, pick, dest, redir }),
        1 => (k.clone(), p.clone(), d.clone(), r.clone()).prop_map(|(key, pick, dest, redir)| Op::Burst { key, pick, dest, redir }),
        2 => (k.clone(), p.clone(), d.clone()).prop_map(|(key, pick, dest)| Op::DirectReply { key, pick, dest }),
        5 => (k.clone(), d.clone(), 0u32..2, asg(), lookup(), prop::bool::weighted(0.15))
            .prop_map(|(key, dest, index, asg, lookup, acq_err)| Op::Bind { key, dest, index, asg, lookup, acq_err }),
        3 => (k.clone(), p.clone(), d.clone(), 0u32..2, asg(), lookup(), prop::bool::weighted(0.15))
            .prop_map(|(key, pick, dest, index, asg, lookup, acq_err)| Op::StateBind { key, pick, dest, index, asg, lookup, acq_err }),
        3 => (p.clone(), d.clone(), prop::bool::weighted(0.15)).prop_map(|(pick, dest, reply_err)| Op::Retain { pick, dest, reply_err }),
        2 => (k.clone(), p.clone()).prop_map(|(key, pick)| Op::Delete { key, pick }),
        1 => (k.clone(), p.clone()).prop_map(|(key, pick)| Op::DeleteUnowned { key, pick }),
        2 => (k, r).prop_map(|(key, redir)| Op::Cached { key, redir }),
    ]
}

type State = Arc<UdpClientState<Asg, u64>>;

fn bind_kind(r: Result<(), ClientStateError>) -> Value {
    json!(match r {
        Ok(()) => String::new(),
        Err(ClientStateError::SessionClosed) => "closed".into(),
        Err(ClientStateError::AssignmentStale) => "stale".into(),
        Err(e) => e.to_string(),
    })
}

fn pick_state(states: &[State], p: usize) -> Option<State> {
    (!states.is_empty()).then(|| states[p % states.len()].clone())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn run(ops: &[Op]) -> Result<(), TestCaseError> {
    let Some(oracle) = oracle() else { return Ok(()) };
    let mut go = oracle.lock().unwrap_or_else(|e| e.into_inner());
    go.call(&json!({"op": "init"}));
    let keys = keys();
    let dests = destinations();
    let redirs = redirects();
    let table: UdpClientTable<Asg, u64> = UdpClientTable::default();
    let mut backend = Fake::default();
    let mut states: Vec<State> = Vec::new();
    fn seen(states: &mut Vec<State>, s: &State) -> usize {
        if let Some(i) = states.iter().position(|x| Arc::ptr_eq(x, s)) {
            return i;
        }
        states.push(s.clone());
        states.len() - 1
    }

    for (step, o) in ops.iter().enumerate() {
        backend.log.borrow_mut().clear();
        backend.lookup = String::new();
        backend.answer = Some(Asg {
            cookie: 0,
            last_seen: 0,
            gen: 0,
            ifindex: 0,
            mac: 0,
            shared: false,
            mac_valid: false,
            net_gen: 0,
        });
        backend.acq_err = false;
        backend.reply_err = false;
        let mut res = Value::Null;
        let req = match o {
            Op::Direct { key, dest, mac, cookie } => {
                let m: Vec<u8> = if *mac == 0 { vec![] } else { vec![2, 0, 0, 0, 0, *mac] };
                table.set_direct_binding(&keys[*key], dests[*dest], &m, *cookie);
                json!({"op": "direct", "key": key, "dest": dest, "mac": mac, "cookie": cookie})
            }
            Op::Cgroup { key, dest, redir, cookie, connected } => {
                table.set_cgroup_binding(
                    &keys[*key],
                    OriginalDestination {
                        destination: dests[*dest],
                        socket_cookie: *cookie,
                        connected_udp: *connected,
                    },
                    redirs[*redir],
                );
                json!({"op": "cgroup", "key": key, "dest": dest, "redir": redir, "cookie": cookie, "connected": connected})
            }
            Op::Claim { key } => {
                let s = table.claim_nat_state(&keys[*key]);
                res = json!(seen(&mut states, &s));
                json!({"op": "claim", "key": key})
            }
            Op::CgroupReply { key, pick, dest, redir } => {
                if let Some(s) = pick_state(&states, *pick) {
                    res = json!(table.set_cgroup_reply_binding(&keys[*key], &s, dests[*dest], redirs[*redir]));
                }
                json!({"op": "cgroup_reply", "key": key, "pick": pick, "dest": dest, "redir": redir})
            }
            Op::Burst { key, pick, dest, redir } => {
                if let Some(s) = pick_state(&states, *pick) {
                    let n = (0..70)
                        .filter(|_| table.set_cgroup_reply_binding(&keys[*key], &s, dests[*dest], redirs[*redir]))
                        .count();
                    res = json!(n);
                }
                json!({"op": "burst", "key": key, "pick": pick, "dest": dest, "redir": redir})
            }
            Op::DirectReply { key, pick, dest } => {
                if let Some(s) = pick_state(&states, *pick) {
                    res = json!(table.set_direct_reply_binding(&keys[*key], &s, dests[*dest]));
                }
                json!({"op": "direct_reply", "key": key, "pick": pick, "dest": dest})
            }
            Op::Bind { key, dest, index, asg, lookup, acq_err } => {
                backend.lookup = lookup.to_string();
                backend.answer = Some(asg.clone());
                backend.acq_err = *acq_err;
                let k = &keys[*key];
                res = bind_kind(table.bind_tc_assignment(k, &backend, k.source, dests[*dest], *index, asg));
                json!({"op": "bind", "key": key, "dest": dest, "index": index, "asg": asg.json(), "lookup": lookup, "acq_err": acq_err})
            }
            Op::StateBind { key, pick, dest, index, asg, lookup, acq_err } => {
                backend.lookup = lookup.to_string();
                backend.answer = Some(asg.clone());
                backend.acq_err = *acq_err;
                if let Some(s) = pick_state(&states, *pick) {
                    res = bind_kind(s.bind_tc_assignment(&backend, keys[*key].source, dests[*dest], *index, asg));
                }
                json!({"op": "state_bind", "key": key, "pick": pick, "dest": dest, "index": index, "asg": asg.json(),
                       "lookup": lookup, "acq_err": acq_err})
            }
            Op::Retain { pick, dest, reply_err } => {
                backend.reply_err = *reply_err;
                if let Some(s) = pick_state(&states, *pick) {
                    res = json!(match s.retain_tc_reply_return(&backend, dests[*dest]) {
                        Ok(()) => String::new(),
                        Err(e) => e.to_string(),
                    });
                }
                json!({"op": "retain", "pick": pick, "dest": dest, "reply_err": reply_err})
            }
            Op::Delete { key, pick } => {
                if let Some(s) = pick_state(&states, *pick) {
                    let c = table.delete_with_cleanup(&keys[*key], &s);
                    let mut rs: Vec<String> = c.cgroup_redirects.iter().map(|a| a.to_string()).collect();
                    let mut asgs: Vec<String> = c
                        .tc_assignments
                        .iter()
                        .map(|a| {
                            format!(r#"["{}",{},{}]"#, a.destination, a.key_interface_index, a.assignment.go_string())
                        })
                        .collect();
                    let mut ids = c.tc_returns.clone();
                    rs.sort();
                    asgs.sort();
                    ids.sort();
                    res = json!({"redirects": rs.join(","), "assignments": asgs.join(";"), "returns": ids.clone()});
                    // in id order on both sides (Go's list comes in map order)
                    for h in ids {
                        backend.release_return(h);
                    }
                }
                json!({"op": "delete", "key": key, "pick": pick})
            }
            Op::DeleteUnowned { key, pick } => {
                if let Some(s) = pick_state(&states, *pick) {
                    table.delete_if_unowned_empty(&keys[*key], &s);
                }
                json!({"op": "delete_unowned", "key": key, "pick": pick})
            }
            Op::Cached { key, redir } => {
                if let Some((k, original)) = table.cached_cgroup_original(keys[*key].source, redirs[*redir]) {
                    let idx = keys.iter().position(|x| *x == k).map_or(-1, |i| i as i64);
                    res = json!({"key": idx, "dest": original.destination.to_string(),
                                 "cookie": original.socket_cookie, "connected": original.connected_udp});
                }
                json!({"op": "cached", "key": key, "redir": redir})
            }
        };
        let theirs = go.call(&req);
        let current: Vec<i64> =
            keys.iter().map(|k| table.load(k).map_or(-1, |s| seen(&mut states, &s) as i64)).collect();
        let observed: Vec<Value> = states
            .iter()
            .map(|s| {
                let bindings: Vec<Value> = dests
                    .iter()
                    .filter_map(|d| {
                        let b = s.redirect_binding(d)?;
                        Some(json!({
                            "dest": d.to_string(),
                            "alias": b.reply_alias,
                            "redir": b.redirect_address.map_or(String::new(), |a| a.to_string()),
                            "pkt_info": hex(&b.packet_info),
                            "connected": b.connected,
                            "key_index": b.tc_key_interface_index,
                            "key_valid": b.tc_key_valid,
                            "asg": if b.tc_key_valid { b.tc_assignment.as_ref().map_or(Value::Null, Asg::json) } else { Value::Null },
                            "return": b.has_tc_return,
                        }))
                    })
                    .collect();
                json!({
                    "closed": s.is_closed(),
                    "nat_owned": s.is_nat_owned(),
                    "cgroup": s.is_cgroup_data_plane(),
                    "aliases": s.reply_alias_count(),
                    "cookie": s.process_socket_cookie(),
                    "mac": hex(&s.source_mac_address()),
                    "has4": s.has_address_family(true),
                    "has6": s.has_address_family(false),
                    "bindings": bindings,
                })
            })
            .collect();
        let refs: serde_json::Map<String, Value> =
            backend.refs.borrow().iter().map(|(k, v)| (k.to_string(), json!(v))).collect();
        let ctx = format!("step {step} {o:?}\nops {ops:?}");
        prop_assert_eq!(&res, &theirs["res"], "result at {}", ctx);
        prop_assert_eq!(&json!(*backend.log.borrow()), &theirs["calls"], "backend calls at {}", ctx);
        prop_assert_eq!(&json!(current), &theirs["current"], "current generations at {}", ctx);
        prop_assert_eq!(&json!(observed), &theirs["states"], "states at {}", ctx);
        prop_assert_eq!(&json!(table.count()), &theirs["count"], "count at {}", ctx);
        prop_assert_eq!(&Value::Object(refs), &theirs["refs"], "pinned routes at {}", ctx);
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn client_state_matches_go(ops in prop::collection::vec(op(), 1..60)) {
        run(&ops)?;
    }
}

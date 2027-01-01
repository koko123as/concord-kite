//! IP1-IP7 of [`super`] (sing-ebpf @57b271b `internal/core/icmp_echo_reply_backend.go`).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use core_ebpf_abi::icmp;
use core_ebpf_config::policy::{CompiledPortDecision, DualStackCidrPrefixes, MacAddress, TcPortKey, UidLpmKey};
use core_ebpf_config::ruleset::{PrefixMapError, PrefixSetMap};
use core_ebpf_config::Prefix;

use super::*;
use crate::icmp_echo_reply::ICMP_ECHO_REPLY_NO_PREFIX;
use crate::populate::{TcMacMap, TcPortMap};

type Log = Rc<RefCell<Vec<String>>>;

fn p(s: &str) -> Prefix {
    s.parse().unwrap()
}

fn dual(v4: &[&str], v6: &[&str]) -> DualStackCidrPrefixes {
    DualStackCidrPrefixes { ipv4: v4.iter().map(|s| p(s)).collect(), ipv6: v6.iter().map(|s| p(s)).collect() }
}

const NO_LPM: LpmCheck<'static> = &|_, _| Ok(());

struct Trie {
    name: &'static str,
    log: Log,
    fail: bool,
}

impl PrefixSetMap for Trie {
    fn capacity(&self) -> u32 {
        0
    }
    fn insert(&mut self, prefix: &Prefix, _: bool) -> Result<(), PrefixMapError> {
        self.log.borrow_mut().push(format!("{} +{prefix}", self.name));
        if self.fail {
            return Err(PrefixMapError::Other("no space left on device".into()));
        }
        Ok(())
    }
    fn delete(&mut self, prefix: &Prefix) -> Result<(), PrefixMapError> {
        self.log.borrow_mut().push(format!("{} -{prefix}", self.name));
        Ok(())
    }
}

/// IP4: only the four force tries exist (icmp_echo_reply_backend.go:117-120).
struct Targets {
    tries: Vec<(TcCidrMap, Trie)>,
    log: Log,
}

impl PolicyPopulateMaps for Targets {
    fn uid(&mut self, _: &[UidLpmKey]) -> Option<Result<(), String>> {
        self.log.borrow_mut().push("uid".into());
        None
    }
    fn ports(&mut self, _: TcPortMap, _: &[CompiledPortDecision]) -> Option<Result<(), String>> {
        self.log.borrow_mut().push("ports".into());
        None
    }
    fn cidr(&mut self, map: TcCidrMap) -> Option<&mut dyn PrefixSetMap> {
        self.tries.iter_mut().find(|(m, _)| *m == map).map(|(_, t)| t as &mut dyn PrefixSetMap)
    }
    fn macs(&mut self, _: TcMacMap, _: &[MacAddress]) -> Option<Result<(), String>> {
        None
    }
}

struct Fake {
    log: Log,
    targets: Targets,
    control_fail: Option<i32>,
    close_fail: bool,
    stats: Option<Vec<Vec<u64>>>,
    closes: Rc<Cell<u32>>,
}

impl IcmpRuntime for Fake {
    fn policy_targets(&mut self) -> &mut dyn PolicyPopulateMaps {
        &mut self.targets
    }
    fn write_control(&mut self, control: &IcmpEchoReplyControl) -> Result<(), KernelError> {
        self.log.borrow_mut().push(format!("control {:#x}", control.flags));
        match self.control_fail {
            Some(errno) => Err(KernelError::errno(errno)),
            None => Ok(()),
        }
    }
    fn program_fd(&self, index: usize) -> Option<i32> {
        (index < 4).then_some(100 + index as i32)
    }
    fn stat_per_cpu(&self, index: u32) -> Option<Result<Vec<u64>, TcError>> {
        self.stats.as_ref().map(|s| Ok(s[index as usize].clone()))
    }
    fn close(self) -> Result<(), TcError> {
        self.log.borrow_mut().push("close".into());
        self.closes.set(self.closes.get() + 1);
        if self.close_fail {
            return Err(TcError::kernel("close failed"));
        }
        Ok(())
    }
}

#[derive(Default)]
struct Loader {
    log: Log,
    fail: Option<TcError>,
    fail_trie: Option<TcCidrMap>,
    control_fail: Option<i32>,
    close_fail: bool,
    answered: Rc<RefCell<Option<CompiledPolicy>>>,
    closes: Rc<Cell<u32>>,
}

impl IcmpLoader for Loader {
    type Runtime = Fake;
    fn load(&mut self, answered: &CompiledPolicy) -> Result<Fake, TcError> {
        self.log.borrow_mut().push("load".into());
        *self.answered.borrow_mut() = Some(answered.clone());
        if let Some(e) = self.fail.take() {
            return Err(e);
        }
        let trie =
            |map: TcCidrMap, name| (map, Trie { name, log: self.log.clone(), fail: self.fail_trie == Some(map) });
        Ok(Fake {
            log: self.log.clone(),
            targets: Targets {
                tries: vec![
                    trie(TcCidrMap::LocalForce4, "lforce4"),
                    trie(TcCidrMap::LocalForce6, "lforce6"),
                    trie(TcCidrMap::SharedForce4, "sforce4"),
                    trie(TcCidrMap::SharedForce6, "sforce6"),
                ],
                log: self.log.clone(),
            },
            control_fail: self.control_fail,
            close_fail: self.close_fail,
            stats: Some(vec![vec![1, 2, 3], vec![4, 0], vec![0, 0, 0, 7]]),
            closes: self.closes.clone(),
        })
    }
}

fn tc_inputs(policy: CompiledPolicy) -> IcmpPrepareInputs {
    IcmpPrepareInputs::for_tc(true, false, true, &policy)
}

fn policy() -> CompiledPolicy {
    CompiledPolicy { local_force: dual(&["198.18.0.0/15"], &[]), ..CompiledPolicy::default() }
}

/// IP1 — icmp_echo_reply_backend.go:107-141: refusal before any load; then load, populate the
/// force maps, the control last (Enabled | IPv4 | SharedIPv6 for these switches).
#[test]
fn ip1_prepare_order() {
    let mut l = Loader::default();
    let e = prepare_icmp_echo_reply(&tc_inputs(CompiledPolicy::default()), &mut l, NO_LPM).err().unwrap();
    assert_eq!(e.to_string(), ICMP_ECHO_REPLY_NO_PREFIX);
    assert!(l.log.borrow().is_empty(), "nothing loads before the refusal (:108-111)");
    let b = prepare_icmp_echo_reply(&tc_inputs(policy()), &mut l, NO_LPM).unwrap();
    let flags = icmp::FLAG_ENABLED | icmp::FLAG_IPV4 | icmp::FLAG_SHARED_IPV6;
    assert_eq!(
        *l.log.borrow(),
        vec!["load".to_string(), "lforce4 +198.18.0.0/15".into(), format!("control {flags:#x}")]
    );
    assert!(!b.is_closed());
    let mut l = Loader { fail: Some(TcError::kernel("operation not permitted")), ..Loader::default() };
    let e = prepare_icmp_echo_reply(&tc_inputs(policy()), &mut l, NO_LPM).err().unwrap();
    assert_eq!(e.to_string(), "load icmp_echo_reply eBPF resources: operation not permitted");
}

/// IP2 — icmp_echo_reply_backend.go:121-123: a failed populate closes the runtime and joins the
/// close error.
#[test]
fn ip2_failed_populate_closes() {
    let mut l = Loader { fail_trie: Some(TcCidrMap::LocalForce4), ..Loader::default() };
    let e = prepare_icmp_echo_reply(&tc_inputs(policy()), &mut l, NO_LPM).err().unwrap();
    assert!(e.to_string().contains("ICMP echo reply"), "populate scope (:118): {e}");
    assert_eq!(l.closes.get(), 1);
    assert!(!l.log.borrow().iter().any(|s| s.starts_with("control")), "no control after a failed populate");
    let mut l = Loader { fail_trie: Some(TcCidrMap::LocalForce4), close_fail: true, ..Loader::default() };
    let e = prepare_icmp_echo_reply(&tc_inputs(policy()), &mut l, NO_LPM).err().unwrap();
    assert!(e.to_string().contains("close failed"), "E.Errors(err, closeErr): {e}");
}

/// IP3 — icmp_echo_reply_backend.go:131-135, map.go:98-104.
#[test]
fn ip3_failed_control_closes() {
    let mut l = Loader { control_fail: Some(libc::E2BIG), ..Loader::default() };
    let e = prepare_icmp_echo_reply(&tc_inputs(policy()), &mut l, NO_LPM).err().unwrap();
    assert_eq!(e.to_string(), "populate icmp_echo_reply eBPF control: argument list too long");
    assert!(e.is_errno(libc::E2BIG));
    assert_eq!(l.closes.get(), 1);
    assert_eq!(l.log.borrow().last().map(String::as_str), Some("close"));
}

/// IP4 — icmp_echo_reply_backend.go:107, 117-120, 266-285: the loader and the populate see the
/// answered sets only; no UID or port target is asked for.
#[test]
fn ip4_populate_answered_sets_only() {
    let full = CompiledPolicy {
        local_force: dual(&["198.18.0.0/15", "10.0.0.0/8"], &["fc00::/7"]),
        local_echo_reply: dual(&["198.18.0.0/16"], &[]),
        shared_force: dual(&["100.64.0.0/10"], &[]),
        local_bypass_port_entries: vec![CompiledPortDecision {
            key: TcPortKey { protocol: 6, reserved: 0, port: 443 },
            action: 1,
        }],
        uid_entries: vec![UidLpmKey { prefix_length: 32, uid: [0, 0, 0, 0] }],
        ..CompiledPolicy::default()
    };
    let mut l = Loader::default();
    prepare_icmp_echo_reply(&tc_inputs(full), &mut l, NO_LPM).unwrap();
    let a = l.answered.borrow().clone().unwrap();
    assert_eq!(a.local_force, dual(&["198.18.0.0/16"], &["fc00::/7"]));
    assert_eq!(a.shared_force, dual(&["100.64.0.0/10"], &[]));
    assert!(a.uid_entries.is_empty() && a.local_bypass_port_entries.is_empty());
    let log = l.log.borrow();
    assert!(log.contains(&"lforce4 +198.18.0.0/16".to_string()));
    assert!(log.contains(&"lforce6 +fc00::/7".to_string()));
    assert!(log.contains(&"sforce4 +100.64.0.0/10".to_string()));
    assert!(!log.contains(&"lforce4 +10.0.0.0/8".to_string()));
    assert!(!log.iter().any(|s| s == "uid" || s == "ports"));
}

/// IP5 — icmp_echo_reply_backend.go:144-219.
#[test]
fn ip5_program_accessors() {
    let mut l = Loader::default();
    let b = prepare_icmp_echo_reply(&tc_inputs(policy()), &mut l, NO_LPM).unwrap();
    assert_eq!(b.local_reply_program_fd(LinkFraming::Ethernet), 100);
    assert_eq!(b.local_reply_program_fd(LinkFraming::RawIp), 101);
    assert_eq!(b.shared_reply_program_fd(LinkFraming::Ethernet), 102);
    assert_eq!(b.shared_reply_program_fd(LinkFraming::RawIp), 103);
    assert_eq!(b.local_reply_program_fd(LinkFraming::Other), -1);
    assert_eq!(b.shared_reply_program_fd(LinkFraming::Other), -1);
    b.close().unwrap();
    assert_eq!(b.local_reply_program_fd(LinkFraming::Ethernet), -1);
    assert_eq!(b.shared_reply_program_fd(LinkFraming::RawIp), -1);
}

/// IP6 — icmp_echo_reply_backend.go:221-255, map.go:417.
#[test]
fn ip6_stats() {
    let mut l = Loader::default();
    let b = prepare_icmp_echo_reply(&tc_inputs(policy()), &mut l, NO_LPM).unwrap();
    assert_eq!(b.reply_count().unwrap(), 6);
    assert_eq!(b.pass_through_count().unwrap(), 4);
    assert_eq!(b.rewrite_failure_count().unwrap(), 7);
    b.close().unwrap();
    let e = b.reply_count().unwrap_err();
    assert_eq!(e.to_string(), "bad file descriptor");
}

/// IP7 — icmp_echo_reply_backend.go:257-264: once.
#[test]
fn ip7_close_once() {
    let mut l = Loader::default();
    let b = prepare_icmp_echo_reply(&tc_inputs(policy()), &mut l, NO_LPM).unwrap();
    b.close().unwrap();
    b.close().unwrap();
    assert!(b.is_closed());
    assert_eq!(l.closes.get(), 1);
}

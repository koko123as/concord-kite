//! Rule-set in-place update for the eBPF destination CIDR map.
//!
//! Ports sing-box `protocol/ebpf/inbound_policy.go`:
//! `staticRouteRuleSetPrefixes` (via `route/rule::StaticDestinationPrefixes`, IP CIDR only),
//! `applyRuleSetPolicyToBackends` (in-place add/remove diff) and
//! `revertBypassCIDRBackends` (LIFO rollback on failure). Map writes go through
//! [`CidrMapWriter`] so the kernel map stays out of this crate.

use std::collections::BTreeMap;

use crate::policy::{CidrDecision, Decision};
use crate::prefix::Prefix;

/// One rule-set rule item as far as the eBPF data plane cares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleItem {
    /// `ip_cidr` destination prefix.
    IpCidr(Prefix),
    /// Any non-IP item (domain, port, process...): makes the set non-static.
    Other,
}

/// route/rule::StaticDestinationPrefixes: only IP CIDR items count; any other
/// item makes the rule set non-static (`ok == false`).
pub fn static_destination_prefixes(items: &[RuleItem]) -> Option<Vec<Prefix>> {
    let mut out = Vec::new();
    for item in items {
        match item {
            RuleItem::IpCidr(p) => out.push(p.masked()),
            RuleItem::Other => return None,
        }
    }
    out.sort();
    out.dedup();
    Some(out)
}

/// Abstract CIDR map: the kernel LPM map in production, a fake in tests.
pub trait CidrMapWriter {
    type Error: std::fmt::Display;
    fn put(&mut self, d: &CidrDecision) -> Result<(), Self::Error>;
    fn delete(&mut self, p: &Prefix) -> Result<(), Self::Error>;
}

/// The add/remove set needed to move a map from `old` to `new` in place.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CidrDelta {
    pub upsert: Vec<CidrDecision>,
    pub remove: Vec<Prefix>,
}

fn index(policy: &[CidrDecision]) -> BTreeMap<Prefix, CidrDecision> {
    policy.iter().map(|d| (d.prefix.masked(), CidrDecision { prefix: d.prefix.masked(), ..*d })).collect()
}

/// Compute the in-place delta: changed/new entries are upserted, withdrawn ones removed.
pub fn compute_delta(old: &[CidrDecision], new: &[CidrDecision]) -> CidrDelta {
    let (o, n) = (index(old), index(new));
    let upsert = n.iter().filter(|(k, v)| o.get(*k) != Some(*v)).map(|(_, v)| *v).collect();
    let remove = o.keys().filter(|k| !n.contains_key(*k)).copied().collect();
    CidrDelta { upsert, remove }
}

enum Undo {
    Restore(CidrDecision),
    Delete(Prefix),
}

/// Outcome of a failed in-place update.
#[derive(Debug, PartialEq, Eq)]
pub struct ApplyError {
    pub cause: String,
    /// Rollback steps that also failed: the map is inconsistent when non-empty.
    pub rollback_failures: Vec<String>,
}

impl ApplyError {
    pub fn inconsistent(&self) -> bool {
        !self.rollback_failures.is_empty()
    }
}

/// Apply `new` over `old` in place; on the first failure undo applied steps in LIFO order.
pub fn apply_in_place<W: CidrMapWriter>(w: &mut W, old: &[CidrDecision], new: &[CidrDecision]) -> Result<CidrDelta, ApplyError> {
    let delta = compute_delta(old, new);
    let o = index(old);
    let mut undo: Vec<Undo> = Vec::new();
    let mut fail = None;
    for d in &delta.upsert {
        if let Err(e) = w.put(d) {
            fail = Some(format!("put {:?}: {e}", d.prefix));
            break;
        }
        undo.push(match o.get(&d.prefix) {
            Some(prev) => Undo::Restore(*prev),
            None => Undo::Delete(d.prefix),
        });
    }
    if fail.is_none() {
        for p in &delta.remove {
            if let Err(e) = w.delete(p) {
                fail = Some(format!("delete {p:?}: {e}"));
                break;
            }
            undo.push(Undo::Restore(o[p]));
        }
    }
    let Some(cause) = fail else { return Ok(delta) };
    let mut rollback_failures = Vec::new();
    while let Some(u) = undo.pop() {
        let r = match &u {
            Undo::Restore(d) => w.put(d).map_err(|e| format!("restore {:?}: {e}", d.prefix)),
            Undo::Delete(p) => w.delete(p).map_err(|e| format!("delete {p:?}: {e}")),
        };
        if let Err(e) = r {
            rollback_failures.push(e);
        }
    }
    Err(ApplyError { cause, rollback_failures })
}

/// Build intercept/pass decisions for a static rule set's prefixes.
pub fn decisions_for(prefixes: &[Prefix], action: Decision) -> Vec<CidrDecision> {
    prefixes.iter().map(|p| CidrDecision::new(*p, action)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct FakeMap {
        m: BTreeMap<Prefix, CidrDecision>,
        fail_put: Option<Prefix>,
        fail_delete: Option<Prefix>,
        log: Vec<String>,
    }
    impl CidrMapWriter for FakeMap {
        type Error = String;
        fn put(&mut self, d: &CidrDecision) -> Result<(), String> {
            if self.fail_put == Some(d.prefix) {
                return Err("injected".into());
            }
            self.log.push(format!("put {:?}", d.prefix));
            self.m.insert(d.prefix, *d);
            Ok(())
        }
        fn delete(&mut self, p: &Prefix) -> Result<(), String> {
            if self.fail_delete == Some(*p) {
                return Err("injected".into());
            }
            self.log.push(format!("del {p:?}"));
            self.m.remove(p);
            Ok(())
        }
    }
    fn i(s: &str) -> CidrDecision {
        CidrDecision::new(Prefix::must(s), Decision::INTERCEPT)
    }
    fn load(m: &mut FakeMap, p: &[CidrDecision]) {
        for d in p {
            m.m.insert(d.prefix, *d);
        }
    }

    #[test]
    fn static_prefixes_only_ip_cidr() {
        let items = vec![RuleItem::IpCidr(Prefix::must("10.1.2.3/8")), RuleItem::IpCidr(Prefix::must("10.0.0.0/8"))];
        assert_eq!(static_destination_prefixes(&items), Some(vec![Prefix::must("10.0.0.0/8")]));
        assert_eq!(static_destination_prefixes(&[RuleItem::IpCidr(Prefix::must("1.1.1.1/32")), RuleItem::Other]), None);
    }

    // TestStaticPacketRuleSetWithdrawal intent: a prefix withdrawn from the set is removed in place.
    #[test]
    fn static_packet_rule_set_withdrawal() {
        let old = vec![i("10.0.0.0/8"), i("192.0.2.0/24")];
        let new = vec![i("10.0.0.0/8")];
        let mut m = FakeMap::default();
        load(&mut m, &old);
        let d = apply_in_place(&mut m, &old, &new).unwrap();
        assert!(d.upsert.is_empty());
        assert_eq!(d.remove, vec![Prefix::must("192.0.2.0/24")]);
        assert_eq!(m.m.keys().copied().collect::<Vec<_>>(), vec![Prefix::must("10.0.0.0/8")]);
    }

    #[test]
    fn unchanged_set_writes_nothing() {
        let p = vec![i("10.0.0.0/8")];
        let mut m = FakeMap::default();
        load(&mut m, &p);
        assert_eq!(apply_in_place(&mut m, &p, &p).unwrap(), CidrDelta::default());
        assert!(m.log.is_empty());
    }

    #[test]
    fn failure_rolls_back_lifo() {
        let old = vec![i("10.0.0.0/8"), i("192.0.2.0/24")];
        let new = vec![i("10.0.0.0/8"), i("198.51.100.0/24"), i("203.0.113.0/24")];
        let mut m = FakeMap { fail_delete: Some(Prefix::must("192.0.2.0/24")), ..Default::default() };
        load(&mut m, &old);
        let before = m.m.clone();
        let e = apply_in_place(&mut m, &old, &new).unwrap_err();
        assert!(!e.inconsistent());
        assert_eq!(m.m, before);
        assert_eq!(m.log.len(), 4);
        assert!(m.log[0].starts_with("put") && m.log[1].starts_with("put"));
        assert!(m.log[2].starts_with("del") && m.log[2].contains("203.0.113.0"));
        assert!(m.log[3].contains("198.51.100.0"));
    }

    #[test]
    fn rollback_failure_marks_inconsistent() {
        let old = vec![i("192.0.2.0/24")];
        let new = vec![i("198.51.100.0/24")];
        // put new ok, delete old fails, rollback delete-new ok -> consistent; make restore fail via fail_put on new? use action change.
        let mut m = FakeMap { fail_delete: Some(Prefix::must("192.0.2.0/24")), ..Default::default() };
        load(&mut m, &old);
        m.fail_put = None;
        let e = apply_in_place(&mut m, &old, &new).unwrap_err();
        assert!(!e.inconsistent());
        // Action change on existing prefix then failure: restore put fails -> inconsistent.
        let old2 = vec![i("10.0.0.0/8"), i("192.0.2.0/24")];
        let new2 = vec![CidrDecision::new(Prefix::must("10.0.0.0/8"), Decision::PASS)];
        let mut m2 = FakeMap { fail_delete: Some(Prefix::must("192.0.2.0/24")), ..Default::default() };
        load(&mut m2, &old2);
        struct Flaky(FakeMap, usize);
        impl CidrMapWriter for Flaky {
            type Error = String;
            fn put(&mut self, d: &CidrDecision) -> Result<(), String> {
                self.1 += 1;
                if self.1 > 1 { return Err("restore broke".into()); }
                self.0.put(d)
            }
            fn delete(&mut self, p: &Prefix) -> Result<(), String> { self.0.delete(p) }
        }
        let mut f = Flaky(m2, 0);
        let e = apply_in_place(&mut f, &old2, &new2).unwrap_err();
        assert!(e.inconsistent());
    }
}

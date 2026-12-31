//! Destination CIDR policy updates and the dynamic control flags of a runtime policy update.
//!
//! sing-ebpf `internal/core/tc.go::{UpdateLocalDestinationDecisions,
//! UpdateSharedDestinationDecisions, updateDestinationCIDRPolicy}` and the TC half of the runtime
//! policy update (`policy_update.go` lines 657–683: only `tcDynamicPolicyFlags` follow the new
//! policy; a failed control write puts the maps back, and a failed put-back invalidates the
//! backend with the record and the flags at the new policy, tc.go:1147-1186). Every LPM write is preceded by `kernel_compat::check_lpm_trie_policy_compatibility`
//! with the upstream scope text.

use core_ebpf_abi::tc::{flag, TcControl};
use core_ebpf_config::consts::MAX_DESTINATION_CIDR_POLICY_ENTRIES;
use core_ebpf_config::policy::{
    compile_destination_pass_decisions, CidrDecision, CompiledPolicy, DualStackCidrPrefixes,
};
use core_ebpf_config::prefix::Prefix;
use core_ebpf_config::ruleset::{replace_dual_stack_cidr_policy, PolicyUpdateError, PrefixSetMap};
use core_ebpf_config::tc_flags::tc_dynamic_policy_flags;
use core_ebpf_probe::kernel_compat::scope;

use crate::control::{ControlWriter, TcControlState};
use crate::{LpmCheck, TcError, TcErrorKind};

/// Which destination policy: the local data plane or the shared network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestinationScope {
    Local,
    Shared,
}

impl DestinationScope {
    /// The control bits gating the scope's IPv4 / IPv6 bypass tries.
    pub fn flags(self) -> (u32, u32) {
        match self {
            DestinationScope::Local => (flag::BYPASS_IPV4, flag::BYPASS_IPV6),
            DestinationScope::Shared => (flag::SHARED_BYPASS_IPV4, flag::SHARED_BYPASS_IPV6),
        }
    }

    /// The object map names (`tc_local_bypass_ipv4` …) the caller resolves the tries by.
    pub fn map_names(self) -> (&'static str, &'static str) {
        match self {
            DestinationScope::Local => ("tc_local_bypass_ipv4", "tc_local_bypass_ipv6"),
            DestinationScope::Shared => ("tc_shared_bypass_ipv4", "tc_shared_bypass_ipv6"),
        }
    }
}

fn policy_error(e: PolicyUpdateError) -> TcError {
    TcError::kernel(e.message)
}

/// The two bypass tries of one scope (`b.runtime.maps[ipv4MapName]` / `[ipv6MapName]`).
pub struct BypassTries<'a> {
    pub ipv4: &'a mut dyn PrefixSetMap,
    pub ipv6: &'a mut dyn PrefixSetMap,
}

/// updateDestinationCIDRPolicy. `current` is the backend's record of what the tries hold
/// (`b.bypassIPv4/6` or `b.sharedBypassIPv4/6`); it moves to `next` only when the maps and the
/// control flags both took it. Returns whether the tries changed.
pub fn update_destination_cidr_policy(
    state: &mut TcControlState,
    writer: &mut dyn ControlWriter,
    tries: BypassTries<'_>,
    current: &mut DualStackCidrPrefixes,
    next: DualStackCidrPrefixes,
    which: DestinationScope,
    lpm: LpmCheck<'_>,
) -> Result<bool, TcError> {
    if next.ipv4.len() > MAX_DESTINATION_CIDR_POLICY_ENTRIES || next.ipv6.len() > MAX_DESTINATION_CIDR_POLICY_ENTRIES {
        return Err(TcError::invalid("TC eBPF bypass CIDR policy exceeds map capacity"));
    }
    lpm(scope::TC_BYPASS_CIDR, next.ipv4.len() + next.ipv6.len())
        .map_err(|e| TcError::new(TcErrorKind::LpmRefused, e))?;
    state.require_usable()?;
    let BypassTries { ipv4, ipv6 } = tries;
    let changed = match replace_dual_stack_cidr_policy(ipv4, ipv6, current, &next, "TC ", "bypass CIDR") {
        Ok(changed) => changed,
        Err(e) if e.rollback_failed => return Err(state.invalidate(writer, "bypass CIDR policy", policy_error(e))),
        Err(e) => return Err(policy_error(e)),
    };
    let (flag4, flag6) = which.flags();
    let has4 = !next.ipv4.is_empty();
    let has6 = !next.ipv6.is_empty();
    let set_flags = move |c: &mut TcControl| {
        c.flags = if has4 { c.flags | flag4 } else { c.flags & !flag4 };
        c.flags = if has6 { c.flags | flag6 } else { c.flags & !flag6 };
    };
    let published = state.update(writer, set_flags);
    if let Err(err) = published {
        // The tries are live while the flags gating them are not, and the programs read the flag
        // before the map: put the tries back. If that fails too the maps hold neither policy;
        // tc.go:1147-1186 has already moved the record and the flags to the new policy and does
        // not move them back on that path (the old record would mislead the next diff), so
        // `current` and the in-memory flags take `next` and the invalidate writes them out with
        // the data path off.
        return match replace_dual_stack_cidr_policy(ipv4, ipv6, &next, current, "TC ", "bypass CIDR") {
            Ok(_) => Err(err),
            Err(restore) => {
                let cause = TcError::kernel(format!("{}\n{}", err.message, restore.message));
                *current = next;
                state.set_unpublished(set_flags);
                Err(state.invalidate(writer, "bypass CIDR policy", cause))
            }
        };
    }
    *current = next;
    Ok(changed)
}

/// UpdateLocalDestinationDecisions / UpdateSharedDestinationDecisions: the backend does not
/// interpret why a destination passes.
pub fn update_destination_decisions(
    state: &mut TcControlState,
    writer: &mut dyn ControlWriter,
    tries: BypassTries<'_>,
    current: &mut DualStackCidrPrefixes,
    decisions: &[CidrDecision],
    which: DestinationScope,
    lpm: LpmCheck<'_>,
) -> Result<bool, TcError> {
    let next = compile_destination_pass_decisions(decisions).map_err(|e| TcError::invalid(e.0))?;
    update_destination_cidr_policy(state, writer, tries, current, next, which, lpm)
}

/// The TC control step of a runtime policy update (policy_update.go 657–683): recompute the
/// dynamic flags for `next`; when they changed, publish them. A failed publish runs `rollback`
/// (the caller's undo of the policy maps it already moved to `next`) and keeps the previous
/// flags; a failed rollback invalidates the backend. Returns whether the flags changed.
///
/// The map half of the update (UID, ports, force, source CIDR / MAC tries) is planned by the
/// inbound's `preparePolicyPlanLocked`, which ext ports (feat/ext-runtime); this function is what
/// that plan calls last for the TC backend.
pub fn apply_dynamic_policy_flags(
    state: &mut TcControlState,
    writer: &mut dyn ControlWriter,
    next: &CompiledPolicy,
    rollback: &mut dyn FnMut() -> Result<(), TcError>,
) -> Result<bool, TcError> {
    state.require_usable()?;
    let previous = state.flags();
    let flags = tc_dynamic_policy_flags(previous, next);
    if flags == previous {
        return Ok(false);
    }
    if let Err(err) = state.update(writer, |c| c.flags = flags) {
        return match rollback() {
            Ok(()) => Err(err),
            Err(rb) => {
                let cause = TcError::kernel(format!("{}\n{}", err.message, rb.message));
                Err(state.invalidate(writer, "policy", cause))
            }
        };
    }
    Ok(true)
}

/// policy_runtime.go::populatePolicyMaps: the LPM targets in upstream order, by entry name.
pub fn policy_lpm_targets(policy: &CompiledPolicy) -> [(&'static str, &[Prefix]); 12] {
    [
        ("local force IPv4", &policy.local_force.ipv4),
        ("local force IPv6", &policy.local_force.ipv6),
        ("shared force IPv4", &policy.shared_force.ipv4),
        ("shared force IPv6", &policy.shared_force.ipv6),
        ("local bypass IPv4", &policy.local_initial_bypass.ipv4),
        ("local bypass IPv6", &policy.local_initial_bypass.ipv6),
        ("shared bypass IPv4", &policy.shared_initial_bypass.ipv4),
        ("shared bypass IPv6", &policy.shared_initial_bypass.ipv6),
        ("include source IPv4", &policy.include_source.ipv4),
        ("include source IPv6", &policy.include_source.ipv6),
        ("exclude source IPv4", &policy.exclude_source.ipv4),
        ("exclude source IPv6", &policy.exclude_source.ipv6),
    ]
}

/// The LPM gate of each non-empty populate target (`checkLPMTriePolicyCompatibility(scope+" "+
/// entry.name, len)`, scope "TC eBPF" for the TC backend), in upstream order. The populate writer
/// calls it per target right before that target's map write; this runs them all, for a caller that
/// wants the refusal before any write. The first refusal stops it.
pub fn check_policy_lpm_entries(policy: &CompiledPolicy, lpm: LpmCheck<'_>) -> Result<(), TcError> {
    for (name, prefixes) in policy_lpm_targets(policy) {
        if prefixes.is_empty() {
            continue;
        }
        lpm(&scope::policy_entry("TC eBPF", name), prefixes.len())
            .map_err(|e| TcError::new(TcErrorKind::LpmRefused, e))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::tests::{state, FakeWriter};
    use core_ebpf_config::ruleset::PrefixMapError;
    use std::cell::RefCell;
    use std::collections::BTreeSet;

    #[derive(Default)]
    struct Trie {
        set: BTreeSet<String>,
        /// fail every insert from now on
        broken: bool,
    }

    impl PrefixSetMap for Trie {
        fn capacity(&self) -> u32 {
            0
        }
        fn insert(&mut self, p: &Prefix, no_exist: bool) -> Result<(), PrefixMapError> {
            if self.broken {
                return Err(PrefixMapError::Other("insert failed".into()));
            }
            if !self.set.insert(p.to_string()) && no_exist {
                return Err(PrefixMapError::Exist);
            }
            Ok(())
        }
        fn delete(&mut self, p: &Prefix) -> Result<(), PrefixMapError> {
            if self.set.remove(&p.to_string()) {
                Ok(())
            } else {
                Err(PrefixMapError::NotExist)
            }
        }
    }

    fn ok(_: &str, _: usize) -> Result<(), String> {
        Ok(())
    }

    fn v4(list: &[&str]) -> DualStackCidrPrefixes {
        DualStackCidrPrefixes { ipv4: list.iter().map(|s| Prefix::must(s)).collect(), ipv6: vec![] }
    }

    #[test]
    fn update_moves_maps_flags_and_record_together() {
        let mut s = state(0);
        let mut w = FakeWriter::default();
        let (mut t4, mut t6) = (Trie::default(), Trie::default());
        let mut cur = DualStackCidrPrefixes::default();
        let seen = RefCell::new(Vec::new());
        let lpm = |sc: &str, n: usize| {
            seen.borrow_mut().push((sc.to_string(), n));
            Ok(())
        };
        let changed = update_destination_cidr_policy(
            &mut s,
            &mut w,
            BypassTries { ipv4: &mut t4, ipv6: &mut t6 },
            &mut cur,
            v4(&["10.0.0.0/8"]),
            DestinationScope::Shared,
            &lpm,
        )
        .unwrap();
        assert!(changed);
        assert_eq!(*seen.borrow(), vec![("TC eBPF bypass CIDR".to_string(), 1)]);
        assert_eq!(s.flags(), flag::SHARED_BYPASS_IPV4);
        assert_eq!(cur, v4(&["10.0.0.0/8"]));
        assert!(t4.set.contains("10.0.0.0/8"));
        // back to empty clears the flag
        update_destination_cidr_policy(
            &mut s,
            &mut w,
            BypassTries { ipv4: &mut t4, ipv6: &mut t6 },
            &mut cur,
            DualStackCidrPrefixes::default(),
            DestinationScope::Shared,
            &ok,
        )
        .unwrap();
        assert_eq!(s.flags(), 0);
        assert!(t4.set.is_empty());
    }

    #[test]
    fn lpm_refusal_writes_nothing() {
        let mut s = state(0);
        let mut w = FakeWriter::default();
        let (mut t4, mut t6) = (Trie::default(), Trie::default());
        let mut cur = DualStackCidrPrefixes::default();
        let refuse = |_: &str, _: usize| Err("refusing to update TC eBPF bypass CIDR LPM trie".to_string());
        let e = update_destination_cidr_policy(
            &mut s,
            &mut w,
            BypassTries { ipv4: &mut t4, ipv6: &mut t6 },
            &mut cur,
            v4(&["10.0.0.0/8"]),
            DestinationScope::Local,
            &refuse,
        )
        .unwrap_err();
        assert_eq!(e.kind, TcErrorKind::LpmRefused);
        assert!(t4.set.is_empty() && w.controls.is_empty());
    }

    #[test]
    fn failed_control_write_puts_the_tries_back() {
        let mut s = state(0);
        let mut w = FakeWriter::default();
        let (mut t4, mut t6) = (Trie::default(), Trie::default());
        let mut cur = v4(&["10.0.0.0/8"]);
        t4.set.insert("10.0.0.0/8".into());
        w.fail_control = 1;
        let e = update_destination_cidr_policy(
            &mut s,
            &mut w,
            BypassTries { ipv4: &mut t4, ipv6: &mut t6 },
            &mut cur,
            v4(&["192.168.0.0/16"]),
            DestinationScope::Local,
            &ok,
        )
        .unwrap_err();
        assert_eq!(e.kind, TcErrorKind::Kernel);
        assert_eq!(t4.set.iter().cloned().collect::<Vec<_>>(), vec!["10.0.0.0/8".to_string()]);
        assert_eq!(cur, v4(&["10.0.0.0/8"]));
        assert_eq!(s.flags(), 0);
        assert!(!s.requires_rebuild());
    }

    #[test]
    fn failed_restore_invalidates() {
        let mut s = state(0);
        let mut w = FakeWriter::default();
        let (mut t4, mut t6) = (Trie::default(), Trie::default());
        let mut cur = v4(&["10.0.0.0/8"]);
        t4.set.insert("10.0.0.0/8".into());
        w.fail_control = 1;
        // The update deletes 10/8 last; the restore must insert it again, which fails.
        struct Breaking<'a>(&'a mut Trie, usize);
        impl PrefixSetMap for Breaking<'_> {
            fn capacity(&self) -> u32 {
                0
            }
            fn insert(&mut self, p: &Prefix, n: bool) -> Result<(), PrefixMapError> {
                self.1 += 1;
                if self.1 > 1 {
                    self.0.broken = true;
                }
                self.0.insert(p, n)
            }
            fn delete(&mut self, p: &Prefix) -> Result<(), PrefixMapError> {
                self.0.delete(p)
            }
        }
        let mut b = Breaking(&mut t4, 0);
        let e = update_destination_cidr_policy(
            &mut s,
            &mut w,
            BypassTries { ipv4: &mut b, ipv6: &mut t6 },
            &mut cur,
            v4(&["192.168.0.0/16"]),
            DestinationScope::Local,
            &ok,
        )
        .unwrap_err();
        assert_eq!(e.kind, TcErrorKind::RebuildRequired, "{e}");
        assert!(s.requires_rebuild());
        // tc.go:1147-1186: record and flags stay at the new policy; the invalidate writes them
        // with the data path off
        assert_eq!(cur, v4(&["192.168.0.0/16"]));
        assert_eq!(s.flags(), flag::BYPASS_IPV4);
        let last = *w.controls.last().unwrap();
        assert_eq!((last.enabled, last.flags), (0, flag::BYPASS_IPV4));
        assert_eq!(s.enable(&mut w).unwrap_err().kind, TcErrorKind::RebuildRequired);
    }

    #[test]
    fn capacity_is_checked_first() {
        let mut s = state(0);
        let mut w = FakeWriter::default();
        let (mut t4, mut t6) = (Trie::default(), Trie::default());
        let mut cur = DualStackCidrPrefixes::default();
        let big = DualStackCidrPrefixes {
            ipv4: vec![Prefix::must("10.0.0.0/8"); MAX_DESTINATION_CIDR_POLICY_ENTRIES + 1],
            ipv6: vec![],
        };
        let never = |_: &str, _: usize| -> Result<(), String> { panic!("gate must not run") };
        let e = update_destination_cidr_policy(
            &mut s,
            &mut w,
            BypassTries { ipv4: &mut t4, ipv6: &mut t6 },
            &mut cur,
            big,
            DestinationScope::Local,
            &never,
        )
        .unwrap_err();
        assert_eq!(e.message, "TC eBPF bypass CIDR policy exceeds map capacity");
    }

    #[test]
    fn dynamic_flags_publish_and_roll_back() {
        let mut s = state(flag::TCP | flag::IPV4);
        let mut w = FakeWriter::default();
        let mut next = CompiledPolicy::default();
        next.local_initial_bypass.ipv4.push(Prefix::must("10.0.0.0/8"));
        let mut rollbacks = 0;
        assert!(apply_dynamic_policy_flags(&mut s, &mut w, &next, &mut || {
            rollbacks += 1;
            Ok(())
        })
        .unwrap());
        assert_eq!(s.flags(), flag::TCP | flag::IPV4 | flag::BYPASS_IPV4);
        // unchanged: no write
        let writes = w.controls.len();
        assert!(!apply_dynamic_policy_flags(&mut s, &mut w, &next, &mut || Ok(())).unwrap());
        assert_eq!(w.controls.len(), writes);
        // failed write: rollback runs, flags kept
        w.fail_control = 1;
        let e = apply_dynamic_policy_flags(&mut s, &mut w, &CompiledPolicy::default(), &mut || {
            rollbacks += 1;
            Ok(())
        })
        .unwrap_err();
        assert_eq!(e.kind, TcErrorKind::Kernel);
        assert_eq!(rollbacks, 1);
        assert_eq!(s.flags(), flag::TCP | flag::IPV4 | flag::BYPASS_IPV4);
        // failed rollback: invalidated
        w.fail_control = 1;
        let e = apply_dynamic_policy_flags(&mut s, &mut w, &CompiledPolicy::default(), &mut || {
            Err(TcError::kernel("restore failed"))
        })
        .unwrap_err();
        assert_eq!(e.kind, TcErrorKind::RebuildRequired);
        assert!(s.requires_rebuild());
    }

    #[test]
    fn policy_lpm_gates_use_upstream_scopes() {
        let mut p = CompiledPolicy::default();
        p.local_force.ipv6.push(Prefix::must("2001:db8::/32"));
        p.exclude_source.ipv6.push(Prefix::must("fd00::/8"));
        let seen = RefCell::new(Vec::new());
        let lpm = |sc: &str, n: usize| {
            seen.borrow_mut().push((sc.to_string(), n));
            if sc.ends_with("exclude source IPv6") {
                Err("refused".to_string())
            } else {
                Ok(())
            }
        };
        assert_eq!(check_policy_lpm_entries(&p, &lpm).unwrap_err().kind, TcErrorKind::LpmRefused);
        assert_eq!(
            *seen.borrow(),
            vec![("TC eBPF local force IPv6".to_string(), 1), ("TC eBPF exclude source IPv6".to_string(), 1)]
        );
    }
}

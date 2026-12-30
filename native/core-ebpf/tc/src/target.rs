//! The TC backend as a target of the policy updater (ext feat/ext-runtime:
//! `core-ebpf-config::policy_update::CompiledPolicyTarget`, sing-box `compiledPolicyBackend`
//! named `TC`). `apply` is [`update_tc_policy`] behind the process LPM gate; its errors are
//! classified with [`policy_error`] so the updater retries only what a retry can fix.

use core_ebpf_config::policy::CompiledPolicy;
use core_ebpf_config::policy_update::CompiledPolicyTarget;
use core_ebpf_config::ruleset_retry::PolicyError;

use crate::control::{ControlWriter, TcControlState};
use crate::error::policy_error;
use crate::policy_update::{update_tc_policy, TcPolicyMaps, TcPolicyRecord, TcPolicyScope};
use crate::LpmCheck;

/// Borrowed views of one TC backend for one reconcile pass (the backend lock is the caller's).
pub struct TcPolicyTarget<'a> {
    pub state: &'a mut TcControlState,
    pub writer: &'a mut dyn ControlWriter,
    pub maps: &'a mut dyn TcPolicyMaps,
    pub record: &'a mut TcPolicyRecord,
    pub scope: TcPolicyScope,
    pub lpm: LpmCheck<'a>,
}

impl CompiledPolicyTarget for TcPolicyTarget<'_> {
    fn name(&self) -> &str {
        "TC"
    }

    fn local(&self) -> bool {
        self.scope.enable_local
    }

    fn shared(&self) -> bool {
        self.scope.enable_shared
    }

    fn apply(&mut self, policy: &CompiledPolicy) -> Result<(), PolicyError> {
        update_tc_policy(self.state, self.writer, self.maps, self.record, self.scope, policy, self.lpm)
            .map(|_| ())
            .map_err(|e| policy_error(&e))
    }

    fn requires_rebuild(&self) -> bool {
        self.state.requires_rebuild()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::tests::{state, FakeWriter};
    use crate::policy_update::{TcCidrMap, TcMacMap, TcPortMap};
    use core_ebpf_config::policy::{CompiledPortDecision, MacAddress};
    use core_ebpf_config::prefix::Prefix;
    use core_ebpf_config::ruleset::{PolicyUpdateError, PrefixMapError, PrefixSetMap};

    struct Nop;
    impl PrefixSetMap for Nop {
        fn capacity(&self) -> u32 {
            0
        }
        fn insert(&mut self, _: &Prefix, _: bool) -> Result<(), PrefixMapError> {
            Ok(())
        }
        fn delete(&mut self, _: &Prefix) -> Result<(), PrefixMapError> {
            Ok(())
        }
    }
    struct Maps(Nop);
    impl TcPolicyMaps for Maps {
        fn cidr(&mut self, _: TcCidrMap) -> &mut dyn PrefixSetMap {
            &mut self.0
        }
        fn replace_ports(
            &mut self,
            _: TcPortMap,
            _: &[CompiledPortDecision],
            _: &[CompiledPortDecision],
            _: u32,
        ) -> Result<(), PolicyUpdateError> {
            Ok(())
        }
        fn replace_macs(
            &mut self,
            _: TcMacMap,
            _: &[MacAddress],
            _: &[MacAddress],
            _: u32,
        ) -> Result<(), PolicyUpdateError> {
            Ok(())
        }
    }

    #[test]
    fn target_applies_and_classifies() {
        let mut s = state(0);
        let mut w = FakeWriter::default();
        let mut m = Maps(Nop);
        let mut rec = TcPolicyRecord::default();
        let ok = |_: &str, _: usize| Ok(());
        let mut t = TcPolicyTarget {
            state: &mut s,
            writer: &mut w,
            maps: &mut m,
            record: &mut rec,
            scope: TcPolicyScope { enable_local: true, ..Default::default() },
            lpm: &ok,
        };
        assert_eq!((t.name(), t.local(), t.shared()), ("TC", true, false));
        let mut next = CompiledPolicy::default();
        next.local_initial_bypass.ipv4.push(Prefix::must("10.0.0.0/8"));
        t.apply(&next).unwrap();
        next.uid_default_bypass = true;
        let e = t.apply(&next).unwrap_err();
        assert!(core_ebpf_config::ruleset_retry::is_deterministic_policy_error(e.kind));
        assert!(!t.requires_rebuild());
    }
}

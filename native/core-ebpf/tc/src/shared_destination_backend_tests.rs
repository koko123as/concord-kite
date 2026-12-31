//! PB1–PB2 of [`super`] (sing-box reF1nd @e04d310 `protocol/ebpf/inbound_policy.go`).

use std::net::SocketAddr;
use std::sync::Mutex;

use core_ebpf_config::policy::Decision;
use core_ebpf_config::Prefix;

use super::*;
use crate::shared_network::FlowHandle;
use crate::TcError;

#[derive(Default)]
struct Fake {
    applied: Mutex<Vec<(Vec<CidrDecision>, usize)>>,
    fail: Mutex<Option<TcError>>,
    rebuild: bool,
    closed: bool,
}

impl SharedFlowBackend for Fake {
    fn lookup_flow(&self, _: u8, _: SocketAddr, _: SocketAddr) -> Result<(SocketAddr, Vec<u8>, FlowHandle), TcError> {
        Err(TcError::kernel("unused"))
    }
    fn release_flow(&self, _: &FlowHandle) {}
    fn update_destination_decisions(&self, policy: &[CidrDecision], lpm: crate::LpmCheck<'_>) -> Result<bool, TcError> {
        lpm("shared packet-rewrite bypass CIDR", policy.len()).map_err(TcError::invalid)?;
        self.applied.lock().unwrap().push((policy.to_vec(), policy.len()));
        match self.fail.lock().unwrap().take() {
            Some(e) => Err(e),
            None => Ok(true),
        }
    }
    fn requires_rebuild(&self) -> bool {
        self.rebuild
    }
    fn is_closed(&self) -> bool {
        self.closed
    }
}

fn gate(_: &str, n: usize) -> Result<(), String> {
    if n > 2 {
        Err("too many".into())
    } else {
        Ok(())
    }
}

fn pass(s: &str) -> CidrDecision {
    CidrDecision::new(Prefix::parse(s).unwrap(), Decision::PASS)
}

/// PB1 — inbound_policy.go:57, 310-314
#[test]
fn pb1_the_target_applies_through_the_backend() {
    let fake = Arc::new(Fake { rebuild: true, ..Default::default() });
    let mut target = SharedRewriteDestinationBackend::new(fake.clone(), gate);
    assert_eq!(target.name(), "packet_rewrite");
    assert!(target.requires_rebuild());
    target.apply(&[pass("10.0.0.0/8")]).expect("apply");
    assert_eq!(fake.applied.lock().unwrap()[0].0, vec![pass("10.0.0.0/8")]);
    // the gate is the one given
    let three = [pass("10.0.0.0/8"), pass("172.16.0.0/12"), pass("192.168.0.0/16")];
    assert_eq!(target.apply(&three).unwrap_err(), "too many");
    *fake.fail.lock().unwrap() = Some(TcError::kernel("map update failed"));
    assert_eq!(target.apply(&[]).unwrap_err(), "map update failed");
}

/// PB2 — inbound_policy.go:55-59
#[test]
fn pb2_listed_for_the_shared_scope_with_a_current_backend() {
    let open: Arc<dyn SharedFlowBackend> = Arc::new(Fake::default());
    let closed: Arc<dyn SharedFlowBackend> = Arc::new(Fake { closed: true, ..Default::default() });
    assert_eq!(shared_rewrite_policy_backends_with_lpm_gate(Some(open.clone()), true, true, gate).len(), 1);
    assert!(shared_rewrite_policy_backends_with_lpm_gate(Some(open.clone()), false, true, gate).is_empty());
    assert!(shared_rewrite_policy_backends_with_lpm_gate(Some(open), true, false, gate).is_empty());
    assert!(shared_rewrite_policy_backends_with_lpm_gate(Some(closed), true, true, gate).is_empty());
    assert!(shared_rewrite_policy_backends_with_lpm_gate(None, true, true, gate).is_empty());
    let listed = shared_rewrite_policy_backends(Some(Arc::new(Fake::default())), true, true);
    assert_eq!(listed[0].name(), "packet_rewrite");
}

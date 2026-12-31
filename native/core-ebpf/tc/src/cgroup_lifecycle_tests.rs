//! A3 L1–L6 (cgroup_lifecycle.rs). Upstream lines are sing-ebpf 57b271b
//! `internal/core/cgroup_lifecycle.go`.

use super::*;
use core_ebpf_config::cgroup_network::CgroupControlUpdate;
use core_ebpf_config::ruleset::PrefixSetMap;
use std::sync::{Arc, Mutex as StdMutex};

type Log = Arc<StdMutex<Vec<String>>>;

struct Fake {
    log: Log,
    reader: Option<Result<(), String>>,
    detach: Vec<Result<(), String>>,
    objects: Result<(), String>,
    file: Result<(), String>,
    slot: Result<(), String>,
}

fn fake(log: &Log) -> Fake {
    Fake { log: log.clone(), reader: Some(Ok(())), detach: vec![], objects: Ok(()), file: Ok(()), slot: Ok(()) }
}

impl Fake {
    fn push(&self, s: &str) {
        self.log.lock().unwrap().push(s.to_owned());
    }
}

impl CgroupRuntimeClose for Fake {
    fn close_release_reader(&mut self) -> Option<Result<(), String>> {
        self.push("reader");
        self.reader.take()
    }
    fn detach_programs(&mut self) -> Result<(), String> {
        self.push("detach");
        if self.detach.is_empty() {
            Ok(())
        } else {
            self.detach.remove(0)
        }
    }
    fn close_objects(&mut self) -> Result<(), String> {
        self.push("objects");
        self.objects.clone()
    }
    fn close_file(&mut self) -> Result<(), String> {
        self.push("file");
        self.file.clone()
    }
    fn close_slot(&mut self) -> Result<(), String> {
        self.push("slot");
        self.slot.clone()
    }
}

impl CgroupNetworkRuntime for Fake {
    fn host_maps(&mut self) -> (&mut dyn PrefixSetMap, &mut dyn PrefixSetMap) {
        unreachable!("no host address update in these tests")
    }
    fn update_control(&mut self, update: CgroupControlUpdate) -> Result<(), String> {
        self.push(&format!("control gen={}", update.network_generation));
        Ok(())
    }
}

fn log() -> Log {
    Arc::new(StdMutex::new(Vec::new()))
}

fn entries(l: &Log) -> Vec<String> {
    l.lock().unwrap().clone()
}

/// L1: cgroup_lifecycle.go:15-17.
#[test]
fn l1_closed_backend_closes_ok() {
    let mut none: Option<Fake> = None;
    assert_eq!(close_cgroup_runtime(&mut none), Ok(()));
    let l = log();
    let b = CgroupBackend::new(CgroupNetworkState::new(fake(&l), 1), Box::new(|| {}));
    b.close_backend().unwrap();
    let n = entries(&l).len();
    assert_eq!(b.close_backend(), Ok(()));
    assert_eq!(entries(&l).len(), n);
}

/// L2 + L4: cgroup_lifecycle.go:18-33 order.
#[test]
fn l2_l4_close_order_and_runtime_gone() {
    let l = log();
    let mut r = Some(fake(&l));
    assert_eq!(close_cgroup_runtime(&mut r), Ok(()));
    assert!(r.is_none());
    assert_eq!(entries(&l), ["reader", "detach", "objects", "file", "slot"]);
}

/// L3: cgroup_lifecycle.go:23-25; the reader is not closed twice on the retry.
#[test]
fn l3_failed_detach_keeps_the_runtime() {
    let l = log();
    let mut f = fake(&l);
    f.reader = Some(Err("reader busy".into()));
    f.detach = vec![Err("can't detach program: no such file".into()), Ok(())];
    let mut r = Some(f);
    assert_eq!(
        close_cgroup_runtime(&mut r),
        Err("(reader busy | detach eBPF cgroup programs: can't detach program: no such file)".into())
    );
    assert!(r.is_some());
    assert_eq!(close_cgroup_runtime(&mut r), Ok(()));
    assert!(r.is_none());
}

/// L4: cgroup_lifecycle.go:26-32 joins every close error.
#[test]
fn l4_close_errors_joined_in_order() {
    let l = log();
    let mut f = fake(&l);
    f.objects = Err("objects".into());
    f.slot = Err("slot".into());
    let mut r = Some(f);
    assert_eq!(close_cgroup_runtime(&mut r), Err("(objects | slot)".into()));
    assert!(r.is_none());
}

/// L5: cgroup_lifecycle.go:11-14, :48.
#[test]
fn l5_recovery_reset_with_the_close() {
    let l = log();
    let resets = Arc::new(StdMutex::new(0));
    let r2 = resets.clone();
    let mut f = fake(&l);
    f.detach = vec![Err("busy".into())];
    let b = CgroupBackend::new(CgroupNetworkState::new(f, 1), Box::new(move || *r2.lock().unwrap() += 1));
    assert!(b.close_backend().is_err());
    assert_eq!(*resets.lock().unwrap(), 0);
    assert!(!b.is_closed());
    b.close_backend().unwrap();
    assert_eq!(*resets.lock().unwrap(), 1);
}

/// L6: cgroup_lifecycle.go:52-76, and the network calls go to the network state.
#[test]
fn l6_is_closed_requires_rebuild_and_network_calls() {
    let l = log();
    let b = CgroupBackend::new(CgroupNetworkState::new(fake(&l), 7), Box::new(|| {}));
    assert!(!b.is_closed());
    assert!(!b.requires_rebuild());
    b.reset_network_state().unwrap();
    assert_eq!(entries(&l), ["control gen=8"]);
    b.with_state(|s| s.network.rebuild_required = Some("x".into()));
    assert!(b.requires_rebuild());
    b.with_state(|s| s.network.rebuild_required = None);
    CgroupNetworkBackend::close(&b).unwrap();
    assert!(b.is_closed());
    assert!(b.reset_network_state().is_err());
}

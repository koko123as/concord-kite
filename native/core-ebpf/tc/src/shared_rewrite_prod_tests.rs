//! PR1–PR2 of [`super`] (sing-box reF1nd @e04d310 `protocol/ebpf/shared_rewrite.go`,
//! `shared_runtime.go`).

use std::cell::Cell;
use std::sync::{Arc, Mutex};

use core_ebpf_config::policy::CompiledPolicy;
use core_ebpf_config::Prefix;

use super::*;
use crate::shared_backend_prod::SHARED_OBJECT_UNAVAILABLE;
use crate::shared_dataplane_prod::SharedMapCapacity;
use crate::shared_rewrite::{SharedKernelRuntime, SharedPlaneRuntime};

fn config() -> SharedRewriteConfig {
    SharedRewriteConfig {
        listener_port: 7891,
        enable_tcp: true,
        enable_udp: false,
        redirect_ipv4: Some(Prefix::parse("127.64.0.0/10").unwrap()),
        redirect_ipv6: None,
        policy: CompiledPolicy::default(),
        map_capacity: SharedMapCapacity { proxy: 32768, bypass: 1 },
        udp_timeout_ns: 60_000_000_000,
        icmp_echo_reply: false,
    }
}

/// PR1 — shared_rewrite.go:103-116: the prepare's checks and the missing object come before the
/// starting policy, which is not read when the prepare fails
#[test]
fn pr1_prepare_failures_skip_the_starting_policy() {
    let read = Cell::new(false);
    let starting = || {
        read.set(true);
        Ok(Vec::new())
    };
    let e = prepare_prod_shared_backend(&config(), None, starting).err().expect("no object");
    assert_eq!(e.message, SHARED_OBJECT_UNAVAILABLE);
    assert!(!read.get());
    let bad = SharedRewriteConfig { listener_port: 0, ..config() };
    let e = prepare_prod_shared_backend(&bad, None, || panic!("not read")).err().expect("bad config");
    assert_eq!(e.message, "missing shared-network listener port");
}

fn is_plane<T: SharedPlaneRuntime + 'static>(_: &T) {}

/// PR2 — shared_runtime.go:12-28: the production runtime is a plane the listener can publish;
/// no interface wanted, so the factory is not called and no backend is held
#[test]
fn pr2_production_runtime_with_the_inbound_hooks() {
    let called = Arc::new(Mutex::new(0));
    let c = called.clone();
    let prepare: PrepareBackendFn<ProdSharedBackend> = Box::new(move || -> Result<ProdSharedBackend, TcError> {
        *c.lock().unwrap() += 1;
        Err(TcError::invalid("unused"))
    });
    let (tx, rx) = std::sync::mpsc::channel();
    let mut rt = new_prod_shared_runtime(prepare, tx, 0);
    is_plane(&rt);
    SharedKernelRuntime::reconcile(&mut rt, &[], &[]).expect("reconcile");
    assert!(!rt.enabled() && !rt.has_backend() && rt.flow_backend().is_none());
    assert_eq!(*called.lock().unwrap(), 0);
    SharedKernelRuntime::close(&mut rt).expect("close");
    assert!(SharedKernelRuntime::is_closed(&rt));
    drop(rt);
    // the hooks held the only sender: dropping the runtime ends the event stream
    let _queued = rx.try_iter().count();
    assert!(matches!(rx.try_recv(), Err(std::sync::mpsc::TryRecvError::Disconnected)));
}

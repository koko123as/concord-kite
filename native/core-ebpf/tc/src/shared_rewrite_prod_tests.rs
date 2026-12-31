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

/// SP8 / PB1-PB2 success path over the kernel (B6 SE7; the ext slot is shared_rewrite_prod SP8):
/// inbound_policy.go:55-59, :310-314; shared_rewrite.go:98-127. The backend the production prepare
/// made, with its starting policy applied, is the shared rule sets' one `packet_rewrite` target;
/// its apply lands the decisions in the kernel's bypass maps and it asks for no rebuild; the local
/// scope never lists it, and once closed it is not listed (privileged job; skipped without
/// KITE_EBPF_PRIV=1, fails without the object).
#[test]
#[ignore]
fn sp8_prepared_backend_is_the_packet_rewrite_target_over_the_kernel() {
    use core_ebpf_config::policy::{CidrDecision, Decision};

    use crate::shared_backend_ops::SharedFlowBackend;
    use crate::shared_destination_backend::shared_rewrite_policy_backends;
    if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
        eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs root)");
        return;
    }
    let object = crate::shared_backend_prod::built_in_shared_network_object().expect(
        "KITE_EBPF_PRIV=1 but no shared_network.o is built in (CORE_EBPF_TC_OBJ_DIR): this privileged test must run, not skip",
    );
    let pass = |s: &str| CidrDecision { prefix: Prefix::parse(s).unwrap(), action: Decision::PASS, echo_reply: false };
    let cfg = SharedRewriteConfig { map_capacity: SharedMapCapacity { proxy: 32768, bypass: 16384 }, ..config() };
    let backend = prepare_prod_shared_backend(&cfg, Some(object), || Ok(vec![pass("10.0.0.0/8")])).unwrap();
    assert_eq!(backend.0.lock().unwrap().bypass_cidr_count(), (1, 0), "the starting policy is applied");
    let current: Arc<dyn SharedFlowBackend> = backend.0.clone();
    let mut targets = shared_rewrite_policy_backends(Some(current.clone()), true, true);
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].name(), "packet_rewrite");
    targets[0].apply(&[pass("10.0.0.0/8"), pass("fd00::/8")]).unwrap();
    assert_eq!(backend.0.lock().unwrap().bypass_cidr_count(), (1, 1));
    assert!(!targets[0].requires_rebuild());
    assert!(shared_rewrite_policy_backends(Some(current.clone()), false, true).is_empty());
    assert!(shared_rewrite_policy_backends(Some(current.clone()), true, false).is_empty());
    drop(targets);
    SharedRewriteBackendOps::close(&mut *backend.0.lock().unwrap()).unwrap();
    assert!(shared_rewrite_policy_backends(Some(current), true, true).is_empty());
}

//! NL1-NL4 of [`super`] (sing-ebpf @57b271b `internal/core/tc.go`) over a fake loaded object.

use std::sync::{Arc, Mutex};

use super::*;
use crate::assignment_store::tests::FakeMap;
use crate::backend::{LoadedTc, TcBackend, TcObjects};
use crate::delivery_backend_prod::tests::{prepared, Controls};
use crate::delivery_backend_prod::NATIVE_NETKIT_UNAVAILABLE;
use crate::delivery_hooks::{HookLinkInfo, HookResource};
use crate::error::KernelError;
use crate::TcErrorKind;

#[derive(Default)]
struct State {
    log: Vec<String>,
    fail_put: Option<TcError>,
    fail_freeze: Option<TcError>,
    fail_load: Option<TcError>,
}

#[derive(Clone, Default)]
struct Obj(Arc<Mutex<State>>);

impl Obj {
    fn log(&self) -> Vec<String> {
        self.0.lock().unwrap().log.clone()
    }
    fn push(&self, s: String) {
        self.0.lock().unwrap().log.push(s);
    }
}

#[derive(Debug)]
struct Res(i32);

impl HookResource for Res {
    fn close(&mut self) -> Result<(), KernelError> {
        self.0 = -1;
        Ok(())
    }
    fn fd(&self) -> i32 {
        self.0
    }
    fn info(&mut self) -> Result<Option<HookLinkInfo>, KernelError> {
        Ok(None)
    }
}

struct Collection(Obj);

impl PrivateLookupCollection for Collection {
    fn put_gate(&mut self, ifindex: u32, generation: u32) -> Result<(), TcError> {
        self.0.push(format!("put 0=[{ifindex},{generation}]"));
        self.0 .0.lock().unwrap().fail_put.clone().map_or(Ok(()), Err)
    }
    fn freeze_gate(&mut self) -> Result<(), TcError> {
        self.0.push("freeze".into());
        self.0 .0.lock().unwrap().fail_freeze.clone().map_or(Ok(()), Err)
    }
    fn close(&mut self) {
        self.0.push("close collection".into());
    }
    fn into_owned(self: Box<Self>) -> crate::delivery_hooks::Owned {
        Box::new(Res(77))
    }
}

impl TcObjects for Obj {
    fn close(&mut self, _: bool, _: bool) -> Result<(), TcError> {
        Ok(())
    }
    fn load_private_lookup(&self) -> Result<Box<dyn PrivateLookupCollection>, TcError> {
        self.push("load private_lookup".into());
        if let Some(e) = self.0.lock().unwrap().fail_load.clone() {
            return Err(e);
        }
        Ok(Box::new(Collection(self.clone())))
    }
    fn load_native_programs(
        &self,
        storage: bool,
        selections: &[NativeProgramSelection],
    ) -> Result<Vec<crate::delivery_hooks::Owned>, TcError> {
        let names: Vec<String> =
            selections.iter().map(|s| format!("{}={}@{:?}", s.section, s.kernel_name, s.attach)).collect();
        self.push(format!("load storage={storage} {}", names.join(" ")));
        Ok(selections.iter().enumerate().map(|(i, _)| Box::new(Res(50 + i as i32)) as _).collect())
    }
}

fn backend(obj: &Obj, storage: bool) -> TcBackend {
    backend_over(Box::new(obj.clone()), storage)
}

fn backend_over(objects: Box<dyn TcObjects>, storage: bool) -> TcBackend {
    backend_with_host(objects, storage, crate::host_policy::tests::FakeHost::default())
}

fn backend_with_host(
    objects: Box<dyn TcObjects>,
    storage: bool,
    host: crate::host_policy::tests::FakeHost,
) -> TcBackend {
    let loaded = LoadedTc {
        objects,
        control_maps: Box::new(Controls::default()),
        assignment: Box::new(FakeMap::new()),
        udp_lookup: Box::new(FakeMap::new()),
        claim: None,
        returns: None,
        return_fragments: None,
        peer_redirect_available: false,
        shared_redirect: Default::default(),
        tcp_listener_map: true,
        udp_listener_map: true,
        self_map_external: false,
        self_storage_external: storage,
        host_addresses: Box::new(host),
        listener_sockets: None,
    };
    TcBackend::assemble(&prepared(true, true), loaded, || Ok(())).unwrap()
}

/// NL1: tc.go:1379-1384
#[test]
fn nl1_private_lookup_checks_before_loading() {
    let o = Obj::default();
    let b = backend(&o, false);
    let generation = b.network_generation();
    assert_eq!(b.load_private_lookup(0, generation).err().unwrap().message, STALE_PRIVATE_ENTRY);
    assert_eq!(b.load_private_lookup(5, generation.wrapping_add(1)).err().unwrap().message, STALE_PRIVATE_ENTRY);
    assert!(o.log().is_empty(), "nothing loaded for a stale entry");
    b.close().unwrap();
    assert_eq!(b.load_private_lookup(5, generation).err().unwrap().message, TcError::closed().message);
    assert!(o.log().is_empty());
}

/// NL1 (rebuild required): tc.go:1379-1381 `requireUsableLocked` (tc.go:640-642) answers before
/// the stale check (:1382-1384) and before anything is loaded (backendHealth.requireUsable,
/// map.go:430-435); the backend got there through invalidateLocked / health.invalidate
/// (tc.go:675-683, map.go:437-440) after a failed host address rollback (tc.go:1198-1227). NL3
/// `LoadNetkitDeliveryPrograms` refuses the same way (tc.go:1328-1330).
#[test]
fn nl1_private_lookup_refuses_a_rebuild_required_backend() {
    let o = Obj::default();
    let host = crate::host_policy::tests::FakeHost::default();
    let b = backend_with_host(Box::new(o.clone()), false, host.clone());
    let g = b.network_generation();
    let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
    b.update_host_addresses(&[ip("10.0.0.1")]).unwrap();
    {
        let mut h = host.0.lock().unwrap();
        // the IPv6 add fails, then putting 10.0.0.1 back fails too: the rollback failed
        h.fail.push(("update", true, ip_bytes(ip("2001:db8::1")), libc::EPERM));
        h.fail.push(("update", false, vec![10, 0, 0, 1], libc::EIO));
    }
    b.update_host_addresses(&[ip("10.0.0.2"), ip("2001:db8::1")]).unwrap_err();
    assert!(b.requires_rebuild());
    let rebuild = "TC backend requires rebuild after failed host address policy rollback";
    for (ifindex, generation) in [(5, g), (0, g), (5, g.wrapping_add(1))] {
        let e = b.load_private_lookup(ifindex, generation).err().unwrap();
        assert_eq!((e.kind, e.message.as_str()), (TcErrorKind::RebuildRequired, rebuild), "{ifindex}/{generation}");
    }
    let e = b.load_netkit_delivery_programs(false, false).err().unwrap();
    assert_eq!((e.kind, e.message.as_str()), (TcErrorKind::RebuildRequired, rebuild));
    assert!(o.log().is_empty(), "nothing loaded for a rebuild-required backend");
    // closing wins over the rebuild marker (`runtime == nil` first, tc.go:640-642)
    b.close().unwrap();
    assert_eq!(b.load_private_lookup(5, g).err().unwrap().message, TcError::closed().message);
}

fn ip_bytes(a: std::net::IpAddr) -> Vec<u8> {
    match a {
        std::net::IpAddr::V4(v) => v.octets().to_vec(),
        std::net::IpAddr::V6(v) => v.octets().to_vec(),
    }
}

/// NL2: tc.go:1385-1411
#[test]
fn nl2_private_lookup_gate_is_written_then_frozen() {
    let o = Obj::default();
    let b = backend(&o, false);
    let g = b.network_generation();
    let owned = b.load_private_lookup(21, g).unwrap();
    assert_eq!(owned.fd(), 77);
    assert_eq!(o.log(), ["load private_lookup".to_owned(), format!("put 0=[21,{g}]"), "freeze".to_owned()]);
    // a failed put closes the collection without freezing
    let o = Obj::default();
    o.0.lock().unwrap().fail_put = Some(TcError::kernel("argument list too long"));
    let b = backend(&o, false);
    assert_eq!(b.load_private_lookup(21, g).err().unwrap().message, "argument list too long");
    assert_eq!(o.log(), ["load private_lookup".to_owned(), format!("put 0=[21,{g}]"), "close collection".to_owned()]);
    // a failed freeze closes it too
    let o = Obj::default();
    o.0.lock().unwrap().fail_freeze = Some(TcError::kernel("operation not permitted"));
    let b = backend(&o, false);
    assert_eq!(b.load_private_lookup(21, g).err().unwrap().message, "operation not permitted");
    assert_eq!(o.log().last().unwrap(), "close collection");
    // the load's own error is returned as it is
    let o = Obj::default();
    o.0.lock().unwrap().fail_load = Some(TcError::kernel("load eBPF programs: invalid argument"));
    let b = backend(&o, false);
    assert_eq!(b.load_private_lookup(21, g).err().unwrap().message, "load eBPF programs: invalid argument");
    assert_eq!(o.log(), ["load private_lookup"]);
}

/// NL3: tc.go:1325-1349
#[test]
fn nl3_netkit_programs_selection() {
    let o = Obj::default();
    let b = backend(&o, false);
    let p = b.load_netkit_delivery_programs(false, false).unwrap();
    assert_eq!(p.iter().map(|r| r.fd()).collect::<Vec<_>>(), [50, 51]);
    b.load_netkit_delivery_programs(true, true).unwrap();
    assert_eq!(
        o.log(),
        [
            "load storage=false classifier/isolated_netkit_delivery=sb_nk_deliver@NetkitPrimary \
             classifier/isolated_return=sb_nk_return@NetkitPeer",
            "load storage=false classifier/isolated_netkit_delivery=sb_nk_deliver@TcxIngress \
             classifier/netkit_reserved_return=sb_nk_return@NetkitPeer",
        ]
    );
    // self-storage active: the storage object
    let s = Obj::default();
    let b = backend(&s, true);
    b.load_netkit_delivery_programs(false, false).unwrap();
    assert!(s.log()[0].starts_with("load storage=true "));
    // an unusable backend loads nothing
    b.close().unwrap();
    assert_eq!(b.load_netkit_delivery_programs(false, false).err().unwrap().message, TcError::closed().message);
    assert_eq!(s.log().len(), 1);
}

/// NL4: an object that does not load them (this port's aya objects for now)
#[test]
fn nl4_objects_without_native_loads() {
    struct Plain;
    impl TcObjects for Plain {
        fn close(&mut self, _: bool, _: bool) -> Result<(), TcError> {
            Ok(())
        }
    }
    let b = backend_over(Box::new(Plain), false);
    let g = b.network_generation();
    assert_eq!(b.load_private_lookup(21, g).err().unwrap().message, NATIVE_NETKIT_UNAVAILABLE);
    assert_eq!(b.load_netkit_delivery_programs(false, false).err().unwrap().message, NATIVE_NETKIT_UNAVAILABLE);
    // the stale-entry check still comes first
    assert_eq!(b.load_private_lookup(0, g).err().unwrap().message, STALE_PRIVATE_ENTRY);
}

//! SB1-SB16, `shared_backend.rs`.

use core_ebpf_abi::shared_network::{flag, SharedControl};
use core_ebpf_config::Prefix;

use super::*;
use crate::error::KernelError;
use crate::shared_network_policy::SharedPolicyState;

#[derive(Default)]
struct Writer {
    writes: Vec<SharedControl>,
    fail: bool,
}

impl SharedControlWriter for Writer {
    fn write_control(&mut self, control: &SharedControl) -> Result<(), KernelError> {
        if self.fail {
            return Err(KernelError::errno(libc::ENOMEM));
        }
        self.writes.push(*control);
        Ok(())
    }
}

fn config() -> SharedPrepareConfig {
    SharedPrepareConfig {
        redirect_ipv4: Some(Prefix::must("127.64.0.0/10")),
        redirect_ipv6: None,
        listener_port: 7891,
        udp_timeout_ns: 60_000_000_000,
        enable_tcp: true,
        enable_udp: true,
        proxy_capacity: 1024,
        bypass_capacity: 1024,
        ..Default::default()
    }
}

fn state() -> SharedBackendState {
    SharedBackendState::new(prepare_control(&config()).unwrap(), 1024)
}

fn err(c: SharedPrepareConfig) -> String {
    prepare_control(&c).unwrap_err().message
}

/// SB1: shared_network_backend.go:91-98, map.go:419-424
#[test]
fn sb1_map_capacities_are_checked() {
    assert_eq!(
        err(SharedPrepareConfig { proxy_capacity: 0, ..config() }),
        "invalid shared-network proxy map capacity: 0"
    );
    assert_eq!(
        err(SharedPrepareConfig { bypass_capacity: (1 << 20) + 1, ..config() }),
        "invalid shared-network bypass map capacity: 1048577"
    );
    assert!(prepare_control(&SharedPrepareConfig { proxy_capacity: 1 << 20, ..config() }).is_ok());
}

/// SB2: shared_network_backend.go:99-102
#[test]
fn sb2_source_mac_capacity() {
    let msg = "shared-network source MAC policy exceeds eBPF map capacity";
    assert_eq!(err(SharedPrepareConfig { include_source_mac: 1025, ..config() }), msg);
    assert_eq!(err(SharedPrepareConfig { exclude_source_mac: 1025, ..config() }), msg);
    assert!(prepare_control(&SharedPrepareConfig { include_source_mac: 1024, ..config() }).is_ok());
}

/// SB3: shared_network_backend.go:103-105
#[test]
fn sb3_listener_port_required() {
    assert_eq!(err(SharedPrepareConfig { listener_port: 0, ..config() }), "missing shared-network listener port");
}

/// SB4: shared_network_backend.go:106-109 (order: after port)
#[test]
fn sb4_udp_timeout_error_passes_through() {
    assert_eq!(
        err(SharedPrepareConfig { udp_timeout_ns: 1_000_000_000, ..config() }),
        "invalid shared packet-rewrite UDP timeout: 1s"
    );
    assert_eq!(
        err(SharedPrepareConfig { udp_timeout_ns: 1_000_000_000, listener_port: 0, ..config() }),
        "missing shared-network listener port"
    );
}

/// SB5: shared_network_backend.go:110-121
#[test]
fn sb5_redirect_prefixes_masked_then_validated() {
    let c = prepare_control(&SharedPrepareConfig { redirect_ipv4: Some(Prefix::must("127.65.1.2/10")), ..config() })
        .unwrap();
    assert_eq!(c.token_ipv4_prefix, [127, 64, 0, 0]);
    assert!(err(SharedPrepareConfig { redirect_ipv4: Some(Prefix::must("10.0.0.0/8")), ..config() })
        .starts_with("IPv4 eBPF redirect address must use a /8-/10 prefix in "));
    assert!(err(SharedPrepareConfig { redirect_ipv6: Some(Prefix::must("2001:db8::/48")), ..config() })
        .starts_with("invalid IPv6 eBPF redirect address: "));
}

/// SB6: shared_network_backend.go:122-124
#[test]
fn sb6_some_redirect_prefix_required() {
    assert_eq!(err(SharedPrepareConfig { redirect_ipv4: None, ..config() }), "missing shared-network redirect address");
}

/// SB7: shared_network_backend.go:187-209
#[test]
fn sb7_first_control() {
    let c = prepare_control(&SharedPrepareConfig {
        enable_udp: false,
        shared_default_bypass: true,
        include_source: 1,
        exclude_source_mac: 2,
        force_ipv4: 1,
        ..config()
    })
    .unwrap();
    assert_eq!(c.enabled, 0);
    assert_eq!(c.listener_port, 7891);
    assert_eq!(c.udp_timeout_seconds, 60);
    assert_eq!(
        c.flags,
        flag::IPV4
            | flag::TCP
            | flag::DEFAULT_BYPASS
            | flag::INCLUDE_SOURCE
            | flag::EXCLUDE_SOURCE_MAC
            | flag::FORCE_INTERCEPT_IPV4
    );
    assert_eq!((c.token_ipv4_prefix, c.token_ipv4_prefix_bits), ([127, 64, 0, 0], 10));
    assert_eq!((c.token_ipv6_prefix, c.token_ipv6_prefix_bits), ([0; 16], 0));
    let c =
        prepare_control(&SharedPrepareConfig { redirect_ipv6: Some(Prefix::must("fd00:1::/64")), ..config() }).unwrap();
    assert_eq!(c.flags & (flag::IPV4 | flag::IPV6), flag::IPV4 | flag::IPV6);
    assert_eq!(c.token_ipv6_prefix_bits, 64);
    assert_eq!(c.flags & (flag::HOST_IPV4 | flag::BYPASS_IPV4 | flag::BYPASS_FLOW_CACHE), 0);
}

/// SB8: shared_network_backend.go:371-387
#[test]
fn sb8_enable_restores_on_failed_write() {
    let mut s = state();
    let mut w = Writer { fail: true, ..Default::default() };
    assert!(s.enable(&mut w).is_err());
    assert_eq!(s.control().enabled, 0);
    let mut w = Writer::default();
    s.enable(&mut w).unwrap();
    assert_eq!(s.control().enabled, 1);
    assert_eq!(w.writes.last().unwrap().enabled, 1);
    let _ = s.invalidate(&mut w, "x", TcError::kernel("y"));
    let before = w.writes.len();
    assert_eq!(s.enable(&mut w).unwrap_err().kind, TcErrorKind::RebuildRequired);
    assert_eq!(w.writes.len(), before);
}

/// SB9: shared_network_backend.go:407-423
#[test]
fn sb9_disable() {
    let mut s = state();
    let mut w = Writer::default();
    s.enable(&mut w).unwrap();
    let mut f = Writer { fail: true, ..Default::default() };
    assert!(s.disable(&mut f).is_err());
    assert_eq!(s.control().enabled, 1);
    let _ = s.invalidate(&mut f, "x", TcError::kernel("y"));
    // rebuild required: disable still writes
    s.disable(&mut w).unwrap();
    assert_eq!(w.writes.last().unwrap().enabled, 0);
    s.close(&mut w);
    let before = w.writes.len();
    s.disable(&mut w).unwrap();
    assert_eq!(w.writes.len(), before);
}

/// SB10: shared_network_backend.go:393-405, map.go:436-439
#[test]
fn sb10_invalidate() {
    let mut s = state();
    let mut w = Writer::default();
    s.enable(&mut w).unwrap();
    let e = s.invalidate(&mut w, "bypass policy", TcError::kernel("cause"));
    assert_eq!(e.kind, TcErrorKind::RebuildRequired);
    assert_eq!(e.message, "(cause | shared-network backend requires rebuild after failed bypass policy rollback)");
    assert_eq!(w.writes.last().unwrap().enabled, 0);
    let mut s = state();
    let mut f = Writer { fail: true, ..Default::default() };
    let e = s.invalidate(&mut f, "op", TcError::kernel("cause"));
    assert_eq!(
        e.message,
        "(cause | disable unusable shared-network backend: cannot allocate memory | shared-network backend requires rebuild after failed op rollback)"
    );
    assert_eq!(s.control().enabled, 0);
}

/// SB11: shared_network_backend.go:389-391, map.go:430-435
#[test]
fn sb11_require_usable_closed_first() {
    let mut s = state();
    let mut w = Writer::default();
    assert!(s.require_usable().is_ok());
    let _ = s.invalidate(&mut w, "op", TcError::kernel("c"));
    assert_eq!(s.require_usable().unwrap_err().kind, TcErrorKind::RebuildRequired);
    s.close(&mut w);
    assert_eq!(s.require_usable().unwrap_err().kind, TcErrorKind::Closed);
}

/// SB12: shared_network_backend.go:505-551
#[test]
fn sb12_close() {
    let mut s = state();
    let mut w = Writer::default();
    s.enable(&mut w).unwrap();
    let mut f = Writer { fail: true, ..Default::default() };
    assert!(s.close(&mut f));
    assert!(s.is_closed());
    assert!(!s.close(&mut w));
    let mut s = state();
    s.enable(&mut w).unwrap();
    let before = w.writes.len();
    assert!(s.close(&mut w));
    assert_eq!(w.writes.len(), before + 1);
    assert_eq!(w.writes.last().unwrap().enabled, 0);
    assert!(!s.close(&mut w));
    assert_eq!(w.writes.len(), before + 1);
}

/// SB13: shared_network_backend.go:425-471
#[test]
fn sb13_program_visibility() {
    let mut s = state();
    let mut w = Writer::default();
    assert_eq!(s.program_fd(7), 7);
    assert!(s.program_usable());
    let _ = s.invalidate(&mut w, "op", TcError::kernel("c"));
    assert_eq!(s.program_fd(7), 7);
    assert!(!s.program_usable());
    s.close(&mut w);
    assert_eq!(s.program_fd(7), -1);
    assert!(!s.program_usable());
}

/// SB14: shared_network_policy_runtime.go:255-277, shared_network_backend.go:228-235
#[test]
fn sb14_policy_flags_stay_after_failed_write() {
    let mut s = state();
    let policy = SharedPolicyState { bypass_ipv4_count: 1, ..Default::default() };
    let mut f = Writer { fail: true, ..Default::default() };
    let e = s.initialize_policy(&mut f, &policy).unwrap_err();
    assert_eq!(e.message, "initialize shared-network control: cannot allocate memory");
    assert_ne!(s.control().flags & flag::BYPASS_IPV4, 0);
    assert_ne!(s.control().flags & flag::BYPASS_FLOW_CACHE, 0);
    let mut w = Writer::default();
    s.update_policy_flags(&mut w, &SharedPolicyState::default()).unwrap();
    // removal keeps the cache flag (shared_network_policy_runtime.go:256-258)
    assert_eq!(s.control().flags & flag::BYPASS_IPV4, 0);
    assert_ne!(s.control().flags & flag::BYPASS_FLOW_CACHE, 0);
}

/// SB15: shared_network_backend.go:480-494
#[test]
fn sb15_known_flow_usage() {
    let s = state();
    assert_eq!(s.known_flow_usage(3), MapUsage { entries: 3, capacity: 1024 });
}

/// SB16: shared_network_backend.go:553-572
#[test]
fn sb16_requires_rebuild_and_is_closed() {
    let mut s = state();
    let mut w = Writer::default();
    assert!(!s.requires_rebuild() && !s.is_closed());
    let _ = s.invalidate(&mut w, "op", TcError::kernel("c"));
    assert!(s.requires_rebuild());
    s.close(&mut w);
    assert!(s.is_closed() && s.requires_rebuild());
}

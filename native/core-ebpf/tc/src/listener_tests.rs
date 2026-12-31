//! L1-L9 of [`super`].

use super::*;
use std::collections::BTreeMap;

#[derive(Default)]
struct Map {
    slots: BTreeMap<u32, u32>,
    update_err: Option<i32>,
    delete_err: Option<i32>,
    deleted: Vec<u32>,
}

impl ListenerMap for Map {
    fn update(&mut self, key: u32, fd: u32) -> Result<(), KernelError> {
        if let Some(e) = self.update_err {
            return Err(KernelError::errno(e));
        }
        self.slots.insert(key, fd);
        Ok(())
    }
    fn delete(&mut self, key: u32) -> Result<(), KernelError> {
        self.deleted.push(key);
        if let Some(e) = self.delete_err {
            return Err(KernelError::errno(e));
        }
        self.slots.remove(&key);
        Ok(())
    }
}

fn all() -> ListenerInputs {
    ListenerInputs {
        enable_tcp: true,
        enable_udp: true,
        enable_ipv4: true,
        enable_ipv6: true,
        legacy_tcp: false,
        sockmap: true,
    }
}

fn no_reload() -> DirectReload {
    panic!("no reload expected")
}

fn tcp(
    s: &mut TcListenerState,
    m: &mut Map,
    ipv6: bool,
    fd: i32,
    protocol: i32,
    sel: &mut BackendSelections,
) -> Result<(), TcError> {
    s.register_tcp(ipv6, fd, Ok(()), m, |_| Some(protocol), true, no_reload, sel)
}

/// L1: tc.go:418, 440-449, 783
#[test]
fn l1_initial_state() {
    let s = TcListenerState::new(all());
    assert!(s.tcp_map && s.udp_map && s.udp_enabled_path);
    assert_eq!((s.tcp_enabled, s.udp_enabled), ([true, true], [true, true]));
    assert_eq!((s.tcp_modes, s.udp_modes), ([ListenerMode::Unregistered; 2], [ListenerMode::Unregistered; 2]));
    let s = TcListenerState::new(ListenerInputs { legacy_tcp: true, enable_ipv6: false, ..all() });
    assert!(!s.tcp_map && s.udp_map);
    assert_eq!((s.tcp_enabled, s.udp_enabled), ([true, false], [true, false]));
    let s = TcListenerState::new(ListenerInputs { sockmap: false, enable_udp: false, ..all() });
    assert!(!s.tcp_map && !s.udp_map && !s.udp_enabled_path);
    assert_eq!(s.udp_enabled, [false, false]);
}

/// L2: tc.go:795-811, 834
#[test]
fn l2_tcp_register() {
    let mut sel = BackendSelections::new();
    let mut m = Map::default();
    let mut off = TcListenerState::new(ListenerInputs { legacy_tcp: true, ..all() });
    tcp(&mut off, &mut m, false, -1, libc::IPPROTO_TCP, &mut sel).unwrap();
    let mut s = TcListenerState::new(all());
    assert_eq!(tcp(&mut s, &mut m, false, -1, 6, &mut sel).unwrap_err().message, "invalid TC eBPF listener socket");
    let closed = s.register_tcp(
        false,
        5,
        Err(TcError::kernel("TC eBPF backend is closed")),
        &mut m,
        |_| None,
        true,
        no_reload,
        &mut sel,
    );
    assert_eq!(closed.unwrap_err().message, "TC eBPF backend is closed");
    tcp(&mut s, &mut m, false, 7, libc::IPPROTO_TCP, &mut sel).unwrap();
    tcp(&mut s, &mut m, true, 8, libc::IPPROTO_TCP, &mut sel).unwrap();
    assert_eq!(m.slots, BTreeMap::from([(TC_LISTENER_TCP4, 7), (TC_LISTENER_TCP6, 8)]));
    assert_eq!(s.tcp_modes, [ListenerMode::InSockmap; 2]);
    assert!(sel.is_empty());
}

/// L3: tc.go:812-821
#[test]
fn l3_mptcp_listener_is_found_by_port() {
    for (delete_err, ok) in
        [(None, true), (Some(libc::ENOENT), true), (Some(libc::EINVAL), true), (Some(libc::EPERM), false)]
    {
        let mut sel = BackendSelections::new();
        let mut m = Map { delete_err, ..Default::default() };
        let mut s = TcListenerState::new(all());
        let r = tcp(&mut s, &mut m, true, 9, libc::IPPROTO_MPTCP, &mut sel);
        assert_eq!(m.deleted, [TC_LISTENER_TCP6]);
        if ok {
            r.unwrap();
            assert_eq!(s.tcp_modes, [ListenerMode::Unregistered, ListenerMode::ByPort]);
            let t = &sel["tcp_listener"];
            assert_eq!(t.fallback_reason, "mptcp_listener");
            assert!(m.slots.is_empty());
        } else {
            assert_eq!(r.unwrap_err().message, "unregister previous TC eBPF TCP listener: operation not permitted");
            assert_eq!(s.tcp_modes, [ListenerMode::Unregistered; 2]);
        }
    }
}

/// L4: tc.go:822-833, 954-980
#[test]
fn l4_tcp_update_failure_and_direct_reload() {
    let mut sel = BackendSelections::new();
    let mut s = TcListenerState::new(all());
    let mut m = Map { update_err: Some(libc::EBUSY), ..Default::default() };
    let r = tcp(&mut s, &mut m, false, 7, 6, &mut sel);
    assert_eq!(r.unwrap_err().message, "register TC eBPF TCP listener: device or resource busy");
    // EOPNOTSUPP while exposed / enabled: no reload
    let mut m = Map { update_err: Some(libc::EOPNOTSUPP), ..Default::default() };
    let r = s.register_tcp(false, 7, Ok(()), &mut m, |_| Some(6), false, no_reload, &mut sel);
    assert_eq!(r.unwrap_err().message, "register TC eBPF TCP listener: operation not supported");
    assert!(s.tcp_map);
    // reloaded: TCP map off, rejection recorded, nil
    let r = s.register_tcp(false, 7, Ok(()), &mut m, |_| Some(6), true, || Ok(None), &mut sel);
    r.unwrap();
    assert!(!s.tcp_map);
    assert_eq!(sel["tcp_listener"].fallback_reason, "tcp_sockmap_registration_failed");
    assert_eq!(s.tcp_lookup_mode(), "direct");
    // reload failed: both errors, map kept
    let mut sel = BackendSelections::new();
    let mut s = TcListenerState::new(all());
    let r = s.register_tcp(false, 7, Ok(()), &mut m, |_| Some(6), true, || Err(TcError::kernel("load")), &mut sel);
    assert_eq!(r.unwrap_err().message, "(register TC eBPF TCP listener: operation not supported | load)");
    assert!(s.tcp_map && sel.is_empty());
    // reloaded with a close error of the replaced programs: map off, both errors
    let r =
        s.register_tcp(false, 7, Ok(()), &mut m, |_| Some(6), true, || Ok(Some(TcError::kernel("close"))), &mut sel);
    assert_eq!(r.unwrap_err().message, "(register TC eBPF TCP listener: operation not supported | close)");
    assert!(!s.tcp_map && sel.is_empty());
}

/// L5: tc.go:843-880
#[test]
fn l5_udp_register() {
    let mut sel = BackendSelections::new();
    let mut m = Map::default();
    let mut off = TcListenerState::new(ListenerInputs { sockmap: false, ..all() });
    off.register_udp(false, -1, Ok(()), Some(&mut m), &mut sel).unwrap();
    let mut s = TcListenerState::new(all());
    assert_eq!(
        s.register_udp(false, -1, Ok(()), Some(&mut m), &mut sel).unwrap_err().message,
        "invalid TC eBPF UDP listener socket"
    );
    assert_eq!(
        s.register_udp(false, 3, Err(TcError::kernel("closed")), Some(&mut m), &mut sel).unwrap_err().message,
        "closed"
    );
    s.register_udp(true, 3, Ok(()), Some(&mut m), &mut sel).unwrap();
    assert_eq!(m.slots, BTreeMap::from([(TC_LISTENER_UDP6, 3)]));
    assert_eq!(s.udp_modes, [ListenerMode::Unregistered, ListenerMode::InSockmap]);
    // update failure: slot cleared, by port, rejected with the error, nil
    let mut bad = Map { update_err: Some(libc::EOPNOTSUPP), ..Default::default() };
    s.register_udp(false, 4, Ok(()), Some(&mut bad), &mut sel).unwrap();
    assert_eq!(bad.deleted, [TC_LISTENER_UDP4]);
    assert_eq!(s.udp_modes, [ListenerMode::ByPort, ListenerMode::InSockmap]);
    let u = &sel["udp_listener"];
    let a = u.fallback_attempts.last().unwrap();
    assert_eq!(
        (a.candidate.as_str(), a.stage.as_str(), a.reason.as_str(), a.detail.as_str()),
        ("sockmap", "registration", "udp_sockmap_registration_failed", "operation not supported")
    );
    assert!(s.udp_map);
    // no listener map: UDP map off
    let mut s = TcListenerState::new(all());
    s.register_udp(false, 4, Ok(()), None, &mut sel).unwrap();
    assert!(!s.udp_map);
    assert_eq!(s.udp_modes[0], ListenerMode::ByPort);
    assert_eq!(sel["udp_listener"].fallback_reason, "udp_listener_map_unavailable");
}

/// L6: tc.go:891-926
#[test]
fn l6_udp_lookup_mode() {
    use ListenerMode::*;
    let mut s = TcListenerState::new(all());
    assert_eq!(s.udp_lookup_mode(false), "");
    for (modes, want) in [
        ([InSockmap, InSockmap], "sockmap"),
        ([InSockmap, ByPort], "mixed"),
        ([ByPort, ByPort], "direct"),
        ([InSockmap, Unregistered], "direct"),
    ] {
        s.udp_modes = modes;
        assert_eq!(s.udp_lookup_mode(true), want, "{modes:?}");
    }
    // a disabled family does not count
    s.udp_enabled = [true, false];
    s.udp_modes = [InSockmap, ByPort];
    assert_eq!(s.udp_lookup_mode(true), "sockmap");
    s.udp_map = false;
    assert_eq!(s.udp_lookup_mode(true), "direct");
}

/// L7: tc.go:988-1011
#[test]
fn l7_tcp_lookup_mode() {
    use ListenerMode::*;
    let mut s = TcListenerState::new(all());
    for (modes, want) in [
        ([Unregistered, Unregistered], "sockmap"),
        ([InSockmap, ByPort], "mixed"),
        ([Unregistered, ByPort], "direct"),
        ([InSockmap, Unregistered], "sockmap"),
    ] {
        s.tcp_modes = modes;
        assert_eq!(s.tcp_lookup_mode(), want, "{modes:?}");
    }
    s.tcp_map = false;
    assert_eq!(s.tcp_lookup_mode(), "direct");
}

/// L8: tc.go:928-940
#[test]
fn l8_udp_sk_lookup_ready() {
    use ListenerMode::*;
    let mut s = TcListenerState::new(all());
    s.udp_modes = [InSockmap, InSockmap];
    assert!(s.udp_sk_lookup_ready(true, true));
    assert!(!s.udp_sk_lookup_ready(false, true));
    assert!(!s.udp_sk_lookup_ready(true, false));
    s.udp_modes = [InSockmap, ByPort];
    assert!(!s.udp_sk_lookup_ready(true, true));
    s.udp_enabled = [true, false];
    assert!(s.udp_sk_lookup_ready(true, true));
    s.udp_enabled = [false, false];
    assert!(!s.udp_sk_lookup_ready(true, true));
}

/// L9: tc.go:1351-1366
#[test]
fn l9_private_lookup_ready() {
    use ListenerMode::*;
    let mut s = TcListenerState::new(all());
    s.tcp_modes = [InSockmap, InSockmap];
    s.udp_modes = [InSockmap, InSockmap];
    assert!(s.private_lookup_ready(true, true));
    assert!(!s.private_lookup_ready(true, false));
    assert!(!s.private_lookup_ready(false, true));
    s.udp_modes = [InSockmap, ByPort];
    assert!(!s.private_lookup_ready(true, true));
    s.udp_enabled = [true, false];
    assert!(s.private_lookup_ready(true, true));
    s.tcp_map = false;
    assert!(!s.private_lookup_ready(true, true));
    s.tcp_enabled = [false, false];
    assert!(s.private_lookup_ready(true, true));
}

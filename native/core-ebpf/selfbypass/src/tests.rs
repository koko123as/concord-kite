use super::*;
use std::sync::Mutex as M;

#[derive(Default)]
struct FakeMap(Arc<M<HashSet<u64>>>);
impl CookieMap for FakeMap {
    fn insert(&self, c: u64) -> io::Result<()> {
        self.0.lock().unwrap().insert(c);
        Ok(())
    }
    fn delete(&self, c: u64) -> io::Result<()> {
        if self.0.lock().unwrap().remove(&c) {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(2))
        }
    }
}
struct FdCookie;
impl SocketCookies for FdCookie {
    fn cookie(&self, s: RawSock) -> io::Result<u64> {
        Ok(s as u64 + 1000)
    }
}
fn sb() -> (Arc<SelfBypass>, Arc<M<HashSet<u64>>>) {
    let set = Arc::new(M::new(HashSet::new()));
    (Arc::new(SelfBypass::new(Box::new(FakeMap(set.clone())), Box::new(FdCookie))), set)
}

#[test]
fn unconfigured_is_userspace() {
    let (b, set) = sb();
    assert!(b.needs_userspace_registration() && b.needs_userspace_unregister());
    let r = b.register_socket(5).unwrap();
    assert_eq!(r.cookie, 1005);
    assert!(set.lock().unwrap().contains(&1005));
}

#[test]
fn kernel_lifecycle_skips_userspace() {
    let (b, set) = sb();
    b.set_lifecycle(LIFECYCLE_CONFIGURED);
    assert!(!b.register_socket(5).unwrap().active());
    assert!(set.lock().unwrap().is_empty());
}

#[test]
fn unregister_is_idempotent() {
    let (b, _) = sb();
    b.register_socket(1).unwrap();
    b.unregister_cookie(1001).unwrap();
    b.unregister_cookie(1001).unwrap();
    b.unregister_cookie(0).unwrap();
}

#[test]
fn dial_attempt_keeps_winner_releases_losers() {
    let (b, set) = sb();
    let a = DialAttempt::new(b.clone());
    a.register(1).unwrap();
    a.register(2).unwrap();
    assert!(a.commit(Some(2)));
    a.cleanup();
    let s = set.lock().unwrap();
    assert!(s.contains(&1002) && !s.contains(&1001));
}

#[test]
fn dial_attempt_failure_releases_all_and_rejects_late() {
    let (b, set) = sb();
    let a = DialAttempt::new(b.clone());
    a.register(1).unwrap();
    a.cleanup();
    assert!(set.lock().unwrap().is_empty());
    assert!(a.register(3).is_err());
    assert!(set.lock().unwrap().is_empty());
}

#[test]
fn unidentified_winner_skips_cleanup() {
    let (b, _) = sb();
    let a = DialAttempt::new(b);
    assert!(!a.commit(None));
}

#[test]
fn hook_roundtrip() {
    let (b, set) = sb();
    let h = SelfBypassHook::new(b.clone());
    let t = h.created(7, SocketRole::Outbound).unwrap();
    assert_eq!(t, SocketToken(1007));
    h.released(t);
    assert!(set.lock().unwrap().is_empty());
    b.set_lifecycle(LIFECYCLE_CONFIGURED | LIFECYCLE_REGISTRATION);
    let t = h.created(8, SocketRole::Outbound).unwrap();
    assert_eq!(t, SocketToken(0));
    assert!(set.lock().unwrap().contains(&1008));
}

#[test]
fn self_bypass_modes() {
    use SelfBypassMode::*;
    for (m, name, cleanup, cg) in [
        (Userspace, "userspace_socket_cookie", "userspace_unregister", false),
        (CgroupSocket, "cgroup_socket_cookie", "socket_release", true),
        (CgroupSocketAddr, "cgroup_socket_addr", "userspace_unregister", true),
        (CgroupSocketAddrRelease, "cgroup_socket_addr_release", "socket_release", true),
        (UserspaceRelease, "userspace_socket_cookie_release", "userspace_unregister", false),
        (DirectTgid, "direct_tgid", "none", true),
    ] {
        assert_eq!(m.as_str(), name);
        assert_eq!(m.cleanup_mode(), cleanup);
        assert_eq!(m.cgroup_attached(), cg);
    }
}

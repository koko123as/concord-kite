//! A3 PO1–PO8 (cgroup_prepare_open.rs). Upstream lines are sing-ebpf 57b271b
//! `internal/core/cgroup_backend.go`.

use super::*;
use std::cell::RefCell;
use std::rc::Rc;

type Log = Rc<RefCell<Vec<String>>>;

struct Dropped(&'static str, Log);
impl Drop for Dropped {
    fn drop(&mut self) {
        self.1.borrow_mut().push(format!("close {}", self.0));
    }
}

struct K {
    log: Log,
    memlock: bool,
    mount: Result<(), TcError>,
    open: Result<(), KernelError>,
    slot: usize,
    exclusive: Result<bool, TcError>,
    foreign: bool,
    detach: Result<(), KernelError>,
    release: Result<bool, KernelError>,
    maps: Result<(), TcError>,
    populate: Result<(), TcError>,
    scope: Option<i32>,
}

fn k() -> K {
    K {
        log: Rc::new(RefCell::new(Vec::new())),
        memlock: false,
        mount: Ok(()),
        open: Ok(()),
        slot: 2,
        exclusive: Ok(false),
        foreign: false,
        detach: Ok(()),
        release: Ok(true),
        maps: Ok(()),
        populate: Ok(()),
        scope: None,
    }
}

impl K {
    fn push(&self, s: impl Into<String>) {
        self.log.borrow_mut().push(s.into());
    }
}

impl CgroupPrepareKernel for K {
    type File = Dropped;
    type Slot = Dropped;
    type Maps = Dropped;
    fn raise_memlock(&mut self) -> Option<std::io::Error> {
        self.push("memlock");
        self.memlock.then(|| std::io::Error::from_raw_os_error(libc::EPERM))
    }
    fn validate_cgroup2_mount(&mut self, path: &str) -> Result<(), TcError> {
        self.push(format!("mount {path}"));
        self.mount.clone()
    }
    fn open(&mut self, _path: &str) -> Result<Dropped, KernelError> {
        self.push("open");
        self.open.clone().map(|()| Dropped("file", self.log.clone()))
    }
    fn stat(&mut self, _f: &Dropped) -> Result<(u64, u64), KernelError> {
        Ok((0x1d, 0x5678))
    }
    fn acquire_slot(&mut self, name: &dyn Fn(usize) -> String) -> Result<Dropped, SlotError> {
        self.push(format!("slot {}", name(0)));
        Ok(Dropped("slot", self.log.clone()))
    }
    fn slot_index(&self, _s: &Dropped) -> usize {
        self.slot
    }
    fn lock(&mut self, _f: &Dropped) -> Result<bool, TcError> {
        self.push("lock");
        self.exclusive.clone()
    }
    fn share_lock(&mut self, _f: &Dropped) -> Result<(), TcError> {
        self.push("share");
        Ok(())
    }
    fn shared_across_netns(&mut self, _f: &Dropped) -> bool {
        self.foreign
    }
    fn detach_stale(&mut self, _f: &Dropped, slot: i32) -> Result<(), KernelError> {
        self.scope = Some(slot);
        self.push(format!("detach {slot}"));
        self.detach.clone()
    }
    fn sk_storage_supported(&mut self) -> bool {
        self.push("probe sk");
        true
    }
    fn coarse_time_supported(&mut self) -> bool {
        self.push("probe coarse");
        true
    }
    fn probe_socket_release(&mut self, _f: &Dropped) -> Result<bool, KernelError> {
        self.push("probe release");
        self.release.clone()
    }
    fn probe_getpeername(&mut self, ipv6: bool) -> bool {
        !ipv6
    }
    fn prepare_maps(
        &mut self,
        state: &mut CgroupLoadState,
        memlock: Option<&std::io::Error>,
    ) -> Result<Dropped, TcError> {
        self.push(format!("maps sk={} memlock={}", state.sk_storage, memlock.is_some()));
        self.maps.clone().map(|()| Dropped("maps", self.log.clone()))
    }
    fn populate_policy(&mut self, _m: &Dropped) -> Result<(), TcError> {
        self.push("populate");
        self.populate.clone()
    }
}

fn checked() -> CgroupPrepared {
    CgroupPrepared {
        path: "/sys/fs/cgroup".into(),
        netns_cookie: 9,
        bypass_marks: vec![],
        redirect_ipv4: Some("198.18.0.0/15".parse().unwrap()),
        redirect_ipv6: Some("fd00::/64".parse().unwrap()),
        udp_timeout_seconds: 60,
    }
}

fn config() -> CgroupOpenConfig {
    CgroupOpenConfig { enable_tcp: true, enable_udp: true, enable_ipv6: true, ..Default::default() }
}

fn log(k: &K) -> Vec<String> {
    k.log.borrow().clone()
}

/// PO1: cgroup_backend.go:216-222.
#[test]
fn po1_mount_failure_joins_memlock() {
    let mut kk = K { memlock: true, mount: Err(TcError::invalid("not cgroup2")), ..k() };
    let e = prepare_cgroup_open(&mut kk, &checked(), &config()).map(|_| ()).unwrap_err();
    assert_eq!(e.parts().len(), 2, "{e}");
    assert!(e.parts()[1].message.starts_with("remove memlock limit: "));
    let mut kk = K { mount: Err(TcError::invalid("not cgroup2")), ..k() };
    let e = prepare_cgroup_open(&mut kk, &checked(), &config()).map(|_| ()).unwrap_err();
    assert_eq!(e.message, "not cgroup2");
    assert_eq!(log(&kk), vec!["memlock", "mount /sys/fs/cgroup"]);
}

/// PO2: cgroup_backend.go:223-226.
#[test]
fn po2_open_failure() {
    let mut kk = K { open: Err(KernelError::errno(libc::ENOENT)), ..k() };
    let e = prepare_cgroup_open(&mut kk, &checked(), &config()).map(|_| ()).unwrap_err();
    assert!(e.message.contains("open cgroup"), "{e}");
    assert!(e.is_errno(libc::ENOENT));
}

/// PO3: cgroup_backend.go:227-240.
#[test]
fn po3_slot_then_lock_and_close_on_lock_failure() {
    let mut kk = K { exclusive: Err(TcError::kernel("lock cgroup: busy")), ..k() };
    let e = prepare_cgroup_open(&mut kk, &checked(), &config()).map(|_| ()).unwrap_err();
    assert_eq!(e.message, "lock cgroup: busy");
    let l = log(&kk);
    assert_eq!(
        l[3],
        "slot ".to_owned() + &core_ebpf_runtime_core::ownership::instance_slot_name("@sing-ebpf-cgroup-1d-5678", 0)
    );
    assert_eq!(&l[4..], ["lock", "close slot", "close file"]);
}

/// PO4: cgroup_backend.go:241-256.
#[test]
fn po4_reclaim_scope_and_share() {
    assert_eq!(reclaim_scope(true, || true, 3), RECLAIM_ALL_SLOTS);
    assert_eq!(reclaim_scope(false, || true, 3), RECLAIM_NO_SLOT);
    assert_eq!(reclaim_scope(false, || false, 3), 3);
    let mut kk = K { exclusive: Ok(true), ..k() };
    prepare_cgroup_open(&mut kk, &checked(), &config()).map(|_| ()).unwrap();
    assert_eq!(kk.scope, Some(RECLAIM_ALL_SLOTS));
    let l = log(&kk);
    let d = l.iter().position(|s| s.starts_with("detach")).unwrap();
    assert_eq!(l[d + 1], "share");
    let mut kk = K { foreign: true, ..k() };
    prepare_cgroup_open(&mut kk, &checked(), &config()).map(|_| ()).unwrap();
    assert_eq!(kk.scope, Some(RECLAIM_NO_SLOT));
    assert!(!log(&kk).contains(&"share".to_owned()));
    let mut kk = K { detach: Err(KernelError::errno(libc::ESTALE)), ..k() };
    let e = prepare_cgroup_open(&mut kk, &checked(), &config()).map(|_| ()).unwrap_err();
    assert!(e.message.contains("detach stale cgroup programs"), "{e}");
    assert!(log(&kk).ends_with(&["close slot".to_owned(), "close file".to_owned()]));
}

/// PO5: cgroup_backend.go:257-267, :289-290.
#[test]
fn po5_probes_follow_udp() {
    let mut kk = k();
    let o = prepare_cgroup_open(&mut kk, &checked(), &config()).ok().unwrap();
    assert_eq!(o.probes, CgroupProbes { sk_storage: true, coarse_time: true, socket_release: true });
    assert_eq!((o.state.getpeername4_supported, o.state.getpeername6_supported), (true, false));
    drop(o);
    let mut kk = k();
    let o = prepare_cgroup_open(&mut kk, &checked(), &CgroupOpenConfig { enable_udp: false, ..config() }).ok().unwrap();
    assert_eq!(o.probes, CgroupProbes { sk_storage: true, coarse_time: false, socket_release: false });
    assert!(!log(&kk).iter().any(|s| s == "probe coarse" || s == "probe release"));
    drop(o);
    let mut kk = K { release: Err(KernelError::errno(libc::EBADF)), ..k() };
    let e = prepare_cgroup_open(&mut kk, &checked(), &config()).map(|_| ()).unwrap_err();
    assert!(e.message.contains("probe socket release attachment"), "{e}");
}

/// PO6: cgroup_backend.go:268-291, :314-341.
#[test]
fn po6_runtime_state() {
    let c = CgroupOpenConfig {
        uid_entries: 0,
        uid_default_bypass: true,
        local_bypass_ipv4: 1,
        local_bypass_ports: 2,
        local_force_ipv6: 1,
        self_bypass_tgid: 77,
        ..config()
    };
    let s = cgroup_runtime_state(
        &checked(),
        &c,
        CgroupProbes { sk_storage: true, coarse_time: false, socket_release: true },
        (true, true),
        5,
    );
    assert!(
        s.uid_policy && s.uid_default_bypass && s.bypass_ipv4_policy && !s.bypass_ipv6_policy && s.bypass_port_policy
    );
    assert!(!s.force_ipv4 && s.force_ipv6);
    assert!(s.direct_tgid);
    assert_eq!(s.self_bypass_tgid, 77);
    assert_eq!(s.instance_slot, 5);
    assert_eq!(s.redirect_ipv4, Some((Ipv4Addr::new(198, 18, 0, 0), 15)));
    assert_eq!(s.redirect_ipv6, Some("fd00::".parse().unwrap()));
    assert_eq!(s.udp_timeout_seconds, 60);
    assert!(s.sk_storage && s.socket_release_supported && !s.coarse_time_supported);
    let s = cgroup_runtime_state(&checked(), &config(), CgroupProbes::default(), (false, false), 0);
    assert!(!s.direct_tgid && !s.uid_policy);
}

/// PO7: cgroup_backend.go:292-313.
#[test]
fn po7_map_failure_closes_the_cgroup() {
    let mut kk = K { memlock: true, maps: Err(TcError::kernel("create eBPF maps: no")), ..k() };
    let e = prepare_cgroup_open(&mut kk, &checked(), &config()).map(|_| ()).unwrap_err();
    assert_eq!(e.message, "create eBPF maps: no");
    let l = log(&kk);
    assert!(l.contains(&"maps sk=true memlock=true".to_owned()));
    assert!(l.ends_with(&["close slot".to_owned(), "close file".to_owned()]), "{l:?}");
}

/// PO8: cgroup_backend.go:342-353.
#[test]
fn po8_policy_failure_closes_the_backend() {
    let mut kk = K { populate: Err(TcError::invalid("policy")), ..k() };
    let e = prepare_cgroup_open(&mut kk, &checked(), &config()).map(|_| ()).unwrap_err();
    assert_eq!(e.message, "policy");
    let l = log(&kk);
    assert!(
        l.ends_with(&[
            "populate".to_owned(),
            "close maps".to_owned(),
            "close slot".to_owned(),
            "close file".to_owned()
        ]),
        "{l:?}"
    );
    let mut kk = k();
    let o = prepare_cgroup_open(&mut kk, &checked(), &config()).ok().unwrap();
    assert_eq!((o.path.as_str(), o.netns_cookie), ("/sys/fs/cgroup", 9));
}

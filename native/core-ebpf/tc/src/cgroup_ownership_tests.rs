//! A3 O1–O9 (cgroup_ownership.rs). Upstream lines are sing-ebpf 57b271b
//! `internal/core/cgroup_attachment.go`.

use super::*;
use std::collections::BTreeMap;

/// O1: cgroup_attachment.go:239-246.
#[test]
fn o1_slot_base() {
    assert_eq!(cgroup_slot_base(0x1d, 0x5678), "@sing-ebpf-cgroup-1d-5678");
    assert_eq!(cgroup_slot_base(0, 1), "@sing-ebpf-cgroup-0-1");
}

/// O2: cgroup_attachment.go:219-236.
#[test]
fn o2_slot_errors() {
    let e = acquire_cgroup_slot::<()>("@b", |_| Err(SlotError::Exhausted)).unwrap_err();
    assert_eq!(e.message, "cgroup is already managed by 16 sing-ebpf interception backends");
    let e = acquire_cgroup_slot::<()>("@b", |_| Err(SlotError::Io("bind: address in use".into()))).unwrap_err();
    assert!(e.message.starts_with("lock cgroup slot: "), "{e}");
    let names = acquire_cgroup_slot("@b", |n| Ok((n(0), n(3)))).unwrap();
    assert_eq!(names.0, core_ebpf_runtime_core::ownership::instance_slot_name("@b", 0));
    assert_eq!(names.1, core_ebpf_runtime_core::ownership::instance_slot_name("@b", 3));
}

struct Lock {
    exclusive: Result<(), i32>,
    shared: Vec<Result<(), i32>>,
    shared_calls: usize,
}

impl CgroupFileLock for Lock {
    fn try_exclusive(&mut self) -> Result<(), i32> {
        self.exclusive
    }
    fn try_shared(&mut self) -> Result<(), i32> {
        self.shared_calls += 1;
        if self.shared.is_empty() {
            Err(libc::EWOULDBLOCK)
        } else {
            self.shared.remove(0)
        }
    }
}

fn clock() -> (impl FnMut() -> Instant, impl FnMut(Duration)) {
    let t = std::rc::Rc::new(std::cell::Cell::new(Instant::now()));
    let t2 = t.clone();
    (move || t.get(), move |d| t2.set(t2.get() + d))
}

/// O3: cgroup_attachment.go:179-189.
#[test]
fn o3_exclusive_shared_or_error() {
    let (mut now, mut sleep) = clock();
    let mut l = Lock { exclusive: Ok(()), shared: vec![], shared_calls: 0 };
    assert_eq!(lock_cgroup_file(&mut l, CGROUP_SHARED_LOCK_TIMEOUT, &mut now, &mut sleep), Ok(true));
    let mut l = Lock { exclusive: Err(libc::EWOULDBLOCK), shared: vec![Ok(())], shared_calls: 0 };
    assert_eq!(lock_cgroup_file(&mut l, CGROUP_SHARED_LOCK_TIMEOUT, &mut now, &mut sleep), Ok(false));
    let mut l = Lock { exclusive: Err(libc::EBADF), shared: vec![], shared_calls: 0 };
    let e = lock_cgroup_file(&mut l, CGROUP_SHARED_LOCK_TIMEOUT, &mut now, &mut sleep).unwrap_err();
    assert!(e.message.contains("lock cgroup"), "{e}");
    assert!(e.is_errno(libc::EBADF));
    assert_eq!(l.shared_calls, 0);
}

/// O4: cgroup_attachment.go:191-211, 2s at 5ms steps.
#[test]
fn o4_shared_lock_times_out_with_ebusy() {
    let (mut now, mut sleep) = clock();
    let mut l = Lock { exclusive: Err(libc::EWOULDBLOCK), shared: vec![], shared_calls: 0 };
    let e = share_cgroup_lock(&mut l, CGROUP_SHARED_LOCK_TIMEOUT, &mut now, &mut sleep).unwrap_err();
    assert!(e.message.starts_with("lock cgroup: the exclusive lock on this cgroup is already held"), "{e}");
    assert!(e.message.ends_with("did not finish: device or resource busy"), "{e}");
    assert!(e.is_errno(libc::EBUSY));
    assert_eq!(l.shared_calls, 401);
    let mut l = Lock { exclusive: Ok(()), shared: vec![Err(libc::EWOULDBLOCK), Ok(())], shared_calls: 0 };
    assert_eq!(share_cgroup_lock(&mut l, CGROUP_SHARED_LOCK_TIMEOUT, &mut now, &mut sleep), Ok(()));
    let mut l = Lock { exclusive: Ok(()), shared: vec![Err(libc::EINTR)], shared_calls: 0 };
    assert!(share_cgroup_lock(&mut l, CGROUP_SHARED_LOCK_TIMEOUT, &mut now, &mut sleep)
        .unwrap_err()
        .is_errno(libc::EINTR));
}

/// O5: cgroup_attachment.go:286-316 (cgroup_netns_test.go listing shape).
#[test]
fn o5_foreign_lock_holder() {
    let locks = "1: FLOCK  ADVISORY  READ 100 00:1d:5678 0 EOF\n\
                 2: FLOCK  ADVISORY  READ 200 00:1d:9999 0 EOF\n\
                 3: POSIX  ADVISORY  WRITE 300 00:1d:5678 0 EOF\n\
                 4: -> FLOCK  ADVISORY  WRITE 400 00:1d:5678 0 EOF\n";
    let ns = |m: BTreeMap<i32, NetnsRead>| {
        let mut m = m;
        move |pid: i32| m.remove(&pid).unwrap_or(NetnsRead::Ok("net:[1]".into()))
    };
    // own pid 100, waiter 400 in the same netns
    assert!(!foreign_network_namespace_lock_holder(locks, "00:1d:5678", 100, "net:[1]", &mut ns(BTreeMap::new())));
    // the waiter is in another netns
    let mut m = BTreeMap::new();
    m.insert(400, NetnsRead::Ok("net:[2]".into()));
    assert!(foreign_network_namespace_lock_holder(locks, "00:1d:5678", 100, "net:[1]", &mut ns(m)));
    // unreadable counts as foreign, exited does not
    let mut m = BTreeMap::new();
    m.insert(400, NetnsRead::Other);
    assert!(foreign_network_namespace_lock_holder(locks, "00:1d:5678", 100, "net:[1]", &mut ns(m)));
    let mut m = BTreeMap::new();
    m.insert(400, NetnsRead::NotExist);
    assert!(!foreign_network_namespace_lock_holder(locks, "00:1d:5678", 100, "net:[1]", &mut ns(m)));
    // POSIX lines and other files are ignored
    let mut m = BTreeMap::new();
    m.insert(300, NetnsRead::Ok("net:[2]".into()));
    m.insert(200, NetnsRead::Ok("net:[2]".into()));
    assert!(!foreign_network_namespace_lock_holder(locks, "00:1d:5678", 400, "net:[1]", &mut ns(m)));
}

struct Proc {
    links: BTreeMap<String, std::io::Result<String>>,
    locks: std::io::Result<String>,
}

impl ProcView for Proc {
    fn readlink(&self, path: &str) -> std::io::Result<String> {
        match self.links.get(path) {
            Some(Ok(s)) => Ok(s.clone()),
            Some(Err(e)) => Err(std::io::Error::new(e.kind(), e.to_string())),
            None => Err(std::io::ErrorKind::NotFound.into()),
        }
    }
    fn read(&self, _path: &str) -> std::io::Result<String> {
        match &self.locks {
            Ok(s) => Ok(s.clone()),
            Err(e) => Err(std::io::Error::new(e.kind(), e.to_string())),
        }
    }
    fn pid(&self) -> i32 {
        1
    }
}

/// O6: cgroup_attachment.go:262-284.
#[test]
fn o6_lock_id_and_unreadable_listing() {
    let dev = libc::makedev(0, 0x1d);
    assert_eq!(proc_locks_file_id(dev, 0x5678), "00:1d:22136");
    let mut links = BTreeMap::new();
    links.insert("/proc/self/ns/net".to_owned(), Ok("net:[1]".to_owned()));
    links.insert("/proc/7/ns/net".to_owned(), Ok("net:[2]".to_owned()));
    let p = Proc { links, locks: Ok("1: FLOCK ADVISORY READ 7 00:1d:22136 0 EOF\n".into()) };
    assert!(cgroup_shared_across_network_namespaces(Some((dev, 0x5678)), &p));
    assert!(!cgroup_shared_across_network_namespaces(None, &p));
    let p2 = Proc { links: p.links, locks: Err(std::io::ErrorKind::PermissionDenied.into()) };
    assert!(!cgroup_shared_across_network_namespaces(Some((dev, 0x5678)), &p2));
    let p3 = Proc { links: BTreeMap::new(), locks: Ok(String::new()) };
    assert!(!cgroup_shared_across_network_namespaces(Some((dev, 0x5678)), &p3));
}

/// O7: cgroup_attachment.go:332-349.
#[test]
fn o7_program_slot() {
    assert_eq!(cgroup_program_slot("sing_ebpf_anything"), 0);
    assert_eq!(cgroup_program_slot("sb_ebpf_conn4"), 0);
    assert_eq!(cgroup_program_slot("sb_ebpf_conn4_3"), 3);
    assert_eq!(cgroup_program_slot("sb_ebpf_peer6_f"), 15);
    assert_eq!(cgroup_program_slot("sb_ebpf_conn4_0"), -1);
    assert_eq!(cgroup_program_slot("sb_ebpf_conn4_10"), -1);
    assert_eq!(cgroup_program_slot("sb_ebpf_conn4_g"), -1);
    assert_eq!(cgroup_program_slot("netd_connect4"), -1);
}

/// O8: cgroup_attachment.go:416-421, :495-497.
#[test]
fn o8_reclaimable() {
    assert!(reclaimable_cgroup_program("sb_ebpf_conn4_2", RECLAIM_ALL_SLOTS, 2, 3));
    assert!(reclaimable_cgroup_program("sb_ebpf_conn4_2", 2, 2, 3));
    assert!(!reclaimable_cgroup_program("sb_ebpf_conn4_2", 1, 2, 3));
    assert!(!reclaimable_cgroup_program("sb_ebpf_conn4", RECLAIM_NO_SLOT, 0, 1));
    assert!(reclaimable_cgroup_program("sing_ebpf_x", 0, 2, 3));
    assert!(reclaimable_cgroup_program("sb_proc_exec", 1, 0, 1));
    assert!(!reclaimable_cgroup_program("sb_proc_exec", 1, 2, 1));
    assert!(!reclaimable_cgroup_program("sb_proc_exec", 1, 0, 2));
    assert!(!reclaimable_cgroup_program("netd", RECLAIM_ALL_SLOTS, 0, 1));
    assert!(owned_cgroup_program_name("sb_ebpf_") && !owned_cgroup_program_name("sb_tc_x"));
}

#[derive(Default)]
struct Reclaim {
    ids: BTreeMap<String, Vec<Result<Vec<u32>, KernelError>>>,
    flags: Option<u32>,
    names: BTreeMap<u32, String>,
    restore: bool,
    detach_err: Option<i32>,
    log: Vec<String>,
}

fn key(s: CgroupSlot) -> String {
    format!("{s:?}")
}

impl CgroupReclaimOps for Reclaim {
    type Program = u32;
    fn query_ids(&mut self, slot: CgroupSlot) -> Result<Vec<u32>, KernelError> {
        match self.ids.get_mut(&key(slot)) {
            Some(v) if !v.is_empty() => {
                if v.len() == 1 {
                    v[0].clone()
                } else {
                    v.remove(0)
                }
            }
            _ => Ok(vec![]),
        }
    }
    fn hook_flags(&mut self, _slot: CgroupSlot) -> Result<u32, KernelError> {
        self.flags.ok_or_else(|| KernelError::errno(libc::EINVAL))
    }
    fn open(&mut self, id: u32) -> Result<u32, KernelError> {
        Ok(id)
    }
    fn name(&mut self, p: &u32) -> Result<String, KernelError> {
        Ok(self.names.get(p).cloned().unwrap_or_default())
    }
    fn restore_netd_owner(&mut self, slot: CgroupSlot, _f: u32) -> Result<bool, KernelError> {
        self.log.push(format!("restore {slot:?}"));
        Ok(self.restore)
    }
    fn detach(&mut self, slot: CgroupSlot, p: &u32) -> Result<(), KernelError> {
        self.log.push(format!("detach {slot:?} {p}"));
        match self.detach_err {
            Some(e) => Err(KernelError::errno(e)),
            None => Ok(()),
        }
    }
}

/// O9: cgroup_attachment.go:425-490.
#[test]
fn o9_reclaim_walk() {
    // sock_release and getpeername unavailable are skipped; others returned
    let mut r = Reclaim::default();
    r.ids.insert(key(CgroupSlot::SocketRelease), vec![Err(KernelError::errno(libc::EINVAL))]);
    r.ids.insert(key(CgroupSlot::Getpeername6), vec![Err(KernelError::errno(libc::EPERM))]);
    assert_eq!(detach_owned_cgroup_programs(&mut r, RECLAIM_ALL_SLOTS), Ok(()));
    let mut r = Reclaim::default();
    r.ids.insert(key(CgroupSlot::Connect4), vec![Err(KernelError::errno(libc::EINVAL))]);
    assert_eq!(detach_owned_cgroup_programs(&mut r, RECLAIM_ALL_SLOTS).unwrap_err().errno, Some(libc::EINVAL));
    // changed ids: ESTALE
    let mut r = Reclaim::default();
    r.ids.insert(key(CgroupSlot::Connect4), vec![Ok(vec![1]), Ok(vec![1, 2])]);
    assert_eq!(detach_owned_cgroup_programs(&mut r, RECLAIM_ALL_SLOTS).unwrap_err().errno, Some(libc::ESTALE));
    // own slot detached, others kept; ENOENT ignored; unknown flags = multi (no restore)
    let mut r = Reclaim { detach_err: Some(libc::ENOENT), ..Default::default() };
    r.ids.insert(key(CgroupSlot::Connect4), vec![Ok(vec![1, 2, 3])]);
    r.names.insert(1, "sb_ebpf_conn4_2".into());
    r.names.insert(2, "sb_ebpf_conn4".into());
    r.names.insert(3, "netd".into());
    assert_eq!(detach_owned_cgroup_programs(&mut r, 2), Ok(()));
    assert_eq!(r.log, vec!["detach Connect4 1".to_owned()]);
    // other detach errors are returned
    let mut r = Reclaim { detach_err: Some(libc::EPERM), ..Default::default() };
    r.ids.insert(key(CgroupSlot::Connect4), vec![Ok(vec![1])]);
    r.names.insert(1, "sb_ebpf_conn4".into());
    assert_eq!(detach_owned_cgroup_programs(&mut r, RECLAIM_ALL_SLOTS).unwrap_err().errno, Some(libc::EPERM));
    // the sole non-multi stale program: netd's placeholder put back instead of the detach
    let mut r = Reclaim { flags: Some(0), restore: true, ..Default::default() };
    r.ids.insert(key(CgroupSlot::Udp4Sendmsg), vec![Ok(vec![9])]);
    r.names.insert(9, "sb_ebpf_udp4".into());
    assert_eq!(detach_owned_cgroup_programs(&mut r, RECLAIM_ALL_SLOTS), Ok(()));
    assert_eq!(r.log, vec!["restore Udp4Sendmsg".to_owned()]);
    let mut r = Reclaim { flags: Some(0), restore: false, ..Default::default() };
    r.ids.insert(key(CgroupSlot::Udp4Sendmsg), vec![Ok(vec![9])]);
    r.names.insert(9, "sb_ebpf_udp4".into());
    detach_owned_cgroup_programs(&mut r, RECLAIM_ALL_SLOTS).unwrap();
    assert_eq!(r.log, vec!["restore Udp4Sendmsg".to_owned(), "detach Udp4Sendmsg 9".to_owned()]);
}

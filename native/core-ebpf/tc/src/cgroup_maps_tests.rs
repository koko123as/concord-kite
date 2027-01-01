//! A3 MP1–MP10 (cgroup_maps.rs). Upstream lines are sing-ebpf 57b271b `internal/core/`.

use super::*;
use crate::error::{ebpf_operation_error, KernelError};
use core_ebpf_loader::rewrite::BPF_MAP_TYPE_RINGBUF;

#[derive(Default)]
struct Fake {
    ringbuf: bool,
    /// errors for successive load_object_maps calls (None = ok)
    load_errors: Vec<Option<TcError>>,
    self_bypass: Option<Result<(), String>>,
    types: BTreeMap<String, Result<u32, String>>,
    reader: Option<Result<(), String>>,
    created: std::cell::RefCell<BTreeMap<String, u32>>,
    log: Vec<String>,
    metadata: Option<BTreeMap<String, core_ebpf_loader::plan::MapMetadata>>,
}

type Maps = Vec<String>;

impl CgroupMapOps for Fake {
    type Maps = Maps;
    fn ringbuf_supported(&mut self) -> bool {
        self.ringbuf
    }
    fn load_object_maps(&mut self, object: &str, o: &BTreeMap<String, MapOverride>) -> Result<Maps, TcError> {
        let events = o.get(RELEASE_EVENTS).map(|e| e.map_type).unwrap_or(0);
        self.log.push(format!("load {object} events={events} sk={}", o.contains_key("cgroup_socket_peer_storage")));
        if !self.load_errors.is_empty() {
            if let Some(e) = self.load_errors.remove(0) {
                return Err(e);
            }
        }
        *self.created.borrow_mut() = o.iter().map(|(k, v)| (k.clone(), v.map_type)).collect();
        Ok(o.iter()
            .filter(|(k, v)| *k != RELEASE_EVENTS || v.map_type == BPF_MAP_TYPE_RINGBUF)
            .map(|(k, _)| k.clone())
            .collect())
    }
    fn has(&self, maps: &Maps, name: &str) -> bool {
        maps.iter().any(|m| m == name)
    }
    fn replace_socket_bypass(&mut self, _maps: &mut Maps) -> Option<Result<(), String>> {
        self.log.push("replace bypass".into());
        self.self_bypass.clone()
    }
    fn map_type(&self, _maps: &Maps, name: &str) -> Result<u32, String> {
        self.types
            .get(name)
            .cloned()
            .unwrap_or_else(|| Ok(self.created.borrow().get(name).copied().unwrap_or(BPF_MAP_TYPE_HASH)))
    }
    fn open_release_reader(&mut self, _maps: &mut Maps) -> Result<(), String> {
        self.log.push("reader".into());
        self.reader.clone().unwrap_or(Ok(()))
    }
    fn remove(&mut self, maps: &mut Maps, name: &str) {
        self.log.push(format!("remove {name}"));
        maps.retain(|m| m != name);
    }
    fn close_maps(&mut self, _maps: Maps) {
        self.log.push("close".into());
    }
    fn record_map_metadata(
        &mut self,
        _maps: &mut Maps,
        metadata: BTreeMap<String, core_ebpf_loader::plan::MapMetadata>,
    ) {
        self.log.push("metadata".into());
        self.metadata = Some(metadata);
    }
}

fn req() -> CgroupMapRequest {
    CgroupMapRequest {
        capacity: CgroupMapCapacity::DEFAULT,
        uid_entries: 0,
        local_port_entries: 0,
        force_ipv4: 0,
        force_ipv6: 0,
        self_bypass: true,
    }
}

fn fake() -> Fake {
    Fake { ringbuf: true, self_bypass: Some(Ok(())), ..Default::default() }
}

fn state() -> CgroupLoadState {
    CgroupLoadState { enable_tcp: true, enable_udp: true, socket_release_supported: true, ..Default::default() }
}

fn create_error(errno: i32) -> TcError {
    ebpf_operation_error("create eBPF maps", &KernelError::errno(errno))
}

/// MP1: cgroup_maps.go:50-52 clears the reason left by an earlier attempt.
#[test]
fn mp1_fallback_reason_is_cleared_first() {
    let mut s = state();
    s.udp_release_fallback_reason = "storage".into();
    prepare_cgroup_maps(&mut s, &mut fake(), &req()).unwrap();
    assert_eq!(s.udp_release_fallback_reason, "");
}

/// MP2: cgroup_maps.go:93-105 loadCgroup / loadCgroupStorage / loadCgroupStorageCoarse.
#[test]
fn mp2_map_object_follows_storage_and_coarse_time() {
    assert_eq!(cgroup_map_object(false, false), "cgroup");
    assert_eq!(cgroup_map_object(false, true), "cgroup");
    assert_eq!(cgroup_map_object(true, false), "cgroup_storage");
    assert_eq!(cgroup_map_object(true, true), "cgroup_storage_coarse");
    let mut s = CgroupLoadState { sk_storage: true, coarse_time_supported: true, ..state() };
    let mut f = fake();
    prepare_cgroup_maps(&mut s, &mut f, &req()).unwrap();
    assert_eq!(f.log[0], "load cgroup_storage_coarse events=27 sk=true");
}

/// MP3: cgroup_maps.go:117-125.
#[test]
fn mp3_release_probe_and_ringbuf_unsupported_reason() {
    let mut s = state();
    let mut f = Fake { ringbuf: false, ..fake() };
    let maps = prepare_cgroup_maps(&mut s, &mut f, &req()).unwrap();
    assert_eq!(s.udp_release_probed, Some(false));
    assert_eq!(s.udp_release_fallback_reason, "ringbuf_unsupported");
    assert!(!maps.contains(&RELEASE_EVENTS.to_owned()));
    assert!(!s.udp_release_observer);
    let mut s = CgroupLoadState { socket_release_supported: false, ..state() };
    prepare_cgroup_maps(&mut s, &mut Fake { ringbuf: false, ..fake() }, &req()).unwrap();
    assert_eq!((s.udp_release_probed, s.udp_release_fallback_reason.as_str()), (Some(false), ""));
}

/// MP4: cgroup_maps.go:139-148 retries without the ring buffer; :149-151 otherwise returns.
#[test]
fn mp4_ringbuf_create_failure_retries_without_it() {
    let mut s = state();
    let mut f = Fake { load_errors: vec![Some(create_error(libc::EINVAL))], ..fake() };
    prepare_cgroup_maps(&mut s, &mut f, &req()).unwrap();
    assert_eq!(f.log[0], "load cgroup events=27 sk=false");
    assert_eq!(f.log[1], "load cgroup events=2 sk=false");
    assert_eq!(s.udp_release_fallback_reason, "ringbuf_map_load_failed");
    let r = &s.rejections[0];
    assert_eq!(
        (r.name, r.candidate, r.stage, r.reason),
        ("udp_release", "ringbuf", "map_create", "ringbuf_map_load_failed")
    );
    assert!(!s.udp_release_observer);

    let mut s = CgroupLoadState { socket_release_supported: false, ..state() };
    let mut f = Fake { load_errors: vec![Some(create_error(libc::EINVAL))], ..fake() };
    let e = prepare_cgroup_maps(&mut s, &mut f, &req()).unwrap_err();
    assert!(e.message.ends_with("create eBPF maps: invalid argument"), "{e}");
    assert_eq!(f.log.len(), 1);
    assert!(s.rejections.is_empty());
}

/// MP5: cgroup_maps.go:153-164.
#[test]
fn mp5_self_bypass_missing_clone_failure_and_replacement() {
    let mut f = Fake { self_bypass: None, ..fake() };
    let e = prepare_cgroup_maps(&mut state(), &mut f, &req()).unwrap_err();
    assert_eq!(e.message, "missing eBPF self-bypass map");
    assert_eq!(f.log.last().unwrap(), "close");
    let mut f = Fake { self_bypass: Some(Err("bad file descriptor".into())), ..fake() };
    let e = prepare_cgroup_maps(&mut state(), &mut f, &req()).unwrap_err();
    assert_eq!(e.message, "clone eBPF self-bypass map: bad file descriptor");
    let mut f = fake();
    prepare_cgroup_maps(&mut state(), &mut f, &req()).unwrap();
    assert!(f.log.contains(&"replace bypass".to_owned()));
}

/// MP6: cgroup_maps.go:238-260.
#[test]
fn mp6_udp_cleanup_maps_are_checked() {
    let f = fake();
    let all: Maps = UDP_CLEANUP_MAPS.iter().map(|s| s.to_string()).collect();
    assert_eq!(validate_cgroup_udp_cleanup_maps(&state(), &f, &all), Ok(()));
    assert_eq!(
        validate_cgroup_udp_cleanup_maps(&state(), &f, &all[..2].to_vec()),
        Err("missing UDP cleanup map cgroup_udp_token_reverse".into())
    );
    let mut f2 = fake();
    f2.types.insert("cgroup_udp_token".into(), Err("bad file descriptor".into()));
    assert_eq!(
        validate_cgroup_udp_cleanup_maps(&state(), &f2, &all),
        Err("inspect UDP cleanup map cgroup_udp_token: bad file descriptor".into())
    );
    let lru = CgroupLoadState { socket_release_supported: false, ..state() };
    assert_eq!(
        validate_cgroup_udp_cleanup_maps(&lru, &f, &all),
        Err("invalid UDP cleanup map type for cgroup_udp_redirect: Hash, expected LRUHash".into())
    );
    let no_udp = CgroupLoadState { enable_udp: false, ..state() };
    assert_eq!(validate_cgroup_udp_cleanup_maps(&no_udp, &f, &vec![]), Ok(()));
    // through prepare: the maps are closed
    let mut f3 = fake();
    f3.types.insert("cgroup_udp_redirect".into(), Ok(BPF_MAP_TYPE_LRU_HASH));
    let e = prepare_cgroup_maps(&mut state(), &mut f3, &req()).unwrap_err();
    assert_eq!(e.message, "invalid UDP cleanup map type for cgroup_udp_redirect: LRUHash, expected Hash");
    assert_eq!(f3.log.last().unwrap(), "close");
}

/// MP7: cgroup_maps.go:168-179.
#[test]
fn mp7_release_reader_opens_or_drops_the_events_map() {
    let mut s = state();
    let mut f = fake();
    prepare_cgroup_maps(&mut s, &mut f, &req()).unwrap();
    assert!(s.udp_release_observer);
    assert_eq!(s.udp_release_probed, Some(true));
    let mut s = state();
    let mut f = Fake { reader: Some(Err("mmap: no memory".into())), ..fake() };
    let maps = prepare_cgroup_maps(&mut s, &mut f, &req()).unwrap();
    assert!(!s.udp_release_observer);
    assert_eq!(s.udp_release_fallback_reason, "ringbuf_reader_unavailable");
    let r = &s.rejections[0];
    assert_eq!(
        (r.stage, r.reason, r.error.as_str()),
        ("reader_create", "ringbuf_reader_unavailable", "mmap: no memory")
    );
    assert!(!maps.contains(&RELEASE_EVENTS.to_owned()));
    assert!(f.log.contains(&format!("remove {RELEASE_EVENTS}")));
}

/// MP8: cgroup_backend.go:304-306 closes the maps of a failing attempt (here inside prepare).
#[test]
fn mp8_failures_after_creation_close_the_maps() {
    let mut f = Fake { self_bypass: None, ..fake() };
    let _ = prepare_cgroup_maps(&mut state(), &mut f, &req());
    assert_eq!(f.log.iter().filter(|l| *l == "close").count(), 1);
}

/// MP9: cgroup_backend.go:292-303 retries with the cookie-map object.
#[test]
fn mp9_storage_failure_retries_without_sk_storage() {
    let mut s = CgroupLoadState { sk_storage: true, socket_release_supported: false, ..state() };
    let mut f = Fake { load_errors: vec![Some(create_error(libc::EINVAL))], ..fake() };
    prepare_cgroup_maps_with_fallback(&mut s, &mut f, &req(), None, |e, _| e).unwrap();
    assert!(!s.sk_storage);
    assert_eq!(f.log[0], "load cgroup_storage events=2 sk=true");
    assert_eq!(f.log[1], "load cgroup events=2 sk=false");
    let r = &s.rejections[0];
    assert_eq!(
        (r.name, r.candidate, r.stage, r.reason),
        ("udp_storage", "sk_storage", "map_create", "storage_map_load_failed")
    );
    // without sk_storage there is no retry
    let mut s = CgroupLoadState { socket_release_supported: false, ..state() };
    let mut f = Fake { load_errors: vec![Some(create_error(libc::EINVAL))], ..fake() };
    assert!(prepare_cgroup_maps_with_fallback(&mut s, &mut f, &req(), None, |e, _| e).is_err());
    assert_eq!(f.log.len(), 1);
}

/// MP10: cgroup_backend.go:307-311.
#[test]
fn mp10_eperm_is_explained_and_enomem_joins_memlock() {
    let base = CgroupLoadState { socket_release_supported: false, ..state() };
    let mut f = Fake { load_errors: vec![Some(create_error(libc::EPERM))], ..fake() };
    let e = prepare_cgroup_maps_with_fallback(&mut base.clone(), &mut f, &req(), None, |e, _| e.cause("explained"))
        .unwrap_err();
    assert!(e.message.starts_with("explained: ") && e.message.ends_with("operation not permitted"), "{e}");
    let memlock = std::io::Error::from_raw_os_error(libc::EPERM);
    let mut f = Fake { load_errors: vec![Some(create_error(libc::ENOMEM))], ..fake() };
    let e = prepare_cgroup_maps_with_fallback(&mut base.clone(), &mut f, &req(), Some(&memlock), |e, _| e).unwrap_err();
    assert_eq!(e.parts().len(), 2, "{e}");
    assert!(e.parts()[1].message.starts_with("remove memlock limit: "), "{e}");
    let mut f = Fake { load_errors: vec![Some(create_error(libc::ENOMEM))], ..fake() };
    let e = prepare_cgroup_maps_with_fallback(&mut base.clone(), &mut f, &req(), None, |e, _| e).unwrap_err();
    assert!(e.parts().is_empty());
}

/// CG1 (owner_resources) — cgroup_maps.go:152: the metadata of the overrides that loaded is
/// recorded with the maps, before the self-bypass replacement (:153-165); after a failed ring
/// buffer attempt it is the retry's (:139-148).
#[test]
fn cg1_map_metadata_of_the_loaded_overrides() {
    use core_ebpf_loader::plan::{cgroup_map_metadata, MapMetadata};
    let mut s = state();
    let mut f = fake();
    prepare_cgroup_maps(&mut s, &mut f, &req()).unwrap();
    assert_eq!(f.log[1..3], ["metadata".to_owned(), "replace bypass".to_owned()]);
    let md = f.metadata.take().unwrap();
    assert_eq!(md, cgroup_map_metadata(&map_inputs(&state(), &req(), true, false)));
    assert_eq!(md["cgroup_udp_release_events"], MapMetadata::UNKNOWN);
    assert_eq!(md["cgroup_socket_bypass"], MapMetadata::SELF_BYPASS);

    let mut s = state();
    let mut f = Fake { load_errors: vec![Some(create_error(libc::EINVAL))], ..fake() };
    prepare_cgroup_maps(&mut s, &mut f, &req()).unwrap();
    let md = f.metadata.take().unwrap();
    assert!(!md.contains_key("cgroup_udp_release_events"), "the retry plans no ring buffer");
    assert_eq!(md["cgroup_udp_release_watch"], MapMetadata::RUNTIME);
}

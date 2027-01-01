//! BL1-BL12 of [`super`] (sing-ebpf @57b271b `internal/core/shared_network_backend.go`,
//! `shared_network_policy_runtime.go`, `bpf_runtime.go`).

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::fs::File;
use std::rc::Rc;

use core_ebpf_abi::shared_network::flag;
use core_ebpf_config::policy::{CompiledPortDecision, TcPortKey};
use core_ebpf_config::ruleset::PrefixMapError;
use core_ebpf_loader::plan::{MapCategory, MapEviction};

use super::*;

type Log = Rc<RefCell<Vec<String>>>;

fn p(s: &str) -> Prefix {
    Prefix::must(s)
}

struct Trie {
    name: &'static str,
    log: Log,
    set: BTreeSet<String>,
    fail_delete: bool,
}

impl PrefixSetMap for Trie {
    fn capacity(&self) -> u32 {
        0
    }
    fn insert(&mut self, prefix: &Prefix, _no_exist: bool) -> Result<(), PrefixMapError> {
        self.log.borrow_mut().push(format!("{} +{prefix}", self.name));
        self.set.insert(prefix.to_string());
        Ok(())
    }
    fn delete(&mut self, prefix: &Prefix) -> Result<(), PrefixMapError> {
        self.log.borrow_mut().push(format!("{} -{prefix}", self.name));
        if self.fail_delete {
            return Err(PrefixMapError::Other("delete failed".into()));
        }
        self.set.remove(&prefix.to_string());
        Ok(())
    }
}

fn trie(name: &'static str, log: &Log) -> Trie {
    Trie { name, log: log.clone(), set: BTreeSet::new(), fail_delete: false }
}

struct Targets {
    log: Log,
    tries: Vec<(TcCidrMap, Trie)>,
}

impl PolicyPopulateMaps for Targets {
    fn uid(&mut self, _: &[core_ebpf_config::policy::UidLpmKey]) -> Option<Result<(), String>> {
        None
    }
    fn ports(&mut self, map: TcPortMap, entries: &[CompiledPortDecision]) -> Option<Result<(), String>> {
        if map != TcPortMap::Shared {
            return None;
        }
        self.log.borrow_mut().push(format!("port {}", entries.len()));
        Some(Ok(()))
    }
    fn cidr(&mut self, map: TcCidrMap) -> Option<&mut dyn PrefixSetMap> {
        self.tries.iter_mut().find(|(m, _)| *m == map).map(|(_, t)| t as &mut dyn PrefixSetMap)
    }
    fn macs(&mut self, _: TcMacMap, _: &[MacAddress]) -> Option<Result<(), String>> {
        None
    }
}

struct Control {
    log: Log,
    writes: Rc<RefCell<Vec<SharedControl>>>,
    fail: bool,
}

impl SharedControlWriter for Control {
    fn write_control(&mut self, control: &SharedControl) -> Result<(), KernelError> {
        self.log.borrow_mut().push(format!("control enabled={}", control.enabled));
        if self.fail {
            return Err(KernelError::errno(libc::ENOMEM));
        }
        self.writes.borrow_mut().push(*control);
        Ok(())
    }
}

struct Fake {
    log: Log,
    control: Control,
    include: [Trie; 2],
    exclude: [Trie; 2],
    targets: Targets,
    bypass: [Trie; 2],
    host: [Trie; 2],
    fail_mac: Option<bool>,
    dropped: Rc<Cell<bool>>,
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.dropped.set(true);
    }
}

impl SharedLoadedRuntime for Fake {
    fn control(&mut self) -> &mut dyn SharedControlWriter {
        &mut self.control
    }
    fn source_cidr(&mut self, include: bool) -> (&mut dyn PrefixSetMap, &mut dyn PrefixSetMap) {
        let [a, b] = if include { &mut self.include } else { &mut self.exclude };
        (a, b)
    }
    fn source_macs(&mut self, include: bool, addresses: &[MacAddress]) -> Result<(), String> {
        self.log.borrow_mut().push(format!("mac {} {}", if include { "include" } else { "exclude" }, addresses.len()));
        if self.fail_mac == Some(include) {
            return Err("boom".into());
        }
        Ok(())
    }
    fn policy_targets(&mut self) -> &mut dyn PolicyPopulateMaps {
        &mut self.targets
    }
    fn policy_tries(&mut self, host: bool) -> (&mut dyn PrefixSetMap, &mut dyn PrefixSetMap) {
        let [a, b] = if host { &mut self.host } else { &mut self.bypass };
        (a, b)
    }
    fn program_fd(&self, ingress: bool) -> i32 {
        if ingress {
            11
        } else {
            12
        }
    }
}

struct Harness {
    log: Log,
    writes: Rc<RefCell<Vec<SharedControl>>>,
    dropped: Rc<Cell<bool>>,
    inputs: Rc<RefCell<Option<SharedMapInputs>>>,
}

struct Loader {
    fake: Option<Fake>,
    fail: Option<SharedLoadFailure>,
    inputs: Rc<RefCell<Option<SharedMapInputs>>>,
}

impl SharedRuntimeLoader for Loader {
    type Runtime = Fake;
    fn load(&mut self, inputs: &SharedMapInputs) -> Result<Fake, SharedLoadFailure> {
        *self.inputs.borrow_mut() = Some(*inputs);
        self.fake.as_ref().expect("fake").log.borrow_mut().push("load".into());
        if let Some(f) = self.fail.take() {
            return Err(f);
        }
        Ok(self.fake.take().expect("fake"))
    }
}

fn harness() -> (Harness, Loader) {
    let log: Log = Rc::default();
    let writes: Rc<RefCell<Vec<SharedControl>>> = Rc::default();
    let dropped = Rc::new(Cell::new(false));
    let inputs: Rc<RefCell<Option<SharedMapInputs>>> = Rc::default();
    let targets = Targets {
        log: log.clone(),
        tries: vec![
            (TcCidrMap::SharedForce4, trie("sf4", &log)),
            (TcCidrMap::SharedForce6, trie("sf6", &log)),
            (TcCidrMap::SharedBypass4, trie("sb4", &log)),
            (TcCidrMap::SharedBypass6, trie("sb6", &log)),
        ],
    };
    let fake = Fake {
        log: log.clone(),
        control: Control { log: log.clone(), writes: writes.clone(), fail: false },
        include: [trie("is4", &log), trie("is6", &log)],
        exclude: [trie("es4", &log), trie("es6", &log)],
        targets,
        bypass: [trie("b4", &log), trie("b6", &log)],
        host: [trie("h4", &log), trie("h6", &log)],
        fail_mac: None,
        dropped: dropped.clone(),
    };
    (Harness { log, writes, dropped, inputs: inputs.clone() }, Loader { fake: Some(fake), fail: None, inputs })
}

fn config() -> SharedRewriteConfig {
    SharedRewriteConfig {
        listener_port: 7891,
        enable_tcp: true,
        enable_udp: true,
        redirect_ipv4: Some(p("127.64.0.0/10")),
        redirect_ipv6: None,
        policy: CompiledPolicy::default(),
        map_capacity: SharedMapCapacity { proxy: 32768, bypass: 16384 },
        udp_timeout_ns: 60_000_000_000,
        icmp_echo_reply: false,
    }
}

fn full_policy() -> CompiledPolicy {
    let both = |a: &str, b: &str| DualStackCidrPrefixes { ipv4: vec![p(a)], ipv6: vec![p(b)] };
    CompiledPolicy {
        include_source: both("192.168.1.0/24", "fd00:1::/64"),
        exclude_source: both("192.168.1.9/32", "fd00:1::9/128"),
        include_source_mac: vec![[2, 0, 0, 0, 0, 1]],
        exclude_source_mac: vec![[2, 0, 0, 0, 0, 2], [2, 0, 0, 0, 0, 3]],
        shared_bypass_port_entries: vec![CompiledPortDecision {
            key: TcPortKey { protocol: 17, reserved: 0, port: 53 },
            action: 1,
        }],
        shared_force: both("8.8.8.8/32", "2001:4860::8888/128"),
        shared_initial_bypass: DualStackCidrPrefixes { ipv4: vec![p("10.0.0.0/8"), p("172.16.0.0/12")], ipv6: vec![] },
        // local-only parts: no shared target takes them (BL11)
        local_force: both("1.1.1.1/32", "2606:4700::1111/128"),
        ..Default::default()
    }
}

fn no_lpm(_: &str, _: usize) -> Result<(), String> {
    Ok(())
}

fn no_explain(e: TcError, _: Option<&io::Error>) -> TcError {
    e
}

/// SI1: `PrepareICMPEchoReply` is not reached without `ICMPEchoReply`.
fn no_icmp(_: &IcmpPrepareInputs) -> Result<Box<dyn IcmpPrograms>, TcError> {
    panic!("PrepareICMPEchoReply called without ICMPEchoReply")
}

fn lines(h: &Harness) -> Vec<String> {
    h.log.borrow().clone()
}

/// BL1: shared_network_backend.go:258-275; policy_runtime.go:148 `addForceMapOverrides`.
#[test]
fn bl1_map_overrides() {
    let i = SharedMapInputs {
        capacity: SharedMapCapacity { proxy: 32768, bypass: 1 },
        include_source_mac: 0,
        exclude_source_mac: 3,
        bypass_ports: 0,
        force_ipv4: 2,
        force_ipv6: 0,
    };
    let m = shared_map_overrides(&i);
    assert_eq!(m.len(), 17);
    let spec = |n: &str| m[n].spec.clone();
    let check = |n: &str, kernel: &str, t: u32, max: u32, flags: u32| {
        let s = spec(n);
        assert_eq!((s.name.as_str(), s.map_type, s.max_entries, s.flags), (kernel, t, max, flags), "{n}");
        assert_eq!((s.key_size, s.value_size), (0, 0), "{n} keeps the object's sizes");
    };
    let np = BPF_F_NO_PREALLOC;
    check("shared_control", "sb_sh_control", BPF_MAP_TYPE_ARRAY, 1, 0);
    check("shared_stats", "sb_sh_stats", BPF_MAP_TYPE_PERCPU_ARRAY, 4, 0);
    check("shared_flow_by_original", "sb_sh_orig", BPF_MAP_TYPE_HASH, 32768, np);
    check("shared_bypass_flow", "sb_sh_bypass", BPF_MAP_TYPE_LRU_HASH, 1, 0);
    check("shared_flow_by_token", "sb_sh_token", BPF_MAP_TYPE_HASH, 32768, np);
    check("shared_host_ipv4", "sb_sh_host4", BPF_MAP_TYPE_HASH, 4096, np);
    check("shared_host_ipv6", "sb_sh_host6", BPF_MAP_TYPE_HASH, 4096, np);
    check("shared_include_source_ipv4", "sb_sh_inc4", BPF_MAP_TYPE_LPM_TRIE, 4096, np);
    check("shared_include_source_ipv6", "sb_sh_inc6", BPF_MAP_TYPE_LPM_TRIE, 4096, np);
    check("shared_exclude_source_ipv4", "sb_sh_exc4", BPF_MAP_TYPE_LPM_TRIE, 4096, np);
    check("shared_exclude_source_ipv6", "sb_sh_exc6", BPF_MAP_TYPE_LPM_TRIE, 4096, np);
    // shared_network_backend.go:327-332: one entry for an empty list; no prealloc flag on MACs
    check("shared_include_source_mac", "sb_sh_inmac", BPF_MAP_TYPE_HASH, 1, 0);
    check("shared_exclude_source_mac", "sb_sh_exmac", BPF_MAP_TYPE_HASH, 3, 0);
    // max(uint32(bypassPortEntries), 1)
    check("shared_bypass_port", "sb_sh_port", BPF_MAP_TYPE_HASH, 1, np);
    check("shared_scratch", "sb_sh_scratch", BPF_MAP_TYPE_PERCPU_ARRAY, 1, 0);
    check("shared_force4", "sb_sh_force4", BPF_MAP_TYPE_LPM_TRIE, 2, np);
    check("shared_force6", "sb_sh_force6", BPF_MAP_TYPE_LPM_TRIE, 1, np);
    assert_eq!(shared_source_mac_map_capacity(7), 7);
    let more = shared_map_overrides(&SharedMapInputs { bypass_ports: 9, ..i });
    assert_eq!(more["shared_bypass_port"].spec.max_entries, 9);
}

/// BL2: shared_network_backend.go:276-283 (and the force maps' configured metadata).
#[test]
fn bl2_metadata() {
    let m = shared_map_metadata(&SharedMapInputs::default());
    let md = |n: &str| m[n];
    for n in [
        "shared_host_ipv4",
        "shared_include_source_ipv6",
        "shared_exclude_source_mac",
        "shared_bypass_port",
        "shared_force4",
        "shared_force6",
    ] {
        assert_eq!(md(n), MapMetadata::CONFIGURED_POLICY, "{n}");
    }
    for n in ["shared_flow_by_original", "shared_flow_by_token"] {
        assert_eq!(md(n).category, MapCategory::Runtime);
        assert!(md(n).admission_critical, "{n}");
    }
    assert_eq!(md("shared_bypass_flow").eviction, MapEviction::LruSafeCache);
    assert!(!md("shared_bypass_flow").admission_critical);
    for n in ["shared_control", "shared_stats", "shared_scratch"] {
        assert_eq!(md(n), MapMetadata::UNKNOWN, "{n}");
    }
}

/// BL3: shared_network_backend.go:288-301, 336-351 `createSharedBypassMap`.
#[test]
fn bl3_fallback_bypass_tries() {
    for (c, kernel) in SHARED_BYPASS_MAPS {
        let o = shared_bypass_map_override(kernel);
        assert_eq!(o.spec.name, kernel);
        assert_eq!(
            (o.spec.map_type, o.spec.max_entries, o.spec.flags),
            (BPF_MAP_TYPE_LPM_TRIE, 65536, BPF_F_NO_PREALLOC)
        );
        assert_eq!(o.metadata, MapMetadata::CONFIGURED_POLICY);
        let all = shared_runtime_overrides(&SharedMapInputs::default());
        assert_eq!(all[c], o, "{c} is part of the runtime's maps");
        assert!(!shared_map_overrides(&SharedMapInputs::default()).contains_key(c));
    }
    assert_eq!(SHARED_BYPASS_MAPS, [("shared_bypass_ipv4", "sb_sh_bypass4"), ("shared_bypass_ipv6", "sb_sh_bypass6")]);
}

/// BL4: shared_network_backend.go:302-312; program_name.go:52-54.
#[test]
fn bl4_programs_plan() {
    let i = SharedMapInputs { force_ipv4: 1, ..Default::default() };
    let maps = shared_maps_plan(&i);
    assert!(maps.programs.is_empty());
    assert_eq!((maps.tc_netns_cookie, maps.cgroup_netns_cookie), (0, 0));
    assert_eq!(maps.maps.len(), 19, "15 overrides + 2 force + 2 bypass tries");
    let progs = shared_programs_plan(&i);
    assert_eq!(progs.maps, maps.maps, "every planned map is a replacement");
    let sel: Vec<(String, String)> =
        progs.programs.iter().map(|s| (s.section.clone(), s.kernel_name.clone())).collect();
    assert_eq!(
        sel,
        vec![
            ("classifier/ingress".to_owned(), "sb_share_in".to_owned()),
            ("classifier/egress".to_owned(), "sb_share_out".to_owned())
        ]
    );
}

fn null_fds(names: &[&str]) -> BTreeMap<String, OwnedFd> {
    names.iter().map(|n| ((*n).to_owned(), OwnedFd::from(File::open("/dev/null").unwrap()))).collect()
}

/// BL5: shared_network_backend.go:310-324.
#[test]
fn bl5_runtime_maps_by_name() {
    let i = SharedMapInputs::default();
    let plan = shared_maps_plan(&i);
    let names: Vec<&str> = plan.maps.keys().map(String::as_str).collect();
    let rt = AyaSharedRuntime::from_maps(null_fds(&names), &plan.maps, None).expect("all maps");
    assert_eq!(rt.map_names().count(), names.len());
    assert!(rt.map_fd("shared_flow_by_token").is_some());
    assert!(rt.map_fd("nope").is_none());
    assert_eq!(rt.program_fd(true), -1, "no programs loaded");
    for missing in SHARED_RUNTIME_MAPS {
        let partial: Vec<&str> = names.iter().copied().filter(|n| *n != missing).collect();
        let err = AyaSharedRuntime::from_maps(null_fds(&partial), &plan.maps, None).err().expect(missing);
        assert_eq!(err.message, format!("eBPF object is missing map {missing}"));
    }
}

/// BL6: bpf_runtime.go:36-59, shared_network_backend.go:148-163.
#[test]
fn bl6_prepare_error_wrapping() {
    let eperm = crate::error::ebpf_operation_error("create eBPF maps", &KernelError::errno(libc::EPERM));
    let e = backend_operation_error(PREPARE_OPERATION, "", &eperm);
    assert_eq!(
        e.message,
        "eBPF data plane is not permitted on this device: prepare shared-network programs: operation not permitted"
    );
    assert!(e.is_errno(libc::EPERM));
    let other = TcError::kernel("create eBPF maps: boom");
    assert_eq!(
        backend_operation_error(PREPARE_OPERATION, "", &other).message,
        "prepare shared-network programs: create eBPF maps: boom"
    );
    assert_eq!(
        backend_operation_error(PREPARE_OPERATION, "verifier rejected program: x", &other).message,
        "prepare shared-network programs: verifier rejected program: x: create eBPF maps: boom"
    );
    // EPERM goes through explainBPFPermissionError
    let explained = prepare_load_error(SharedLoadFailure::from(eperm), None, |e, _| e.cause("explained"));
    assert!(explained.message.starts_with("explained: eBPF data plane is not permitted"));
    // ENOMEM with a memlock error joins it
    let enomem = crate::error::ebpf_operation_error("create eBPF maps", &KernelError::errno(libc::ENOMEM));
    let memlock = io::Error::from_raw_os_error(libc::EPERM);
    let joined = prepare_load_error(SharedLoadFailure::from(enomem.clone()), Some(&memlock), no_explain);
    assert_eq!(joined.parts().len(), 2);
    assert!(joined.parts()[0].message.starts_with("prepare shared-network programs: create eBPF maps: "));
    assert!(joined.parts()[1].message.starts_with("remove memlock limit: "));
    // ENOMEM without one, or another error with one: unchanged
    let alone = prepare_load_error(SharedLoadFailure::from(enomem), None, no_explain);
    assert!(alone.parts().is_empty());
    let alone = prepare_load_error(SharedLoadFailure::from(other), Some(&memlock), no_explain);
    assert_eq!(alone.message, "prepare shared-network programs: create eBPF maps: boom");
}

#[path = "../build_gen.rs"]
#[allow(dead_code)]
mod build_gen;

/// BL7: the generated source, and the refusal without an object (after the config checks).
#[test]
fn bl7_built_in_object() {
    assert_eq!(build_gen::SHARED_NETWORK_OBJECT_FILE, "shared_network.o");
    assert!(build_gen::shared_network_object_source(false).contains("None"));
    let src = build_gen::shared_network_object_source(true);
    assert!(src.contains("align(8)") && src.contains("/shared_network.o") && src.contains("Some(&SHARED.0)"));
    let no_dir = || -> Result<crate::pin_dir::ReplacementPinDir, TcError> { panic!("no load without an object") };
    let e = prepare_shared_packet_rewrite_prod(&config(), None, &no_lpm, &no_dir).err().unwrap();
    assert_eq!(e.message, SHARED_OBJECT_UNAVAILABLE);
    let bad = SharedRewriteConfig { listener_port: 0, ..config() };
    let e = prepare_shared_packet_rewrite_prod(&bad, None, &no_lpm, &no_dir).err().unwrap();
    assert_eq!(e.message, "missing shared-network listener port");
}

/// BL8: shared_network_backend.go:125-235 and shared_network_policy_runtime.go:14-75, in order.
#[test]
fn bl8_population_order() {
    let (h, mut loader) = harness();
    let cfg = SharedRewriteConfig { policy: full_policy(), ..config() };
    let memlock_called = Cell::new(false);
    let lpm_scopes = RefCell::new(Vec::new());
    let lpm = |scope: &str, n: usize| -> Result<(), String> {
        lpm_scopes.borrow_mut().push(format!("{scope} {n}"));
        Ok(())
    };
    let mut b = prepare_shared_packet_rewrite(
        &cfg,
        &mut loader,
        &lpm,
        || {
            memlock_called.set(true);
            None
        },
        no_explain,
        no_icmp,
    )
    .expect("prepared");
    assert!(memlock_called.get());
    assert_eq!(
        *h.inputs.borrow(),
        Some(SharedMapInputs {
            capacity: cfg.map_capacity,
            include_source_mac: 1,
            exclude_source_mac: 2,
            bypass_ports: 1,
            force_ipv4: 1,
            force_ipv6: 1
        })
    );
    assert_eq!(
        lines(&h),
        [
            "load",
            // replaceDualStackCIDRPolicy: IPv6 first
            "is6 +fd00:1::/64",
            "is4 +192.168.1.0/24",
            "es6 +fd00:1::9/128",
            "es4 +192.168.1.9/32",
            "control enabled=0",
            "mac include 1",
            "mac exclude 2",
            "control enabled=0",
            // populateCompiledPolicyMaps: shared port, then the shared CIDR targets
            "port 1",
            "sf4 +8.8.8.8/32",
            "sf6 +2001:4860::8888/128",
            "sb4 +10.0.0.0/8",
            "sb4 +172.16.0.0/12",
            "control enabled=0",
        ]
    );
    assert_eq!(
        *lpm_scopes.borrow(),
        [
            "shared-network source CIDR 4",
            "shared packet-rewrite shared force IPv4 1",
            "shared packet-rewrite shared force IPv6 1",
            "shared packet-rewrite shared bypass IPv4 2",
        ]
    );
    let last = *h.writes.borrow().last().unwrap();
    for f in [
        flag::INCLUDE_SOURCE,
        flag::EXCLUDE_SOURCE,
        flag::INCLUDE_SOURCE_MAC,
        flag::EXCLUDE_SOURCE_MAC,
        flag::BYPASS_IPV4,
        flag::BYPASS_FLOW_CACHE,
        flag::FORCE_INTERCEPT_IPV4,
    ] {
        assert_ne!(last.flags & f, 0, "flag {f:#x}");
    }
    assert_eq!(last.flags & flag::BYPASS_IPV6, 0);
    assert_eq!((b.policy.bypass_ipv4_count, b.policy.bypass_ipv6_count), (2, 0));
    assert_eq!(b.bypass, cfg.policy.shared_initial_bypass);
    assert!(!b.is_closed() && !h.dropped.get());
    assert_eq!((b.ingress_program_fd(), b.egress_program_fd()), (11, 12));
    b.enable().unwrap();
    assert_eq!(h.writes.borrow().last().unwrap().enabled, 1);
}

/// BL8: the checks come before the load (nothing loaded for a bad config).
#[test]
fn bl8_checks_before_load() {
    let (h, mut loader) = harness();
    let bad = SharedRewriteConfig { redirect_ipv4: None, ..config() };
    let e = prepare_shared_packet_rewrite(&bad, &mut loader, &no_lpm, || None, no_explain, no_icmp).err().unwrap();
    assert_eq!(e.message, "missing shared-network redirect address");
    assert!(lines(&h).is_empty());
}

/// BL9: shared_network_backend.go:210-245: a failure after the load closes the backend.
#[test]
fn bl9_failure_closes() {
    let (h, mut loader) = harness();
    loader.fake.as_mut().unwrap().fail_mac = Some(true);
    let cfg = SharedRewriteConfig { policy: full_policy(), ..config() };
    let e = prepare_shared_packet_rewrite(&cfg, &mut loader, &no_lpm, || None, no_explain, no_icmp).err().unwrap();
    assert_eq!(e.message, "populate shared-network include source MAC policy: boom");
    let l = lines(&h);
    assert_eq!(l[l.len() - 2..], ["mac include 1".to_owned(), "control enabled=0".to_owned()]);
    assert!(h.dropped.get(), "the runtime is closed");
    // the LPM gate refusing the source CIDR: nothing written, closed
    let (h, mut loader) = harness();
    let refuse = |s: &str, _: usize| -> Result<(), String> { Err(format!("{s} refused")) };
    let e = prepare_shared_packet_rewrite(&cfg, &mut loader, &refuse, || None, no_explain, no_icmp).err().unwrap();
    assert_eq!((e.kind, e.message.as_str()), (TcErrorKind::LpmRefused, "shared-network source CIDR refused"));
    assert_eq!(lines(&h), ["load", "control enabled=0"]);
    assert!(h.dropped.get());
    // a failed load: nothing to close, the prepare error
    let (h, mut loader) = harness();
    loader.fail = Some(TcError::kernel("create eBPF maps: x").into());
    let e = prepare_shared_packet_rewrite(&config(), &mut loader, &no_lpm, || None, no_explain, no_icmp).err().unwrap();
    assert_eq!(e.message, "prepare shared-network programs: create eBPF maps: x");
    assert_eq!(lines(&h), ["load"]);
}

/// BL9: shared_network_backend.go:232-235 `initialize shared-network control: <e>`.
#[test]
fn bl9_initialize_control_error() {
    let (h, mut loader) = harness();
    loader.fake.as_mut().unwrap().control.fail = true;
    // no source policy: initializeSourceCIDRPolicy still publishes the flags (its own error first)
    let e = prepare_shared_packet_rewrite(&config(), &mut loader, &no_lpm, || None, no_explain, no_icmp).err().unwrap();
    assert_eq!(e.message, "cannot allocate memory");
    assert!(h.dropped.get());
}

/// BL10: shared_network_policy_runtime.go:77-89.
#[test]
fn bl10_mac_batch() {
    assert_eq!(mac_key(&[1, 2, 3, 4, 5, 6]), [1, 2, 3, 4, 5, 6, 0, 0]);
    // an empty list writes nothing (no syscall on this non-map descriptor)
    let fd = MapFd::from_owned(OwnedFd::from(File::open("/dev/null").unwrap()));
    assert_eq!(populate_shared_mac_policy(&fd, &[]), Ok(()));
    // a write on a non-map descriptor fails through updateMapBatch's wording
    assert!(populate_shared_mac_policy(&fd, &[[2, 0, 0, 0, 0, 1]]).is_err());
}

/// BL11: shared_network_backend.go:218-224.
#[test]
fn bl11_policy_targets() {
    let i = SharedMapInputs { force_ipv4: 3, ..Default::default() };
    let plan = shared_maps_plan(&i);
    let names: Vec<&str> = plan.maps.keys().map(String::as_str).collect();
    let t = shared_policy_targets(&null_fds(&names), &plan.maps).unwrap();
    assert!(t.uid.is_none() && t.macs.iter().all(Option::is_none));
    let port = |m: TcPortMap| PORT_TARGETS.iter().position(|(x, _)| *x == m).unwrap();
    assert!(t.ports[port(TcPortMap::Shared)].is_some());
    assert!(t.ports[port(TcPortMap::Local)].is_none());
    for (i, (m, _)) in CIDR_TARGETS.iter().enumerate() {
        let shared = matches!(
            m,
            TcCidrMap::SharedForce4 | TcCidrMap::SharedForce6 | TcCidrMap::SharedBypass4 | TcCidrMap::SharedBypass6
        );
        assert_eq!(t.cidrs[i].is_some(), shared, "{m:?}");
    }
    let f4 = CIDR_TARGETS.iter().position(|(m, _)| *m == TcCidrMap::SharedForce4).unwrap();
    assert_eq!(t.cidrs[f4].as_ref().unwrap().max_entries, 3);
    let b6 = CIDR_TARGETS.iter().position(|(m, _)| *m == TcCidrMap::SharedBypass6).unwrap();
    assert_eq!(t.cidrs[b6].as_ref().unwrap().max_entries, 65536);
}

/// BL12: shared_network_backend.go:425-449, 505-551.
#[test]
fn bl12_close() {
    let (h, mut loader) = harness();
    let mut b = prepare_shared_packet_rewrite(&config(), &mut loader, &no_lpm, || None, no_explain, no_icmp).unwrap();
    b.enable().unwrap();
    let before = h.writes.borrow().len();
    b.close().unwrap();
    assert_eq!(h.writes.borrow().len(), before + 1);
    assert_eq!(h.writes.borrow().last().unwrap().enabled, 0);
    assert!(h.dropped.get() && b.is_closed() && b.state.is_closed());
    assert_eq!((b.ingress_program_fd(), b.egress_program_fd()), (-1, -1));
    b.close().unwrap();
    assert_eq!(h.writes.borrow().len(), before + 1, "a second close writes nothing");
    assert_eq!(b.enable().err().unwrap().kind, TcErrorKind::Closed);
    assert_eq!(b.disable(), Ok(()));
}

/// A stand-in for `b.icmpEchoReply` (shared_network_backend.go:84): shared reply fds 43/44 by
/// framing, local -1 (the shared prepare passes `localIPv6Enabled=false` and no local force),
/// counters 200 + index, a recorded close (into the harness log) and an optional close error.
struct FakeIcmp {
    closes: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    close_err: Option<TcError>,
}

impl IcmpPrograms for FakeIcmp {
    fn local_reply_program_fd(&self, _: LinkFraming) -> i32 {
        -1
    }
    fn shared_reply_program_fd(&self, framing: LinkFraming) -> i32 {
        match framing {
            LinkFraming::Ethernet => 43,
            LinkFraming::RawIp => 44,
            LinkFraming::Other => -1,
        }
    }
    fn stat(&self, index: u32) -> Result<u64, TcError> {
        Ok(200 + u64::from(index))
    }
    fn close(&self) -> Result<(), TcError> {
        self.closes.lock().unwrap().push("icmp close".into());
        self.close_err.clone().map_or(Ok(()), Err)
    }
    fn runtime_resources(&self) -> crate::runtime_resources::RuntimeResources {
        Default::default()
    }
}

type Closes = std::sync::Arc<std::sync::Mutex<Vec<String>>>;

fn fake_icmp(closes: &Closes, close_err: Option<TcError>) -> Box<dyn IcmpPrograms> {
    Box::new(FakeIcmp { closes: closes.clone(), close_err })
}

fn icmp_config() -> SharedRewriteConfig {
    let policy = CompiledPolicy {
        shared_force: DualStackCidrPrefixes { ipv4: vec![p("198.18.0.0/15")], ipv6: vec![p("fc00::/18")] },
        shared_echo_reply: DualStackCidrPrefixes { ipv4: vec![p("198.18.0.0/16")], ipv6: vec![] },
        local_force: DualStackCidrPrefixes { ipv4: vec![p("10.0.0.0/8")], ipv6: vec![] },
        ..CompiledPolicy::default()
    };
    SharedRewriteConfig { icmp_echo_reply: true, policy, ..config() }
}

/// SI1 — shared_network_backend.go:236; shared_network_icmp_echo_reply_test.go:58-74: without
/// `ICMPEchoReply` the responder is not prepared (`no_icmp` panics), not enabled, fd -1.
#[test]
fn si1_without_icmp_echo_reply_nothing_more_is_prepared() {
    let (_h, mut loader) = harness();
    let b = prepare_shared_packet_rewrite(&config(), &mut loader, &no_lpm, || None, no_explain, no_icmp).unwrap();
    assert!(!b.icmp_echo_reply_enabled());
    assert_eq!(b.icmp_echo_shared_reply_program_fd(LinkFraming::Ethernet), -1);
    assert_eq!(b.icmp_echo_stat(core_ebpf_abi::icmp::STAT_REPLY).unwrap_err().kind, TcErrorKind::Closed);
}

/// SI2 — shared_network_backend.go:236-240; shared_network_icmp_echo_reply_test.go:40-56: after the
/// last control publish (`initialize shared-network control`), once, with `redirectIPv4.IsValid(),
/// false, redirectIPv6.IsValid()` and only `sharedForce` / `sharedEchoReply` of the policy; the
/// backend keeps the responder.
#[test]
fn si2_icmp_echo_reply_prepared_last_with_the_shared_inputs() {
    let (h, mut loader) = harness();
    let closes = Closes::default();
    let cfg = icmp_config();
    let seen = RefCell::new(Vec::new());
    let b = prepare_shared_packet_rewrite(
        &cfg,
        &mut loader,
        &no_lpm,
        || None,
        no_explain,
        |inputs| {
            seen.borrow_mut().push((inputs.clone(), lines(&h).iter().filter(|x| x.starts_with("control")).count()));
            Ok(fake_icmp(&closes, None))
        },
    )
    .unwrap();
    let seen = seen.into_inner();
    assert_eq!(seen.len(), 1, "prepared once");
    let (inputs, controls_before) = &seen[0];
    assert_eq!(*controls_before, 3, "after the three flag publishes, initialize control last");
    assert_eq!((inputs.ipv4, inputs.local_ipv6, inputs.shared_ipv6), (true, false, false));
    assert_eq!(inputs.policy.shared_force, cfg.policy.shared_force);
    assert_eq!(inputs.policy.shared_echo_reply, cfg.policy.shared_echo_reply);
    assert!(inputs.policy.local_force.ipv4.is_empty(), "only sharedForce / sharedEchoReply");
    assert!(b.icmp_echo_reply_enabled());
    assert_eq!(b.icmp_echo_shared_reply_program_fd(LinkFraming::Ethernet), 43);
    assert_eq!(b.icmp_echo_shared_reply_program_fd(LinkFraming::RawIp), 44);

    // redirectIPv6.IsValid() alone
    let (_h6, mut loader6) = harness();
    let cfg6 = SharedRewriteConfig { redirect_ipv4: None, redirect_ipv6: Some(p("fd00:7f::/64")), ..icmp_config() };
    let mut flags = None;
    prepare_shared_packet_rewrite(
        &cfg6,
        &mut loader6,
        &no_lpm,
        || None,
        no_explain,
        |i| {
            flags = Some((i.ipv4, i.local_ipv6, i.shared_ipv6));
            Ok(fake_icmp(&closes, None))
        },
    )
    .unwrap();
    assert_eq!(flags, Some((false, false, true)));
}

/// SI3 — shared_network_backend.go:241-244; shared_network_icmp_echo_reply_test.go:76-96: the
/// responder's error closes the backend (one disable write, the runtime dropped) and is returned as
/// is, not joined with the close.
#[test]
fn si3_icmp_echo_reply_error_closes_the_backend() {
    let (h, mut loader) = harness();
    let refusal = TcError::invalid("ICMP echo reply requires a configured force-intercept prefix");
    let e = prepare_shared_packet_rewrite(
        &icmp_config(),
        &mut loader,
        &no_lpm,
        || None,
        no_explain,
        |_| Err(refusal.clone()),
    )
    .err()
    .unwrap();
    assert_eq!(e, refusal);
    let l = lines(&h);
    // three flag publishes then Close's disable
    assert_eq!(l.iter().filter(|x| x.starts_with("control")).count(), 4);
    assert_eq!(h.writes.borrow().last().unwrap().enabled, 0);
    assert!(h.dropped.get());
}

/// SI4 — shared_network_backend.go:505-522: Close disables and drops the runtime, then closes the
/// responder and joins its error; the responder is dropped (not enabled, fd -1) and a second Close
/// closes nothing.
#[test]
fn si4_close_closes_the_responder_after_the_runtime_and_joins() {
    let (h, mut loader) = harness();
    let closes = Closes::default();
    let mut b = prepare_shared_packet_rewrite(
        &icmp_config(),
        &mut loader,
        &no_lpm,
        || None,
        no_explain,
        |_| Ok(fake_icmp(&closes, Some(TcError::kernel("icmp gone")))),
    )
    .unwrap();
    let before = h.writes.borrow().len();
    let e = b.close().unwrap_err();
    assert_eq!(e.message, "icmp gone");
    assert_eq!(h.writes.borrow().len(), before + 1);
    assert!(h.dropped.get() && b.is_closed());
    assert_eq!(*closes.lock().unwrap(), vec!["icmp close".to_owned()]);
    assert!(!b.icmp_echo_reply_enabled());
    assert_eq!(b.icmp_echo_shared_reply_program_fd(LinkFraming::Ethernet), -1);
    assert_eq!(b.close(), Ok(()));
    assert_eq!(closes.lock().unwrap().len(), 1, "a second close closes nothing");

    // a responder that closes cleanly: Close answers nothing
    let (_h2, mut loader2) = harness();
    let mut ok = prepare_shared_packet_rewrite(
        &icmp_config(),
        &mut loader2,
        &no_lpm,
        || None,
        no_explain,
        |_| Ok(fake_icmp(&closes, None)),
    )
    .unwrap();
    assert_eq!(ok.close(), Ok(()));
    assert_eq!(closes.lock().unwrap().len(), 2);
}

/// SI5 — shared_network_backend.go:607-630; icmp_echo_reply_backend.go:225-228: the counters are
/// the responder's by stat index; `errBackendClosed` once it is gone.
#[test]
fn si5_icmp_counters_are_the_responders() {
    use core_ebpf_abi::icmp::{STAT_PASS_THROUGH, STAT_REPLY, STAT_REWRITE_FAILURE};
    let (_h, mut loader) = harness();
    let closes = Closes::default();
    let mut b = prepare_shared_packet_rewrite(
        &icmp_config(),
        &mut loader,
        &no_lpm,
        || None,
        no_explain,
        |_| Ok(fake_icmp(&closes, None)),
    )
    .unwrap();
    assert_eq!(b.icmp_echo_stat(STAT_REPLY), Ok(200 + u64::from(STAT_REPLY)));
    assert_eq!(b.icmp_echo_stat(STAT_PASS_THROUGH), Ok(200 + u64::from(STAT_PASS_THROUGH)));
    assert_eq!(b.icmp_echo_stat(STAT_REWRITE_FAILURE), Ok(200 + u64::from(STAT_REWRITE_FAILURE)));
    b.close().unwrap();
    assert_eq!(b.icmp_echo_stat(STAT_REPLY).unwrap_err().kind, TcErrorKind::Closed);
}

/// SI8 (decision, module docs) — a build without the ICMP echo-reply object refuses
/// `ICMPEchoReply` after the checks and before any load (no pin directory is created); the checks
/// still come first.
#[test]
fn si8_missing_icmp_object_refused_before_any_load() {
    let pin_dir_calls = Cell::new(0);
    let pin_dir = || -> Result<crate::pin_dir::ReplacementPinDir, TcError> {
        pin_dir_calls.set(pin_dir_calls.get() + 1);
        Err(TcError::invalid("no pin directory in this test"))
    };
    let object: &[u8] = b"not loaded";
    let e = prepare_shared_packet_rewrite_with_objects(&icmp_config(), Some(object), None, &no_lpm, &pin_dir)
        .err()
        .unwrap();
    assert_eq!(e.message, SHARED_ICMP_ECHO_REPLY_UNAVAILABLE);
    assert_eq!(pin_dir_calls.get(), 0, "refused before any load");
    // the config checks first
    let bad = SharedRewriteConfig { listener_port: 0, ..icmp_config() };
    let e = prepare_shared_packet_rewrite_with_objects(&bad, Some(object), None, &no_lpm, &pin_dir).err().unwrap();
    assert_ne!(e.message, SHARED_ICMP_ECHO_REPLY_UNAVAILABLE);
    // without ICMPEchoReply the missing ICMP object is not a refusal (the load goes on)
    let e = prepare_shared_packet_rewrite_with_objects(&config(), Some(object), None, &no_lpm, &pin_dir).err().unwrap();
    assert_eq!(e.message, "no pin directory in this test");
    assert_eq!(pin_dir_calls.get(), 1);
}

/// `SharedControlRaw` is the 40-byte value the object reads.
#[test]
fn control_value_layout() {
    assert_eq!(std::mem::size_of::<SharedControlRaw>(), 40);
}

/// BL1–BL5, BL8 over the kernel: the built-in object takes the plan, the classifiers load and
/// the population lands in the maps (privileged job; skipped without KITE_EBPF_PRIV=1; the
/// built-in object or the loader fixture, never skipped for want of the object).
#[test]
#[ignore]
fn bl_prepare_over_the_kernel() {
    if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
        eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs root)");
        return;
    }
    let object = privileged_shared_network_object();
    let pin = || crate::pin_dir::ReplacementPinDir::create();
    let cfg = SharedRewriteConfig { policy: full_policy(), ..config() };
    let mut b = prepare_shared_packet_rewrite_prod(&cfg, Some(object), &crate::process_lpm_check, &pin).unwrap();
    assert!(b.ingress_program_fd() >= 0 && b.egress_program_fd() >= 0);
    let rt = b.runtime().unwrap();
    let fd = rt.map_fd("shared_control").unwrap().unwrap();
    let mut raw = SharedControlRaw::default();
    fd.lookup(&0u32, &mut raw).unwrap();
    assert_eq!(raw.0.listener_port, 7891);
    assert_ne!(raw.0.flags & flag::INCLUDE_SOURCE_MAC, 0);
    let names: Vec<String> = rt.map_names().map(str::to_owned).collect();
    assert_eq!(names.len(), shared_maps_plan(&SharedMapInputs::new(cfg.map_capacity, &cfg.policy)).maps.len());
    b.enable().unwrap();
    b.close().unwrap();
    assert!(b.is_closed());
}

/// JB4 over the kernel (B6 SE6): sing-ebpf c897f17 `shared_network_flow.go::sharedStat (544-566)`
/// on the built-in object's per-CPU `shared_stats`: every counter of a fresh backend reads 0; a
/// counter is the sum of its per-CPU values (wrapping as Go's uint64); an index past the map is
/// an error (privileged job; skipped without KITE_EBPF_PRIV=1; the built-in object or the
/// loader fixture, never skipped for want of the object).
#[test]
#[ignore]
fn jb4_shared_stat_sums_per_cpu_values_over_the_kernel() {
    use crate::shared_backend_ops::SharedFlowRuntime;
    if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
        eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs root)");
        return;
    }
    let object = privileged_shared_network_object();
    let pin = || crate::pin_dir::ReplacementPinDir::create();
    let mut b = prepare_shared_packet_rewrite_prod(&config(), Some(object), &crate::process_lpm_check, &pin).unwrap();
    let rt = b.runtime().unwrap();
    for index in 0..SHARED_STAT_COUNT {
        assert_eq!(rt.shared_stat(index).unwrap(), 0, "stat {index}");
    }
    let fd = rt.map_fd("shared_stats").unwrap().unwrap();
    // SAFETY: `fd` stays open for the borrow.
    let owned = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd.raw()) }.try_clone_to_owned().unwrap();
    let data = aya::maps::MapData::from_fd(owned).unwrap();
    let mut array = aya::maps::PerCpuArray::<_, u64>::try_from(aya::maps::Map::PerCpuArray(data)).unwrap();
    let cpus = aya::util::nr_cpus().unwrap().get() as usize;
    let values: Vec<u64> = (1..=cpus as u64).collect();
    let total: u64 = values.iter().sum();
    array.set(1, aya::maps::PerCpuValues::try_from(values).unwrap(), 0).unwrap();
    assert_eq!(rt.shared_stat(1).unwrap(), total);
    assert_eq!(rt.shared_stat(0).unwrap(), 0);
    if cpus > 1 {
        let mut wrap = vec![0u64; cpus];
        wrap[0] = u64::MAX;
        wrap[1] = 2;
        array.set(0, aya::maps::PerCpuValues::try_from(wrap).unwrap(), 0).unwrap();
        assert_eq!(rt.shared_stat(0).unwrap(), 1, "Go's uint64 sum wraps");
    }
    assert!(rt.shared_stat(SHARED_STAT_COUNT).is_err());
    drop(array);
    b.close().unwrap();
}

/// Test support `privileged_shared_network_object`: an 8-byte aligned little-endian ELF, the
/// built-in object when the build has one (no upstream counterpart).
#[test]
fn privileged_object_is_an_aligned_elf() {
    let bytes = privileged_shared_network_object();
    assert_eq!(bytes.as_ptr() as usize % 8, 0);
    assert_eq!(&bytes[..4], b"\x7fELF");
    assert_eq!(bytes[5], 1, "little endian");
    if let Some(built_in) = built_in_shared_network_object() {
        assert_eq!(bytes.as_ptr(), built_in.as_ptr());
    }
}

/// Test support `privileged_shared_network_object_source` (no upstream counterpart): prints the
/// source of the object the privileged tests load (the privileged-tc job runs this with
/// `--nocapture`, so its log says which one), and pins it. With `CORE_EBPF_TC_OBJ_DIR` naming a
/// directory at run time (the job that built it, or downloaded the bpf-objects artifact) the
/// object is the embedded one and equals that directory's `shared_network.o`; without a built-in
/// object it is the loader fixture byte for byte.
#[test]
fn po_privileged_object_source_is_reported() {
    let source = privileged_shared_network_object_source();
    let bytes = privileged_shared_network_object();
    let tc = crate::prepare_prod::built_in_tc_objects().is_some();
    eprintln!(
        "privileged shared_network.o source: {source}; {} bytes; TC objects (tc.o, …) built in: {tc}",
        bytes.len()
    );
    let dir = std::env::var_os("CORE_EBPF_TC_OBJ_DIR").filter(|v| !v.is_empty());
    match (built_in_shared_network_object(), dir) {
        (Some(built_in), Some(dir)) => {
            let file = std::path::Path::new(&dir).join("shared_network.o");
            let on_disk = std::fs::read(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
            assert_eq!(built_in, &on_disk[..], "embedded object differs from {}", file.display());
            assert!(source.starts_with("built object"), "{source}");
            assert!(tc, "CORE_EBPF_TC_OBJ_DIR set but no TC objects built in");
        }
        (Some(_), None) => assert!(source.starts_with("built object"), "{source}"),
        (None, dir) => {
            assert!(dir.is_none(), "CORE_EBPF_TC_OBJ_DIR set at run time but no shared_network.o built in");
            assert!(source.starts_with("loader fixture"), "{source}");
            assert_eq!(bytes, &include_bytes!("../../loader/tests/fixtures/shared_network.o")[..]);
        }
    }
}

/// BL1/BL3/BL4 against the built-in object (unprivileged): both plans fit the object — every
/// planned map and section is there (`eBPF object is missing map / program section`).
#[test]
fn bl_plans_fit_the_built_in_object() {
    let Some(object) = built_in_shared_network_object() else {
        eprintln!("skipped: no shared_network.o in CORE_EBPF_TC_OBJ_DIR");
        return;
    };
    let i = SharedMapInputs::new(SharedMapCapacity { proxy: 32768, bypass: 16384 }, &full_policy());
    core_ebpf_loader::rewrite::rewrite(object, &shared_maps_plan(&i)).expect("maps plan");
    core_ebpf_loader::rewrite::rewrite(object, &shared_programs_plan(&i)).expect("programs plan");
}

fn prepared() -> (Harness, SharedRewriteBackend<Fake>) {
    let (h, mut loader) = harness();
    let b = prepare_shared_packet_rewrite(&config(), &mut loader, &no_lpm, || None, no_explain, no_icmp).unwrap();
    h.log.borrow_mut().clear();
    (h, b)
}

fn pass(list: &[&str]) -> Vec<core_ebpf_config::policy::CidrDecision> {
    list.iter()
        .map(|s| core_ebpf_config::policy::CidrDecision {
            prefix: p(s),
            action: core_ebpf_config::policy::Decision::PASS,
            echo_reply: false,
        })
        .collect()
}

/// BL13: shared_network_policy_runtime.go:91-128, 160-168.
#[test]
fn bl13_update_destination_decisions() {
    let (h, mut b) = prepared();
    assert!(b.update_destination_decisions(&pass(&["10.0.0.0/8", "fd00::/8"]), &no_lpm).unwrap());
    assert_eq!(lines(&h), ["b6 +fd00::/8", "b4 +10.0.0.0/8", "control enabled=0"]);
    let flags = h.writes.borrow().last().unwrap().flags;
    assert_ne!(flags & flag::BYPASS_IPV4, 0);
    assert_ne!(flags & flag::BYPASS_IPV6, 0);
    assert_ne!(flags & flag::BYPASS_FLOW_CACHE, 0);
    assert_eq!(b.bypass_cidr_count(), (1, 1));
    // the same policy again: nothing moves, the flags are still published
    h.log.borrow_mut().clear();
    assert!(!b.update_destination_decisions(&pass(&["10.0.0.0/8", "fd00::/8"]), &no_lpm).unwrap());
    assert_eq!(lines(&h), ["control enabled=0"]);
    // removing IPv4 only: the cache flag stays (SP3)
    h.log.borrow_mut().clear();
    assert!(b.update_destination_decisions(&pass(&["fd00::/8"]), &no_lpm).unwrap());
    assert_eq!(lines(&h), ["b4 -10.0.0.0/8", "control enabled=0"]);
    let flags = h.writes.borrow().last().unwrap().flags;
    assert_eq!(flags & flag::BYPASS_IPV4, 0);
    assert_ne!(flags & flag::BYPASS_FLOW_CACHE, 0);
    assert_eq!(b.bypass_cidr_count(), (0, 1));
}

/// BL13: the gate, the capacity and the usable check come before any write.
#[test]
fn bl13_checks_before_writes() {
    let (h, mut b) = prepared();
    let refuse = |s: &str, _: usize| -> Result<(), String> { Err(format!("{s} refused")) };
    let e = b.update_destination_decisions(&pass(&["10.0.0.0/8"]), &refuse).unwrap_err();
    assert_eq!((e.kind, e.message.as_str()), (TcErrorKind::LpmRefused, "shared-network bypass CIDR refused"));
    let many: Vec<String> = (0..=65536u32).map(|i| format!("fd00:{:x}:{:x}::/64", i >> 16, i & 0xffff)).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let e = b.update_destination_decisions(&pass(&many), &no_lpm).unwrap_err();
    assert_eq!(e.message, "shared-network bypass CIDR policy exceeds eBPF map capacity");
    assert!(lines(&h).is_empty());
    h.log.borrow_mut().clear();
    b.close().unwrap();
    h.log.borrow_mut().clear();
    let e = b.update_destination_decisions(&pass(&["10.0.0.0/8"]), &no_lpm).unwrap_err();
    assert_eq!(e.kind, TcErrorKind::Closed);
    assert!(lines(&h).is_empty());
}

/// BL14: shared_network_policy_runtime.go:129-158: a failed publish puts everything back.
#[test]
fn bl14_failed_publish_puts_back() {
    let (h, mut b) = prepared();
    let flags_before = b.state.control().flags;
    b.runtime().unwrap().control.fail = true;
    let e = b.update_destination_decisions(&pass(&["10.0.0.0/8"]), &no_lpm).unwrap_err();
    assert_eq!(e.message, "cannot allocate memory");
    assert_eq!(lines(&h), ["b4 +10.0.0.0/8", "control enabled=0", "b4 -10.0.0.0/8"]);
    assert_eq!(b.state.control().flags, flags_before);
    assert_eq!(b.bypass_cidr_count(), (0, 0));
    assert!(b.bypass.ipv4.is_empty());
    assert!(!b.requires_rebuild());
}

/// BL14: a failed put-back invalidates with both errors.
#[test]
fn bl14_failed_put_back_invalidates() {
    let (_h, mut b) = prepared();
    {
        let rt = b.runtime().unwrap();
        rt.control.fail = true;
        rt.bypass[0].fail_delete = true;
    }
    let e = b.update_destination_decisions(&pass(&["10.0.0.0/8"]), &no_lpm).unwrap_err();
    assert!(b.requires_rebuild());
    assert_eq!(e.kind, TcErrorKind::RebuildRequired);
    assert!(e.message.contains("cannot allocate memory"), "{}", e.message);
    assert!(
        e.message.contains("rollback bypass CIDR maps: update shared-network IPv4 bypass CIDR map: "),
        "{}",
        e.message
    );
    assert!(e.message.contains("shared-network backend requires rebuild after failed bypass CIDR policy rollback"));
    assert_eq!(b.bypass_cidr_count(), (0, 0), "the record stays at the old policy");
}

/// BL15: shared_network_policy_runtime.go:180-234.
#[test]
fn bl15_update_host_addresses() {
    let (h, mut b) = prepared();
    let a4: std::net::IpAddr = "192.168.1.1".parse().unwrap();
    let a6: std::net::IpAddr = "fd00::1".parse().unwrap();
    b.update_host_addresses(&[a4, a6]).unwrap();
    assert_eq!(lines(&h), ["h6 +fd00::1/128", "h4 +192.168.1.1/32", "control enabled=0"]);
    let flags = h.writes.borrow().last().unwrap().flags;
    assert_ne!(flags & flag::HOST_IPV4, 0);
    assert_ne!(flags & flag::HOST_IPV6, 0);
    assert_eq!(flags & flag::BYPASS_FLOW_CACHE, 0, "host flags alone do not need the cache (SP4)");
    assert_eq!(b.policy.host_ipv4, vec![p("192.168.1.1/32")]);
    // a failed put-back names the host maps
    {
        let rt = b.runtime().unwrap();
        rt.control.fail = true;
        rt.host[0].fail_delete = true;
    }
    let a4b: std::net::IpAddr = "192.168.1.2".parse().unwrap();
    // (the forward move only adds, so it is the put-back's delete that fails)
    let e = b.update_host_addresses(&[a4, a4b, a6]).unwrap_err();
    assert!(e.message.contains("shared-network backend requires rebuild after failed host address policy rollback"));
    assert!(e.message.contains("rollback host address maps: "), "{}", e.message);
}

/// BL16: shared_network_policy_runtime.go:170-178 (also after Prepare's initial bypass).
#[test]
fn bl16_bypass_cidr_count() {
    let (h, mut loader) = harness();
    let cfg = SharedRewriteConfig { policy: full_policy(), ..config() };
    let b = prepare_shared_packet_rewrite(&cfg, &mut loader, &no_lpm, || None, no_explain, no_icmp).unwrap();
    assert_eq!(b.bypass_cidr_count(), (2, 0));
    drop(h);
}

/// SH4 — shared_network_backend.go:287 `runtimeState.mapMetadata = mapMetadataFromOverrides(..)`,
/// :355 (the fallback bypass tries as configured policy); runtime_resources.go:118: the runtime
/// keeps the metadata it was loaded with and reports every map by C name; without loaded
/// classifiers it reports no program.
#[test]
fn sh4_aya_runtime_keeps_the_loaded_metadata() {
    use crate::owner_resources::RuntimeInfos;
    let i = SharedMapInputs { force_ipv4: 1, ..Default::default() };
    let plan = shared_maps_plan(&i);
    let names: Vec<&str> = plan.maps.keys().map(String::as_str).collect();
    let rt = AyaSharedRuntime::from_maps(null_fds(&names), &plan.maps, None).expect("all maps");
    assert!(rt.map_metadata().is_empty(), "nothing recorded before the load sets it");
    let rt = rt.with_map_metadata(shared_map_metadata(&i));
    let md = rt.map_metadata();
    assert_eq!(md, shared_map_metadata(&i));
    assert_eq!(md["shared_bypass_ipv4"], MapMetadata::CONFIGURED_POLICY);
    assert_eq!(md["shared_force4"], MapMetadata::CONFIGURED_POLICY);
    let infos = rt.runtime_infos();
    assert!(infos.programs.is_empty());
    let mut reported: Vec<&str> = infos.maps.iter().map(|(n, _)| n.as_str()).collect();
    reported.sort_unstable();
    assert_eq!(reported, names);
}

//! A3 R1–R9 (sing-ebpf 57b271b internal/core/cgroup_backend.go:152-213), one test each.

use super::*;
use std::cell::RefCell;

struct Probes {
    helper: Result<(), String>,
    cookie: Result<u64, String>,
    marks: Result<Vec<MarkMatch>, String>,
    lpm: Result<(), String>,
    root: Result<String, String>,
    calls: RefCell<Vec<String>>,
}

impl Default for Probes {
    fn default() -> Self {
        Probes {
            helper: Ok(()),
            cookie: Ok(77),
            marks: Ok(vec![]),
            lpm: Ok(()),
            root: Ok("/sys/fs/cgroup".into()),
            calls: RefCell::new(vec![]),
        }
    }
}

impl CgroupPrepareProbes for Probes {
    fn probe_netns_cookie_helper(&self) -> Result<(), String> {
        self.calls.borrow_mut().push("helper".into());
        self.helper.clone()
    }
    fn read_netns_cookie(&self) -> Result<u64, String> {
        self.calls.borrow_mut().push("cookie".into());
        self.cookie.clone()
    }
    fn prepare_bypass_marks(&self, rules: &[MarkMatch], udp: bool, v6: bool) -> Result<Vec<MarkMatch>, String> {
        self.calls.borrow_mut().push(format!("marks:{}:{udp}:{v6}", rules.len()));
        self.marks.clone()
    }
    fn check_lpm(&self, scope: &str, entries: usize) -> Result<(), String> {
        self.calls.borrow_mut().push(format!("lpm:{scope}:{entries}"));
        self.lpm.clone()
    }
    fn detect_cgroup2_root(&self) -> Result<String, String> {
        self.calls.borrow_mut().push("root".into());
        self.root.clone()
    }
}

const CAP: CgroupCapacity =
    CgroupCapacity { tcp_redirect: 1024, udp_redirect: 1024, udp_peer: 1024, udp_flow: 1024, socket_bypass: 1024 };

fn config() -> CgroupPrepareConfig {
    CgroupPrepareConfig {
        path: "/dev/cg2".into(),
        redirect_ipv4: Some(Prefix::must("127.64.3.4/10")),
        capacity: CAP,
        udp_timeout_ns: 300_000_000_000,
        ..Default::default()
    }
}

fn err(c: &CgroupPrepareConfig, p: &Probes) -> String {
    prepare_cgroup_checks(c, p).unwrap_err().message
}

// cgroup_policy_runtime.go:12-25
#[test]
fn r1_map_capacity_bounds() {
    assert!(validate_cgroup_map_capacity(&CAP).is_ok());
    let c = CgroupCapacity { udp_peer: 0, ..CAP };
    assert_eq!(validate_cgroup_map_capacity(&c).unwrap_err(), "invalid eBPF udp_peer map capacity: 0");
    let c = CgroupCapacity { socket_bypass: MAX_CONFIGURABLE_MAP_CAPACITY + 1, ..CAP };
    assert_eq!(validate_cgroup_map_capacity(&c).unwrap_err(), "invalid eBPF socket_bypass map capacity: 1048577");
    let c = CgroupCapacity { tcp_redirect: MAX_CONFIGURABLE_MAP_CAPACITY, ..CAP };
    assert!(validate_cgroup_map_capacity(&c).is_ok());
    // fixed order (decision): the first bad one in tcp, udp, peer, flow, bypass order
    let c = CgroupCapacity { tcp_redirect: 0, udp_flow: 0, ..CAP };
    let p = Probes::default();
    assert_eq!(err(&CgroupPrepareConfig { capacity: c, ..config() }, &p), "invalid eBPF tcp_redirect map capacity: 0");
    assert!(p.calls.borrow().is_empty(), "nothing probed before the capacity check");
}

// cgroup_netns.go:38-56, cgroup_backend.go:160-165
#[test]
fn r2_netns_filter() {
    let p = Probes::default();
    assert_eq!(prepare_cgroup_netns_filter(false, 5, &p), Ok(0));
    assert!(p.calls.borrow().is_empty());
    assert_eq!(prepare_cgroup_netns_filter(true, 5, &p), Ok(5));
    assert_eq!(*p.calls.borrow(), ["helper"]);
    assert_eq!(prepare_cgroup_netns_filter(true, 0, &p), Ok(77));
    let p = Probes { helper: Err("invalid argument".into()), ..Default::default() };
    assert_eq!(
        prepare_cgroup_netns_filter(true, 5, &p).unwrap_err(),
        "cgroup netns filter requires bpf_get_netns_cookie for socket-address programs (Linux 5.7+ or a backport): invalid argument"
    );
    let p = Probes { cookie: Err("protocol not available".into()), ..Default::default() };
    assert_eq!(
        prepare_cgroup_netns_filter(true, 0, &p).unwrap_err(),
        "cgroup netns filter requires SO_NETNS_COOKIE: protocol not available"
    );
    let p = Probes { cookie: Ok(0), ..Default::default() };
    assert_eq!(
        prepare_cgroup_netns_filter(true, 0, &p).unwrap_err(),
        "cgroup netns filter received a zero network namespace cookie"
    );
    // before the marks and the redirect checks
    let p = Probes { helper: Err("x".into()), ..Default::default() };
    let c = CgroupPrepareConfig { filter_netns: true, redirect_ipv4: None, ..config() };
    assert!(err(&c, &p).starts_with("cgroup netns filter requires bpf_get_netns_cookie"));
    assert_eq!(*p.calls.borrow(), ["helper"]);
}

// cgroup_backend.go:166-169
#[test]
fn r3_bypass_marks_prepared_before_redirects() {
    let p = Probes { marks: Err("invalid eBPF bypass mark: mask must be non-zero".into()), ..Default::default() };
    let c = CgroupPrepareConfig {
        bypass_marks: vec![MarkMatch { mark: 1, mask: 0 }],
        enable_udp: true,
        redirect_ipv4: Some(Prefix::must("8.8.8.0/24")),
        ..config()
    };
    assert_eq!(err(&c, &p), "invalid eBPF bypass mark: mask must be non-zero");
    assert_eq!(*p.calls.borrow(), ["marks:1:true:false"]);
    let m = vec![MarkMatch { mark: 0x10, mask: 0xff }];
    let p = Probes { marks: Ok(m.clone()), ..Default::default() };
    assert_eq!(prepare_cgroup_checks(&config(), &p).unwrap().bypass_marks, m);
}

// cgroup_backend.go:170-178
#[test]
fn r4_ipv4_redirect() {
    let p = Probes::default();
    let ok = prepare_cgroup_checks(&config(), &p).unwrap();
    assert_eq!(ok.redirect_ipv4, Some(Prefix::must("127.64.0.0/10")));
    let c = CgroupPrepareConfig { redirect_ipv4: Some(Prefix::must("fd00::1/64")), ..config() };
    assert_eq!(err(&c, &p), "invalid IPv4 eBPF redirect address: fd00::/64");
    let c = CgroupPrepareConfig { redirect_ipv4: Some(Prefix::must("10.0.0.0/16")), ..config() };
    assert!(err(&c, &p).starts_with("IPv4 eBPF redirect address must use a /8-/10 prefix in "));
}

// cgroup_backend.go:179-187
#[test]
fn r5_ipv6_redirect() {
    let p = Probes::default();
    let c = CgroupPrepareConfig { redirect_ipv6: Some(Prefix::must("fd12:3456:789a:1::5/64")), ..config() };
    assert_eq!(prepare_cgroup_checks(&c, &p).unwrap().redirect_ipv6, Some(Prefix::must("fd12:3456:789a:1::/64")));
    let c = CgroupPrepareConfig { redirect_ipv6: Some(Prefix::must("100.64.0.0/10")), ..config() };
    assert_eq!(err(&c, &p), "invalid IPv6 eBPF redirect address: 100.64.0.0/10");
    let c = CgroupPrepareConfig { redirect_ipv6: Some(Prefix::must("::ffff:100.64.0.0/106")), ..config() };
    assert_eq!(err(&c, &p), "invalid IPv6 eBPF redirect address: ::ffff:100.64.0.0/106");
    let c = CgroupPrepareConfig { redirect_ipv6: Some(Prefix::must("2001:db8::/64")), ..config() };
    assert_eq!(err(&c, &p), "invalid IPv6 eBPF redirect address: 2001:db8::/64");
}

// cgroup_backend.go:188-196
#[test]
fn r6_address_families() {
    let p = Probes::default();
    let c = CgroupPrepareConfig { redirect_ipv4: None, ..config() };
    assert_eq!(err(&c, &p), "missing eBPF redirect address");
    let c = CgroupPrepareConfig { enable_ipv6: true, ..config() };
    assert_eq!(err(&c, &p), "missing IPv6 eBPF redirect address");
    let c = CgroupPrepareConfig {
        redirect_ipv4: None,
        redirect_ipv6: Some(Prefix::must("fd00:1::/64")),
        enable_ipv6: false,
        ..config()
    };
    assert_eq!(err(&c, &p), "eBPF cgroup backend has no enabled address family");
    let c = CgroupPrepareConfig {
        redirect_ipv4: None,
        redirect_ipv6: Some(Prefix::must("fd00:1::/64")),
        enable_ipv6: true,
        ..config()
    };
    assert!(prepare_cgroup_checks(&c, &p).is_ok());
}

// cgroup_backend.go:197-203, redirect_address.go:16, :67-79
#[test]
fn r7_udp_timeout() {
    assert_eq!(cgroup_udp_timeout_seconds(5_000_000_000), Ok(5));
    assert_eq!(cgroup_udp_timeout_seconds(5_000_000_001), Ok(6));
    assert_eq!(
        cgroup_udp_timeout_seconds(4_999_999_999).unwrap_err(),
        "invalid local cgroup UDP timeout: 4.999999999s"
    );
    assert_eq!(cgroup_udp_timeout_seconds(-1).unwrap_err(), "invalid local cgroup UDP timeout: -1ns");
    let big = (u64::from(u32::MAX) + 1) as i64 * 1_000_000_000;
    assert_eq!(cgroup_udp_timeout_seconds(big).unwrap_err(), "local cgroup UDP timeout is too large: 1193046h28m16s");
    assert_eq!(cgroup_udp_timeout_seconds(i64::from(u32::MAX) * 1_000_000_000), Ok(u32::MAX));
    let p = Probes::default();
    let c = CgroupPrepareConfig { udp_timeout_ns: 1, enable_udp: false, ..config() };
    assert_eq!(prepare_cgroup_checks(&c, &p).unwrap().udp_timeout_seconds, 0);
    let c = CgroupPrepareConfig { udp_timeout_ns: 1, enable_udp: true, ..config() };
    assert_eq!(err(&c, &p), "invalid local cgroup UDP timeout: 1ns");
    let c = CgroupPrepareConfig { enable_udp: true, ..config() };
    assert_eq!(prepare_cgroup_checks(&c, &p).unwrap().udp_timeout_seconds, 300);
}

// cgroup_backend.go:204-207
#[test]
fn r8_uid_lpm_gate() {
    let p = Probes { lpm: Err("LPM refused".into()), ..Default::default() };
    let c = CgroupPrepareConfig { uid_entries: 3, ..config() };
    assert_eq!(err(&c, &p), "LPM refused");
    assert_eq!(p.calls.borrow().last().unwrap(), "lpm:UID:3");
    assert!(!p.calls.borrow().contains(&"root".to_string()));
}

// cgroup_backend.go:208-213
#[test]
fn r9_empty_path_is_detected_root() {
    let p = Probes::default();
    assert_eq!(prepare_cgroup_checks(&config(), &p).unwrap().path, "/dev/cg2");
    assert!(!p.calls.borrow().contains(&"root".to_string()));
    let c = CgroupPrepareConfig { path: String::new(), ..config() };
    assert_eq!(prepare_cgroup_checks(&c, &p).unwrap().path, "/sys/fs/cgroup");
    let p = Probes { root: Err("cgroup2 mount not found".into()), ..Default::default() };
    assert_eq!(err(&c, &p), "cgroup2 mount not found");
}

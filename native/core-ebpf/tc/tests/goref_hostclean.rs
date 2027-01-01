//! Differential test (V2-c): the delivery link's host-end check and clean-up (D20 `host_link_clean`,
//! D21 `clean_host_link` of `delivery.rs`) over the production kernel ([`ProdDeliveryKernel`])
//! against sing-ebpf @57b271b `runtime` `hostLinkClean` / `cleanHostLink`
//! (tc_delivery_host.go:64-151, with `eachTCDeliveryHostLinkState` and
//! `deleteTCDeliveryHostRoute`).
//!
//! `hostclean_matches_go` (root, `KITE_EBPF_PRIV=1`): in one fresh network namespace shared with
//! the driver, two twin veth pairs (`ga`/`gap` for Go, `gb`/`gbp` for Rust, the same hardware
//! addresses) get the same random foreign configuration: down, up without carrier or running;
//! IPv6 link-local generation on or off, or IPv6 off; IPv4 / IPv6 addresses; device, default (append) and
//! on-link gateway routes. The twins differ only in a tag in each address (second IPv4 octet,
//! second IPv6 group), which the driver's dump maps out. Once the namespace is settled, Go checks
//! and cleans `ga` while Rust checks and cleans `gb`; the answers (clean, changed, failed) and
//! afterwards both links' state (`RawFlags`, `OperState`) and every remaining address and route
//! (all tables, as `core.InterfaceAddresses` / `core.ListInterfaceRoutes` list them) must agree,
//! and a second check must agree again.
//!
//! The Go side is a test-only driver (`goref-delivery.test`, `CKDIFF=delivery`, commands
//! `hostclean`, `cleanhost`, `dump`) built outside this repository from a sing-ebpf 57b271b
//! checkout (the repository contains no Go code). Without `CK_GOREF_BIN` the test skips;
//! `CK_GOREF_REQUIRED=1` turns a missing driver into a failure. `CK_HOSTCLEAN_CASES` sets the
//! number of random cases (default 64). Not compared: the text of an error (only that both
//! sides fail, and whether each changed something first).
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::Duration;

use core_ebpf_tc::delivery::{DeliveryKernel, PairView, TcDeliveryLink};
use core_ebpf_tc::delivery_prod::ProdDeliveryKernel;
use proptest::prelude::*;

struct Driver {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Driver {
    fn start(dir: &str) -> Self {
        let mut child = Command::new("env")
            .args(["CKDIFF=delivery", "CKDIFF_NETNS=inherit", &format!("{dir}/goref-delivery.test")])
            .args(["-test.run", "TestCkDiffDelivery"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start goref-delivery");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self { child, stdin, stdout }
    }

    fn call(&mut self, line: &str) -> String {
        writeln!(self.stdin, "{line}").unwrap();
        self.stdin.flush().unwrap();
        let mut answer = String::new();
        self.stdout.read_line(&mut answer).unwrap();
        assert!(!answer.is_empty(), "goref-delivery closed its output");
        answer.trim_end().to_owned()
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

const TAG_GO: u8 = 11;
const TAG_RUST: u8 = 12;

/// `ip` in the test thread's namespace; an error is part of the case (both twins get it).
fn ip(args: &str) -> bool {
    Command::new("ip")
        .args(args.split(' '))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[derive(Clone, Debug)]
struct Case {
    /// 0 down, 1 up without carrier, 2 up and running
    link: u8,
    link_local: bool,
    /// IPv6 off on the link (`disable_ipv6`): a running link then carries nothing else
    no_ipv6: bool,
    v4: Vec<(u8, u8, u8)>,
    v6: Vec<(u16, u8)>,
    routes: Vec<RouteSpec>,
}

#[derive(Clone, Debug)]
enum RouteSpec {
    Dev4(u8),
    Default4(u16),
    Via4(u8),
    Dev6(u16),
    Default6(u16),
}

fn case() -> impl Strategy<Value = Case> {
    let route = prop_oneof![
        (0u8..4).prop_map(RouteSpec::Dev4),
        prop_oneof![Just(0u16), Just(100), Just(1024)].prop_map(RouteSpec::Default4),
        (0u8..4).prop_map(RouteSpec::Via4),
        (0u16..4).prop_map(RouteSpec::Dev6),
        prop_oneof![Just(0u16), Just(256), Just(1024)].prop_map(RouteSpec::Default6),
    ];
    let full = (
        0u8..3,
        any::<bool>(),
        prop::bool::weighted(0.15),
        prop::collection::vec((0u8..3, 1u8..4, prop::sample::select(vec![8u8, 16, 24, 30, 32])), 0..3),
        prop::collection::vec((1u16..4, prop::sample::select(vec![48u8, 64, 128])), 0..3),
        prop::collection::vec(route, 0..5),
    )
        .prop_map(|(link, link_local, no_ipv6, v4, v6, routes)| Case { link, link_local, no_ipv6, v4, v6, routes });
    // one case in four is bare: only the link state and link-local generation
    let bare = (0u8..3, any::<bool>(), any::<bool>()).prop_map(|(link, link_local, no_ipv6)| Case {
        link,
        link_local,
        no_ipv6,
        v4: vec![],
        v6: vec![],
        routes: vec![],
    });
    prop_oneof![1 => bare, 3 => full]
}

/// Configure one twin `name` (`peer` its other end) with the case, tagged `tag`.
fn configure(name: &str, peer: &str, tag: u8, c: &Case) {
    ip(&format!("link set {name} addrgenmode {}", if c.link_local { "eui64" } else { "none" }));
    let _ = std::fs::write(format!("/proc/sys/net/ipv6/conf/{name}/accept_dad"), "0");
    if c.no_ipv6 {
        let _ = std::fs::write(format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6"), "1");
    }
    if c.link == 2 {
        ip(&format!("link set {peer} up"));
    }
    if c.link >= 1 {
        ip(&format!("link set {name} up"));
    }
    for (a, b, len) in &c.v4 {
        ip(&format!("addr add 10.{tag}.{a}.{b}/{len} dev {name}"));
    }
    for (a, len) in &c.v6 {
        ip(&format!("-6 addr add fd00:{tag:x}::{a:x}/{len} dev {name} nodad"));
    }
    for r in &c.routes {
        match r {
            RouteSpec::Dev4(n) => ip(&format!("route append 10.{tag}.{}.0/24 dev {name}", 100 + n)),
            RouteSpec::Default4(m) => ip(&format!("route append default dev {name} metric {m}")),
            RouteSpec::Via4(n) => {
                ip(&format!("route append 10.{tag}.{}.0/24 via 10.{tag}.0.254 dev {name} onlink", 200 + n))
            }
            RouteSpec::Dev6(n) => ip(&format!("-6 route append fd00:{tag:x}:{:x}::/64 dev {name}", 0x100 + n)),
            RouteSpec::Default6(m) => ip(&format!("-6 route append default dev {name} metric {m}")),
        };
    }
}

fn snapshot(go: &mut Driver) -> (String, String) {
    let a = format!("{} | {}", go.call("state ga"), go.call(&format!("dump ga {TAG_GO}")));
    let b = format!("{} | {}", go.call("state gb"), go.call(&format!("dump gb {TAG_RUST}")));
    (a, b)
}

/// Wait until both twins look the same and stay so (address generation and DAD run from a work
/// queue); returns the last pair seen.
fn settle(go: &mut Driver) -> (String, String) {
    let mut last = snapshot(go);
    let mut stable = 0;
    for _ in 0..80 {
        std::thread::sleep(Duration::from_millis(25));
        let now = snapshot(go);
        if now == last && now.0 == now.1 {
            stable += 1;
            if stable >= 3 {
                return now;
            }
        } else {
            stable = 0;
        }
        last = now;
    }
    last
}

fn rust_link() -> TcDeliveryLink<()> {
    let mut kernel = ProdDeliveryKernel::new(None);
    let redirect = kernel.link_by_name("gb").expect("Rust LinkByName gb").expect("gb exists");
    TcDeliveryLink {
        delivery_selection: Default::default(),
        udp_lookup: Default::default(),
        enable_ipv6: true,
        reply_mtu: 0,
        pair: PairView { redirect_name: "gb".into(), redirect: Some(redirect), ..Default::default() },
        delivery_mac: [0; 6],
        hooks: (),
    }
}

fn rust_clean() -> String {
    let mut kernel = ProdDeliveryKernel::new(None);
    match rust_link().host_link_clean(&mut kernel) {
        Ok(clean) => format!("OK {}", u8::from(clean)),
        Err(e) => format!("ERR {}", e.message),
    }
}

fn rust_cleanup() -> String {
    let mut kernel = ProdDeliveryKernel::new(None);
    match rust_link().clean_host_link(&mut kernel) {
        (changed, Ok(())) => format!("OK {}", u8::from(changed)),
        (changed, Err(e)) => format!("ERR {} {}", u8::from(changed), e.message),
    }
}

/// The answer without an error's text.
fn verdict(answer: &str) -> String {
    let f: Vec<&str> = answer.splitn(3, ' ').collect();
    match f.as_slice() {
        ["ERR", changed @ ("0" | "1"), _] => format!("ERR {changed}"),
        ["ERR", ..] => "ERR".into(),
        _ => answer.into(),
    }
}

fn twins(go: &mut Driver) {
    for name in ["ga", "gb"] {
        let _ = go.call(&format!("del {name}"));
        assert_eq!(go.call(&format!("mk veth {name}")), "OK", "mk {name}");
    }
    // the same hardware addresses, so that generated link-local addresses agree
    let mut mac = |n: &str| {
        let line = go.call(&format!("link {n}"));
        let hex = line.split(' ').nth(3).unwrap().to_owned();
        (0..6).map(|i| hex[2 * i..2 * i + 2].to_owned()).collect::<Vec<_>>().join(":")
    };
    let (a, ap) = (mac("ga"), mac("gap"));
    assert!(ip(&format!("link set gb address {a}")));
    assert!(ip(&format!("link set gbp address {ap}")));
}

#[test]
fn hostclean_matches_go() {
    let Ok(dir) = std::env::var("CK_GOREF_BIN") else {
        assert!(
            std::env::var("CK_GOREF_REQUIRED").as_deref() != Ok("1"),
            "CK_GOREF_REQUIRED=1 but CK_GOREF_BIN is unset"
        );
        return;
    };
    if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
        eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs root)");
        return;
    }
    // SAFETY: plain syscall; the test thread keeps the new namespace and the driver inherits it.
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0, "unshare: {}", std::io::Error::last_os_error());
    let cases = std::env::var("CK_HOSTCLEAN_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(64);
    let go = std::cell::RefCell::new(Driver::start(&dir));
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig { cases, ..ProptestConfig::default() });
    let (dirty, changed) = (std::cell::Cell::new(0), std::cell::Cell::new(0));
    runner
        .run(&case(), |c| {
            let mut go = go.borrow_mut();
            twins(&mut go);
            configure("ga", "gap", TAG_GO, &c);
            configure("gb", "gbp", TAG_RUST, &c);
            let (a, b) = settle(&mut go);
            prop_assert_eq!(&a, &b, "twins differ before the check: {:?}", c);
            // D20
            let theirs = go.call("hostclean ga");
            let ours = rust_clean();
            prop_assert_eq!(verdict(&theirs), verdict(&ours), "D20 {:?} (Go {}, Rust {})", c, theirs, ours);
            if theirs == "OK 0" {
                dirty.set(dirty.get() + 1);
            }
            // D21
            let theirs = go.call("cleanhost ga");
            let ours = rust_cleanup();
            prop_assert_eq!(verdict(&theirs), verdict(&ours), "D21 {:?} (Go {}, Rust {})", c, theirs, ours);
            if theirs == "OK 1" {
                changed.set(changed.get() + 1);
            }
            let (a, b) = settle(&mut go);
            prop_assert_eq!(&a, &b, "D21 state after clean-up {:?}", c);
            // D20 again on the cleaned links
            let theirs = go.call("hostclean ga");
            let ours = rust_clean();
            prop_assert_eq!(verdict(&theirs), verdict(&ours), "D20 after clean-up {:?}", c);
            Ok(())
        })
        .unwrap();
    eprintln!(
        "goref hostclean: {cases} cases compared ({} not clean, {} changed by clean-up)",
        dirty.get(),
        changed.get()
    );
}

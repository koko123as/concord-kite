//! Differential test (isolated mode, D13 of `delivery.rs`): [`TcDeliveryLink::configure_isolated_peer`]
//! over [`ProdDeliveryKernel`] against sing-ebpf @57b271b `runtime` `configureIsolatedPeer`
//! (tc_isolated_delivery.go:215-351, the version NetProxy pins), both on this kernel.
//!
//! `isolated_peer_matches_go` (root, `KITE_EBPF_PRIV=1`): each random case runs twice, each time
//! in a fresh network namespace with a fresh driver (so interface indexes agree). The driver
//! builds the same starting state in both runs: a veth pair `gx` (the redirect end, fixed MAC) /
//! `gxp` (the delivery end) in the namespace, then a random sequence of link up, sysctl writes
//! (`all` / `default` / delivery `rp_filter`, `accept_local`, `route_localnet`,
//! `tcp_max_tw_buckets`), address adds (the wanted `169.254.0.2/32` / `fe80::2/128`, other lengths,
//! other addresses, with and without NODAD), neighbour sets (the gateway or another address, the
//! redirect's MAC or another, permanent or stale) and main-table route replaces (the default via
//! the gateway with random MTU / protocol / onlink / a `/0` or a narrower destination). Both
//! sides take their link snapshot (`LinkByName` of both ends; optionally the delivery end is set
//! down after it, a stale `up`), then run `configureIsolatedPeer(false)`, `(true)`, a fresh
//! snapshot and `(false)` again: in one run Go does these calls, in the other Rust. The answers
//! (healthy, or the error text) and the namespace state Go reads after each call (link up flags,
//! the six sysctls, the delivery end's addresses, non-multicast neighbours and non-kernel main
//! routes for both families) must agree. Random: `enableIPv6`, `replyMTU`, and (rarely) a
//! delivery name with no sysctl directory (the error path).
//!
//! The Go side is a test-only driver (`goref-iso.test`, `CKDIFF=iso`) built outside this
//! repository from a sing-ebpf 57b271b checkout (the repository contains no Go code). Without
//! `CK_GOREF_BIN` the test skips; `CK_GOREF_REQUIRED=1` turns a missing driver into a failure.
//! `CK_ISO_CASES` sets the number of cases (default 64). Run the test binary as root.
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use core_ebpf_selfbypass::selection::BackendSelection;
use core_ebpf_tc::delivery::{DeliveryKernel, PairView, TcDeliveryLink, UdpLookupState};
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
            .args(["CKDIFF=iso", &format!("{dir}/goref-iso.test")])
            .args(["-test.run", "TestCkDiffIso"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start goref-iso");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self { child, stdin, stdout }
    }

    fn call(&mut self, line: &str) -> String {
        writeln!(self.stdin, "{line}").unwrap();
        self.stdin.flush().unwrap();
        let mut answer = String::new();
        self.stdout.read_line(&mut answer).unwrap();
        assert!(!answer.is_empty(), "goref-iso closed its output");
        answer.trim_end().to_owned()
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

const HOST_MAC: &str = "020000000001";
const OTHER_MAC: &str = "02000000beef";

#[derive(Clone, Debug)]
enum Setup {
    Up(&'static str),
    Sysctl(&'static str, &'static str),
    Addr { cidr: &'static str, nodad: bool },
    Neigh { ip: &'static str, other_mac: bool, permanent: bool },
    Route { v6: bool, mtu: i32, onlink: bool, dst: Option<&'static str>, proto: u8 },
}

impl Setup {
    fn line(&self) -> String {
        match self {
            Setup::Up(n) => format!("up {n}"),
            Setup::Sysctl(p, v) => format!("sysctl /proc/sys/net/ipv4/{p} {v}"),
            Setup::Addr { cidr, nodad } => format!("addr gxp {cidr} {}", u8::from(*nodad)),
            Setup::Neigh { ip, other_mac, permanent } => {
                format!("neigh gxp {ip} {} {}", if *other_mac { OTHER_MAC } else { HOST_MAC }, u8::from(*permanent))
            }
            Setup::Route { v6, mtu, onlink, dst, proto } => {
                let (fam, gw) = if *v6 { ("6", "fe80::1") } else { ("4", "169.254.0.1") };
                format!("route gxp {fam} {gw} {mtu} {} {} {proto}", u8::from(*onlink), dst.unwrap_or("-"))
            }
        }
    }
}

#[derive(Clone, Debug)]
struct Case {
    setup: Vec<Setup>,
    stale_down: bool,
    enable_ipv6: bool,
    reply_mtu: i32,
    delivery_name: &'static str,
}

fn setup() -> impl Strategy<Value = Setup> {
    prop_oneof![
        3 => prop::sample::select(vec!["lo", "gxp", "gx"]).prop_map(Setup::Up),
        4 => (
            prop::sample::select(vec![
                "conf/all/rp_filter",
                "conf/default/rp_filter",
                "conf/gxp/rp_filter",
                "conf/gxp/accept_local",
                "conf/gxp/route_localnet",
                "tcp_max_tw_buckets",
            ]),
            prop::sample::select(vec!["0", "1", "2"]),
        )
            .prop_map(|(p, v)| Setup::Sysctl(p, v)),
        3 => (
            prop::sample::select(vec![
                "169.254.0.2/32",
                "169.254.0.2/32",
                "169.254.0.2/24",
                "169.254.0.3/32",
                "fe80::2/128",
                "fe80::2/128",
                "fe80::2/64",
                "fe80::3/128",
            ]),
            any::<bool>(),
        )
            .prop_map(|(cidr, nodad)| Setup::Addr { cidr, nodad }),
        3 => (
            prop::sample::select(vec!["169.254.0.1", "169.254.0.1", "169.254.0.9", "fe80::1", "fe80::1", "fe80::9"]),
            prop::bool::weighted(0.25),
            prop::bool::weighted(0.75),
        )
            .prop_map(|(ip, other_mac, permanent)| Setup::Neigh { ip, other_mac, permanent }),
        3 => (
            any::<bool>(),
            prop::sample::select(vec![0i32, 1280, 1400, 1400, 1500]),
            prop::bool::weighted(0.85),
            prop::sample::select(vec![None, None, Some("0/0"), Some("10/8")]),
            prop::sample::select(vec![4u8, 4, 3, 186]),
        )
            .prop_map(|(v6, mtu, onlink, dst, proto)| {
                let dst = dst.map(|d| match (v6, d) {
                    (false, "0/0") => "0.0.0.0/0",
                    (true, "0/0") => "::/0",
                    (false, _) => "10.0.0.0/8",
                    (true, _) => "fd00::/8",
                });
                Setup::Route { v6, mtu, onlink, dst, proto }
            }),
    ]
}

fn case() -> impl Strategy<Value = Case> {
    (
        prop::collection::vec(setup(), 0..14),
        prop::bool::weighted(0.15),
        prop::bool::weighted(0.7),
        prop::sample::select(vec![0i32, 1000, 1280, 1400, 1400, 1500, 9000, 65535]),
        prop_oneof![19 => Just("gxp"), 1 => Just("nope")],
    )
        .prop_map(|(setup, stale_down, enable_ipv6, reply_mtu, delivery_name)| Case {
            setup,
            stale_down,
            enable_ipv6,
            reply_mtu,
            delivery_name,
        })
}

fn snapshot(kernel: &mut ProdDeliveryKernel, link: &mut TcDeliveryLink<()>) {
    link.pair.redirect = Some(kernel.link_by_name("gx").expect("gx").expect("gx exists"));
    link.pair.delivery = Some(kernel.link_by_name("gxp").expect("gxp").expect("gxp exists"));
}

fn rust_peer(kernel: &mut ProdDeliveryKernel, link: &mut TcDeliveryLink<()>, repair: bool) -> String {
    match link.configure_isolated_peer(kernel, repair) {
        Ok(healthy) => format!("OK {}", u8::from(healthy)),
        Err(e) => format!("ERR {} (healthy=false)", e.message.replace('\n', "\\n")),
    }
}

/// One run of a case in a fresh namespace; `rust` picks who runs the snapshots and the calls.
fn run(dir: &str, c: &Case, rust: bool) -> Vec<String> {
    // SAFETY: plain syscall; the test thread moves to a fresh namespace, the driver inherits it.
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0, "unshare: {}", std::io::Error::last_os_error());
    let mut go = Driver::start(dir);
    let mut out = Vec::new();
    assert_eq!(go.call(&format!("mk gx gxp {HOST_MAC} 020000000002")), "OK");
    for s in &c.setup {
        out.push(format!("{} -> {}", s.line(), go.call(&s.line())));
    }
    let mut kernel = ProdDeliveryKernel::new(None);
    let mut link = TcDeliveryLink {
        delivery_selection: BackendSelection::default(),
        udp_lookup: UdpLookupState::default(),
        enable_ipv6: c.enable_ipv6,
        reply_mtu: c.reply_mtu,
        pair: PairView {
            redirect_name: "gx".into(),
            delivery_name: c.delivery_name.into(),
            redirect: None,
            delivery: None,
        },
        delivery_mac: [0; 6],
        hooks: (),
    };
    let snap = |go: &mut Driver, kernel: &mut ProdDeliveryKernel, link: &mut TcDeliveryLink<()>| {
        if rust {
            snapshot(kernel, link);
        } else {
            assert_eq!(go.call("snap gx gxp"), "OK");
        }
    };
    snap(&mut go, &mut kernel, &mut link);
    if c.stale_down {
        assert_eq!(go.call("down gxp"), "OK");
    }
    let (v6, mtu) = (u8::from(c.enable_ipv6), c.reply_mtu);
    for (step, repair) in [(1, false), (2, true), (3, false)] {
        if step == 3 {
            snap(&mut go, &mut kernel, &mut link);
        }
        let answer = if rust {
            rust_peer(&mut kernel, &mut link, repair)
        } else {
            go.call(&format!("peer {} {v6} {mtu} {}", c.delivery_name, u8::from(repair)))
        };
        out.push(format!("call{step} repair={repair}: {answer}"));
        out.push(format!("state{step}: {}", go.call("state gxp")));
    }
    out
}

#[test]
fn isolated_peer_matches_go() {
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
    let cases = std::env::var("CK_ISO_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(64);
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig { cases, ..ProptestConfig::default() });
    let counts = std::cell::RefCell::new([0usize; 4]); // healthy, unhealthy, errors, repaired to healthy
    let errors = std::cell::RefCell::new(std::collections::BTreeSet::new());
    runner
        .run(&case(), |c| {
            let theirs = run(&dir, &c, false);
            let ours = run(&dir, &c, true);
            prop_assert_eq!(&theirs, &ours, "Go left, Rust right; {:?}", c);
            let mut n = counts.borrow_mut();
            for line in theirs.iter().filter(|l| l.starts_with("call")) {
                match () {
                    _ if line.contains(": OK 1") => n[0] += 1,
                    _ if line.contains(": OK 0") => n[1] += 1,
                    _ => {
                        n[2] += 1;
                        errors.borrow_mut().insert(line.split_once(": ").map_or(line.as_str(), |(_, a)| a).to_owned());
                    }
                }
            }
            if theirs.iter().any(|l| l.starts_with("call3") && l.ends_with(": OK 1")) {
                n[3] += 1;
            }
            Ok(())
        })
        .unwrap();
    let n = counts.borrow();
    eprintln!(
        "goref isolated_peer: {cases} cases, {} calls compared ({} healthy, {} unhealthy, {} errors); {} cases healthy after repair",
        n[0] + n[1] + n[2],
        n[0],
        n[1],
        n[2],
        n[3]
    );
    for e in errors.borrow().iter() {
        eprintln!("  error answer seen on both sides: {e}");
    }
}

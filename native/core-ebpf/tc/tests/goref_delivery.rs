//! Differential test: the isolated delivery link's pure decisions (D3, D4, D5, D22 of
//! `delivery.rs`) and the production kernel's link lookup and link requests (DK1, DK2, DK5 of
//! `delivery_kernel.rs`) against sing-ebpf @57b271b `runtime` (the version NetProxy pins).
//!
//! * `delivery_pure_matches_go` (no root): `IsTCDeliveryInterface` (tc_delivery_host.go:153-163)
//!   over random names around the `sbt` + 8 hex digit shape; `tcOptionalSysctlUnavailable`
//!   (tc_delivery.go:87-90) over every errno 0..=140, bare and wrapped in an `os.PathError` as
//!   `os.ReadFile` returns it (both must agree with the Rust answer); `isolatedReplyMTU`
//!   (tc_isolated_delivery.go:26-47) over random local / shared names and lookup tables (an MTU,
//!   not found, or a lookup error, whose text must be returned unchanged).
//! * `delivery_names_matches_go` (`CK_GOREF_SUDO=1`): `nextTCDeliveryNames` (tc_delivery.go:57-79)
//!   with the sequence set and some of the next names taken (veth links of those names in the
//!   driver's private network namespace) against [`next_tc_delivery_names`] over a kernel whose
//!   lookups see the same names, the same pid and the same sequence.
//! * `delivery_kernel_matches_go` (root, `KITE_EBPF_PRIV=1`): in one fresh network namespace
//!   shared with the driver, [`delivery_link_by_name`] must read every link as `netlink.LinkByName`
//!   does (index, `Type()`, hardware address, up, running, MTU; not found; an error for a name
//!   the kernel refuses), and the dormant / up / delete requests ([`dormant_request`],
//!   [`link_set_up_request`], [`link_del_request`]) sent to one link must leave it in the state
//!   (`RawFlags`, `OperState`, existence) `setTCDeliveryHostLinkDormant` / `LinkSetUp` / `LinkDel`
//!   leave its twin in.
//!
//! The Go side is a test-only driver (`goref-delivery.test`, `CKDIFF=delivery`) built outside this
//! repository from a sing-ebpf 57b271b checkout (the repository contains no Go code). Without
//! `CK_GOREF_BIN` the tests skip; `CK_GOREF_REQUIRED=1` turns a missing driver into a failure.
//! Not compared: the text of a kernel error (Go prints the bare errno text, Rust the `io::Error`
//! text; tracked with the errno text work), only that both sides fail.
use std::cell::RefCell;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use core_ebpf_tc::delivery::{
    is_tc_delivery_interface, isolated_reply_mtu, next_tc_delivery_names, tc_optional_sysctl_unavailable,
    DeliveryKernel, DeliveryLinkInfo, DeliveryRoute, Family, LinkAddress, Neighbor, PairRequest,
};
use core_ebpf_tc::delivery_kernel::{
    delivery_link_by_name, dormant_request, execute_link_request, link_del_request, link_set_up_request,
};
use core_ebpf_tc::error::KernelError;
use core_ebpf_tc::TcError;
use proptest::prelude::*;

struct Driver {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Driver {
    /// `sudo`: run through `sudo -n` (names); `inherit`: stay in the caller's network namespace.
    fn start(sudo: bool, inherit: bool) -> Option<Self> {
        let Ok(dir) = std::env::var("CK_GOREF_BIN") else {
            assert!(
                std::env::var("CK_GOREF_REQUIRED").as_deref() != Ok("1"),
                "CK_GOREF_REQUIRED=1 but CK_GOREF_BIN is unset"
            );
            return None;
        };
        let bin = format!("{dir}/goref-delivery.test");
        let netns = if inherit { "CKDIFF_NETNS=inherit" } else { "CKDIFF_NETNS=own" };
        let mut cmd = if sudo {
            let mut c = Command::new("sudo");
            c.args(["-n", "env", "CKDIFF=delivery", netns, &bin]);
            c
        } else {
            let mut c = Command::new("env");
            c.args(["CKDIFF=delivery", netns, &bin]);
            c
        };
        let mut child = cmd
            .args(["-test.run", "TestCkDiffDelivery"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start goref-delivery");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Some(Self { child, stdin, stdout })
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

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn name() -> impl Strategy<Value = String> {
    let ch = prop_oneof![
        6 => prop::sample::select(b"0123456789abcdef".to_vec()).prop_map(char::from),
        1 => prop::sample::select(b"ABCDEFgxz-_. ".to_vec()).prop_map(char::from),
        1 => Just('é'),
    ];
    let prefix = prop_oneof![6 => Just("sbt"), 1 => Just("sbd"), 1 => Just("sb"), 1 => Just(""), 1 => Just("SBT")];
    (prefix, prop::collection::vec(ch, 0..12)).prop_map(|(p, c)| format!("{p}{}", c.into_iter().collect::<String>()))
}

#[derive(Clone, Debug)]
enum Lookup {
    Mtu(i32),
    Missing,
    Fail,
}

fn mtu_case() -> impl Strategy<Value = (String, Vec<String>, Vec<(String, Lookup)>)> {
    const NAMES: [&str; 5] = ["eth0", "wlan0", "rmnet0", "tun0", "lo"];
    let lookup = prop_oneof![
        4 => prop_oneof![Just(0), Just(-1), Just(1280), Just(1400), Just(1500), Just(9000), Just(65535), Just(70000), 1..100_000i32]
            .prop_map(Lookup::Mtu),
        2 => Just(Lookup::Missing),
        1 => Just(Lookup::Fail),
    ];
    let pick = || prop::sample::select(NAMES.to_vec()).prop_map(str::to_owned);
    (
        prop_oneof![1 => Just(String::new()), 4 => pick()],
        prop::collection::vec(pick(), 0..4),
        prop::collection::vec((pick(), lookup), 0..5),
    )
}

fn table_get(table: &[(String, Lookup)], name: &str) -> Lookup {
    // the Go driver keeps the last entry of a name (map assignment in order)
    table.iter().rev().find(|(n, _)| n == name).map(|(_, l)| l.clone()).unwrap_or(Lookup::Missing)
}

#[test]
fn delivery_pure_matches_go() {
    let Some(mut go) = Driver::start(false, false) else { return };
    // D5: every errno, bare and as os.ReadFile wraps it
    for errno in 0..=140 {
        let answer = go.call(&format!("sysctl {errno}"));
        let rust = tc_optional_sysctl_unavailable(&KernelError::errno(errno));
        let want = format!("{} {}", u8::from(rust), u8::from(rust));
        assert_eq!(answer, want, "errno {errno}");
    }
    let go = RefCell::new(go);
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig { cases: 300, ..ProptestConfig::default() });
    // D4
    runner
        .run(&name(), |n| {
            let answer = go.borrow_mut().call(&format!("ifname {}", hex(n.as_bytes())));
            prop_assert_eq!(answer, if is_tc_delivery_interface(&n) { "1" } else { "0" }, "{:?}", n);
            Ok(())
        })
        .unwrap();
    // D22
    runner
        .run(&mtu_case(), |(local, shared, table)| {
            let mut line = format!(
                "mtu {} {}",
                if local.is_empty() { "-" } else { &local },
                if shared.is_empty() { "-".to_owned() } else { shared.join(",") }
            );
            for (n, l) in &table {
                line.push_str(&match l {
                    Lookup::Mtu(m) => format!(" {n}={m}"),
                    Lookup::Missing => format!(" {n}=-"),
                    Lookup::Fail => format!(" {n}=!"),
                });
            }
            let answer = go.borrow_mut().call(&line);
            let rust = isolated_reply_mtu(&local, &shared, |name| match table_get(&table, name) {
                Lookup::Mtu(m) => Ok(Some(m)),
                Lookup::Missing => Ok(None),
                Lookup::Fail => Err(TcError::kernel(format!("lookup {name} failed"))),
            });
            let ours = match rust {
                Ok(m) => format!("OK {m}"),
                Err(e) => format!("ERR {}", e.message),
            };
            prop_assert_eq!(answer, ours, "{}", line);
            Ok(())
        })
        .unwrap();
    eprintln!("goref delivery_pure: 141 errnos, 300 names, 300 MTU cases compared");
}

/// A kernel whose lookups see a fixed set of names (D3 only touches lookups, pid and sequence).
struct NamesKernel {
    pid: u32,
    sequence: u32,
    taken: Vec<String>,
}

impl DeliveryKernel for NamesKernel {
    fn link_by_name(&mut self, name: &str) -> Result<Option<DeliveryLinkInfo>, KernelError> {
        Ok(self.taken.iter().any(|t| t == name).then(DeliveryLinkInfo::default))
    }
    fn pid(&self) -> u32 {
        self.pid
    }
    fn next_sequence(&mut self) -> u32 {
        self.sequence = self.sequence.wrapping_add(1);
        self.sequence
    }
    fn random_bytes(&mut self) -> Result<[u8; 6], KernelError> {
        unimplemented!()
    }
    fn udev_begin(&mut self, _: &str) {
        unimplemented!()
    }
    fn udev_wait(&mut self) {
        unimplemented!()
    }
    fn udev_close(&mut self) {
        unimplemented!()
    }
    fn add_pair(&mut self, _: &PairRequest) -> Result<bool, KernelError> {
        unimplemented!()
    }
    fn set_dormant(&mut self, _: i32) -> Result<(), KernelError> {
        unimplemented!()
    }
    fn link_set_up(&mut self, _: i32) -> Result<(), KernelError> {
        unimplemented!()
    }
    fn link_del(&mut self, _: i32) -> Result<(), KernelError> {
        unimplemented!()
    }
    fn enter_namespace(&mut self) -> Result<(), TcError> {
        unimplemented!()
    }
    fn leave_namespace(&mut self) {
        unimplemented!()
    }
    fn read_file(&mut self, _: &str) -> Result<String, KernelError> {
        unimplemented!()
    }
    fn write_file(&mut self, _: &str, _: &str) -> Result<(), KernelError> {
        unimplemented!()
    }
    fn addr_list(&mut self, _: i32, _: Family) -> Result<Vec<LinkAddress>, KernelError> {
        unimplemented!()
    }
    fn addr_add(&mut self, _: i32, _: LinkAddress) -> Result<(), KernelError> {
        unimplemented!()
    }
    fn addr_del(&mut self, _: i32, _: LinkAddress) -> Result<(), KernelError> {
        unimplemented!()
    }
    fn neigh_list(&mut self, _: i32, _: Family) -> Result<Vec<Neighbor>, KernelError> {
        unimplemented!()
    }
    fn neigh_set(&mut self, _: &Neighbor) -> Result<(), KernelError> {
        unimplemented!()
    }
    fn route_list_main(&mut self, _: Family) -> Result<Vec<DeliveryRoute>, KernelError> {
        unimplemented!()
    }
    fn route_replace(&mut self, _: &DeliveryRoute) -> Result<(), KernelError> {
        unimplemented!()
    }
    fn interface_routes(&mut self, _: i32, _: Family) -> Result<Vec<DeliveryRoute>, KernelError> {
        unimplemented!()
    }
    fn route_del(&mut self, _: &DeliveryRoute) -> Result<(), KernelError> {
        unimplemented!()
    }
}

#[test]
fn delivery_names_matches_go() {
    if std::env::var("CK_GOREF_SUDO").as_deref() != Ok("1") {
        eprintln!("skipped: set CK_GOREF_SUDO=1 (the driver makes links in its own network namespace)");
        return;
    }
    let Some(mut go) = Driver::start(true, false) else { return };
    let pid: u32 = go.call("pid").parse().unwrap();
    let go = RefCell::new(go);
    // the sequence around its 16-bit wrap and the u32 wrap; up to 3 of the next 4 names taken on
    // either side
    let case = (
        prop_oneof![Just(0u32), 0u32..100, 0xfff0u32..0x1_0010, Just(u32::MAX - 1), Just(u32::MAX), any::<u32>()],
        prop::collection::vec((1u32..5, any::<bool>()), 0..4),
    );
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig { cases: 300, ..ProptestConfig::default() });
    runner
        .run(&case, |(seq, taken)| {
            let taken: Vec<String> = taken
                .iter()
                .map(|(step, delivery)| {
                    let s = seq.wrapping_add(*step);
                    format!("{}{:04x}{:04x}", if *delivery { "sbd" } else { "sbt" }, pid & 0xffff, s & 0xffff)
                })
                .collect();
            let answer = go.borrow_mut().call(&format!("names {seq} {}", taken.join(" ")));
            prop_assert!(!answer.starts_with("ERR setup"), "{}", answer);
            let mut kernel = NamesKernel { pid, sequence: seq, taken };
            let ours = match next_tc_delivery_names(&mut kernel) {
                Ok((r, d)) => format!("OK {r} {d}"),
                Err(e) => format!("ERR {}", e.message),
            };
            prop_assert_eq!(answer, ours);
            Ok(())
        })
        .unwrap();
    eprintln!("goref delivery_names: 300 cases compared");
}

fn link_line(l: &Result<Option<DeliveryLinkInfo>, KernelError>) -> String {
    match l {
        Ok(None) => "NF".into(),
        Ok(Some(l)) => format!(
            "OK {} {} {} {} {} {}",
            l.index,
            l.kind,
            if l.hardware_addr.is_empty() { "-".into() } else { hex(&l.hardware_addr) },
            u8::from(l.up),
            u8::from(l.running),
            l.mtu
        ),
        Err(_) => "ERR".into(),
    }
}

/// The link line without its index (the twins differ only there and in the address).
fn shape(line: &str) -> String {
    let f: Vec<&str> = line.split(' ').collect();
    if f.len() == 7 {
        format!("OK {} {} {} {}", f[2], f[4], f[5], f[6])
    } else {
        line.into()
    }
}

#[test]
fn delivery_kernel_matches_go() {
    if std::env::var("CK_GOREF_BIN").is_err() {
        assert!(
            std::env::var("CK_GOREF_REQUIRED").as_deref() != Ok("1"),
            "CK_GOREF_REQUIRED=1 but CK_GOREF_BIN is unset"
        );
        return;
    }
    if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
        eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs root)");
        return;
    }
    // SAFETY: plain syscall; the test thread keeps the new namespace and the driver inherits it.
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0, "unshare: {}", std::io::Error::last_os_error());
    let mut go = Driver::start(false, true).unwrap();
    let mut n = 0;
    for kind in ["veth"] {
        assert_eq!(go.call(&format!("mk {kind} ga")), "OK");
        assert_eq!(go.call(&format!("mk {kind} gb")), "OK");
        let names = ["ga", "gap", "gb", "gbp", "lo", "nosuch", "sbt00000000", "a_name_longer_than_ifnamsiz"];
        for name in names {
            let theirs = go.call(&format!("link {name}"));
            let ours = link_line(&delivery_link_by_name(name));
            let theirs = if theirs.starts_with("ERR") { "ERR".to_owned() } else { theirs };
            assert_eq!(ours, theirs, "DK2 {name}");
            n += 1;
        }
        // DK5: Go acts on ga, Rust on gb; both end in the same state after every step
        for op in ["up", "dormant", "up", "dormant", "del"] {
            let index = delivery_link_by_name("gb").unwrap().unwrap().index;
            assert_eq!(go.call(&format!("{op} ga")), "OK", "Go {op}");
            let request = match op {
                "up" => link_set_up_request(index),
                "dormant" => dormant_request(index),
                _ => link_del_request(index),
            };
            execute_link_request(&request).unwrap_or_else(|e| panic!("Rust {op}: {e:?}"));
            assert_eq!(go.call("state ga"), go.call("state gb"), "DK5 state after {op}");
            let (a, b) = (go.call("link ga"), go.call("link gb"));
            assert_eq!(shape(&a), shape(&b), "DK5 link after {op}");
            assert_eq!(link_line(&delivery_link_by_name("gb")), b, "DK2 gb after {op}");
            n += 1;
        }
    }
    eprintln!("goref delivery_kernel: {n} lookups / requests compared");
}

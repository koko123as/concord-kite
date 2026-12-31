//! Differential test (DK14-DK17 of `delivery_prod.rs`): the udev settle subscription, the TC
//! namespace (`with`, `Close`, `NewTCNamespace`) and [`ProdDeliveryKernel`]'s namespace switching
//! against sing-ebpf @57b271b `runtime/tc_udev.go` and `runtime/tc_namespace.go` (the version
//! NetProxy pins), both run on this kernel.
//!
//! * `namespace_matches_go` (root): per round both sides create a namespace (`NewTCNamespace` /
//!   [`TcNamespace::new`], DK16) and must agree on: `with` without a namespace (the error text),
//!   `with` on it (the block runs on another thread, in the namespace the handle names, not the
//!   caller's, whose own namespace is unchanged afterwards, loopback up: DK15 / DK16), a link made
//!   inside it seen outside / inside (Go `LinkByName` outside and in `with`, Rust
//!   [`ProdDeliveryKernel::link_by_name`] before `enter_namespace` and after it; after
//!   `leave_namespace` it is the outside answer again: DK17), `Close` waiting for a running block,
//!   `with` after `Close` (the error text; Rust: `enter_namespace` and `with`; `add_pair` is
//!   `Ok(false)`), `Close` twice.
//! * `new_namespace_error_matches_go` (root, drops to uid 1000 on one thread / for the driver):
//!   the `NewTCNamespace` error text without privileges.
//! * `udev_settle_matches_go` (root): `tcUdevManagesNetworkNamespace` for the four combinations
//!   of `/run/udev/control` present / absent and a thread in PID 1's network namespace / in another
//!   (DK14; the test creates the control file when it is missing and removes it afterwards), then
//!   random rounds: both sides subscribe for 1-3 names (`beginTCUdevSettle` /
//!   [`begin_tc_udev_settle`]), the test multicasts libudev monitor messages on group 2 (adds and
//!   removes, `net` and `block`, names in and outside the set, a wrong magic), and both `wait`
//!   (300 ms): Go reports whether nothing was left pending, Rust whether it returned before the
//!   timeout; they must agree with each other and with the model. `close` twice is harmless.
//!
//! Difference this test found (DK16): without privileges `NewTCNamespace` fails with
//! "create TC socket-assignment network namespace: operation not permitted" (Go `syscall.Errno`
//! text) while [`TcNamespace::new`] used to report the Rust io text "Operation not permitted (os error 1)".
//! B-DK16 makes unshare / open / setns use the Go errno text; `new_namespace_error_matches_go`
//! expects the two texts to be equal.
//!
//! Host side effects of `udev_settle_matches_go`: it creates and removes `/run/udev/control` and
//! multicasts fake libudev monitor messages in PID 1's network namespace, where the host's real udev
//! listeners (NetworkManager, systemd-networkd, the device manager) receive them. Run it only on a
//! disposable machine (a throwaway VM or CI runner), never on a workstation or a device in use. It
//! is opt-in: unless `CK_DK2_HOST_UDEV=1` is set it returns early and prints why, also with
//! `CK_GOREF_BIN`, `KITE_EBPF_PRIV=1` and `CK_GOREF_REQUIRED=1` set. The namespace tests touch only
//! namespaces they create and need no such switch.
//!
//! The Go side is a test-only driver (`goref-delivery.test`, `CKDIFF=dk2`) built outside this
//! repository from a sing-ebpf 57b271b checkout (the repository contains no Go code). Run the test
//! binary as root with `KITE_EBPF_PRIV=1 CK_GOREF_BIN=<dir>`; without them the tests skip;
//! `CK_GOREF_REQUIRED=1` turns a missing driver into a failure. `CK_DK2_ROUNDS` (default 16) and
//! `CK_DK2_UDEV` (default 24) set the rounds; `CK_DK2_HOST_UDEV=1` enables `udev_settle_matches_go`.
use std::io::{BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use core_ebpf_tc::delivery::{DeliveryKernel, PairKind, PairRequest};
use core_ebpf_tc::delivery_netlink::{add_pair_with, send};
use core_ebpf_tc::delivery_prod::{
    begin_tc_udev_settle, run_in_namespace, tc_udev_manages_network_namespace, ProdDeliveryKernel, TcNamespace,
};
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::TestRunner;

struct Driver {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Driver {
    fn start(dir: &str, uid: Option<u32>) -> Self {
        let mut cmd = Command::new(format!("{dir}/goref-delivery.test"));
        cmd.env("CKDIFF", "dk2").args(["-test.run", "TestCkDiffDK2"]);
        if let Some(uid) = uid {
            cmd.uid(uid).gid(uid);
        }
        let mut child =
            cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().expect("start goref dk2");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self { child, stdin, stdout }
    }

    fn call(&mut self, line: &str) -> String {
        writeln!(self.stdin, "{line}").unwrap();
        self.stdin.flush().unwrap();
        let mut answer = String::new();
        self.stdout.read_line(&mut answer).unwrap();
        assert!(!answer.is_empty(), "goref dk2 closed its output");
        answer.trim_end().to_owned()
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn setup() -> Option<String> {
    let Ok(dir) = std::env::var("CK_GOREF_BIN") else {
        assert!(
            std::env::var("CK_GOREF_REQUIRED").as_deref() != Ok("1"),
            "CK_GOREF_REQUIRED=1 but CK_GOREF_BIN is unset"
        );
        return None;
    };
    if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
        eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs root)");
        return None;
    }
    Some(dir)
}

fn env_num(name: &str, default: u32) -> u32 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn inode(path: &str) -> u64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).map(|m| m.ino()).unwrap_or(0)
}

fn fd_inode(fd: i32) -> u64 {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: st is a valid out pointer.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return 0;
    }
    st.st_ino
}

fn tid() -> i64 {
    // SAFETY: no arguments.
    unsafe { libc::syscall(libc::SYS_gettid) }
}

/// IFF_UP of `lo` in the calling thread's namespace (SIOCGIFFLAGS on a socket made here).
fn lo_up() -> bool {
    // SAFETY: plain socket / ioctl with an ifreq this function owns.
    unsafe {
        let s = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        assert!(s >= 0);
        let mut req: libc::ifreq = std::mem::zeroed();
        req.ifr_name[0] = b'l' as libc::c_char;
        req.ifr_name[1] = b'o' as libc::c_char;
        let rc = libc::ioctl(s, libc::SIOCGIFFLAGS, &mut req);
        libc::close(s);
        rc == 0 && (req.ifr_ifru.ifru_flags as i32 & libc::IFF_UP) != 0
    }
}

fn b(v: bool) -> &'static str {
    if v {
        "1"
    } else {
        "0"
    }
}

#[test]
fn namespace_matches_go() {
    let Some(dir) = setup() else { return };
    let mut go = Driver::start(&dir, None);
    let rounds = env_num("CK_DK2_ROUNDS", 16);
    for round in 0..rounds {
        // DK15: no namespace
        assert_eq!(go.call("nsnil"), "OK");
        let ours = ProdDeliveryKernel::new(None).enter_namespace().unwrap_err().to_string();
        assert_eq!(go.call("nswith"), format!("ERR {ours}"), "round {round}: with without a namespace");

        // DK16 + DK15: a new namespace and a block in it
        assert_eq!(go.call("nsnew"), "OK", "round {round}: Go NewTCNamespace");
        let ns =
            std::sync::Arc::new(TcNamespace::new().unwrap_or_else(|e| panic!("round {round}: TcNamespace::new: {e}")));
        let caller = inode("/proc/thread-self/ns/net");
        let caller_tid = tid();
        let (inside, block_tid, up) = ns
            .with(|| Ok((inode("/proc/thread-self/ns/net"), tid(), lo_up())))
            .unwrap_or_else(|e| panic!("round {round}: with: {e}"));
        let handle = fd_inode(ns.acquire().unwrap().fd());
        let ours = format!(
            "OK {} {} {} {} {}",
            b(inside == handle),
            b(inside != caller),
            b(inode("/proc/thread-self/ns/net") == caller),
            b(up),
            b(block_tid != caller_tid)
        );
        assert_eq!(go.call("nswith"), ours, "round {round}: with on a namespace");

        // DK17: a link inside, seen through the kernel before / while / after entering
        let name = format!("ckdk{round}");
        assert_eq!(go.call(&format!("nsmk {name}")), "OK");
        {
            let guard = ns.acquire().unwrap();
            let fd = guard.fd();
            let req = PairRequest {
                kind: PairKind::Veth,
                host_name: name.clone(),
                peer_name: format!("{name}p"),
                host_mac: None,
                peer_mac: None,
            };
            run_in_namespace(fd, || add_pair_with(&req, fd, |r| send(r, 0)))
                .unwrap()
                .unwrap_or_else(|e| panic!("round {round}: make {name}: {e:?}"));
        }
        let mut kernel = ProdDeliveryKernel::new(Some(ns.clone()));
        let outside = kernel.link_by_name(&name).unwrap().is_some();
        kernel.enter_namespace().unwrap();
        assert!(kernel.in_namespace());
        let entered = kernel.link_by_name(&name).unwrap().is_some();
        kernel.leave_namespace();
        let after = kernel.link_by_name(&name).unwrap().is_some();
        assert_eq!(after, outside, "round {round}: leave_namespace returns to the caller's namespace");
        assert_eq!(go.call(&format!("nslink {name}")), format!("OK {} {}", b(outside), b(entered)), "round {round}");
        drop(kernel);

        // DK15: Close waits for a running block
        let ours = std::thread::scope(|s| {
            let block = s.spawn(|| {
                ns.with(|| {
                    std::thread::sleep(Duration::from_millis(150));
                    Ok(Instant::now())
                })
                .unwrap()
            });
            std::thread::sleep(Duration::from_millis(40));
            ns.close().unwrap();
            let closed_at = Instant::now();
            closed_at >= block.join().unwrap()
        });
        assert_eq!(go.call("nsclosewait 150 40"), format!("OK {}", b(ours)), "round {round}: Close waits");

        // after Close
        let go_closed = go.call("nswith");
        let mut kernel = ProdDeliveryKernel::new(Some(ns.clone()));
        let enter = kernel.enter_namespace().unwrap_err().to_string();
        let with = ns.with(|| Ok(())).unwrap_err().to_string();
        assert_eq!(go_closed, format!("ERR {enter}"), "round {round}: enter after Close");
        assert_eq!(go_closed, format!("ERR {with}"), "round {round}: with after Close");
        let req = PairRequest {
            kind: PairKind::Veth,
            host_name: "ckdkx".into(),
            peer_name: "ckdkxp".into(),
            host_mac: None,
            peer_mac: None,
        };
        assert_eq!(kernel.add_pair(&req).unwrap(), false, "round {round}: add_pair after Close");
        ns.close().unwrap();
        assert!(!ns.is_open());
        assert_eq!(go.call("nsclose"), "OK 1", "round {round}: Close twice");
    }
    eprintln!("goref dk2 namespace: {rounds} rounds compared");
}

#[test]
fn new_namespace_error_matches_go() {
    let Some(dir) = setup() else { return };
    let mut go = Driver::start(&dir, Some(1000));
    let theirs = go.call("nsnew");
    let ours = std::thread::spawn(|| {
        // a per-thread drop of privileges: raw setresuid, not libc's process-wide wrapper
        // SAFETY: plain syscall on this thread only.
        let rc = unsafe { libc::syscall(libc::SYS_setresuid, 1000, 1000, 1000) };
        assert_eq!(rc, 0);
        TcNamespace::new().map(|_| ()).map_err(|e| e.to_string())
    })
    .join()
    .unwrap();
    let ours = match ours {
        Ok(()) => "OK".to_owned(),
        Err(e) => format!("ERR {e}"),
    };
    assert_eq!(ours, theirs, "NewTCNamespace without privileges");
}

const CONTROL: &str = "/run/udev/control";
const POOL: [&str; 4] = ["ckua", "ckub", "ckuc", "ckzz"];

/// The thread's network namespace switched to PID 1's for the closure (restored after).
fn in_pid1_namespace<T>(f: impl FnOnce() -> T) -> T {
    let own = std::fs::File::open("/proc/thread-self/ns/net").unwrap();
    let init = std::fs::File::open("/proc/1/ns/net").unwrap();
    // SAFETY: valid namespace fds.
    assert_eq!(unsafe { libc::setns(init.as_raw_fd(), libc::CLONE_NEWNET) }, 0);
    let r = f();
    // SAFETY: as above.
    assert_eq!(unsafe { libc::setns(own.as_raw_fd(), libc::CLONE_NEWNET) }, 0);
    r
}

fn udev_message(action: &str, subsystem: &str, name: &str, magic: u32) -> Vec<u8> {
    let mut m = vec![0u8; 40];
    m[..8].copy_from_slice(b"libudev\0");
    m[8..12].copy_from_slice(&magic.to_be_bytes());
    m[12..16].copy_from_slice(&40u32.to_ne_bytes());
    let body: Vec<u8> = [format!("ACTION={action}"), format!("SUBSYSTEM={subsystem}"), format!("INTERFACE={name}")]
        .iter()
        .flat_map(|p| p.bytes().chain(std::iter::once(0)))
        .collect();
    m[16..20].copy_from_slice(&40u32.to_ne_bytes());
    m[20..24].copy_from_slice(&(body.len() as u32).to_ne_bytes());
    m.extend(body);
    m
}

/// Multicast on NETLINK_KOBJECT_UEVENT group 2 (udevd's processed events) in this thread's namespace.
fn multicast(messages: &[Vec<u8>]) {
    // SAFETY: plain netlink socket; addr and buffers outlive the calls.
    unsafe {
        let s = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_KOBJECT_UEVENT);
        assert!(s >= 0, "uevent socket: {}", std::io::Error::last_os_error());
        let mut addr: libc::sockaddr_nl = std::mem::zeroed();
        addr.nl_family = libc::AF_NETLINK as u16;
        addr.nl_groups = 2;
        for m in messages {
            let rc = libc::sendto(
                s,
                m.as_ptr().cast(),
                m.len(),
                0,
                (&addr as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as u32,
            );
            assert!(rc >= 0, "uevent send: {}", std::io::Error::last_os_error());
        }
        libc::close(s);
    }
}

/// Restores /run/udev/control to how the test found it.
struct ControlFile {
    created: bool,
    created_dir: bool,
}

impl ControlFile {
    fn set(&self, present: bool) {
        if present {
            std::fs::create_dir_all("/run/udev").unwrap();
            if !std::path::Path::new(CONTROL).exists() {
                std::fs::write(CONTROL, b"").unwrap();
            }
        } else if self.created {
            let _ = std::fs::remove_file(CONTROL);
        }
    }
}

impl Drop for ControlFile {
    fn drop(&mut self) {
        if self.created {
            let _ = std::fs::remove_file(CONTROL);
        }
        if self.created_dir {
            let _ = std::fs::remove_dir("/run/udev");
        }
    }
}

/// `udev_settle_matches_go` changes host udev state (see the module docs): only with
/// `CK_DK2_HOST_UDEV=1`, on a disposable machine.
fn host_udev_enabled() -> bool {
    if std::env::var("CK_DK2_HOST_UDEV").as_deref() == Ok("1") {
        return true;
    }
    eprintln!(
        "skipped: udev_settle_matches_go writes {CONTROL} and multicasts libudev messages to the host's udev \
         listeners; run it only on a disposable machine with CK_DK2_HOST_UDEV=1"
    );
    false
}

#[test]
fn udev_settle_matches_go() {
    let Some(dir) = setup() else { return };
    if !host_udev_enabled() {
        return;
    }
    let control = ControlFile {
        created: !std::path::Path::new(CONTROL).exists(),
        created_dir: !std::path::Path::new("/run/udev").exists(),
    };
    if !control.created {
        eprintln!("note: {CONTROL} exists here; the absent cases are not run");
    }
    let mut own = Driver::start(&dir, None);
    let mut init = in_pid1_namespace(|| Driver::start(&dir, None));
    let separate = inode("/proc/thread-self/ns/net") != inode("/proc/1/ns/net");
    let mut combos = 0;
    for present in [true, false] {
        if !present && !control.created {
            continue;
        }
        control.set(present);
        assert_eq!(own.call("manages"), b(tc_udev_manages_network_namespace()), "own namespace, control {present}");
        let ours = in_pid1_namespace(tc_udev_manages_network_namespace);
        assert_eq!(init.call("manages"), b(ours), "PID 1's namespace, control {present}");
        assert_eq!(ours, present, "PID 1's namespace, control {present}");
        if separate {
            assert!(!tc_udev_manages_network_namespace());
        }
        combos += 2;
    }
    control.set(true);
    let rounds = env_num("CK_DK2_UDEV", 24);
    let msg = (0usize..4, prop::bool::weighted(0.8), prop::bool::weighted(0.8), prop::bool::weighted(0.9));
    let strategy = (prop::collection::vec(0usize..3, 1..4), prop::collection::vec(msg, 0..7));
    let mut runner = TestRunner::default();
    let mut settled_rounds = 0;
    for round in 0..rounds {
        let (names, msgs) = strategy.new_tree(&mut runner).unwrap().current();
        let names: Vec<&str> = names.iter().map(|&i| POOL[i]).collect();
        let messages: Vec<Vec<u8>> = msgs
            .iter()
            .map(|&(n, add, net, magic)| {
                udev_message(
                    if add { "add" } else { "remove" },
                    if net { "net" } else { "block" },
                    POOL[n],
                    if magic { 0xfeedcafe } else { 0xfeedcaff },
                )
            })
            .collect();
        let model =
            names.iter().all(|name| msgs.iter().any(|&(n, add, net, magic)| POOL[n] == *name && add && net && magic));
        let (ours, theirs) = in_pid1_namespace(|| {
            let mut settle = begin_tc_udev_settle(&names).expect("Rust subscribes in PID 1's namespace");
            assert_eq!(init.call(&format!("ubegin {}", names.join(" "))), "OK", "round {round}: Go subscribes");
            multicast(&messages);
            std::thread::sleep(Duration::from_millis(20));
            let start = Instant::now();
            settle.wait(Duration::from_millis(300));
            let ours = start.elapsed() < Duration::from_millis(250);
            assert!(!settle.is_open(), "round {round}: wait releases the subscription");
            (ours, init.call("uwait 300"))
        });
        let fields: Vec<&str> = theirs.split(' ').collect();
        assert_eq!(fields[0], "OK", "{theirs}");
        assert_eq!(fields[2], "1", "round {round}: Go wait releases the subscription");
        assert_eq!(b(ours), fields[1], "round {round}: settled for {names:?} after {msgs:?}");
        assert_eq!(ours, model, "round {round}: model for {names:?} after {msgs:?}");
        settled_rounds += usize::from(ours);
        // close twice is harmless
        in_pid1_namespace(|| {
            let mut settle = begin_tc_udev_settle(&names).unwrap();
            settle.close();
            settle.close();
            assert!(!settle.is_open());
            assert_eq!(init.call(&format!("ubegin {}", names.join(" "))), "OK");
            assert_eq!(init.call("uclose"), "OK 1");
        });
    }
    eprintln!("goref dk2 udev: {combos} manages combinations, {rounds} settle rounds ({settled_rounds} settled)");
}

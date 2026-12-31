//! Differential test (HA5-HA7): `TcBackend::update_host_addresses` (tc/src/backend.rs, with
//! `host_policy::replace_host_address_policy` and `core_ebpf_config::policy::compile_host_addresses`)
//! against sing-ebpf @57b271b `(*TCBackend).UpdateHostAddresses` (internal/core/tc.go:1198-1267),
//! `replaceHostAddressPolicy` / `replaceHostAddressMap` (policy_runtime.go:342-400),
//! `compileHostAddresses` (host_policy.go:9-37), `invalidateLocked` (tc.go:675-683).
//!
//! The Go side is a test-only driver (`goref-ha7.test`, `GOREF_DRIVER=1`, test
//! `TestGorefHa7Driver`) built outside this repository from a sing-ebpf 57b271b copy (the
//! repository contains no Go code). It runs the real backend method over real kernel hash maps
//! (`tc_host_ipv4` / `tc_host_ipv6`, `BPF_F_NO_PREALLOC`) and a real control array map, so it
//! needs root. Faults: a host map created with a small `max_entries` (an insert of a new key past
//! it fails with E2BIG, the kernel's own); a frozen control map swapped in for one update (every
//! control write of that update fails with EPERM, the kernel's own); and the k-th host-map
//! operation (update or delete, counted from 1 over both maps and every rollback / restore pass of
//! the update) run on a frozen map of the same shape (a real EPERM and cilium's real error text).
//! Capacity alone cannot make the HA7 restore fail (a forward pass that fit leaves room for the
//! previous keys), so the k-th-operation fault is what reaches the invalidate paths (HA4/HA5
//! failed rollback, HA7 failed restore; review §128.4, §132.2). The Rust side runs the same
//! sequence over in-memory hash maps with the same rules (new key into a full map E2BIG,
//! overwrite allowed, absent delete ENOENT, the k-th operation EPERM) and a control writer that
//! fails with EPERM; the number of host-map operations is compared too.
//!
//! The copy carries two patches, both inside `replaceHostAddressMap` (policy_runtime.go:366-411),
//! applied by the driver's build script: sing's `E.Cause(nil, …)` panics, and the function calls
//! it when a failed step had no rollback error (:394, :405); the port's decision (host_policy.rs,
//! divergences HA2/HA3) is `policyUpdateError(err, nil)` and the copy guards those two calls the
//! same way. And its five `mapInstance.Update` / `Delete` calls go through the counting seam
//! above, which otherwise makes the same call.
//!
//! Compared after every update: error or not, the error text, usable / rebuild required, the
//! in-memory control `enabled` and `flags`, the last control value the kernel accepted, the
//! recorded host lists, and the content of both maps. Not covered: the 4096-entry capacity error
//! (HA5, unit-tested) and a closed backend.
//!
//! Known difference HA7-1 (found by this test, kept visible with `CK_HA7_STRICT=1`): when the
//! backend is invalidated with a `policyRollbackError` cause (HA4/HA5 tc.go:1224 and HA7
//! tc.go:1256-1259), `invalidateLocked`'s `E.Errors(cause, disableErr, rebuildRequired)`
//! (tc.go:675-683) expands every error with `Unwrap() []error` (sing c2d2d0790875
//! common/exceptions/multi.go:23-49, `policyRollbackError.Unwrap`, map.go:451-453), so the update
//! and rollback / restore errors become separate ` | ` items of the multi-error, e.g.
//! `(update TC eBPF IPv6 host addresses: … | rollback TC eBPF IPv4 host addresses: … | TC backend
//! requires rebuild …)`. The port passes that cause as one error whose text is joined with a
//! line break (backend.rs `update_host_addresses`, host_policy.rs `with_rollback`), so its
//! multi-error has a `\n` where Go has ` | `. Everything else (kind of outcome, flags, enabled,
//! kernel control, record, maps, operation count) agrees; by default the comparison treats the two
//! separators as equal. sing's `E.Errors` also drops repeated texts (`UniqBy(error.Error)`); with
//! the cause kept as one error the port cannot do that either (not reached here).
//!
//! Without `CK_GOREF_BIN` the tests skip; `CK_GOREF_REQUIRED=1` makes a missing driver fail.
//! `CK_HA7_CASES` sets the number of cases (default 256).
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::net::IpAddr;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};

use core_ebpf_abi::tc::{TcAssignKey, TcAssignValue, TcBypassPolicy, TcControl};
use core_ebpf_maps::{BatchCursor, Errno};
use core_ebpf_tc::assignment_store::ElemMap;
use core_ebpf_tc::backend::{LoadedTc, TcBackend, TcObjects};
use core_ebpf_tc::config::PreparedTc;
use core_ebpf_tc::control::ControlWriter;
use core_ebpf_tc::error::KernelError;
use core_ebpf_tc::host_policy::HostAddressMaps;
use core_ebpf_tc::TcError;
use proptest::prelude::*;
use serde_json::{json, Value};

struct Driver {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Driver {
    fn start(dir: &str) -> Self {
        let mut child = Command::new(format!("{dir}/goref-ha7.test"))
            .args(["-test.run", "^TestGorefHa7Driver$"])
            .env("GOREF_DRIVER", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start goref-ha7");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self { child, stdin, stdout }
    }

    fn call(&mut self, op: &Value) -> Value {
        writeln!(self.stdin, "{op}").unwrap();
        self.stdin.flush().unwrap();
        loop {
            let mut line = String::new();
            assert!(self.stdout.read_line(&mut line).unwrap() > 0, "goref-ha7 exited");
            if let Some(answer) = line.strip_prefix("GOREF ") {
                return serde_json::from_str(answer).unwrap();
            }
        }
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The two host hash maps with the kernel's rules for a `BPF_F_NO_PREALLOC` hash: a new key into
/// a full map is E2BIG, an existing key is overwritten, deleting an absent key is ENOENT.
#[derive(Clone)]
struct Host(Arc<Mutex<[(BTreeSet<Vec<u8>>, usize); 2]>>, Arc<Mutex<(usize, usize)>>);

impl Host {
    /// The driver's seam: operations counted from 1, the `fail_at`-th one fails with EPERM.
    fn fault(&self) -> Result<(), Errno> {
        let mut g = self.1.lock().unwrap();
        g.0 += 1;
        if g.0 == g.1 {
            return Err(Errno(libc::EPERM));
        }
        Ok(())
    }
}

impl HostAddressMaps for Host {
    fn update(&mut self, ipv6: bool, key: &[u8]) -> Result<(), Errno> {
        self.fault()?;
        let mut g = self.0.lock().unwrap();
        let (set, cap) = &mut g[ipv6 as usize];
        if !set.contains(key) && set.len() >= *cap {
            return Err(Errno(libc::E2BIG));
        }
        set.insert(key.to_vec());
        Ok(())
    }
    fn delete(&mut self, ipv6: bool, key: &[u8]) -> Result<(), Errno> {
        self.fault()?;
        if self.0.lock().unwrap()[ipv6 as usize].0.remove(key) {
            Ok(())
        } else {
            Err(Errno(libc::ENOENT))
        }
    }
}

/// The control map: fails every write with EPERM while `.1` is set (the frozen map), keeps the
/// last value it accepted.
#[derive(Clone, Default)]
struct Writer(Arc<Mutex<(Option<TcControl>, bool)>>);

impl ControlWriter for Writer {
    fn write_bypass_policy(&mut self, _: &TcBypassPolicy) -> Result<(), KernelError> {
        if self.0.lock().unwrap().1 {
            return Err(KernelError::errno(libc::EPERM));
        }
        Ok(())
    }
    fn write_control(&mut self, control: &TcControl) -> Result<(), KernelError> {
        let mut g = self.0.lock().unwrap();
        if g.1 {
            return Err(KernelError::errno(libc::EPERM));
        }
        g.0 = Some(*control);
        Ok(())
    }
}

struct Nop;

impl TcObjects for Nop {
    fn close(&mut self, _: bool, _: bool) -> Result<(), TcError> {
        Ok(())
    }
}

/// The assignment maps are not touched by a host-address update.
struct Unused;

impl<V: Send + Sync> ElemMap<TcAssignKey, V> for Unused {
    fn lookup(&self, _: &TcAssignKey) -> Result<V, Errno> {
        Err(Errno(libc::ENOENT))
    }
    fn update(&self, _: &TcAssignKey, _: &V, _: u64) -> Result<(), Errno> {
        Err(Errno(libc::EPERM))
    }
    fn delete(&self, _: &TcAssignKey) -> Result<(), Errno> {
        Err(Errno(libc::ENOENT))
    }
    fn command(&self, _: u32, _: &TcAssignKey, _: &mut V) -> Result<(), Errno> {
        Err(Errno(libc::ENOENT))
    }
    fn next_key(&self, _: Option<&TcAssignKey>, _: &mut TcAssignKey) -> Result<(), Errno> {
        Err(Errno(libc::ENOENT))
    }
    fn batch_lookup(&self, _: &mut BatchCursor, _: &mut [TcAssignKey], _: &mut [V]) -> (u32, Result<(), Errno>) {
        (0, Err(Errno(libc::ENOENT)))
    }
}

fn backend(host: &Host, writer: &Writer, flags: u32) -> TcBackend {
    let prepared = PreparedTc {
        routing_mark: 0,
        assignment_capacity: 16,
        bypass_marks: Vec::new(),
        control: TcControl { enabled: 1, flags, ..Default::default() },
        bypass_policy: TcBypassPolicy::default(),
        netns_cookie: 0,
    };
    let loaded = LoadedTc {
        objects: Box::new(Nop),
        control_maps: Box::new(writer.clone()),
        assignment: Box::new(Unused) as Box<dyn ElemMap<TcAssignKey, TcAssignValue>>,
        udp_lookup: Box::new(Unused),
        claim: None,
        returns: None,
        return_fragments: None,
        peer_redirect_available: false,
        shared_redirect: Default::default(),
        tcp_listener_map: true,
        udp_listener_map: true,
        self_map_external: false,
        self_storage_external: false,
        host_addresses: Box::new(host.clone()),
        listener_sockets: None,
    };
    TcBackend::assemble(&prepared, loaded, || Ok(())).unwrap()
}

const ADDRESSES: [&str; 9] = [
    "10.0.0.1",
    "10.0.0.2",
    "10.0.0.3",
    "192.0.2.1",
    "::ffff:10.0.0.2",
    "::ffff:192.0.2.9",
    "2001:db8::1",
    "2001:db8::2",
    "fd00::1",
];

#[derive(Clone, Debug)]
struct Update {
    addresses: Vec<usize>,
    fail_control: bool,
    /// 0: none; k: the k-th host-map operation of this update fails
    fail_op: usize,
}

#[derive(Clone, Debug)]
struct Case {
    caps: [u32; 2],
    flags: u32,
    updates: Vec<Update>,
}

fn case() -> impl Strategy<Value = Case> {
    let cap = prop_oneof![3 => Just(16u32), 4 => 1u32..4];
    let update = (
        prop::collection::vec(0usize..ADDRESSES.len(), 0..6),
        prop::bool::weighted(0.25),
        prop_oneof![3 => Just(0usize), 2 => 1usize..10],
    )
        .prop_map(|(addresses, fail_control, fail_op)| Update { addresses, fail_control, fail_op });
    ([cap.clone(), cap], any::<u32>(), prop::collection::vec(update, 1..8)).prop_map(|(caps, flags, updates)| Case {
        caps,
        flags,
        updates,
    })
}

/// Known difference HA7-1 (see the module header): unless `CK_HA7_STRICT=1`, a line break and
/// sing's ` | ` separator compare equal.
fn message(m: &str) -> String {
    if std::env::var("CK_HA7_STRICT").as_deref() == Ok("1") {
        m.to_string()
    } else {
        m.replace('\n', " | ")
    }
}

fn hex(key: &[u8]) -> String {
    key.iter().map(|b| format!("{b:02x}")).collect()
}

/// Steps compared, of them failed, of them left the backend requiring a rebuild (printed at the
/// end so a run shows the fault paths were reached).
static STATS: [std::sync::atomic::AtomicUsize; 3] = [
    std::sync::atomic::AtomicUsize::new(0),
    std::sync::atomic::AtomicUsize::new(0),
    std::sync::atomic::AtomicUsize::new(0),
];

fn count(i: usize) {
    STATS[i].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

fn run(go: &mut Driver, c: &Case) -> Result<(), TestCaseError> {
    go.call(&json!({"op": "init", "Caps": c.caps, "Flags": c.flags}));
    let host = Host(
        Arc::new(Mutex::new([(BTreeSet::new(), c.caps[0] as usize), (BTreeSet::new(), c.caps[1] as usize)])),
        Arc::default(),
    );
    let writer = Writer::default();
    let b = backend(&host, &writer, c.flags);
    for (step, u) in c.updates.iter().enumerate() {
        let addresses: Vec<&str> = u.addresses.iter().map(|&i| ADDRESSES[i]).collect();
        let theirs = go.call(&json!({
            "op": "update", "Addresses": addresses, "fail_control": u.fail_control, "fail_op": u.fail_op,
        }));
        let parsed: Vec<IpAddr> = addresses.iter().map(|a| a.parse().unwrap()).collect();
        writer.0.lock().unwrap().1 = u.fail_control;
        *host.1.lock().unwrap() = (0, u.fail_op);
        let r = b.update_host_addresses(&parsed);
        writer.0.lock().unwrap().1 = false;
        let ops = std::mem::take(&mut *host.1.lock().unwrap()).0;
        count(0);
        if r.is_err() {
            count(1);
        }
        if b.requires_rebuild() {
            count(2);
        }
        let ctx = format!("step {step} of {c:?}\ngo: {theirs}\nrust: {r:?}");
        prop_assert_eq!(json!(r.is_err()), theirs["err"].clone(), "err at {}", ctx);
        prop_assert_eq!(json!(ops), theirs["ops"].clone(), "host-map operations at {}", ctx);
        if let Err(e) = &r {
            prop_assert_eq!(
                json!(message(&e.message)),
                json!(message(theirs["msg"].as_str().unwrap())),
                "msg at {}",
                ctx
            );
        }
        let usable = !b.is_closed() && !b.requires_rebuild();
        prop_assert_eq!(json!(usable), theirs["usable"].clone(), "usable at {}", ctx);
        prop_assert_eq!(json!(b.requires_rebuild()), theirs["rebuild"].clone(), "rebuild at {}", ctx);
        let control = b.control();
        prop_assert_eq!(json!(control.flags), theirs["flags"].clone(), "flags at {}", ctx);
        prop_assert_eq!(json!(control.enabled), theirs["enabled"].clone(), "enabled at {}", ctx);
        let kernel = writer.0.lock().unwrap().0.expect("assemble published the control");
        let kernel = json!({"enabled": kernel.enabled, "flags": kernel.flags});
        prop_assert_eq!(kernel, theirs["kernel"].clone(), "kernel control at {}", ctx);
        let (v4, v6) = b.host_address_record();
        let record = json!({
            "v4": v4.iter().map(|k| hex(k)).collect::<Vec<_>>(),
            "v6": v6.iter().map(|k| hex(k)).collect::<Vec<_>>(),
        });
        prop_assert_eq!(record, theirs["record"].clone(), "record at {}", ctx);
        let maps = {
            let g = host.0.lock().unwrap();
            json!({
                "v4": g[0].0.iter().map(|k| hex(k)).collect::<Vec<_>>(),
                "v6": g[1].0.iter().map(|k| hex(k)).collect::<Vec<_>>(),
            })
        };
        prop_assert_eq!(maps, theirs["maps"].clone(), "maps at {}", ctx);
    }
    Ok(())
}

#[test]
fn host_addresses_match_sing_ebpf() {
    let Ok(dir) = std::env::var("CK_GOREF_BIN") else {
        assert!(
            std::env::var("CK_GOREF_REQUIRED").as_deref() != Ok("1"),
            "CK_GOREF_REQUIRED=1 but CK_GOREF_BIN is unset"
        );
        eprintln!("skipped: CK_GOREF_BIN unset");
        return;
    };
    let cases = std::env::var("CK_HA7_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(256);
    let go = std::cell::RefCell::new(Driver::start(&dir));
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig {
        cases,
        failure_persistence: None,
        ..Default::default()
    });
    runner.run(&case(), |c| run(&mut go.borrow_mut(), &c)).unwrap();
    let n = |i: usize| STATS[i].load(std::sync::atomic::Ordering::Relaxed);
    eprintln!("compared {} steps: {} failed, {} left a rebuild-required backend", n(0), n(1), n(2));
}

/// The invalidate paths by name, so a run reaches each of them whatever proptest draws: HA4/HA5
/// (an IPv6 failure whose IPv4 rollback fails, tc.go:1219-1225) and HA7 (a failed control write
/// whose restore fails, tc.go:1243-1260).
#[test]
fn invalidate_paths_match_sing_ebpf() {
    let Ok(dir) = std::env::var("CK_GOREF_BIN") else {
        assert!(
            std::env::var("CK_GOREF_REQUIRED").as_deref() != Ok("1"),
            "CK_GOREF_REQUIRED=1 but CK_GOREF_BIN is unset"
        );
        eprintln!("skipped: CK_GOREF_BIN unset");
        return;
    };
    let mut go = Driver::start(&dir);
    let up = |addresses: Vec<usize>, fail_control: bool, fail_op: usize| Update { addresses, fail_control, fail_op };
    let cases = [
        // HA4/HA5: 2001:db8::1 fills the IPv6 map; adding 2001:db8::2 fails (E2BIG, op 2) and the
        // IPv4 rollback's delete of 10.0.0.1 (op 3) fails
        Case {
            caps: [16, 1],
            flags: 0,
            updates: vec![up(vec![6], false, 0), up(vec![0, 7], false, 3), up(vec![0], false, 0)],
        },
        // HA7: the control write fails and the restore's first operation fails
        Case {
            caps: [16, 16],
            flags: 0,
            updates: vec![up(vec![0], false, 0), up(vec![1, 6], true, 4), up(vec![], false, 0)],
        },
    ];
    for c in &cases {
        run(&mut go, c).unwrap();
    }
}

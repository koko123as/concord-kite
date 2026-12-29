//! Instance slots: the ownership proof shared kernel state is reclaimed under.
//!
//! Ported from reF1nd/sing-ebpf @ c897f17c110c `internal/ownership/instance_slot.go` (the upstream
//! home of the "instance slot ownership proof"; sing-box 8fcc403 only consumes it through
//! sing-ebpf, which is why `protocol/ebpf` has no source file for it).
//!
//! Several instances, in one process or in several, may share an interface, a cgroup or the
//! policy-routing database. Kernel state that has to be told apart per instance (clsact filter
//! names and handles, policy-routing identifiers, cgroup program names) is keyed by a slot number,
//! and a slot is owned by holding an abstract unix socket bound to the slot's name. The kernel
//! releases the binding when the owner exits, however it exits, so holding a slot is also the proof
//! that state an earlier holder left under the slot's names is stale and may be reclaimed. Abstract
//! socket names belong to a network namespace, which is the scope of every interface, route, rule
//! and sysctl coordinated this way. The names are byte-identical to sing-ebpf's so a sing-box and a
//! concord on one device recognise each other's slots (docs/ebpf-config.md §10).

use std::fmt;
use std::io::{self, BufRead};
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::time::{Duration, Instant};

#[cfg(target_os = "android")]
use std::os::android::net::SocketAddrExt;
#[cfg(target_os = "linux")]
use std::os::linux::net::SocketAddrExt;

/// instance_slot.go::MaxInstanceSlots
pub const MAX_INSTANCE_SLOTS: usize = 16;

/// instance_slot.go::InstanceMutexRetryInterval
pub const INSTANCE_MUTEX_RETRY_INTERVAL: Duration = Duration::from_millis(5);

/// instance_slot.go::DefaultInstanceMutexTimeout
pub const DEFAULT_INSTANCE_MUTEX_TIMEOUT: Duration = Duration::from_secs(5);

/// Errors of slot acquisition (texts as upstream).
#[derive(Debug)]
pub enum SlotError {
    /// instance_slot.go::ErrInstanceSlotsExhausted
    Exhausted,
    /// instance_slot.go::ErrInstanceSlotBusy
    Busy,
    /// `invalid sing-ebpf instance slot N`
    Invalid(i64),
    /// Any other bind failure (and, for `acquire_dead_instance_slots`, the release error joined).
    Io(String),
}

impl fmt::Display for SlotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SlotError::Exhausted => f.write_str("every sing-ebpf instance slot is in use"),
            SlotError::Busy => f.write_str("sing-ebpf instance slot is in use"),
            SlotError::Invalid(slot) => write!(f, "invalid sing-ebpf instance slot {slot}"),
            SlotError::Io(e) => f.write_str(e),
        }
    }
}

impl std::error::Error for SlotError {}

/// One held slot of a shared resource (instance_slot.go::InstanceSlot). Dropping it releases it.
#[derive(Debug)]
pub struct InstanceSlot {
    socket: Option<UnixDatagram>,
    index: usize,
}

impl InstanceSlot {
    /// The slot number keying this instance's kernel state. Slot 0 keeps the names older
    /// single-instance builds used, so it also excludes them.
    pub fn index(&self) -> usize {
        self.index
    }

    /// instance_slot.go::InstanceSlot.Close (idempotent).
    pub fn close(&mut self) {
        self.socket = None;
    }

    pub fn is_held(&self) -> bool {
        self.socket.is_some()
    }
}

/// Go `net.ListenUnixgram("unixgram", &net.UnixAddr{Name: name})`: a leading '@' is the abstract
/// namespace.
fn bind_abstract_socket(name: &str) -> io::Result<UnixDatagram> {
    match name.strip_prefix('@') {
        Some(abstract_name) => {
            let addr = SocketAddr::from_abstract_name(abstract_name.as_bytes())?;
            UnixDatagram::bind_addr(&addr)
        }
        None => UnixDatagram::bind(name),
    }
}

fn bind_error(name: &str, err: &io::Error) -> String {
    format!("listen unixgram {name}: bind: {err}")
}

/// instance_slot.go::AcquireInstanceSlot — the first free slot. `name(0)` must be the name older
/// builds used for their exclusive lock on the same resource.
pub fn acquire_instance_slot(name: &dyn Fn(usize) -> String) -> Result<InstanceSlot, SlotError> {
    for slot in 0..MAX_INSTANCE_SLOTS {
        match acquire_instance_slot_at(name, slot as i64) {
            Ok(s) => return Ok(s),
            Err(SlotError::Busy) => continue,
            Err(e) => return Err(e),
        }
    }
    Err(SlotError::Exhausted)
}

/// instance_slot.go::AcquireInstanceSlotAt — `Busy` when another live instance holds it.
pub fn acquire_instance_slot_at(name: &dyn Fn(usize) -> String, slot: i64) -> Result<InstanceSlot, SlotError> {
    if slot < 0 || slot >= MAX_INSTANCE_SLOTS as i64 {
        return Err(SlotError::Invalid(slot));
    }
    let slot = slot as usize;
    let slot_name = name(slot);
    match bind_abstract_socket(&slot_name) {
        Ok(socket) => Ok(InstanceSlot { socket: Some(socket), index: slot }),
        Err(e) if e.kind() == io::ErrorKind::AddrInUse => Err(SlotError::Busy),
        Err(e) => Err(SlotError::Io(bind_error(&slot_name, &e))),
    }
}

/// instance_slot.go::AcquireDeadInstanceSlots — binds every slot whose holder has exited. Holding
/// them proves the state their last holders left is stale and keeps a starting instance from taking
/// them until the caller has reclaimed that state and released them. Live holders are skipped.
pub fn acquire_dead_instance_slots(name: &dyn Fn(usize) -> String) -> Result<Vec<InstanceSlot>, SlotError> {
    let mut slots = Vec::new();
    for slot in 0..MAX_INSTANCE_SLOTS {
        let slot_name = name(slot);
        match bind_abstract_socket(&slot_name) {
            Ok(socket) => slots.push(InstanceSlot { socket: Some(socket), index: slot }),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => {}
            Err(e) => {
                // E.Errors(err, CloseInstanceSlots(slots)): closing a socket cannot fail here.
                close_instance_slots(&mut slots);
                return Err(SlotError::Io(bind_error(&slot_name, &e)));
            }
        }
    }
    Ok(slots)
}

/// instance_slot.go::CloseInstanceSlots
pub fn close_instance_slots(slots: &mut [InstanceSlot]) {
    for slot in slots {
        slot.close();
    }
}

/// instance_slot.go::InstanceSlotName — `base` for slot 0, `base/slot` otherwise.
pub fn instance_slot_name(base: &str, slot: usize) -> String {
    if slot == 0 {
        base.to_string()
    } else {
        format!("{base}/{slot}")
    }
}

/// A held instance mutex; dropping it releases it.
#[derive(Debug)]
pub struct InstanceMutex(#[allow(dead_code)] UnixDatagram);

/// Go `time.Duration.String` for the whole-millisecond durations used here.
fn go_duration(d: Duration) -> String {
    let ms = d.as_millis();
    if ms == 0 {
        return format!("{}ns", d.as_nanos());
    }
    if ms < 1000 {
        return format!("{ms}ms");
    }
    let secs = d.as_secs_f64();
    if secs.fract() == 0.0 {
        format!("{}s", d.as_secs())
    } else {
        format!("{secs}s")
    }
}

/// instance_slot.go::AcquireInstanceMutex — serialises a short critical section across every
/// sing-ebpf instance in the network namespace.
pub fn acquire_instance_mutex(name: &str, timeout: Duration) -> Result<InstanceMutex, String> {
    let deadline = Instant::now() + timeout;
    let socket_name = format!("@sing-ebpf-mutex/{name}");
    loop {
        match bind_abstract_socket(&socket_name) {
            Ok(socket) => return Ok(InstanceMutex(socket)),
            Err(e) if e.kind() != io::ErrorKind::AddrInUse => {
                return Err(format!("lock sing-ebpf {name}: {}", bind_error(&socket_name, &e)));
            }
            Err(e) => {
                if Instant::now() >= deadline {
                    return Err(format!(
                        "lock sing-ebpf {name}: held by another instance for more than {}: {}",
                        go_duration(timeout),
                        bind_error(&socket_name, &e)
                    ));
                }
                std::thread::sleep(INSTANCE_MUTEX_RETRY_INTERVAL);
            }
        }
    }
}

/// instance_slot.go::InstanceLease — a named claim other instances can enumerate, carrying what a
/// later holder needs once the recording instance is gone (e.g. a sysctl value to restore).
#[derive(Debug)]
pub struct InstanceLease {
    socket: Option<UnixDatagram>,
    /// The bound name in /proc/net/unix form.
    name: String,
    value: String,
}

impl InstanceLease {
    pub fn value(&self) -> &str {
        &self.value
    }
    pub fn close(&mut self) {
        self.socket = None;
    }
}

fn instance_lease_prefix(key: &str) -> String {
    format!("@sing-ebpf-lease/{key}/")
}

fn random_nonce_hex() -> io::Result<String> {
    use std::io::Read;
    let mut nonce = [0u8; 8];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut nonce)?;
    Ok(nonce.iter().map(|b| format!("{b:02x}")).collect())
}

/// instance_slot.go::AcquireInstanceLease — `value` must be non-empty and contain no '/'. The name
/// carries a random nonce because PIDs are not unique across PID namespaces sharing a netns.
pub fn acquire_instance_lease(key: &str, value: &str) -> Result<InstanceLease, String> {
    if value.contains('/') || value.is_empty() {
        return Err(format!("invalid sing-ebpf lease value {value:?}"));
    }
    let mut last = None;
    for _ in 0..4 {
        let nonce = random_nonce_hex().map_err(|e| format!("publish sing-ebpf lease {key}: {e}"))?;
        let name = format!("{}{value}/{nonce}", instance_lease_prefix(key));
        match bind_abstract_socket(&name) {
            Ok(socket) => return Ok(InstanceLease { socket: Some(socket), name, value: value.to_string() }),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => last = Some(bind_error(&name, &e)),
            Err(e) => return Err(format!("publish sing-ebpf lease {key}: {}", bind_error(&name, &e))),
        }
    }
    Err(format!("publish sing-ebpf lease {key}: {}", last.unwrap_or_default()))
}

/// instance_slot.go::InstanceLeaseValues — values of the live leases on `key`, excluding `own`.
/// The caller must hold the key's instance mutex for the answer to stay true.
pub fn instance_lease_values(key: &str, own: Option<&InstanceLease>) -> Result<Vec<String>, String> {
    let own_name = own.filter(|l| l.socket.is_some()).map(|l| l.name.as_str());
    let prefix = instance_lease_prefix(key);
    let names = list_abstract_socket_names(&prefix)?;
    Ok(names
        .into_iter()
        .filter(|name| Some(name.as_str()) != own_name)
        .filter_map(|name| {
            let rest = name.strip_prefix(&prefix)?;
            let (value, _) = rest.split_once('/')?;
            (!value.is_empty()).then(|| value.to_string())
        })
        .collect())
}

/// instance_slot.go::procNetUnixPaths — the calling thread's view first.
const PROC_NET_UNIX_PATHS: [&str; 2] = ["/proc/thread-self/net/unix", "/proc/net/unix"];

/// instance_slot.go::listAbstractSocketNames
fn list_abstract_socket_names(prefix: &str) -> Result<Vec<String>, String> {
    let mut open_errs = Vec::new();
    for path in PROC_NET_UNIX_PATHS {
        match std::fs::File::open(path) {
            Ok(file) => return parse_abstract_socket_names(io::BufReader::new(file), prefix),
            Err(e) => open_errs.push(format!("open {path}: {e}")),
        }
    }
    let joined = if open_errs.len() == 1 { open_errs.remove(0) } else { format!("({})", open_errs.join(" | ")) };
    Err(format!("list sing-ebpf instance leases: {joined}"))
}

/// instance_slot.go::parseAbstractSocketNames — field 8 of each /proc/net/unix row after the header.
pub fn parse_abstract_socket_names(reader: impl BufRead, prefix: &str) -> Result<Vec<String>, String> {
    let mut names: Vec<String> = Vec::new();
    for (i, line) in reader.lines().enumerate() {
        let line = line.map_err(|e| format!("list sing-ebpf instance leases: {e}"))?;
        if i == 0 {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 {
            continue;
        }
        let name = fields[7];
        if !name.starts_with(prefix) || names.iter().any(|n| n == name) {
            continue;
        }
        names.push(name.to_string());
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// instance_slot_test.go::testInstanceName — short, per-process abstract names.
    fn test_instance_name(suffix: &str) -> String {
        format!("@sing-ebpf-test-{}-{suffix}", std::process::id())
    }

    // instance_slot_test.go::TestAcquireInstanceSlotTakesTheFirstFreeSlot
    #[test]
    fn acquire_instance_slot_takes_the_first_free_slot() {
        let base = test_instance_name("slot");
        let name = |slot: usize| instance_slot_name(&base, slot);
        let mut held = Vec::new();
        for want in 0..MAX_INSTANCE_SLOTS {
            let slot = acquire_instance_slot(&name).unwrap_or_else(|e| panic!("acquire slot {want}: {e}"));
            assert_eq!(slot.index(), want);
            held.push(slot);
        }
        assert!(matches!(acquire_instance_slot(&name), Err(SlotError::Exhausted)));
        held[0].close();
        let reused = acquire_instance_slot(&name).expect("the released slot 0 was not available again");
        assert_eq!(reused.index(), 0);
    }

    // instance_slot_test.go::TestAcquireInstanceSlotAt
    #[test]
    fn acquire_instance_slot_at_index() {
        let base = test_instance_name("slot-at");
        let name = |slot: usize| instance_slot_name(&base, slot);
        let first = acquire_instance_slot_at(&name, 3).unwrap();
        assert_eq!(first.index(), 3);
        assert!(matches!(acquire_instance_slot_at(&name, 3), Err(SlotError::Busy)));
        let err = acquire_instance_slot_at(&name, MAX_INSTANCE_SLOTS as i64).unwrap_err();
        assert_eq!(err.to_string(), "invalid sing-ebpf instance slot 16");
        let _other = acquire_instance_slot_at(&name, 4).expect("acquiring another slot");
    }

    // instance_slot_test.go::TestInstanceSlotNameKeepsTheLegacyNameForSlotZero
    #[test]
    fn instance_slot_name_keeps_the_legacy_name_for_slot_zero() {
        assert_eq!(instance_slot_name("@sing-ebpf-tc-7", 0), "@sing-ebpf-tc-7");
        assert_eq!(instance_slot_name("@sing-ebpf-tc-7", 3), "@sing-ebpf-tc-7/3");
    }

    // instance_slot_test.go::TestAcquireInstanceMutexWaitsForTheHolder
    #[test]
    fn acquire_instance_mutex_waits_for_the_holder() {
        let name = test_instance_name("mutex").trim_start_matches('@').to_string();
        let held = acquire_instance_mutex(&name, Duration::from_secs(1)).unwrap();
        let err = acquire_instance_mutex(&name, Duration::from_millis(20)).unwrap_err();
        assert!(err.contains("held by another instance for more than 20ms"), "{err}");
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            drop(held);
        });
        let waited = acquire_instance_mutex(&name, Duration::from_secs(5));
        releaser.join().unwrap();
        assert!(waited.is_ok(), "the mutex was not taken once its holder released it: {waited:?}");
    }

    // instance_slot_test.go::TestInstanceLeaseValuesListsTheOtherLeases
    #[test]
    fn instance_lease_values_lists_the_other_leases() {
        let key = test_instance_name("lease").trim_start_matches('@').to_string();
        let first = acquire_instance_lease(&key, "2").unwrap();
        assert_eq!(instance_lease_values(&key, Some(&first)).unwrap(), Vec::<String>::new());
        let mut second = acquire_instance_lease(&key, "1").unwrap();
        assert_eq!(instance_lease_values(&key, Some(&first)).unwrap(), vec!["1"]);
        let mut all = instance_lease_values(&key, None).unwrap();
        all.sort();
        assert_eq!(all, vec!["1", "2"]);
        second.close();
        assert!(instance_lease_values(&key, Some(&first)).unwrap().is_empty(), "a closed lease is still listed");
        assert!(acquire_instance_lease(&key, "a/b").is_err());
        assert_eq!(first.value(), "2");
    }

    // instance_slot_test.go::TestParseAbstractSocketNames
    #[test]
    fn parse_abstract_socket_names_rows() {
        let listing = "Num       RefCount Protocol Flags    Type St Inode Path
0000000000000000: 00000002 00000000 00000000 0002 01 1001 @sing-ebpf-lease/k/2/10.1
0000000000000000: 00000002 00000000 00010000 0001 01 1002 /run/systemd/notify
0000000000000000: 00000003 00000000 00000000 0001 03 1003
0000000000000000: 00000002 00000000 00000000 0002 01 1004 @sing-ebpf-lease/k/0/11.4
0000000000000000: 00000002 00000000 00000000 0002 01 1005 @sing-ebpf-lease/other/1/12.1
";
        let names = parse_abstract_socket_names(listing.as_bytes(), "@sing-ebpf-lease/k/").unwrap();
        assert_eq!(names, vec!["@sing-ebpf-lease/k/2/10.1", "@sing-ebpf-lease/k/0/11.4"]);
    }

    // instance_slot_test.go::TestAcquireDeadInstanceSlotsSkipsLiveHolders
    #[test]
    fn acquire_dead_instance_slots_skips_live_holders() {
        let base = test_instance_name("dead");
        let name = |slot: usize| instance_slot_name(&base, slot);
        let mut live: Vec<InstanceSlot> = (0..3).map(|_| acquire_instance_slot(&name).unwrap()).collect();
        live[1].close(); // slot 1's holder exits
        let mut dead = acquire_dead_instance_slots(&name).unwrap();
        let indexes: Vec<usize> = dead.iter().map(InstanceSlot::index).collect();
        let mut want = vec![1];
        want.extend(3..MAX_INSTANCE_SLOTS);
        assert_eq!(indexes, want);
        assert!(acquire_instance_slot(&name).is_err(), "a starting instance took a slot being reclaimed");
        close_instance_slots(&mut dead);
        let slot = acquire_instance_slot(&name).unwrap();
        assert_eq!(slot.index(), 1);
        live.push(slot);
    }

    #[test]
    fn go_duration_format() {
        assert_eq!(go_duration(Duration::from_millis(20)), "20ms");
        assert_eq!(go_duration(Duration::from_secs(5)), "5s");
        assert_eq!(go_duration(Duration::from_millis(1500)), "1.5s");
    }
}

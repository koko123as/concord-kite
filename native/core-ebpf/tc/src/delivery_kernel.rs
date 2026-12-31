//! The production [`crate::delivery::DeliveryKernel`] (b.2 B2, part 2): the kernel calls the
//! delivery link makes, over rtnetlink (N5f `default_iface::execute`) and `/proc/sys` files.
//! This part holds the link lookup and the sysctl files; the pair add, addresses, neighbours,
//! routes, udev settle and the namespace switch follow (part 3+).
//!
//! Behaviour list (one test each, in `delivery_kernel_tests.rs`; `nl` = sagernet/netlink
//! @b006b90 link_linux.go, `del` = sing-ebpf @57b271b runtime/tc_delivery.go):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | DK1 | a link reply reads as `LinkDeserialize`: index, `Type()` = IFLA_INFO_KIND without its NUL (`device` without one), hardware address only when some byte is non-zero, up = IFF_UP, running = IFF_RUNNING, IFLA_MTU | nl:1760-1770, 1793-1803, 1945-1958, 2031-2033 |
//! | DK2 | `LinkByName`: one reply is the link; ENODEV / ENOENT / no reply is not found (`tcLinkNotFound`, `Ok(None)`); more than one reply is an error; EINVAL switches to the dump and later lookups dump too; the dump keeps the first RTM_NEWLINK of that name | nl:1655-1679, 1621-1648, 1735-1756; tc_netlink.go:301-307 |
//! | DK4 | names come from the process id and one process-wide sequence (`tcVethSequence.Add(1)`, wrapping, shared by every data plane); addresses from the kernel's random source (`crypto/rand`: getrandom, its error kept) | tc_dataplane.go:31; del:28-35, 59-60 |
//! | DK5 | link requests: dormant = RTM_SETLINK ack, ifinfomsg of the index, IFLA_LINKMODE 1 then IFLA_OPERSTATE 5; up = RTM_NEWLINK ack, change and flags IFF_UP; delete = RTM_DELLINK ack, ifinfomsg of the index; each sent through `Execute` with its error (errno) returned | tc_delivery_host.go:43-59; nl:378-391, 1606-1619 |
//! | DK3 | sysctl files are read and written as files (`os.ReadFile` / `os.WriteFile`), their errors keep the errno so optional settings can be skipped (`tcOptionalSysctlUnavailable`) | del:87-108 |

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use core_ebpf_probe::netlink::{attributes, NlError, NlMessage};

use crate::delivery::DeliveryLinkInfo;
use crate::error::KernelError;

const RTM_NEWLINK: u16 = 16;
const IFINFOMSG_LEN: usize = 16;
const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;

fn nl_err(e: NlError) -> KernelError {
    KernelError { errno: e.errno, message: e.message }
}

/// DK1: link_linux.go `LinkDeserialize`, the fields [`DeliveryLinkInfo`] carries.
pub fn parse_delivery_link(payload: &[u8]) -> Option<DeliveryLinkInfo> {
    if payload.len() < IFINFOMSG_LEN {
        return None;
    }
    let index = i32::from_ne_bytes(payload[4..8].try_into().ok()?);
    let flags = u32::from_ne_bytes(payload[8..12].try_into().ok()?);
    let mut link = DeliveryLinkInfo {
        index,
        kind: "device".into(),
        up: flags & libc::IFF_UP as u32 != 0,
        running: flags & libc::IFF_RUNNING as u32 != 0,
        ..Default::default()
    };
    for (t, v) in attributes(payload, IFINFOMSG_LEN) {
        match t & 0x3fff {
            IFLA_LINKINFO => {
                for (it, iv) in attributes(v, 0) {
                    if it & 0x3fff == IFLA_INFO_KIND && !iv.is_empty() {
                        link.kind = String::from_utf8_lossy(&iv[..iv.len() - 1]).into_owned();
                    }
                }
            }
            IFLA_ADDRESS if v.iter().any(|&b| b != 0) => link.hardware_addr = v.to_vec(),
            IFLA_MTU if v.len() >= 4 => link.mtu = u32::from_ne_bytes(v[..4].try_into().ok()?) as i32,
            _ => {}
        }
    }
    Some(link)
}

fn link_named(payload: &[u8], name: &str) -> bool {
    let mut found = None;
    for (t, v) in attributes(payload, IFINFOMSG_LEN) {
        if t & 0x3fff == IFLA_IFNAME && !v.is_empty() {
            // Go keeps the last IFLA_IFNAME
            found = Some(&v[..v.len() - 1]);
        }
    }
    found == Some(name.as_bytes())
}

fn not_found(errno: Option<i32>) -> bool {
    matches!(errno, Some(libc::ENODEV | libc::ENOENT))
}

/// DK2: `LinkByName` over a get and a dump, with the handle's `lookupByDump`.
pub fn delivery_link_by_name_with(
    name: &str,
    by_dump: &AtomicBool,
    get: impl FnOnce() -> Result<Vec<NlMessage>, NlError>,
    dump: impl FnOnce() -> Result<Vec<NlMessage>, NlError>,
) -> Result<Option<DeliveryLinkInfo>, KernelError> {
    let from_dump = |dump: Vec<NlMessage>| {
        Ok(dump
            .iter()
            .filter(|(t, p)| *t == RTM_NEWLINK && link_named(p, name))
            .find_map(|(_, p)| parse_delivery_link(p)))
    };
    if !by_dump.load(Ordering::Relaxed) {
        match get() {
            Ok(messages) => {
                return match core_ebpf_probe::default_iface::exec_get_link(messages) {
                    Ok((_, payload)) => Ok(parse_delivery_link(&payload)),
                    Err(e) if not_found(e.errno) => Ok(None),
                    Err(e) => Err(nl_err(e)),
                }
            }
            Err(e) if e.errno == Some(libc::EINVAL) => by_dump.store(true, Ordering::Relaxed),
            Err(e) if not_found(e.errno) => return Ok(None),
            Err(e) => return Err(nl_err(e)),
        }
    }
    match dump() {
        Ok(m) => from_dump(m),
        Err(e) => Err(nl_err(e)),
    }
}

static LOOKUP_BY_DUMP: AtomicBool = AtomicBool::new(false);

/// DK2 in the calling thread's network namespace.
pub fn delivery_link_by_name(name: &str) -> Result<Option<DeliveryLinkInfo>, KernelError> {
    use core_ebpf_probe::default_iface::execute;
    const RTM_GETLINK: u16 = 18;
    let fixed = [0u8; IFINFOMSG_LEN];
    let mut ifname = name.as_bytes().to_vec();
    ifname.push(0);
    let request = libc::NLM_F_REQUEST as u16;
    delivery_link_by_name_with(
        name,
        &LOOKUP_BY_DUMP,
        || execute(RTM_GETLINK, request, &fixed, &[(IFLA_IFNAME, &ifname)], 0),
        || execute(RTM_GETLINK, request | libc::NLM_F_DUMP as u16, &fixed, &[], RTM_NEWLINK),
    )
}

const RTM_DELLINK: u16 = 17;
const RTM_SETLINK: u16 = 19;
const IFLA_OPERSTATE: u16 = 16;
const IFLA_LINKMODE: u16 = 17;
/// tc_delivery_host.go:43-44
const TC_LINK_MODE_DORMANT: u8 = 1;
const TC_OPERATIONAL_STATE_DORMANT: u8 = 5;

/// One rtnetlink request: type, flags (`NLM_F_REQUEST` is added by `Execute`), the fixed header
/// and its attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkRequest {
    pub msg_type: u16,
    pub flags: u16,
    pub fixed: Vec<u8>,
    pub attrs: Vec<(u16, Vec<u8>)>,
}

fn ifinfomsg(index: i32, flags: u32, change: u32) -> Vec<u8> {
    let mut m = vec![0u8; IFINFOMSG_LEN];
    m[4..8].copy_from_slice(&index.to_ne_bytes());
    m[8..12].copy_from_slice(&flags.to_ne_bytes());
    m[12..16].copy_from_slice(&change.to_ne_bytes());
    m
}

const ACK: u16 = libc::NLM_F_REQUEST as u16 | libc::NLM_F_ACK as u16;

/// DK5: `setTCDeliveryHostLinkDormant` (tc_delivery_host.go:48-59)
pub fn dormant_request(index: i32) -> LinkRequest {
    LinkRequest {
        msg_type: RTM_SETLINK,
        flags: ACK,
        fixed: ifinfomsg(index, 0, 0),
        attrs: vec![(IFLA_LINKMODE, vec![TC_LINK_MODE_DORMANT]), (IFLA_OPERSTATE, vec![TC_OPERATIONAL_STATE_DORMANT])],
    }
}

/// DK5: `LinkSetUp` (link_linux.go:378-391)
pub fn link_set_up_request(index: i32) -> LinkRequest {
    let up = libc::IFF_UP as u32;
    LinkRequest { msg_type: libc::RTM_NEWLINK, flags: ACK, fixed: ifinfomsg(index, up, up), attrs: Vec::new() }
}

/// DK5: `LinkDel` (link_linux.go:1606-1619)
pub fn link_del_request(index: i32) -> LinkRequest {
    LinkRequest { msg_type: RTM_DELLINK, flags: ACK, fixed: ifinfomsg(index, 0, 0), attrs: Vec::new() }
}

/// DK5: `request.Execute(NETLINK_ROUTE, 0)` in the calling thread's namespace.
pub fn execute_link_request(request: &LinkRequest) -> Result<(), KernelError> {
    let attrs: Vec<(u16, &[u8])> = request.attrs.iter().map(|(t, d)| (*t, d.as_slice())).collect();
    core_ebpf_probe::default_iface::execute(request.msg_type, request.flags, &request.fixed, &attrs, 0)
        .map(|_| ())
        .map_err(nl_err)
}

static TC_VETH_SEQUENCE: AtomicU32 = AtomicU32::new(0);

/// DK4: `tcVethSequence.Add(1)` on a given counter.
pub fn next_sequence_in(counter: &AtomicU32) -> u32 {
    counter.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
}

/// DK4: the process-wide `tcVethSequence.Add(1)`.
pub fn next_tc_veth_sequence() -> u32 {
    next_sequence_in(&TC_VETH_SEQUENCE)
}

/// DK4: `os.Getpid()`
pub fn process_id() -> u32 {
    std::process::id()
}

/// DK4: `rand.Read` of 6 bytes (getrandom, retried on EINTR / short reads).
pub fn random_bytes() -> Result<[u8; 6], KernelError> {
    let mut out = [0u8; 6];
    random_bytes_with(
        &mut out,
        |b| {
            // SAFETY: b is a writable buffer of the length passed.
            let n = unsafe { libc::getrandom(b.as_mut_ptr().cast(), b.len(), 0) };
            if n < 0 {
                Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
            } else {
                Ok(n as usize)
            }
        },
        urandom_read,
    )?;
    Ok(out)
}

/// The message Go's `crypto/rand.Read` dies with (crypto/internal/sysrand/rand.go:41-49, Go 1.24+).
pub const RAND_READ_FAILED: &str = "crypto/rand: failed to read random data (see https://go.dev/issue/66821): ";

/// DK4: Go's `sysrand.read` on Linux (rand_getrandom.go:41-63): getrandom until full, EINTR
/// retried, ENOSYS falls back to /dev/urandom (rand.go:59-77); any other error is the one
/// `crypto/rand.Read` reports. Decision (as Q-J): Go is fatal there (`fatal(...)`), the core keeps
/// running and the caller gets the error with Go's fatal text.
pub fn random_bytes_with(
    b: &mut [u8],
    mut getrandom: impl FnMut(&mut [u8]) -> Result<usize, i32>,
    urandom: impl FnOnce(&mut [u8]) -> Result<(), KernelError>,
) -> Result<(), KernelError> {
    let fail = |e: KernelError| KernelError { errno: e.errno, message: format!("{RAND_READ_FAILED}{}", e.message) };
    let mut filled = 0;
    while filled < b.len() {
        match getrandom(&mut b[filled..]) {
            Ok(n) => filled += n,
            Err(libc::ENOSYS) => return urandom(&mut b[filled..]).map_err(fail),
            Err(libc::EINTR) => continue,
            Err(e) => return Err(fail(KernelError::errno(e))),
        }
    }
    Ok(())
}

/// rand.go:59-77 `urandomRead`: `os.Open("/dev/urandom")` then `Read` until full (errors are
/// `*fs.PathError`; end of file is `EOF`).
fn urandom_read(b: &mut [u8]) -> Result<(), KernelError> {
    use std::io::Read;
    const PATH: &str = "/dev/urandom";
    let mut f = std::fs::File::open(PATH).map_err(|e| path_err("open", PATH, e))?;
    let mut filled = 0;
    while filled < b.len() {
        match f.read(&mut b[filled..]) {
            Ok(0) => return Err(KernelError::other("EOF")),
            Ok(n) => filled += n,
            // os.File.Read retries EINTR itself (internal/poll ignoringEINTRIO)
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(path_err("read", PATH, e)),
        }
    }
    Ok(())
}

/// Go `*fs.PathError`: "<op> <path>: <Errno.Error()>" (io/fs/fs.go PathError.Error).
fn path_err(op: &str, path: &str, e: std::io::Error) -> KernelError {
    let errno = e.raw_os_error();
    let text = match errno {
        Some(n) => core_ebpf_probe::go_errno::go_errno_text(n as i64),
        None => e.to_string(),
    };
    KernelError { errno, message: format!("{op} {path}: {text}") }
}

/// DK3: `os.ReadFile` (tc_delivery.go:97): open/read errors are `*fs.PathError`.
pub fn read_sysctl_file(path: &str) -> Result<String, KernelError> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).map_err(|e| path_err("open", path, e))?;
    let mut out = String::new();
    f.read_to_string(&mut out).map_err(|e| path_err("read", path, e))?;
    Ok(out)
}

/// DK3: `os.WriteFile(path, value, 0o644)` (tc_delivery.go:104; an existing sysctl file: the mode
/// is not applied): open/write errors are `*fs.PathError`.
pub fn write_sysctl_file(path: &str, value: &str) -> Result<(), KernelError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .open(path)
        .map_err(|e| path_err("open", path, e))?;
    f.write_all(value.as_bytes()).map_err(|e| path_err("write", path, e))
}

#[cfg(test)]
#[path = "delivery_kernel_tests.rs"]
mod tests;

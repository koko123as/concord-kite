//! The hook half's kernel calls in production (b.2 B2-H): [`HookKernel`] on
//! [`ProdDeliveryKernel`] — BPF links (netkit, netns) over `BPF_LINK_CREATE`, their `Info()`,
//! clsact filters over rtnetlink (in the TC namespace when the kernel is inside it) and the
//! redirect-peer runtime probe.
//!
//! cilium/ebpf @862b60f0fc93 `link/netkit.go:29-67, 76-90`, `link/netns.go:18-55`,
//! `link/link_other.go:32-64` (`AttachRawLink`), `link/syscalls.go:114, 149` (feature names and
//! versions), `internal/feature.go:37-42`; sing-ebpf @57b271b `runtime/tc_netlink.go:175-299`
//! (`attachTCFilter`, `tcFilterAttached`, `detachTCFilter`, `ensureTCClsact`),
//! `runtime/tc_redirect_peer_probe.go:62-141` (`probePeer`), `runtime/tc_isolated_delivery.go:
//! 514-521` (the delivery filter detached inside the namespace).
//!
//! Behaviour list (one test each, in `delivery_hook_prod_tests.rs`; privileged ones `#[ignore]`,
//! run under sudo with `KITE_EBPF_PRIV=1`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | HP1 | `attach_tcx` fails with cilium's `tcx not supported (requires >= v6.6)` (no errno): TCX is not ported (decision 4), so every non-netkit pair takes clsact after recording `tcx_hook_unavailable`, as on a kernel without TCX | link/tcx.go:56-63, syscalls.go:114-140, feature.go:37-42 |
//! | HP2 | `attach_netkit`: a negative interface is `interface N is out of bounds`; `BPF_LINK_CREATE` with the program, the interface as target, `BPF_NETKIT_PRIMARY` (54) or `BPF_NETKIT_PEER` (55); a failure first asks `haveNetkit` (a trivial SchedCLS program linked to interface ^0: ENODEV = present, kept for the process) and returns `netkit not supported (requires >= v6.7)` (no errno) without it, else `attach netkit link: <errno text>` with its errno | link/netkit.go:29-67, syscalls.go:149-182, feature.go:118-155 |
//! | HP3 | `attach_netns`: outside the namespace it is `TC network namespace is required`; then in Go's order: only SkLookup (`BPF_SK_LOOKUP` 36) and FlowDissector programs attach, others `can't attach <type> to network namespace`; `haveBPFLink` (`bpf_link not supported (requires >= v5.7)`); a negative target `invalid target: use of closed file`; a closed program `invalid program: use of closed file`; a failed create is `create link: <errno text>`; the target is the namespace handle (`n.handle`) | link/netns.go:18-39, link_other.go:32-64, syscalls.go:77-92; tc_delivery_hooks.go:118-119 |
//! | HP4 | a link's `Info()`: TCX / netkit links report interface and attach point; a netns link reports nothing (neither TCX nor netkit); a failed `BPF_OBJ_GET_INFO_BY_FD` is `<kind> link info: <errno text>` with the errno dropped (cilium formats it with `%s`, so `errors.Is` fails); after `Close` the descriptor is -1 | link/netkit.go:76-90, tcx.go:76-90, netns.go:41-55; tc_delivery_hooks.go:200-210 |
//! | HP5 | `ensure_clsact` / `attach_filter` / `filter_attached` are the rtnetlink helpers of [`NetlinkTcOps`] on ingress (`HANDLE_MIN_INGRESS`), run inside the namespace while the kernel is entered | tc_netlink.go:175-247, 277-299 |
//! | HP6 | a filter's `Close` is `detachTCFilter` in the namespace it was attached in (gone filter / qdisc is not an error), once; its error keeps netlink's errno | tc_netlink.go:249-275, tc_dataplane.go:1034-1047, tc_isolated_delivery.go:514-521 |
//! | HP7 | `probe_peer`: the `sb_peer_probe` SchedCLS program (load failure `load TC peer probe: <e>`); TCX is not ported so it goes straight to clsact on the host end (`attach TC peer probe: <e>`, filter `sb_peer_probe`/0x5349, the caller's priority) into the return-filter slot; then in the namespace an AF_PACKET raw socket bound to EtherType 0x88b5 on the peer sends one 60-byte frame (dst peer MAC, src host MAC, the type, the peer name) and waits up to 100 ms for the same frame back on the peer, not outgoing; else `TC peer probe frame was not received`; socket errors `open / bind TC peer probe socket`, `send TC peer probe frame` | tc_redirect_peer_probe.go:62-141 |
//!
//! Decision (namespace of a filter, inferred): Go detaches the delivery filter inside
//! `d.namespace.with`; here the filter keeps a duplicate of the namespace handle it was attached
//! in, so `Close` (which takes no kernel) detaches it there. A namespace closed in between still
//! detaches (Go would return `file already closed`); the delivery link closes its filters before
//! its namespace, so the two agree on every path the data plane takes.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use core_ebpf_config::tc_cleanup::HANDLE_MIN_INGRESS;
use core_ebpf_probe::go_errno::go_errno_text;

use crate::attach::{FilterSpec, TcLinkOps};
use crate::dataplane_reconcile::TcFilterQuery;
use crate::delivery::PairView;
use crate::delivery_hooks::{AttachPoint, HookKernel, HookLinkInfo, HookResource, Owned};
use crate::delivery_prod::{namespace_required, run_in_namespace, ProdDeliveryKernel};
use crate::error::KernelError;
use crate::netlink::{detach_filter_errno, AttachedFilter, NetlinkTcOps};
use crate::TcError;

const BPF_OBJ_GET_INFO_BY_FD: i64 = 15;
const BPF_LINK_CREATE: i64 = 28;
const BPF_CGROUP_INET_INGRESS: u32 = 0;
const BPF_FLOW_DISSECTOR: u32 = 17;
const BPF_SK_LOOKUP: u32 = 36;
const BPF_TCX_INGRESS: u32 = 46;
const BPF_NETKIT_PRIMARY: u32 = 54;
const BPF_NETKIT_PEER: u32 = 55;
const BPF_LINK_TYPE_TCX: u32 = 11;
const BPF_LINK_TYPE_NETKIT: u32 = 13;
const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
const BPF_PROG_TYPE_FLOW_DISSECTOR: u32 = 22;
const BPF_PROG_TYPE_SK_LOOKUP: u32 = 30;

/// tc_redirect_peer_probe.go:66 `binary.NativeEndian.Uint16([]byte{0x88, 0xb5})`
pub const PEER_PROBE_PROTOCOL: u16 = u16::from_ne_bytes([0x88, 0xb5]);
/// tc_redirect_peer_probe.go:117
pub const PEER_PROBE_WAIT: Duration = Duration::from_millis(100);

fn errno_err(errno: i32, cause: &str) -> KernelError {
    KernelError { errno: Some(errno), message: format!("{cause}: {}", go_errno_text(errno as i64)) }
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}

fn bpf(command: i64, attr: &mut [u8; 64]) -> Result<i64, i32> {
    // SAFETY: attr is a zero-padded bpf_attr of 64 bytes.
    let r = unsafe { libc::syscall(libc::SYS_bpf, command, attr.as_mut_ptr(), attr.len() as u32) };
    if r < 0 {
        Err(last_errno())
    } else {
        Ok(r)
    }
}

fn put_u32(attr: &mut [u8], off: usize, v: u32) {
    attr[off..off + 4].copy_from_slice(&v.to_ne_bytes());
}

fn get_u32(b: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes(b[off..off + 4].try_into().unwrap())
}

/// `BPF_LINK_CREATE` (`sys.LinkCreate` / `sys.LinkCreateNetkit`): program, target, attach type.
fn link_create(program_fd: i32, target: u32, attach: u32) -> Result<OwnedFd, i32> {
    let mut attr = [0u8; 64];
    put_u32(&mut attr, 0, program_fd as u32);
    put_u32(&mut attr, 4, target);
    put_u32(&mut attr, 8, attach);
    let fd = bpf(BPF_LINK_CREATE, &mut attr)?;
    // SAFETY: the kernel returned a new descriptor we own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// `BPF_OBJ_GET_INFO_BY_FD` into a 64-byte info (`sys.ObjInfo`).
fn obj_info(fd: i32) -> Result<[u8; 64], i32> {
    let mut info = [0u8; 64];
    let mut attr = [0u8; 64];
    put_u32(&mut attr, 0, fd as u32);
    put_u32(&mut attr, 4, info.len() as u32);
    attr[8..16].copy_from_slice(&(info.as_mut_ptr() as u64).to_ne_bytes());
    bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr)?;
    Ok(info)
}

/// cilium `ProgramType` names in enum order (types.go:205-239, `_ProgramType_name_0` in
/// types_string.go:127,133), indexed by the Linux `BPF_PROG_TYPE_*` value.
const PROGRAM_TYPE_NAMES: [&str; 33] = [
    "UnspecifiedProgram",
    "SocketFilter",
    "Kprobe",
    "SchedCLS",
    "SchedACT",
    "TracePoint",
    "XDP",
    "PerfEvent",
    "CGroupSKB",
    "CGroupSock",
    "LWTIn",
    "LWTOut",
    "LWTXmit",
    "SockOps",
    "SkSKB",
    "CGroupDevice",
    "SkMsg",
    "RawTracepoint",
    "CGroupSockAddr",
    "LWTSeg6Local",
    "LircMode2",
    "SkReuseport",
    "FlowDissector",
    "CGroupSysctl",
    "RawTracepointWritable",
    "CGroupSockopt",
    "Tracing",
    "StructOps",
    "Extension",
    "LSM",
    "SkLookup",
    "Syscall",
    "Netfilter",
];

/// `platform.WindowsTag` (internal/platform/constants.go:8-16, `1 << 28`): the Windows program types are
/// `WindowsTag | n` (types.go:244-251).
const WINDOWS_TAG: u32 = 1 << 28;

/// cilium `ProgramType.String()` (stringer, types_string.go:138-151): every Linux type by name,
/// the Windows types by name, anything else `ProgramType(<n>)`.
pub(crate) fn program_type_name(t: u32) -> String {
    const WINDOWS_LOW: [&str; 4] = ["WindowsXDP", "WindowsBind", "WindowsCGroupSockAddr", "WindowsSockOps"];
    const WINDOWS_HIGH: [&str; 2] = ["WindowsXDPTest", "WindowsSample"];
    if let Some(name) = PROGRAM_TYPE_NAMES.get(t as usize) {
        return (*name).into();
    }
    if (WINDOWS_TAG + 1..=WINDOWS_TAG + 4).contains(&t) {
        return WINDOWS_LOW[(t - WINDOWS_TAG - 1) as usize].into();
    }
    if (WINDOWS_TAG + 998..=WINDOWS_TAG + 999).contains(&t) {
        return WINDOWS_HIGH[(t - WINDOWS_TAG - 998) as usize].into();
    }
    format!("ProgramType({t})")
}

/// Which cilium link type wraps the descriptor (its `Info()` text and decoding).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKind {
    Netkit,
    NetNs,
}

/// An owned BPF link (`netkitLink`, `NetNsLink`).
#[derive(Debug)]
pub struct BpfLink {
    fd: Option<OwnedFd>,
    kind: LinkKind,
}

impl BpfLink {
    pub fn kind(&self) -> LinkKind {
        self.kind
    }
}

/// HP4: decode `bpf_link_info` (type @0, then the TCX / netkit union's ifindex @16, attach
/// type @20).
pub fn decode_link_info(info: &[u8; 64]) -> Option<HookLinkInfo> {
    let (kind, ifindex, attach) = (get_u32(info, 0), get_u32(info, 16), get_u32(info, 20));
    let point = match (kind, attach) {
        (BPF_LINK_TYPE_TCX, BPF_TCX_INGRESS) => AttachPoint::TcxIngress,
        (BPF_LINK_TYPE_NETKIT, BPF_NETKIT_PRIMARY) => AttachPoint::NetkitPrimary,
        (BPF_LINK_TYPE_NETKIT, BPF_NETKIT_PEER) => AttachPoint::NetkitPeer,
        _ => return None,
    };
    Some(HookLinkInfo { ifindex, point })
}

impl HookResource for BpfLink {
    fn close(&mut self) -> Result<(), KernelError> {
        // RawLink.Close: sys.FD.Close; a second close finds no descriptor
        self.fd = None;
        Ok(())
    }
    fn fd(&self) -> i32 {
        self.fd.as_ref().map_or(-1, |f| f.as_raw_fd())
    }
    fn info(&mut self) -> Result<Option<HookLinkInfo>, KernelError> {
        let label = match self.kind {
            LinkKind::Netkit => "netkit link info",
            LinkKind::NetNs => "netns link info",
        };
        let info = obj_info(self.fd()).map_err(|e| {
            // fmt.Errorf("... link info: %s", err): the errno does not survive
            KernelError { errno: None, message: format!("{label}: {}", go_errno_text(e as i64)) }
        })?;
        Ok(match self.kind {
            LinkKind::Netkit => decode_link_info(&info),
            LinkKind::NetNs => None,
        })
    }
}

/// HP6: a clsact filter, detached (in the namespace it was attached in) on `Close`.
#[derive(Debug)]
pub struct OwnedFilter {
    filter: Option<AttachedFilter>,
    namespace: Option<OwnedFd>,
}

impl OwnedFilter {
    pub fn attached(&self) -> Option<&AttachedFilter> {
        self.filter.as_ref()
    }
}

impl HookResource for OwnedFilter {
    fn close(&mut self) -> Result<(), KernelError> {
        let Some(f) = self.filter.clone() else {
            return Ok(());
        };
        let ns = self.namespace.as_ref().map_or(-1, |n| n.as_raw_fd());
        run_in_namespace(ns, || detach_filter_errno(&f))?.map_err(filter_close_error)?;
        self.filter = None;
        self.namespace = None;
        Ok(())
    }
    fn fd(&self) -> i32 {
        if self.filter.is_some() {
            0
        } else {
            -1
        }
    }
    fn info(&mut self) -> Result<Option<HookLinkInfo>, KernelError> {
        Ok(None)
    }
}

/// HP6: `detachTCFilter`'s error as `Close` returns it: netlink's errno stays (Go returns the
/// `syscall.Errno` itself, tc_netlink.go:274).
pub fn filter_close_error(e: core_ebpf_probe::netlink::NlError) -> KernelError {
    KernelError { errno: e.errno, message: e.message }
}

/// One run of a cilium feature test (`FeatureTestFn`, internal/feature.go:70-77).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeatureProbe {
    /// `nil`: the feature is there
    Supported,
    /// `ErrNotSupported`
    NotSupported,
    /// any other error: the test could not decide
    Undetermined(KernelError),
}

/// cilium `internal.FeatureTest` (internal/feature.go:48-155): the result of a conclusive run is
/// kept for the process, an undetermined one is returned as `detect support for <name>: <err>`
/// (with its errno, `%w`) and the next call runs the test again.
pub struct FeatureTest {
    name: &'static str,
    version: &'static str,
    result: Mutex<Option<Result<(), KernelError>>>,
}

impl FeatureTest {
    pub const fn new(name: &'static str, version: &'static str) -> Self {
        FeatureTest { name, version, result: Mutex::new(None) }
    }

    pub fn execute(&self, probe: impl FnOnce() -> FeatureProbe) -> Result<(), KernelError> {
        let mut result = self.result.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(r) = result.as_ref() {
            return r.clone();
        }
        let r = match probe() {
            FeatureProbe::Supported => Ok(()),
            // UnsupportedFeatureError.Error(): `<name> not supported (requires >= v<version>)`
            FeatureProbe::NotSupported => {
                Err(KernelError::other(format!("{} not supported (requires >= v{})", self.name, self.version)))
            }
            FeatureProbe::Undetermined(e) => {
                return Err(KernelError {
                    errno: e.errno,
                    message: format!("detect support for {}: {}", self.name, e.message),
                })
            }
        };
        *result = Some(r.clone());
        r
    }
}

/// link/syscalls.go:77-92 `haveBPFLink`: `BPF_LINK_CREATE` with invalid descriptors is EBADF on a
/// kernel with links, EINVAL without.
static HAVE_BPF_LINK: FeatureTest = FeatureTest::new("bpf_link", "5.7");
/// link/syscalls.go:149-182 `haveNetkit`.
static HAVE_NETKIT: FeatureTest = FeatureTest::new("netkit", "6.7");

fn bpf_link_probe() -> FeatureProbe {
    match link_create(-1, u32::MAX, BPF_CGROUP_INET_INGRESS) {
        Err(libc::EINVAL) => FeatureProbe::NotSupported,
        Err(libc::EBADF) => FeatureProbe::Supported,
        Err(e) => FeatureProbe::Undetermined(KernelError::errno(e)),
        // `return err` with a nil error: supported (the link closes with its descriptor)
        Ok(_) => FeatureProbe::Supported,
    }
}

fn netkit_probe() -> FeatureProbe {
    use core_ebpf_selfbypass::asm::insn::{exit, Alu, Program, Reg};
    let code: Program = [Alu::Mov.imm(Reg::R0, 0), exit()].into_iter().collect();
    let Ok(program) = core_ebpf_selfbypass::sys::load_program("", BPF_PROG_TYPE_SCHED_CLS, None, &code) else {
        return FeatureProbe::NotSupported;
    };
    // an otherwise correct payload with interface ^0: ENODEV means netkit is there
    match link_create(program.fd(), u32::MAX, BPF_NETKIT_PRIMARY) {
        Err(libc::ENODEV) => FeatureProbe::Supported,
        Err(_) => FeatureProbe::NotSupported,
        Ok(_) => FeatureProbe::Undetermined(KernelError::other("syscall succeeded unexpectedly")),
    }
}

/// HP1: cilium `haveTCX`'s `UnsupportedFeatureError`.
pub fn tcx_not_supported() -> KernelError {
    KernelError { errno: None, message: "tcx not supported (requires >= v6.6)".into() }
}

/// HP2: link/netkit.go:29-67 `AttachNetkit` (no anchor, no flags, no expected revision).
pub fn attach_netkit(ifindex: i32, program_fd: i32, peer: bool) -> Result<BpfLink, KernelError> {
    attach_netkit_with(ifindex, program_fd, peer, || HAVE_NETKIT.execute(netkit_probe))
}

/// [`attach_netkit`] over a given `haveNetkit`: a failed create asks it first and returns its
/// error (`netkit not supported (requires >= v6.7)`, no errno) before cilium's own
/// (netkit.go:58-63).
pub fn attach_netkit_with(
    ifindex: i32,
    program_fd: i32,
    peer: bool,
    have_netkit: impl FnOnce() -> Result<(), KernelError>,
) -> Result<BpfLink, KernelError> {
    if ifindex < 0 {
        return Err(KernelError::other(format!("interface {ifindex} is out of bounds")));
    }
    let attach = if peer { BPF_NETKIT_PEER } else { BPF_NETKIT_PRIMARY };
    match link_create(program_fd, ifindex as u32, attach) {
        Ok(fd) => Ok(BpfLink { fd: Some(fd), kind: LinkKind::Netkit }),
        Err(e) => {
            have_netkit()?;
            Err(errno_err(e, "attach netkit link"))
        }
    }
}

/// The program type cilium keeps on a `*ebpf.Program` (`Program.Type()`, no system call there).
/// Only a descriptor is held here: its type is read from the kernel, and `None` when that is not
/// possible (a closed or foreign descriptor).
fn program_type_of(program_fd: i32) -> Option<u32> {
    if program_fd < 0 {
        return None;
    }
    obj_info(program_fd).ok().map(|i| get_u32(&i, 0))
}

/// HP3: link/netns.go:18-39 `AttachNetNs` over link_other.go:32-64 `AttachRawLink`.
pub fn attach_netns(namespace_fd: i32, program_fd: i32) -> Result<BpfLink, KernelError> {
    attach_netns_with(namespace_fd, program_fd, program_type_of(program_fd), || HAVE_BPF_LINK.execute(bpf_link_probe))
}

/// [`attach_netns`] in Go's order: the program type (netns.go:20-27), `haveBPFLink`
/// (link_other.go:33-35), the target (:37-39), the program descriptor (:41-44), then the create
/// (:52-61). Decision: a type that cannot be read (closed descriptor) counts as SkLookup — every
/// caller passes the `sing_ebpf_private_lookup` / UDP sk_lookup program (tc_delivery_hooks.go:
/// 118-119, tc_isolated_delivery.go:163-173), and a closed Go program still reports its type, so
/// both reach `invalid program: use of closed file`.
pub fn attach_netns_with(
    namespace_fd: i32,
    program_fd: i32,
    program_type: Option<u32>,
    have_bpf_link: impl FnOnce() -> Result<(), KernelError>,
) -> Result<BpfLink, KernelError> {
    let attach = match program_type {
        Some(BPF_PROG_TYPE_FLOW_DISSECTOR) => BPF_FLOW_DISSECTOR,
        Some(BPF_PROG_TYPE_SK_LOOKUP) | None => BPF_SK_LOOKUP,
        Some(t) => {
            return Err(KernelError::other(format!("can't attach {} to network namespace", program_type_name(t))))
        }
    };
    have_bpf_link()?;
    if namespace_fd < 0 {
        return Err(KernelError::other("invalid target: use of closed file"));
    }
    if program_fd < 0 {
        return Err(KernelError::other("invalid program: use of closed file"));
    }
    let fd = link_create(program_fd, namespace_fd as u32, attach).map_err(|e| errno_err(e, "create link"))?;
    Ok(BpfLink { fd: Some(fd), kind: LinkKind::NetNs })
}

fn dup_fd(fd: i32) -> Result<OwnedFd, KernelError> {
    // SAFETY: fcntl on a descriptor we borrow; the result is a new descriptor we own.
    let r = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if r < 0 {
        return Err(KernelError::errno(last_errno()));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(r) })
}

fn ingress(program_fd: i32, name: &str, handle: u16, priority: u16) -> FilterSpec {
    FilterSpec { parent: HANDLE_MIN_INGRESS, name: name.into(), handle, priority, program_fd }
}

/// HP7: the frame `probePeer` sends (tc_redirect_peer_probe.go:106-109).
pub fn peer_probe_frame(peer_mac: &[u8], host_mac: &[u8], peer_name: &str) -> [u8; 60] {
    let mut frame = [0u8; 60];
    let n = peer_mac.len().min(6);
    frame[..n].copy_from_slice(&peer_mac[..n]);
    let n = host_mac.len().min(6);
    frame[6..6 + n].copy_from_slice(&host_mac[..n]);
    frame[12..14].copy_from_slice(&PEER_PROBE_PROTOCOL.to_ne_bytes());
    let name = peer_name.as_bytes();
    let n = name.len().min(46);
    frame[14..14 + n].copy_from_slice(&name[..n]);
    frame
}

fn sockaddr_ll(ifindex: i32) -> libc::sockaddr_ll {
    // SAFETY: sockaddr_ll is plain data.
    let mut a: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    a.sll_family = libc::AF_PACKET as u16;
    // x/sys v0.50.0 syscall_linux.go:450-458: SockaddrLinklayer.Protocol is copied as is (no
    // htons); tc_redirect_peer_probe.go:102 passes `protocol`, already in network byte order
    a.sll_protocol = PEER_PROBE_PROTOCOL;
    a.sll_ifindex = ifindex;
    a
}

/// HP7: the socket half of `probePeer` (tc_redirect_peer_probe.go:94-140), run inside the
/// namespace.
pub fn peer_probe_exchange(peer_index: i32, frame: &[u8; 60], wait: Duration) -> Result<(), TcError> {
    // SAFETY: plain syscalls on a descriptor owned here.
    let raw = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0) };
    if raw < 0 {
        return Err(TcError::kernel(go_errno_text(last_errno() as i64)).cause("open TC peer probe socket"));
    }
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let fd = socket.as_raw_fd();
    let bind = sockaddr_ll(peer_index);
    let len = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
    let addr = &bind as *const libc::sockaddr_ll as *const libc::sockaddr;
    if unsafe { libc::bind(fd, addr, len) } != 0 {
        return Err(TcError::kernel(go_errno_text(last_errno() as i64)).cause("bind TC peer probe socket"));
    }
    if unsafe { libc::sendto(fd, frame.as_ptr().cast(), frame.len(), 0, addr, len) } < 0 {
        return Err(TcError::kernel(go_errno_text(last_errno() as i64)).cause("send TC peer probe frame"));
    }
    let mut received = [0u8; 61];
    let deadline = Instant::now() + wait;
    while Instant::now() < deadline {
        let left = deadline.saturating_duration_since(Instant::now()).as_millis() as i32;
        let mut poll = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let n = unsafe { libc::poll(&mut poll, 1, left.max(1)) };
        if n < 0 {
            let e = last_errno();
            if e == libc::EINTR {
                continue;
            }
            return Err(TcError::kernel(go_errno_text(e as i64)));
        }
        if n == 0 {
            break;
        }
        // SAFETY: sockaddr_ll is plain data.
        let mut from: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        let mut from_len = len;
        let n = unsafe {
            libc::recvfrom(
                fd,
                received.as_mut_ptr().cast(),
                received.len(),
                0,
                &mut from as *mut libc::sockaddr_ll as *mut libc::sockaddr,
                &mut from_len,
            )
        };
        if n < 0 {
            let e = last_errno();
            if e == libc::EAGAIN || e == libc::EINTR {
                continue;
            }
            return Err(TcError::kernel(go_errno_text(e as i64)));
        }
        if from.sll_ifindex == peer_index
            && from.sll_pkttype != libc::PACKET_OUTGOING as u8
            && &received[..n as usize] == frame.as_slice()
        {
            return Ok(());
        }
    }
    Err(TcError::kernel("TC peer probe frame was not received"))
}

impl ProdDeliveryKernel {
    /// The namespace handle while entered (`n.handle`), else `None`.
    fn entered_fd(&self) -> Option<i32> {
        self.entered_namespace_fd()
    }

    fn run_tc<T: Send>(&self, call: impl FnOnce() -> Result<T, TcError> + Send) -> Result<T, TcError> {
        match self.entered_fd() {
            Some(fd) => run_in_namespace(fd, call).map_err(|e| TcError::kernel(e.message))?,
            None => call(),
        }
    }

    fn attach_owned_filter(&mut self, ifindex: i32, spec: FilterSpec) -> Result<OwnedFilter, TcError> {
        let namespace = match self.entered_fd() {
            Some(fd) => Some(dup_fd(fd).map_err(|e| TcError::kernel(e.message))?),
            None => None,
        };
        let filter = self.run_tc(|| NetlinkTcOps.attach_filter(ifindex, &spec))?;
        Ok(OwnedFilter { filter: Some(filter), namespace })
    }
}

impl HookKernel for ProdDeliveryKernel {
    fn attach_tcx(&mut self, _ifindex: i32, _program_fd: i32) -> Result<Owned, KernelError> {
        Err(tcx_not_supported())
    }
    fn attach_netkit(&mut self, ifindex: i32, program_fd: i32, peer: bool) -> Result<Owned, KernelError> {
        // netkit links are made on the host end, outside the namespace (tc_delivery_hooks.go:145-150)
        self.run(|| attach_netkit(ifindex, program_fd, peer)).map(|l| Box::new(l) as Owned)
    }
    fn attach_netns(&mut self, program_fd: i32) -> Result<Option<Owned>, KernelError> {
        let Some(ns) = self.entered_fd() else {
            return Err(KernelError::other(namespace_required().message));
        };
        attach_netns(ns, program_fd).map(|l| Some(Box::new(l) as Owned))
    }
    fn ensure_clsact(&mut self, ifindex: i32) -> Result<(), TcError> {
        self.run_tc(|| NetlinkTcOps.ensure_clsact(ifindex))
    }
    fn attach_filter(
        &mut self,
        ifindex: i32,
        program_fd: i32,
        name: &str,
        handle: u16,
        priority: u16,
    ) -> Result<Owned, TcError> {
        let f = self.attach_owned_filter(ifindex, ingress(program_fd, name, handle, priority))?;
        Ok(Box::new(f))
    }
    fn filter_attached(&mut self, ifindex: i32, name: &str, handle: u16, priority: u16) -> Result<bool, TcError> {
        let name = name.to_string();
        self.run_tc(move || NetlinkTcOps.filter_attached(ifindex, HANDLE_MIN_INGRESS, &name, handle, priority))
    }
    fn probe_peer(
        &mut self,
        pair: &PairView,
        priority: u16,
        return_hook: &mut Option<Owned>,
        return_filter: &mut Option<Owned>,
    ) -> Result<(), TcError> {
        let _ = return_hook; // TCX is not ported: the probe goes to clsact (HP1)
        let (Some(redirect), Some(delivery)) = (pair.redirect.clone(), pair.delivery.clone()) else {
            return Err(TcError::kernel("TC delivery link is unavailable"));
        };
        let code = core_ebpf_selfbypass::asm::probes::redirect_peer_probe_instructions(redirect.index);
        let program = core_ebpf_selfbypass::sys::load_program("sb_peer_probe", BPF_PROG_TYPE_SCHED_CLS, None, &code)
            .map_err(|e| TcError::kernel(io_text(&e)).cause("load TC peer probe"))?;
        // the program is closed when this returns (defer program.Close); the filter keeps it
        self.ensure_clsact(redirect.index)?;
        let spec = ingress(program.fd(), "sb_peer_probe", crate::delivery::TC_RETURN_FILTER_HANDLE, priority);
        let filter = self.attach_owned_filter(redirect.index, spec).map_err(|e| e.cause("attach TC peer probe"))?;
        *return_filter = Some(Box::new(filter));
        let frame = peer_probe_frame(&delivery.hardware_addr, &redirect.hardware_addr, &pair.delivery_name);
        let ns = self.namespace_handle().ok_or_else(namespace_required)?;
        ns.with(|| peer_probe_exchange(delivery.index, &frame, PEER_PROBE_WAIT))
    }
}

/// An io::Error's text with an errno in Go's words, otherwise as it is.
fn io_text(e: &std::io::Error) -> String {
    match (e.raw_os_error(), e.get_ref()) {
        (Some(errno), None) => go_errno_text(errno as i64),
        _ => e.to_string(),
    }
}

#[cfg(test)]
#[path = "delivery_hook_prod_tests.rs"]
pub(crate) mod tests;

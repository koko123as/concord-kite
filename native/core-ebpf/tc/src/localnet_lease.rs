//! The route_localnet lease of the shared packet-rewrite attachments (B6 B3, part 2): every
//! runtime that depends on an interface's route_localnet holds an instance lease on it carrying
//! the value to restore, the last one to leave restores it, and a restore record (an unreachable
//! route in table 2026, protocol 85) survives a crash so the next start can reclaim it.
//!
//! sing-ebpf @57b271b `runtime/sysctl_lease.go` (172 lines) and `runtime/localnet_restore.go`
//! (174 lines). The instance mutex / lease and the sysctl file are behind [`LocalnetLeaseSys`],
//! the routes and links of the restore records behind [`RestoreNetlink`]; the production
//! implementations are [`ProdLocalnetLeaseSys`] and [`ProdRestoreNetlink`].
//!
//! Behaviour list (one test each, in `localnet_lease_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | L1 | the lease key is `sysctl-` + the FNV-64a of the production route_localnet path in lowercase hex | sysctl_lease.go:37-41 |
//! | L2 | claim with a lease while the setting reads "1" does nothing (no mutex, no write) | sysctl_lease.go:106-112 |
//! | L3 | claim takes the instance mutex `lease/<key>` first (its error as is), then ensures the setting (its error as is) | sysctl_lease.go:113-121 |
//! | L4 | a claim that changed 0 to 1 records the restore and leases "0"; a failed record is joined with the restore of the setting | sysctl_lease.go:123-124, 138-142 |
//! | L5 | a claim that holds a lease and changed nothing keeps the lease's value (no new lease) | sysctl_lease.go:125-126, 76-79 |
//! | L6 | a first claim that changed nothing inherits the first other lease value that is not "-"; with none, a recorded restore makes it "0", else "-"; a record lookup error is returned | sysctl_lease.go:127-135, 63-72 |
//! | L7 | renewing to another value acquires the new lease before closing the old; a failed acquire after a change with no lease is joined with forget and restore; a failed old close is joined with the new one's close | sysctl_lease.go:75-90, 143-148 |
//! | L8 | release without a lease does nothing; otherwise under the mutex the last lease that is not "-" restores the setting and forgets the record (errors as is, lease kept), then the lease is closed | sysctl_lease.go:154-172 |
//! | L9 | release keeps the setting while another lease exists, or when the leases cannot be listed | sysctl_lease.go:56-60 |
//! | R1 | the record route: AF_INET, the interface index as the big-endian /32 destination, table 2026, unreachable, protocol 85, priority the FNV-32a of the name | localnet_restore.go:19-40 |
//! | R2 | a record's interface index is read back only from an unreachable /32 IPv4 destination | localnet_restore.go:42-51 |
//! | R3 | record: `find interface <n>: <e>`; a route to the same destination in table 2026 with the same priority but another protocol is `route_localnet restore record collides with a foreign route for <n>`; otherwise replaced (`record route_localnet restore for <n>: <e>`) | localnet_restore.go:61-82 |
//! | R4 | recorded: a record of the interface's index and the name's priority in table 2026 protocol 85 (`list route_localnet restore records: <e>`) | localnet_restore.go:53-59, 84-100 |
//! | R5 | forget: a missing interface is nothing; otherwise its record is deleted, ENOENT / ESRCH ignored, another error `remove route_localnet restore record: <e>` | localnet_restore.go:102-119 |
//! | R6 | reclaim: a route that is not a record is skipped; a record of a missing interface, or whose priority is not the interface name's, is deleted | localnet_restore.go:124-151 |
//! | R7 | reclaim of a live record: under the lease mutex, with no other lease (and the leases listed) the setting is restored, then the record deleted; with leases, or unlisted, both are left; errors are joined across records | localnet_restore.go:152-174 |
//! | R8 | the production record route request and its dump decode (RTA_DST / RTA_TABLE / RTA_PRIORITY, cloned routes left out, the table / protocol / destination filters) | netlink route_linux.go `prepareRouteReq`, `deserializeRoute`; netlink_dump.go:383-389 |
//!
//! Divergences (推断):
//! - Go's `InstanceLease.Close` can fail; the port's lease close cannot (dropping the socket), so
//!   the joined close errors of L7 / L8 only come from a fake here.
//! - R8: the dump request carries only the family; the table / protocol / destination filters are
//!   applied to the decoded routes, as [`crate::routing_netlink`] does for the policy routes.

use std::net::Ipv4Addr;

use core_ebpf_probe::netlink::{link_by_name, NlError};
use core_ebpf_runtime_core::ownership::{
    acquire_instance_lease, acquire_instance_mutex, instance_lease_values, InstanceLease, InstanceMutex,
    DEFAULT_INSTANCE_MUTEX_TIMEOUT,
};

use crate::error::join;
use crate::TcError;

/// sysctl_lease.go:35 `tcSysctlLeaseNoRestore`
pub const NO_RESTORE: &str = "-";
/// localnet_restore.go:21 `localnetRestoreTable`
pub const LOCALNET_RESTORE_TABLE: u32 = 2026;
/// localnet_restore.go:22 `localnetRestoreProtocol`
pub const LOCALNET_RESTORE_PROTOCOL: u8 = 85;
const RTN_UNREACHABLE: u8 = 7;
const AF_INET: u8 = libc::AF_INET as u8;

fn fnv64a(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3))
}

fn fnv32a(data: &[u8]) -> u32 {
    data.iter().fold(0x811c_9dc5u32, |h, b| (h ^ u32::from(*b)).wrapping_mul(0x0100_0193))
}

/// shared_rewrite_dataplane.go:800-802 `sharedRewriteLocalnetPath` (the production path).
pub fn localnet_path(interface_name: &str) -> String {
    format!("/proc/sys/net/ipv4/conf/{interface_name}/route_localnet")
}

/// L1: `tcSysctlLeaseKey(sharedRewriteLocalnetPath(name))`.
pub fn lease_key(interface_name: &str) -> String {
    format!("sysctl-{:x}", fnv64a(localnet_path(interface_name).as_bytes()))
}

/// A held lease's value (`(*InstanceLease).Value`).
pub trait LeaseValue {
    fn value(&self) -> &str;
}

impl LeaseValue for InstanceLease {
    fn value(&self) -> &str {
        InstanceLease::value(self)
    }
}

/// The instance mutex and leases, the route_localnet file and the restore records.
pub trait LocalnetLeaseSys {
    type Mutex;
    type Lease: LeaseValue;
    /// `lockTCSysctlLease(key)`: `AcquireInstanceMutex("lease/"+key, default timeout)`.
    fn lock(&mut self, key: &str) -> Result<Self::Mutex, TcError>;
    /// `AcquireInstanceLease(key, value)`
    fn acquire_lease(&mut self, key: &str, value: &str) -> Result<Self::Lease, TcError>;
    /// `(*InstanceLease).Close`
    fn close_lease(&mut self, lease: &mut Self::Lease) -> Result<(), TcError>;
    /// `InstanceLeaseValues(key, own)`; `None` when they cannot be listed.
    fn lease_values(&mut self, key: &str, own: Option<&Self::Lease>) -> Option<Vec<String>>;
    /// `readTCSysctl(sharedRewriteLocalnetPath(name))`: trimmed.
    fn read_localnet(&mut self, name: &str) -> Result<String, TcError>;
    /// `ensureSharedRewriteLocalnet`: whether it changed 0 to 1.
    fn ensure_localnet(&mut self, name: &str) -> Result<bool, TcError>;
    /// `restoreSharedRewriteLocalnet`
    fn restore_localnet(&mut self, name: &str) -> Result<(), TcError>;
    /// `recordLocalnetRestore`
    fn record_restore(&mut self, name: &str) -> Result<(), TcError>;
    /// `localnetRestoreRecorded`
    fn restore_recorded(&mut self, name: &str) -> Result<bool, TcError>;
    /// `forgetLocalnetRestore`
    fn forget_restore(&mut self, name: &str) -> Result<(), TcError>;
}

/// `closeOwned(lease)`: the lease is `None` only once closed.
fn close_owned<S: LocalnetLeaseSys + ?Sized>(sys: &mut S, lease: &mut Option<S::Lease>) -> Result<(), TcError> {
    if let Some(l) = lease.as_mut() {
        sys.close_lease(l)?;
        *lease = None;
    }
    Ok(())
}

/// L6: `inheritedTCSysctlRestore`.
fn inherited_restore<S: LocalnetLeaseSys + ?Sized>(sys: &mut S, key: &str) -> String {
    sys.lease_values(key, None)
        .unwrap_or_default()
        .into_iter()
        .find(|v| v != NO_RESTORE)
        .unwrap_or_else(|| NO_RESTORE.to_string())
}

/// L7: `renewTCSysctlLease`.
fn renew<S: LocalnetLeaseSys + ?Sized>(
    sys: &mut S,
    key: &str,
    lease: &mut Option<S::Lease>,
    restore: &str,
) -> Result<(), TcError> {
    if lease.as_ref().is_some_and(|l| l.value() == restore) {
        return Ok(());
    }
    let mut next = sys.acquire_lease(key, restore)?;
    if let Err(e) = close_owned(sys, lease) {
        let close = sys.close_lease(&mut next).err();
        return Err(join([Some(e), close]).expect("present"));
    }
    *lease = Some(next);
    Ok(())
}

/// L2-L7: `claimSharedRewriteLocalnet`.
pub fn claim_localnet<S: LocalnetLeaseSys + ?Sized>(
    sys: &mut S,
    name: &str,
    lease: &mut Option<S::Lease>,
) -> Result<(), TcError> {
    let key = lease_key(name);
    if lease.is_some() && sys.read_localnet(name).is_ok_and(|v| v == "1") {
        return Ok(());
    }
    let _mutex = sys.lock(&key)?;
    let changed = sys.ensure_localnet(name)?;
    let restore = if changed {
        "0".to_string()
    } else if let Some(l) = lease.as_ref() {
        l.value().to_string()
    } else {
        let inherited = inherited_restore(sys, &key);
        if inherited == NO_RESTORE && sys.restore_recorded(name)? {
            "0".to_string()
        } else {
            inherited
        }
    };
    if changed {
        if let Err(e) = sys.record_restore(name) {
            let restore = sys.restore_localnet(name).err();
            return Err(join([Some(e), restore]).expect("present"));
        }
    }
    if let Err(e) = renew(sys, &key, lease, &restore) {
        if changed && lease.is_none() {
            let forget = sys.forget_restore(name).err();
            let restore = sys.restore_localnet(name).err();
            return Err(join([Some(e), forget, restore]).expect("present"));
        }
        return Err(e);
    }
    Ok(())
}

/// L8-L9: `releaseSharedRewriteLocalnet`.
pub fn release_localnet<S: LocalnetLeaseSys + ?Sized>(
    sys: &mut S,
    name: &str,
    lease: &mut Option<S::Lease>,
) -> Result<(), TcError> {
    let Some(own) = lease.as_ref() else {
        return Ok(());
    };
    let key = lease_key(name);
    let _mutex = sys.lock(&key)?;
    let last = own.value() != NO_RESTORE && sys.lease_values(&key, Some(own)).is_some_and(|v| v.is_empty());
    if last {
        sys.restore_localnet(name)?;
        sys.forget_restore(name)?;
    }
    close_owned(sys, lease)
}

/// A route as the restore records read and write it (`netlink.Route`, the fields used).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreRoute {
    pub family: u8,
    /// `None` for no destination.
    pub dst: Option<(std::net::IpAddr, u8)>,
    pub table: u32,
    pub route_type: u8,
    pub protocol: u8,
    pub priority: u32,
}

/// R1: `localnetRestoreName`.
pub fn restore_priority(interface_name: &str) -> u32 {
    fnv32a(interface_name.as_bytes())
}

/// R1: `localnetRestoreRoute`.
pub fn restore_route(interface_index: i32, interface_name: &str) -> RestoreRoute {
    RestoreRoute {
        family: AF_INET,
        dst: Some((Ipv4Addr::from(interface_index as u32).into(), 32)),
        table: LOCALNET_RESTORE_TABLE,
        route_type: RTN_UNREACHABLE,
        protocol: LOCALNET_RESTORE_PROTOCOL,
        priority: restore_priority(interface_name),
    }
}

/// R2: `localnetRestoreInterfaceIndex`.
pub fn restore_interface_index(route: &RestoreRoute) -> Option<i32> {
    if route.route_type != RTN_UNREACHABLE {
        return None;
    }
    match route.dst {
        Some((std::net::IpAddr::V4(a), 32)) => Some(u32::from(a) as i32),
        _ => None,
    }
}

/// The links and routes of the restore records.
pub trait RestoreNetlink {
    /// `LinkByName(name).Attrs().Index`; `Ok(None)` for LinkNotFoundError.
    fn link_index(&mut self, name: &str) -> Result<Option<i32>, NlError>;
    /// `LinkByIndex(index).Attrs().Name`; `Ok(None)` for not found / ENODEV.
    fn link_name(&mut self, index: i32) -> Result<Option<String>, NlError>;
    /// The IPv4 routes of every table (decoded, not cloned).
    fn route_list(&mut self) -> Result<Vec<RestoreRoute>, NlError>;
    /// `RouteReplace`
    fn route_replace(&mut self, route: &RestoreRoute) -> Result<(), NlError>;
    /// `RouteDel`
    fn route_del(&mut self, route: &RestoreRoute) -> Result<(), NlError>;
}

fn nl(e: NlError) -> TcError {
    TcError::kernel(e.message)
}

fn find_interface<N: RestoreNetlink + ?Sized>(n: &mut N, name: &str) -> Result<i32, TcError> {
    match n.link_index(name) {
        Ok(Some(i)) => Ok(i),
        Ok(None) => Err(TcError::kernel("Link not found").cause(format!("find interface {name}"))),
        Err(e) => Err(nl(e).cause(format!("find interface {name}"))),
    }
}

/// R4: `listLocalnetRestores` (`core.ListRoutes(AF_INET, 2026, 85)`).
pub fn list_restores<N: RestoreNetlink + ?Sized>(n: &mut N) -> Result<Vec<RestoreRoute>, TcError> {
    let routes = n.route_list().map_err(|e| nl(e).cause("list route_localnet restore records"))?;
    Ok(routes
        .into_iter()
        .filter(|r| r.table == LOCALNET_RESTORE_TABLE && r.protocol == LOCALNET_RESTORE_PROTOCOL)
        .collect())
}

/// R3: `recordLocalnetRestore`.
pub fn record_restore<N: RestoreNetlink + ?Sized>(n: &mut N, name: &str) -> Result<(), TcError> {
    let index = find_interface(n, name)?;
    let want = restore_route(index, name);
    let routes = n.route_list().map_err(|e| nl(e).cause(format!("check route_localnet restore record for {name}")))?;
    for r in routes.iter().filter(|r| r.table == LOCALNET_RESTORE_TABLE && r.dst == want.dst) {
        if r.priority == want.priority && r.protocol != LOCALNET_RESTORE_PROTOCOL {
            return Err(TcError::invalid(format!(
                "route_localnet restore record collides with a foreign route for {name}"
            )));
        }
    }
    n.route_replace(&want).map_err(|e| nl(e).cause(format!("record route_localnet restore for {name}")))
}

/// R4: `localnetRestoreRecorded`.
pub fn restore_recorded<N: RestoreNetlink + ?Sized>(n: &mut N, name: &str) -> Result<bool, TcError> {
    let index = find_interface(n, name)?;
    let priority = restore_priority(name);
    Ok(list_restores(n)?.iter().any(|r| restore_interface_index(r) == Some(index) && r.priority == priority))
}

/// R5: `deleteLocalnetRestore`.
fn delete_restore<N: RestoreNetlink + ?Sized>(n: &mut N, route: &RestoreRoute) -> Result<(), TcError> {
    match n.route_del(route) {
        Err(e) if !matches!(e.errno, Some(libc::ENOENT | libc::ESRCH)) => {
            Err(nl(e).cause("remove route_localnet restore record"))
        }
        _ => Ok(()),
    }
}

/// R5: `forgetLocalnetRestore`.
pub fn forget_restore<N: RestoreNetlink + ?Sized>(n: &mut N, name: &str) -> Result<(), TcError> {
    match n.link_index(name) {
        Ok(None) => Ok(()),
        Err(e) => Err(nl(e).cause(format!("find interface {name}"))),
        Ok(Some(index)) => delete_restore(n, &restore_route(index, name)),
    }
}

/// R6-R7: `ReclaimSharedRewriteLocalnet`: restores the settings of crashed runtimes.
pub fn reclaim_shared_rewrite_localnet<N, S>(n: &mut N, sys: &mut S) -> Result<(), TcError>
where
    N: RestoreNetlink + ?Sized,
    S: LocalnetLeaseSys + ?Sized,
{
    let routes = list_restores(n)?;
    let mut errs = Vec::new();
    for route in &routes {
        errs.push(reclaim_restore(n, sys, route).err());
    }
    join(errs).map_or(Ok(()), Err)
}

/// R6-R7: `reclaimLocalnetRestore`.
fn reclaim_restore<N, S>(n: &mut N, sys: &mut S, route: &RestoreRoute) -> Result<(), TcError>
where
    N: RestoreNetlink + ?Sized,
    S: LocalnetLeaseSys + ?Sized,
{
    let Some(index) = restore_interface_index(route) else {
        return Ok(());
    };
    let name = match n.link_name(index) {
        Ok(None) => return delete_restore(n, route),
        Err(e) => return Err(nl(e).cause(format!("find interface {index}"))),
        Ok(Some(name)) => name,
    };
    if route.priority != restore_priority(&name) {
        return delete_restore(n, route);
    }
    let key = lease_key(&name);
    let _mutex = sys.lock(&key)?;
    match sys.lease_values(&key, None) {
        Some(v) if v.is_empty() => {}
        _ => return Ok(()),
    }
    sys.restore_localnet(&name)?;
    delete_restore(n, route)
}

/// [`LocalnetLeaseSys`] in production: the abstract-socket instance mutex and leases, the
/// route_localnet file under `root` (`/`) and the restore records over `netlink`.
pub struct ProdLocalnetLeaseSys<N = ProdRestoreNetlink> {
    pub root: std::path::PathBuf,
    pub netlink: N,
}

impl Default for ProdLocalnetLeaseSys {
    fn default() -> Self {
        Self { root: "/".into(), netlink: ProdRestoreNetlink }
    }
}

impl<N: RestoreNetlink> LocalnetLeaseSys for ProdLocalnetLeaseSys<N> {
    type Mutex = InstanceMutex;
    type Lease = InstanceLease;
    fn lock(&mut self, key: &str) -> Result<InstanceMutex, TcError> {
        acquire_instance_mutex(&format!("lease/{key}"), DEFAULT_INSTANCE_MUTEX_TIMEOUT).map_err(TcError::kernel)
    }
    fn acquire_lease(&mut self, key: &str, value: &str) -> Result<InstanceLease, TcError> {
        acquire_instance_lease(key, value).map_err(TcError::kernel)
    }
    fn close_lease(&mut self, lease: &mut InstanceLease) -> Result<(), TcError> {
        lease.close();
        Ok(())
    }
    fn lease_values(&mut self, key: &str, own: Option<&InstanceLease>) -> Option<Vec<String>> {
        instance_lease_values(key, own).ok()
    }
    fn read_localnet(&mut self, name: &str) -> Result<String, TcError> {
        let path = crate::shared_dataplane::shared_rewrite_localnet_path(&self.root, name);
        std::fs::read_to_string(&path)
            .map(|v| v.trim().to_string())
            .map_err(|e| TcError::kernel(format!("open {}: {e}", path.display())))
    }
    fn ensure_localnet(&mut self, name: &str) -> Result<bool, TcError> {
        crate::shared_dataplane::ensure_shared_rewrite_localnet(&self.root, name)
    }
    fn restore_localnet(&mut self, name: &str) -> Result<(), TcError> {
        crate::shared_dataplane::restore_shared_rewrite_localnet(&self.root, name)
    }
    fn record_restore(&mut self, name: &str) -> Result<(), TcError> {
        record_restore(&mut self.netlink, name)
    }
    fn restore_recorded(&mut self, name: &str) -> Result<bool, TcError> {
        restore_recorded(&mut self.netlink, name)
    }
    fn forget_restore(&mut self, name: &str) -> Result<(), TcError> {
        forget_restore(&mut self.netlink, name)
    }
}

const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_DUMP: u16 = 0x300;
const RTM_GETLINK: u16 = 18;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTA_DST: u16 = 1;
const RTA_PRIORITY: u16 = 6;
const RTA_TABLE: u16 = 15;
const IFLA_IFNAME: u16 = 3;
const IFLA_EXT_MASK: u16 = 29;
const RTM_F_CLONED: u32 = 0x200;
const RTMSG_LEN: usize = 12;
const IFINFOMSG_LEN: usize = 16;

/// R8: the rtmsg and attributes of a record route (`prepareRouteReq`).
pub fn restore_route_request(route: &RestoreRoute) -> ([u8; RTMSG_LEN], Vec<(u16, Vec<u8>)>) {
    let mut m = [0u8; RTMSG_LEN];
    m[0] = route.family;
    let mut attrs = Vec::new();
    if let Some((ip, bits)) = route.dst {
        m[1] = bits;
        let data = match ip {
            std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
            std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        attrs.push((RTA_DST, data));
    }
    if route.table > 0 {
        if route.table >= 256 {
            attrs.push((RTA_TABLE, route.table.to_ne_bytes().to_vec()));
        } else {
            m[4] = route.table as u8;
        }
    }
    m[5] = route.protocol;
    m[7] = route.route_type;
    if route.priority > 0 {
        attrs.push((RTA_PRIORITY, route.priority.to_ne_bytes().to_vec()));
    }
    (m, attrs)
}

/// R8: one RTM_NEWROUTE payload; `None` for a short or cloned one.
pub fn parse_restore_route(payload: &[u8]) -> Option<RestoreRoute> {
    if payload.len() < RTMSG_LEN {
        return None;
    }
    let flags = u32::from_ne_bytes(payload[8..12].try_into().ok()?);
    if flags & RTM_F_CLONED != 0 {
        return None;
    }
    let mut route = RestoreRoute {
        family: payload[0],
        dst: None,
        table: u32::from(payload[4]),
        route_type: payload[7],
        protocol: payload[5],
        priority: 0,
    };
    for (t, data) in crate::routing::parse_route_attrs(&payload[RTMSG_LEN..]).ok()? {
        match t {
            RTA_DST => route.dst = crate::routing::route_destination(data, payload[1]),
            RTA_TABLE if data.len() >= 4 => route.table = u32::from_ne_bytes(data[..4].try_into().ok()?),
            RTA_PRIORITY if data.len() >= 4 => route.priority = u32::from_ne_bytes(data[..4].try_into().ok()?),
            _ => {}
        }
    }
    Some(route)
}

/// R8: IFLA_IFNAME of one RTM_NEWLINK payload, its trailing NUL cut.
pub fn parse_link_name(payload: &[u8]) -> Option<String> {
    if payload.len() < IFINFOMSG_LEN {
        return None;
    }
    crate::routing::parse_route_attrs(&payload[IFINFOMSG_LEN..])
        .ok()?
        .into_iter()
        .rev()
        .find(|(t, d)| *t == IFLA_IFNAME && !d.is_empty())
        .map(|(_, d)| String::from_utf8_lossy(&d[..d.len() - 1]).into_owned())
}

fn execute(
    msg_type: u16,
    flags: u16,
    fixed: &[u8],
    attrs: &[(u16, Vec<u8>)],
    reply: u16,
) -> Result<Vec<Vec<u8>>, NlError> {
    let borrowed: Vec<(u16, &[u8])> = attrs.iter().map(|(t, d)| (*t, d.as_slice())).collect();
    Ok(core_ebpf_probe::default_iface::execute(msg_type, flags, fixed, &borrowed, reply)?
        .into_iter()
        .map(|(_, p)| p)
        .collect())
}

/// [`RestoreNetlink`] over rtnetlink in the calling process's network namespace.
#[derive(Debug, Default, Clone, Copy)]
pub struct ProdRestoreNetlink;

impl RestoreNetlink for ProdRestoreNetlink {
    fn link_index(&mut self, name: &str) -> Result<Option<i32>, NlError> {
        match link_by_name(name) {
            Ok((index, _)) => Ok(Some(index)),
            Err(e) if matches!(e.errno, Some(libc::ENODEV | libc::ENOENT)) => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn link_name(&mut self, index: i32) -> Result<Option<String>, NlError> {
        let (flags, fixed, mask) = core_ebpf_probe::tc::link_by_index_request(index);
        let messages = match execute(RTM_GETLINK, flags, &fixed, &[(IFLA_EXT_MASK, mask.to_vec())], 0) {
            Err(e) if matches!(e.errno, Some(libc::ENODEV | libc::ENOENT)) => return Ok(None),
            r => r?,
        };
        let Some(payload) = messages.into_iter().find(|p| p.len() >= IFINFOMSG_LEN) else {
            return Ok(None);
        };
        Ok(parse_link_name(&payload))
    }
    fn route_list(&mut self) -> Result<Vec<RestoreRoute>, NlError> {
        let mut fixed = [0u8; RTMSG_LEN];
        fixed[0] = AF_INET;
        Ok(execute(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, &fixed, &[], RTM_NEWROUTE)?
            .iter()
            .filter_map(|p| parse_restore_route(p))
            .filter(|r| r.family == AF_INET)
            .collect())
    }
    fn route_replace(&mut self, route: &RestoreRoute) -> Result<(), NlError> {
        let (m, attrs) = restore_route_request(route);
        execute(RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE, &m, &attrs, 0).map(drop)
    }
    fn route_del(&mut self, route: &RestoreRoute) -> Result<(), NlError> {
        let (m, attrs) = restore_route_request(route);
        execute(RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, &m, &attrs, 0).map(drop)
    }
}

#[cfg(test)]
#[path = "localnet_lease_tests.rs"]
mod tests;

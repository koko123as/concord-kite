//! The redirect prefix route set (B1b b.5, second part): the conflict check, prefix selection,
//! adding the loopback route of a prefix, and the `LocalRouteSet` that owns those routes and holds
//! one user slot per prefix until it is closed.
//!
//! sing-ebpf @57b271b `internal/core/redirect_route.go::{SelectRedirectPrefix (48-83),
//! NewLocalRouteSet (90-115), deleteLocalRoute (117-123), Close (133-148), closeSharedLocked
//! (152-193), closeAfterFailedStart (197-201), forgetPrefixLocked (204-214), closeOwnedLocked
//! (218-242), releaseUsersLocked (244-251), IsClosed (254-261), addLocalRoute (263-299)}`,
//! `redirect_route_conflict.go::{checkRedirectRouteConflict (16-66), localRouteExists (70-83)}`,
//! `redirect_route_reclaim.go::{listRedirectRoutes (99-120), redirectPrefixHasOtherUsers
//! (125-132)}`. The kernel side (rtnetlink dumps, add / delete, the instance mutex and slots) sits
//! behind [`RouteSetOps`]; the system implementation follows. The per-interface routes
//! (`redirect_route_interface.go::ReconcileInterfaceRoutes`) are in
//! [`crate::redirect_route_interface`] (IR1–IR14); the set owns them and removes them on close.
//!
//! Behaviour list (one test each, in `redirect_route_set_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | RS1 | an interface address overlapping the prefix conflicts (the last one dumped is named, masked); loopback addresses are skipped for IPv4 only | redirect_route_conflict.go:16-34 |
//! | RS2 | a route in any table overlapping the prefix conflicts (the first one named); skipped: loopback routes for IPv4, no / too short destination (< /8 IPv4, < /7 IPv6), the local route of exactly this prefix on the loopback or with protocol 83 | :35-65 |
//! | RS3 | the dumps' errors are wrapped `list interface addresses for eBPF redirect route: …` / `list routes for eBPF redirect address: …` | :27-28, 59-60 |
//! | RS4 | the prefix is already local when a local-table local route not of protocol 83 covers it | :70-83 |
//! | RS5 | prefix selection: family mismatch fails at once; an excluded overlap or a route conflict is joined and the next candidate tried; none left is the joined error, no candidates is `no redirect prefix candidates` | redirect_route.go:48-83 |
//! | RS6 | adding a prefix: an invalid prefix fails; a conflict fails; an existing local route is used but not owned; otherwise the loopback route is added and owned; EEXIST re-checks and is not owned when now local; any other failure is `add local route for <p>: …` | :263-299 |
//! | RS7 | a new set takes the mutex, then per prefix a user slot and its route; a slot or route failure undoes the call (joined with the undo's error) | :90-115, 197-201 |
//! | RS8 | close of the last user removes every redirect route of the prefix (any set's), then the set's own; a prefix another live user holds keeps its routes and is forgotten | :133-193, 204-214 |
//! | RS9 | a failed removal keeps the route owned and the slots held; a later close retries; ENOENT / ESRCH count as removed | :117-123, 218-251 |
//! | RS10 | the redirect routes of the families, by prefix, protocol 84 then 83, only those `isRedirectRoute` accepts | redirect_route_reclaim.go:99-120 |
//! | RS11 | is closed once no route and no user slot is left; a closed set's close is a no-op | redirect_route.go:254-261, 141-143 |

use core_ebpf_config::prefix::prefixes_overlap;
use core_ebpf_config::Prefix;
use core_ebpf_runtime_core::cleanup::{join_errors, SingError};

use crate::redirect_route::{
    candidate_family, is_redirect_route, loopback_route, prefix_from_dst, RouteView, LOCAL_ROUTE_PROTOCOL,
    LOOPBACK_ROUTE_PROTOCOL,
};
use crate::redirect_route_interface::{
    delete_local_interface_route, reconcile, InterfaceRouteOps, LocalInterfaceRoute,
};

/// An interface address as the address dump reports it (`addressEntry`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressEntry {
    pub link_index: i32,
    pub prefix: Prefix,
}

/// A failed netlink request: the errno when the kernel gave one, and its text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NlError {
    pub errno: Option<i32>,
    pub text: String,
}

impl NlError {
    pub fn new(errno: Option<i32>, text: impl Into<String>) -> Self {
        NlError { errno, text: text.into() }
    }
    fn is(&self, errno: i32) -> bool {
        self.errno == Some(errno)
    }
}

/// The kernel effects of the route set.
pub trait RouteSetOps {
    /// One held user slot of a prefix.
    type Slot;
    /// The instance mutex guard; dropping it unlocks.
    type Guard;
    /// `netlink.LinkByName("lo")`.
    fn loopback_index(&mut self) -> Result<i32, String>;
    /// `ownership.AcquireInstanceMutex(redirectRouteMutex, DefaultInstanceMutexTimeout)`.
    fn lock(&mut self) -> Result<Self::Guard, String>;
    /// `dumpAddresses(family, 0, …)`.
    fn addresses(&mut self, family: u8) -> Result<Vec<AddressEntry>, String>;
    /// `dumpRoutes` / `ListRoutes`: every route of the family, optionally only one table / protocol.
    fn routes(&mut self, family: u8, table: Option<u32>, protocol: Option<u8>) -> Result<Vec<RouteView>, String>;
    fn route_add(&mut self, route: &RouteView) -> Result<(), NlError>;
    fn route_del(&mut self, route: &RouteView) -> Result<(), NlError>;
    /// `ownership.AcquireInstanceSlot(redirectRouteUserName(prefix))`.
    fn acquire_user(&mut self, prefix: &Prefix) -> Result<Self::Slot, String>;
    /// `redirectPrefixHasOtherUsers` (the caller holds one slot).
    fn has_other_users(&mut self, prefix: &Prefix) -> Result<bool, String>;
    /// `ownership.CloseInstanceSlots`.
    fn release_users(&mut self, users: Vec<Self::Slot>) -> Result<(), String>;
}

fn cause(err: impl std::fmt::Display, message: impl std::fmt::Display) -> SingError {
    SingError::new(format!("{message}: {err}"))
}

fn join(errors: impl IntoIterator<Item = Option<SingError>>) -> Option<SingError> {
    join_errors(errors)
}

/// RS1–RS3: redirect_route_conflict.go:16-66 `checkRedirectRouteConflict`.
pub fn check_redirect_route_conflict<O: RouteSetOps>(
    ops: &mut O,
    loopback_index: i32,
    family: u8,
    prefix: &Prefix,
) -> Result<(), SingError> {
    let addresses = ops.addresses(family).map_err(|e| cause(e, "list interface addresses for eBPF redirect route"))?;
    let mut conflict = None;
    for address in addresses {
        if address.link_index == loopback_index && prefix.is_4() {
            continue;
        }
        if prefixes_overlap(prefix, &address.prefix) {
            conflict = Some(address.prefix.masked());
        }
    }
    if let Some(conflict) = conflict {
        return Err(SingError::new(format!(
            "eBPF redirect address {prefix} conflicts with interface address {conflict}"
        )));
    }
    let minimum_route_bits = if prefix.is_4() { 8 } else { 7 };
    let routes = ops.routes(family, None, None).map_err(|e| cause(e, "list routes for eBPF redirect address"))?;
    for route in routes {
        if route.link_index == loopback_index && prefix.is_4() {
            continue;
        }
        let Some(destination) = prefix_from_dst(route.dst) else {
            continue;
        };
        if destination.bits() < minimum_route_bits {
            continue;
        }
        if route.route_type == libc::RTN_LOCAL
            && destination == *prefix
            && (route.link_index == loopback_index || route.protocol == LOCAL_ROUTE_PROTOCOL)
        {
            continue;
        }
        if prefixes_overlap(prefix, &destination) {
            return Err(SingError::new(format!("eBPF redirect address {prefix} conflicts with route {destination}")));
        }
    }
    Ok(())
}

/// RS4: redirect_route_conflict.go:70-83 `localRouteExists`.
pub fn local_route_exists<O: RouteSetOps>(ops: &mut O, family: u8, prefix: &Prefix) -> Result<bool, SingError> {
    let prefix = prefix.masked();
    let routes =
        ops.routes(family, Some(libc::RT_TABLE_LOCAL as u32), None).map_err(|e| cause(e, "list local routes"))?;
    Ok(routes.iter().any(|route| {
        route.protocol != LOCAL_ROUTE_PROTOCOL
            && route.route_type == libc::RTN_LOCAL
            && prefix_from_dst(route.dst).is_some_and(|d| d.bits() <= prefix.bits() && d.contains(&prefix.addr()))
    }))
}

/// RS5: redirect_route.go:48-83 `SelectRedirectPrefix`.
pub fn select_redirect_prefix<O: RouteSetOps>(
    ops: &mut O,
    family: u8,
    candidates: &[Prefix],
    excluded: &[Prefix],
) -> Result<Prefix, SingError> {
    let loopback = ops.loopback_index().map_err(|e| cause(e, "find loopback interface"))?;
    let mut conflict_err: Option<SingError> = None;
    for candidate in candidates {
        if candidate_family(candidate) != Some(family) {
            return Err(SingError::new(format!("redirect prefix address family mismatch: {candidate}")));
        }
        if let Some(excluded) = excluded.iter().find(|p| prefixes_overlap(candidate, p)) {
            conflict_err = join([
                conflict_err,
                Some(SingError::new(format!(
                    "eBPF redirect address {candidate} conflicts with excluded range {excluded}"
                ))),
            ]);
            continue;
        }
        if let Err(e) = check_redirect_route_conflict(ops, loopback, family, candidate) {
            conflict_err = join([conflict_err, Some(e)]);
            continue;
        }
        return Ok(*candidate);
    }
    Err(conflict_err.unwrap_or_else(|| SingError::new("no redirect prefix candidates")))
}

/// RS6: redirect_route.go:263-299 `addLocalRoute`: the route and whether this call installed it.
pub fn add_local_route<O: RouteSetOps>(
    ops: &mut O,
    loopback_index: i32,
    prefix: &Prefix,
) -> Result<(RouteView, bool), SingError> {
    let route = loopback_route(loopback_index, prefix).map_err(SingError::new)?;
    let family = route.family;
    check_redirect_route_conflict(ops, loopback_index, family, prefix)?;
    if local_route_exists(ops, family, prefix)? {
        return Ok((route, false));
    }
    if let Err(e) = ops.route_add(&route) {
        if e.is(libc::EEXIST) && matches!(local_route_exists(ops, family, prefix), Ok(true)) {
            return Ok((route, false));
        }
        return Err(cause(e.text, format!("add local route for {prefix}")));
    }
    Ok((route, true))
}

/// RS9: redirect_route.go:117-123 `deleteLocalRoute`.
pub(crate) fn delete_local_route<O: RouteSetOps>(ops: &mut O, route: &RouteView) -> Result<(), NlError> {
    match ops.route_del(route) {
        Err(e) if !e.is(libc::ENOENT) && !e.is(libc::ESRCH) => Err(e),
        _ => Ok(()),
    }
}

/// RS10: redirect_route_reclaim.go:99-120 `listRedirectRoutes`, in first-seen prefix order.
pub fn list_redirect_routes<O: RouteSetOps>(
    ops: &mut O,
    families: &[u8],
) -> Result<Vec<(Prefix, Vec<RouteView>)>, SingError> {
    let loopback = ops.loopback_index().map_err(|e| cause(e, "find loopback interface"))?;
    let mut by_prefix: Vec<(Prefix, Vec<RouteView>)> = Vec::new();
    for &family in families {
        for protocol in [LOOPBACK_ROUTE_PROTOCOL, LOCAL_ROUTE_PROTOCOL] {
            let routes = ops
                .routes(family, Some(libc::RT_TABLE_LOCAL as u32), Some(protocol))
                .map_err(|e| cause(e, "list eBPF redirect routes"))?;
            for route in routes {
                if !is_redirect_route(&route, loopback) {
                    continue;
                }
                let Some(prefix) = prefix_from_dst(route.dst) else { continue };
                match by_prefix.iter_mut().find(|(p, _)| *p == prefix) {
                    Some((_, list)) => list.push(route),
                    None => by_prefix.push((prefix, vec![route])),
                }
            }
        }
    }
    Ok(by_prefix)
}

/// redirect_route.go:22-32 `LocalRouteSet`.
pub struct LocalRouteSet<S> {
    prefixes: Vec<Prefix>,
    users: Vec<S>,
    routes: Vec<RouteView>,
    /// The per-interface routes `ReconcileInterfaceRoutes` installed or adopted, in a fixed order.
    interface_routes: Vec<LocalInterfaceRoute>,
    closing: bool,
}

impl<S> LocalRouteSet<S> {
    /// RS7: redirect_route.go:90-115 `NewLocalRouteSet`.
    pub fn new<O: RouteSetOps<Slot = S>>(ops: &mut O, prefixes: &[Prefix]) -> Result<Self, SingError> {
        let loopback = ops.loopback_index().map_err(|e| cause(e, "find loopback interface"))?;
        let _mutex = ops.lock().map_err(SingError::new)?;
        let mut set = LocalRouteSet {
            prefixes: Vec::new(),
            users: Vec::new(),
            routes: Vec::new(),
            interface_routes: Vec::new(),
            closing: false,
        };
        for prefix in prefixes {
            let user = match ops.acquire_user(prefix) {
                Ok(user) => user,
                Err(e) => {
                    let undo = set.close_shared(ops).err();
                    return Err(join([Some(cause(e, format!("lock eBPF redirect prefix {prefix}"))), undo]).unwrap());
                }
            };
            set.users.push(user);
            set.prefixes.push(prefix.masked());
            match add_local_route(ops, loopback, prefix) {
                Ok((route, owned)) => {
                    if owned {
                        set.routes.push(route);
                    }
                }
                Err(e) => {
                    let undo = set.close_shared(ops).err();
                    return Err(join([Some(e), undo]).unwrap());
                }
            }
        }
        Ok(set)
    }

    /// The masked prefixes whose user slot the set holds.
    pub fn prefixes(&self) -> &[Prefix] {
        &self.prefixes
    }

    /// The loopback routes the set installed and still owns.
    pub fn owned_routes(&self) -> &[RouteView] {
        &self.routes
    }

    pub fn is_closing(&self) -> bool {
        self.closing
    }

    /// The per-interface routes the set installed or adopted and still owns.
    pub fn interface_routes(&self) -> &[LocalInterfaceRoute] {
        &self.interface_routes
    }

    /// IR7–IR9: redirect_route_interface.go:81-137 `ReconcileInterfaceRoutes`: whether any route
    /// changed, and the joined error (the flag stands even with an error, as Go returns both).
    pub fn reconcile_interface_routes<O: InterfaceRouteOps<Slot = S>>(
        &mut self,
        ops: &mut O,
    ) -> (bool, Option<SingError>) {
        if self.closing || self.prefixes.is_empty() {
            return (false, None);
        }
        reconcile(ops, &self.prefixes, &mut self.interface_routes)
    }

    /// RS8/RS9: redirect_route.go:133-148 `Close`.
    pub fn close<O: RouteSetOps<Slot = S>>(&mut self, ops: &mut O) -> Result<(), SingError> {
        self.closing = true;
        if self.users.is_empty() {
            return self.close_owned(ops);
        }
        let _mutex = ops.lock().map_err(|e| cause(e, "lock eBPF redirect routes"))?;
        self.close_shared(ops)
    }

    /// redirect_route.go:152-193 `closeSharedLocked` (the caller holds the mutex).
    fn close_shared<O: RouteSetOps<Slot = S>>(&mut self, ops: &mut O) -> Result<(), SingError> {
        self.closing = true;
        if self.users.is_empty() {
            return self.close_owned(ops);
        }
        let mut families: Vec<u8> = Vec::new();
        for prefix in &self.prefixes {
            if let Some(family) = candidate_family(prefix) {
                if !families.contains(&family) {
                    families.push(family);
                }
            }
        }
        let installed = list_redirect_routes(ops, &families)?;
        let mut route_err: Option<SingError> = None;
        for prefix in self.prefixes.clone() {
            let shared = match ops.has_other_users(&prefix) {
                Ok(shared) => shared,
                Err(e) => {
                    route_err =
                        join([route_err, Some(cause(e, format!("check users of eBPF redirect prefix {prefix}")))]);
                    continue;
                }
            };
            let mut removed = true;
            if !shared {
                if let Some((_, routes)) = installed.iter().find(|(p, _)| *p == prefix) {
                    for route in routes {
                        if let Err(e) = delete_local_route(ops, route) {
                            route_err =
                                join([route_err, Some(cause(e.text, format!("remove local route for {prefix}")))]);
                            removed = false;
                        }
                    }
                }
            }
            if removed {
                self.forget_prefix(&prefix);
            }
        }
        if let Some(e) = route_err {
            return Err(e);
        }
        self.close_owned(ops)
    }

    /// redirect_route.go:204-214 `forgetPrefixLocked`.
    fn forget_prefix(&mut self, prefix: &Prefix) {
        self.interface_routes.retain(|route| route.prefix != *prefix);
        self.routes.retain(|route| prefix_from_dst(route.dst) != Some(*prefix));
    }

    /// redirect_route.go:218-242 `closeOwnedLocked`.
    fn close_owned<O: RouteSetOps<Slot = S>>(&mut self, ops: &mut O) -> Result<(), SingError> {
        let mut route_err: Option<SingError> = None;
        let mut kept = Vec::new();
        for route in std::mem::take(&mut self.interface_routes) {
            if let Err(e) = delete_local_interface_route(ops, &route) {
                route_err = join([route_err, Some(SingError::new(e.text))]);
                kept.push(route);
            }
        }
        self.interface_routes = kept;
        if !self.routes.is_empty() {
            let mut remaining = Vec::new();
            for route in self.routes.iter().rev() {
                if let Err(e) = delete_local_route(ops, route) {
                    route_err = join([route_err, Some(SingError::new(e.text))]);
                    remaining.push(*route);
                }
            }
            remaining.reverse();
            self.routes = remaining;
        }
        self.release_users(ops, route_err)
    }

    /// redirect_route.go:244-251 `releaseUsersLocked`.
    fn release_users<O: RouteSetOps<Slot = S>>(
        &mut self,
        ops: &mut O,
        route_err: Option<SingError>,
    ) -> Result<(), SingError> {
        if let Some(e) = route_err {
            return Err(e);
        }
        if !self.routes.is_empty() || !self.interface_routes.is_empty() {
            return Ok(());
        }
        let users = std::mem::take(&mut self.users);
        ops.release_users(users).map_err(SingError::new)
    }

    /// RS11 / IR12: redirect_route.go:254-261 `IsClosed`.
    pub fn is_closed(&self) -> bool {
        self.routes.is_empty() && self.interface_routes.is_empty() && self.users.is_empty()
    }
}

#[cfg(test)]
#[path = "redirect_route_set_tests.rs"]
mod tests;

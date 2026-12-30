//! Per-session UDP client state: sing-box `protocol/ebpf/udp_client_state.go` (`udpClientTable`,
//! `udpClientState`, `udpRedirectBinding`).
//!
//! A session's state records, per destination the client sent to, how its replies go back:
//! the cgroup redirect address (local cgroup data plane), a direct binding, or a TC assignment
//! with its retained return route. Reply aliases (other addresses that answer the client) are
//! bounded per session ([`UDP_REPLY_ALIAS_LIMIT`]). States live in the sharded
//! `core_ebpf_config::udp_session::UdpSessionRegistry` by [`UdpSessionKey`], and a NAT session
//! owns one *generation*: [`UdpClientTable::claim_nat_state`] gives each new NAT connection its
//! own state so a late cleanup of the previous connection cannot erase the new one's bindings.
//!
//! The TC map operations (`commonEBPF.TCBackend`: assignment lookup, return/reply route pins)
//! belong to the TC runtime that is not built yet (B1b); they are the [`TcBackend`] trait here.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use core_ebpf_config::udp::UdpSessionKey;
use core_ebpf_config::udp_session::{UdpSessionRegistry, UDP_SESSION_SHARD_COUNT};

/// `udpClientShardCount`
pub const UDP_CLIENT_SHARD_COUNT: usize = UDP_SESSION_SHARD_COUNT;
/// `udpReplyAliasLimit`
pub const UDP_REPLY_ALIAS_LIMIT: u16 = 64;

/// Errors of the TC binding paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientStateError {
    /// `errTCUDPSessionClosed`
    SessionClosed,
    /// `commonEBPF.ErrTCAssignmentStale`: a newer publication is in the map
    AssignmentStale,
    /// "TC UDP reply binding is missing"
    ReplyBindingMissing,
    /// "TC UDP reply has no retained return route"
    NoRetainedReturn,
    /// the backend's own error
    Backend(String),
}

impl std::fmt::Display for ClientStateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SessionClosed => f.write_str("TC UDP session is closed"),
            Self::AssignmentStale => f.write_str("TC assignment is stale"),
            Self::ReplyBindingMissing => f.write_str("TC UDP reply binding is missing"),
            Self::NoRetainedReturn => f.write_str("TC UDP reply has no retained return route"),
            Self::Backend(e) => f.write_str(e),
        }
    }
}

impl std::error::Error for ClientStateError {}

/// `commonEBPF.TCAssignment` as the client state reads it.
pub trait TcAssignment: Clone + PartialEq + Send + Sync {
    fn last_seen_ns(&self) -> u64;
    fn set_last_seen_ns(&mut self, ns: u64);
    /// `Path == TCPathShared`
    fn is_shared_path(&self) -> bool;
    /// `SourceMAC` when `SourceMACValid != 0`
    fn source_mac(&self) -> Option<[u8; 6]>;
    fn socket_cookie(&self) -> u64;
}

/// The TC map operations of `commonEBPF.TCBackend` the state uses (UDP protocol implied).
pub trait TcBackend {
    type Assignment: TcAssignment;
    /// `TCReturnHandle`: a pinned return route; released with [`release_return`](Self::release_return).
    type Return: Send + Sync;
    /// `LookupAssignment(ProtocolUDP, client, destination, index, false)`
    fn lookup_assignment(
        &self,
        client: SocketAddr,
        destination: SocketAddr,
        index: u32,
    ) -> Result<Self::Assignment, ClientStateError>;
    /// `AcquireReturnRoute(ProtocolUDP, client, destination)`
    fn acquire_return_route(
        &self,
        client: SocketAddr,
        destination: SocketAddr,
    ) -> Result<Self::Return, ClientStateError>;
    /// `AcquireReplyRoute(original, destination)`
    fn acquire_reply_route(
        &self,
        original: &Self::Return,
        destination: SocketAddr,
    ) -> Result<Self::Return, ClientStateError>;
    /// `TCReturnHandle.Release`
    fn release_return(&self, handle: Self::Return);
}

/// `commonEBPF.OriginalDestination` as a cgroup binding records it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OriginalDestination {
    pub destination: SocketAddr,
    pub socket_cookie: u64,
    pub connected_udp: bool,
}

/// `udpRedirectBinding`
#[derive(Debug)]
pub struct UdpRedirectBinding<A, R> {
    pub reply_alias: bool,
    pub redirect_address: Option<IpAddr>,
    /// the `IP(V6)_PKTINFO` control message selecting the reply's source ([`source_packet_info`])
    pub packet_info: Vec<u8>,
    pub connected: bool,
    pub tc_key_interface_index: u32,
    pub tc_key_valid: bool,
    pub tc_assignment: Option<A>,
    pub tc_return: Option<R>,
}

impl<A, R> Default for UdpRedirectBinding<A, R> {
    fn default() -> Self {
        UdpRedirectBinding {
            reply_alias: false,
            redirect_address: None,
            packet_info: Vec::new(),
            connected: false,
            tc_key_interface_index: 0,
            tc_key_valid: false,
            tc_assignment: None,
            tc_return: None,
        }
    }
}

impl<A: TcAssignment, R> UdpRedirectBinding<A, R> {
    /// `matchesTCAssignment`: the same publication (owner and network generation); a kernel
    /// activity refresh changes only `LastSeenNS`.
    pub fn matches_tc_assignment(&self, index: u32, assignment: &A) -> bool {
        if self.reply_alias || !self.tc_key_valid || self.tc_key_interface_index != index {
            return false;
        }
        let Some(current) = &self.tc_assignment else {
            return false;
        };
        let (mut a, mut b) = (current.clone(), assignment.clone());
        a.set_last_seen_ns(0);
        b.set_last_seen_ns(0);
        a == b
    }

    /// What a reader needs of the binding (the return handle stays in the state).
    pub fn view(&self) -> BindingView<A> {
        BindingView {
            reply_alias: self.reply_alias,
            redirect_address: self.redirect_address,
            packet_info: self.packet_info.clone(),
            connected: self.connected,
            tc_key_interface_index: self.tc_key_interface_index,
            tc_key_valid: self.tc_key_valid,
            tc_assignment: self.tc_assignment.clone(),
            has_tc_return: self.tc_return.is_some(),
        }
    }
}

/// A copy of a binding (`redirectBinding` returns the struct by value).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingView<A> {
    pub reply_alias: bool,
    pub redirect_address: Option<IpAddr>,
    pub packet_info: Vec<u8>,
    pub connected: bool,
    pub tc_key_interface_index: u32,
    pub tc_key_valid: bool,
    pub tc_assignment: Option<A>,
    pub has_tc_return: bool,
}

/// `tcAssignmentCleanup`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcAssignmentCleanup<A> {
    pub destination: SocketAddr,
    pub key_interface_index: u32,
    pub assignment: A,
}

/// `udpSessionCleanup`: what the inbound releases after a session retired.
#[derive(Debug)]
pub struct UdpSessionCleanup<A, R> {
    pub cgroup_redirects: Vec<IpAddr>,
    pub tc_assignments: Vec<TcAssignmentCleanup<A>>,
    pub tc_returns: Vec<R>,
}

impl<A, R> Default for UdpSessionCleanup<A, R> {
    fn default() -> Self {
        UdpSessionCleanup { cgroup_redirects: Vec::new(), tc_assignments: Vec::new(), tc_returns: Vec::new() }
    }
}

/// `inlineMap`: a few entries in insertion order (sessions bind a handful of destinations).
#[derive(Debug)]
pub struct InlineMap<K, V>(Vec<(K, V)>);

impl<K, V> Default for InlineMap<K, V> {
    fn default() -> Self {
        InlineMap(Vec::new())
    }
}

impl<K: PartialEq, V> InlineMap<K, V> {
    pub fn get(&self, k: &K) -> Option<&V> {
        self.0.iter().find(|(x, _)| x == k).map(|(_, v)| v)
    }
    pub fn get_mut(&mut self, k: &K) -> Option<&mut V> {
        self.0.iter_mut().find(|(x, _)| x == k).map(|(_, v)| v)
    }
    /// Replaces in place, returning the previous value.
    pub fn set(&mut self, k: K, v: V) -> Option<V> {
        match self.get_mut(&k) {
            Some(slot) => Some(std::mem::replace(slot, v)),
            None => {
                self.0.push((k, v));
                None
            }
        }
    }
    pub fn remove(&mut self, k: &K) -> Option<V> {
        let i = self.0.iter().position(|(x, _)| x == k)?;
        Some(self.0.remove(i).1)
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.0.iter().map(|(k, v)| (k, v))
    }
    pub fn clear(&mut self) {
        self.0.clear();
    }
    fn take(&mut self) -> Vec<(K, V)> {
        std::mem::take(&mut self.0)
    }
}

/// The fields `udpClientState.access` guards.
#[derive(Debug)]
pub struct StateInner<A, R> {
    pub source_mac: Vec<u8>,
    pub socket_cookie: u64,
    pub bindings: InlineMap<SocketAddr, UdpRedirectBinding<A, R>>,
    pub reply_alias_count: u16,
    pub closed: bool,
    pub nat_owned: bool,
    pub cgroup_data_plane: bool,
    pub cgroup_originals: InlineMap<IpAddr, OriginalDestination>,
}

impl<A, R> Default for StateInner<A, R> {
    fn default() -> Self {
        StateInner {
            source_mac: Vec::new(),
            socket_cookie: 0,
            bindings: InlineMap::default(),
            reply_alias_count: 0,
            closed: false,
            nat_owned: false,
            cgroup_data_plane: false,
            cgroup_originals: InlineMap::default(),
        }
    }
}

/// `udpClientState`
#[derive(Debug)]
pub struct UdpClientState<A, R> {
    access: RwLock<StateInner<A, R>>,
}

impl<A, R> Default for UdpClientState<A, R> {
    fn default() -> Self {
        UdpClientState { access: RwLock::new(StateInner::default()) }
    }
}

impl<A: TcAssignment, R: Send + Sync> UdpClientState<A, R> {
    fn read(&self) -> RwLockReadGuard<'_, StateInner<A, R>> {
        self.access.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write(&self) -> RwLockWriteGuard<'_, StateInner<A, R>> {
        self.access.write().unwrap_or_else(|e| e.into_inner())
    }

    pub fn is_closed(&self) -> bool {
        self.read().closed
    }

    pub fn is_nat_owned(&self) -> bool {
        self.read().nat_owned
    }

    /// `redirectBinding`
    pub fn redirect_binding(&self, destination: &SocketAddr) -> Option<BindingView<A>> {
        self.read().bindings.get(destination).map(UdpRedirectBinding::view)
    }

    /// `hasAddressFamily`: a binding of that family exists and the alias budget is not spent.
    pub fn has_address_family(&self, ipv4: bool) -> bool {
        let s = self.read();
        s.reply_alias_count < UDP_REPLY_ALIAS_LIMIT && s.bindings.iter().any(|(d, _)| d.is_ipv4() == ipv4)
    }

    /// `sourceMACAddress`
    pub fn source_mac_address(&self) -> Vec<u8> {
        self.read().source_mac.clone()
    }

    /// `processSocketCookie`
    pub fn process_socket_cookie(&self) -> u64 {
        self.read().socket_cookie
    }

    /// `isCgroupDataPlane`
    pub fn is_cgroup_data_plane(&self) -> bool {
        self.read().cgroup_data_plane
    }

    pub fn binding_count(&self) -> usize {
        self.read().bindings.len()
    }

    pub fn reply_alias_count(&self) -> u16 {
        self.read().reply_alias_count
    }

    /// `bindTCAssignment` (state half): a hit on the current publication pins nothing again.
    pub fn bind_tc_assignment<B: TcBackend<Assignment = A, Return = R>>(
        &self,
        backend: &B,
        client: SocketAddr,
        destination: SocketAddr,
        index: u32,
        assignment: &A,
    ) -> Result<(), ClientStateError> {
        {
            let s = self.read();
            let hit = !s.closed
                && s.bindings.get(&destination).is_some_and(|b| {
                    b.tc_return.is_some()
                        && b.matches_tc_assignment(index, assignment)
                        && (!assignment.is_shared_path()
                            || assignment.source_mac().is_none_or(|mac| s.source_mac == mac))
                });
            if hit {
                return Ok(());
            }
        }
        self.replace_tc_assignment(backend, client, destination, index, assignment)
    }

    /// `replaceTCAssignment`: a delayed batch never overwrites a newer publication (checked
    /// against the map); the new return route is pinned before the old one is released.
    fn replace_tc_assignment<B: TcBackend<Assignment = A, Return = R>>(
        &self,
        backend: &B,
        client: SocketAddr,
        destination: SocketAddr,
        index: u32,
        assignment: &A,
    ) -> Result<(), ClientStateError> {
        let mut s = self.write();
        if s.closed {
            return Err(ClientStateError::SessionClosed);
        }
        let (prev_valid, prev_key_valid) = match s.bindings.get(&destination) {
            Some(p) => (p.tc_return.is_some() && p.matches_tc_assignment(index, assignment), p.tc_key_valid),
            None => (false, false),
        };
        if prev_valid {
            if assignment.is_shared_path() {
                if let Some(mac) = assignment.source_mac() {
                    s.source_mac = mac.to_vec();
                }
            }
            return Ok(());
        }
        if prev_key_valid {
            let mut current = backend.lookup_assignment(client, destination, index)?;
            current.set_last_seen_ns(assignment.last_seen_ns());
            if current != *assignment {
                return Err(ClientStateError::AssignmentStale);
            }
        }
        let handle = backend.acquire_return_route(client, destination)?;
        let previous = s.bindings.set(
            destination,
            UdpRedirectBinding {
                tc_return: Some(handle),
                tc_key_interface_index: index,
                tc_key_valid: true,
                tc_assignment: Some(assignment.clone()),
                ..Default::default()
            },
        );
        if let Some(previous) = previous {
            if let Some(h) = previous.tc_return {
                backend.release_return(h);
            }
            if previous.reply_alias {
                s.reply_alias_count = s.reply_alias_count.saturating_sub(1);
            }
        }
        if assignment.is_shared_path() {
            if let Some(mac) = assignment.source_mac() {
                s.source_mac = mac.to_vec();
            }
        }
        s.socket_cookie = assignment.socket_cookie();
        Ok(())
    }

    /// `retainTCReplyReturn`: a reply alias borrows a return route from a same-family original.
    pub fn retain_tc_reply_return<B: TcBackend<Assignment = A, Return = R>>(
        &self,
        backend: &B,
        destination: SocketAddr,
    ) -> Result<(), ClientStateError> {
        let mut s = self.write();
        if s.closed {
            return Err(ClientStateError::SessionClosed);
        }
        match s.bindings.get(&destination) {
            None => return Err(ClientStateError::ReplyBindingMissing),
            Some(b) if b.tc_return.is_some() => return Ok(()),
            Some(_) => {}
        }
        let handle = {
            let original = s
                .bindings
                .iter()
                .find(|(d, b)| d.is_ipv4() == destination.is_ipv4() && b.tc_return.is_some())
                .and_then(|(_, b)| b.tc_return.as_ref());
            let Some(original) = original else {
                return Err(ClientStateError::NoRetainedReturn);
            };
            backend.acquire_reply_route(original, destination)?
        };
        s.bindings.get_mut(&destination).expect("checked above").tc_return = Some(handle);
        Ok(())
    }
}

/// `udpRedirectSessionKey`
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct RedirectKey {
    client: SocketAddr,
    address: IpAddr,
}

type Reference<A, R> = (UdpSessionKey, Arc<UdpClientState<A, R>>);

/// `udpClientTable`
pub struct UdpClientTable<A, R> {
    sessions: UdpSessionRegistry<UdpClientState<A, R>>,
    redirects: RwLock<HashMap<RedirectKey, Reference<A, R>>>,
}

impl<A, R> Default for UdpClientTable<A, R> {
    fn default() -> Self {
        UdpClientTable { sessions: UdpSessionRegistry::new(), redirects: RwLock::new(HashMap::new()) }
    }
}

impl<A: TcAssignment, R: Send + Sync> UdpClientTable<A, R> {
    fn redirects_write(&self) -> RwLockWriteGuard<'_, HashMap<RedirectKey, Reference<A, R>>> {
        self.redirects.write().unwrap_or_else(|e| e.into_inner())
    }

    /// `load`
    pub fn load(&self, key: &UdpSessionKey) -> Option<Arc<UdpClientState<A, R>>> {
        self.sessions.load(key)
    }

    /// `loadOrCreate`
    pub fn load_or_create(&self, key: &UdpSessionKey) -> Arc<UdpClientState<A, R>> {
        self.sessions.load_or_create(key, || Arc::new(UdpClientState::default()))
    }

    /// `count` (a point-in-time estimate, diagnostics only)
    pub fn count(&self) -> usize {
        self.sessions.count()
    }

    /// `cachedCgroupOriginal`: the original destination behind a cgroup redirect address, if its
    /// session generation is still current.
    pub fn cached_cgroup_original(
        &self,
        client: SocketAddr,
        redirect_address: IpAddr,
    ) -> Option<(UdpSessionKey, OriginalDestination)> {
        let (key, state) = self
            .redirects
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&RedirectKey { client, address: redirect_address })
            .cloned()?;
        if !self.sessions.current(&key, &state) {
            return None;
        }
        let original = *state.read().cgroup_originals.get(&redirect_address)?;
        Some((key, original))
    }

    /// `setCgroupBinding`
    pub fn set_cgroup_binding(&self, key: &UdpSessionKey, original: OriginalDestination, redirect_address: IpAddr) {
        let state = self.load_or_create(key);
        {
            let mut s = state.write();
            s.cgroup_originals.set(redirect_address, original);
            s.socket_cookie = original.socket_cookie;
            s.cgroup_data_plane = true;
            s.bindings.set(
                original.destination,
                UdpRedirectBinding {
                    redirect_address: Some(redirect_address),
                    packet_info: source_packet_info(redirect_address),
                    connected: original.connected_udp,
                    ..Default::default()
                },
            );
        }
        self.redirects_write().insert(RedirectKey { client: key.source, address: redirect_address }, (*key, state));
    }

    /// `setCgroupReplyBinding`: a reply alias on the current generation, within the alias limit.
    pub fn set_cgroup_reply_binding(
        &self,
        key: &UdpSessionKey,
        expected: &Arc<UdpClientState<A, R>>,
        destination: SocketAddr,
        redirect_address: IpAddr,
    ) -> bool {
        self.sessions.with_current(key, expected, || {
            let mut s = expected.write();
            if s.closed || s.reply_alias_count >= UDP_REPLY_ALIAS_LIMIT {
                return false;
            }
            s.cgroup_originals
                .set(redirect_address, OriginalDestination { destination, socket_cookie: 0, connected_udp: false });
            s.cgroup_data_plane = true;
            s.bindings.set(
                destination,
                UdpRedirectBinding {
                    reply_alias: true,
                    redirect_address: Some(redirect_address),
                    packet_info: source_packet_info(redirect_address),
                    ..Default::default()
                },
            );
            s.reply_alias_count += 1;
            self.redirects_write()
                .insert(RedirectKey { client: key.source, address: redirect_address }, (*key, expected.clone()));
            true
        })
    }

    /// `claimNATState`: a new NAT connection gets its own generation. An unowned (or closed)
    /// current state is taken over as is; an owned live one is replaced by a copy carrying its
    /// bindings, the old one is closed and emptied, and redirect references move to the copy.
    pub fn claim_nat_state(&self, key: &UdpSessionKey) -> Arc<UdpClientState<A, R>> {
        let mut on_replace = |old: &Arc<UdpClientState<A, R>>, new: &Arc<UdpClientState<A, R>>| {
            for (k, v) in self.redirects_write().iter_mut() {
                let _ = k;
                if v.0 == *key && Arc::ptr_eq(&v.1, old) {
                    v.1 = new.clone();
                }
            }
        };
        self.sessions.claim(
            key,
            || {
                let s = UdpClientState::default();
                s.write().nat_owned = true;
                Arc::new(s)
            },
            |state| {
                let mut s = state.write();
                if !(s.nat_owned && !s.closed) {
                    s.nat_owned = true;
                    return None;
                }
                let next = StateInner {
                    nat_owned: true,
                    source_mac: s.source_mac.clone(),
                    socket_cookie: s.socket_cookie,
                    bindings: InlineMap(s.bindings.take()),
                    reply_alias_count: s.reply_alias_count,
                    cgroup_data_plane: s.cgroup_data_plane,
                    cgroup_originals: InlineMap(s.cgroup_originals.take()),
                    closed: false,
                };
                s.closed = true;
                s.reply_alias_count = 0;
                Some(Arc::new(UdpClientState { access: RwLock::new(next) }))
            },
            Some(&mut on_replace),
        )
    }

    /// `setDirectBinding`
    pub fn set_direct_binding(
        &self,
        key: &UdpSessionKey,
        destination: SocketAddr,
        source_mac: &[u8],
        socket_cookie: u64,
    ) {
        let state = self.load_or_create(key);
        let mut s = state.write();
        if !source_mac.is_empty() {
            s.source_mac = source_mac.to_vec();
        }
        s.socket_cookie = socket_cookie;
        s.bindings.set(destination, UdpRedirectBinding::default());
    }

    /// `setDirectReplyBinding`: an existing binding counts; a new one is a reply alias.
    pub fn set_direct_reply_binding(
        &self,
        key: &UdpSessionKey,
        expected: &Arc<UdpClientState<A, R>>,
        destination: SocketAddr,
    ) -> bool {
        self.sessions.with_current(key, expected, || {
            let mut s = expected.write();
            if s.closed {
                return false;
            }
            if s.bindings.get(&destination).is_some() {
                return true;
            }
            if s.reply_alias_count >= UDP_REPLY_ALIAS_LIMIT {
                return false;
            }
            s.bindings.set(destination, UdpRedirectBinding { reply_alias: true, ..Default::default() });
            s.reply_alias_count += 1;
            true
        })
    }

    /// `bindTCAssignment` (table half): retries once on a state closed under it; a failed first
    /// bind removes the state again unless something owns it.
    pub fn bind_tc_assignment<B: TcBackend<Assignment = A, Return = R>>(
        &self,
        key: &UdpSessionKey,
        backend: &B,
        client: SocketAddr,
        destination: SocketAddr,
        index: u32,
        assignment: &A,
    ) -> Result<(), ClientStateError> {
        for _ in 0..2 {
            let state = self.load_or_create(key);
            match state.bind_tc_assignment(backend, client, destination, index, assignment) {
                Ok(()) => return Ok(()),
                Err(ClientStateError::SessionClosed) => continue,
                Err(e) => {
                    self.delete_if_unowned_empty(key, &state);
                    return Err(e);
                }
            }
        }
        Err(ClientStateError::SessionClosed)
    }

    /// `deleteIfUnownedEmpty`
    pub fn delete_if_unowned_empty(&self, key: &UdpSessionKey, expected: &Arc<UdpClientState<A, R>>) -> bool {
        self.sessions.remove_if(key, expected, |state| {
            let mut s = state.write();
            if s.nat_owned || s.closed || !s.bindings.is_empty() || !s.cgroup_originals.is_empty() {
                return false;
            }
            s.closed = true;
            true
        })
    }

    /// `delete`: the cgroup redirect addresses to release.
    pub fn delete(&self, key: &UdpSessionKey, expected: &Arc<UdpClientState<A, R>>) -> Vec<IpAddr> {
        self.delete_with_cleanup(key, expected).cgroup_redirects
    }

    /// `deleteWithCleanup`: removes the generation (if current) and always retires it.
    pub fn delete_with_cleanup(
        &self,
        key: &UdpSessionKey,
        expected: &Arc<UdpClientState<A, R>>,
    ) -> UdpSessionCleanup<A, R> {
        let mut cleanup = UdpSessionCleanup::default();
        self.sessions.remove(key, expected, || cleanup = self.retire_state(key, expected));
        cleanup
    }

    /// `retireState`: closes and empties the state, drops its redirect references, and returns
    /// what the kernel side still holds for it.
    fn retire_state(&self, key: &UdpSessionKey, expected: &Arc<UdpClientState<A, R>>) -> UdpSessionCleanup<A, R> {
        let mut out = UdpSessionCleanup::default();
        {
            let mut s = expected.write();
            out.cgroup_redirects = s.cgroup_originals.iter().map(|(a, _)| *a).collect();
            for (destination, binding) in s.bindings.take() {
                if let Some(h) = binding.tc_return {
                    out.tc_returns.push(h);
                }
                if binding.tc_key_valid {
                    if let Some(assignment) = binding.tc_assignment {
                        out.tc_assignments.push(TcAssignmentCleanup {
                            destination,
                            key_interface_index: binding.tc_key_interface_index,
                            assignment,
                        });
                    }
                }
            }
            s.closed = true;
            s.cgroup_originals.clear();
            s.cgroup_data_plane = false;
            s.reply_alias_count = 0;
        }
        let mut redirects = self.redirects_write();
        for address in &out.cgroup_redirects {
            let k = RedirectKey { client: key.source, address: *address };
            if redirects.get(&k).is_some_and(|(rk, rs)| rk == key && Arc::ptr_eq(rs, expected)) {
                redirects.remove(&k);
            }
        }
        out
    }
}

/// `sourcePacketInfo`: the `IP_PKTINFO` (`ipi_spec_dst` = `address`) or `IPV6_PKTINFO`
/// (`ipi6_addr` = `address`) control message, as `x/net/ipv{4,6}.ControlMessage.Marshal` lays it
/// out for this target (one `CMSG_SPACE`, native byte order, `cmsg_len` = `CMSG_LEN`).
///
/// An IPv4-mapped IPv6 address yields no control message at all: `sourcePacketInfo` hands it to
/// `ipv6.ControlMessage` (`netip.Addr.Is4` is false for it), whose `Marshal` (x/net v0.63.0
/// ipv6/control.go:89) only adds `IPV6_PKTINFO` for a `Src` with `To4() == nil` and returns nil
/// otherwise (port-review-udp-nat-2.md C9).
pub fn source_packet_info(address: IpAddr) -> Vec<u8> {
    if let IpAddr::V6(a) = address {
        if a.to_ipv4_mapped().is_some() {
            return Vec::new();
        }
    }
    const IPPROTO_IP: i32 = 0;
    const IP_PKTINFO: i32 = 8;
    const IPPROTO_IPV6: i32 = 41;
    const IPV6_PKTINFO: i32 = 50;
    let (level, kind, data): (i32, i32, Vec<u8>) = match address {
        // struct in_pktinfo { int ipi_ifindex; struct in_addr ipi_spec_dst; struct in_addr ipi_addr; }
        IpAddr::V4(a) => {
            let mut d = vec![0u8; 12];
            d[4..8].copy_from_slice(&a.octets());
            (IPPROTO_IP, IP_PKTINFO, d)
        }
        // struct in6_pktinfo { struct in6_addr ipi6_addr; unsigned int ipi6_ifindex; }
        IpAddr::V6(a) => {
            let mut d = vec![0u8; 20];
            d[..16].copy_from_slice(&a.octets());
            (IPPROTO_IPV6, IPV6_PKTINFO, d)
        }
    };
    // struct cmsghdr { size_t cmsg_len; int cmsg_level; int cmsg_type; }, aligned to size_t
    let word = std::mem::size_of::<usize>();
    let align = |n: usize| n.div_ceil(word) * word;
    let header = align(word + 8);
    let len = header + data.len();
    let mut out = vec![0u8; align(len)];
    out[..word].copy_from_slice(&len.to_ne_bytes()[..word]);
    out[word..word + 4].copy_from_slice(&level.to_ne_bytes());
    out[word + 4..word + 8].copy_from_slice(&kind.to_ne_bytes());
    out[header..header + data.len()].copy_from_slice(&data);
    out
}

#[cfg(test)]
#[path = "client_state_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "client_state_parity_tests.rs"]
mod parity;

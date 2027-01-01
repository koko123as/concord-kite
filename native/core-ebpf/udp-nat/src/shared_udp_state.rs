//! The shared packet-rewrite UDP client table (B6 shared UDP, part 1): sing-box reF1nd @e04d310
//! `protocol/ebpf/shared_rewrite_udp_state.go` (`sharedUDPClientTable`, `sharedUDPClientState`,
//! `sharedUDPRedirectBinding`, the redirect references).
//! (Baseline: the cited files — shared_rewrite_udp_state.go, shared_rewrite_connection.go,
//! listener.go, diagnostics_snapshot.go — are byte-identical at reF1nd-testing-next @8fcc403, so
//! the line numbers hold there too; review §193.)
//!
//! A shared session's state records, per destination the client sent to (or a reply alias), the
//! token address its replies go out from and the shared flow that token belongs to. Unconnected
//! bindings hold a counted reference on their token (`redirectReferences`); the release of the
//! last one hands the flow back to the caller, which releases it on the backend. The token →
//! session index (`redirectSessions`) lets a datagram on a known token skip the backend lookup
//! (`cachedPacketState`). States live in the sharded `core_ebpf_config::udp_session` registry by
//! [`UdpSessionKey`]; a NAT session owns one generation ([`SharedUdpClientTable::claim_nat_state`]).
//!
//! The shared flow handle is the type parameter `F` (`*ECommon.SharedPacketRewriteFlowHandle`,
//! `core_ebpf_tc::shared_network::FlowHandle` in production): this crate does not see the TC crate.
//!
//! Behaviour list (one test each, in `shared_udp_state_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | SU1 | count / load / current / loadOrCreate are the registry's; a created state is empty and not NAT-owned | shared_rewrite_udp_state.go:65-84 |
//! | SU2 | claimNATState: a missing key creates a NAT-owned state; a state not yet NAT-owned is claimed in place; a NAT-owned one is replaced by a new generation that takes its connection, source MAC, bindings, originals and alias count (the old one keeps none of them) and the token index is moved to it | :86-126 |
//! | SU3 | cachedPacketState: the token index names the session; a missing index, a replaced or removed generation, or a missing original is not loaded; loaded, the binding is ready when the original destination's binding has this token and the same connectedness | :128-160 |
//! | SU4 | setClientBinding: the same token, connectedness and alias kind is no change (nothing installed); a new alias past the per-session limit (64) is refused; otherwise the original is recorded, a non-empty source MAC kept, the binding (with the token's packet info) installed, the alias count kept, the connected binding refreshed when it is the connected destination | :275-323, :63 |
//! | SU5 | setClientBinding: a replaced token no other binding uses loses its original and its index entry; the new token is indexed; an unconnected binding retains its token; the replaced binding, when unconnected, releases its token and the last release hands its flow back | :324-351, :411-429 |
//! | SU6 | setBinding / setSharedBinding create the session when missing; setReplyBinding / setSharedReplyBinding install an alias only into the current generation (else nothing, not installed); the plain forms return only the released token addresses | :162-273 |
//! | SU7 | delete / deleteShared: the generation is removed only when current, but its state is always retired: its index entries dropped, each unconnected binding's token released (the last release hands back its flow), bindings, originals, alias count and connected binding cleared | :363-409 |
//! | SU8 | redirectBinding: the connected binding when there is one; else, when connected, the connected destination's binding; else the destination's | :431-442 |
//! | SU9 | replyTemplate: none at the alias limit; else the first binding of the destination's family (with a shared flow when `shared`) | :444-456 |
//! | SU10 | sourceMACAddress is a copy; setConnected records the destination and its binding (none when unbound), clearing both when disconnected; isConnected reads it | :458-487 |
//!
//! Decisions (推断):
//! - `connectedBinding` (an atomic pointer read without the session lock) is a field under the
//!   session's lock here; it is read and written at the same points, so what a reader sees is the
//!   same.
//! - setClientBinding's read-locked fast path before the write lock (:284-290) is folded into one
//!   write-locked check: the same result, without the lock upgrade.
//! - `inlineMap` iterates its first entry and then a Go map (random order); here bindings iterate
//!   in insertion order (`crate::client_state::InlineMap`), so replyTemplate's "first" binding is
//!   the oldest of its family.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

use core_ebpf_config::udp::UdpSessionKey;
use core_ebpf_config::udp_session::UdpSessionRegistry;

use crate::client_state::{source_packet_info, InlineMap};

/// `sharedUDPReplyAliasLimit`
pub const SHARED_UDP_REPLY_ALIAS_LIMIT: u16 = 64;

/// `ECommon.OriginalDestination` as the shared table records it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SharedOriginal {
    pub destination: Option<SocketAddr>,
    pub connected_udp: bool,
    pub source_mac: Vec<u8>,
}

/// `sharedUDPRedirectReference`: one token address of one client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RedirectReference {
    pub client: SocketAddr,
    pub address: IpAddr,
}

/// `sharedUDPRedirectRelease`: a token whose last reference went, with its flow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectRelease<F> {
    pub reference: Option<RedirectReference>,
    pub shared_flow: Option<F>,
}

/// `sharedUDPOriginalDestination`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedOriginalDestination<F> {
    pub original: SharedOriginal,
    pub shared_flow: Option<F>,
    pub reply_alias: bool,
}

/// `sharedUDPRedirectBinding`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedRedirectBinding<F> {
    pub address: IpAddr,
    /// the `IP(V6)_PKTINFO` control message selecting the token as the reply's source
    pub packet_info: Vec<u8>,
    pub connected: bool,
    pub reference: RedirectReference,
    pub shared_flow: Option<F>,
    pub reply_alias: bool,
}

/// The fields `sharedUDPClientState.access` guards (and `connectedBinding`, see the decisions).
#[derive(Debug)]
pub struct SharedStateInner<F> {
    pub connected_binding: Option<SharedRedirectBinding<F>>,
    pub connected: bool,
    pub connected_destination: Option<SocketAddr>,
    pub source_mac: Vec<u8>,
    pub bindings: InlineMap<SocketAddr, SharedRedirectBinding<F>>,
    pub originals: InlineMap<IpAddr, SharedOriginalDestination<F>>,
    pub reply_alias_count: u16,
    pub nat_owned: bool,
}

impl<F> Default for SharedStateInner<F> {
    fn default() -> Self {
        SharedStateInner {
            connected_binding: None,
            connected: false,
            connected_destination: None,
            source_mac: Vec::new(),
            bindings: InlineMap::default(),
            originals: InlineMap::default(),
            reply_alias_count: 0,
            nat_owned: false,
        }
    }
}

/// `sharedUDPClientState`
#[derive(Debug)]
pub struct SharedUdpClientState<F> {
    access: RwLock<SharedStateInner<F>>,
}

impl<F> Default for SharedUdpClientState<F> {
    fn default() -> Self {
        SharedUdpClientState { access: RwLock::new(SharedStateInner::default()) }
    }
}

impl<F: Clone> SharedUdpClientState<F> {
    pub fn read(&self) -> RwLockReadGuard<'_, SharedStateInner<F>> {
        self.access.read().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn write(&self) -> RwLockWriteGuard<'_, SharedStateInner<F>> {
        self.access.write().unwrap_or_else(|e| e.into_inner())
    }

    pub fn is_nat_owned(&self) -> bool {
        self.read().nat_owned
    }

    /// SU8: shared_rewrite_udp_state.go:431-442 `redirectBinding`.
    pub fn redirect_binding(&self, destination: SocketAddr) -> Option<SharedRedirectBinding<F>> {
        let s = self.read();
        if let Some(b) = &s.connected_binding {
            return Some(b.clone());
        }
        let destination = match (s.connected, s.connected_destination) {
            (true, Some(d)) => d,
            _ => destination,
        };
        s.bindings.get(&destination).cloned()
    }

    /// SU9: :444-456 `replyTemplate`.
    pub fn reply_template(&self, destination: SocketAddr, shared: bool) -> Option<SharedRedirectBinding<F>> {
        let s = self.read();
        if s.reply_alias_count >= SHARED_UDP_REPLY_ALIAS_LIMIT {
            return None;
        }
        let found = s
            .bindings
            .iter()
            .map(|(_, b)| b)
            .find(|b| b.address.is_ipv4() == destination.ip().is_ipv4() && (!shared || b.shared_flow.is_some()))
            .cloned();
        found
    }

    /// SU10: :458-462 `sourceMACAddress`.
    pub fn source_mac_address(&self) -> Vec<u8> {
        self.read().source_mac.clone()
    }

    /// SU10: :464-480 `setConnected`.
    pub fn set_connected(&self, connected: bool, destination: SocketAddr) {
        let mut s = self.write();
        s.connected = connected;
        if connected {
            s.connected_destination = Some(destination);
            s.connected_binding = s.bindings.get(&destination).cloned();
        } else {
            s.connected_destination = None;
            s.connected_binding = None;
        }
    }

    /// SU10: :482-487 `isConnected`.
    pub fn is_connected(&self) -> bool {
        self.read().connected
    }
}

impl<F> SharedStateInner<F> {
    /// SU5: :353-361 `deleteUnusedOriginalLocked`.
    fn delete_unused_original(&mut self, address: IpAddr) -> bool {
        if self.bindings.iter().any(|(_, b)| b.address == address) {
            return false;
        }
        self.originals.remove(&address);
        true
    }
}

type StateRef<F> = Arc<SharedUdpClientState<F>>;

/// `redirectReferences` / `redirectSessions` under `redirectAccess`.
struct Redirects<F> {
    references: HashMap<RedirectReference, u32>,
    sessions: HashMap<RedirectReference, (UdpSessionKey, StateRef<F>)>,
}

impl<F> Default for Redirects<F> {
    fn default() -> Self {
        Redirects { references: HashMap::new(), sessions: HashMap::new() }
    }
}

impl<F> Redirects<F> {
    /// SU5: :411-416 `retainRedirectLocked`.
    fn retain(&mut self, reference: RedirectReference) {
        *self.references.entry(reference).or_insert(0) += 1;
    }

    /// SU5: :418-429 `releaseRedirectLocked`: whether this was the last reference.
    fn release(&mut self, reference: &RedirectReference) -> bool {
        match self.references.get(reference).copied() {
            Some(n) if n > 1 => {
                self.references.insert(*reference, n - 1);
                false
            }
            Some(1) => {
                self.references.remove(reference);
                true
            }
            _ => false,
        }
    }

    fn indexes(&self, reference: &RedirectReference, key: &UdpSessionKey, state: &StateRef<F>) -> bool {
        self.sessions.get(reference).is_some_and(|(k, s)| k == key && Arc::ptr_eq(s, state))
    }
}

/// `sharedUDPClientTable`
pub struct SharedUdpClientTable<F> {
    sessions: UdpSessionRegistry<SharedUdpClientState<F>>,
    redirects: Mutex<Redirects<F>>,
}

impl<F> Default for SharedUdpClientTable<F> {
    fn default() -> Self {
        SharedUdpClientTable { sessions: UdpSessionRegistry::new(), redirects: Mutex::new(Redirects::default()) }
    }
}

/// What [`SharedUdpClientTable::cached_packet_state`] found for a token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedPacketState<F> {
    pub key: UdpSessionKey,
    pub original: SharedOriginalDestination<F>,
    pub binding_ready: bool,
}

fn addresses<F>(releases: Vec<RedirectRelease<F>>) -> Vec<IpAddr> {
    releases.into_iter().filter_map(|r| r.reference.map(|r| r.address)).collect()
}

impl<F: Clone + Send + Sync> SharedUdpClientTable<F> {
    fn redirects(&self) -> MutexGuard<'_, Redirects<F>> {
        self.redirects.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// SU1: :65-68 `count`.
    pub fn count(&self) -> usize {
        self.sessions.count()
    }

    /// SU1: :70-72 `load`.
    pub fn load(&self, key: &UdpSessionKey) -> Option<StateRef<F>> {
        self.sessions.load(key)
    }

    /// SU1: :74-76 `current`.
    pub fn current(&self, key: &UdpSessionKey, expected: &StateRef<F>) -> bool {
        self.sessions.current(key, expected)
    }

    /// SU1: :78-84 `loadOrCreate`.
    pub fn load_or_create(&self, key: &UdpSessionKey) -> StateRef<F> {
        self.sessions.load_or_create(key, || Arc::new(SharedUdpClientState::default()))
    }

    /// SU2: :86-126 `claimNATState`.
    pub fn claim_nat_state(&self, key: &UdpSessionKey) -> StateRef<F> {
        let mut on_replace = |old: &StateRef<F>, new: &StateRef<F>| {
            let mut r = self.redirects();
            for (k, s) in r.sessions.values_mut() {
                if k == key && Arc::ptr_eq(s, old) {
                    *s = new.clone();
                }
            }
        };
        self.sessions.claim(
            key,
            || {
                let s = SharedUdpClientState::default();
                s.write().nat_owned = true;
                Arc::new(s)
            },
            |state| {
                let mut s = state.write();
                if !s.nat_owned {
                    s.nat_owned = true;
                    return None;
                }
                let next = SharedStateInner {
                    nat_owned: true,
                    connected: s.connected,
                    connected_destination: s.connected_destination,
                    source_mac: s.source_mac.clone(),
                    bindings: std::mem::take(&mut s.bindings),
                    originals: std::mem::take(&mut s.originals),
                    reply_alias_count: s.reply_alias_count,
                    connected_binding: s.connected_binding.take(),
                };
                s.reply_alias_count = 0;
                Some(Arc::new(SharedUdpClientState { access: RwLock::new(next) }))
            },
            Some(&mut on_replace),
        )
    }

    /// SU3: :128-131 `cachedOriginal`.
    pub fn cached_original(&self, client: SocketAddr, redirect: IpAddr) -> Option<SharedOriginalDestination<F>> {
        self.cached_packet_state(client, redirect).map(|c| c.original)
    }

    /// SU3: :133-160 `cachedPacketState`.
    pub fn cached_packet_state(&self, client: SocketAddr, redirect: IpAddr) -> Option<CachedPacketState<F>> {
        let reference = RedirectReference { client, address: redirect };
        let (key, expected) = self.redirects().sessions.get(&reference).cloned()?;
        let state = self.load(&key)?;
        if !Arc::ptr_eq(&state, &expected) {
            return None;
        }
        let s = state.read();
        let original = s.originals.get(&redirect)?.clone();
        let binding_ready = original
            .original
            .destination
            .and_then(|d| s.bindings.get(&d))
            .is_some_and(|b| b.address == redirect && b.connected == original.original.connected_udp);
        Some(CachedPacketState { key, original, binding_ready })
    }

    /// SU6: :162-184 `setBinding`.
    pub fn set_binding(
        &self,
        key: &UdpSessionKey,
        destination: SocketAddr,
        redirect: IpAddr,
        connected: bool,
    ) -> Vec<IpAddr> {
        let original = SharedOriginalDestination {
            original: SharedOriginal {
                destination: Some(destination),
                connected_udp: connected,
                source_mac: Vec::new(),
            },
            shared_flow: None,
            reply_alias: false,
        };
        addresses(self.set_binding_state(key, redirect, original).0)
    }

    /// SU6: :186-201 `setSharedBinding`.
    pub fn set_shared_binding(
        &self,
        key: &UdpSessionKey,
        original: SharedOriginal,
        redirect: IpAddr,
        flow: Option<F>,
    ) -> (Vec<RedirectRelease<F>>, bool) {
        self.set_binding_state(
            key,
            redirect,
            SharedOriginalDestination { original, shared_flow: flow, reply_alias: false },
        )
    }

    /// SU6: :203-224 `setReplyBinding`.
    pub fn set_reply_binding(
        &self,
        key: &UdpSessionKey,
        expected: &StateRef<F>,
        destination: SocketAddr,
        redirect: IpAddr,
    ) -> (Vec<IpAddr>, bool) {
        let original = SharedOriginalDestination {
            original: SharedOriginal { destination: Some(destination), ..Default::default() },
            shared_flow: None,
            reply_alias: true,
        };
        let (released, installed) = self.set_existing_binding_state(key, expected, redirect, original);
        (addresses(released), installed)
    }

    /// SU6: :226-240 `setSharedReplyBinding`.
    pub fn set_shared_reply_binding(
        &self,
        key: &UdpSessionKey,
        expected: &StateRef<F>,
        original: SharedOriginal,
        redirect: IpAddr,
        flow: Option<F>,
    ) -> (Vec<RedirectRelease<F>>, bool) {
        self.set_existing_binding_state(
            key,
            expected,
            redirect,
            SharedOriginalDestination { original, shared_flow: flow, reply_alias: true },
        )
    }

    /// SU6: :242-259 `setExistingBindingState`.
    fn set_existing_binding_state(
        &self,
        key: &UdpSessionKey,
        expected: &StateRef<F>,
        redirect: IpAddr,
        original: SharedOriginalDestination<F>,
    ) -> (Vec<RedirectRelease<F>>, bool) {
        let mut result = (Vec::new(), false);
        let current = self.sessions.with_current(key, expected, || {
            result = self.set_client_binding(key, expected, redirect, original);
            true
        });
        if !current {
            return (Vec::new(), false);
        }
        result
    }

    /// SU6: :261-273 `setBindingState`.
    fn set_binding_state(
        &self,
        key: &UdpSessionKey,
        redirect: IpAddr,
        original: SharedOriginalDestination<F>,
    ) -> (Vec<RedirectRelease<F>>, bool) {
        let mut result = (Vec::new(), false);
        self.sessions.apply(
            key,
            || Arc::new(SharedUdpClientState::default()),
            |state| result = self.set_client_binding(key, state, redirect, original),
        );
        result
    }

    /// SU4/SU5: :275-351 `setClientBinding`.
    fn set_client_binding(
        &self,
        key: &UdpSessionKey,
        state: &StateRef<F>,
        redirect: IpAddr,
        original: SharedOriginalDestination<F>,
    ) -> (Vec<RedirectRelease<F>>, bool) {
        let Some(destination) = original.original.destination else {
            // Go's zero AddrPort key: never a destination a datagram or a reply has (推断)
            return (Vec::new(), false);
        };
        let connected = original.original.connected_udp;
        let reference = RedirectReference { client: key.source, address: redirect };
        let mut s = state.write();
        let current = s.bindings.get(&destination).cloned();
        if let Some(c) = &current {
            if c.address == redirect && c.connected == connected && c.reply_alias == original.reply_alias {
                return (Vec::new(), false);
            }
        }
        let was_alias = current.as_ref().is_some_and(|c| c.reply_alias);
        if original.reply_alias && !was_alias && s.reply_alias_count >= SHARED_UDP_REPLY_ALIAS_LIMIT {
            return (Vec::new(), false);
        }
        if !original.original.source_mac.is_empty() {
            s.source_mac = original.original.source_mac.clone();
        }
        let binding = SharedRedirectBinding {
            address: redirect,
            packet_info: source_packet_info(redirect),
            connected,
            reference,
            shared_flow: original.shared_flow.clone(),
            reply_alias: original.reply_alias,
        };
        let reply_alias = original.reply_alias;
        s.originals.set(redirect, original);
        s.bindings.set(destination, binding.clone());
        if reply_alias && !was_alias {
            s.reply_alias_count += 1;
        } else if !reply_alias && was_alias {
            s.reply_alias_count -= 1;
        }
        if s.connected && s.connected_destination == Some(destination) {
            s.connected_binding = Some(binding);
        }
        let old_address_unused = match &current {
            Some(c) if c.address != redirect => s.delete_unused_original(c.address),
            _ => false,
        };

        let mut r = self.redirects();
        r.sessions.insert(reference, (*key, state.clone()));
        if let (true, Some(c)) = (old_address_unused, &current) {
            let old = RedirectReference { client: key.source, address: c.address };
            if r.indexes(&old, key, state) {
                r.sessions.remove(&old);
            }
        }
        if !connected {
            r.retain(reference);
        }
        if let Some(c) = current {
            if !c.connected && r.release(&c.reference) {
                return (vec![RedirectRelease { reference: Some(c.reference), shared_flow: c.shared_flow }], true);
            }
        }
        (Vec::new(), true)
    }

    /// SU7: :363-370 `delete`.
    pub fn delete(&self, key: &UdpSessionKey, expected: &StateRef<F>) -> Vec<IpAddr> {
        addresses(self.delete_client(key, expected))
    }

    /// SU7: :372-374 `deleteShared`.
    pub fn delete_shared(&self, key: &UdpSessionKey, expected: &StateRef<F>) -> Vec<RedirectRelease<F>> {
        self.delete_client(key, expected)
    }

    /// SU7: :376-382 `deleteClient`.
    fn delete_client(&self, key: &UdpSessionKey, expected: &StateRef<F>) -> Vec<RedirectRelease<F>> {
        let mut released = Vec::new();
        self.sessions.remove(key, expected, || released = self.retire_client(key, expected));
        released
    }

    /// SU7: :384-409 `retireClient`.
    fn retire_client(&self, key: &UdpSessionKey, expected: &StateRef<F>) -> Vec<RedirectRelease<F>> {
        let mut s = expected.write();
        let mut r = self.redirects();
        for (address, _) in s.originals.iter() {
            let reference = RedirectReference { client: key.source, address: *address };
            if r.indexes(&reference, key, expected) {
                r.sessions.remove(&reference);
            }
        }
        let mut released = Vec::new();
        for (_, b) in s.bindings.iter() {
            if !b.connected && r.release(&b.reference) {
                released.push(RedirectRelease { reference: Some(b.reference), shared_flow: b.shared_flow.clone() });
            }
        }
        s.bindings.clear();
        s.originals.clear();
        s.reply_alias_count = 0;
        s.connected_binding = None;
        released
    }

    /// The token reference count (`redirectReferences[reference]`), for tests and diagnostics.
    pub fn redirect_references(&self, reference: &RedirectReference) -> u32 {
        self.redirects().references.get(reference).copied().unwrap_or(0)
    }

    /// Whether the token index names this generation (`redirectSessions[reference]`).
    pub fn indexes(&self, reference: &RedirectReference, key: &UdpSessionKey, state: &StateRef<F>) -> bool {
        self.redirects().indexes(reference, key, state)
    }
}

#[cfg(test)]
#[path = "shared_udp_state_tests.rs"]
mod tests;

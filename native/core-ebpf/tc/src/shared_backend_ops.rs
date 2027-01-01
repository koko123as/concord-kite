//! The loaded shared packet-rewrite backend as the shared data plane drives it (B6, backend ops):
//! the two flow maps over their descriptors, `PurgeInterfaceFlows` past the backend's checks, and
//! [`SharedRewriteBackendOps`] over [`SharedRewriteBackend`].
//!
//! sing-ebpf @57b271b `internal/core/shared_network_flow.go::PurgeInterfaceFlows (421-470)`,
//! `map.go::{lookupMap, updateMapWithFlags, deleteMap, errBackendClosed (417)}`,
//! `shared_network_backend.go::{Enable (371-387), Disable (407-423), IngressProgramFD (425-435),
//! EgressProgramFD (449-459), MapCapacity (473-478), Close (505-551), RequiresRebuild (556-563),
//! IsClosed (565-572), ICMPEchoReplyEnabled (578-585), ICMPEchoSharedReplyProgramFD (587-595)}`,
//! `shared_network_policy_runtime.go::UpdateHostAddresses (180-234)`.
//!
//! Behaviour list (one test each, in `shared_backend_ops_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | BO1 | the flow maps by fd: `shared_flow_by_token` (listener key → original value) and `shared_flow_by_original` (original key → token value) in their ABI layouts; lookup / delete are `lookupMap` / `deleteMap`, the inserts `updateMapWithFlags(.., BPF_NOEXIST)`; errors are the bare errno | map.go:67-115; shared_network_flow.go:97-158 |
//! | BO2 | the scan of `shared_flow_by_original` (batch, next key, lookup) converts the ABI key (with its `reserved`) to the scan's key | map.go `mapScanScratch.scan`; shared_network_flow.go:441-449 |
//! | BO3 | purge: interface 0 or budget 0 is EINVAL before the closed check; a closed backend is EBADF (`errBackendClosed`); otherwise the flows of the interface are deleted by generation with the control's listener port | shared_network_flow.go:421-470; map.go:417 |
//! | BO4 | the ops: host addresses, enable, disable, close, closed, rebuild and the program descriptors are the backend's own; the purge limit is `MapCapacity().Proxy` | shared_network_backend.go:371-572; shared_network_policy_runtime.go:180-234 |
//! | BO5 | ICMP echo reply: enabled while the backend holds the responder (SI2 of shared_backend_prod), the plane's ICMP program the responder's shared reply program for Ethernet framing, -1 without it; through [`SharedBackendRef`] under the backend's lock (SI7) | shared_network_backend.go:578-595; icmp_echo_reply_backend.go:187-196; sing-box e04d310 runtime/shared_rewrite_dataplane.go:717 |
//! | BO6 | LookupFlow: the listener key's error first, then a closed backend is EBADF; otherwise the flow's original destination, source MAC and retained handle (F1/F2) | shared_network_flow.go:17-57 |
//! | BO7 | ReleaseFlow: a closed backend does nothing; the last reference defers the release by its grace and wakes the janitor when the queue was idle (`flowWake`, one pending signal) | shared_network_flow_release.go:134-150, 177-188, 232-247 |
//! | BO8 | Close forgets every flow record, the release queue and both scans | shared_network_backend.go:536-549 |
//! | BO10 | ReserveUDPReplyFlow: the base / source checks (F9) first, then a closed backend is EBADF; otherwise the reply flow of F10–F13 over the backend's control, its `replyTokenSequence` and CLOCK_MONOTONIC; the listeners reach it through [`SharedFlowBackend`] (a nil backend is EBADF) | shared_network_flow.go:59-96; sing-ebpf api.go:588-590 |
//! | BO9 | one backend for the plane and the listeners: [`SharedBackendRef`] is the plane's backend (every op the backend's own, under its lock) and its [`SharedFlowBackend`] the one the listeners look flows up in and release them to | shared_network_backend.go:47-85 (one `*SharedPacketRewriteBackend`); sing-box shared_rewrite.go:228-234 |
//! | SI9 | the listeners' handle ([`SharedFlowBackend`]) answers the responder's enabled flag and counters under the backend's lock, for the diagnostics' `fakeip_icmp` source; a nil backend is not enabled and its counts `errBackendClosed` | shared_network_backend.go:578-585, 607-630; sing-box e04d310 protocol/ebpf/diagnostics_snapshot.go:412-413, 595-610 |
//!
//! Decision (推断): the purge's counts and completeness are dropped at the trait, as
//! shared_rewrite_dataplane.go:496-503 reads only the error.

use core_ebpf_abi::shared_network::{SharedListenerKey, SharedOriginalKey, SharedOriginalValue, SharedTokenValue};
use core_ebpf_maps::{BatchCursor, Errno, MapFd, Plain, ScanSource};

use crate::assignment_store::BPF_NOEXIST;
use crate::error::KernelError;
use crate::shared_backend_prod::{SharedLoadedRuntime, SharedRewriteBackend};
use crate::shared_dataplane::SharedRewriteBackendOps;
use crate::shared_flow::SharedFlowMaps;
use crate::shared_network::OriginalKey;
use crate::TcError;

/// `struct sb_shared_listener_key`: 40 bytes with an explicit `reserved`, no padding.
#[repr(transparent)]
#[derive(Clone, Copy, Default)]
pub struct ListenerKeyRaw(pub SharedListenerKey);
// SAFETY: #[repr(C)] of u8/u16 and byte arrays, size asserted 40 in core-ebpf-abi: no implicit
// padding, every bit pattern valid.
unsafe impl Plain for ListenerKeyRaw {}

/// `struct sb_shared_original_value`: 40 bytes, explicit `reserved2`, offsets asserted.
#[repr(transparent)]
#[derive(Clone, Copy, Default)]
pub struct OriginalValueRaw(pub SharedOriginalValue);
// SAFETY: as above (size 40, generation at 24 asserted in core-ebpf-abi).
unsafe impl Plain for OriginalValueRaw {}

/// `struct sb_shared_original_key`: 44 bytes with an explicit `reserved`.
#[repr(transparent)]
#[derive(Clone, Copy, Default)]
pub struct OriginalKeyRaw(pub SharedOriginalKey);
// SAFETY: as above (size 44 asserted in core-ebpf-abi).
unsafe impl Plain for OriginalKeyRaw {}

/// `struct sb_shared_token_value`: 40 bytes of a byte array and u64s.
#[repr(transparent)]
#[derive(Clone, Copy, Default)]
pub struct TokenValueRaw(pub SharedTokenValue);
// SAFETY: as above (size 40 asserted in core-ebpf-abi).
unsafe impl Plain for TokenValueRaw {}

fn kerr(e: Errno) -> KernelError {
    KernelError::errno(e.0)
}

/// BO1: the two flow maps of a loaded runtime.
pub struct FdSharedFlowMaps {
    pub token: MapFd,
    pub original: MapFd,
}

impl SharedFlowMaps for FdSharedFlowMaps {
    fn lookup_token(&self, key: &SharedListenerKey) -> Result<SharedOriginalValue, KernelError> {
        let mut v = OriginalValueRaw::default();
        self.token.lookup(&ListenerKeyRaw(*key), &mut v).map_err(kerr)?;
        Ok(v.0)
    }
    fn insert_token(&mut self, key: &SharedListenerKey, value: &SharedOriginalValue) -> Result<(), KernelError> {
        self.token.update(&ListenerKeyRaw(*key), &OriginalValueRaw(*value), BPF_NOEXIST).map_err(kerr)
    }
    fn delete_token(&mut self, key: &SharedListenerKey) -> Result<(), KernelError> {
        self.token.delete(&ListenerKeyRaw(*key)).map_err(kerr)
    }
    fn lookup_original(&self, key: &OriginalKey) -> Result<SharedTokenValue, KernelError> {
        let mut v = TokenValueRaw::default();
        self.original.lookup(&OriginalKeyRaw(key.abi()), &mut v).map_err(kerr)?;
        Ok(v.0)
    }
    fn insert_original(&mut self, key: &OriginalKey, value: &SharedTokenValue) -> Result<(), KernelError> {
        self.original.update(&OriginalKeyRaw(key.abi()), &TokenValueRaw(*value), BPF_NOEXIST).map_err(kerr)
    }
    fn delete_original(&mut self, key: &OriginalKey) -> Result<(), KernelError> {
        self.original.delete(&OriginalKeyRaw(key.abi())).map_err(kerr)
    }
}

/// BO2: `shared_flow_by_original` as the purge / sweep scan's source.
impl ScanSource<OriginalKey, SharedTokenValue> for FdSharedFlowMaps {
    fn batch_lookup(
        &self,
        cursor: &mut BatchCursor,
        keys: &mut [OriginalKey],
        values: &mut [SharedTokenValue],
    ) -> (u32, Result<(), Errno>) {
        let n = keys.len().min(values.len());
        let mut raw_keys = vec![OriginalKeyRaw::default(); n];
        let mut raw_values = vec![TokenValueRaw::default(); n];
        let (count, result) = core_ebpf_maps::sys::batch_lookup(&self.original, cursor, &mut raw_keys, &mut raw_values);
        for i in 0..(count as usize).min(n) {
            keys[i] = OriginalKey::from_abi(&raw_keys[i].0);
            values[i] = raw_values[i].0;
        }
        (count, result)
    }
    fn next_key(&self, current: Option<&OriginalKey>, next: &mut OriginalKey) -> Result<(), Errno> {
        let current = current.map(|k| OriginalKeyRaw(k.abi()));
        let mut raw = OriginalKeyRaw(next.abi());
        self.original.next_key(current.as_ref(), &mut raw)?;
        *next = OriginalKey::from_abi(&raw.0);
        Ok(())
    }
    fn lookup(&self, key: &OriginalKey, value: &mut SharedTokenValue) -> Result<(), Errno> {
        let mut raw = TokenValueRaw::default();
        self.original.lookup(&OriginalKeyRaw(key.abi()), &mut raw)?;
        *value = raw.0;
        Ok(())
    }
}

/// The flow maps of a loaded runtime (`runtime.maps["shared_flow_by_*"]`).
pub trait SharedFlowRuntime {
    type Maps: SharedFlowMaps + ScanSource<OriginalKey, SharedTokenValue>;
    fn flow_maps(&mut self) -> &mut Self::Maps;
    /// JB4: `sharedStat(index)` (shared_network_flow.go:544-566): the per-CPU `shared_stats`
    /// element summed; a runtime without the map is closed (EBADF).
    fn shared_stat(&mut self, index: u32) -> Result<u64, TcError> {
        let _ = index;
        Err(TcError::closed().with_errno(Some(libc::EBADF)))
    }
}

/// A kernel error as the data plane's error, the errno kept (`errors.Is`).
pub fn flow_error(e: KernelError) -> TcError {
    TcError::kernel(e.message).with_errno(e.errno)
}

/// The result of [`purge_interface_flows`]: removed, scan complete.
pub type PurgeResult = Result<(u32, bool), (u32, bool, TcError)>;

/// BO3: shared_network_flow.go:421-470 `PurgeInterfaceFlows`.
pub fn purge_interface_flows<R>(backend: &mut SharedRewriteBackend<R>, interface_index: u32, budget: u32) -> PurgeResult
where
    R: SharedLoadedRuntime + SharedFlowRuntime,
{
    if interface_index == 0 || budget == 0 {
        return Err((0, false, flow_error(KernelError::errno(libc::EINVAL))));
    }
    let port = backend.state.control().listener_port;
    let capacity = backend.map_capacity.proxy;
    let mut sweeps = std::mem::take(&mut backend.sweeps);
    let result = match backend.runtime() {
        None => Err((0, false, TcError::closed().with_errno(Some(libc::EBADF)))),
        Some(runtime) => {
            match sweeps.purge_interface_flows(runtime.flow_maps(), port, capacity, interface_index, budget) {
                (removed, complete, None) => Ok((removed, complete)),
                (removed, complete, Some(e)) => Err((removed, complete, flow_error(e))),
            }
        }
    };
    backend.sweeps = sweeps;
    result
}

/// BO4/BO5: the backend as the shared data plane uses it.
impl<R> SharedRewriteBackendOps for SharedRewriteBackend<R>
where
    R: SharedLoadedRuntime + SharedFlowRuntime,
{
    fn update_host_addresses(&mut self, host: &[std::net::IpAddr]) -> Result<(), TcError> {
        SharedRewriteBackend::update_host_addresses(self, host)
    }
    fn enable(&mut self) -> Result<(), TcError> {
        SharedRewriteBackend::enable(self)
    }
    fn disable(&mut self) -> Result<(), TcError> {
        SharedRewriteBackend::disable(self)
    }
    fn close(&mut self) -> Result<(), TcError> {
        SharedRewriteBackend::close(self)
    }
    fn is_closed(&self) -> bool {
        SharedRewriteBackend::is_closed(self)
    }
    fn requires_rebuild(&self) -> bool {
        SharedRewriteBackend::requires_rebuild(self)
    }
    /// BO5: shared_network_backend.go:578-585 `icmpEchoReply != nil`.
    fn icmp_echo_reply_enabled(&self) -> bool {
        SharedRewriteBackend::icmp_echo_reply_enabled(self)
    }
    fn purge_interface_flows(&mut self, ifindex: u32, limit: u32) -> Result<(), TcError> {
        purge_interface_flows(self, ifindex, limit).map(drop).map_err(|(_, _, e)| e)
    }
    fn proxy_capacity(&self) -> u32 {
        self.map_capacity.proxy
    }
    fn ingress_program_fd(&self) -> i32 {
        SharedRewriteBackend::ingress_program_fd(self)
    }
    fn egress_program_fd(&self) -> i32 {
        SharedRewriteBackend::egress_program_fd(self)
    }
    /// BO5: `ICMPEchoSharedReplyProgramFD(TCLinkFramingEthernet)` (shared_rewrite_dataplane.go:717;
    /// shared_network_backend.go:587-595).
    fn icmp_program_fd(&self) -> i32 {
        self.icmp_echo_shared_reply_program_fd(crate::icmp_echo_reply::LinkFraming::Ethernet)
    }
}

/// BO7: `flowWake`, a one-slot signal: [`FlowWake::signal`] never blocks and a second signal before
/// the janitor takes the first is the same one.
#[derive(Debug, Default)]
pub struct FlowWake {
    signaled: std::sync::Mutex<bool>,
    cond: std::sync::Condvar,
}

impl FlowWake {
    /// shared_network_flow_release.go:232-237 `signalFlowWake`.
    pub fn signal(&self) {
        *self.signaled.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.cond.notify_all();
    }

    /// The janitor's `case <-backend.FlowWake()`: waits up to `timeout` and takes the signal;
    /// whether there was one.
    pub fn wait(&self, timeout: std::time::Duration) -> bool {
        let guard = self.signaled.lock().unwrap_or_else(|e| e.into_inner());
        let (mut guard, _) = self.cond.wait_timeout_while(guard, timeout, |s| !*s).unwrap_or_else(|e| e.into_inner());
        std::mem::replace(&mut *guard, false)
    }
}

/// The backend's flow book, waking `wake`.
pub fn new_flow_book(proxy_capacity: u32, wake: &std::sync::Arc<FlowWake>) -> crate::shared_flow_release::FlowBook {
    let wake = wake.clone();
    crate::shared_flow_release::FlowBook::new(proxy_capacity, Box::new(move || wake.signal()))
}

impl<R: SharedLoadedRuntime + SharedFlowRuntime> SharedRewriteBackend<R> {
    /// BO6: shared_network_flow.go:17-57 `LookupFlow`.
    pub fn lookup_flow(
        &mut self,
        protocol: u8,
        client: std::net::SocketAddr,
        token_destination: std::net::SocketAddr,
    ) -> Result<(std::net::SocketAddr, Vec<u8>, crate::shared_network::FlowHandle), TcError> {
        match self.runtime.as_mut() {
            None => Err(match crate::shared_network::make_listener_key(protocol, client, token_destination) {
                Err(e) => TcError::kernel(e),
                Ok(_) => TcError::closed().with_errno(Some(libc::EBADF)),
            }),
            Some(runtime) => crate::shared_flow::lookup_flow(
                runtime.flow_maps(),
                &mut self.book,
                protocol,
                client,
                token_destination,
            )
            .map_err(flow_error),
        }
    }

    /// BO10: shared_network_flow.go:59-96 `ReserveUDPReplyFlow`.
    pub fn reserve_udp_reply_flow(
        &mut self,
        base: Option<&crate::shared_network::FlowHandle>,
        destination: std::net::SocketAddr,
        source_mac: &[u8],
    ) -> Result<(std::net::IpAddr, crate::shared_network::FlowHandle), TcError> {
        crate::shared_flow::udp_reply_original_key(base, destination).map_err(flow_error)?;
        let control = *self.state.control();
        let Some(runtime) = self.runtime.as_mut() else {
            return Err(TcError::closed().with_errno(Some(libc::EBADF)));
        };
        let now_ns = crate::assignment_store::monotonic_now_ns();
        crate::shared_flow::reserve_udp_reply_flow(
            runtime.flow_maps(),
            &mut self.book,
            &control,
            &mut self.reply_token_sequence,
            now_ns,
            base,
            destination,
            source_mac,
        )
        .map_err(flow_error)
    }

    /// BO7: shared_network_flow_release.go:134-150 `ReleaseFlow`.
    pub fn release_flow(&mut self, flow: &crate::shared_network::FlowHandle) {
        if self.is_closed() {
            return;
        }
        let now = crate::shared_flow_release::monotonic_ns(std::time::Instant::now());
        self.book.release(flow, now);
    }
}

/// BO9: what the shared listeners call on the backend (`LookupFlow`, `ReleaseFlow`).
pub trait SharedFlowBackend: Send + Sync {
    fn lookup_flow(
        &self,
        protocol: u8,
        client: std::net::SocketAddr,
        token_destination: std::net::SocketAddr,
    ) -> Result<(std::net::SocketAddr, Vec<u8>, crate::shared_network::FlowHandle), TcError>;
    fn release_flow(&self, flow: &crate::shared_network::FlowHandle);
    /// BO10: `ReserveUDPReplyFlow(base, destination, sourceMAC)`; a nil backend is EBADF.
    fn reserve_udp_reply_flow(
        &self,
        _base: Option<&crate::shared_network::FlowHandle>,
        _destination: std::net::SocketAddr,
        _source_mac: &[u8],
    ) -> Result<(std::net::IpAddr, crate::shared_network::FlowHandle), TcError> {
        Err(TcError::closed().with_errno(Some(libc::EBADF)))
    }
    /// JB3: `FlowWake` (shared_network_flow_release.go:241-246); `None` for a nil backend.
    fn flow_wake(&self) -> Option<std::sync::Arc<FlowWake>> {
        None
    }
    /// JB3: `NextFlowReleaseDelay(time.Now())` (shared_network_flow_release.go:249-269).
    fn next_flow_release_delay(&self) -> Option<std::time::Duration> {
        None
    }
    /// JB1: `FlushReleasedFlows(time.Now(), budget)`.
    fn flush_released_flows(&self, _budget: u32) -> (u32, Option<TcError>) {
        (0, Some(TcError::closed().with_errno(Some(libc::EBADF))))
    }
    /// JB2: `SweepOrphanedFlows(maxIdle, fallbackBudget)`.
    fn sweep_orphaned_flows(
        &self,
        _max_idle: std::time::Duration,
        _budget: u32,
    ) -> (crate::shared_flow_sweep::SweepResult, Option<TcError>) {
        let closed = crate::shared_flow_sweep::SweepResult {
            failure: crate::shared_network::sweep_failure::CLOSED,
            ..Default::default()
        };
        (closed, Some(TcError::closed().with_errno(Some(libc::EBADF))))
    }
    /// JB3: `KnownFlowUsage()`; a nil backend's is empty.
    fn known_flow_usage(&self) -> core_ebpf_config::maintenance::MapUsage {
        Default::default()
    }
    /// JB4: `TokenReservationFailures()`.
    fn token_reservation_failures(&self) -> Result<u64, TcError> {
        Err(TcError::closed().with_errno(Some(libc::EBADF)))
    }
    /// JB5: `sharedStat(index)` (shared_network_flow.go:544-566) for the diagnostics counters
    /// `RewriteFailures` / `IngressFragmentPasses` / `EgressFragmentPasses` (:529-542; index
    /// `crate::shared_flow_sweep::STAT_*`); a nil backend is EBADF.
    fn shared_stat(&self, _index: u32) -> Result<u64, TcError> {
        Err(TcError::closed().with_errno(Some(libc::EBADF)))
    }
    /// PB1: `UpdateDestinationDecisions(policy)` (shared_network_policy_runtime.go:160-168).
    fn update_destination_decisions(
        &self,
        _policy: &[core_ebpf_config::policy::CidrDecision],
        _lpm: crate::LpmCheck<'_>,
    ) -> Result<bool, TcError> {
        Err(TcError::closed().with_errno(Some(libc::EBADF)))
    }
    /// PB1: `RequiresRebuild()` (shared_network_backend.go:556-563).
    fn requires_rebuild(&self) -> bool {
        false
    }
    /// PB2: `IsClosed()` (shared_network_backend.go:565-572).
    fn is_closed(&self) -> bool {
        false
    }
    /// SI9: `ICMPEchoReplyEnabled()` (shared_network_backend.go:578-585) for the diagnostics'
    /// `fakeip_icmp` source (sing-box diagnostics_snapshot.go:412-413); a nil backend's is false.
    fn icmp_echo_reply_enabled(&self) -> bool {
        false
    }
    /// SI9: `ICMPEchoReplyCount()` (shared_network_backend.go:619-621); without a responder
    /// `errBackendClosed` (icmp_echo_reply_backend.go:225-228).
    fn icmp_echo_reply_count(&self) -> Result<u64, TcError> {
        Err(TcError::closed())
    }
    /// SI9: `ICMPEchoPassThroughCount()` (shared_network_backend.go:623-625).
    fn icmp_echo_pass_through_count(&self) -> Result<u64, TcError> {
        Err(TcError::closed())
    }
    /// SI9: `ICMPEchoRewriteFailureCount()` (shared_network_backend.go:627-629).
    fn icmp_echo_rewrite_failure_count(&self) -> Result<u64, TcError> {
        Err(TcError::closed())
    }
}

impl<R> SharedFlowBackend for std::sync::Mutex<SharedRewriteBackend<R>>
where
    R: SharedLoadedRuntime + SharedFlowRuntime + Send,
{
    fn lookup_flow(
        &self,
        protocol: u8,
        client: std::net::SocketAddr,
        token_destination: std::net::SocketAddr,
    ) -> Result<(std::net::SocketAddr, Vec<u8>, crate::shared_network::FlowHandle), TcError> {
        self.lock().unwrap_or_else(|e| e.into_inner()).lookup_flow(protocol, client, token_destination)
    }
    fn release_flow(&self, flow: &crate::shared_network::FlowHandle) {
        self.lock().unwrap_or_else(|e| e.into_inner()).release_flow(flow)
    }
    fn reserve_udp_reply_flow(
        &self,
        base: Option<&crate::shared_network::FlowHandle>,
        destination: std::net::SocketAddr,
        source_mac: &[u8],
    ) -> Result<(std::net::IpAddr, crate::shared_network::FlowHandle), TcError> {
        self.lock().unwrap_or_else(|e| e.into_inner()).reserve_udp_reply_flow(base, destination, source_mac)
    }
    fn flow_wake(&self) -> Option<std::sync::Arc<FlowWake>> {
        Some(self.lock().unwrap_or_else(|e| e.into_inner()).wake.clone())
    }
    fn next_flow_release_delay(&self) -> Option<std::time::Duration> {
        let now = crate::shared_flow_release::monotonic_ns(std::time::Instant::now());
        self.lock().unwrap_or_else(|e| e.into_inner()).book.next_release_delay(now)
    }
    fn flush_released_flows(&self, budget: u32) -> (u32, Option<TcError>) {
        let now = crate::shared_flow_release::monotonic_ns(std::time::Instant::now());
        let mut backend = self.lock().unwrap_or_else(|e| e.into_inner());
        crate::shared_flow_janitor::flush_released_flows(&mut *backend, now, budget)
    }
    fn sweep_orphaned_flows(
        &self,
        max_idle: std::time::Duration,
        budget: u32,
    ) -> (crate::shared_flow_sweep::SweepResult, Option<TcError>) {
        let now = crate::assignment_store::monotonic_now_ns();
        let mut backend = self.lock().unwrap_or_else(|e| e.into_inner());
        crate::shared_flow_janitor::sweep_orphaned_flows(&mut *backend, now, max_idle, budget)
    }
    fn known_flow_usage(&self) -> core_ebpf_config::maintenance::MapUsage {
        let backend = self.lock().unwrap_or_else(|e| e.into_inner());
        crate::shared_flow_janitor::known_flow_usage(&*backend)
    }
    fn token_reservation_failures(&self) -> Result<u64, TcError> {
        let mut backend = self.lock().unwrap_or_else(|e| e.into_inner());
        crate::shared_flow_janitor::token_reservation_failures(&mut *backend)
    }
    fn shared_stat(&self, index: u32) -> Result<u64, TcError> {
        let mut backend = self.lock().unwrap_or_else(|e| e.into_inner());
        crate::shared_flow_janitor::shared_stat(&mut *backend, index)
    }
    fn update_destination_decisions(
        &self,
        policy: &[core_ebpf_config::policy::CidrDecision],
        lpm: crate::LpmCheck<'_>,
    ) -> Result<bool, TcError> {
        self.lock().unwrap_or_else(|e| e.into_inner()).update_destination_decisions(policy, lpm)
    }
    fn requires_rebuild(&self) -> bool {
        self.lock().unwrap_or_else(|e| e.into_inner()).requires_rebuild()
    }
    fn is_closed(&self) -> bool {
        self.lock().unwrap_or_else(|e| e.into_inner()).is_closed()
    }
    fn icmp_echo_reply_enabled(&self) -> bool {
        self.lock().unwrap_or_else(|e| e.into_inner()).icmp_echo_reply_enabled()
    }
    fn icmp_echo_reply_count(&self) -> Result<u64, TcError> {
        self.lock().unwrap_or_else(|e| e.into_inner()).icmp_echo_stat(core_ebpf_abi::icmp::STAT_REPLY)
    }
    fn icmp_echo_pass_through_count(&self) -> Result<u64, TcError> {
        self.lock().unwrap_or_else(|e| e.into_inner()).icmp_echo_stat(core_ebpf_abi::icmp::STAT_PASS_THROUGH)
    }
    fn icmp_echo_rewrite_failure_count(&self) -> Result<u64, TcError> {
        self.lock().unwrap_or_else(|e| e.into_inner()).icmp_echo_stat(core_ebpf_abi::icmp::STAT_REWRITE_FAILURE)
    }
}

/// BO9: the backend shared by the plane and the listeners.
pub struct SharedBackendRef<R>(pub std::sync::Arc<std::sync::Mutex<SharedRewriteBackend<R>>>);

impl<R> Clone for SharedBackendRef<R> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<R> SharedBackendRef<R> {
    pub fn new(backend: SharedRewriteBackend<R>) -> Self {
        Self(std::sync::Arc::new(std::sync::Mutex::new(backend)))
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, SharedRewriteBackend<R>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// SI5/SI7: `ICMPEchoReplyCount` / `ICMPEchoPassThroughCount` / `ICMPEchoRewriteFailureCount`
    /// (shared_network_backend.go:615-630) under the backend's lock.
    pub fn icmp_echo_stat(&self, index: u32) -> Result<u64, TcError> {
        self.lock().icmp_echo_stat(index)
    }
}

impl<R: crate::owner_resources::RuntimeInfos> SharedRewriteBackend<R> {
    /// SH1/SH2: runtime_resources.go:111-122 (the caller holds `b.access`); SI6: then the ICMP
    /// echo-reply responder's (`r.merge(b.icmpEchoReply.RuntimeResources())`, :120).
    pub fn runtime_resources(&self) -> crate::runtime_resources::RuntimeResources {
        let mut r = crate::owner_resources::shared_owner_resources(self.runtime.as_ref());
        if let Some(icmp) = self.icmp_echo_reply.as_ref() {
            r.merge(icmp.runtime_resources());
        }
        r
    }
}

impl<R> SharedRewriteBackendOps for SharedBackendRef<R>
where
    R: SharedLoadedRuntime + SharedFlowRuntime + crate::owner_resources::RuntimeInfos + Send + 'static,
{
    fn update_host_addresses(&mut self, host: &[std::net::IpAddr]) -> Result<(), TcError> {
        SharedRewriteBackendOps::update_host_addresses(&mut *self.lock(), host)
    }
    fn enable(&mut self) -> Result<(), TcError> {
        SharedRewriteBackendOps::enable(&mut *self.lock())
    }
    fn disable(&mut self) -> Result<(), TcError> {
        SharedRewriteBackendOps::disable(&mut *self.lock())
    }
    fn close(&mut self) -> Result<(), TcError> {
        SharedRewriteBackendOps::close(&mut *self.lock())
    }
    fn is_closed(&self) -> bool {
        SharedRewriteBackendOps::is_closed(&*self.lock())
    }
    fn requires_rebuild(&self) -> bool {
        SharedRewriteBackendOps::requires_rebuild(&*self.lock())
    }
    fn icmp_echo_reply_enabled(&self) -> bool {
        SharedRewriteBackendOps::icmp_echo_reply_enabled(&*self.lock())
    }
    fn purge_interface_flows(&mut self, ifindex: u32, limit: u32) -> Result<(), TcError> {
        SharedRewriteBackendOps::purge_interface_flows(&mut *self.lock(), ifindex, limit)
    }
    fn proxy_capacity(&self) -> u32 {
        SharedRewriteBackendOps::proxy_capacity(&*self.lock())
    }
    fn ingress_program_fd(&self) -> i32 {
        SharedRewriteBackendOps::ingress_program_fd(&*self.lock())
    }
    fn egress_program_fd(&self) -> i32 {
        SharedRewriteBackendOps::egress_program_fd(&*self.lock())
    }
    fn icmp_program_fd(&self) -> i32 {
        SharedRewriteBackendOps::icmp_program_fd(&*self.lock())
    }
    fn flow_backend(&self) -> Option<std::sync::Arc<dyn SharedFlowBackend>> {
        Some(self.0.clone())
    }
    /// SH1: under the backend's lock (`b.access.RLock()`).
    fn runtime_resources(&self) -> crate::runtime_resources::RuntimeResources {
        self.lock().runtime_resources()
    }
}

#[cfg(test)]
#[path = "shared_backend_ops_tests.rs"]
mod tests;

//! `TCBackend` assembled from a loaded object (b.2): construction after the object load and
//! `Close`.
//!
//! sing-ebpf @57b271b `internal/core/tc.go`: the backend `prepareTC` builds once its object is
//! loaded (414-450), the two steps that may still fail and then close it with their error joined
//! to `Close`'s (451-479), and `Close` (1450-1482) with its lock order. The object load itself is
//! [`crate::prepare`]'s decisions over the loader; here the loaded object is [`TcObjects`] (its
//! `tcRuntime.close`, 183-200), the two control maps a [`ControlWriter`], the compiled-policy
//! write (`populateCompiledPolicyMaps`) a closure.
//!
//! Behaviour list (one test each, in `tests` below):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | K1 | the first control update publishes the pending bypass policy, then `tc_control` (enabled 0) | tc.go:423, 457; 685-697 |
//! | K2 | a failed first control update closes the backend and returns the error joined with Close's | tc.go:457-459 |
//! | K3 | a failed policy population closes the backend, error joined with Close's | tc.go:460-479 |
//! | K4 | each assembled backend has a new flow store: a new return-route state, nothing of a previous backend's | tc.go:424-430 (zero `tcFlowStore`) |
//! | K5 | Close: `enabled` 0 published (error ignored), the object closed with the external-map flags, the flow store reset, later calls EBADF; Close's error is the object's | tc.go:1463-1481, 186-200 |
//! | K6 | Close twice: the second finds no runtime and returns nil | tc.go:1463-1465 |
//! | K7 | IsClosed / the janitor's sweeper see the closed runtime; set_network_generation after close is EBADF | tc.go:660-673, 766-770; tc_maintenance.go:126-145 |
//! | K8 | Close takes the sweep lock first (sweepAccess → access → returns.access): a Close racing a sweep completes and the sweep then reports closed | tc.go:1454-1462 |
//! | K9 | Close holds the flow store's access (and so the return-route state) before it closes the object: a lookup in flight finishes before the object is closed | tc.go:1459-1462, 1468 |
//! | IT1 | the ICMP echo-reply responder set after the policy is kept for the backend's life; Close closes it after the runtime, joins both errors and drops it | tc.go:480-487, 1469-1470 |
//! | IT2 | `ICMPEchoReplyEnabled` is whether the responder is held | tc_icmp_echo_reply.go:19-26 |
//! | IT3 | the local/shared reply programs of the framing, -1 without the responder, not marking the programs exposed | tc_icmp_echo_reply.go:28-56 |
//! | IT4 | the ICMP counters are the responder's, `errBackendClosed` without it | tc_icmp_echo_reply.go:77-91 |
//! | IT5 | the responder's runtime resources merged after the runtime's | runtime_resources.go:68-79 |
//!
//! W1–W14 (`update_{local,shared}_destination_decisions`, the bypass records, Close clearing them):
//! docs/next-gaps/07-w3-behaviour-list.md, tests in `backend_destination_tests.rs`.

use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};

use core_ebpf_config::policy::{compile_host_addresses, CidrDecision, DualStackCidrPrefixes};

use crate::assignment_store::{
    AssignMap, AssignmentMaps, ClaimMap, ReturnMap, StoreSweeper, TcAssignmentStore, TcReturnStore,
};
use crate::config::PreparedTc;
use crate::control::{ControlWriter, TcControlState};
use crate::error::join;
use crate::host_policy::{replace_host_address_policy, HostAddressMaps, MAX_HOST_ADDRESS_POLICY_ENTRIES};
use crate::listener::{ListenerInputs, ListenerMap, TcListenerState};
use crate::listener_prod::{socket_protocol, MissingListenerMap};
use crate::policy::{BypassTries, DestinationScope};
use crate::{LpmCheck, TcError};
use core_ebpf_abi::tc::{flag, TcControl};
use core_ebpf_selfbypass::selection::{BackendSelection, BackendSelections};

/// `tcRuntime` (tc.go:177-200): the loaded object's maps and programs. `close` releases them,
/// leaving an externally supplied self-bypass map / storage to its owner.
pub trait TcObjects: Send {
    fn close(&mut self, external_self_map: bool, external_self_storage: bool) -> Result<(), TcError>;
    /// RT2 ([`crate::owner_resources`]): `b.runtime.programs` / `b.runtime.maps` as
    /// `RuntimeResources` reads them (runtime_resources.go:75); nothing by default (test objects).
    fn runtime_infos(&self) -> crate::owner_resources::OwnerInfos {
        crate::owner_resources::OwnerInfos::default()
    }
    /// RT2/RD2: `b.runtime.mapMetadata` (tc.go:417 `mapMetadataFromOverrides(mapOverrides)`).
    fn map_metadata(&self) -> std::collections::BTreeMap<String, core_ebpf_loader::plan::MapMetadata> {
        std::collections::BTreeMap::new()
    }
    /// A loaded program's descriptor by kernel name (`runtime.programs[index].FD()`), `None` when
    /// the object did not load it.
    fn program_fd(&self, _kernel_name: &str) -> Option<i32> {
        None
    }
    /// tc.go:954-980 `useDirectTCPListenersLocked`'s program swap (the legacy delivery program
    /// for `tcProgramDeliveryIngress`): `Ok(close error)` once swapped. Not available in this port
    /// yet (see [`crate::listener_prod`]).
    fn use_direct_tcp_listeners(&mut self) -> crate::listener::DirectReload {
        Err(TcError::kernel(crate::listener_prod::DIRECT_RELOAD_UNAVAILABLE))
    }
    /// NL2: tc.go:1385-1401 `BPFGen.LoadPrivateLookup` + `NewCollectionWithOptions` with
    /// `private_control_map` / `private_listeners` replaced by this object's `tc_control` /
    /// `tc_listener_sockets`. Not loaded by this port's objects yet (NL4).
    fn load_private_lookup(&self) -> Result<Box<dyn crate::native_load::PrivateLookupCollection>, TcError> {
        Err(TcError::kernel(crate::delivery_backend_prod::NATIVE_NETKIT_UNAVAILABLE))
    }
    /// NL3: tc.go:1343-1348 `loadObjectPrograms(load, b.runtime.maps, selections)` over the plain
    /// (or, with `storage`, the storage) TC object, one owned program per selection, in order. Not
    /// loaded by this port's objects yet (NL4).
    fn load_native_programs(
        &self,
        _storage: bool,
        _selections: &[crate::native_load::NativeProgramSelection],
    ) -> Result<Vec<crate::delivery_hooks::Owned>, TcError> {
        Err(TcError::kernel(crate::delivery_backend_prod::NATIVE_NETKIT_UNAVAILABLE))
    }
    /// W4/W10/W11: tc.go:1121-1133 `b.runtime.maps[ipv4MapName]` / `[ipv6MapName]` for `which`
    /// (`tc_local_bypass_ipv4/6` or `tc_shared_bypass_ipv4/6`). A map the object lacks is `None`
    /// (a nil map upstream); the default lacks both.
    fn destination_tries(
        &self,
        _which: DestinationScope,
    ) -> Result<crate::destination_backend::DestinationTrieMaps, TcError> {
        Ok(Default::default())
    }
    /// TS3: tc.go:1057-1072 `b.runtime.maps["tc_stats"]` read at `index`, summed over the CPUs
    /// ([`crate::tc_stats`]); an object without the map is `errBackendClosed` (the default).
    fn tc_stat(&self, _index: u32) -> Result<u64, TcError> {
        Err(TcError::closed())
    }
}

/// What the object load handed over (tc.go:365-371, 414-450).
pub struct LoadedTc {
    pub objects: Box<dyn TcObjects>,
    /// `tc_control` / `tc_bypass_marks` (`controlMapFD`, `bypassPolicyMap`).
    pub control_maps: Box<dyn ControlWriter + Send>,
    /// `tc_assignment`, `tc_udp_lookup`, `tc_assignment_claim`.
    pub assignment: AssignMap,
    pub udp_lookup: AssignMap,
    pub claim: Option<ClaimMap>,
    /// `tc_return` and `tc_return_frag` (`None` when the object has none).
    pub returns: Option<ReturnMap>,
    pub return_fragments: Option<ReturnMap>,
    /// `peerProgramLoaded(sharedRedirect)`
    pub peer_redirect_available: bool,
    /// tc.go:412-416 `sharedRedirect` (`selections["shared_redirect"]`, zero when not recorded)
    pub shared_redirect: BackendSelection,
    /// tc.go:418 `tcpListenerMap`, 441 `udpListenerMap`
    pub tcp_listener_map: bool,
    pub udp_listener_map: bool,
    /// tc.go:431 `config.EnableLocal && config.SelfBypassMap != nil`
    pub self_map_external: bool,
    /// tc.go:432 `useStorage`
    pub self_storage_external: bool,
    /// tc.go:1211-1212 `maps["tc_host_ipv4"]`, `maps["tc_host_ipv6"]`
    pub host_addresses: Box<dyn HostAddressMaps>,
    /// tc.go:812, 861 `maps["tc_listener_sockets"]` (`None` when the object has none)
    pub listener_sockets: Option<Box<dyn ListenerMap + Send>>,
}

struct Inner {
    control: TcControlState,
    control_maps: Box<dyn ControlWriter + Send>,
    /// `b.runtime`
    objects: Option<Box<dyn TcObjects>>,
    self_map_external: bool,
    self_storage_external: bool,
    /// the listener fields (tc.go:208-212, 237-238)
    listener: TcListenerState,
    shared_redirect: BackendSelection,
    /// tc.go `programsExposed`
    programs_exposed: bool,
    /// the host-address maps and what was last written to them (`b.hostIPv4`, `b.hostIPv6`)
    host_maps: Box<dyn HostAddressMaps>,
    host_ipv4: Vec<[u8; 4]>,
    host_ipv6: Vec<[u8; 16]>,
    listener_sockets: Option<Box<dyn ListenerMap + Send>>,
    /// `b.selections` (the listener's `tcp_listener` / `udp_listener` rejections)
    selections: BackendSelections,
    /// W5: what the bypass tries hold by this backend's own writes (`b.bypassIPv4/6`,
    /// `b.sharedBypassIPv4/6`); empty for a new backend (W13), cleared by Close (W9).
    local_bypass: DualStackCidrPrefixes,
    shared_bypass: DualStackCidrPrefixes,
    /// tc.go:230-234 `icmpEchoReply`: `None` unless `TCConfig.ICMPEchoReply` loaded it
    /// (crate::icmp_echo_reply_prod, IT1-IT5 in backend_tests.rs).
    icmp_echo_reply: Option<Box<dyn crate::icmp_echo_reply_prod::IcmpPrograms>>,
}

/// `TCBackend`: the control half under `access` (here `inner`), the flow store shared with the
/// janitor through [`StoreSweeper`].
pub struct TcBackend {
    inner: Mutex<Inner>,
    store: Arc<TcAssignmentStore>,
}

impl TcBackend {
    /// tc.go:414-479: build the backend over the loaded object, publish the first control value
    /// and write the compiled policy; a failure in either step closes the backend and returns the
    /// step's error joined with Close's (`E.Errors(err, backend.Close())`).
    pub fn assemble(
        prepared: &PreparedTc,
        loaded: LoadedTc,
        populate_policy: impl FnOnce() -> Result<(), TcError>,
    ) -> Result<Self, TcError> {
        let LoadedTc {
            objects,
            control_maps,
            assignment,
            udp_lookup,
            claim,
            returns,
            return_fragments,
            peer_redirect_available,
            shared_redirect,
            tcp_listener_map,
            udp_listener_map,
            self_map_external,
            self_storage_external,
            host_addresses,
            listener_sockets,
        } = loaded;
        let listener = listener_state(prepared.control.flags, tcp_listener_map, udp_listener_map);
        let capacity = prepared.assignment_capacity;
        // tc.go:424-430: a zero tcFlowStore per backend, so a new return-route state each time
        let returns = returns.map(|r| {
            Box::new(TcReturnStore::new(r, return_fragments, capacity))
                as Box<dyn crate::assignment_store::ReturnRouteSweep>
        });
        let store = Arc::new(TcAssignmentStore::new(
            AssignmentMaps { assignment, udp_lookup, claim, returns },
            capacity,
            prepared.control.network_generation,
        ));
        let backend = Self {
            inner: Mutex::new(Inner {
                control: TcControlState::new(prepared.control, prepared.bypass_policy, peer_redirect_available),
                control_maps,
                objects: Some(objects),
                self_map_external,
                self_storage_external,
                listener,
                shared_redirect,
                programs_exposed: false,
                host_maps: host_addresses,
                host_ipv4: Vec::new(),
                host_ipv6: Vec::new(),
                listener_sockets,
                selections: BackendSelections::new(),
                local_bypass: DualStackCidrPrefixes::default(),
                shared_bypass: DualStackCidrPrefixes::default(),
                icmp_echo_reply: None,
            }),
            store,
        };
        let first = {
            let mut g = backend.lock();
            let Inner { control, control_maps, .. } = &mut *g;
            control.publish(control_maps.as_mut())
        };
        if let Err(e) = first {
            return Err(joined(e, backend.close()));
        }
        if let Err(e) = populate_policy() {
            return Err(joined(e, backend.close()));
        }
        Ok(backend)
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The flow store the listener's lookups and the janitor share.
    pub fn store(&self) -> &Arc<TcAssignmentStore> {
        &self.store
    }

    /// The janitor's view (tc_maintenance.go:126-145).
    pub fn sweeper(&self) -> StoreSweeper {
        StoreSweeper(self.store.clone())
    }

    /// TS1–TS3: tc.go:1047-1110 `Stats`: under `access`, a closed backend (no runtime) is
    /// `errBackendClosed`; otherwise the counters of [`crate::tc_stats::read_tc_stats`].
    pub fn stats(&self) -> Result<crate::tc_stats::TcStats, TcError> {
        let g = self.lock();
        let objects = g.objects.as_ref().ok_or_else(TcError::closed)?;
        crate::tc_stats::read_tc_stats(|index| objects.tc_stat(index))
    }

    /// RT2/RT3/RT6: runtime_resources.go:68-79 `RuntimeResources` under `access`: the runtime's
    /// programs and maps with its map metadata; a closed backend (no runtime) nothing; then the
    /// ICMP echo-reply backend's (`b.icmpEchoReply`, merged at :77, IT5).
    pub fn runtime_resources(&self) -> crate::runtime_resources::RuntimeResources {
        let g = self.lock();
        let mut r = crate::runtime_resources::RuntimeResources::default();
        if let Some(objects) = g.objects.as_ref() {
            crate::owner_resources::add_owner_infos(&mut r, objects.runtime_infos(), &objects.map_metadata());
        }
        // IT5: runtime_resources.go:77
        if let Some(icmp) = g.icmp_echo_reply.as_ref() {
            r.merge(icmp.runtime_resources());
        }
        r
    }

    /// RD1–RD3: runtime_resources.go:84-98 `DeliveryResources` under `access`.
    pub fn delivery_resources(
        &self,
        netkit_programs: &[crate::delivery_hooks::Owned],
        lookup: Option<&crate::delivery_hooks::Owned>,
    ) -> crate::runtime_resources::RuntimeResources {
        let g = self.lock();
        let metadata = g.objects.as_ref().map(|o| o.map_metadata());
        crate::owner_resources::delivery_resources(netkit_programs, lookup, metadata.as_ref())
    }

    /// tc.go:660-673 `IsClosed`
    pub fn is_closed(&self) -> bool {
        self.lock().objects.is_none()
    }

    /// tc.go:651 `RequiresRebuild`
    pub fn requires_rebuild(&self) -> bool {
        self.lock().control.requires_rebuild()
    }

    /// The control value as last published (tests, diagnostics).
    pub fn control(&self) -> core_ebpf_abi::tc::TcControl {
        *self.lock().control.control()
    }

    /// tc.go:699 `Enable`
    pub fn enable(&self) -> Result<(), TcError> {
        let mut g = self.lock();
        let Inner { control, control_maps, .. } = &mut *g;
        control.enable(control_maps.as_mut())
    }

    /// tc.go:714 `Disable`
    pub fn disable(&self) -> Result<(), TcError> {
        let mut g = self.lock();
        let Inner { control, control_maps, .. } = &mut *g;
        control.disable(control_maps.as_mut())
    }

    /// tc.go:601-617 `SetRoutingMark`
    pub fn set_routing_mark(&self, mark: u32) -> Result<(), TcError> {
        let mut g = self.lock();
        let Inner { control, control_maps, .. } = &mut *g;
        control.set_routing_mark(control_maps.as_mut(), mark)
    }

    /// tc.go:766-800 `SetNetworkGeneration`: `access` (here `inner`, then the store's copy under
    /// its own write lock, X3).
    pub fn set_network_generation(&self, generation: u32) -> Result<(), TcError> {
        let mut g = self.lock();
        let Inner { control, control_maps, .. } = &mut *g;
        self.store.set_network_generation_with(control, control_maps.as_mut(), generation)
    }

    /// HA5-HA7: tc.go:1198-1267 `UpdateHostAddresses`.
    pub fn update_host_addresses(&self, addresses: &[IpAddr]) -> Result<(), TcError> {
        let (ipv4, ipv6) = compile_host_addresses(addresses);
        if ipv4.len() > MAX_HOST_ADDRESS_POLICY_ENTRIES || ipv6.len() > MAX_HOST_ADDRESS_POLICY_ENTRIES {
            return Err(TcError::invalid("TC eBPF host address policy exceeds map capacity"));
        }
        let mut g = self.lock();
        let Inner { control, control_maps, host_maps, host_ipv4, host_ipv6, .. } = &mut *g;
        control.require_usable()?;
        if let Err(e) = replace_host_address_policy(host_maps.as_mut(), host_ipv4, host_ipv6, &ipv4, &ipv6) {
            let rollback_failed = e.rollback_failed;
            let e = e.into_tc_error();
            if rollback_failed {
                return Err(control.invalidate(control_maps.as_mut(), "host address policy", e));
            }
            return Err(e);
        }
        let previous_ipv4 = std::mem::replace(host_ipv4, ipv4.clone());
        let previous_ipv6 = std::mem::replace(host_ipv6, ipv6.clone());
        let (has4, has6) = (!ipv4.is_empty(), !ipv6.is_empty());
        let host_flags = move |c: &mut TcControl| {
            if has4 {
                c.flags |= flag::HOST_IPV4;
            } else {
                c.flags &= !flag::HOST_IPV4;
            }
            if has6 {
                c.flags |= flag::HOST_IPV6;
            } else {
                c.flags &= !flag::HOST_IPV6;
            }
        };
        let published = control.update(control_maps.as_mut(), host_flags);
        let Err(e) = published else { return Ok(()) };
        // tc.go:1245-1266: put the maps back to what the (restored) flags describe
        if let Err(restore) =
            replace_host_address_policy(host_maps.as_mut(), &ipv4, &ipv6, &previous_ipv4, &previous_ipv6)
        {
            // tc.go:1255-1260: the record and the flags stay at the new lists (set before the
            // write, not restored on this path), so the invalidate writes the new host flags
            // tc.go:1257-1260 policyUpdateError(err, restoreErr): both expanded by E.Errors (HA7-1)
            let cause = TcError::rollback(e, restore.into_tc_error());
            control.set_unpublished(host_flags);
            return Err(control.invalidate(control_maps.as_mut(), "host address policy", cause));
        }
        *host_ipv4 = previous_ipv4;
        *host_ipv6 = previous_ipv6;
        Err(e)
    }

    /// W1-W8: tc.go:1089-1097 `UpdateLocalDestinationDecisions`.
    pub fn update_local_destination_decisions(&self, decisions: &[CidrDecision]) -> Result<bool, TcError> {
        self.update_destination_decisions(DestinationScope::Local, decisions)
    }

    /// W1-W8: tc.go:1099-1107 `UpdateSharedDestinationDecisions`.
    pub fn update_shared_destination_decisions(&self, decisions: &[CidrDecision]) -> Result<bool, TcError> {
        self.update_destination_decisions(DestinationScope::Shared, decisions)
    }

    /// Either scope, with the process-wide LPM gate.
    pub fn update_destination_decisions(
        &self,
        which: DestinationScope,
        decisions: &[CidrDecision],
    ) -> Result<bool, TcError> {
        self.update_destination_decisions_with(which, decisions, &crate::process_lpm_check)
    }

    /// tc.go:1109-1197 `updateDestinationCIDRPolicy` over the object's tries and this backend's
    /// record of the scope; `lpm` is `checkLPMTriePolicyCompatibility`. The order (decisions,
    /// capacity, LPM gate, usable, maps, control) is [`crate::policy::update_destination_decisions`]'s;
    /// a missing map only fails once there is something to write (W10).
    pub fn update_destination_decisions_with(
        &self,
        which: DestinationScope,
        decisions: &[CidrDecision],
        lpm: LpmCheck<'_>,
    ) -> Result<bool, TcError> {
        let mut g = self.lock();
        let Inner { control, control_maps, objects, local_bypass, shared_bypass, .. } = &mut *g;
        let found = match objects.as_ref() {
            Some(o) => o.destination_tries(which),
            // closed: `require_usable` refuses before any write
            None => Ok(Default::default()),
        };
        let (mut ipv4, mut ipv6) = crate::destination_backend::writable_tries(found);
        let current = match which {
            DestinationScope::Local => local_bypass,
            DestinationScope::Shared => shared_bypass,
        };
        crate::policy::update_destination_decisions(
            control,
            control_maps.as_mut(),
            BypassTries { ipv4: ipv4.as_mut(), ipv6: ipv6.as_mut() },
            current,
            decisions,
            which,
            lpm,
        )
    }

    /// HA6/HA8: what this backend last wrote to the host-address maps (`b.hostIPv4`,
    /// `b.hostIPv6`; diagnostics, tests).
    pub fn host_address_record(&self) -> (Vec<[u8; 4]>, Vec<[u8; 16]>) {
        let g = self.lock();
        (g.host_ipv4.clone(), g.host_ipv6.clone())
    }

    /// W5: this backend's record of a scope's bypass tries (diagnostics, tests).
    pub fn destination_record(&self, which: DestinationScope) -> DualStackCidrPrefixes {
        let g = self.lock();
        match which {
            DestinationScope::Local => g.local_bypass.clone(),
            DestinationScope::Shared => g.shared_bypass.clone(),
        }
    }

    /// LP1-LP2: tc.go:795-836 `RegisterTCPListener`.
    pub fn register_tcp_listener(&self, ipv6: bool, fd: i32) -> Result<(), TcError> {
        let mut g = self.lock();
        let Inner { control, listener, listener_sockets, objects, programs_exposed, selections, .. } = &mut *g;
        let usable = control.require_usable();
        let direct_allowed = !*programs_exposed && control.control().enabled == 0;
        let mut missing = MissingListenerMap;
        let map: &mut dyn ListenerMap = match listener_sockets.as_deref_mut() {
            Some(m) => m,
            None => &mut missing,
        };
        listener.register_tcp(
            ipv6,
            fd,
            usable,
            map,
            socket_protocol,
            direct_allowed,
            || match objects.as_mut() {
                Some(o) => o.use_direct_tcp_listeners(),
                None => Err(TcError::closed()),
            },
            selections,
        )
    }

    /// LP3: tc.go:843-880 `RegisterUDPListener`.
    pub fn register_udp_listener(&self, ipv6: bool, fd: i32) -> Result<(), TcError> {
        let mut g = self.lock();
        let Inner { control, listener, listener_sockets, selections, .. } = &mut *g;
        let usable = control.require_usable();
        let map = listener_sockets.as_deref_mut().map(|m| m as &mut dyn ListenerMap);
        listener.register_udp(ipv6, fd, usable, map, selections)
    }

    /// NL1-NL2: tc.go:1376-1411 `LoadPrivateLookup` (under `access`, as Go's read lock).
    pub fn load_private_lookup(&self, ifindex: u32, generation: u32) -> Result<crate::delivery_hooks::Owned, TcError> {
        let g = self.lock();
        g.control.require_usable()?;
        if ifindex == 0 || generation != g.control.control().network_generation {
            return Err(TcError::kernel(crate::native_load::STALE_PRIVATE_ENTRY));
        }
        let objects = g.objects.as_ref().ok_or_else(TcError::closed)?;
        crate::native_load::freeze_private_entry(objects.load_private_lookup()?, ifindex, generation)
    }

    /// NL3: tc.go:1325-1349 `LoadNetkitDeliveryPrograms`. `selfStorageActive` is the load's
    /// `useStorage`, recorded here as `self_storage_external` (tc.go:432-433 set both from it).
    pub fn load_netkit_delivery_programs(
        &self,
        private_ingress: bool,
        reserved_headroom: bool,
    ) -> Result<Vec<crate::delivery_hooks::Owned>, TcError> {
        let g = self.lock();
        g.control.require_usable()?;
        let objects = g.objects.as_ref().ok_or_else(TcError::closed)?;
        let selections = crate::native_load::netkit_delivery_selections(private_ingress, reserved_headroom);
        objects.load_native_programs(g.self_storage_external, &selections)
    }

    /// tc.go:415 `selections: selections`: the object load's selections (load.rs L10), set by the
    /// prepare before the backend is shared; the listener's rejections are recorded on them later.
    pub fn set_load_selections(&self, selections: BackendSelections) {
        self.lock().selections = selections;
    }

    /// The backend's selections (`b.selections`), for diagnostics.
    pub fn selections(&self) -> BackendSelections {
        self.lock().selections.clone()
    }

    /// selection.go:62-125 `Selections` (`selectionsLocked`): the recorded selections with the
    /// runtime's effective state ([`crate::selection_registry::tc_effective_selections`] SR6); a
    /// closed backend answers its record (:73-75). The sweep scratch's mode is read before
    /// `access` (lock order sweep → access).
    pub fn effective_selections(&self) -> BackendSelections {
        let assignment_batch = self.store.assignment_batch_mode();
        let g = self.lock();
        let Some(objects) = g.objects.as_ref() else { return g.selections.clone() };
        let flags = g.control.flags();
        let inputs = crate::selection_registry::TcSelectionInputs {
            tcp_flag: flags & flag::TCP != 0,
            udp_flag: flags & flag::UDP != 0,
            consume: self.store.consume_support().mode(),
            listener: &g.listener,
            udp_sk_lookup_loaded: objects.program_fd(crate::prepare::kernel_name::UDP_SK_LOOKUP).is_some(),
            self_storage_active: g.self_storage_external,
            assignment_batch,
            policy: crate::selection_registry::PolicyBatchModes::current(),
        };
        crate::selection_registry::tc_effective_selections(&g.selections, &inputs)
    }

    /// tc.go:1424-1435 `programFD`: -1 (`None`) once closed or when the object did not load it;
    /// handing a descriptor out marks the programs exposed.
    pub fn program_fd(&self, kernel_name: &str) -> Option<i32> {
        let mut g = self.lock();
        let fd = g.objects.as_ref()?.program_fd(kernel_name)?;
        g.programs_exposed = true;
        Some(fd)
    }

    /// IT1: tc.go:480-487, the responder `prepareTC` loaded after the policy, kept for the
    /// backend's life.
    pub fn set_icmp_echo_reply(&self, backend: Box<dyn crate::icmp_echo_reply_prod::IcmpPrograms>) {
        self.lock().icmp_echo_reply = Some(backend);
    }

    /// IT2: tc_icmp_echo_reply.go:19-26 `ICMPEchoReplyEnabled`.
    pub fn icmp_echo_reply_enabled(&self) -> bool {
        self.lock().icmp_echo_reply.is_some()
    }

    /// IT3: tc_icmp_echo_reply.go:28-36 `ICMPEchoLocalReplyProgramFD`: `-1` without the responder;
    /// the programs are not marked exposed (only `programFD` does, tc.go:1424-1435).
    pub fn icmp_echo_local_reply_program_fd(&self, framing: crate::icmp_echo_reply::LinkFraming) -> i32 {
        self.lock().icmp_echo_reply.as_ref().map_or(-1, |b| b.local_reply_program_fd(framing))
    }

    /// IT3: tc_icmp_echo_reply.go:48-56 `ICMPEchoSharedReplyProgramFD`.
    pub fn icmp_echo_shared_reply_program_fd(&self, framing: crate::icmp_echo_reply::LinkFraming) -> i32 {
        self.lock().icmp_echo_reply.as_ref().map_or(-1, |b| b.shared_reply_program_fd(framing))
    }

    /// IT4: tc_icmp_echo_reply.go:78-91: the responder's counter, `errBackendClosed` without it.
    pub fn icmp_echo_stat(&self, index: u32) -> Result<u64, TcError> {
        self.lock().icmp_echo_reply.as_ref().ok_or_else(TcError::closed)?.stat(index)
    }

    /// IT4: tc_icmp_echo_reply.go:81-83 `ICMPEchoReplyCount`.
    pub fn icmp_echo_reply_count(&self) -> Result<u64, TcError> {
        self.icmp_echo_stat(core_ebpf_abi::icmp::STAT_REPLY)
    }

    /// IT4: tc_icmp_echo_reply.go:85-87 `ICMPEchoPassThroughCount`.
    pub fn icmp_echo_pass_through_count(&self) -> Result<u64, TcError> {
        self.icmp_echo_stat(core_ebpf_abi::icmp::STAT_PASS_THROUGH)
    }

    /// IT4: tc_icmp_echo_reply.go:89-91 `ICMPEchoRewriteFailureCount`.
    pub fn icmp_echo_rewrite_failure_count(&self) -> Result<u64, TcError> {
        self.icmp_echo_stat(core_ebpf_abi::icmp::STAT_REWRITE_FAILURE)
    }

    /// tc.go `programsExposed`: a program descriptor was handed out (read by tc.go:824, 955 and
    /// `tc_transport_integration.go:13`; exposed here for the attach tests and diagnostics).
    pub fn programs_exposed(&self) -> bool {
        self.lock().programs_exposed
    }

    /// tc.go:1368-1372 `NetworkGeneration`
    pub fn network_generation(&self) -> u32 {
        self.lock().control.control().network_generation
    }

    /// tc.go:734-761 `SetDeliveryTarget`
    pub fn set_delivery_target(
        &self,
        interface_index: u32,
        hardware_address: [u8; 6],
        peer: bool,
        private_lookup: bool,
    ) -> Result<(), TcError> {
        let mut g = self.lock();
        let Inner { control, control_maps, .. } = &mut *g;
        control.set_delivery_target(control_maps.as_mut(), interface_index, hardware_address, peer, private_lookup)
    }

    /// tc.go:945-952 `UDPEnabled`
    pub fn udp_enabled(&self) -> bool {
        self.lock().listener.udp_enabled_path
    }

    /// tc.go:885-889 `UDPListenerLookupMode`
    pub fn udp_listener_lookup_mode(&self) -> String {
        let g = self.lock();
        g.listener.udp_lookup_mode(g.control.flags() & core_ebpf_abi::tc::flag::UDP != 0).to_string()
    }

    /// tc.go:982-986 `TCPListenerLookupMode`
    pub fn tcp_listener_lookup_mode(&self) -> String {
        self.lock().listener.tcp_lookup_mode().to_string()
    }

    /// tc.go:928-940 `UDPSKLookupReady`
    pub fn udp_sk_lookup_ready(&self) -> bool {
        let g = self.lock();
        let loaded =
            g.objects.as_ref().and_then(|o| o.program_fd(crate::prepare::kernel_name::UDP_SK_LOOKUP)).is_some();
        g.listener.udp_sk_lookup_ready(g.objects.is_some(), loaded)
    }

    /// tc.go:1351-1366 `PrivateLookupReady`
    pub fn private_lookup_ready(&self) -> bool {
        let g = self.lock();
        let flags = g.control.flags() & (core_ebpf_abi::tc::flag::TCP | core_ebpf_abi::tc::flag::UDP) != 0;
        g.listener.private_lookup_ready(g.objects.is_some(), flags)
    }

    /// tc_redirect.go:53-57 `SharedRedirectCandidate`: the load's evidence and whether the peer
    /// program loaded (`peerProgramLoaded`).
    pub fn shared_redirect_candidate(&self) -> (BackendSelection, bool) {
        let g = self.lock();
        let s = g.shared_redirect.clone();
        let loaded = s.probed == "pass" && s.fallback_reason.is_empty();
        (s, loaded)
    }

    /// The listener state (diagnostics, tests).
    pub fn listener_state(&self) -> TcListenerState {
        self.lock().listener.clone()
    }

    /// tc.go:1450-1482 `Close`. Lock order as upstream (1454-1462): the sweep first (the store's
    /// sweep lock is taken by the sweep before its own `access`, so Close waits for a running
    /// sweep rather than closing maps under it), then `access` (here `inner`, then the flow store's
    /// `access`), then the return-route state (reached only through the flow store's `access`).
    /// All are held before the runtime check and the object close (K9).
    pub fn close(&self) -> Result<(), TcError> {
        let mut sweep = self.store.lock_sweep();
        let mut g = self.lock();
        let flows = self.store.lock_for_close();
        let Some(mut objects) = g.objects.take() else {
            return Ok(());
        };
        let Inner {
            control,
            control_maps,
            self_map_external,
            self_storage_external,
            local_bypass,
            shared_bypass,
            host_ipv4,
            host_ipv6,
            icmp_echo_reply,
            ..
        } = &mut *g;
        // 1466-1467: switch the data path off; the write's error is ignored
        let _ = control.update(control_maps.as_mut(), |c| c.enabled = 0);
        let close_err = objects.close(*self_map_external, *self_storage_external).err();
        // IT1: 1469-1470 `E.Errors(closeErr, b.icmpEchoReply.Close()); b.icmpEchoReply = nil`
        let icmp_err = icmp_echo_reply.take().and_then(|b| b.close().err());
        let close_err = join([close_err, icmp_err]);
        control.mark_closed();
        // 1473 flowStore.reset(); the sweep lock and the store's access are already held here
        self.store.close_locked(flows, &mut sweep);
        // 1474: only the self-map flag is cleared (selfStorageExternal stays as it was)
        *self_map_external = false;
        // W9: 1475-1478
        *local_bypass = DualStackCidrPrefixes::default();
        *shared_bypass = DualStackCidrPrefixes::default();
        // HA8: 1479-1480 `b.hostIPv4 = nil; b.hostIPv6 = nil`
        host_ipv4.clear();
        host_ipv6.clear();
        close_err.map_or(Ok(()), Err)
    }
}

/// tc.go:418, 440-449 over the control flags `prepareTC` built from the same config
/// (`EnableTCP` = TCP, `EnableUDP` = UDP, `EnableIPv4` = IPV4, local / shared IPv6 = LOCAL_IPV6 /
/// SHARED_IPV6); the two map flags are the load's (`!legacyTCP && sockmap`, `sockmap`).
fn listener_state(flags: u32, tcp_listener_map: bool, udp_listener_map: bool) -> TcListenerState {
    let mut s = TcListenerState::new(ListenerInputs {
        enable_tcp: flags & flag::TCP != 0,
        enable_udp: flags & flag::UDP != 0,
        enable_ipv4: flags & flag::IPV4 != 0,
        enable_ipv6: flags & (flag::LOCAL_IPV6 | flag::SHARED_IPV6) != 0,
        legacy_tcp: false,
        sockmap: true,
    });
    s.tcp_map = tcp_listener_map;
    s.udp_map = udp_listener_map;
    s
}

fn joined(e: TcError, close: Result<(), TcError>) -> TcError {
    join([Some(e), close.err()]).expect("the step's error is present")
}

#[cfg(test)]
#[path = "backend_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "backend_destination_tests.rs"]
mod destination_tests;

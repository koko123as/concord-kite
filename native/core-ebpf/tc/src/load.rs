//! `prepareTC`'s object load over a loader (b.2): the retry of `selectTCResources` around one
//! `loadTCResources` attempt, and the loaded object handed to [`TcBackend::assemble`] as a
//! [`LoadedTc`].
//!
//! sing-ebpf @57b271b `internal/core/tc.go`: the requested variant and the selection seeds
//! (350-364), the retry (365-371, `selection.go:17-46`, here [`select_tc_resources`]), one
//! attempt (`loadTCResources`, 491-598) and what the backend keeps of the outcome (412-441).
//! The kernel side of an attempt (creating the maps with `tc_maps(attempt)` and the external
//! self-bypass map / storage in place, loading programs, closing maps) is a [`TcObjectLoader`];
//! the order, the retries and what each failure records are here.
//!
//! Behaviour list (one test each, in `load_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | L1 | requested variant: legacy TCP = forced or no TCP; storage = local and a storage map given; SOCKMAP on | tc.go:350, 355, 365 |
//! | L2 | selection seeds: tcp_listener, udp_listener (sockmap), udp_sk_lookup (sk_lookup), and self_visibility (sk_storage) only when storage is attempted | tc.go:356-364 |
//! | L3 | a map load failure is the attempt's error as is, nothing closed | tc.go:509-512 |
//! | L4 | programs of the attempt's variant, through `loadTCIngressPrograms` (peer probe only with the shared Ethernet program) | tc.go:529-567 |
//! | L5 | a program load failure closes the attempt's maps (external ones excluded by the loader) and the error is joined with that close's | tc.go:567-580 |
//! | L6 | the optional `sk_lookup` (UDP and SOCKMAP) loads after the attempt; its failure only rejects udp_sk_lookup | tc.go:585-597 |
//! | L7 | each failed attempt steps down as `selectTCResources`, its rejections recorded; the last error is returned when none is left | selection.go:17-46, tc.go:365-371 |
//! | L8 | outcome: tcp listener map = TCP, not legacy, SOCKMAP; udp listener map = UDP and SOCKMAP; storage external = the final storage; fallback `tc_storage_object_load_failed` when attempted and dropped | tc.go:418, 432-441 |
//! | L9 | `shared_redirect` is the last attempt's that reached the program load, taken out of the selections; peer redirect available = probe pass and no fallback | tc.go:412-413; tc_redirect.go:47-49 |
//! | L10 | the outcome's `selections` are the seeds (`Probed: "unknown"`, `Stage: "object_load"`) with every rejection of the load recorded on them (`rejectBackend`: `FallbackReason` set, the attempt appended with its error text; a name not seeded is added), the optional `sk_lookup` one included; the backend keeps them as `b.selections` | tc.go:356-364, 415, 595; selection.go:28-36, 51-58 |
//!
//! Not here (the caller's, `prepare_prod` W3): `explainBPFPermissionError(err, memlockErr)` on the
//! final error (tc.go:370), which needs the memlock error of the caller.

use std::cell::RefCell;

use core_ebpf_selfbypass::selection::{BackendSelection, BackendSelections};

use crate::assignment_store::{AssignMap, ClaimMap, ReturnMap};
use crate::backend::{LoadedTc, TcObjects};
use crate::control::ControlWriter;
use crate::error::join;
use crate::prepare::{
    load_tc_ingress_programs, select_tc_resources, tc_optional_sk_lookup, tc_program_selections, Rejection,
    SharedRedirectState, TcAttempt, TcProgramInputs, TcProgramSelection, OPTIONAL_SK_LOOKUP_REJECTION,
};
use crate::TcError;

/// The `TCConfig` fields the object load reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcLoadInputs {
    pub programs: TcProgramInputs,
    /// `forceLegacyTCP` (prepareTC's argument)
    pub force_legacy_tcp: bool,
    /// `config.SelfBypassMap != nil`
    pub self_bypass_map: bool,
    /// `config.SelfBypassStorage != nil`
    pub self_bypass_storage: bool,
}

/// tc.go:350, 355, 365: the variant tried first.
pub fn requested_tc_attempt(i: &TcLoadInputs) -> TcAttempt {
    TcAttempt {
        legacy_tcp: i.force_legacy_tcp || !i.programs.enable_tcp,
        storage: i.programs.enable_local && i.self_bypass_storage,
        sockmap: true,
    }
}

/// tc.go:357-364: the selections seeded before the load, `(name, requested)`, each with
/// `Probed: "unknown"`, `Stage: "object_load"`.
pub fn tc_selection_seeds(storage_attempted: bool) -> Vec<(&'static str, &'static str)> {
    let mut s = vec![("tcp_listener", "sockmap"), ("udp_listener", "sockmap"), ("udp_sk_lookup", "sk_lookup")];
    if storage_attempted {
        s.push(("self_visibility", "sk_storage"));
    }
    s
}

/// tc.go:356-364: the seeded selections (`Requested`, `Probed: "unknown"`, `Stage: "object_load"`).
pub fn seeded_tc_selections(storage_attempted: bool) -> BackendSelections {
    tc_selection_seeds(storage_attempted)
        .into_iter()
        .map(|(name, requested)| {
            let s = BackendSelection {
                requested: requested.into(),
                probed: "unknown".into(),
                stage: "object_load".into(),
                ..Default::default()
            };
            (name.to_string(), s)
        })
        .collect()
}

/// selection.go:51-58 `rejectBackend(states, name, candidate, stage, reason, err)`: a name not in
/// the selections gets the zero `BackendSelection` first (Go's map read of a missing key).
pub fn record_rejection(states: &mut BackendSelections, r: Rejection, err: Option<&TcError>) {
    let err = err.map(|e| std::io::Error::other(e.message.clone()));
    states.entry(r.name.to_string()).or_default().reject(r.candidate, r.stage, r.reason, err.as_ref());
}

/// The kernel side of one `loadTCResources` attempt.
pub trait TcObjectLoader {
    /// One attempt's maps and, once loaded, its programs.
    type Maps;
    /// `loadObjectMaps(loadSpec, mapOverrides)` with the attempt's plan (`tc_maps(attempt)`), the
    /// storage object only for `attempt.storage`, then the external self-bypass map / storage in
    /// place of the created ones (tc.go:496-524).
    fn load_maps(&mut self, attempt: TcAttempt) -> Result<Self::Maps, TcError>;
    /// `loadObjectPrograms(loadSpec, maps, selected)`: on success the programs belong to `maps`.
    fn load_programs(
        &mut self,
        maps: &mut Self::Maps,
        attempt: TcAttempt,
        programs: &[TcProgramSelection],
    ) -> Result<(), TcError>;
    /// The `bpf_redirect_peer` probe of `loadTCIngressPrograms`.
    fn probe_redirect_peer(&mut self) -> bool;
    /// `closeMaps(maps)` after a failed program load, the external self-bypass map / storage
    /// left to their owner (tc.go:567-579).
    fn close_maps(&mut self, maps: Self::Maps) -> Result<(), TcError>;
}

/// What `prepareTC` keeps of a successful load (tc.go:365-441).
#[derive(Debug)]
pub struct TcLoadOutcome<M> {
    pub maps: M,
    /// The variant that loaded (`legacyTCP`, `useStorage`, `sockmap` after the retry).
    pub attempt: TcAttempt,
    /// `selections["shared_redirect"]`, taken out of the selections (tc.go:412-413).
    pub shared_redirect: Option<SharedRedirectState>,
    /// tc.go:418 `tcpListenerMap`
    pub tcp_listener_map: bool,
    /// tc.go:441 `udpListenerMap`
    pub udp_listener_map: bool,
    /// tc.go:432 `selfStorageExternal` (= `selfStorageActive`, 433)
    pub self_storage_external: bool,
    /// tc.go:434-439 `selfStorageFallback`
    pub self_storage_fallback: Option<&'static str>,
    /// tc.go:415 `selections` (L10): the seeds with the load's rejections, `shared_redirect` apart.
    pub selections: BackendSelections,
}

/// The parts of a loaded object [`LoadedTc`] holds, split off the loader's maps.
pub struct TcObjectParts {
    pub objects: Box<dyn TcObjects>,
    pub control_maps: Box<dyn ControlWriter + Send>,
    pub assignment: AssignMap,
    pub udp_lookup: AssignMap,
    pub claim: Option<ClaimMap>,
    pub returns: Option<ReturnMap>,
    pub return_fragments: Option<ReturnMap>,
    /// `tc_host_ipv4` / `tc_host_ipv6`
    pub host_addresses: Box<dyn crate::host_policy::HostAddressMaps>,
    /// `tc_listener_sockets`, when the object has it
    pub listener_sockets: Option<Box<dyn crate::listener::ListenerMap + Send>>,
}

impl<M> TcLoadOutcome<M> {
    /// `peerProgramLoaded(sharedRedirect)` (tc_redirect.go:47-49): a missing state is the zero
    /// `BackendSelection`, so not loaded.
    pub fn peer_redirect_available(&self) -> bool {
        self.shared_redirect.as_ref().is_some_and(SharedRedirectState::peer_program_loaded)
    }

    /// The loaded object as [`TcBackend::assemble`](crate::backend::TcBackend::assemble) takes it
    /// (tc.go:414-433): `selfMapExternal = EnableLocal && SelfBypassMap != nil`,
    /// `selfStorageExternal = useStorage`.
    pub fn into_loaded(self, inputs: &TcLoadInputs, split: impl FnOnce(M) -> TcObjectParts) -> LoadedTc {
        let peer_redirect_available = self.peer_redirect_available();
        let shared_redirect = self.shared_redirect.as_ref().map(SharedRedirectState::to_selection).unwrap_or_default();
        let (tcp_listener_map, udp_listener_map) = (self.tcp_listener_map, self.udp_listener_map);
        let self_storage_external = self.self_storage_external;
        let p = split(self.maps);
        LoadedTc {
            objects: p.objects,
            control_maps: p.control_maps,
            assignment: p.assignment,
            udp_lookup: p.udp_lookup,
            claim: p.claim,
            returns: p.returns,
            return_fragments: p.return_fragments,
            peer_redirect_available,
            shared_redirect,
            tcp_listener_map,
            udp_listener_map,
            self_map_external: inputs.programs.enable_local && inputs.self_bypass_map,
            self_storage_external,
            host_addresses: p.host_addresses,
            listener_sockets: p.listener_sockets,
        }
    }
}

/// tc.go:491-598 `loadTCResources`: one attempt. `shared_redirect` is overwritten when the
/// program load is reached (as `states["shared_redirect"]`).
fn load_tc_attempt<L: TcObjectLoader>(
    inputs: &TcLoadInputs,
    loader: &mut L,
    attempt: TcAttempt,
    shared_redirect: &mut Option<SharedRedirectState>,
    reject: &mut impl FnMut(Rejection, Option<&TcError>),
) -> Result<L::Maps, TcError> {
    // 509-512: the map load's error as is
    let mut maps = loader.load_maps(attempt)?;
    let programs = tc_program_selections(&inputs.programs, attempt.legacy_tcp, attempt.sockmap);
    let (result, state) = {
        let cell = RefCell::new((&mut *loader, &mut maps));
        load_tc_ingress_programs(
            &programs,
            || cell.borrow_mut().0.probe_redirect_peer(),
            |selected| {
                let mut g = cell.borrow_mut();
                let (l, m) = &mut *g;
                l.load_programs(m, attempt, selected)
            },
        )
    };
    if state.is_some() {
        *shared_redirect = state;
    }
    if let Err(e) = result {
        // 567-579: E.Errors(err, closeMaps(maps))
        let close = loader.close_maps(maps);
        return Err(join([Some(e), close.err()]).expect("the load error is present"));
    }
    // 585-597: optional; its failure is a rejection, not the attempt's
    if let Some(sk_lookup) = tc_optional_sk_lookup(&inputs.programs, attempt.sockmap) {
        if let Err(e) = loader.load_programs(&mut maps, attempt, std::slice::from_ref(&sk_lookup)) {
            reject(OPTIONAL_SK_LOOKUP_REJECTION, Some(&e));
        }
    }
    Ok(maps)
}

/// tc.go:350-371 + 412-441: load the TC object, stepping down the variants as
/// `selectTCResources` on each failed attempt. `reject` is `rejectBackend` on the selections
/// seeded by [`tc_selection_seeds`]; the final error is returned unexplained (see module docs).
pub fn load_tc_resources<L: TcObjectLoader>(
    inputs: &TcLoadInputs,
    loader: &mut L,
    mut reject: impl FnMut(Rejection, Option<&TcError>),
) -> Result<TcLoadOutcome<L::Maps>, TcError> {
    let requested = requested_tc_attempt(inputs);
    let storage_attempted = requested.storage;
    let mut shared_redirect = None;
    // L10: the selections every rejection is recorded on, as well as passed to `reject`
    let selections = RefCell::new(seeded_tc_selections(storage_attempted));
    let mut record = |r: Rejection, e: Option<&TcError>| {
        record_rejection(&mut selections.borrow_mut(), r, e);
        reject(r, e);
    };
    // select_tc_resources borrows `reject` for its own rejections; the attempt's optional
    // sk_lookup rejection goes through the same callback.
    let reject = RefCell::new(&mut record);
    let (maps, attempt) = select_tc_resources(
        requested,
        |a| load_tc_attempt(inputs, loader, a, &mut shared_redirect, &mut |r, e| (reject.borrow_mut())(r, e)),
        |r, e| (reject.borrow_mut())(r, e),
    )?;
    let p = &inputs.programs;
    Ok(TcLoadOutcome {
        maps,
        attempt,
        shared_redirect,
        tcp_listener_map: p.enable_tcp && !attempt.legacy_tcp && attempt.sockmap,
        udp_listener_map: p.enable_udp && attempt.sockmap,
        self_storage_external: attempt.storage,
        self_storage_fallback: (storage_attempted && !attempt.storage).then_some("tc_storage_object_load_failed"),
        selections: selections.into_inner(),
    })
}

#[cfg(test)]
#[path = "load_tests.rs"]
mod tests;

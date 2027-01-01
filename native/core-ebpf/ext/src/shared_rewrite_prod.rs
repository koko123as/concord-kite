//! The shared packet-rewrite listeners' connections in production (B6, ext): what the shared
//! rewrite's TCP listeners do with an accepted connection (`sharedRewrite.NewConnection`), the
//! release of its flow when the connection closes (`releaseFlow`), and the backend they read
//! through the published plane (`sharedBackendInstance`).
//!
//! sing-box reF1nd @e04d310 `protocol/ebpf/shared_rewrite_connection.go:23-68 (NewConnection,
//! logMissingSharedTCPRedirect)`, `:159-170 (releaseFlow)`, `shared_rewrite.go:228-234
//! (sharedBackendInstance)`, `routing_helpers.go:12-18 (routeMetadata)`.
//!
//! Behaviour list (one test each, in `shared_rewrite_prod_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | SC1 | no backend (no plane, or a plane without one): the connection is closed, nothing logged | shared_rewrite_connection.go:24-28 |
//! | SC2 | the flow is looked up as TCP from the client (remote address) to the token destination (the accepted socket's local address); success routes to the original destination | :29-31, :46 |
//! | SC3 | ENOENT closes the connection; `missing shared-network TCP redirect state: client=<c> listener=<l>` is logged only when the listener is the selected port on a redirect address | :32-36, :54-68 |
//! | SC4 | another lookup error closes it with `lookup shared-network TCP original destination: <e>` | :37-45 |
//! | SC5 | both lines go through the inbound's TCP warning limiter (`tcpWarnings.errorContext`) | :33, :38-42; warning_limiter.go:115-124 |
//! | SC6 | the routed connection carries the client as source, the original destination, the token address as the inbound's address | :46; routing_helpers.go:12-18 |
//! | SC7 | the flow is released once, when the connection closes, through the backend current at that moment; none then releases nothing | :48-50, :159-170 |
//! | SC8 | the backend the listeners read is the published plane's (`sharedBackendInstance`): none without a plane | shared_rewrite.go:228-234 |
//! | SP1 | the shared listeners: TCP / UDP as the inbound enables them, IPv4 always (a redirect IPv4 prefix is always selected), IPv6 when `sharedRewriteIPv6Enabled` (shared IPv6 and an IPv6 redirect prefix); host namespace, unspecified address | shared_rewrite.go:151-164; ipv6.go:13-15; listener.go:41-50, 113-150 |
//! | SP2 | each started TCP listener's accept loop hands its connections to SC1–SC7; the listener sockets are registered with the self-bypass and unregistered on close (`closeWithCleanup(unregisterListenerSockets)`) | shared_rewrite.go:151-160, 189-191; listener.go:104-111 |
//! | SP3 | prepareBackend's inputs: the listeners' selected port read when the factory runs, TCP / UDP, the redirect prefixes (IPv6 only when enabled), the compiled policy, the capacity, the UDP timeout, fakeip ICMP reply | shared_rewrite.go:98-113 |
//! | SP4 | `sharedStartingPolicy`: the published shared destination policy, else the initial destinations combined with none | inbound_policy.go:296-301 |
//! | SP5 | the runtime is the production one, published into the interface slot so the loop reconciles the same plane (K2) | shared_rewrite.go:84-85; shared_runtime.go:12-28 |
//! | SP6 | the debug events are `eBPF <structured event>` (`shared_waiting`, `shared_active`) | shared_rewrite.go:91-93, 137-148; logging.go |
//! | SP8 | a backend the factory prepared is the shared rule sets' current `packet_rewrite` target (PB2); a failed prepare publishes nothing | inbound_policy.go:55-59; shared_rewrite.go:98-127 |
//! | SP9 | with UDP enabled, each started UDP listener's read loop hands its datagrams to the shared UDP path (`NewPacket`, [`crate::shared_udp`]); Close closes the shared UDP NAT (`udpNat.Close()`) | shared_rewrite.go @e04d310:64-66, 151-160, 185 (@8fcc403:63-65, 178-191, 212); listener.go (loopUDPIn) |
//! | SP7 | the flow janitor: started once (Start, ready), stopped and waited for by Close; it reads the published plane's backend and enabled flag each round, its warnings through `janitorWarnings` (shared with the purge warnings of the hooks), its pressure events at their level | shared_rewrite_maintenance.go:13-39, 88-201; shared_runtime.go:24-26 |
//! | SW1 | the shared limiters' newest record for `Recovery.LastError`: TCP, janitor, then the UDP path's packet info / original destination / cleanup | diagnostics_snapshot.go:187-196 (e04d310) |
//! | SW2 | only an owned shared rewrite contributes | diagnostics_snapshot.go:187 |
//!
//! Decisions (推断):
//! - SC6: the source MAC (`metadata.SourceMACAddress = original.SourceMAC`, :47) is read and not
//!   passed on: concord's flow carries no source MAC (as `crate::tc_conn` C6, no concord consumer).
//!   Reference: NetProxy routes the eBPF inbound by tag and source address, never by MAC.
//! - SC7: `releaseFlow`'s warning on a failed release (:167-169) has no counterpart: the Rust
//!   backend's `release_flow` only queues the release (shared_network_flow_release.go:134-150
//!   returns nil on that path too).
//! - SC8: the plane is reached under the interface lock ([`crate::shared_rewrite::SharedPlaneHandle`]),
//!   so a lookup waits while the interface loop reconciles; Go reads `dataPlaneAccess` apart from
//!   the reconcile. The lookup itself runs on a blocking thread, as the cgroup path's.
//! - SP1: UDP over the shared rewrite is [`crate::shared_udp`] (SP9); the refusal it replaced
//!   (`SHARED_UDP_NOT_WIRED`) is gone.
//! - SP4: the published policy is held as a list that starts empty, so "not published" and
//!   "published empty" are one case; both give the same starting policy, since a published
//!   policy is the initial destinations combined with the rule sets' (inbound_policy.go:287-292).
//! - SP6: the fields the core rewrite passes as text are written as JSON when they already are
//!   (numbers, booleans, lists) and as JSON strings otherwise.
//! - SP7: the TC half of Go's janitor loop runs as the listener's TC assignment janitor
//!   (core_ebpf_tc::shared_flow_janitor's divergences); the executor starts it beside this one
//!   when a TC backend exists.

use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

use concord_common::meta::{FlowMeta, InboundInfo};
use concord_common::{Address, FlowHandler, Network, OwnedTcp};
use core_ebpf_config::events::{ebpf_structured_event, field, EventFields, EventLevel};
use core_ebpf_config::policy::CidrDecision;
use core_ebpf_config::redirect::RedirectPrefixes;
use core_ebpf_config::warning_limiter::WarningLimiter;
use core_ebpf_selfbypass::SelfBypass;
use core_ebpf_tc::cgroup_socket::PROTOCOL_TCP;
use core_ebpf_tc::shared_backend_ops::SharedFlowBackend;
use core_ebpf_tc::shared_backend_prod::built_in_shared_network_object;
use core_ebpf_tc::shared_flow_janitor::{
    spawn_shared_flow_janitor, JanitorEnabled, LimitedJanitorLog, SharedJanitorSlot,
};
use core_ebpf_tc::shared_network::FlowHandle;
use core_ebpf_tc::shared_rewrite::{
    shared_backend_config, SharedBackendInputs, SharedHookEvent, SharedKernelRuntime, SharedRewriteParts,
};
use core_ebpf_tc::shared_rewrite_prod::{new_prod_shared_runtime, prepare_prod_shared_backend};
use core_ebpf_tc::tc_listeners::{
    host_listen_address, register_listener_socket, spawn_accept_loop, unregister_listener_socket, AcceptedConn,
    InternalListener, InternalListenerSet, ListenerPlan, ProdListener,
};
use core_ebpf_tc::TcError;

use crate::cgroup_dataplane::is_cgroup_redirect_address;
use crate::interfaces::SharedInterfaces;
use crate::shared_rewrite::{install_shared_plane, SharedPlaneHandle};

/// SC8: `sharedBackendInstance()`, read each time it is called.
pub type FlowBackendSource = Arc<dyn Fn() -> Option<Arc<dyn SharedFlowBackend>> + Send + Sync>;

/// SC8: shared_rewrite.go:228-234 over the plane published in [`crate::interfaces::Interfaces::shared`].
pub fn plane_flow_backend_source(interfaces: SharedInterfaces) -> FlowBackendSource {
    Arc::new(move || SharedPlaneHandle(interfaces.clone()).flow_backend())
}

/// What SC1–SC4 do with one connection.
#[derive(Debug, PartialEq, Eq)]
pub enum SharedTcpDecision {
    /// route to `original`; `source_mac` is the flow's (not passed on, see the decisions)
    Route { original: SocketAddr, source_mac: Vec<u8>, flow: FlowHandle },
    /// close; `Some` is the line for the TCP warning limiter
    Close(Option<String>),
}

/// SC3: shared_rewrite_connection.go:54-68 `logMissingSharedTCPRedirect`.
pub fn missing_shared_tcp_redirect(
    client: SocketAddr,
    listener: SocketAddr,
    selected_port: u16,
    redirect: &RedirectPrefixes,
) -> Option<String> {
    if listener.port() != selected_port || !is_cgroup_redirect_address(redirect, listener.ip()) {
        return None;
    }
    Some(format!("missing shared-network TCP redirect state: client={client} listener={listener}"))
}

/// SC1–SC4: shared_rewrite_connection.go:23-45.
pub fn shared_tcp_decision(
    backend: Option<&dyn SharedFlowBackend>,
    client: SocketAddr,
    token_destination: SocketAddr,
    selected_port: impl FnOnce() -> u16,
    redirect: &RedirectPrefixes,
) -> SharedTcpDecision {
    let Some(backend) = backend else { return SharedTcpDecision::Close(None) };
    match backend.lookup_flow(PROTOCOL_TCP, client, token_destination) {
        Ok((original, source_mac, flow)) => SharedTcpDecision::Route { original, source_mac, flow },
        Err(e) if e.is_errno(libc::ENOENT) => {
            SharedTcpDecision::Close(missing_shared_tcp_redirect(client, token_destination, selected_port(), redirect))
        }
        Err(e) => SharedTcpDecision::Close(Some(format!("lookup shared-network TCP original destination: {e}"))),
    }
}

/// SC7: the close handler `N.AppendClose(onClose, releaseFlow(flow))` as the stream's guard: the
/// core drops it once, when the connection is done.
pub struct SharedFlowRelease {
    pub source: FlowBackendSource,
    pub flow: FlowHandle,
}

impl Drop for SharedFlowRelease {
    /// SC7: shared_rewrite_connection.go:159-170.
    fn drop(&mut self) {
        if let Some(backend) = (self.source)() {
            backend.release_flow(&self.flow);
        }
    }
}

/// SC6: `routeMetadata(metadata, client, original.Destination)` (routing_helpers.go:12-18).
pub fn shared_flow_meta(
    inbound: &InboundInfo,
    client: SocketAddr,
    local: SocketAddr,
    original: SocketAddr,
) -> FlowMeta {
    let mut inbound = inbound.clone();
    inbound.addr = Some(local);
    inbound.arrived = None;
    FlowMeta { network: Network::Tcp, inbound, src: client, dst: Address::from(original), dscp: 0 }
}

/// What a shared rewrite connection needs from the inbound.
pub struct SharedConnDeps {
    pub handler: Arc<dyn FlowHandler>,
    pub inbound: InboundInfo,
    pub backend: FlowBackendSource,
    pub redirect: RedirectPrefixes,
    /// `s.listeners.selectedPort()`
    pub selected_port: Arc<dyn Fn() -> u16 + Send + Sync>,
    /// `s.tcpWarnings`
    pub warnings: Arc<WarningLimiter>,
    pub runtime: tokio::runtime::Handle,
}

impl SharedConnDeps {
    /// SC1–SC7 for one accepted connection (on a blocking thread: the lookup is a map syscall).
    pub fn new_connection(self: &Arc<Self>, conn: AcceptedConn) {
        let deps = self.clone();
        self.runtime.spawn_blocking(move || deps.route(conn));
    }

    fn route(&self, conn: AcceptedConn) {
        let backend = (self.backend)();
        let decision = shared_tcp_decision(
            backend.as_deref(),
            conn.source,
            conn.origin_destination,
            || (self.selected_port)(),
            &self.redirect,
        );
        let (original, flow) = match decision {
            SharedTcpDecision::Route { original, flow, .. } => (original, flow),
            SharedTcpDecision::Close(line) => {
                // `conn.Close()`: dropping the descriptor closes it
                if let Some(line) = line {
                    self.warnings.error_context(&line, |l| tracing::error!("{l}"));
                }
                return;
            }
        };
        let release: Arc<dyn Send + Sync> = Arc::new(SharedFlowRelease { source: self.backend.clone(), flow });
        let stream = match tcp_stream(conn.fd) {
            Ok(s) => s,
            Err(e) => {
                // the guard drops here and releases the flow, as the close handler would
                tracing::error!("register shared-network TCP connection: {e}");
                return;
            }
        };
        let meta = shared_flow_meta(&self.inbound, conn.source, conn.origin_destination, original);
        self.handler.handle_tcp(meta, Box::new(OwnedTcp::new(stream, Some(release))));
    }
}

fn tcp_stream(fd: OwnedFd) -> std::io::Result<tokio::net::TcpStream> {
    let std = std::net::TcpStream::from(fd);
    std.set_nonblocking(true)?;
    tokio::net::TcpStream::from_std(std)
}

/// SP1: the shared rewrite's own listeners (`sharedRewrite.listeners`).
pub type SharedListeners = Arc<Mutex<InternalListenerSet<ProdListener>>>;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// SP1: ipv6.go:13-15 `sharedRewriteIPv6Enabled` (the shared rewrite is enabled where this runs).
pub fn shared_rewrite_ipv6_enabled(shared_ipv6: bool, redirect: &RedirectPrefixes) -> bool {
    shared_ipv6 && redirect.v6.is_some()
}

/// SP1: shared_rewrite.go:151-160 `startListeners` (`redirectIPv4Prefix.IsValid()` holds once the
/// prefixes are selected).
pub fn shared_listener_plan(enable_tcp: bool, enable_udp: bool, ipv6: bool) -> ListenerPlan {
    ListenerPlan { enable_tcp, enable_udp, enable_ipv4: true, enable_ipv6: ipv6 }
}

/// SP4: `sharedStartingPolicy` (inbound_policy.go:296-301).
pub fn shared_starting_policy(
    published: &[CidrDecision],
    initial: &[CidrDecision],
) -> Result<Vec<CidrDecision>, TcError> {
    if !published.is_empty() {
        return Ok(published.to_vec());
    }
    core_ebpf_config::action_policy::combine_destination_decisions(initial, &[]).map_err(|e| TcError::invalid(e.0))
}

/// SP6: one `eBPF <structured event>` line from the core rewrite's fields.
pub fn shared_debug_line(event: &str, fields: Vec<(&'static str, String)>) -> String {
    let fields: EventFields = fields
        .into_iter()
        .map(|(k, v)| {
            let json = if serde_json::from_str::<serde_json::Value>(&v).is_ok() { v } else { field(v.as_str()) };
            (k.to_owned(), json)
        })
        .collect();
    format!("eBPF {}", ebpf_structured_event(event, fields))
}

/// SP4: the inbound's `sharedStartingPolicy` as the factory reads it.
pub type StartingPolicy = Arc<dyn Fn() -> Result<Vec<CidrDecision>, TcError> + Send + Sync>;

/// [`SharedRewriteParts`] over the kernel: the inbound's parts `sharedRewrite` drives.
pub struct ProdSharedParts {
    pub plan: ListenerPlan,
    pub listeners: SharedListeners,
    pub self_bypass: Option<Arc<SelfBypass>>,
    pub conn: Arc<SharedConnDeps>,
    /// where the runtime is published (SP5)
    pub interfaces: SharedInterfaces,
    /// SP3 without the port, read when the factory runs
    pub inputs: SharedBackendInputs,
    pub starting: StartingPolicy,
    /// the hook events' queue (K3-1)
    pub events: Sender<SharedHookEvent>,
    /// SP7: `janitorCancel` / `janitorDone`
    pub janitor: Arc<SharedJanitorSlot>,
    /// SP7: `janitorWarnings`
    pub janitor_warnings: Arc<WarningLimiter>,
    /// SP8: where a prepared backend is published for the shared rule sets
    pub published_backend: SharedBackendSlot,
    /// SP9: `sharedRewrite.udpNat` with the UDP path's deps; `None` with UDP disabled
    pub udp: Option<crate::shared_udp::SharedUdpStart>,
}

/// SP8: the current shared backend as the shared rule sets read it (core_ebpf_tc::
/// shared_destination_backend PB2).
pub type SharedBackendSlot = Arc<Mutex<Option<Arc<dyn SharedFlowBackend>>>>;

/// SP8: a backend the factory prepared becomes the rule sets' current one.
pub fn publish_prepared_backend(
    slot: &SharedBackendSlot,
    prepared: Result<core_ebpf_tc::shared_rewrite_prod::ProdSharedBackend, TcError>,
) -> Result<core_ebpf_tc::shared_rewrite_prod::ProdSharedBackend, TcError> {
    if let Ok(backend) = &prepared {
        let current: Arc<dyn SharedFlowBackend> = backend.0.clone();
        *lock(slot) = Some(current);
    }
    prepared
}

/// SP7: the janitor's lines: warnings through `janitorWarnings`, events at their level.
pub fn janitor_log(warnings: Arc<WarningLimiter>) -> LimitedJanitorLog {
    LimitedJanitorLog {
        warnings,
        warn_line: Arc::new(|l: String| tracing::warn!("{l}")),
        event_line: Arc::new(|level: EventLevel, l: String| match level {
            EventLevel::Warn => tracing::warn!("{l}"),
            EventLevel::Info => tracing::info!("{l}"),
            EventLevel::Debug => tracing::debug!("{l}"),
        }),
    }
}

/// SP7: `dataPlane != nil && dataPlane.State().Enabled` over the published plane.
pub fn plane_enabled_source(interfaces: SharedInterfaces) -> JanitorEnabled {
    Arc::new(move || SharedPlaneHandle(interfaces.clone()).enabled())
}

impl SharedRewriteParts for ProdSharedParts {
    type Runtime = SharedPlaneHandle;

    /// SP1/SP2: shared_rewrite.go:151-164.
    fn start_listeners(&mut self) -> Result<(), TcError> {
        let mut new = |network, ipv6, port| ProdListener::open_at(network, ipv6, port, host_listen_address(ipv6));
        let registry = self.self_bypass.clone();
        let mut register = |l: &ProdListener| match &registry {
            Some(r) => register_listener_socket(&**r, &[l.fd()]),
            None => Ok(()),
        };
        lock(&self.listeners).start(self.plan, &mut new, Some(&mut register))?;
        let set = lock(&self.listeners);
        for listener in [&set.tcp4, &set.tcp6].into_iter().flatten() {
            let Some(acceptor) = listener.acceptor() else { continue };
            let deps = self.conn.clone();
            spawn_accept_loop(acceptor, |line| tracing::error!("{line}"), move |c| deps.new_connection(c))
                .map_err(|e| TcError::kernel(e.to_string()))?;
        }
        drop(set);
        // SP9
        if let Some(udp) = &self.udp {
            crate::shared_udp::start_shared_udp_loops(udp).map_err(TcError::kernel)?;
        }
        Ok(())
    }

    /// SP2: shared_rewrite.go:189-191.
    fn close_listeners(&mut self) -> Result<(), TcError> {
        let registry = self.self_bypass.clone();
        let mut cleanup = |l: &ProdListener| match &registry {
            Some(r) => unregister_listener_socket(&**r, l.fd()),
            None => Ok(()),
        };
        lock(&self.listeners).close_with_cleanup(Some(&mut cleanup))
    }

    fn listeners_closed(&self) -> bool {
        lock(&self.listeners).is_closed()
    }

    /// SP3/SP5: shared_rewrite.go:84-85, 98-127.
    fn new_runtime(&mut self, priority: u16) -> SharedPlaneHandle {
        let listeners = self.listeners.clone();
        let inputs = self.inputs.clone();
        let starting = self.starting.clone();
        let published = self.published_backend.clone();
        let prepare = Box::new(move || {
            let mut inputs = inputs.clone();
            inputs.listener_port = lock(&listeners).selected_port();
            let prepared =
                prepare_prod_shared_backend(&shared_backend_config(&inputs), built_in_shared_network_object(), || {
                    starting()
                });
            publish_prepared_backend(&published, prepared)
        });
        let runtime = new_prod_shared_runtime(prepare, self.events.clone(), priority);
        install_shared_plane(&self.interfaces, Box::new(runtime))
    }

    /// SP7: shared_rewrite_maintenance.go:13-24.
    fn start_janitor(&mut self) {
        let source = plane_flow_backend_source(self.interfaces.clone());
        let enabled = plane_enabled_source(self.interfaces.clone());
        let log = Box::new(janitor_log(self.janitor_warnings.clone()));
        if let Err(e) = self.janitor.start(|| spawn_shared_flow_janitor(source, enabled, log)) {
            tracing::error!("start eBPF shared flow janitor: {e}");
        }
    }

    /// SP7: shared_rewrite_maintenance.go:26-39.
    fn stop_janitor(&mut self) {
        self.janitor.stop();
    }

    /// SP9: shared_rewrite.go:185 `udpNat.Close()` (@8fcc403:212).
    fn close_udp_nat(&mut self) -> Result<(), TcError> {
        if let Some(udp) = &self.udp {
            udp.nat.close();
        }
        Ok(())
    }

    /// SP6
    fn debug(&mut self, event: &str, fields: Vec<(&'static str, String)>) {
        tracing::debug!("{}", shared_debug_line(event, fields));
    }
}

/// SW1: diagnostics_snapshot.go:187-196 (e04d310): the shared packet-rewrite limiters in the order
/// `Recovery.LastError` walks them: `tcpWarnings`, `janitorWarnings`, then `udpWarnings.{packetInfo,
/// originalDestination, cleanup}` when the UDP path exists. `udpWarnings.replySocketCapacity` is
/// left out (decision: nothing on the shared path warns on it in e04d310 —
/// shared_rewrite_connection.go:81, :93, :168 use only the other three — so Go's copy never
/// records and cannot win).
pub fn shared_newest_warning(
    tcp: &WarningLimiter,
    janitor: &WarningLimiter,
    udp: Option<[&WarningLimiter; 3]>,
) -> core_ebpf_config::warning_limiter::RecordedWarning {
    let mut limiters = vec![tcp, janitor];
    limiters.extend(udp.into_iter().flatten());
    core_ebpf_config::warning_limiter::newest_warning(limiters)
}

/// SW2: `runtime.sharedRewrite` (diagnostics_snapshot.go:187): the running shared rewrite's
/// newest warning, nothing while none is owned (closed or never started).
pub fn owned_shared_newest_warning(
    owner: &crate::shared_rewrite::SharedRewriteOwner<ProdSharedParts>,
) -> core_ebpf_config::warning_limiter::RecordedWarning {
    let owner = owner.lock().unwrap_or_else(|e| e.into_inner());
    let parts = &owner.as_ref()?.parts;
    let udp = parts
        .udp
        .as_ref()
        .map(|u| [&u.deps.packet_info_warning, &u.deps.original_destination_warning, &*u.deps.cleanup_warning]);
    shared_newest_warning(&parts.conn.warnings, &parts.janitor_warnings, udp)
}

#[cfg(test)]
#[path = "shared_rewrite_prod_tests.rs"]
mod tests;

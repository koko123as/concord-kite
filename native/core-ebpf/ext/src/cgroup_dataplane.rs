//! A3 E: the local cgroup data plane of the listener (sing-box e04d310
//! `protocol/ebpf/lifecycle_start.go:272-287` `startCgroupDataPlane`, :130-136 `Attach`,
//! `lifecycle_resources.go:13-49` `prepareCgroupBackend`, `inbound_connection.go:62-87`
//! `NewConnection` on a cgroup redirect address), over core-ebpf-tc's production cgroup backend.
//!
//! Behaviour list (each has a test in this module):
//! - E1 the listeners are the internal set in the host network namespace (no namespace: TCP and
//!   UDP on the unspecified address, listener.go:41-50), IPv4 always, IPv6 when
//!   `cgroupIPv6Enabled` (local IPv6 and an IPv6 redirect prefix, ipv6.go).
//! - E2 the PrepareCgroup inputs from the listener (lifecycle_resources.go:17-45): the cgroup path,
//!   netns filter (cookie of this namespace when filtering), TCP/UDP, IPv6, redirect prefixes,
//!   compact map capacity on Android else default, the UDP timeout, the compiled policy, bypass
//!   marks, the self-bypass map / TGID (`PrepareCgroupWithSelfBypass`, access.go:35-46).
//! - E3 a TCP connection on a cgroup redirect address takes its original destination
//!   (`TakeOriginal(TCP, local)`); ENOENT closes it silently, another error is logged as
//!   `lookup cgroup eBPF TCP original destination: …`; a connection on another address has no TC
//!   path here and is closed (inbound_connection.go:62-93).
//! - E4 `Attach` runs only with a backend (lifecycle_start.go:130-133).
//!
//! - E5 with UDP enabled the UDP listeners' read loops start with the TCP accept loops, each
//!   datagram going to the cgroup UDP path (`crate::cgroup_udp_packet`, A3 CU G2/G3).
//!
//! Decisions (推断):
//! - The process owner of the connection (`lookupProcessInfo(original.SocketCookie)`) is not
//!   passed on: concord's flow carries no process owner (as `crate::tc_conn`).

use std::net::{IpAddr, SocketAddr};
use std::os::fd::{BorrowedFd, OwnedFd};
use std::sync::{Arc, Mutex};

use concord_common::meta::{FlowMeta, InboundInfo};
use concord_common::{Address, FlowHandler, Network, OwnedTcp};
use core_ebpf_config::cgroup_network::CgroupNetworkBackend;
use core_ebpf_config::inbound::InboundSpec;
use core_ebpf_config::policy::CompiledPolicy;
use core_ebpf_config::redirect::RedirectPrefixes;
use core_ebpf_runtime_core::lifecycle::Resource;
use core_ebpf_selfbypass::SelfBypass;
use core_ebpf_tc::cgroup_lifecycle::CgroupBackend;
use core_ebpf_tc::cgroup_maps::{CgroupMapCapacity, CgroupMapRequest};
use core_ebpf_tc::cgroup_prepare::{CgroupCapacity, CgroupPrepareConfig};
use core_ebpf_tc::cgroup_prepare_open::CgroupOpenConfig;
use core_ebpf_tc::cgroup_runtime_prod::ProdCgroupRuntime;
use core_ebpf_tc::cgroup_socket::{OriginalDestination, PROTOCOL_TCP};
use core_ebpf_tc::pin_dir::ReplacementPinDir;
use core_ebpf_tc::tc_listeners::{
    host_listen_address, register_listener_socket, spawn_accept_loop, unregister_listener_socket, AcceptedConn,
    InternalListener, InternalListenerSet, ListenerPlan, ProdListener,
};
use core_ebpf_tc::TcError;

use crate::executor::CgroupDataPlaneStart;

/// The cgroup data plane's own listeners (`i.listeners` when the local data plane is cgroup).
pub type CgroupListeners = Arc<Mutex<InternalListenerSet<ProdListener>>>;
/// The production cgroup backend handle.
pub type ProdCgroupBackend = CgroupBackend<ProdCgroupRuntime>;

/// `i.cgroupBackendInstance()` for the connections and the attach, under its own lock.
#[derive(Clone, Default)]
pub struct CurrentCgroupBackend(Arc<Mutex<Option<Arc<ProdCgroupBackend>>>>);

impl CurrentCgroupBackend {
    pub fn get(&self) -> Option<Arc<ProdCgroupBackend>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
    pub fn set(&self, backend: Option<Arc<ProdCgroupBackend>>) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = backend;
    }
}

/// C1 (diagnostics_snapshot.rs): `runtime.cgroupBackend.Diagnostics()` at snapshot time; None
/// without a published backend (Go's nil backend, which reads closed).
#[derive(Clone)]
pub struct CgroupDiagnosticsReader(
    pub Arc<dyn Fn() -> Option<core_ebpf_tc::cgroup_diagnostics::CgroupDiagnostics> + Send + Sync>,
    /// K5 (diagnostics_snapshot.rs): `i.cgroupBackendInstance()` as a kernel-runtime owner
    /// (diagnostics_api.go:83); None without a published backend.
    pub CgroupOwnerReader,
);

/// K5: the current cgroup backend as a `kernelRuntimeOwner`.
pub type CgroupOwnerReader =
    Arc<dyn Fn() -> Option<Arc<dyn core_ebpf_tc::runtime_resources::KernelRuntimeOwner>> + Send + Sync>;

impl std::fmt::Debug for CgroupDiagnosticsReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CgroupDiagnosticsReader")
    }
}

/// C1: through the published UDP side when UDP runs (its release reader is
/// `runtime.udp_release_reader`), else the current backend with no reader (cgroup_runtime.go:69-138).
pub fn cgroup_diagnostics_reader(
    path: String,
    current: CurrentCgroupBackend,
    udp: Option<Arc<core_ebpf_tc::cgroup_udp_prod::ProdCgroupUdp>>,
) -> CgroupDiagnosticsReader {
    let owner_current = current.clone();
    CgroupDiagnosticsReader(
        Arc::new(move || match &udp {
            Some(u) => Some(u.diagnostics(&path)),
            None => current.get().map(|b| b.diagnostics(&path, false)),
        }),
        Arc::new(move || {
            owner_current.get().map(|b| b as Arc<dyn core_ebpf_tc::runtime_resources::KernelRuntimeOwner>)
        }),
    )
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// E1: ipv6.go `cgroupIPv6Enabled`.
pub fn cgroup_ipv6_enabled(spec: &InboundSpec, redirect: &RedirectPrefixes) -> bool {
    spec.local_ipv6 && redirect.v6.is_some()
}

/// E1: listener.go:113-130 for the cgroup data plane (`i.listeners.start(tcp, udp, true, ipv6)`).
pub fn cgroup_listener_plan(spec: &InboundSpec, ipv6: bool) -> ListenerPlan {
    ListenerPlan { enable_tcp: spec.enable_tcp, enable_udp: spec.enable_udp, enable_ipv4: true, enable_ipv6: ipv6 }
}

/// E2: `DefaultCgroupMapCapacity` / `CompactCgroupMapCapacity` (lifecycle_resources.go:17-20).
pub fn cgroup_map_capacity(android: bool) -> CgroupMapCapacity {
    if android {
        CgroupMapCapacity::COMPACT
    } else {
        CgroupMapCapacity::DEFAULT
    }
}

/// E2: the checks' inputs (lifecycle_resources.go:21-41).
pub fn cgroup_prepare_config(
    spec: &InboundSpec,
    redirect: &RedirectPrefixes,
    policy: &CompiledPolicy,
    capacity: CgroupMapCapacity,
    netns_cookie: u64,
) -> CgroupPrepareConfig {
    CgroupPrepareConfig {
        path: spec.data_planes.cgroup_path.clone(),
        redirect_ipv4: Some(redirect.v4),
        redirect_ipv6: redirect.v6.filter(|_| cgroup_ipv6_enabled(spec, redirect)),
        enable_ipv6: cgroup_ipv6_enabled(spec, redirect),
        enable_udp: spec.enable_udp,
        udp_timeout_ns: spec.udp_timeout,
        capacity: CgroupCapacity {
            tcp_redirect: capacity.tcp_redirect,
            udp_redirect: capacity.udp_redirect,
            udp_peer: capacity.udp_peer,
            udp_flow: capacity.udp_flow,
            socket_bypass: capacity.socket_bypass,
        },
        filter_netns: spec.filter_netns,
        netns_cookie,
        bypass_marks: spec
            .bypass_marks
            .iter()
            .map(|m| core_ebpf_tc::cgroup_prepare::MarkMatch { mark: m.mark, mask: m.mask })
            .collect(),
        uid_entries: policy.uid_entries.len(),
    }
}

/// E2: the second half's inputs (cgroup_backend.go:215-300 over the compiled policy).
pub fn cgroup_open_config(spec: &InboundSpec, ipv6: bool, policy: &CompiledPolicy, tgid: u32) -> CgroupOpenConfig {
    CgroupOpenConfig {
        enable_tcp: spec.enable_tcp,
        enable_udp: spec.enable_udp,
        enable_ipv6: ipv6,
        uid_entries: policy.uid_entries.len(),
        uid_default_bypass: policy.uid_default_bypass,
        local_bypass_ipv4: policy.local_initial_bypass.ipv4.len(),
        local_bypass_ipv6: policy.local_initial_bypass.ipv6.len(),
        local_bypass_ports: policy.local_bypass_port_entries.len(),
        local_force_ipv4: policy.local_force.ipv4.len(),
        local_force_ipv6: policy.local_force.ipv6.len(),
        self_bypass_tgid: tgid,
    }
}

/// E2: `prepareCgroupMaps`' request (cgroup_backend.go:292).
pub fn cgroup_map_request(capacity: CgroupMapCapacity, policy: &CompiledPolicy, self_bypass: bool) -> CgroupMapRequest {
    CgroupMapRequest {
        capacity,
        uid_entries: policy.uid_entries.len(),
        local_port_entries: policy.local_bypass_port_entries.len(),
        force_ipv4: policy.local_force.ipv4.len(),
        force_ipv6: policy.local_force.ipv6.len(),
        self_bypass,
    }
}

/// E3: `isCgroupRedirectAddress` (inbound.go): inside one of the selected redirect prefixes.
pub fn is_cgroup_redirect_address(redirect: &RedirectPrefixes, ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    redirect.v4.contains(&ip) || redirect.v6.is_some_and(|p| p.contains(&ip))
}

/// What E3 does with one connection.
#[derive(Debug, PartialEq, Eq)]
pub enum CgroupConnDecision {
    /// route to the original destination
    Route(OriginalDestination),
    /// close; `Some` is the line logged
    Close(Option<String>),
}

/// E3: inbound_connection.go:62-93 for a connection on the cgroup listeners.
pub fn cgroup_conn_decision(
    redirect: &RedirectPrefixes,
    local: SocketAddr,
    backend_present: bool,
    take: impl FnOnce(SocketAddr) -> Result<OriginalDestination, TcError>,
) -> CgroupConnDecision {
    if !is_cgroup_redirect_address(redirect, local.ip()) || !backend_present {
        return CgroupConnDecision::Close(None);
    }
    match take(local) {
        Ok(original) => CgroupConnDecision::Route(original),
        Err(e) if e.is_errno(libc::ENOENT) => CgroupConnDecision::Close(None),
        Err(e) => CgroupConnDecision::Close(Some(format!("lookup cgroup eBPF TCP original destination: {e}"))),
    }
}

/// What a cgroup connection needs from the inbound.
pub struct CgroupConnDeps {
    pub handler: Arc<dyn FlowHandler>,
    pub inbound: InboundInfo,
    pub backend: CurrentCgroupBackend,
    pub redirect: RedirectPrefixes,
    /// `i.tcpWarnings` (inbound_connection.go:78 `errorContext`), the TC path's limiter
    pub tcp_warning: Arc<core_ebpf_config::warning_limiter::WarningLimiter>,
    pub runtime: tokio::runtime::Handle,
}

impl CgroupConnDeps {
    /// E3 for one accepted connection (on a blocking thread: the take is a map syscall).
    pub fn new_connection(self: &Arc<Self>, conn: AcceptedConn) {
        let deps = self.clone();
        self.runtime.spawn_blocking(move || deps.route(conn));
    }

    fn route(&self, conn: AcceptedConn) {
        let backend = self.backend.get();
        let decision = cgroup_conn_decision(&self.redirect, conn.origin_destination, backend.is_some(), |local| {
            backend.as_ref().expect("present").take_original(PROTOCOL_TCP, local)
        });
        let original = match decision {
            CgroupConnDecision::Route(o) => o,
            CgroupConnDecision::Close(line) => {
                // inbound_connection.go:78: `i.tcpWarnings.errorContext(...)`
                if let Some(line) = line {
                    self.tcp_warning.error_context(&line, |l| tracing::error!("{l}"));
                }
                return;
            }
        };
        let stream = match tcp_stream(conn.fd) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("register cgroup eBPF TCP connection: {e}");
                return;
            }
        };
        let flow = cgroup_flow_meta(&self.inbound, conn.source, conn.origin_destination, &original);
        self.handler.handle_tcp(flow, Box::new(OwnedTcp::new(stream, None)));
    }
}

/// `routeMetadata(metadata, remote, original.Destination)` (routing_helpers.go:12-18).
pub fn cgroup_flow_meta(
    inbound: &InboundInfo,
    source: SocketAddr,
    local: SocketAddr,
    original: &OriginalDestination,
) -> FlowMeta {
    let mut inbound = inbound.clone();
    inbound.addr = Some(local);
    inbound.arrived = None;
    FlowMeta { network: Network::Tcp, inbound, src: source, dst: Address::from(original.destination), dscp: 0 }
}

fn tcp_stream(fd: OwnedFd) -> std::io::Result<tokio::net::TcpStream> {
    let std = std::net::TcpStream::from(fd);
    std.set_nonblocking(true)?;
    tokio::net::TcpStream::from_std(std)
}

/// The close hook of the cgroup listeners (`i.listeners.closeWithCleanup(unregisterListenerSockets)`).
pub struct CgroupListenersResource {
    pub listeners: CgroupListeners,
    pub self_bypass: Option<Arc<SelfBypass>>,
}

impl Resource for CgroupListenersResource {
    fn name(&self) -> &str {
        crate::executor::CGROUP_LISTENERS
    }
    fn close(&mut self) -> Result<(), String> {
        let registry = self.self_bypass.clone();
        let mut cleanup = |l: &ProdListener| match &registry {
            Some(r) => unregister_listener_socket(&**r, l.fd()),
            None => Ok(()),
        };
        lock(&self.listeners).close_with_cleanup(Some(&mut cleanup)).map_err(|e| e.message)
    }
}

/// [`CgroupDataPlaneStart`] over the kernel.
pub struct ProdCgroupStart<'a> {
    pub spec: &'a InboundSpec,
    pub redirect: RedirectPrefixes,
    pub policy: CompiledPolicy,
    pub listeners: CgroupListeners,
    pub current: CurrentCgroupBackend,
    pub self_bypass: Option<Arc<SelfBypass>>,
    pub conn: Arc<CgroupConnDeps>,
    /// the loader's bpffs directory, kept by the caller for the backend's life
    pub pins: &'a mut Option<ReplacementPinDir>,
    /// E5: the UDP path (only with UDP enabled)
    pub udp: Option<crate::cgroup_udp_packet::CgroupUdpStart>,
    pub netns_cookie: u64,
}

impl ProdCgroupStart<'_> {
    fn ipv6(&self) -> bool {
        cgroup_ipv6_enabled(self.spec, &self.redirect)
    }
}

impl CgroupDataPlaneStart for ProdCgroupStart<'_> {
    fn start_listeners(&mut self) -> Result<Box<dyn Resource>, String> {
        let plan = cgroup_listener_plan(self.spec, self.ipv6());
        let mut new = |network, ipv6, port| ProdListener::open_at(network, ipv6, port, host_listen_address(ipv6));
        let registry = self.self_bypass.clone();
        let mut register = |l: &ProdListener| match &registry {
            Some(r) => register_listener_socket(&**r, &[l.fd()]),
            None => Ok(()),
        };
        let started = lock(&self.listeners).start(plan, &mut new, Some(&mut register)).map_err(|e| e.message);
        // the hook owns whatever started, also on a failure part way (closeWithCleanup)
        let resource = Box::new(CgroupListenersResource {
            listeners: self.listeners.clone(),
            self_bypass: self.self_bypass.clone(),
        });
        started?;
        let set = lock(&self.listeners);
        for listener in [&set.tcp4, &set.tcp6].into_iter().flatten() {
            let Some(acceptor) = listener.acceptor() else { continue };
            let deps = self.conn.clone();
            spawn_accept_loop(acceptor, |line| tracing::error!("{line}"), move |c| deps.new_connection(c))
                .map_err(|e| e.to_string())?;
        }
        drop(set);
        // E5
        if let Some(udp) = &self.udp {
            crate::cgroup_udp_packet::start_cgroup_udp_loops(&self.listeners, &udp.deps, &udp.nat)?;
        }
        Ok(resource)
    }

    fn prepare_backend(&mut self) -> Result<Arc<dyn CgroupNetworkBackend>, String> {
        let capacity = cgroup_map_capacity(cfg!(target_os = "android"));
        let ipv6 = self.ipv6();
        let (map_fd, tgid) = match &self.self_bypass {
            Some(b) => (Some(b.prepared_map_fd().map_err(|e| e.to_string())?), b.direct_cgroup_tgid()),
            None => (None, 0),
        };
        // SAFETY: the self-bypass keeps its prepared map open for the listener's life.
        let map = map_fd.map(|fd| unsafe { BorrowedFd::borrow_raw(fd) });
        let pins = ReplacementPinDir::create().map_err(|e| e.message)?;
        let objects = core_ebpf_tc::prepare_prod::built_in_cgroup_object;
        let lpm = core_ebpf_tc::process_lpm_check;
        let mut kernel = core_ebpf_tc::cgroup_prepare_prod::ProdCgroupPrepareKernel::new(
            &objects,
            map,
            pins.path().to_owned(),
            cgroup_map_request(capacity, &self.policy, map.is_some()),
            &self.policy,
            &lpm,
        );
        let config = cgroup_prepare_config(self.spec, &self.redirect, &self.policy, capacity, self.netns_cookie);
        let open = cgroup_open_config(self.spec, ipv6, &self.policy, tgid);
        let backend =
            core_ebpf_tc::cgroup_prepare_prod::prepare_cgroup_backend(&mut kernel, &config, &open, Box::new(|| {}))
                .map_err(|e| e.message)?;
        *self.pins = Some(pins);
        self.current.set(Some(backend.clone()));
        Ok(backend)
    }

    fn selected_port(&self) -> u16 {
        lock(&self.listeners).selected_port()
    }

    fn load_programs(&mut self, port: u16) -> Result<(), String> {
        let backend = self.current.get().ok_or_else(|| TcError::closed().message)?;
        let pins = self.pins.as_ref().ok_or_else(|| TcError::closed().message)?.path().to_owned();
        let netns = if self.spec.filter_netns { self.netns_cookie } else { 0 };
        let bypass = self.self_bypass.as_deref().map(|b| b as &dyn core_ebpf_tc::cgroup_aya::CgroupSelfBypass);
        backend
            .load_programs(port, &core_ebpf_tc::prepare_prod::built_in_cgroup_object, pins, netns, bypass)
            .map_err(|e| e.message)
    }
}

/// E4: lifecycle_start.go:130-133 `cgroupBackend.Attach()` when there is a backend.
pub fn attach_cgroup_backend(current: &CurrentCgroupBackend) -> Result<(), String> {
    match current.get() {
        Some(b) => b.attach().map_err(|e| e.message),
        None => Ok(()),
    }
}

#[cfg(test)]
#[path = "cgroup_dataplane_tests.rs"]
mod tests;

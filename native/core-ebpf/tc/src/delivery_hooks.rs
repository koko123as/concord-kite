//! The delivery link's hook half (b.2 B2c-3, part 3): which programs carry frames across the
//! pair (native netkit, TCX, or clsact filters), the shared-redirect choice and its runtime
//! probe, the hooks' health and their release. [`IsolatedHooks`] is the
//! [`crate::delivery::DeliveryHooks`] of production.
//!
//! sing-ebpf @57b271b `runtime/tc_delivery_hooks.go` (all of it) and
//! `runtime/tc_redirect_peer_probe.go::{ordinaryRedirect (21-24), selectSharedRedirect (26-36),
//! probeSharedRedirect (38-60)}`; the probe itself (`probePeer`, 65-140: a program, a raw
//! socket and a reflected frame) is [`HookKernel::probe_peer`].
//!
//! Behaviour list (one test each, in `delivery_hooks_tests.rs`; `hk` = tc_delivery_hooks.go,
//! `pp` = tc_redirect_peer_probe.go):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | K1 | a netkit pair: hook selection `netkit` requested; the native attach (experiment off: no peer, no headroom) verified `netkit`/`attach`; on failure rejected `netkit`/`setup`/`netkit_hook_unavailable`, the hooks closed (a close error returns joined) and TCX tried | hk:27-58 |
//! | K2 | the experiment: peer asked → shared redirect probed first; a failed peer / headroom attach closes the hooks, rejects `bpf_redirect_peer`/`attach`/`netkit_peer_attach_failed`, verifies `bpf_redirect`/`fallback` and retries plain native | hk:31-48 |
//! | K3 | TCX: no return program is `TC eBPF program is unavailable`; return hook on the host ingress, delivery hook (the sk_lookup variant with a UDP lookup link) on the peer ingress inside the namespace; verified `tcx`/`attach`; on failure rejected `tcx`/`attach`/`tcx_hook_unavailable` and the hooks closed | hk:59-79 |
//! | K4 | clsact: clsact ensured, return filter `sb_tc_return`/0x5349, then in the namespace the delivery filter `sb_tc_deliver`/0x5346 (sk_lookup program with a UDP lookup link); verified `clsact`/`attach`; errors returned as they are | hk:80-100 |
//! | K5 | native attach: SOCKMAP listeners required (`native netkit requires registered SOCKMAP listeners`); the generation recorded; private lookup loaded for the peer index and attached to the namespace inside it (none is `missing private lookup link`); netkit programs loaded; primary (or, with peer, a TCX peer-ingress hook in the namespace) then peer hook; the UDP lookup link closed; headroom recorded; with UDP the lookup mode `private_sk_lookup`, no selection, no fallback | hk:103-161 |
//! | K6 | close: delivery then return hook, the private lookup link, the private lookup, the netkit programs one by one; the first error stops with the rest kept | hk:163-186 |
//! | K7 | `deliveryHookAttached`: none or a closed descriptor is not attached; an info error of a closed / gone link is not attached, others returned; attached means the same interface and attach type (netkit or TCX) | hk:188-210 |
//! | K8 | health: netkit needs the private lookup and its link (its info error returned), the delivery hook (TCX peer ingress at the peer with a peer redirect, else netkit primary at the host) and the peer hook reported at the peer; TCX: the return hook at the host, the delivery hook at the peer (namespace) | hk:212-257 |
//! | K9 | shared redirect: a veth pair probes; another pair takes `bpf_redirect` (`delivery_link`, verified) only when the backend requested a shared redirect | pp:21-36 |
//! | K10 | probe: nothing requested does nothing; a ready candidate is probed, its hook / filter released (`detach TC peer probe: <e>` on failure), verified `bpf_redirect_peer`/`runtime_probe` or rejected `redirect_peer_delivery_failed`; otherwise / then `bpf_redirect`/`fallback` | pp:38-60 |
//!
//! Decision (TCX, same as [`crate::dataplane_attach`], inferred): TCX attaches are not done in
//! this port, so [`HookKernel::attach_tcx`] of production fails and every non-netkit pair takes
//! the clsact path, recording `tcx_hook_unavailable` first, as Go does on a kernel without TCX.
//! The netkit path does not need TCX unless the (default-off) peer experiment is on.

use core_ebpf_selfbypass::selection::BackendSelection;

use crate::delivery::{
    in_namespace, DeliveryBackend, DeliveryHooks, DeliveryKernel, PairView, TC_RETURN_FILTER_HANDLE,
};
use crate::error::{join, KernelError};
use crate::TcError;

/// tc_dataplane.go:26 `tcDeliveryFilterHandle`
pub const TC_DELIVERY_FILTER_HANDLE: u16 = 0x5346;

/// Where a BPF link is attached (`AttachTCXIngress`, `AttachNetkitPrimary`, `AttachNetkitPeer`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachPoint {
    TcxIngress,
    NetkitPrimary,
    NetkitPeer,
}

/// `link.Info()`'s TCX / netkit part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HookLinkInfo {
    pub ifindex: u32,
    pub point: AttachPoint,
}

/// An owned kernel object: a BPF link, a loaded program or collection, or a TC filter.
pub trait HookResource: std::fmt::Debug {
    fn close(&mut self) -> Result<(), KernelError>;
    /// `FD()`: negative once closed.
    fn fd(&self) -> i32;
    /// `Info()`; `Ok(None)` for a link that is neither TCX nor netkit.
    fn info(&mut self) -> Result<Option<HookLinkInfo>, KernelError>;
    /// RD1/RD2 ([`crate::owner_resources`]): the programs and maps this object holds, as
    /// `DeliveryResources` reads them (runtime_resources.go:87-96); nothing for a link or filter.
    fn runtime_infos(&self) -> crate::owner_resources::OwnerInfos {
        crate::owner_resources::OwnerInfos::default()
    }
}

/// `Send`: the data plane holding it is handed to the interface loop's thread.
pub type Owned = Box<dyn HookResource + Send>;

/// The backend programs the hooks attach by descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookProgram {
    IsolatedReturn,
    /// `DeliveryIngressProgram(skLookup)`
    DeliveryIngress {
        sk_lookup: bool,
    },
    UdpSkLookup,
}

/// The kernel calls of the hook half (`link.Attach*`, the clsact filter helpers, the probe).
pub trait HookKernel: DeliveryKernel {
    fn attach_tcx(&mut self, ifindex: i32, program_fd: i32) -> Result<Owned, KernelError>;
    /// `link.AttachNetkit`: primary or peer.
    fn attach_netkit(&mut self, ifindex: i32, program_fd: i32, peer: bool) -> Result<Owned, KernelError>;
    /// `link.AttachNetNs(namespace, program)`; `Ok(None)` is a nil link.
    fn attach_netns(&mut self, program_fd: i32) -> Result<Option<Owned>, KernelError>;
    /// `ensureTCClsact`
    fn ensure_clsact(&mut self, ifindex: i32) -> Result<(), TcError>;
    /// `attachTCFilter(link, ingress, fd, name, handle, priority)`; closing it detaches.
    fn attach_filter(
        &mut self,
        ifindex: i32,
        program_fd: i32,
        name: &str,
        handle: u16,
        priority: u16,
    ) -> Result<Owned, TcError>;
    /// `tcFilterAttached`
    fn filter_attached(&mut self, ifindex: i32, name: &str, handle: u16, priority: u16) -> Result<bool, TcError>;
    /// `probePeer(priority)`: the probe's hook or filter goes into the given slots (the caller
    /// releases them).
    fn probe_peer(
        &mut self,
        pair: &PairView,
        priority: u16,
        return_hook: &mut Option<Owned>,
        return_filter: &mut Option<Owned>,
    ) -> Result<(), TcError>;
}

/// The backend calls of the hook half.
pub trait HookBackend: DeliveryBackend {
    /// the program's descriptor, `None` for a nil program
    fn program_fd(&self, program: HookProgram) -> Option<i32>;
    fn private_lookup_ready(&self) -> bool;
    /// `LoadPrivateLookup(peer index, generation)`: the collection; its `fd` is the
    /// `sing_ebpf_private_lookup` program's.
    fn load_private_lookup(&mut self, peer_index: u32, generation: u32) -> Result<Owned, TcError>;
    /// `LoadNetkitDeliveryPrograms(peer, reserved)`: [primary, peer]
    fn load_netkit_delivery_programs(&mut self, peer: bool, reserved: bool) -> Result<Vec<Owned>, TcError>;
    /// `SharedRedirectCandidate()`
    fn shared_redirect_candidate(&self) -> (BackendSelection, bool);
}

/// `tcDeliveryLink`'s hook fields.
#[derive(Debug, Default)]
pub struct IsolatedHooks {
    pub priority: u16,
    /// `netkitExperiment(d)`: (peer, headroom); off by default.
    pub experiment: (bool, bool),
    pub shared_redirect: BackendSelection,
    pub hook_selection: BackendSelection,
    pub delivery_hook: Option<Owned>,
    pub return_hook: Option<Owned>,
    pub netkit_programs: Vec<Owned>,
    pub private_lookup: Option<Owned>,
    pub private_lookup_link: Option<Owned>,
    pub private_generation: u32,
    pub reserved_headroom: bool,
    pub return_filter: Option<Owned>,
    pub filter: Option<Owned>,
    pub udp_lookup_link: Option<Owned>,
    /// the UDP lookup state change the native attach makes (`udpLookupSelection = nil`,
    /// `udpLookupMode = "private_sk_lookup"`, `udpLookupFallback = ""`); the link applies it.
    pub udp_private_lookup: bool,
}

fn kerr(e: KernelError) -> TcError {
    TcError::kernel(e.message)
}

fn io(e: &TcError) -> std::io::Error {
    std::io::Error::other(e.message.clone())
}

/// tc_dataplane.go:1049-1059 `closeOwned`
fn close_owned(slot: &mut Option<Owned>) -> Result<(), TcError> {
    if let Some(r) = slot.as_mut() {
        r.close().map_err(kerr)?;
        *slot = None;
    }
    Ok(())
}

/// K9: tc_redirect_peer_probe.go:21-24 `ordinaryRedirect`
pub fn ordinary_redirect(stage: &str) -> BackendSelection {
    BackendSelection {
        requested: "bpf_redirect".into(),
        probed: "unknown".into(),
        selected: "bpf_redirect".into(),
        stage: stage.into(),
        verified: true,
        ..Default::default()
    }
}

fn index(link: &Option<crate::delivery::DeliveryLinkInfo>) -> i32 {
    link.as_ref().map_or(0, |l| l.index)
}

fn kind(link: &Option<crate::delivery::DeliveryLinkInfo>) -> &str {
    link.as_ref().map_or("", |l| l.kind.as_str())
}

/// K7: tc_delivery_hooks.go:188-210 `deliveryHookAttached`
pub fn delivery_hook_attached(hook: &mut Option<Owned>, ifindex: i32, point: AttachPoint) -> Result<bool, TcError> {
    let Some(hook) = hook.as_mut() else {
        return Ok(false);
    };
    if hook.fd() < 0 {
        return Ok(false);
    }
    match hook.info() {
        Err(e) if matches!(e.errno, Some(libc::EBADF | libc::EBADFD | libc::ENODEV | libc::ENOENT)) => Ok(false),
        Err(e) => Err(kerr(e)),
        Ok(None) => Ok(false),
        Ok(Some(info)) => Ok(info.ifindex == ifindex as u32 && info.point == point),
    }
}

impl IsolatedHooks {
    pub fn new(priority: u16) -> Self {
        IsolatedHooks { priority, ..Default::default() }
    }

    /// K6: tc_delivery_hooks.go:163-186 `closeDeliveryHooks`
    pub fn close_hooks(&mut self) -> Result<(), TcError> {
        close_owned(&mut self.delivery_hook)?;
        close_owned(&mut self.return_hook)?;
        close_owned(&mut self.private_lookup_link)?;
        if let Some(mut c) = self.private_lookup.take() {
            // Collection.Close reports nothing
            let _ = c.close();
        }
        while let Some(p) = self.netkit_programs.first_mut() {
            p.close().map_err(kerr)?;
            self.netkit_programs.remove(0);
        }
        Ok(())
    }

    /// K10: tc_redirect_peer_probe.go:38-60 `probeSharedRedirect`
    pub fn probe_shared_redirect<K: HookKernel, B: HookBackend>(
        &mut self,
        pair: &PairView,
        kernel: &mut K,
        backend: &mut B,
    ) -> Result<(), TcError> {
        let (mut state, ready) = backend.shared_redirect_candidate();
        if state.requested.is_empty() {
            return Ok(());
        }
        if ready {
            let probe = kernel.probe_peer(pair, self.priority, &mut self.return_hook, &mut self.return_filter);
            // Never publish the pair or install the return hook over a live probe.
            let release = join([close_owned(&mut self.return_hook).err(), close_owned(&mut self.return_filter).err()]);
            if let Some(e) = release {
                return Err(e.cause("detach TC peer probe"));
            }
            match probe {
                Ok(()) => {
                    state.verify("bpf_redirect_peer", "runtime_probe");
                    self.shared_redirect = state;
                    return Ok(());
                }
                Err(e) => {
                    state.reject("bpf_redirect_peer", "runtime_probe", "redirect_peer_delivery_failed", Some(&io(&e)))
                }
            }
        }
        state.verify("bpf_redirect", "fallback");
        self.shared_redirect = state;
        Ok(())
    }

    /// K5: tc_delivery_hooks.go:103-161 `attachNativeDelivery`
    fn attach_native_delivery<K: HookKernel, B: HookBackend>(
        &mut self,
        pair: &PairView,
        kernel: &mut K,
        backend: &mut B,
        peer: bool,
        reserved: bool,
    ) -> Result<(), TcError> {
        if !backend.private_lookup_ready() {
            return Err(TcError::kernel("native netkit requires registered SOCKMAP listeners"));
        }
        self.private_generation = backend.network_generation();
        let delivery_index = index(&pair.delivery);
        let redirect_index = index(&pair.redirect);
        let lookup = backend.load_private_lookup(delivery_index as u32, self.private_generation)?;
        let lookup_fd = lookup.fd();
        self.private_lookup = Some(lookup);
        in_namespace(kernel, |k| match k.attach_netns(lookup_fd).map_err(kerr)? {
            None => Err(TcError::kernel("missing private lookup link")),
            Some(l) => {
                self.private_lookup_link = Some(l);
                Ok(())
            }
        })?;
        let programs = backend.load_netkit_delivery_programs(peer, reserved)?;
        let (primary, peer_fd) = (programs[0].fd(), programs[1].fd());
        self.netkit_programs = programs;
        if peer {
            // Every frame, including ordinary redirects, must pass the same magic/mark gate
            // exactly once. Move it to private ingress.
            self.delivery_hook = Some(in_namespace(kernel, |k| k.attach_tcx(delivery_index, primary).map_err(kerr))?);
        } else {
            self.delivery_hook = Some(kernel.attach_netkit(redirect_index, primary, false).map_err(kerr)?);
        }
        self.return_hook = Some(kernel.attach_netkit(redirect_index, peer_fd, true).map_err(kerr)?);
        close_owned(&mut self.udp_lookup_link)?;
        self.reserved_headroom = reserved;
        if backend.udp_enabled() {
            self.udp_private_lookup = true;
        }
        Ok(())
    }

    /// K1-K4: tc_delivery_hooks.go:27-101 `attachIsolatedHooks`
    pub fn attach<K: HookKernel, B: HookBackend>(
        &mut self,
        pair: &PairView,
        kernel: &mut K,
        backend: &mut B,
    ) -> Result<(), TcError> {
        self.hook_selection =
            BackendSelection { requested: "tcx".into(), probed: "unknown".into(), ..Default::default() };
        if kind(&pair.redirect) == "netkit" {
            self.hook_selection.requested = "netkit".into();
            let (mut peer, reserved) = self.experiment;
            if peer {
                self.probe_shared_redirect(pair, kernel, backend)?;
                peer = self.shared_redirect.selected == "bpf_redirect_peer";
            }
            let mut r = self.attach_native_delivery(pair, kernel, backend, peer, reserved);
            if let Err(e) = &r {
                if peer || reserved {
                    if let Err(close) = self.close_hooks() {
                        return Err(join([Some(e.clone()), Some(close)]).unwrap());
                    }
                    if peer {
                        self.shared_redirect.reject(
                            "bpf_redirect_peer",
                            "attach",
                            "netkit_peer_attach_failed",
                            Some(&io(e)),
                        );
                        self.shared_redirect.verify("bpf_redirect", "fallback");
                    }
                    r = self.attach_native_delivery(pair, kernel, backend, false, false);
                }
            }
            match r {
                Ok(()) => {
                    self.hook_selection.verify("netkit", "attach");
                    return Ok(());
                }
                Err(e) => {
                    self.hook_selection.reject("netkit", "setup", "netkit_hook_unavailable", Some(&io(&e)));
                    if let Err(close) = self.close_hooks() {
                        return Err(join([Some(e), Some(close)]).unwrap());
                    }
                }
            }
        }
        let Some(return_fd) = backend.program_fd(HookProgram::IsolatedReturn) else {
            return Err(TcError::kernel("TC eBPF program is unavailable"));
        };
        let (redirect_index, delivery_index) = (index(&pair.redirect), index(&pair.delivery));
        let sk_lookup = self.udp_lookup_link.is_some();
        let tcx = (|| {
            self.return_hook = Some(kernel.attach_tcx(redirect_index, return_fd).map_err(kerr)?);
            let fd = backend.program_fd(HookProgram::DeliveryIngress { sk_lookup }).unwrap_or(-1);
            self.delivery_hook = Some(in_namespace(kernel, |k| k.attach_tcx(delivery_index, fd).map_err(kerr))?);
            Ok(())
        })();
        match tcx {
            Ok(()) => {
                self.hook_selection.verify("tcx", "attach");
                return Ok(());
            }
            Err(e) => {
                self.hook_selection.reject("tcx", "attach", "tcx_hook_unavailable", Some(&io(&e)));
                if let Err(close) = self.close_hooks() {
                    return Err(join([Some(e), Some(close)]).unwrap());
                }
            }
        }
        kernel.ensure_clsact(redirect_index)?;
        self.return_filter = Some(kernel.attach_filter(
            redirect_index,
            return_fd,
            "sb_tc_return",
            TC_RETURN_FILTER_HANDLE,
            self.priority,
        )?);
        let priority = self.priority;
        let fd = backend.program_fd(HookProgram::DeliveryIngress { sk_lookup }).unwrap_or(-1);
        let r = in_namespace(kernel, |k| {
            k.ensure_clsact(delivery_index)?;
            self.filter =
                Some(k.attach_filter(delivery_index, fd, "sb_tc_deliver", TC_DELIVERY_FILTER_HANDLE, priority)?);
            Ok(())
        });
        if r.is_ok() {
            self.hook_selection.verify("clsact", "attach");
        }
        r
    }

    /// K8: tc_delivery_hooks.go:212-257 `isolatedHooksHealthy`
    pub fn hooks_healthy<K: HookKernel>(&mut self, pair: &PairView, kernel: &mut K) -> Result<bool, TcError> {
        let (redirect_index, delivery_index) = (index(&pair.redirect), index(&pair.delivery));
        if self.hook_selection.selected == "netkit" {
            if self.private_lookup.is_none() {
                return Ok(false);
            }
            match self.private_lookup_link.as_mut() {
                None => return Ok(false),
                Some(l) => {
                    l.info().map_err(kerr)?;
                }
            }
            let ok = if self.shared_redirect.selected == "bpf_redirect_peer" {
                delivery_hook_attached(&mut self.delivery_hook, delivery_index, AttachPoint::TcxIngress)?
            } else {
                delivery_hook_attached(&mut self.delivery_hook, redirect_index, AttachPoint::NetkitPrimary)?
            };
            if !ok {
                return Ok(false);
            }
            // BPF_LINK_CREATE targets the primary, but link info identifies the resolved peer
            // device for a peer hook.
            return delivery_hook_attached(&mut self.return_hook, delivery_index, AttachPoint::NetkitPeer);
        }
        if !delivery_hook_attached(&mut self.return_hook, redirect_index, AttachPoint::TcxIngress)? {
            return Ok(false);
        }
        in_namespace(kernel, |_| {
            delivery_hook_attached(&mut self.delivery_hook, delivery_index, AttachPoint::TcxIngress)
        })
    }
}

impl<K: HookKernel, B: HookBackend> DeliveryHooks<K, B> for IsolatedHooks {
    fn attach_udp_lookup(&mut self, kernel: &mut K, backend: &B) -> Result<(), KernelError> {
        // only called when the backend reported the program (iso:163-173)
        let fd = backend.program_fd(HookProgram::UdpSkLookup).unwrap_or(-1);
        match kernel.attach_netns(fd)? {
            Some(l) => {
                self.udp_lookup_link = Some(l);
                Ok(())
            }
            None => Ok(()),
        }
    }
    fn udp_lookup_attached(&self) -> bool {
        self.udp_lookup_link.is_some()
    }
    fn udp_lookup_info(&mut self) -> Result<(), KernelError> {
        match self.udp_lookup_link.as_mut() {
            Some(l) => l.info().map(|_| ()),
            None => Ok(()),
        }
    }
    fn close_udp_lookup(&mut self) -> Result<(), KernelError> {
        if let Some(l) = self.udp_lookup_link.as_mut() {
            l.close()?;
            self.udp_lookup_link = None;
        }
        Ok(())
    }
    fn select_shared_redirect(&mut self, link: &PairView, kernel: &mut K, backend: &mut B) -> Result<(), TcError> {
        if kind(&link.redirect) == "veth" && kind(&link.delivery) == "veth" {
            return self.probe_shared_redirect(link, kernel, backend);
        }
        // Native delivery requires the netkit primary unless the experiment moves its gate to
        // private ingress during attachment.
        if !backend.shared_redirect_candidate().0.requested.is_empty() {
            self.shared_redirect = ordinary_redirect("delivery_link");
        }
        Ok(())
    }
    fn peer_redirect(&self) -> bool {
        self.shared_redirect.selected == "bpf_redirect_peer"
    }
    fn private_udp_lookup(&self) -> bool {
        self.udp_private_lookup
    }
    fn attach_isolated_hooks(&mut self, link: &PairView, kernel: &mut K, backend: &mut B) -> Result<(), TcError> {
        self.attach(link, kernel, backend)
    }
    fn clsact(&self) -> bool {
        self.hook_selection.selected == "clsact"
    }
    fn private_lookup_attached(&self) -> bool {
        self.private_lookup_link.is_some()
    }
    fn private_generation(&self) -> Option<u32> {
        self.private_lookup.as_ref().map(|_| self.private_generation)
    }
    fn native_hooks_healthy(&mut self, link: &PairView, kernel: &mut K) -> Result<bool, TcError> {
        self.hooks_healthy(link, kernel)
    }
    fn return_filter_attached(&mut self, link: &PairView, kernel: &mut K) -> Result<bool, TcError> {
        kernel.filter_attached(index(&link.redirect), "sb_tc_return", TC_RETURN_FILTER_HANDLE, self.priority)
    }
    fn delivery_filter_attached(&mut self, link: &PairView, kernel: &mut K) -> Result<bool, TcError> {
        kernel.filter_attached(index(&link.delivery), "sb_tc_deliver", TC_DELIVERY_FILTER_HANDLE, self.priority)
    }
    fn attach_return_filter(&mut self, link: &PairView, kernel: &mut K, backend: &mut B) -> Result<(), TcError> {
        let fd = backend.program_fd(HookProgram::IsolatedReturn).unwrap_or(-1);
        let i = index(&link.redirect);
        kernel.ensure_clsact(i)?;
        self.return_filter =
            Some(kernel.attach_filter(i, fd, "sb_tc_return", TC_RETURN_FILTER_HANDLE, self.priority)?);
        Ok(())
    }
    fn attach_delivery_filter(&mut self, link: &PairView, kernel: &mut K, backend: &mut B) -> Result<(), TcError> {
        let sk_lookup = self.udp_lookup_link.is_some();
        let fd = backend.program_fd(HookProgram::DeliveryIngress { sk_lookup }).unwrap_or(-1);
        let i = index(&link.delivery);
        kernel.ensure_clsact(i)?;
        self.filter = Some(kernel.attach_filter(i, fd, "sb_tc_deliver", TC_DELIVERY_FILTER_HANDLE, self.priority)?);
        Ok(())
    }
    fn close_delivery_hooks(&mut self) -> Result<(), TcError> {
        self.close_hooks()
    }
    fn detach_return_filter(&mut self, _: &mut K) -> Result<(), TcError> {
        close_owned(&mut self.return_filter)
    }
    fn delivery_filter_owned(&self) -> bool {
        self.filter.is_some()
    }
    fn detach_delivery_filter(&mut self, _: &mut K) -> Result<(), TcError> {
        close_owned(&mut self.filter)
    }
    fn is_closed(&self) -> bool {
        self.filter.is_none()
            && self.return_filter.is_none()
            && self.delivery_hook.is_none()
            && self.return_hook.is_none()
            && self.netkit_programs.is_empty()
            && self.private_lookup.is_none()
            && self.private_lookup_link.is_none()
            && self.udp_lookup_link.is_none()
    }
}

#[cfg(test)]
#[path = "delivery_hooks_tests.rs"]
mod tests;

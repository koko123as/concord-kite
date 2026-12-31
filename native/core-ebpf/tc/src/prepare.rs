//! `prepareTC`'s object-load decisions as pure functions (sing-ebpf @57b271b): which programs one
//! load attempt selects (`loadTCResources`, tc.go:526-560 and the optional `sk_lookup`, 581-595),
//! the retry order over the storage / legacy-TCP / SOCKMAP variants (`selectTCResources`,
//! selection.go:17-46) and the shared-ingress `bpf_redirect_peer` retry
//! (`loadTCIngressPrograms`, tc_redirect.go:22-44).
//!
//! The kernel effects (creating maps, loading programs) are the caller's closures; these functions
//! only decide what is tried, in which order, and what each failure records. The map side of an
//! attempt is `core-ebpf-loader::plan::tc_maps`.

/// tc.go:19-28 program slots (`tcProgram*`), the index into the backend's program table.
pub mod slot {
    pub const LOCAL_EGRESS_ETHERNET: usize = 0;
    pub const LOCAL_EGRESS_RAW_IP: usize = 1;
    pub const SHARED_INGRESS_ETHERNET: usize = 2;
    pub const SHARED_INGRESS_RAW_IP: usize = 3;
    pub const DELIVERY_INGRESS: usize = 4;
    pub const DELIVERY_INGRESS_SK_LOOKUP: usize = 5;
    pub const UDP_SK_LOOKUP: usize = 6;
    pub const ISOLATED_RETURN: usize = 7;
    /// `tcProgramCount`
    pub const COUNT: usize = 8;
}

/// program_name.go:39-49 kernel program names.
pub mod kernel_name {
    pub const TC_LOCAL_ETHERNET: &str = "sb_tc_local_l2";
    pub const TC_LOCAL_RAW_IP: &str = "sb_tc_local_l3";
    pub const TC_SHARED_ETHERNET: &str = "sb_tc_share_l2";
    pub const TC_SHARED_RAW_IP: &str = "sb_tc_share_l3";
    pub const TC_DELIVERY: &str = "sb_tc_deliver";
    pub const TC_DELIVERY_SK_LOOKUP: &str = "sb_tc_sklup";
    pub const UDP_SK_LOOKUP: &str = "sb_udp_lookup";
    /// tc.go:560 (a literal there)
    pub const TC_RETURN: &str = "sb_tc_return";
}

/// tc_redirect.go:14 `sharedPeerSection`.
pub const SHARED_PEER_SECTION: &str = "classifier/shared_ingress_ethernet_peer";
/// The section `loadTCIngressPrograms` swaps for [`SHARED_PEER_SECTION`].
pub const SHARED_ISOLATED_SECTION: &str = "classifier/shared_ingress_ethernet_isolated";

/// `loader.go::programSelection` with the slot it fills.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcProgramSelection {
    pub slot: usize,
    pub section: String,
    pub kernel_name: &'static str,
}

/// The `TCConfig` switches program selection reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcProgramInputs {
    pub enable_local: bool,
    pub enable_shared: bool,
    pub track_process: bool,
    pub enable_tcp: bool,
    pub enable_udp: bool,
}

/// tc.go:526-560: the programs one attempt loads, in load order. `legacy_tcp` and `sockmap` are
/// the attempt's (see [`select_tc_resources`]).
pub fn tc_program_selections(i: &TcProgramInputs, legacy_tcp: bool, sockmap: bool) -> Vec<TcProgramSelection> {
    let sel = |slot, section: String, kernel_name| TcProgramSelection { slot, section, kernel_name };
    let mut out = Vec::with_capacity(slot::COUNT);
    if i.enable_local {
        let (mut ethernet, mut raw_ip) = (
            "classifier/local_egress_ethernet_isolated".to_owned(),
            "classifier/local_egress_raw_ip_isolated".to_owned(),
        );
        if i.track_process {
            ethernet.push_str("_process");
            raw_ip.push_str("_process");
        }
        out.push(sel(slot::LOCAL_EGRESS_ETHERNET, ethernet, kernel_name::TC_LOCAL_ETHERNET));
        out.push(sel(slot::LOCAL_EGRESS_RAW_IP, raw_ip, kernel_name::TC_LOCAL_RAW_IP));
    }
    if i.enable_shared {
        out.push(sel(slot::SHARED_INGRESS_ETHERNET, SHARED_ISOLATED_SECTION.into(), kernel_name::TC_SHARED_ETHERNET));
        out.push(sel(
            slot::SHARED_INGRESS_RAW_IP,
            "classifier/shared_ingress_raw_ip_isolated".into(),
            kernel_name::TC_SHARED_RAW_IP,
        ));
    }
    let mut delivery = "classifier/isolated_delivery".to_owned();
    let mut delivery_sk_lookup = "classifier/isolated_delivery_sk_lookup".to_owned();
    // tc.go:541-551, first match wins
    if !i.enable_tcp && sockmap {
        delivery.push_str("_udp");
        delivery_sk_lookup.push_str("_udp");
    } else if !i.enable_tcp {
        delivery.push_str("_udp_direct");
    } else if legacy_tcp && sockmap && i.enable_udp {
        delivery.push_str("_legacy");
    } else if legacy_tcp {
        delivery.push_str("_direct");
    }
    out.push(sel(slot::DELIVERY_INGRESS, delivery, kernel_name::TC_DELIVERY));
    if i.enable_udp && sockmap {
        out.push(sel(slot::DELIVERY_INGRESS_SK_LOOKUP, delivery_sk_lookup, kernel_name::TC_DELIVERY_SK_LOOKUP));
    }
    out.push(sel(slot::ISOLATED_RETURN, "classifier/isolated_return".into(), kernel_name::TC_RETURN));
    out
}

/// tc.go:581-595: the optional UDP `sk_lookup` program, loaded on its own after the attempt
/// succeeded, only with UDP and SOCKMAP. Its failure rejects `udp_sk_lookup` and keeps the backend.
pub fn tc_optional_sk_lookup(i: &TcProgramInputs, sockmap: bool) -> Option<TcProgramSelection> {
    (i.enable_udp && sockmap).then(|| TcProgramSelection {
        slot: slot::UDP_SK_LOOKUP,
        section: "sk_lookup".into(),
        kernel_name: kernel_name::UDP_SK_LOOKUP,
    })
}

/// tc.go:592: the rejection recorded when the optional `sk_lookup` fails to load.
pub const OPTIONAL_SK_LOOKUP_REJECTION: Rejection = Rejection {
    name: "udp_sk_lookup",
    candidate: "sk_lookup",
    stage: "object_load",
    reason: "sk_lookup_program_load_failed",
};

/// One `rejectBackend(states, name, candidate, stage, reason, err)` call (selection.go:51).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rejection {
    pub name: &'static str,
    pub candidate: &'static str,
    pub stage: &'static str,
    pub reason: &'static str,
}

const fn rej(name: &'static str, candidate: &'static str, reason: &'static str) -> Rejection {
    Rejection { name, candidate, stage: "object_load", reason }
}

/// The variant an attempt loads: `(legacy_tcp, storage, sockmap)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcAttempt {
    pub legacy_tcp: bool,
    pub storage: bool,
    pub sockmap: bool,
}

/// selection.go:17-46 `selectTCResources`: try `load` from the requested variant and, on each
/// failure, record the rejections and step down — storage off first, then legacy TCP (storage
/// back to what was asked), then no SOCKMAP (legacy TCP, storage back again) — until an attempt
/// succeeds or none is left, which returns the last error. `reject(r, err)` is `rejectBackend`;
/// the `udp_sk_lookup` rejection on the SOCKMAP step carries no error (selection.go:37).
pub fn select_tc_resources<T, E>(
    requested: TcAttempt,
    mut load: impl FnMut(TcAttempt) -> Result<T, E>,
    mut reject: impl FnMut(Rejection, Option<&E>),
) -> Result<(T, TcAttempt), E> {
    let preferred_storage = requested.storage;
    let mut a = requested;
    loop {
        let err = match load(a) {
            Ok(t) => return Ok((t, a)),
            Err(e) => e,
        };
        if a.storage {
            reject(rej("self_visibility", "sk_storage", "tc_storage_object_load_failed"), Some(&err));
            a.storage = false;
        } else if !a.legacy_tcp {
            reject(rej("tcp_listener", "sockmap", "tcp_sockmap_object_load_failed"), Some(&err));
            a.legacy_tcp = true;
            a.storage = preferred_storage;
        } else if a.sockmap {
            reject(rej("tcp_listener", "sockmap", "tcp_sockmap_unavailable"), Some(&err));
            reject(rej("udp_listener", "sockmap", "udp_sockmap_unavailable"), Some(&err));
            reject(rej("udp_sk_lookup", "sk_lookup", "sockmap_unavailable"), None);
            a = TcAttempt { sockmap: false, legacy_tcp: true, storage: preferred_storage };
        } else {
            return Err(err);
        }
    }
}

/// What `loadTCIngressPrograms` records under `shared_redirect` (tc_redirect.go:27-41): the
/// `bpf_redirect_peer` probe and, when the peer variant was tried and refused, its rejection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedRedirectState {
    /// "pass" / "fail"
    pub probed: &'static str,
    /// "probe" / "object_load"
    pub stage: &'static str,
    /// "redirect_peer_unavailable" (probe failed) or "redirect_peer_load_failed" (peer load failed).
    pub fallback_reason: Option<&'static str>,
    /// The peer object's load error, when that is why it fell back.
    pub load_error: Option<String>,
}

impl SharedRedirectState {
    /// tc_redirect.go:28-40: the `BackendSelection` this state is in Go (`Requested:
    /// "bpf_redirect_peer"`, a failed peer load rejected at `object_load`).
    pub fn to_selection(&self) -> core_ebpf_selfbypass::selection::BackendSelection {
        let mut s = core_ebpf_selfbypass::selection::BackendSelection {
            requested: "bpf_redirect_peer".into(),
            probed: self.probed.into(),
            stage: self.stage.into(),
            ..Default::default()
        };
        match (&self.load_error, self.fallback_reason) {
            (Some(e), _) => s.reject(
                "bpf_redirect_peer",
                "object_load",
                "redirect_peer_load_failed",
                Some(&std::io::Error::other(e.clone())),
            ),
            (None, Some(reason)) => s.fallback_reason = reason.into(),
            (None, None) => {}
        }
        s
    }

    /// tc_redirect.go:46-48 `peerProgramLoaded`.
    pub fn peer_program_loaded(&self) -> bool {
        self.probed == "pass" && self.fallback_reason.is_none()
    }
}

/// tc_redirect.go:22-44 `loadTCIngressPrograms`. Only when the selection holds the shared
/// isolated Ethernet program: probe `bpf_redirect_peer`; on a pass load once with
/// [`SHARED_PEER_SECTION`] in its place and keep that on success; otherwise (probe failed or the
/// peer load failed) load the plain selection. The returned state is `None` when there is no
/// shared Ethernet program (nothing recorded). The plain load's error is the result's.
pub fn load_tc_ingress_programs<T, E: std::fmt::Display>(
    programs: &[TcProgramSelection],
    probe_redirect_peer: impl FnOnce() -> bool,
    mut load: impl FnMut(&[TcProgramSelection]) -> Result<T, E>,
) -> (Result<T, E>, Option<SharedRedirectState>) {
    let Some(index) = programs.iter().position(|p| p.section == SHARED_ISOLATED_SECTION) else {
        return (load(programs), None);
    };
    let mut state = SharedRedirectState { probed: "fail", stage: "probe", fallback_reason: None, load_error: None };
    if probe_redirect_peer() {
        state.probed = "pass";
        state.stage = "object_load";
        let mut peer = programs.to_vec();
        peer[index].section = SHARED_PEER_SECTION.into();
        match load(&peer) {
            Ok(t) => return (Ok(t), Some(state)),
            Err(e) => {
                state.fallback_reason = Some("redirect_peer_load_failed");
                state.load_error = Some(e.to_string());
            }
        }
    } else {
        state.fallback_reason = Some("redirect_peer_unavailable");
    }
    (load(programs), Some(state))
}

/// tc_netns.go:19-37 `prepareTCNetnsFilter`: 0 when disabled; otherwise the classifier helper
/// must be there (`probe`), a non-zero listener cookie is used as given, and only then is the
/// process's own cookie read (`read`), which must not be 0. Errors are `E.Cause(err, msg)`,
/// i.e. `"<msg>: <err>"`. The guard itself goes into the local egress programs at load
/// (`withTCNetnsFilter`, loader `Plan::tc_netns_cookie`).
pub fn prepare_tc_netns_filter(
    enabled: bool,
    listener_cookie: u64,
    probe: impl FnOnce() -> Result<(), String>,
    read: impl FnOnce() -> Result<u64, String>,
) -> Result<u64, crate::TcError> {
    let fail = |msg: &str, err: String| crate::TcError::new(crate::TcErrorKind::Kernel, format!("{msg}: {err}"));
    if !enabled {
        return Ok(0);
    }
    probe().map_err(|e| {
        fail("TC netns filter requires bpf_get_netns_cookie for classifier programs (Linux 5.7+ or a backport)", e)
    })?;
    if listener_cookie != 0 {
        return Ok(listener_cookie);
    }
    let cookie = read().map_err(|e| fail("TC netns filter requires SO_NETNS_COOKIE", e))?;
    if cookie == 0 {
        return Err(crate::TcError::new(
            crate::TcErrorKind::Kernel,
            "TC netns filter received a zero network namespace cookie",
        ));
    }
    Ok(cookie)
}

/// cgroup_netns.go:26-36 `currentNetnsCookie`: `SO_NETNS_COOKIE` of a fresh UDP socket (IPv6 when
/// the kernel has no IPv4); a socket error is `"create netns cookie socket: <err>"`, a getsockopt
/// error the bare errno text, as Go's.
pub fn current_netns_cookie() -> Result<u64, String> {
    const SO_NETNS_COOKIE: libc::c_int = 71;
    // SAFETY: plain socket(2); closed below.
    let mut fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if e == libc::EAFNOSUPPORT || e == libc::EPROTONOSUPPORT {
            // SAFETY: as above.
            fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        }
    }
    if fd < 0 {
        let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(format!(
            "create netns cookie socket: {}",
            crate::assignment_store::errno_text(core_ebpf_maps::Errno(e))
        ));
    }
    let mut cookie: u64 = 0;
    let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
    // SAFETY: cookie and len outlive the call; fd is ours.
    let r = unsafe {
        libc::getsockopt(fd, libc::SOL_SOCKET, SO_NETNS_COOKIE, &mut cookie as *mut u64 as *mut libc::c_void, &mut len)
    };
    let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    // SAFETY: closing the descriptor opened above.
    unsafe { libc::close(fd) };
    if r < 0 {
        return Err(crate::assignment_store::errno_text(core_ebpf_maps::Errno(e)));
    }
    Ok(cookie)
}

#[cfg(test)]
mod tests;

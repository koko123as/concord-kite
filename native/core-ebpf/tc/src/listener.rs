//! The TC backend's listener lookup state (b.2 B2-H part 2): which listeners sit in the
//! `tc_listener_sockets` SOCKMAP and which are found by port, the lookup-mode vocabulary the
//! delivery link and diagnostics read, and the readiness checks of the private-namespace paths.
//!
//! sing-ebpf @57b271b `internal/core/tc.go`: the backend fields (202-239) and their initial
//! values in `prepareTC` (418, 440-449), `RegisterTCPListener` (795-836), `RegisterUDPListener`
//! (843-880), `UDPListenerLookupMode` (885-926), `UDPSKLookupReady` (928-940), `UDPEnabled`
//! (945-952), `useDirectTCPListenersLocked` (954-980, its program reload is the caller's
//! closure), `TCPListenerLookupMode` (982-1011), `PrivateLookupReady` (1351-1366);
//! `selection.go:51-58` `rejectBackend`.
//!
//! Behaviour list (one test each, in `listener_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | L1 | initial state: TCP map = TCP && !legacy && sockmap, UDP map = UDP && sockmap; enabled families IPv4 = proto && IPv4, IPv6 = proto && (local or shared IPv6); every mode unregistered | tc.go:418, 440-449, 783 |
//! | L2 | TCP register: no TCP map is a no-op; a negative fd `invalid TC eBPF listener socket`; an unusable backend its error; key TCP4 / TCP6 = fd; success records in-SOCKMAP | tc.go:795-811, 834 |
//! | L3 | an MPTCP listener: its slot deleted (ENOENT / EINVAL ignored, else `unregister previous TC eBPF TCP listener: <e>`), mode by-port, `tcp_listener` rejected `sockmap`/`socket_protocol`/`mptcp_listener` | tc.go:812-821 |
//! | L4 | TCP update failure: `register TC eBPF TCP listener: <e>`; with EOPNOTSUPP while no program is exposed and the backend is disabled, the direct-listener reload is tried: loaded → TCP map off, `tcp_listener` rejected `sockmap`/`registration`/`tcp_sockmap_registration_failed`, nil (a close error of the replaced programs joins the register error); reload failed → both errors joined | tc.go:822-833, 954-980 |
//! | L5 | UDP register: no UDP map no-op; negative fd `invalid TC eBPF UDP listener socket`; unusable backend its error; no listener map → UDP map off, that family by-port, `udp_listener` rejected `sockmap`/`registration`/`udp_listener_map_unavailable`; update failure → slot deleted (error ignored), by-port, rejected `udp_sockmap_registration_failed` with the error, nil; success in-SOCKMAP | tc.go:843-880 |
//! | L6 | UDP lookup mode: no UDP flag `""`; no UDP map `direct`; over enabled families: by-port + in-SOCKMAP `mixed`, by-port `direct`, unregistered `direct`, else `sockmap` | tc.go:891-926 |
//! | L7 | TCP lookup mode: no TCP map `direct`; over both slots (enabled or not): `mixed`, `direct`, else `sockmap` | tc.go:988-1011 |
//! | L8 | UDP sk_lookup ready: runtime open, the program loaded, every enabled UDP family in the SOCKMAP and at least one enabled | tc.go:928-940 |
//! | L9 | private lookup ready: runtime open, every enabled TCP / UDP family with its map and in the SOCKMAP, and the control has TCP or UDP | tc.go:1351-1366 |

use core_ebpf_selfbypass::selection::BackendSelections;

use crate::error::{join, KernelError};
use crate::TcError;

/// tc.go:783-785
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ListenerMode {
    #[default]
    Unregistered,
    InSockmap,
    ByPort,
}

/// tc.go:101-104 the `tc_listener_sockets` keys
pub const TC_LISTENER_TCP4: u32 = 0;
pub const TC_LISTENER_TCP6: u32 = 1;
pub const TC_LISTENER_UDP4: u32 = 2;
pub const TC_LISTENER_UDP6: u32 = 3;

/// The `tc_listener_sockets` SOCKMAP (`updateMap` / `deleteMap`, raw errno errors).
pub trait ListenerMap {
    fn update(&mut self, key: u32, fd: u32) -> Result<(), KernelError>;
    fn delete(&mut self, key: u32) -> Result<(), KernelError>;
}

/// What `prepareTC` decides the listener fields from.
#[derive(Debug, Clone, Copy, Default)]
pub struct ListenerInputs {
    pub enable_tcp: bool,
    pub enable_udp: bool,
    pub enable_ipv4: bool,
    /// `EnableLocalIPv6 || EnableSharedIPv6`
    pub enable_ipv6: bool,
    pub legacy_tcp: bool,
    pub sockmap: bool,
}

/// The listener fields of `TCBackend`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TcListenerState {
    pub tcp_map: bool,
    pub tcp_enabled: [bool; 2],
    pub udp_enabled_path: bool,
    pub udp_map: bool,
    pub udp_enabled: [bool; 2],
    pub tcp_modes: [ListenerMode; 2],
    pub udp_modes: [ListenerMode; 2],
}

fn reject(selections: &mut BackendSelections, name: &str, stage: &str, reason: &str, err: Option<&KernelError>) {
    let err = err.map(|e| std::io::Error::other(e.message.clone()));
    selections.entry(name.to_string()).or_default().reject("sockmap", stage, reason, err.as_ref());
}

fn cause(e: &KernelError, message: &str) -> TcError {
    TcError::kernel(e.message.clone()).cause(message)
}

/// How a `useDirectTCPListenersLocked` reload ended: `Err` = nothing replaced (its error);
/// `Ok(close)` = the direct programs are in, `close` the replaced programs' close error.
pub type DirectReload = Result<Option<TcError>, TcError>;

impl TcListenerState {
    /// L1: tc.go:418, 440-449
    pub fn new(i: ListenerInputs) -> Self {
        TcListenerState {
            tcp_map: i.enable_tcp && !i.legacy_tcp && i.sockmap,
            tcp_enabled: [i.enable_tcp && i.enable_ipv4, i.enable_tcp && i.enable_ipv6],
            udp_enabled_path: i.enable_udp,
            udp_map: i.enable_udp && i.sockmap,
            udp_enabled: [i.enable_udp && i.enable_ipv4, i.enable_udp && i.enable_ipv6],
            ..Default::default()
        }
    }

    /// L2-L4: tc.go:795-836. `usable` is `requireUsableLocked`; `protocol` reads `SO_PROTOCOL`
    /// (`None` when it fails); `direct_allowed` is `!programsExposed && control.Enabled == 0`;
    /// `reload` is the direct-listener program swap.
    #[allow(clippy::too_many_arguments)]
    pub fn register_tcp(
        &mut self,
        ipv6: bool,
        fd: i32,
        usable: Result<(), TcError>,
        map: &mut dyn ListenerMap,
        protocol: impl FnOnce(i32) -> Option<i32>,
        direct_allowed: bool,
        reload: impl FnOnce() -> DirectReload,
        selections: &mut BackendSelections,
    ) -> Result<(), TcError> {
        if !self.tcp_map {
            return Ok(());
        }
        if fd < 0 {
            return Err(TcError::kernel("invalid TC eBPF listener socket"));
        }
        let key = if ipv6 { TC_LISTENER_TCP6 } else { TC_LISTENER_TCP4 };
        usable?;
        if protocol(fd) == Some(libc::IPPROTO_MPTCP) {
            // Deleting an empty SOCKMAP slot reports EINVAL rather than ENOENT.
            if let Err(e) = map.delete(key) {
                if !matches!(e.errno, Some(libc::ENOENT | libc::EINVAL)) {
                    return Err(cause(&e, "unregister previous TC eBPF TCP listener"));
                }
            }
            self.tcp_modes[key as usize] = ListenerMode::ByPort;
            reject(selections, "tcp_listener", "socket_protocol", "mptcp_listener", None);
            return Ok(());
        }
        if let Err(e) = map.update(key, fd as u32) {
            let register = cause(&e, "register TC eBPF TCP listener");
            if e.errno == Some(libc::EOPNOTSUPP) && direct_allowed {
                return match reload() {
                    Ok(close) => {
                        self.tcp_map = false;
                        match close {
                            None => {
                                reject(
                                    selections,
                                    "tcp_listener",
                                    "registration",
                                    "tcp_sockmap_registration_failed",
                                    Some(&e),
                                );
                                Ok(())
                            }
                            Some(close) => Err(join([Some(register), Some(close)]).unwrap()),
                        }
                    }
                    Err(fallback) => Err(join([Some(register), Some(fallback)]).unwrap()),
                };
            }
            return Err(register);
        }
        self.tcp_modes[key as usize] = ListenerMode::InSockmap;
        Ok(())
    }

    /// L5: tc.go:843-880. `map` is `None` when the runtime has no `tc_listener_sockets`.
    pub fn register_udp(
        &mut self,
        ipv6: bool,
        fd: i32,
        usable: Result<(), TcError>,
        map: Option<&mut dyn ListenerMap>,
        selections: &mut BackendSelections,
    ) -> Result<(), TcError> {
        if !self.udp_map {
            return Ok(());
        }
        if fd < 0 {
            return Err(TcError::kernel("invalid TC eBPF UDP listener socket"));
        }
        let (key, mode) = if ipv6 { (TC_LISTENER_UDP6, 1) } else { (TC_LISTENER_UDP4, 0) };
        usable?;
        let Some(map) = map else {
            self.udp_map = false;
            self.udp_modes[mode] = ListenerMode::ByPort;
            reject(selections, "udp_listener", "registration", "udp_listener_map_unavailable", None);
            return Ok(());
        };
        if let Err(e) = map.update(key, fd as u32) {
            let _ = map.delete(key);
            self.udp_modes[mode] = ListenerMode::ByPort;
            reject(selections, "udp_listener", "registration", "udp_sockmap_registration_failed", Some(&e));
            return Ok(());
        }
        self.udp_modes[mode] = ListenerMode::InSockmap;
        Ok(())
    }

    /// L6: tc.go:891-926; `udp_flag` is `control.Flags & tcFlagUDP != 0`.
    pub fn udp_lookup_mode(&self, udp_flag: bool) -> &'static str {
        if !udp_flag {
            return "";
        }
        if !self.udp_map {
            return "direct";
        }
        let (mut in_sockmap, mut by_port, mut unregistered) = (false, false, false);
        for (family, mode) in self.udp_modes.iter().enumerate() {
            if !self.udp_enabled[family] {
                continue;
            }
            match mode {
                ListenerMode::InSockmap => in_sockmap = true,
                ListenerMode::ByPort => by_port = true,
                ListenerMode::Unregistered => unregistered = true,
            }
        }
        match () {
            _ if by_port && in_sockmap => "mixed",
            _ if by_port || unregistered => "direct",
            _ => "sockmap",
        }
    }

    /// L7: tc.go:988-1011
    pub fn tcp_lookup_mode(&self) -> &'static str {
        if !self.tcp_map {
            return "direct";
        }
        let in_sockmap = self.tcp_modes.contains(&ListenerMode::InSockmap);
        let by_port = self.tcp_modes.contains(&ListenerMode::ByPort);
        match () {
            _ if by_port && in_sockmap => "mixed",
            _ if by_port => "direct",
            _ => "sockmap",
        }
    }

    /// L8: tc.go:928-940
    pub fn udp_sk_lookup_ready(&self, runtime_open: bool, program_loaded: bool) -> bool {
        if !runtime_open || !program_loaded {
            return false;
        }
        if (0..2).any(|f| self.udp_enabled[f] && self.udp_modes[f] != ListenerMode::InSockmap) {
            return false;
        }
        self.udp_enabled[0] || self.udp_enabled[1]
    }

    /// L9: tc.go:1351-1366; `transport_flags` is `control.Flags & (tcFlagTCP|tcFlagUDP) != 0`.
    pub fn private_lookup_ready(&self, runtime_open: bool, transport_flags: bool) -> bool {
        if !runtime_open {
            return false;
        }
        for f in 0..2 {
            if self.tcp_enabled[f] && (!self.tcp_map || self.tcp_modes[f] != ListenerMode::InSockmap) {
                return false;
            }
            if self.udp_enabled[f] && (!self.udp_map || self.udp_modes[f] != ListenerMode::InSockmap) {
                return false;
            }
        }
        transport_flags
    }
}

#[cfg(test)]
#[path = "listener_tests.rs"]
mod tests;

//! The production cgroup backend's UDP side for the listener's recovery stages: sing-ebpf @57b271b
//! internal/core/cgroup_runtime.go:196-201, :322-473 (`UDPUserspaceCleanupMode`,
//! `UDPReleaseNotificationDrops`, `UDPReleaseStat`, `ReadUDPRelease`,
//! `markUDPReleaseReaderFailed`) and the recovery queries the scheduler calls
//! (`SweepUDPRecovery`, `DeleteUDPRecovery`, `IsClosed`), over
//! `Arc<CgroupBackend<ProdCgroupRuntime>>`, as the `core_ebpf_config::udp_release`
//! [`CgroupUdpBackend`] the ext cgroup stages publish.
//!
//! Behaviour list (one test each, in `cgroup_udp_prod_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | U1 | a release sample is 40 bytes: cookie, family, protocol, listener port, token address, generation, release time (native endian); a wrong length or a non-UDP protocol is `EPROTO`, an unknown family or port 0 is `decode UDP release listener: …` | cgroup_runtime.go:419-444, cgroup_abi.go:291-305 |
//! | U2 | without the observer or the reader the read is `EOPNOTSUPP`; a closed reader is `os.ErrClosed` | cgroup_runtime.go:385-399, :403-405 |
//! | U3 | a read failure or a bad sample marks the reader failed before it returns the error: the reader is dropped, the observer turned off, the fallback reason `release_notification_reader_failed` set, the `udp_release` / `ringbuf` / `read` rejection recorded and the control rewritten without the notify bit; a control write failure turns the reason into `release_notification_reader_failed_control_update` | cgroup_runtime.go:406-418, :446-473 |
//! | U4 | the userspace cleanup mode is `ringbuf` only with UDP, the observer and a reader, else `deadline` (also once closed) | cgroup_runtime.go:196-201, :322-329 |
//! | U5 | a stat is the per-CPU counters summed; `EOPNOTSUPP` once closed, without the stats map, or for the release drops without the observer; `UDPReleaseNotificationDrops` is stat 0 | cgroup_runtime.go:336-383 |
//! | U6 | the recovery side: sweep and delete go to the backend's queries (a sweep error keeps no partial result, 推断), `IsClosed` is the backend's | cgroup_socket.go:113-156, :419-488, cgroup_lifecycle.go:52-59 |
//! | U7 | the reader taken from the maps is the backend's for the listener's life; the read blocks until a sample, the backend's close or an error | cgroup_runtime.go:385-405 |
//!
//! Decision (U7, 推断): Go's `reader.Close()` in `Close` wakes a blocked `ReadInto`. The reader is
//! taken out of `AyaCgroupMaps` here (the `CgroupRuntimeClose::close_release_reader` step then has
//! no reader to close) and the read polls the ring with a [`READ_POLL`] timeout, ending with
//! `Closed` once the backend is closed. Reference NetProxy: its reader goroutine also ends on the
//! backend's close rather than on a separate signal; reason: no change to the runtime's close order
//! (owned by the cgroup backend line) and a bounded wait for the release-reader join at listener
//! close.

use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use core_ebpf_config::maintenance::MapUsage;
use core_ebpf_config::udp_recovery::{UdpRecoveryBackend, UdpRecoverySweepResult, UdpReleaseEvent};
use core_ebpf_config::udp_release::{CgroupUdpBackend, UdpReleaseReadError, UdpReleaseSource};

use crate::cgroup_lifecycle::CgroupBackend;
use crate::cgroup_program::{CgroupLoadState, CgroupRejection};
use crate::cgroup_runtime_prod::ProdCgroupRuntime;
use crate::cgroup_socket::{FAMILY_IPV4, FAMILY_IPV6, PROTOCOL_UDP};

/// How long one wait on the ring lasts before the backend's close is checked again (U7).
pub const READ_POLL: Duration = Duration::from_millis(200);
/// `cgroupUDPUserspaceCleanupRingBuffer` / `…Deadline`
pub const CLEANUP_RINGBUF: &str = "ringbuf";
pub const CLEANUP_DEADLINE: &str = "deadline";
/// The per-CPU admission counters (`maps["cgroup_udp_release_stats"]`).
pub const RELEASE_STATS: &str = "cgroup_udp_release_stats";
/// `syscall.EPROTO.Error()`
const EPROTO: &str = "protocol error";
pub const REASON_READER_FAILED: &str = "release_notification_reader_failed";
pub const REASON_READER_FAILED_CONTROL: &str = "release_notification_reader_failed_control_update";

/// `CgroupUDPStat` (cgroup_runtime.go:340-349)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum CgroupUdpStat {
    ReleaseNotificationDrops = 0,
    TcpRedirectFailure,
    UdpRedirectFailure,
    UdpTokenFailure,
    UdpTokenReverseFailure,
    UdpPeerFailure,
    TcpPeerFailure,
    UdpRecoveryFailure,
}

/// A read of the stats map failed or the stat is not available.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StatError {
    /// `unix.EOPNOTSUPP`
    NotSupported,
    Other(String),
}

impl std::fmt::Display for StatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StatError::NotSupported => f.write_str("operation not supported"),
            StatError::Other(e) => f.write_str(e),
        }
    }
}

/// U1: cgroup_runtime.go:419-444 (the sample) and cgroup_abi.go:291-305 (the listener).
pub fn decode_release_sample(sample: &[u8]) -> Result<UdpReleaseEvent, String> {
    if sample.len() != 40 {
        return Err(EPROTO.into());
    }
    let (family, protocol) = (sample[8], sample[9]);
    let port = u16::from_ne_bytes([sample[10], sample[11]]);
    let token: [u8; 16] = sample[12..28].try_into().expect("16 bytes");
    if protocol != PROTOCOL_UDP {
        return Err(EPROTO.into());
    }
    let ip = match family {
        FAMILY_IPV4 => std::net::IpAddr::from([token[0], token[1], token[2], token[3]]),
        FAMILY_IPV6 => std::net::Ipv6Addr::from(token).to_canonical(),
        f => return Err(format!("decode UDP release listener: invalid listener lookup family: {f}")),
    };
    if port == 0 {
        return Err("decode UDP release listener: invalid listener lookup port".into());
    }
    Ok(UdpReleaseEvent {
        socket_cookie: u64::from_ne_bytes(sample[0..8].try_into().expect("8 bytes")),
        listener: std::net::SocketAddr::new(ip, port),
        network_generation: u32::from_ne_bytes(sample[28..32].try_into().expect("4 bytes")),
        released_at_ns: u64::from_ne_bytes(sample[32..40].try_into().expect("8 bytes")),
    })
}

/// The release ring as the read sees it (aya's `RingBuf` in production).
pub trait ReleaseRing: Send {
    /// The next sample, if one is ready.
    fn next_sample(&mut self) -> Option<Vec<u8>>;
    /// Waits up to `timeout` for the ring to become readable (`Ok(false)`: timed out).
    fn wait(&self, timeout: Duration) -> Result<bool, String>;
}

impl ReleaseRing for aya::maps::RingBuf<aya::maps::MapData> {
    fn next_sample(&mut self) -> Option<Vec<u8>> {
        self.next().map(|item| item.to_vec())
    }
    fn wait(&self, timeout: Duration) -> Result<bool, String> {
        poll_readable(self.as_fd(), timeout)
    }
}

fn poll_readable(fd: BorrowedFd<'_>, timeout: Duration) -> Result<bool, String> {
    let mut p = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: one valid pollfd for the duration of the call.
    let n = unsafe { libc::poll(&mut p, 1, timeout.as_millis().min(i32::MAX as u128) as i32) };
    if n < 0 {
        let e = std::io::Error::last_os_error();
        return if e.kind() == std::io::ErrorKind::Interrupted { Ok(false) } else { Err(e.to_string()) };
    }
    Ok(n > 0)
}

/// U3: cgroup_runtime.go:446-473 on the runtime's load state; `write_control` rewrites the control
/// (`b.updateCgroupControl(b.listenerPort)`).
pub fn mark_reader_failed(
    load: &mut CgroupLoadState,
    write_control: impl FnOnce(&CgroupLoadState) -> Result<(), String>,
) {
    load.udp_release_observer = false;
    load.udp_release_fallback_reason = REASON_READER_FAILED.into();
    load.rejections.push(CgroupRejection {
        name: "udp_release",
        candidate: "ringbuf",
        stage: "read",
        reason: REASON_READER_FAILED,
        error: String::new(),
    });
    if write_control(load).is_err() {
        load.udp_release_fallback_reason = REASON_READER_FAILED_CONTROL.into();
    }
}

/// U4: cgroup_runtime.go:196-201 `cgroupUDPUserspaceCleanupModeLocked`.
pub fn userspace_cleanup_mode(load: Option<&CgroupLoadState>, reader: bool) -> &'static str {
    match load {
        Some(l) if l.enable_udp && l.udp_release_observer && reader => CLEANUP_RINGBUF,
        _ => CLEANUP_DEADLINE,
    }
}

/// U2, U3, U7: cgroup_runtime.go:385-444 over a ring and the backend's state. `observer` reads
/// `runtime != nil && runtime.udp_release_observer` (None: closed); `fail` runs U3 after the ring
/// was dropped.
pub fn read_release<R: ReleaseRing + ?Sized>(
    ring: &Mutex<Option<Box<R>>>,
    present: &AtomicBool,
    observer: impl Fn() -> Option<bool>,
    fail: impl FnOnce(),
    poll: Duration,
) -> Result<UdpReleaseEvent, UdpReleaseReadError> {
    match observer() {
        Some(true) if present.load(Ordering::Acquire) => {}
        _ => return Err(UdpReleaseReadError::NotSupported),
    }
    let mut guard = ring.lock().unwrap_or_else(|e| e.into_inner());
    let result = loop {
        let Some(r) = guard.as_mut() else { return Err(UdpReleaseReadError::NotSupported) };
        if let Some(sample) = r.next_sample() {
            break decode_release_sample(&sample);
        }
        if observer().is_none() {
            return Err(UdpReleaseReadError::Closed);
        }
        if let Err(e) = r.wait(poll) {
            break Err(e);
        }
    };
    match result {
        Ok(event) => Ok(event),
        Err(e) => {
            *guard = None;
            present.store(false, Ordering::Release);
            drop(guard);
            fail();
            Err(UdpReleaseReadError::Other(e))
        }
    }
}

/// U1–U7: the production backend's UDP side.
pub struct ProdCgroupUdp {
    backend: Arc<CgroupBackend<ProdCgroupRuntime>>,
    /// `runtime.udp_release_reader` with `b.udpReleaseReadAccess`
    ring: Mutex<Option<Box<dyn ReleaseRing>>>,
    /// `runtime.udp_release_reader != nil`, readable while a read blocks on `ring`
    present: AtomicBool,
}

impl ProdCgroupUdp {
    /// U7: takes the release reader out of the backend's maps.
    pub fn new(backend: Arc<CgroupBackend<ProdCgroupRuntime>>) -> Self {
        let reader = backend.with_state(|s| {
            s.network.runtime.as_mut().and_then(|rt| rt.maps.as_mut()).and_then(|m| m.take_release_reader())
        });
        Self::with_ring(backend, reader.map(|r| Box::new(r) as Box<dyn ReleaseRing>))
    }

    pub fn with_ring(backend: Arc<CgroupBackend<ProdCgroupRuntime>>, ring: Option<Box<dyn ReleaseRing>>) -> Self {
        let present = AtomicBool::new(ring.is_some());
        ProdCgroupUdp { backend, ring: Mutex::new(ring), present }
    }

    /// A3 CD (`crate::cgroup_diagnostics`): cgroup_runtime.go:69-138 `Diagnostics` with this side's
    /// release reader as `runtime.udp_release_reader != nil` (U7 took it out of the maps).
    pub fn diagnostics(&self, path: &str) -> crate::cgroup_diagnostics::CgroupDiagnostics {
        self.backend.diagnostics(path, self.present.load(Ordering::Acquire))
    }

    /// U5: cgroup_runtime.go:356-383 `UDPReleaseStat`.
    pub fn udp_release_stat(&self, stat: CgroupUdpStat) -> Result<u64, StatError> {
        self.udp_release_stat_index(stat as u32)
    }

    /// U5 by the stat's index (`CgroupUDPStat(n)`).
    pub fn udp_release_stat_index(&self, stat: u32) -> Result<u64, StatError> {
        self.backend.with_state(|s| {
            let rt = s.network.runtime.as_ref().ok_or(StatError::NotSupported)?;
            if stat == CgroupUdpStat::ReleaseNotificationDrops as u32 && !rt.load.udp_release_observer {
                return Err(StatError::NotSupported);
            }
            let fd = match rt.maps.as_ref().and_then(|m| m.map_fd(RELEASE_STATS)) {
                None => return Err(StatError::NotSupported),
                Some(fd) => fd.map_err(|e| StatError::Other(e.message))?,
            };
            read_percpu_sum(fd.raw(), stat).map_err(StatError::Other)
        })
    }
}

/// U5: the per-CPU array element summed over the possible CPUs.
fn read_percpu_sum(fd: std::os::fd::RawFd, index: u32) -> Result<u64, String> {
    // SAFETY: the fd stays open for the borrow (the map fd the caller holds).
    let owned = unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned().map_err(|e| e.to_string())?;
    let data = aya::maps::MapData::from_fd(owned).map_err(|e| e.to_string())?;
    let array =
        aya::maps::PerCpuArray::<_, u64>::try_from(aya::maps::Map::PerCpuArray(data)).map_err(|e| e.to_string())?;
    let values = array.get(&index, 0).map_err(|e| e.to_string())?;
    Ok(values.iter().fold(0u64, |a, v| a.wrapping_add(*v)))
}

impl UdpReleaseSource for ProdCgroupUdp {
    fn udp_userspace_cleanup_mode(&self) -> String {
        let present = self.present.load(Ordering::Acquire);
        self.backend
            .with_state(|s| userspace_cleanup_mode(s.network.runtime.as_ref().map(|rt| &rt.load), present))
            .into()
    }

    fn read_udp_release(&self) -> Result<UdpReleaseEvent, UdpReleaseReadError> {
        let backend = &self.backend;
        read_release(
            &self.ring,
            &self.present,
            || backend.with_state(|s| s.network.runtime.as_ref().map(|rt| rt.load.udp_release_observer)),
            || {
                backend.with_state(|s| {
                    let port = s.network.listener_port;
                    let Some(rt) = s.network.runtime.as_mut() else { return };
                    let maps = rt.maps.as_ref();
                    mark_reader_failed(&mut rt.load, |l| match maps {
                        Some(m) => crate::cgroup_aya::write_cgroup_control(m, &l.control(port)).map_err(|e| e.message),
                        None => Err(core_ebpf_config::cgroup_network::ERR_BACKEND_CLOSED.to_owned()),
                    });
                })
            },
            READ_POLL,
        )
    }
}

impl UdpRecoveryBackend for ProdCgroupUdp {
    fn sweep_udp_recovery(&self, max_idle: Duration, budget: u32) -> (UdpRecoverySweepResult, Result<(), String>) {
        match self.backend.sweep_udp_recovery(max_idle, budget) {
            Ok(r) => (
                UdpRecoverySweepResult {
                    usage: MapUsage { entries: r.usage.entries, capacity: r.usage.capacity },
                    scanned: r.scanned,
                    removed: r.removed,
                    complete: r.complete,
                },
                Ok(()),
            ),
            Err(e) => (UdpRecoverySweepResult::default(), Err(e.to_string())),
        }
    }

    fn delete_udp_recovery(
        &self,
        listener: std::net::SocketAddr,
        socket_cookie: u64,
        network_generation: u32,
        released_at_ns: u64,
    ) -> Result<bool, String> {
        self.backend
            .delete_udp_recovery(listener, socket_cookie, network_generation, released_at_ns)
            .map_err(|e| e.to_string())
    }

    fn udp_release_notification_drops(&self) -> Result<u64, String> {
        self.udp_release_stat(CgroupUdpStat::ReleaseNotificationDrops).map_err(|e| e.to_string())
    }

    fn is_closed(&self) -> bool {
        self.backend.closed()
    }

    /// A3 RC4: cgroup_udp_reclaim.go:68-75 `ReclaimReleasedUDPSockets` (crate::cgroup_udp_reclaim).
    fn reclaim_released_udp_sockets(
        &self,
        budget: u32,
    ) -> Option<(core_ebpf_config::udp_recovery::UdpSocketReclaimResult, Result<(), String>)> {
        let (result, outcome) = self.backend.reclaim_released_udp_sockets(budget);
        Some((result, outcome.map_err(|e| e.to_string())))
    }

    /// A3 RC3: cgroup_udp_reclaim.go:40-66 `ReclaimDestroyedUDPSocket`.
    fn reclaim_destroyed_udp_socket(&self, cookie: u64) -> Result<bool, String> {
        self.backend.reclaim_destroyed_udp_socket(cookie).map_err(|e| e.to_string())
    }

    /// A3 SD8: socket_destroy.go:44-56 `OpenUDPDestroyReader` (crate::socket_destroy); the cgroup
    /// backend is a `udpDestroyBackend` (runtime/udp_destroy.go:32-40), so the answer is always
    /// `Some`: the reader, or the open error the scheduler stores as its destroy fallback reason.
    fn open_udp_destroy_reader(
        &self,
    ) -> Option<Result<Arc<dyn core_ebpf_config::udp_recovery::UdpDestroyReader>, String>> {
        Some(
            self.backend
                .open_udp_destroy_reader()
                .map(|r| Arc::new(r) as Arc<dyn core_ebpf_config::udp_recovery::UdpDestroyReader>)
                .map_err(|e| e.to_string()),
        )
    }
}

/// U7: the started backend's UDP side as the ext cgroup stages publish it
/// (`publish_cgroup_udp_backend`).
pub fn prod_cgroup_udp_backend(
    backend: Arc<CgroupBackend<ProdCgroupRuntime>>,
) -> (Arc<ProdCgroupUdp>, CgroupUdpBackend) {
    let udp = Arc::new(ProdCgroupUdp::new(backend));
    (udp.clone(), CgroupUdpBackend::new(udp))
}

#[cfg(test)]
#[path = "cgroup_udp_prod_tests.rs"]
mod tests;

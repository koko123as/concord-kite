use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use core_ebpf_config::cgroup_network::CgroupNetworkState;
use core_ebpf_config::udp_release::UdpReleaseReadError;

use super::*;

fn sample(cookie: u64, family: u8, protocol: u8, port: u16, token: [u8; 16], generation: u32, at: u64) -> Vec<u8> {
    let mut s = Vec::with_capacity(40);
    s.extend_from_slice(&cookie.to_ne_bytes());
    s.push(family);
    s.push(protocol);
    s.extend_from_slice(&port.to_ne_bytes());
    s.extend_from_slice(&token);
    s.extend_from_slice(&generation.to_ne_bytes());
    s.extend_from_slice(&at.to_ne_bytes());
    s
}

fn v4_token(a: [u8; 4]) -> [u8; 16] {
    let mut t = [0u8; 16];
    t[..4].copy_from_slice(&a);
    t
}

/// U1 — cgroup_runtime.go:419-444, cgroup_abi.go:291-305
#[test]
fn u1_decode_release_sample() {
    let e =
        decode_release_sample(&sample(7, FAMILY_IPV4, PROTOCOL_UDP, 1080, v4_token([127, 64, 0, 1]), 3, 99)).unwrap();
    assert_eq!(
        (e.socket_cookie, e.listener, e.network_generation, e.released_at_ns),
        (7, "127.64.0.1:1080".parse::<SocketAddr>().unwrap(), 3, 99)
    );
    // an IPv4-mapped IPv6 token is unmapped (`address.Unmap()`)
    let mapped: std::net::Ipv6Addr = "::ffff:10.0.0.1".parse().unwrap();
    let e = decode_release_sample(&sample(1, FAMILY_IPV6, PROTOCOL_UDP, 53, mapped.octets(), 0, 0)).unwrap();
    assert_eq!(e.listener, "10.0.0.1:53".parse::<SocketAddr>().unwrap());
    let v6: std::net::Ipv6Addr = "fd00::5".parse().unwrap();
    let e = decode_release_sample(&sample(1, FAMILY_IPV6, PROTOCOL_UDP, 53, v6.octets(), 0, 0)).unwrap();
    assert_eq!(e.listener, "[fd00::5]:53".parse::<SocketAddr>().unwrap());
    // wrong length, wrong protocol: EPROTO
    let ok = sample(1, FAMILY_IPV4, PROTOCOL_UDP, 1, v4_token([1, 2, 3, 4]), 0, 0);
    assert_eq!(decode_release_sample(&ok[..39]), Err("protocol error".into()));
    assert_eq!(decode_release_sample(&[ok.clone(), vec![0]].concat()), Err("protocol error".into()));
    assert_eq!(
        decode_release_sample(&sample(1, FAMILY_IPV4, 6, 1, v4_token([1, 2, 3, 4]), 0, 0)),
        Err("protocol error".into())
    );
    assert_eq!(
        decode_release_sample(&sample(1, 7, PROTOCOL_UDP, 1, [0; 16], 0, 0)),
        Err("decode UDP release listener: invalid listener lookup family: 7".into())
    );
    assert_eq!(
        decode_release_sample(&sample(1, FAMILY_IPV4, PROTOCOL_UDP, 0, v4_token([1, 2, 3, 4]), 0, 0)),
        Err("decode UDP release listener: invalid listener lookup port".into())
    );
}

/// A ring with queued samples, then (optionally) a wait error; empty waits time out.
/// A sample in `late` becomes ready on the first wait (the kernel submitting while the reader waits).
struct Ring {
    samples: Mutex<VecDeque<Vec<u8>>>,
    late: Mutex<Option<Vec<u8>>>,
    wait_error: Option<String>,
    waits: Arc<Mutex<u32>>,
}

impl ReleaseRing for Ring {
    fn next_sample(&mut self) -> Option<Vec<u8>> {
        self.samples.lock().unwrap().pop_front()
    }
    fn wait(&self, _: Duration) -> Result<bool, String> {
        *self.waits.lock().unwrap() += 1;
        if let Some(e) = &self.wait_error {
            return Err(e.clone());
        }
        match self.late.lock().unwrap().take() {
            Some(s) => {
                self.samples.lock().unwrap().push_back(s);
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

fn ring_late(
    samples: Vec<Vec<u8>>,
    late: Option<Vec<u8>>,
    wait_error: Option<&str>,
) -> (Mutex<Option<Box<Ring>>>, Arc<Mutex<u32>>) {
    let waits = Arc::new(Mutex::new(0));
    let r = Ring {
        samples: Mutex::new(samples.into()),
        late: Mutex::new(late),
        wait_error: wait_error.map(Into::into),
        waits: waits.clone(),
    };
    (Mutex::new(Some(Box::new(r))), waits)
}

fn ring(samples: Vec<Vec<u8>>, wait_error: Option<&str>) -> (Mutex<Option<Box<Ring>>>, Arc<Mutex<u32>>) {
    ring_late(samples, None, wait_error)
}

/// U2 — cgroup_runtime.go:385-399, :403-405
#[test]
fn u2_not_supported_and_closed() {
    let (r, _) = ring(vec![], None);
    let present = AtomicBool::new(true);
    let failed = Mutex::new(0);
    let fail = || *failed.lock().unwrap() += 1;
    // closed backend / no observer: EOPNOTSUPP
    assert_eq!(read_release(&r, &present, || None, fail, Duration::ZERO), Err(UdpReleaseReadError::NotSupported));
    assert_eq!(
        read_release(&r, &present, || Some(false), fail, Duration::ZERO),
        Err(UdpReleaseReadError::NotSupported)
    );
    // no reader
    let absent = AtomicBool::new(false);
    assert_eq!(read_release(&r, &absent, || Some(true), fail, Duration::ZERO), Err(UdpReleaseReadError::NotSupported));
    // closed while waiting: ErrClosed, the reader is not marked failed
    let calls = Mutex::new(0);
    let observer = || {
        let mut c = calls.lock().unwrap();
        *c += 1;
        if *c > 2 {
            None
        } else {
            Some(true)
        }
    };
    assert_eq!(read_release(&r, &present, observer, fail, Duration::ZERO), Err(UdpReleaseReadError::Closed));
    assert_eq!(*failed.lock().unwrap(), 0);
    assert!(r.lock().unwrap().is_some());
}

/// U3 — cgroup_runtime.go:406-418, :446-473
#[test]
fn u3_failure_marks_the_reader_failed() {
    // a bad sample
    let bad = sample(1, FAMILY_IPV4, 6, 1, v4_token([1, 2, 3, 4]), 0, 0);
    let (r, _) = ring(vec![bad], None);
    let present = AtomicBool::new(true);
    let failed = Mutex::new(0);
    let got = read_release(&r, &present, || Some(true), || *failed.lock().unwrap() += 1, Duration::ZERO);
    assert_eq!(got, Err(UdpReleaseReadError::Other("protocol error".into())));
    assert_eq!(*failed.lock().unwrap(), 1);
    assert!(r.lock().unwrap().is_none() && !present.load(std::sync::atomic::Ordering::Acquire));
    // a ring error
    let (r, _) = ring(vec![], Some("poll: EBADF"));
    let present = AtomicBool::new(true);
    let got = read_release(&r, &present, || Some(true), || {}, Duration::ZERO);
    assert_eq!(got, Err(UdpReleaseReadError::Other("poll: EBADF".into())));
    assert!(r.lock().unwrap().is_none());

    // the state change
    let mut load = CgroupLoadState { enable_udp: true, udp_release_observer: true, ..Default::default() };
    let written = Mutex::new(None);
    mark_reader_failed(&mut load, |l| {
        *written.lock().unwrap() = Some(l.control(1080).flags);
        Ok(())
    });
    assert!(!load.udp_release_observer);
    assert_eq!(load.udp_release_fallback_reason, REASON_READER_FAILED);
    let rej = load.rejections.last().unwrap();
    assert_eq!(
        (rej.name, rej.candidate, rej.stage, rej.reason),
        ("udp_release", "ringbuf", "read", REASON_READER_FAILED)
    );
    let flags = written.lock().unwrap().unwrap();
    assert_eq!(flags & core_ebpf_abi::abi::cgroup_flag::UDP_RELEASE_NOTIFY, 0, "the control loses the notify bit");
    // a control write failure
    let mut load = CgroupLoadState { udp_release_observer: true, ..Default::default() };
    mark_reader_failed(&mut load, |_| Err("EBADF".into()));
    assert_eq!(load.udp_release_fallback_reason, REASON_READER_FAILED_CONTROL);
}

/// U7 — cgroup_runtime.go:385-405: the read waits on the ring until a sample is ready.
#[test]
fn u7_read_waits_for_a_sample() {
    let good = sample(9, FAMILY_IPV4, PROTOCOL_UDP, 1080, v4_token([127, 64, 0, 1]), 2, 5);
    let (r, waits) = ring_late(vec![], Some(good), None);
    let present = AtomicBool::new(true);
    let e = read_release(&r, &present, || Some(true), || panic!("no failure"), Duration::ZERO).unwrap();
    assert_eq!((e.socket_cookie, e.network_generation, e.released_at_ns), (9, 2, 5));
    assert_eq!(*waits.lock().unwrap(), 1);
    assert!(r.lock().unwrap().is_some(), "the reader stays");
}

/// U4 — cgroup_runtime.go:196-201, :322-329
#[test]
fn u4_userspace_cleanup_mode() {
    let load = CgroupLoadState { enable_udp: true, udp_release_observer: true, ..Default::default() };
    assert_eq!(userspace_cleanup_mode(Some(&load), true), "ringbuf");
    assert_eq!(userspace_cleanup_mode(Some(&load), false), "deadline");
    assert_eq!(userspace_cleanup_mode(Some(&CgroupLoadState { enable_udp: false, ..load.clone() }), true), "deadline");
    assert_eq!(
        userspace_cleanup_mode(Some(&CgroupLoadState { udp_release_observer: false, ..load }), true),
        "deadline"
    );
    assert_eq!(userspace_cleanup_mode(None, true), "deadline");
}

fn closed_backend() -> Arc<CgroupBackend<ProdCgroupRuntime>> {
    Arc::new(CgroupBackend::new(
        CgroupNetworkState {
            runtime: None,
            rebuild_required: None,
            network_generation: 0,
            listener_port: 0,
            host: Default::default(),
        },
        Box::new(|| {}),
    ))
}

/// U5, U6 — cgroup_runtime.go:336-383, cgroup_socket.go:113-156, :419-488, cgroup_lifecycle.go:52-59:
/// a closed backend: stats unsupported, recovery queries fail closed, `IsClosed`.
#[test]
fn u5_u6_closed_backend() {
    let (udp, published) = prod_cgroup_udp_backend(closed_backend());
    assert_eq!(udp.udp_release_stat(CgroupUdpStat::UdpRecoveryFailure), Err(StatError::NotSupported));
    assert_eq!(published.recovery.udp_release_notification_drops(), Err("operation not supported".into()));
    assert!(published.recovery.is_closed());
    let (result, err) = published.recovery.sweep_udp_recovery(Duration::from_secs(30), 64);
    assert_eq!(result, Default::default());
    assert!(err.is_err());
    assert!(published.recovery.delete_udp_recovery("127.0.0.1:1".parse().unwrap(), 1, 0, 0).is_err());
    assert_eq!(published.release.udp_userspace_cleanup_mode(), "deadline");
    assert_eq!(published.release.read_udp_release(), Err(UdpReleaseReadError::NotSupported));
    // the stat indices are the ABI's (cgroup_runtime.go:340-349)
    assert_eq!(
        [
            CgroupUdpStat::ReleaseNotificationDrops as u32,
            CgroupUdpStat::TcpRedirectFailure as u32,
            CgroupUdpStat::UdpRecoveryFailure as u32
        ],
        [0, 1, 7]
    );
}

/// A3 CD2 through the UDP side — cgroup_runtime.go:75-81: a closed backend reads closed with its
/// path, whatever the reader.
#[test]
fn cd2_udp_side_diagnostics_of_a_closed_backend() {
    let (udp, _) = prod_cgroup_udp_backend(closed_backend());
    let d = udp.diagnostics("/sys/fs/cgroup/c");
    assert!(d.closed);
    assert_eq!(
        (d.path.as_str(), d.attach_mode.as_str(), d.udp.state.as_str()),
        ("/sys/fs/cgroup/c", "disabled", "disabled")
    );
}

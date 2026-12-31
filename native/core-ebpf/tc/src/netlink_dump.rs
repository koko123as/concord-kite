//! sing-ebpf @57b271b `internal/core/netlink_dump.go:33-163` `netlinkDump`: a dump on its own
//! NETLINK_ROUTE socket with NETLINK_GET_STRICT_CHK (the kernel filters by the request), retried
//! while the kernel marks it NLM_F_DUMP_INTR (the dumped state changed meanwhile).
//!
//! Behaviour list (one test each, below):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | ND1 | request: nlmsghdr (length, type, `NLM_F_REQUEST\|NLM_F_DUMP`, seq 0, pid 0), the header, each attribute as 8 bytes (len 8, type, u32 value) | :62-72 |
//! | ND2 | up to 5 attempts; before attempt `n > 0` a sleep of `n` ms; `begin` runs before every attempt; any outcome but an interrupted dump ends it; 5 interrupted dumps are `network state kept changing while it was read` | :35, 38, 73-85 |
//! | ND3 | one attempt: socket `AF_NETLINK, SOCK_RAW\|SOCK_CLOEXEC, NETLINK_ROUTE` (its error), strict check and a 10 s receive timeout (errors ignored), `sendto` the kernel and `recvfrom(MSG_TRUNC)` into 32 KiB, both retried on EINTR, their errors as they are | :39, 44, 88-114, 157-163 |
//! | ND4 | a datagram longer than the buffer is `netlink message of <n> bytes exceeds the receive buffer`; one not from the kernel (pid ≠ 0) is skipped | :115-120 |
//! | ND5 | messages while 16 bytes are left: a length below 16 or past the datagram is `malformed netlink message`; the next starts at the aligned length (capped); NLM_F_DUMP_INTR on any marks the dump; DONE / ERROR end it — a negative code is that errno, else interrupted or done; NOOP is skipped; every other payload goes to `each`, which may stop the dump (done) | :121-155 |

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

use crate::error::KernelError;

pub const DUMP_ATTEMPTS: u64 = 5;
pub const DUMP_BUFFER_SIZE: usize = 32 << 10;
const NLMSG_HDRLEN: usize = 16;
const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_DUMP_INTR: u16 = 0x10;

/// core netlink_dump.go:35 `errNetlinkDumpInterrupted`.
pub fn dump_interrupted() -> KernelError {
    KernelError::other("network state kept changing while it was read")
}

/// How one attempt ended, when it did not succeed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DumpFailure {
    Interrupted,
    Failed(KernelError),
}

impl From<KernelError> for DumpFailure {
    fn from(e: KernelError) -> Self {
        DumpFailure::Failed(e)
    }
}

/// ND1: the request bytes.
pub fn dump_request(request_type: u16, header: &[u8], attributes: &[(u16, u32)]) -> Vec<u8> {
    let mut request = vec![0u8; NLMSG_HDRLEN];
    request.extend_from_slice(header);
    for (t, v) in attributes {
        request.extend_from_slice(&8u16.to_ne_bytes());
        request.extend_from_slice(&t.to_ne_bytes());
        request.extend_from_slice(&v.to_ne_bytes());
    }
    let len = request.len() as u32;
    request[0..4].copy_from_slice(&len.to_ne_bytes());
    request[4..6].copy_from_slice(&request_type.to_ne_bytes());
    let flags = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
    request[6..8].copy_from_slice(&flags.to_ne_bytes());
    request
}

/// ND2: the attempts around `once`, with the sleep injected.
pub fn run_attempts(
    mut begin: impl FnMut(),
    mut once: impl FnMut() -> Result<(), DumpFailure>,
    mut sleep: impl FnMut(Duration),
) -> Result<(), KernelError> {
    for attempt in 0..DUMP_ATTEMPTS {
        if attempt > 0 {
            sleep(Duration::from_millis(attempt));
        }
        begin();
        match once() {
            Ok(()) => return Ok(()),
            Err(DumpFailure::Failed(e)) => return Err(e),
            Err(DumpFailure::Interrupted) => {}
        }
    }
    Err(dump_interrupted())
}

/// ND5: one datagram's messages. `None`: read the next datagram.
pub fn dump_datagram(
    mut messages: &[u8],
    interrupted: &mut bool,
    each: &mut impl FnMut(&[u8]) -> bool,
) -> Option<Result<(), DumpFailure>> {
    while messages.len() >= NLMSG_HDRLEN {
        let length = u32::from_ne_bytes(messages[0..4].try_into().unwrap()) as usize;
        let message_type = u16::from_ne_bytes([messages[4], messages[5]]);
        let flags = u16::from_ne_bytes([messages[6], messages[7]]);
        if length < NLMSG_HDRLEN || length > messages.len() {
            return Some(Err(KernelError::other("malformed netlink message").into()));
        }
        let payload = &messages[NLMSG_HDRLEN..length];
        messages = &messages[((length + 3) & !3).min(messages.len())..];
        if flags & NLM_F_DUMP_INTR != 0 {
            *interrupted = true;
        }
        match message_type {
            NLMSG_DONE | NLMSG_ERROR => {
                if payload.len() >= 4 {
                    let code = i32::from_ne_bytes(payload[0..4].try_into().unwrap());
                    if code < 0 {
                        return Some(Err(KernelError::errno(-code).into()));
                    }
                }
                return Some(if *interrupted { Err(DumpFailure::Interrupted) } else { Ok(()) });
            }
            NLMSG_NOOP => continue,
            _ => {}
        }
        if !each(payload) {
            return Some(Ok(()));
        }
    }
    None
}

/// ND3-ND5 over datagrams from `receive` (the received length as MSG_TRUNC reports it, and the
/// sender's netlink pid, `None` for a sender that is no netlink address).
pub fn dump_from(
    mut receive: impl FnMut(&mut [u8]) -> Result<(usize, Option<u32>), KernelError>,
    buffer: &mut [u8],
    mut each: impl FnMut(&[u8]) -> bool,
) -> Result<(), DumpFailure> {
    let mut interrupted = false;
    loop {
        let (n, sender) = receive(buffer)?;
        if n > buffer.len() {
            return Err(KernelError::other(format!("netlink message of {n} bytes exceeds the receive buffer")).into());
        }
        if sender != Some(0) {
            continue;
        }
        if let Some(done) = dump_datagram(&buffer[..n], &mut interrupted, &mut each) {
            return done;
        }
    }
}

fn errno_now() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// core netlink_dump.go:157-163 `netlinkRetryInterrupted` around one system call.
fn retry_interrupted(mut call: impl FnMut() -> isize) -> Result<isize, KernelError> {
    loop {
        let r = call();
        if r >= 0 {
            return Ok(r);
        }
        let e = errno_now();
        if e != libc::EINTR {
            return Err(KernelError::errno(e));
        }
    }
}

/// ND3: one attempt on a fresh socket.
fn dump_once(request: &[u8], buffer: &mut [u8], each: impl FnMut(&[u8]) -> bool) -> Result<(), DumpFailure> {
    // SAFETY: plain socket(2); the descriptor is owned below.
    let raw = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE) };
    if raw < 0 {
        return Err(KernelError::errno(errno_now()).into());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let one: libc::c_int = 1;
    let timeout = libc::timeval { tv_sec: 10, tv_usec: 0 };
    // SAFETY: the option values outlive the calls; errors are ignored as in Go.
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_NETLINK,
            libc::NETLINK_GET_STRICT_CHK,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&timeout as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    // SAFETY: a zeroed sockaddr_nl is the kernel.
    let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    let addr_len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
    retry_interrupted(|| unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            request.as_ptr().cast(),
            request.len(),
            0,
            (&kernel as *const libc::sockaddr_nl).cast(),
            addr_len,
        )
    })?;
    let receive = |buf: &mut [u8]| -> Result<(usize, Option<u32>), KernelError> {
        // SAFETY: from is a writable sockaddr_storage of the length passed.
        let mut from: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut from_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        let n = retry_interrupted(|| unsafe {
            from_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            libc::recvfrom(
                fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_TRUNC,
                (&mut from as *mut libc::sockaddr_storage).cast(),
                &mut from_len,
            )
        })?;
        let sender = (from.ss_family == libc::AF_NETLINK as libc::sa_family_t).then(|| {
            // SAFETY: an AF_NETLINK sender is a sockaddr_nl.
            unsafe { (*(&from as *const libc::sockaddr_storage).cast::<libc::sockaddr_nl>()).nl_pid }
        });
        Ok((n as usize, sender))
    };
    dump_from(receive, buffer, each)
}

/// core netlink_dump.go:57-86 `netlinkDump` in the calling thread's namespace.
pub fn netlink_dump(
    request_type: u16,
    header: &[u8],
    attributes: &[(u16, u32)],
    begin: impl FnMut(),
    mut each: impl FnMut(&[u8]) -> bool,
) -> Result<(), KernelError> {
    let request = dump_request(request_type, header, attributes);
    let mut buffer = vec![0u8; DUMP_BUFFER_SIZE];
    run_attempts(begin, || dump_once(&request, &mut buffer, &mut each), std::thread::sleep)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(t: u16, flags: u16, payload: &[u8]) -> Vec<u8> {
        let mut m = ((NLMSG_HDRLEN + payload.len()) as u32).to_ne_bytes().to_vec();
        m.extend_from_slice(&t.to_ne_bytes());
        m.extend_from_slice(&flags.to_ne_bytes());
        m.extend_from_slice(&[0; 8]);
        m.extend_from_slice(payload);
        m.resize((m.len() + 3) & !3, 0);
        m
    }

    /// ND1: netlink_dump.go:62-72
    #[test]
    fn nd1_request_bytes() {
        let r = dump_request(22, &[2, 0, 0, 0, 7, 0, 0, 0], &[(29, 8)]);
        assert_eq!(r.len(), 16 + 8 + 8);
        assert_eq!(u32::from_ne_bytes(r[0..4].try_into().unwrap()), 32);
        assert_eq!(u16::from_ne_bytes([r[4], r[5]]), 22);
        assert_eq!(u16::from_ne_bytes([r[6], r[7]]), 0x301, "REQUEST|DUMP");
        assert_eq!(r[8..16], [0; 8], "seq and pid 0");
        assert_eq!(r[16..24], [2, 0, 0, 0, 7, 0, 0, 0]);
        assert_eq!(r[24..26], 8u16.to_ne_bytes());
        assert_eq!(r[26..28], 29u16.to_ne_bytes());
        assert_eq!(r[28..32], 8u32.to_ne_bytes());
    }

    /// ND2: netlink_dump.go:73-85 (attempts, sleeps of n ms, begin each time)
    #[test]
    fn nd2_retries_interrupted_dumps() {
        let (mut begun, mut slept) = (0, Vec::new());
        let mut left = 2;
        let r = run_attempts(
            || begun += 1,
            || {
                if left > 0 {
                    left -= 1;
                    Err(DumpFailure::Interrupted)
                } else {
                    Ok(())
                }
            },
            |d| slept.push(d),
        );
        assert_eq!(r, Ok(()));
        assert_eq!(begun, 3);
        assert_eq!(slept, [Duration::from_millis(1), Duration::from_millis(2)]);
        let mut begun = 0;
        let r = run_attempts(|| begun += 1, || Err(DumpFailure::Interrupted), |_| {});
        assert_eq!(r, Err(dump_interrupted()));
        assert_eq!(r.unwrap_err().message, "network state kept changing while it was read");
        assert_eq!(begun, 5);
        let mut begun = 0;
        let e = KernelError::errno(libc::EPERM);
        assert_eq!(run_attempts(|| begun += 1, || Err(e.clone().into()), |_| {}), Err(e));
        assert_eq!(begun, 1, "another error ends it");
    }

    /// ND4: netlink_dump.go:115-120
    #[test]
    fn nd4_truncated_and_foreign_datagrams() {
        let mut buffer = [0u8; 64];
        let r = dump_from(|_| Ok((65, Some(0))), &mut buffer, |_| true);
        assert_eq!(r, Err(KernelError::other("netlink message of 65 bytes exceeds the receive buffer").into()));
        // a foreign sender is skipped, then the kernel's DONE ends the dump
        let done = message(NLMSG_DONE, 0, &[0; 4]);
        let mut calls = 0;
        let r = dump_from(
            |buf| {
                calls += 1;
                buf[..done.len()].copy_from_slice(&done);
                Ok((done.len(), if calls == 1 { Some(7) } else { Some(0) }))
            },
            &mut buffer,
            |_| panic!("no payload"),
        );
        assert_eq!((r, calls), (Ok(()), 2));
        let e = KernelError::errno(libc::EAGAIN);
        assert_eq!(dump_from(|_| Err(e.clone()), &mut buffer, |_| true), Err(e.into()));
    }

    /// ND5: netlink_dump.go:121-155
    #[test]
    fn nd5_messages() {
        let mut seen = Vec::new();
        let mut interrupted = false;
        let mut d = message(20, 0, &[1, 2, 3, 4]);
        d.extend(message(NLMSG_NOOP, 0, &[]));
        d.extend(message(20, NLM_F_DUMP_INTR, &[5, 6, 7, 8]));
        let mut each = |p: &[u8]| {
            seen.push(p.to_vec());
            true
        };
        assert_eq!(dump_datagram(&d, &mut interrupted, &mut each), None, "read on");
        assert!(interrupted);
        assert_eq!(seen, [vec![1, 2, 3, 4], vec![5, 6, 7, 8]]);
        // DONE after a marked message: interrupted
        let done = message(NLMSG_DONE, 0, &[0; 4]);
        assert_eq!(dump_datagram(&done, &mut interrupted, &mut |_| true), Some(Err(DumpFailure::Interrupted)));
        let mut clean = false;
        assert_eq!(dump_datagram(&done, &mut clean, &mut |_| true), Some(Ok(())));
        // an ERROR with a negative code is the errno, even when interrupted
        let err = message(NLMSG_ERROR, 0, &(-libc::ENODEV).to_ne_bytes());
        assert_eq!(dump_datagram(&err, &mut true, &mut |_| true), Some(Err(KernelError::errno(libc::ENODEV).into())));
        assert_eq!(
            KernelError::errno(libc::ENODEV).message,
            core_ebpf_probe::go_errno::go_errno_text(libc::ENODEV as i64)
        );
        // malformed lengths
        let mut short = message(20, 0, &[]);
        short[0..4].copy_from_slice(&8u32.to_ne_bytes());
        assert_eq!(
            dump_datagram(&short, &mut false, &mut |_| true),
            Some(Err(KernelError::other("malformed netlink message").into()))
        );
        let mut long = message(20, 0, &[0; 4]);
        long[0..4].copy_from_slice(&64u32.to_ne_bytes());
        assert!(matches!(dump_datagram(&long, &mut false, &mut |_| true), Some(Err(_))));
        // each stops the dump: done
        assert_eq!(dump_datagram(&message(20, 0, &[1; 4]), &mut false, &mut |_| false), Some(Ok(())));
        // fewer than 16 bytes left: read on
        assert_eq!(dump_datagram(&[0; 15], &mut false, &mut |_| true), None);
    }

    /// ND3 over the kernel: an RTM_GETADDR dump of lo (index 1) in the current namespace
    #[test]
    fn nd3_dumps_the_kernel() {
        let mut header = [0u8; 8];
        header[0] = libc::AF_INET as u8;
        header[4..8].copy_from_slice(&1u32.to_ne_bytes());
        let mut begun = 0;
        netlink_dump(
            22,
            &header,
            &[],
            || begun += 1,
            |p| {
                assert!(p.len() >= 8);
                true
            },
        )
        .unwrap();
        assert!(begun >= 1);
    }
}

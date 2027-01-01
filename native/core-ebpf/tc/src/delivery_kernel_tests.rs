//! DK1-DK3 of [`crate::delivery_kernel`].

use super::*;
use crate::delivery::tc_optional_sysctl_unavailable;

fn attr(t: u16, v: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&((4 + v.len()) as u16).to_ne_bytes());
    out.extend_from_slice(&t.to_ne_bytes());
    out.extend_from_slice(v);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

fn link(index: i32, flags: u32, name: &str, attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut p = vec![0u8; IFINFOMSG_LEN];
    p[4..8].copy_from_slice(&index.to_ne_bytes());
    p[8..12].copy_from_slice(&flags.to_ne_bytes());
    p.extend(attr(IFLA_IFNAME, format!("{name}\0").as_bytes()));
    for a in attrs {
        p.extend_from_slice(a);
    }
    p
}

/// DK1: link_linux.go:1760-1770, 1793-1803, 1945-1958, 2031-2033
#[test]
fn dk1_parse_delivery_link() {
    let up_running = (libc::IFF_UP | libc::IFF_RUNNING) as u32;
    let p = link(
        7,
        up_running,
        "sbt00010002",
        &[
            attr(IFLA_ADDRESS, &[2, 0, 0, 0, 0, 1]),
            attr(IFLA_MTU, &1400u32.to_ne_bytes()),
            attr(IFLA_LINKINFO, &attr(IFLA_INFO_KIND, b"netkit\0")),
        ],
    );
    let l = parse_delivery_link(&p).unwrap();
    assert_eq!(
        l,
        DeliveryLinkInfo {
            index: 7,
            kind: "netkit".into(),
            hardware_addr: vec![2, 0, 0, 0, 0, 1],
            up: true,
            running: true,
            mtu: 1400
        }
    );
    // no kind: Device ("device"); an all-zero address is no address; flags read separately
    let p = link(1, libc::IFF_UP as u32, "lo", &[attr(IFLA_ADDRESS, &[0; 6])]);
    let l = parse_delivery_link(&p).unwrap();
    assert_eq!((l.kind.as_str(), l.hardware_addr.len(), l.up, l.running), ("device", 0, true, false));
    assert!(parse_delivery_link(&[0; 8]).is_none());
}

/// DK2: link_linux.go:1655-1679, 1621-1648, 1735-1756; tc_netlink.go:301-307
#[test]
fn dk2_link_by_name() {
    let e = |errno: i32| NlError { errno: Some(errno), message: "x".into() };
    let one = || Ok(vec![(RTM_NEWLINK, link(5, 0, "a", &[]))]);
    let no_dump = || -> Result<Vec<NlMessage>, NlError> { panic!("no dump") };
    let flag = AtomicBool::new(false);
    assert_eq!(delivery_link_by_name_with("a", &flag, one, no_dump).unwrap().unwrap().index, 5);
    // not found: ENODEV / ENOENT from the request, or no reply
    for errno in [libc::ENODEV, libc::ENOENT] {
        assert_eq!(delivery_link_by_name_with("a", &flag, || Err(e(errno)), no_dump).unwrap(), None);
    }
    assert_eq!(delivery_link_by_name_with("a", &flag, || Ok(vec![]), no_dump).unwrap(), None);
    // two replies, other errors
    let two = || Ok(vec![(RTM_NEWLINK, link(5, 0, "a", &[])), (RTM_NEWLINK, link(6, 0, "a", &[]))]);
    assert_eq!(delivery_link_by_name_with("a", &flag, two, no_dump).unwrap_err().message, "More than one link found");
    assert_eq!(
        delivery_link_by_name_with("a", &flag, || Err(e(libc::EPERM)), no_dump).unwrap_err().errno,
        Some(libc::EPERM)
    );
    assert!(!flag.load(Ordering::Relaxed));
    // EINVAL: the dump, first link of that name; later lookups dump without a get
    let dump = || {
        Ok(vec![
            (RTM_NEWLINK, link(3, 0, "b", &[])),
            (RTM_NEWLINK, link(4, 0, "a", &[])),
            (RTM_NEWLINK, link(9, 0, "a", &[])),
        ])
    };
    assert_eq!(delivery_link_by_name_with("a", &flag, || Err(e(libc::EINVAL)), dump).unwrap().unwrap().index, 4);
    assert!(flag.load(Ordering::Relaxed));
    let no_get = || -> Result<Vec<NlMessage>, NlError> { panic!("no get") };
    assert_eq!(delivery_link_by_name_with("c", &flag, no_get, dump).unwrap(), None);
}

/// DK3: tc_delivery.go:87-108
#[test]
fn dk3_sysctl_files() {
    let dir = std::env::temp_dir().join(format!("ck-dk3-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("rp_filter");
    let path = path.to_str().unwrap();
    std::fs::write(path, "1\n").unwrap();
    assert_eq!(read_sysctl_file(path).unwrap(), "1\n");
    write_sysctl_file(path, "0").unwrap();
    assert_eq!(read_sysctl_file(path).unwrap(), "0");
    let missing = dir.join("missing");
    let err = read_sysctl_file(missing.to_str().unwrap()).unwrap_err();
    assert_eq!(err.errno, Some(libc::ENOENT));
    assert!(tc_optional_sysctl_unavailable(&err));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// DK4: tc_dataplane.go:31; tc_delivery.go:28-35, 59-60
#[test]
fn dk4_sequence_pid_random() {
    let c = AtomicU32::new(u32::MAX - 1);
    assert_eq!(next_sequence_in(&c), u32::MAX);
    assert_eq!(next_sequence_in(&c), 0);
    assert_eq!(next_sequence_in(&c), 1);
    let a = next_tc_veth_sequence();
    assert_eq!(next_tc_veth_sequence(), a.wrapping_add(1));
    assert_eq!(process_id(), std::process::id());
    // 6 bytes; two draws of 48 random bits are equal with negligible probability
    assert_ne!(random_bytes().unwrap(), random_bytes().unwrap());
}

/// DK4: crypto/internal/sysrand rand_getrandom.go:41-63, rand.go:34-49, 59-77 — short reads and
/// EINTR go on, ENOSYS reads /dev/urandom, other errors carry Go's fatal text and the errno
#[test]
fn dk4_random_bytes_errors_are_go_text() {
    let mut b = [0u8; 6];
    let mut calls = 0;
    let r = random_bytes_with(
        &mut b,
        |buf| {
            calls += 1;
            match calls {
                1 => Ok(2),
                2 => Err(libc::EINTR),
                _ => {
                    buf.fill(7);
                    Ok(buf.len())
                }
            }
        },
        |_| panic!("no fallback"),
    );
    assert_eq!((r, calls, b), (Ok(()), 3, [0, 0, 7, 7, 7, 7]));
    let e = random_bytes_with(&mut b, |_| Err(libc::EIO), |_| panic!("no fallback")).unwrap_err();
    assert_eq!(e.errno, Some(libc::EIO));
    assert_eq!(e.message, format!("{RAND_READ_FAILED}input/output error"));
    assert_eq!(
        e.message,
        "crypto/rand: failed to read random data (see https://go.dev/issue/66821): input/output error"
    );
    // ENOSYS: the rest from /dev/urandom; its PathError keeps the fatal prefix
    let mut b = [0u8; 4];
    let r = random_bytes_with(
        &mut b,
        |_| Err(libc::ENOSYS),
        |rest| {
            rest.fill(9);
            Ok(())
        },
    );
    assert_eq!((r, b), (Ok(()), [9; 4]));
    let e = random_bytes_with(
        &mut b,
        |_| Err(libc::ENOSYS),
        |_| {
            Err(KernelError {
                errno: Some(libc::ENOENT),
                message: "open /dev/urandom: no such file or directory".into(),
            })
        },
    )
    .unwrap_err();
    assert_eq!(e.message, format!("{RAND_READ_FAILED}open /dev/urandom: no such file or directory"));
    let mut b = [0u8; 8];
    urandom_read(&mut b).unwrap();
}

/// DK5: tc_delivery_host.go:43-59; link_linux.go:378-391, 1606-1619
#[test]
fn dk5_link_requests() {
    let up = libc::IFF_UP as u32;
    let ack = (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16;
    let msg = |index: i32, flags: u32, change: u32| {
        let mut m = vec![0u8; 16];
        m[4..8].copy_from_slice(&index.to_ne_bytes());
        m[8..12].copy_from_slice(&flags.to_ne_bytes());
        m[12..16].copy_from_slice(&change.to_ne_bytes());
        m
    };
    let d = dormant_request(12);
    assert_eq!((d.msg_type, d.flags), (libc::RTM_SETLINK, ack));
    assert_eq!(d.fixed, msg(12, 0, 0));
    assert_eq!(d.attrs, vec![(17, vec![1]), (16, vec![5])]);
    let u = link_set_up_request(12);
    assert_eq!((u.msg_type, u.flags, u.fixed, u.attrs.len()), (libc::RTM_NEWLINK, ack, msg(12, up, up), 0));
    let x = link_del_request(12);
    assert_eq!((x.msg_type, x.flags, x.fixed, x.attrs.len()), (libc::RTM_DELLINK, ack, msg(12, 0, 0), 0));
    assert_eq!((libc::IFLA_LINKMODE, libc::IFLA_OPERSTATE), (17, 16));
}

/// DK3: tc_delivery.go:97, :104 return os.ReadFile / os.WriteFile errors unwrapped, i.e.
/// `*fs.PathError` "<op> <path>: <Errno.Error()>".
#[test]
fn dk3_sysctl_errors_are_go_path_errors() {
    let dir = std::env::temp_dir().join(format!("ck-dk3-err-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let missing = dir.join("missing");
    let missing = missing.to_str().unwrap();
    assert_eq!(read_sysctl_file(missing).unwrap_err().message, format!("open {missing}: no such file or directory"));
    let d = dir.to_str().unwrap();
    let err = write_sysctl_file(d, "1").unwrap_err();
    assert_eq!((err.errno, err.message), (Some(libc::EISDIR), format!("open {d}: is a directory")));
    std::fs::remove_dir_all(&dir).unwrap();
}

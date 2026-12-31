use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use super::*;

fn key(process_id: u32) -> ProcessInfoKey {
    ProcessInfoKey { process_id, user_id: 1000 }
}

/// P1 — process_info_cache_test.go TestProcessInfoCacheLifetime; process_info_cache.go:17-21, :62-72
#[test]
fn p1_lifetime() {
    let cache = ProcessInfoCache::new();
    let now = Instant::now();
    cache.store(key(42), Some("/bin/client"), None, now);
    assert_eq!(cache.load(key(42), now + PROCESS_INFO_CACHE_LIFETIME / 2), Some((Some("/bin/client"), None)));
    assert_eq!(cache.load(key(42), now + PROCESS_INFO_CACHE_LIFETIME), None);
    assert_eq!(cache.len(), 0);
}

/// P2 — TestProcessInfoCacheReusesFailedLookup, TestProcessInfoNegativeCacheLifetime; :104-108
#[test]
fn p2_failed_lookup_is_cached_briefly() {
    let cache = ProcessInfoCache::new();
    let calls = AtomicUsize::new(0);
    let resolve = || {
        calls.fetch_add(1, Ordering::SeqCst);
        (Some(42u32), Some("process exited".to_string()))
    };
    let (first, first_resolved) = cache.load_or_resolve(key(42), resolve);
    let (second, second_resolved) = cache.load_or_resolve(key(42), || unreachable!());
    assert_eq!(first, (Some(42), Some("process exited".into())));
    assert!(first_resolved && !second_resolved);
    assert_eq!(second, first);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let now = Instant::now();
    cache.store(key(7), Some(7), Some("gone".into()), now);
    assert!(cache.load(key(7), now + PROCESS_INFO_NEGATIVE_CACHE_LIFETIME / 2).is_some());
    assert!(cache.load(key(7), now + PROCESS_INFO_NEGATIVE_CACHE_LIFETIME).is_none());
}

/// P3 — TestProcessInfoCacheIsBounded; :96-103
#[test]
fn p3_bounded() {
    let cache = ProcessInfoCache::new();
    let now = Instant::now();
    for pid in 0..(PROCESS_INFO_CACHE_CAPACITY as u32 + 32) {
        cache.store(ProcessInfoKey { process_id: pid, user_id: 0 }, Some(()), None, now);
    }
    assert_eq!(cache.len(), PROCESS_INFO_CACHE_CAPACITY);
    // replacing a present key in a full cache evicts nothing
    cache.store(
        ProcessInfoKey { process_id: PROCESS_INFO_CACHE_CAPACITY as u32 + 31, user_id: 0 },
        Some(()),
        None,
        now,
    );
    assert_eq!(cache.len(), PROCESS_INFO_CACHE_CAPACITY);
}

/// P4 — TestProcessInfoCacheExpiryOrder; :84-95, :109-113
#[test]
fn p4_expiry_order() {
    let c = ProcessInfoCache::new();
    let start = Instant::now();
    let ms = Duration::from_millis;
    let k = |pid| ProcessInfoKey { process_id: pid, user_id: 0 };
    let err = || Some("unavailable".to_string());
    c.store(k(1), Some(()), None, start);
    c.store(k(3), Some(()), err(), start);
    c.store(k(2), Some(()), err(), start + ms(1));
    c.store(k(3), Some(()), None, start + ms(2));
    c.store(k(4), Some(()), None, start + PROCESS_INFO_NEGATIVE_CACHE_LIFETIME);
    assert_eq!(c.len(), 4, "entry removed at superseded deadline");
    c.store(k(5), Some(()), None, start + PROCESS_INFO_NEGATIVE_CACHE_LIFETIME + ms(1));
    assert!(!c.lock().entries.contains_key(&k(2)));
    assert_eq!(c.len(), 4, "negative cache deadline missed");
    c.store(k(6), Some(()), None, start + PROCESS_INFO_CACHE_LIFETIME);
    assert!(!c.lock().entries.contains_key(&k(1)), "positive cache deadline missed");
    assert_eq!(c.load(k(3), start + PROCESS_INFO_CACHE_LIFETIME), Some((Some(()), None)), "replacement expired early");
}

/// P5 — TestProcessInfoCacheCombinesConcurrentMisses; :116-153
#[test]
fn p5_concurrent_misses_resolve_once() {
    const CALLERS: usize = 32;
    let cache = Arc::new(ProcessInfoCache::<&'static str>::new());
    let calls = Arc::new(AtomicUsize::new(0));
    let (started_tx, started_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
    let mut handles = Vec::new();
    for _ in 0..CALLERS {
        let (cache, calls, started_tx, release_rx) =
            (cache.clone(), calls.clone(), started_tx.clone(), release_rx.clone());
        handles.push(std::thread::spawn(move || {
            cache.load_or_resolve(key(42), || {
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    started_tx.send(()).unwrap();
                }
                release_rx.lock().unwrap().recv().unwrap();
                (Some("/bin/client"), None)
            })
        }));
    }
    started_rx.recv().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while cache.waiters(key(42)) != Some(CALLERS - 1) {
        assert!(Instant::now() < deadline, "concurrent lookups did not join the in-flight lookup");
        std::thread::sleep(Duration::from_millis(1));
    }
    release_tx.send(()).unwrap();
    let mut performed = 0;
    for h in handles {
        let ((info, err), resolved) = h.join().unwrap();
        assert_eq!((info, err), (Some("/bin/client"), None));
        performed += usize::from(resolved);
    }
    assert_eq!((calls.load(Ordering::SeqCst), performed), (1, 1));
}

fn owner(pid: u32) -> ProcessSocketOwner {
    ProcessSocketOwner { process_id: pid, user_id: 10123 }
}

/// P6, P7 — tc_connection.go:145-151
#[test]
fn p6_p7_no_cookie_or_no_tracker() {
    let cache = ProcessInfoCache::<u32>::new();
    let asked = AtomicUsize::new(0);
    let tracker = |_c: u64| -> io::Result<ProcessSocketOwner> {
        asked.fetch_add(1, Ordering::SeqCst);
        Ok(owner(1))
    };
    let mut traces = Vec::new();
    assert_eq!(
        lookup_process_info(0, Some(&tracker), &cache, |o| (Some(o.process_id), None), &mut |m| traces.push(m)),
        None
    );
    assert_eq!(asked.load(Ordering::SeqCst), 0);
    assert_eq!(lookup_process_info(9, None, &cache, |o| (Some(o.process_id), None), &mut |m| traces.push(m)), None);
    assert!(traces.is_empty());
}

/// P8 — tc_connection.go:152-156
#[test]
fn p8_tracker_error() {
    let cache = ProcessInfoCache::<u32>::new();
    let tracker = |_c: u64| -> io::Result<ProcessSocketOwner> { Err(io::Error::from_raw_os_error(libc::ENOENT)) };
    let mut traces = Vec::new();
    let got = lookup_process_info(9, Some(&tracker), &cache, |_| unreachable!(), &mut |m| traces.push(m));
    assert_eq!(got, None);
    assert_eq!(traces.len(), 1);
    assert!(traces[0].starts_with("lookup eBPF socket process owner: "));
}

/// P9 — tc_connection.go:157-168
#[test]
fn p9_resolved_through_the_cache_with_a_partial_owner() {
    let cache = ProcessInfoCache::<(u32, u32)>::new();
    let tracker = |cookie: u64| -> io::Result<ProcessSocketOwner> { Ok(owner(cookie as u32)) };
    let mut traces = Vec::new();
    let resolve = |o: ProcessSocketOwner| (Some((o.process_id, o.user_id)), Some("no such file".to_string()));
    let got = lookup_process_info(77, Some(&tracker), &cache, resolve, &mut |m| traces.push(m));
    assert_eq!(got, Some((77, 10123)));
    assert_eq!(traces, ["resolve eBPF socket process path: no such file"]);
    // the cached hit: same owner, traced no more, not resolved again
    let got = lookup_process_info(77, Some(&tracker), &cache, |_| unreachable!(), &mut |m| traces.push(m));
    assert_eq!((got, traces.len()), (Some((77, 10123)), 1));
}

/// P10 — searcher_linux.go:133-155
#[test]
fn p10_find_process_info_by_pid() {
    let root = std::env::temp_dir().join(format!("ck-pic-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for (pid, target) in
        [(10, "/usr/bin/curl (deleted)"), (11, "/system/bin/app_process64"), (12, "/data/app/x/lib/arm64/libfoo.so")]
    {
        std::fs::create_dir_all(root.join(pid.to_string())).unwrap();
        std::os::unix::fs::symlink(target, root.join(pid.to_string()).join("exe")).unwrap();
    }
    let (info, err) = find_process_info_by_pid(&root, 10, 10123, false);
    assert_eq!(err, None);
    assert_eq!(
        info,
        Some(ProcessOwnerInfo {
            process_id: 10,
            user_id: 10123,
            process_paths: vec!["/usr/bin/curl".into()],
            ..Default::default()
        })
    );
    assert_eq!(find_process_info_by_pid(&root, 11, 0, true).0.unwrap().process_paths, Vec::<String>::new());
    assert_eq!(find_process_info_by_pid(&root, 11, 0, false).0.unwrap().process_paths, ["/system/bin/app_process64"]);
    assert_eq!(
        find_process_info_by_pid(&root, 12, 0, true).0.unwrap().process_paths,
        ["/data/app/x/lib/arm64/libfoo.so"]
    );
    // a missing process keeps pid and uid, no path, and returns the error
    let (info, err) = find_process_info_by_pid(&root, 99, 5, false);
    assert_eq!(
        info,
        Some(ProcessOwnerInfo { process_id: 99, user_id: 5, process_paths: vec![], ..Default::default() })
    );
    assert!(err.is_some());
    std::fs::remove_dir_all(&root).unwrap();
}

struct Packages;

impl PackageNames for Packages {
    fn shared_package_by_id(&self, id: u32) -> Option<String> {
        (id == 1000).then(|| "android.uid.system".to_string())
    }
    fn packages_by_id(&self, id: u32) -> Option<Vec<String>> {
        match id {
            1000 => {
                Some(vec!["com.android.settings".into(), "android.uid.system".into(), "com.android.settings".into()])
            }
            10123 => Some(vec!["org.example.app".into()]),
            _ => None,
        }
    }
}

/// P11 — searcher.go:46-65
#[test]
fn p11_complete_process_info() {
    // user name for a known uid; a set name is kept; -1 asks nothing
    let mut info = ProcessOwnerInfo { user_id: 0, ..Default::default() };
    complete_process_info(&mut info, |uid| (uid == 0).then(|| "root".to_string()), None);
    assert_eq!((info.user_name.as_str(), info.package_names.len()), ("root", 0));
    let mut named = ProcessOwnerInfo { user_id: 0, user_name: "kept".into(), ..Default::default() };
    complete_process_info(&mut named, |_| panic!("not asked"), None);
    assert_eq!(named.user_name, "kept");
    let mut unknown = ProcessOwnerInfo { user_id: -1, ..Default::default() };
    complete_process_info(&mut unknown, |_| panic!("not asked"), Some(&Packages));
    assert!(unknown.package_names.is_empty());
    // the app id of another Android user (uid 10_001_000), shared user first, uniq in order
    let mut system = ProcessOwnerInfo { user_id: 10_001_000, ..Default::default() };
    complete_process_info(&mut system, |_| None, Some(&Packages));
    assert_eq!(system.user_name, "");
    assert_eq!(system.package_names, ["android.uid.system", "com.android.settings"]);
    let mut app = ProcessOwnerInfo { user_id: 10123, ..Default::default() };
    complete_process_info(&mut app, |_| None, Some(&Packages));
    assert_eq!(app.package_names, ["org.example.app"]);
    let mut none = ProcessOwnerInfo { user_id: 10999, ..Default::default() };
    complete_process_info(&mut none, |_| None, Some(&Packages));
    assert!(none.package_names.is_empty());
}

/// P11 — `user.LookupId` over a passwd file
#[test]
fn p11_lookup_user_name() {
    let dir = std::env::temp_dir().join(format!("ck-passwd-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let passwd = dir.join("passwd");
    std::fs::write(&passwd, "# comment\nroot:x:0:0:root:/root:/bin/sh\nbroken\nshell:x:2000:2000::/:/bin/sh\n")
        .unwrap();
    assert_eq!(lookup_user_name(&passwd, 0).as_deref(), Some("root"));
    assert_eq!(lookup_user_name(&passwd, 2000).as_deref(), Some("shell"));
    assert_eq!(lookup_user_name(&passwd, 10123), None);
    assert_eq!(lookup_user_name(&dir.join("missing"), 0), None);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// P12 — searcher_linux.go:144-155: completed after the path read, also when it failed
#[test]
fn p12_find_complete_process_info_by_pid() {
    let root = std::env::temp_dir().join(format!("ck-proc-complete-{}", std::process::id()));
    std::fs::create_dir_all(root.join("10")).unwrap();
    std::os::unix::fs::symlink("/usr/bin/curl", root.join("10").join("exe")).unwrap();
    let (info, err) = find_complete_process_info_by_pid(&root, 10, 10123, false, |_| None, Some(&Packages));
    let info = info.unwrap();
    assert_eq!(
        (info.process_paths.as_slice(), info.package_names.as_slice(), err),
        (&["/usr/bin/curl".to_string()][..], &["org.example.app".to_string()][..], None)
    );
    let (info, err) = find_complete_process_info_by_pid(&root, 99, 0, false, |_| Some("root".into()), None);
    assert_eq!(info.unwrap().user_name, "root");
    assert!(err.is_some());
    std::fs::remove_dir_all(&root).unwrap();
}

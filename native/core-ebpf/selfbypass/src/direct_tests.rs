use super::direct::*;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashSet};
use std::io;

#[test]
fn rejects_invalid_capacity() {
    assert!(validate_capacity(0).is_err());
    assert!(validate_capacity(MAX_CONFIGURABLE_MAP_CAPACITY + 1).is_err());
    assert_eq!(validate_capacity(SOCKET_CAPACITY).unwrap(), SOCKET_CAPACITY);
}

fn no_kernel() -> io::Result<u32> {
    Err(io::Error::other("no"))
}

#[test]
fn resolves_owner_tgid() {
    assert_eq!(resolve_owner_tgid(42, "Name:\tx\n", false, &no_kernel).unwrap(), 42);
    assert_eq!(resolve_owner_tgid(42, "NSpid:\t100\t5\n", false, &no_kernel).unwrap(), 100);
    assert_eq!(resolve_owner_tgid(5, "NSpid:\t100\t5\n", true, &no_kernel).unwrap(), 100);
    assert_eq!(resolve_owner_tgid(5, "NSpid:\t5\n", true, &|| Ok(77)).unwrap(), 77);
    assert!(resolve_owner_tgid(5, "NSpid:\t5\n", true, &no_kernel).is_err());
    assert!(resolve_owner_tgid(0, "", false, &no_kernel).is_err());
    assert!(resolve_owner_tgid(1, "NSpid:\tx\n", false, &no_kernel).is_err());
}

#[test]
fn direct_tgid_fallback_clears() {
    let mut d = DirectTgid::default();
    assert!(d.fallback().is_err());
    d.set(9);
    assert_eq!(d.tgid(), 9);
    d.fallback().unwrap();
    assert_eq!(d.tgid(), 0);
}

struct FakeMap(RefCell<BTreeMap<u64, u32>>, usize);
impl SocketMetadataMap for FakeMap {
    fn entries(&self) -> io::Result<Vec<(u64, u32)>> {
        Ok(self.0.borrow().iter().map(|(k, v)| (*k, *v)).collect())
    }
    fn delete(&self, c: u64) -> io::Result<bool> {
        Ok(self.0.borrow_mut().remove(&c).is_some())
    }
}
impl FakeMap {
    fn insert(&self, c: u64) -> io::Result<()> {
        let mut m = self.0.borrow_mut();
        if m.len() >= self.1 {
            return Err(io::Error::from_raw_os_error(7));
        }
        m.insert(c, SOCKET_METADATA_SELF_BYPASS);
        Ok(())
    }
}
struct Open(HashSet<u64>);
impl OpenSockets for Open {
    fn open_cookies(&self) -> io::Result<HashSet<u64>> {
        Ok(self.0.clone())
    }
}

#[test]
fn reclaims_closed_sockets_when_full() {
    let map = FakeMap(RefCell::new(BTreeMap::new()), 2);
    map.insert(1).unwrap();
    map.insert(2).unwrap();
    map.0.borrow_mut().insert(3, 0); // not self-bypass: never reclaimed
    let map = FakeMap(map.0, 3);
    let open = Open([1].into_iter().collect());
    insert_reclaiming(&|| map.insert(4), &map, &open).unwrap();
    let keys: Vec<u64> = map.0.borrow().keys().copied().collect();
    assert_eq!(keys, vec![1, 3, 4]);
    // Everything open: full error is returned.
    let open = Open([1, 4].into_iter().collect());
    let e = insert_reclaiming(&|| map.insert(5), &map, &open).unwrap_err();
    assert!(is_map_full(&e));
}

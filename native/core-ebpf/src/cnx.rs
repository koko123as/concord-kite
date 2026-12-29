//! CN direct exclusion by uid (`direct-cn-exclude-uid-file`).
//!
//! With `direct-cn` the data plane sends CN destinations direct without the core. That is only the
//! core's own decision when no earlier rule could route a CN address elsewhere; a process rule
//! (`PROCESS-NAME,com.app,Proxy` before `GEOIP,CN,DIRECT`) can, but only for that app. concordd
//! resolves such rules to uids and writes them to the exclude file; for those uids a CN
//! destination is steered like any other and the core applies its rules (honk
//! doc/en/design/routing.md: a process predicate is decided first, in the kernel, by the uid, so it
//! is not a barrier to the destination-only CN decision for every other app).
//!
//! The direct tries carry why an entry is direct (`DIRECT_ALWAYS` / `DIRECT_CN`); the uid map
//! carries `U_CNX` for the excluded uids. Only a `DIRECT_CN` hit is subject to the exclusion: the
//! reserved ranges, DNS upstreams, bypass CIDRs and the phone's own addresses stay direct for
//! everyone. A CN network that lies inside a direct-always entry is left out of the trie, so the
//! longest-prefix match lands on the always entry.
use std::path::Path;

use core_ebpf_common::{DIRECT_ALWAYS, DIRECT_CN};

use crate::cidr::{Cidr4, Cidr6};

fn in4(outer: &Cidr4, inner: &Cidr4) -> bool {
    inner.len >= outer.len && outer.contains(inner.addr)
}

fn in6(outer: &Cidr6, inner: &Cidr6) -> bool {
    inner.len >= outer.len && outer.contains(inner.addr)
}

/// The IPv4 direct trie's entries: every `always` network as `DIRECT_ALWAYS`, every CN network
/// not inside one of them as `DIRECT_CN`; sorted by (address, length), one entry per network.
pub fn tag4(always: &[Cidr4], cn: &[Cidr4]) -> Vec<(Cidr4, u8)> {
    let mut v: Vec<(Cidr4, u8)> = always.iter().map(|c| (*c, DIRECT_ALWAYS)).collect();
    v.extend(cn.iter().filter(|c| !always.iter().any(|a| in4(a, c))).map(|c| (*c, DIRECT_CN)));
    v.sort_by_key(|(c, t)| (u32::from(c.addr), c.len, *t));
    v.dedup_by_key(|(c, _)| *c);
    v
}

/// The IPv6 direct trie's entries (see `tag4`).
pub fn tag6(always: &[Cidr6], cn: &[Cidr6]) -> Vec<(Cidr6, u8)> {
    let mut v: Vec<(Cidr6, u8)> = always.iter().map(|c| (*c, DIRECT_ALWAYS)).collect();
    v.extend(cn.iter().filter(|c| !always.iter().any(|a| in6(a, c))).map(|c| (*c, DIRECT_CN)));
    v.sort_by_key(|(c, t)| (c.addr, c.len, *t));
    v.dedup_by_key(|(c, _)| *c);
    v
}

/// The exclude file: one uid per line, `#` comments and blank lines skipped; a line that is not a
/// uid is skipped with a warning naming it. Sorted, unique.
pub fn parse_uids(text: &str) -> (Vec<u32>, Vec<String>) {
    let mut v = Vec::new();
    let mut bad = Vec::new();
    for (i, l) in text.lines().enumerate() {
        let l = l.split('#').next().unwrap_or("").trim();
        if l.is_empty() {
            continue;
        }
        match l.parse::<u32>() {
            Ok(u) => v.push(u),
            Err(_) => bad.push(format!("line {}: {l:?} is not a uid", i + 1)),
        }
    }
    v.sort_unstable();
    v.dedup();
    (v, bad)
}

/// Read the exclude file. A missing or unreadable file excludes nobody and says why (a warning,
/// never a failure).
pub fn read_uids(path: &Path) -> (Vec<u32>, Option<String>) {
    match std::fs::read_to_string(path) {
        Ok(t) => {
            let (v, bad) = parse_uids(&t);
            let w = (!bad.is_empty())
                .then(|| format!("ebpf.direct-cn-exclude-uid-file {}: {}", path.display(), bad.join("; ")));
            (v, w)
        }
        Err(e) => (
            Vec::new(),
            Some(format!(
                "ebpf.direct-cn-exclude-uid-file {}: {e} (no uid excluded from the CN direct networks)",
                path.display()
            )),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c4(s: &str) -> Cidr4 {
        Cidr4::parse(s).unwrap()
    }
    fn c6(s: &str) -> Cidr6 {
        Cidr6::parse(s).unwrap()
    }

    #[test]
    fn tags_cn_apart_from_always() {
        let always = [c4("10.0.0.0/8"), c4("1.0.0.0/8"), c4("223.5.5.5/32")];
        let cn = [c4("1.0.1.0/24"), c4("223.5.0.0/16"), c4("36.0.0.0/10"), c4("10.0.0.0/8")];
        let t = tag4(&always, &cn);
        let s: Vec<String> = t.iter().map(|(c, v)| format!("{c}={v}")).collect();
        // 1.0.1.0/24 lies inside the bypass 1.0.0.0/8 and 10.0.0.0/8 equals one: left out;
        // 223.5.5.5/32 is more specific than its CN network and stays always
        assert_eq!(s, vec!["1.0.0.0/8=1", "10.0.0.0/8=1", "36.0.0.0/10=2", "223.5.0.0/16=2", "223.5.5.5/32=1"]);
        assert_eq!(tag4(&always, &[]).len(), 3);
        assert!(tag4(&[], &cn).iter().all(|(_, v)| *v == DIRECT_CN));
    }

    #[test]
    fn tags_v6() {
        let t = tag6(&[c6("240e::/20")], &[c6("240e::/18"), c6("240e:1::/32"), c6("2408::/16")]);
        let s: Vec<String> = t.iter().map(|(c, v)| format!("{c}={v}")).collect();
        assert_eq!(s, vec!["2408::/16=2", "240e::/18=2", "240e::/20=1"]);
    }

    #[test]
    fn parses_exclude_file() {
        let (v, bad) = parse_uids("# c\n10123\n\n 1010123 # work profile\n10123\nx\n-1\n");
        assert_eq!(v, vec![10123, 1010123]);
        assert_eq!(bad.len(), 2);
        assert!(bad[0].contains("line 6"));
        let (v, w) = read_uids(Path::new("/nonexistent/cn_exclude_uids.txt"));
        assert!(v.is_empty() && w.unwrap().contains("no uid excluded"));
    }
}

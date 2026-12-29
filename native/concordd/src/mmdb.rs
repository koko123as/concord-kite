//! mmdb: the CN networks of run/Country.mmdb as CIDR lists for the core's eBPF direct tables
//! (`direct-cn`, files run/kited/cn4.txt and cn6.txt; see docs/ebpf-config.md).
//!
//! A small read-only MaxMind DB reader written here rather than a crate: it walks the binary
//! search tree once and decodes only what a record needs to say whether its country is CN
//! (`country.iso_code`; a bare string or a list of strings, the sing-geoip / Meta-geoip0 record
//! shapes, are accepted too). Nothing is looked up by address, so a lookup crate would add a
//! dependency (and, for maxminddb, serde) for a few hundred lines of decoding.
//!
//! An IPv6 tree keeps IPv4 under ::/96 and usually aliases other prefixes to that same subtree
//! (::ffff:0:0/96, 2001::/32 Teredo, 2002::/16 6to4): the IPv4 subtree is walked once, as IPv4, and
//! every other path into it is skipped, so no IPv4 network shows up again in the IPv6 list.
//! Records are untrusted input: every offset is bounds-checked, pointers are followed a bounded
//! number of times, and the walk never goes deeper than the address width.
use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::settings::Ini;

pub type Result<T> = std::result::Result<T, String>;

const META_MARKER: &[u8] = b"\xAB\xCD\xEFMaxMind.com";
/// the metadata is within the last 128 KiB of the file
const META_MAX: usize = 128 * 1024;
/// pointers followed for one value (a valid database never chains them)
const MAX_PTR: u32 = 4;
/// nesting of maps / arrays skipped inside one record
const MAX_NEST: u32 = 32;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CnCounts {
    /// CIDRs written to cn4.txt
    pub v4: usize,
    /// CIDRs written to cn6.txt
    pub v6: usize,
}

/// The CN networks of the database, each family sorted, deduplicated and merged.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CnNets {
    pub v4: Vec<(u32, u8)>,
    pub v6: Vec<(u128, u8)>,
}

/// Whether the core's eBPF direct-cn may be on (the settings switch only; the rule-order gate is
/// the generator's). The switch is `EBPF_DIRECT_CN` (or `ebpf_direct_cn`): "1" / "true" (strict)
/// or "2" (loose); off by default.
pub fn direct_cn_active(settings: &Ini) -> bool {
    let on = |v: Option<&str>| matches!(v.map(str::trim), Some("1") | Some("2") | Some("true"));
    on(settings.raw("ebpf_direct_cn")) || on(settings.raw("EBPF_DIRECT_CN"))
}

/// Read `mmdb` and write the CN lists into `out_dir` (cn4.txt and cn6.txt, each replaced
/// atomically: a reader sees the old file or the new one, never part of one). Nothing is written
/// when the database cannot be read.
pub fn write_cn_lists(mmdb: &Path, out_dir: &Path) -> Result<CnCounts> {
    let data = fs::read(mmdb).map_err(|e| format!("无法读取 {}：{e}", mmdb.display()))?;
    let nets = cn_nets(&data)?;
    fs::create_dir_all(out_dir).map_err(|e| format!("无法创建 {}：{e}", out_dir.display()))?;
    let v4: String = nets.v4.iter().map(|&(a, l)| format!("{}/{l}\n", std::net::Ipv4Addr::from(a))).collect();
    let v6: String = nets.v6.iter().map(|&(a, l)| format!("{}/{l}\n", std::net::Ipv6Addr::from(a))).collect();
    let head = |fam: &str, n: usize| format!("# CN {fam} networks from Country.mmdb ({n}), written by concordd\n");
    let f4 = out_dir.join("cn4.txt");
    let f6 = out_dir.join("cn6.txt");
    write_replace(&f6, format!("{}{v6}", head("IPv6", nets.v6.len())).as_bytes())?;
    write_replace(&f4, format!("{}{v4}", head("IPv4", nets.v4.len())).as_bytes())?;
    Ok(CnCounts { v4: nets.v4.len(), v6: nets.v6.len() })
}

/// temporary file in the same directory, then rename over the target
fn write_replace(p: &Path, data: &[u8]) -> Result<()> {
    crate::util::write_atomic(p, data, 0o644).map_err(|e| {
        let _ = fs::remove_file(p.with_extension("tmp.concordd"));
        format!("无法写入 {}：{e}", p.display())
    })
}

/// The CN networks of a database image.
pub fn cn_nets(buf: &[u8]) -> Result<CnNets> {
    let db = Db::open(buf)?;
    let mut w = Walk { db: &db, cache: HashMap::new(), v4: Vec::new(), v6: Vec::new() };
    w.run()?;
    let Walk { v4, v6, .. } = w;
    Ok(CnNets { v4: merge_v4(v4), v6: merge_v6(v6) })
}

// ---------------------------------------------------------------------------- the database

struct Db<'a> {
    buf: &'a [u8],
    node_count: u32,
    record_size: u32,
    ip_version: u32,
    /// start of the data section (after the tree and its 16-byte separator)
    data: usize,
}

impl<'a> Db<'a> {
    fn open(buf: &'a [u8]) -> Result<Db<'a>> {
        let tail = buf.len().saturating_sub(META_MAX);
        let at = buf[tail..]
            .windows(META_MARKER.len())
            .rposition(|w| w == META_MARKER)
            .map(|i| tail + i + META_MARKER.len())
            .ok_or("不是 MaxMind DB 文件（找不到元数据）")?;
        let meta = Dec { buf, base: at, end: buf.len() };
        let mut node_count = None;
        let mut record_size = None;
        let mut ip_version = None;
        let mut major = None;
        let (n, mut o) = meta.map_header(at)?;
        for _ in 0..n {
            let (k, o2) = meta.string(o)?;
            let (num, o3) = match k {
                b"node_count" | b"record_size" | b"ip_version" | b"binary_format_major_version" => {
                    let (v, o3) = meta.uint(o2)?;
                    (Some(v), o3)
                }
                _ => (None, meta.skip(o2, 0)?),
            };
            match k {
                b"node_count" => node_count = num,
                b"record_size" => record_size = num,
                b"ip_version" => ip_version = num,
                b"binary_format_major_version" => major = num,
                _ => {}
            }
            o = o3;
        }
        let bad = |what: &str| format!("MaxMind DB 元数据无效：{what}");
        if major.is_some_and(|m| m != 2) {
            return Err(bad("binary_format_major_version"));
        }
        let node_count = node_count.filter(|&n| n > 0 && n < (1 << 32)).ok_or_else(|| bad("node_count"))? as u32;
        let record_size = record_size.filter(|&r| matches!(r, 24 | 28 | 32)).ok_or_else(|| bad("record_size"))? as u32;
        let ip_version = ip_version.filter(|&v| matches!(v, 4 | 6)).ok_or_else(|| bad("ip_version"))? as u32;
        let tree = node_count as usize * (record_size as usize * 2 / 8);
        let data = tree + 16;
        if data > at - META_MARKER.len() {
            return Err(bad("搜索树超出文件"));
        }
        Ok(Db { buf, node_count, record_size, ip_version, data })
    }

    /// left (bit 0) or right (bit 1) record of a node
    fn record(&self, node: u32, bit: u8) -> u32 {
        let b = self.buf;
        let w = self.record_size as usize * 2 / 8;
        let o = node as usize * w;
        let be = |s: &[u8]| s.iter().fold(0u32, |a, &x| (a << 8) | x as u32);
        match (self.record_size, bit) {
            (24, 0) => be(&b[o..o + 3]),
            (24, _) => be(&b[o + 3..o + 6]),
            (28, 0) => ((b[o + 3] as u32 & 0xF0) << 20) | be(&b[o..o + 3]),
            (28, _) => ((b[o + 3] as u32 & 0x0F) << 24) | be(&b[o + 4..o + 7]),
            (_, 0) => be(&b[o..o + 4]),
            (_, _) => be(&b[o + 4..o + 8]),
        }
    }

    fn dec(&self) -> Dec<'a> {
        Dec { buf: self.buf, base: self.data, end: self.buf.len() }
    }

    /// whether the record a data pointer names says CN
    fn is_cn(&self, rec: u32) -> Result<bool> {
        let off = (rec - self.node_count) as usize;
        let off = off.checked_sub(16).ok_or("MaxMind DB 记录指针无效")?;
        let d = self.dec();
        d.is_cn(self.data.checked_add(off).ok_or("MaxMind DB 记录指针无效")?)
    }
}

// ---------------------------------------------------------------------------- data section

const T_PTR: u8 = 1;
const T_STR: u8 = 2;
const T_DOUBLE: u8 = 3;
const T_MAP: u8 = 7;
const T_ARRAY: u8 = 11;
const T_BOOL: u8 = 14;
const T_FLOAT: u8 = 15;

/// decoder over one section: pointers are relative to `base`
struct Dec<'a> {
    buf: &'a [u8],
    base: usize,
    end: usize,
}

fn trunc() -> String {
    "MaxMind DB 数据被截断".into()
}

impl Dec<'_> {
    fn byte(&self, o: usize) -> Result<u8> {
        if o < self.end {
            Ok(self.buf[o])
        } else {
            Err(trunc())
        }
    }

    fn be(&self, o: usize, n: usize) -> Result<u64> {
        if n > 8 || o.checked_add(n).is_none_or(|e| e > self.end) {
            return Err(trunc());
        }
        Ok(self.buf[o..o + n].iter().fold(0u64, |a, &x| (a << 8) | x as u64))
    }

    /// (type, size or pointer target, offset of the payload)
    fn header(&self, o: usize) -> Result<(u8, usize, usize)> {
        let c = self.byte(o)?;
        let mut o = o + 1;
        let mut t = c >> 5;
        if t == T_PTR {
            let ss = (c >> 3) & 3;
            let v = (c & 7) as u64;
            let p = match ss {
                0 => (v << 8) | self.be(o, 1)?,
                1 => ((v << 16) | self.be(o, 2)?) + 2048,
                2 => ((v << 24) | self.be(o, 3)?) + 526_336,
                _ => self.be(o, 4)?,
            };
            return Ok((T_PTR, p as usize, o + ss as usize + 1));
        }
        if t == 0 {
            t = 7u8.checked_add(self.byte(o)?).ok_or("MaxMind DB 类型无效")?;
            o += 1;
        }
        let mut s = (c & 31) as usize;
        if s >= 29 {
            let n = s - 28;
            let add = [29usize, 285, 65_821][n - 1];
            s = add + self.be(o, n)? as usize;
            o += n;
        }
        Ok((t, s, o))
    }

    /// the header of the value at `o`, pointers followed (the offset after the value at `o`
    /// itself is not tracked here)
    fn resolve(&self, o: usize, depth: u32) -> Result<(u8, usize, usize)> {
        let (t, s, p) = self.header(o)?;
        if t != T_PTR {
            return Ok((t, s, p));
        }
        if depth >= MAX_PTR {
            return Err("MaxMind DB 指针层数过多".into());
        }
        self.resolve(self.base.checked_add(s).ok_or_else(trunc)?, depth + 1)
    }

    /// offset after the value at `o` (a pointer counts as its own bytes)
    fn skip(&self, o: usize, nest: u32) -> Result<usize> {
        if nest > MAX_NEST {
            return Err("MaxMind DB 嵌套过深".into());
        }
        let (t, s, p) = self.header(o)?;
        let after = |n: usize| p.checked_add(n).filter(|&e| e <= self.end).ok_or_else(trunc);
        match t {
            T_PTR => Ok(p),
            T_MAP => {
                let mut q = p;
                for _ in 0..s {
                    q = self.skip(q, nest + 1)?;
                    q = self.skip(q, nest + 1)?;
                }
                Ok(q)
            }
            T_ARRAY => {
                let mut q = p;
                for _ in 0..s {
                    q = self.skip(q, nest + 1)?;
                }
                Ok(q)
            }
            T_BOOL => Ok(p),
            T_DOUBLE => after(8),
            T_FLOAT => after(4),
            // data cache container / end marker: not in a record
            12 | 13 => Err("MaxMind DB 类型无效".into()),
            t if t > T_FLOAT => Err("MaxMind DB 类型无效".into()),
            _ => after(s),
        }
    }

    /// (string bytes, offset after the value at `o`)
    fn string(&self, o: usize) -> Result<(&[u8], usize)> {
        let next = self.skip(o, 0)?;
        let (t, s, p) = self.resolve(o, 0)?;
        if t != T_STR || p.checked_add(s).is_none_or(|e| e > self.end) {
            return Err("MaxMind DB 键不是字符串".into());
        }
        Ok((&self.buf[p..p + s], next))
    }

    /// (unsigned integer, offset after the value at `o`)
    fn uint(&self, o: usize) -> Result<(u64, usize)> {
        let next = self.skip(o, 0)?;
        let (t, s, p) = self.resolve(o, 0)?;
        if !matches!(t, 5 | 6 | 8 | 9) || s > 8 {
            return Err("MaxMind DB 元数据不是整数".into());
        }
        Ok((self.be(p, s)?, next))
    }

    /// (pair count, offset of the first key) of the map at `o` (pointers followed)
    fn map_header(&self, o: usize) -> Result<(usize, usize)> {
        let (t, s, p) = self.resolve(o, 0)?;
        if t != T_MAP {
            return Err("MaxMind DB 值不是映射".into());
        }
        Ok((s, p))
    }

    /// the value of `key` in the map at `o`
    fn lookup(&self, o: usize, key: &[u8]) -> Result<Option<usize>> {
        let (t, s, p) = self.resolve(o, 0)?;
        if t != T_MAP {
            return Ok(None);
        }
        let mut q = p;
        for _ in 0..s {
            let (k, v) = self.string(q)?;
            if k == key {
                return Ok(Some(v));
            }
            q = self.skip(v, 0)?;
        }
        Ok(None)
    }

    fn str_is(&self, o: usize, want: &[u8]) -> Result<bool> {
        let (t, s, p) = self.resolve(o, 0)?;
        Ok(t == T_STR && p.checked_add(s).is_some_and(|e| e <= self.end) && &self.buf[p..p + s] == want)
    }

    /// country.iso_code == "CN" (or the record is the string "CN", or a list holding it)
    fn is_cn(&self, o: usize) -> Result<bool> {
        let (t, s, p) = self.resolve(o, 0)?;
        match t {
            T_STR => self.str_is(o, b"CN"),
            T_ARRAY => {
                let mut q = p;
                for _ in 0..s {
                    if self.str_is(q, b"CN")? {
                        return Ok(true);
                    }
                    q = self.skip(q, 0)?;
                }
                Ok(false)
            }
            T_MAP => match self.lookup(o, b"country")? {
                Some(c) => match self.lookup(c, b"iso_code")? {
                    Some(i) => self.str_is(i, b"CN"),
                    None => Ok(false),
                },
                None => Ok(false),
            },
            _ => Ok(false),
        }
    }
}

// ---------------------------------------------------------------------------- the walk

struct Walk<'d, 'a> {
    db: &'d Db<'a>,
    /// data pointer -> CN
    cache: HashMap<u32, bool>,
    v4: Vec<(u32, u8)>,
    v6: Vec<(u128, u8)>,
}

impl Walk<'_, '_> {
    fn run(&mut self) -> Result<()> {
        let db = self.db;
        if db.ip_version == 4 {
            return self.walk4(0, 0, 0);
        }
        // the IPv4 subtree: 96 zero bits from the root
        let mut node = 0u32;
        let mut depth = 0u8;
        while depth < 96 {
            node = db.record(node, 0);
            depth += 1;
            if node >= db.node_count {
                break;
            }
        }
        if depth == 96 && node < db.node_count {
            self.walk6(0, 0, 0, Some(node))?;
            self.walk4(node, 0, 0)
        } else {
            // ::/depth ends in a record above ::/96: it covers all of IPv4 (and more IPv6)
            if node > db.node_count && self.cn(node)? {
                self.v4.push((0, 0));
            }
            self.walk6(0, 0, 0, None)
        }
    }

    fn cn(&mut self, rec: u32) -> Result<bool> {
        if let Some(&c) = self.cache.get(&rec) {
            return Ok(c);
        }
        let c = self.db.is_cn(rec)?;
        self.cache.insert(rec, c);
        Ok(c)
    }

    fn walk4(&mut self, node: u32, pfx: u32, depth: u8) -> Result<()> {
        for bit in 0..2u8 {
            let p = if depth < 32 { pfx | ((bit as u32) << (31 - depth)) } else { pfx };
            let d = depth + 1;
            let r = self.db.record(node, bit);
            if r < self.db.node_count {
                if d >= 32 {
                    return Err("MaxMind DB 搜索树过深".into());
                }
                self.walk4(r, p, d)?;
            } else if r > self.db.node_count && self.cn(r)? {
                self.v4.push((p, d));
            }
        }
        Ok(())
    }

    /// `v4node`: the IPv4 subtree, walked separately (as IPv4) and skipped on every path here
    fn walk6(&mut self, node: u32, pfx: u128, depth: u8, v4node: Option<u32>) -> Result<()> {
        for bit in 0..2u8 {
            let p = pfx | ((bit as u128) << (127 - depth));
            let d = depth + 1;
            let r = self.db.record(node, bit);
            if r < self.db.node_count {
                if Some(r) == v4node {
                    // ::/96 itself or an alias of it (::ffff:0:0/96, 2001::/32, 2002::/16)
                    continue;
                }
                if d >= 128 {
                    return Err("MaxMind DB 搜索树过深".into());
                }
                self.walk6(r, p, d, v4node)?;
            } else if r > self.db.node_count && self.cn(r)? {
                // a record above ::/96 that covers IPv4 too is counted once, as IPv4 (run)
                if v4node.is_none() && p == 0 && d <= 96 && bit == 0 {
                    if d < 96 {
                        // keep the IPv6 part outside ::/96
                        self.v6.extend(split_out_v4(d));
                    }
                    continue;
                }
                self.v6.push((p, d));
            }
        }
        Ok(())
    }
}

/// ::/len minus ::/96, as CIDRs
fn split_out_v4(len: u8) -> Vec<(u128, u8)> {
    (len + 1..=96).map(|l| (1u128 << (128 - l), l)).collect()
}

// ---------------------------------------------------------------------------- merging

/// host part of a /len in a `bits`-wide family, with `full` all ones in that width
fn host(full: u128, bits: u32, len: u8) -> u128 {
    if len as u32 >= bits {
        0
    } else {
        full >> len
    }
}

/// sorted, deduplicated, overlapping and adjacent networks joined, as the fewest CIDRs
fn merge(mut nets: Vec<(u128, u8)>, bits: u32) -> Vec<(u128, u8)> {
    let full = if bits == 128 { u128::MAX } else { (1u128 << bits) - 1 };
    // inclusive ranges
    let mut rs: Vec<(u128, u128)> = nets
        .drain(..)
        .filter(|&(_, l)| l as u32 <= bits)
        .map(|(a, l)| {
            let h = host(full, bits, l);
            let a = a & full & !h;
            (a, a | h)
        })
        .collect();
    rs.sort_unstable();
    let mut joined: Vec<(u128, u128)> = Vec::new();
    for (s, e) in rs {
        match joined.last_mut() {
            Some((_, le)) if *le == full || s <= *le + 1 => *le = (*le).max(e),
            _ => joined.push((s, e)),
        }
    }
    let mut out = Vec::new();
    for (mut s, e) in joined {
        loop {
            // largest block aligned at s that stays within e
            let mut l = (if s == 0 { 0 } else { bits - s.trailing_zeros().min(bits) }) as u8;
            while (l as u32) < bits && (s | host(full, bits, l)) > e {
                l += 1;
            }
            let last = s | host(full, bits, l);
            out.push((s, l));
            if last >= e {
                break;
            }
            s = last + 1;
        }
    }
    out
}

pub fn merge_v4(nets: Vec<(u32, u8)>) -> Vec<(u32, u8)> {
    merge(nets.into_iter().map(|(a, l)| (a as u128, l)).collect(), 32).into_iter().map(|(a, l)| (a as u32, l)).collect()
}

pub fn merge_v6(nets: Vec<(u128, u8)>) -> Vec<(u128, u8)> {
    merge(nets, 128)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    // ------------------------------------------------------------ a small database writer

    #[derive(Clone, Copy)]
    enum Rec {
        Empty,
        Node(usize),
        Data(usize),
    }

    struct Tree {
        nodes: Vec<[Rec; 2]>,
    }

    impl Tree {
        fn new() -> Tree {
            Tree { nodes: vec![[Rec::Empty, Rec::Empty]] }
        }
        /// set the record at the end of `bits` (most significant first) of `addr`/`len`
        fn set(&mut self, addr: u128, len: u8, width: u8, rec: Rec) {
            let mut node = 0usize;
            for i in 0..len {
                let bit = ((addr >> (width - 1 - i)) & 1) as usize;
                if i + 1 == len {
                    self.nodes[node][bit] = rec;
                    return;
                }
                node = match self.nodes[node][bit] {
                    Rec::Node(n) => n,
                    _ => {
                        self.nodes.push([Rec::Empty, Rec::Empty]);
                        let n = self.nodes.len() - 1;
                        self.nodes[node][bit] = Rec::Node(n);
                        n
                    }
                };
            }
        }
        /// the node at the end of a path (creating it)
        fn node_at(&mut self, addr: u128, len: u8, width: u8) -> usize {
            let mut node = 0usize;
            for i in 0..len {
                let bit = ((addr >> (width - 1 - i)) & 1) as usize;
                node = match self.nodes[node][bit] {
                    Rec::Node(n) => n,
                    _ => {
                        self.nodes.push([Rec::Empty, Rec::Empty]);
                        let n = self.nodes.len() - 1;
                        self.nodes[node][bit] = Rec::Node(n);
                        n
                    }
                };
            }
            node
        }
    }

    fn enc_str(s: &str) -> Vec<u8> {
        let mut v = vec![(T_STR << 5) | s.len() as u8];
        v.extend(s.as_bytes());
        v
    }
    fn enc_map(n: u8) -> Vec<u8> {
        vec![(T_MAP << 5) | n]
    }
    fn enc_uint(t: u8, x: u64) -> Vec<u8> {
        let b = x.to_be_bytes();
        let skip = b.iter().take_while(|&&c| c == 0).count();
        let body = &b[skip..];
        let mut v = if t < 8 { vec![(t << 5) | body.len() as u8] } else { vec![body.len() as u8, t - 7] };
        v.extend(body);
        v
    }
    fn enc_ptr11(off: usize) -> Vec<u8> {
        assert!(off < 2048);
        vec![(T_PTR << 5) | ((off >> 8) as u8 & 7), off as u8]
    }

    /// {"country":{"iso_code":code,...}, plus fields to skip}; `country_ptr` points the country
    /// value at another record's map instead
    fn record(code: &str, country_ptr: Option<usize>) -> Vec<u8> {
        let mut v = enc_map(3);
        v.extend(enc_str("continent"));
        v.extend(enc_map(2));
        v.extend(enc_str("geoname_id"));
        v.extend(enc_uint(6, 6_255_147));
        v.extend(enc_str("names"));
        // array (extended type 11) of a bool (extended 14) and a uint64 (extended 9)
        v.extend([2u8, T_ARRAY - 7, 1, T_BOOL - 7]);
        v.extend(enc_uint(9, 1 << 40));
        v.extend(enc_str("country"));
        match country_ptr {
            Some(off) => v.extend(enc_ptr11(off)),
            None => {
                v.extend(enc_map(2));
                v.extend(enc_str("geoname_id"));
                v.extend(enc_uint(6, 1_814_991));
                v.extend(enc_str("iso_code"));
                v.extend(enc_str(code));
            }
        }
        v.extend(enc_str("score"));
        v.extend([(T_DOUBLE << 5) | 8, 0, 0, 0, 0, 0, 0, 0, 0]);
        v
    }

    /// data section with a CN record, a US record and a CN record reaching its country map
    /// through a pointer; (bytes, [cn, us, cn_by_ptr] offsets)
    fn data_section() -> (Vec<u8>, [usize; 3]) {
        let cn = record("CN", None);
        // offset of the country map inside the first record: after "country" key
        let key = enc_str("country");
        let at = cn.windows(key.len()).position(|w| w == key.as_slice()).unwrap() + key.len();
        let us = record("US", None);
        let mut d = Vec::new();
        let o_cn = d.len();
        d.extend(&cn);
        let o_us = d.len();
        d.extend(&us);
        let o_ptr = d.len();
        d.extend(record("XX", Some(o_cn + at)));
        (d, [o_cn, o_us, o_ptr])
    }

    fn build(tree: &Tree, data: &[u8], record_size: u32, ip_version: u64) -> Vec<u8> {
        let nc = tree.nodes.len();
        let val = |r: Rec| -> u32 {
            match r {
                Rec::Empty => nc as u32,
                Rec::Node(n) => n as u32,
                Rec::Data(o) => (nc + 16 + o) as u32,
            }
        };
        let mut out = Vec::new();
        for n in &tree.nodes {
            let (l, r) = (val(n[0]), val(n[1]));
            match record_size {
                24 => {
                    out.extend(&l.to_be_bytes()[1..]);
                    out.extend(&r.to_be_bytes()[1..]);
                }
                28 => {
                    out.extend(&l.to_be_bytes()[1..]);
                    out.push((((l >> 24) & 0x0F) << 4) as u8 | ((r >> 24) & 0x0F) as u8);
                    out.extend(&r.to_be_bytes()[1..]);
                }
                _ => {
                    out.extend(l.to_be_bytes());
                    out.extend(r.to_be_bytes());
                }
            }
        }
        out.extend([0u8; 16]);
        out.extend(data);
        out.extend(META_MARKER);
        out.extend(enc_map(5));
        out.extend(enc_str("binary_format_major_version"));
        out.extend(enc_uint(5, 2));
        out.extend(enc_str("database_type"));
        out.extend(enc_str("Test-Country"));
        out.extend(enc_str("ip_version"));
        out.extend(enc_uint(5, ip_version));
        out.extend(enc_str("node_count"));
        out.extend(enc_uint(6, nc as u64));
        out.extend(enc_str("record_size"));
        out.extend(enc_uint(5, record_size as u64));
        out
    }

    fn v4(s: &str) -> u128 {
        u32::from(s.parse::<Ipv4Addr>().unwrap()) as u128
    }
    fn v6(s: &str) -> u128 {
        u128::from(s.parse::<Ipv6Addr>().unwrap())
    }

    /// an IPv6 database: IPv4 under ::/96 with the usual aliases, CN and non-CN in both families
    fn sample_v6() -> Vec<u8> {
        let (data, [cn, us, cnp]) = data_section();
        let mut t = Tree::new();
        let base = v6("::");
        let v4node = t.node_at(base, 96, 128);
        // IPv4 records, set below the ::/96 node
        let put4 = |t: &mut Tree, a: &str, len: u8, r: Rec| t.set(base | v4(a), 96 + len, 128, r);
        put4(&mut t, "1.0.2.0", 24, Rec::Data(cn));
        put4(&mut t, "1.0.3.0", 24, Rec::Data(cnp));
        put4(&mut t, "1.0.8.0", 21, Rec::Data(cn));
        put4(&mut t, "8.8.8.0", 24, Rec::Data(us));
        put4(&mut t, "36.0.0.0", 9, Rec::Data(cn));
        put4(&mut t, "36.128.0.0", 9, Rec::Data(cnp));
        // aliases into the IPv4 subtree
        t.set(v6("::ffff:0:0"), 96, 128, Rec::Node(v4node));
        t.set(v6("2001::"), 32, 128, Rec::Node(v4node));
        t.set(v6("2002::"), 16, 128, Rec::Node(v4node));
        // IPv6 records
        t.set(v6("2400:3200::"), 32, 128, Rec::Data(cn));
        t.set(v6("2400:3201::"), 32, 128, Rec::Data(cnp));
        t.set(v6("240e::"), 20, 128, Rec::Data(cn));
        t.set(v6("2001:4860::"), 32, 128, Rec::Data(us));
        build(&t, &data, 24, 6)
    }

    fn fmt4(n: &[(u32, u8)]) -> Vec<String> {
        n.iter().map(|&(a, l)| format!("{}/{l}", Ipv4Addr::from(a))).collect()
    }
    fn fmt6(n: &[(u128, u8)]) -> Vec<String> {
        n.iter().map(|&(a, l)| format!("{}/{l}", Ipv6Addr::from(a))).collect()
    }

    #[test]
    fn extracts_cn_v4_and_v6_with_aliases_once() {
        let nets = cn_nets(&sample_v6()).unwrap();
        // 1.0.2.0/24 + 1.0.3.0/24 and 36.0.0.0/9 + 36.128.0.0/9 joined (the second of each is CN
        // through a pointer); 8.8.8.0/24 is US
        assert_eq!(fmt4(&nets.v4), ["1.0.2.0/23", "1.0.8.0/21", "36.0.0.0/8"]);
        assert_eq!(fmt6(&nets.v6), ["2400:3200::/31", "240e::/20"]);
        // nothing of the IPv4 subtree or its aliases in the IPv6 list
        for (a, _) in &nets.v6 {
            let s = Ipv6Addr::from(*a);
            assert!(s.segments()[0] != 0 && s.segments()[0] != 0x2002, "{s}");
            assert!(!(s.segments()[0] == 0x2001 && s.segments()[1] == 0), "{s}");
        }
    }

    #[test]
    fn record_sizes_28_and_32_decode_the_same() {
        let (data, [cn, us, _]) = data_section();
        let mut t = Tree::new();
        let n = t.node_at(0, 96, 128);
        t.set(v4("1.2.3.0"), 96 + 24, 128, Rec::Data(cn));
        t.set(v4("9.9.9.0"), 96 + 24, 128, Rec::Data(us));
        t.set(v6("2408::"), 16, 128, Rec::Data(cn));
        t.set(v6("::ffff:0:0"), 96, 128, Rec::Node(n));
        let want = cn_nets(&build(&t, &data, 24, 6)).unwrap();
        assert_eq!(fmt4(&want.v4), ["1.2.3.0/24"]);
        assert_eq!(fmt6(&want.v6), ["2408::/16"]);
        assert_eq!(cn_nets(&build(&t, &data, 28, 6)).unwrap(), want);
        assert_eq!(cn_nets(&build(&t, &data, 32, 6)).unwrap(), want);
    }

    #[test]
    fn ipv4_only_database() {
        let (data, [cn, us, _]) = data_section();
        let mut t = Tree::new();
        t.set(v4("10.0.0.0"), 8, 32, Rec::Data(us));
        t.set(v4("110.0.0.0"), 7, 32, Rec::Data(cn));
        t.set(v4("112.0.0.0"), 5, 32, Rec::Data(cn));
        let nets = cn_nets(&build(&t, &data, 24, 4)).unwrap();
        // 110.0.0.0/7 and 112.0.0.0/5 are adjacent but not one CIDR
        assert_eq!(fmt4(&nets.v4), ["110.0.0.0/7", "112.0.0.0/5"]);
        assert!(nets.v6.is_empty());
    }

    #[test]
    fn rejects_garbage_and_truncation() {
        assert!(cn_nets(b"country v2").is_err());
        assert!(cn_nets(&[]).is_err());
        let good = sample_v6();
        // the tree cut off: node_count no longer fits
        let at = good.windows(META_MARKER.len()).rposition(|w| w == META_MARKER).unwrap();
        let mut cut = good[..64].to_vec();
        cut.extend(&good[at..]);
        assert!(cn_nets(&cut).is_err());
        // a record pointing past the end of the data section
        let mut t = Tree::new();
        t.set(v4("1.0.0.0"), 8, 32, Rec::Data(100_000));
        assert!(cn_nets(&build(&t, &[], 24, 4)).is_err());
        // a pointer chain that never ends
        let mut t = Tree::new();
        t.set(v4("1.0.0.0"), 8, 32, Rec::Data(0));
        assert!(cn_nets(&build(&t, &enc_ptr11(0), 24, 4)).is_err());
    }

    #[test]
    fn merge_sorts_dedups_and_joins() {
        let p4 = |s: &str| {
            let (a, l) = s.split_once('/').unwrap();
            (u32::from(a.parse::<Ipv4Addr>().unwrap()), l.parse::<u8>().unwrap())
        };
        let m = |v: &[&str]| fmt4(&merge_v4(v.iter().map(|s| p4(s)).collect()));
        assert_eq!(m(&["10.0.3.0/24", "10.0.2.0/24", "10.0.2.0/24"]), ["10.0.2.0/23"]);
        // adjacent but not aligned: one range, two CIDRs
        assert_eq!(m(&["10.0.1.0/24", "10.0.2.0/24"]), ["10.0.1.0/24", "10.0.2.0/24"]);
        assert_eq!(m(&["10.1.0.0/16", "10.0.0.0/8", "10.200.3.0/24"]), ["10.0.0.0/8"]);
        // host bits are dropped, overlapping ranges joined
        assert_eq!(m(&["192.168.1.77/24", "192.168.0.0/23"]), ["192.168.0.0/23"]);
        assert_eq!(m(&["0.0.0.0/1", "128.0.0.0/1"]), ["0.0.0.0/0"]);
        assert_eq!(m(&["255.255.255.255/32", "255.255.255.254/32"]), ["255.255.255.254/31"]);
        assert_eq!(m(&["1.2.3.4/32", "1.2.3.6/32"]), ["1.2.3.4/32", "1.2.3.6/32"]);
        assert!(m(&[]).is_empty());
        let m6 = |v: &[(&str, u8)]| fmt6(&merge_v6(v.iter().map(|&(a, l)| (v6(a), l)).collect()));
        assert_eq!(m6(&[("2400:3201::", 32), ("2400:3200::", 32)]), ["2400:3200::/31"]);
        assert_eq!(m6(&[("::", 1), ("8000::", 1)]), ["::/0"]);
        assert_eq!(
            m6(&[("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 128)]),
            ["ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"]
        );
        // ::/64 covering IPv4: the IPv6 part outside ::/96 joins back to ::/64 minus ::/96
        let rest = merge_v6(split_out_v4(64));
        assert_eq!(rest.len(), 32);
        assert_eq!(rest.first(), Some(&(1u128 << 32, 96)));
    }

    struct TmpDir(std::path::PathBuf);
    impl TmpDir {
        fn new(n: &str) -> TmpDir {
            let p = std::env::temp_dir().join(format!("concordd-mmdb-{n}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            TmpDir(p)
        }
    }
    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn writes_lists_atomically() {
        let t = TmpDir::new("write");
        let db = t.0.join("Country.mmdb");
        fs::write(&db, sample_v6()).unwrap();
        let out = t.0.join("run/kited");
        // an older list, also reachable through a hard link: replacing must not rewrite it in place
        fs::create_dir_all(&out).unwrap();
        fs::write(out.join("cn4.txt"), "9.9.9.0/24\n").unwrap();
        fs::hard_link(out.join("cn4.txt"), t.0.join("old4")).unwrap();
        let n = write_cn_lists(&db, &out).unwrap();
        assert_eq!(n, CnCounts { v4: 3, v6: 2 });
        let c4 = fs::read_to_string(out.join("cn4.txt")).unwrap();
        let c6 = fs::read_to_string(out.join("cn6.txt")).unwrap();
        let lines =
            |s: &str| s.lines().filter(|l| !l.starts_with('#') && !l.is_empty()).map(String::from).collect::<Vec<_>>();
        assert_eq!(lines(&c4), ["1.0.2.0/23", "1.0.8.0/21", "36.0.0.0/8"]);
        assert_eq!(lines(&c6), ["2400:3200::/31", "240e::/20"]);
        assert!(c4.starts_with('#') && c6.starts_with('#'));
        assert!(lines(&c4).iter().all(|l| !l.contains(':')));
        assert!(lines(&c6).iter().all(|l| l.contains(':')));
        assert_eq!(fs::read_to_string(t.0.join("old4")).unwrap(), "9.9.9.0/24\n");
        // no temporary files left behind
        let mut names: Vec<String> =
            fs::read_dir(&out).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        assert_eq!(names, ["cn4.txt", "cn6.txt"]);
        // a database that cannot be read leaves the lists as they were
        fs::write(&db, "country v2").unwrap();
        assert!(write_cn_lists(&db, &out).is_err());
        assert_eq!(fs::read_to_string(out.join("cn4.txt")).unwrap(), c4);
        assert_eq!(fs::read_to_string(out.join("cn6.txt")).unwrap(), c6);
        assert!(write_cn_lists(&t.0.join("missing.mmdb"), &out).is_err());
    }

    #[test]
    fn direct_cn_switch_defaults_off() {
        assert!(!direct_cn_active(&Ini::parse("")));
        assert!(!direct_cn_active(&Ini::parse("ebpf_direct_cn=0\n")));
        assert!(direct_cn_active(&Ini::parse("ebpf_direct_cn=1\n")));
        assert!(direct_cn_active(&Ini::parse("ebpf_direct_cn=\"true\"\n")));
        assert!(direct_cn_active(&Ini::parse("EBPF_DIRECT_CN=\"1\"\n")));
        // loose mode (EBPF_DIRECT_CN=2) needs the CN lists too
        assert!(direct_cn_active(&Ini::parse("EBPF_DIRECT_CN=\"2\"\n")));
        assert!(direct_cn_active(&Ini::parse("EBPF_DIRECT_CN=2\n")));
        assert!(!direct_cn_active(&Ini::parse("EBPF_DIRECT_CN=3\n")));
    }

    /// the database the module ships (files/run/Country.mmdb), when it is a real MaxMind DB
    #[test]
    fn shipped_country_mmdb() {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../files/run/Country.mmdb");
        let Ok(buf) = fs::read(&p) else { return };
        if !buf.windows(META_MARKER.len()).any(|w| w == META_MARKER) {
            return;
        }
        let nets = cn_nets(&buf).unwrap();
        assert!(nets.v4.len() > 100, "{} IPv4 CIDRs", nets.v4.len());
        assert!(nets.v6.len() > 100, "{} IPv6 CIDRs", nets.v6.len());
        let in4 = |ip: &str| {
            let a = u32::from(ip.parse::<Ipv4Addr>().unwrap());
            nets.v4.iter().any(|&(n, l)| l == 0 || (a ^ n) >> (32 - l as u32) == 0)
        };
        // a CN public resolver; Google's resolver is not CN
        assert!(in4("114.114.114.114"));
        assert!(!in4("8.8.8.8"));
        // sorted, disjoint, not adjacent-joinable to a shorter prefix
        assert_eq!(merge_v4(nets.v4.clone()), nets.v4);
        assert_eq!(merge_v6(nets.v6.clone()), nets.v6);
        assert!(nets.v6.iter().all(|&(a, _)| (a >> 96) != 0 && (a >> 112) != 0x2002));
    }
}

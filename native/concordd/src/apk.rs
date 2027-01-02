//! App launcher icons straight from the APK, without unzip, busybox, aapt or a JVM: a small zip
//! reader (stored + deflate), the binary XML of AndroidManifest.xml and adaptive icons, and the
//! resource table (resources.arsc). The launcher icon is the manifest's `android:icon` (then
//! `android:roundIcon`) resource, looked up in the table in every density; the largest PNG / WebP
//! / JPEG wins. An adaptive icon (XML, API 26+) gives its foreground layer's bitmap, then its
//! background's; a vector drawable is not rendered (no icon: the panel keeps its placeholder).
//! Obfuscated resource names (res/a1.png) need nothing special since the path comes from the table.
//! Restored in fix/http-api-icons (deleted in b3, 5d41481): the fallback for managers whose WebUI
//! has no `ksu://icon/<package>` (docs/open-questions.md).
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::Path;

// ------------------------------------------------------------------ little endian reads
fn u16le(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}
fn u32le(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

// ------------------------------------------------------------------ inflate (RFC 1951)
struct Bits<'a> {
    d: &'a [u8],
    pos: usize,
    buf: u32,
    cnt: u32,
}

impl Bits<'_> {
    fn bits(&mut self, n: u32) -> Result<u32, ()> {
        let mut v = self.buf;
        while self.cnt < n {
            let b = *self.d.get(self.pos).ok_or(())? as u32;
            self.pos += 1;
            v |= b << self.cnt;
            self.cnt += 8;
        }
        self.buf = if n >= 32 { 0 } else { v >> n };
        self.cnt -= n;
        Ok(if n >= 32 { v } else { v & ((1u32 << n) - 1) })
    }
}

struct Huff {
    count: [u16; 16],
    sym: Vec<u16>,
}

impl Huff {
    fn new(lens: &[u8]) -> Result<Huff, ()> {
        let mut count = [0u16; 16];
        for &l in lens {
            count[l as usize] += 1;
        }
        let mut left: i32 = 1;
        for &c in count.iter().skip(1) {
            left <<= 1;
            left -= c as i32;
            if left < 0 {
                return Err(());
            }
        }
        let mut offs = [0u16; 16];
        for i in 1..15 {
            offs[i + 1] = offs[i] + count[i];
        }
        let mut sym = vec![0u16; lens.len()];
        for (s, &l) in lens.iter().enumerate() {
            if l != 0 {
                sym[offs[l as usize] as usize] = s as u16;
                offs[l as usize] += 1;
            }
        }
        Ok(Huff { count, sym })
    }
    fn decode(&self, b: &mut Bits) -> Result<u16, ()> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..16 {
            code |= b.bits(1)? as i32;
            let c = self.count[len] as i32;
            if code - c < first {
                return self.sym.get((index + (code - first)) as usize).copied().ok_or(());
            }
            index += c;
            first += c;
            first <<= 1;
            code <<= 1;
        }
        Err(())
    }
}

const LBASE: [u16; 29] =
    [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEXT: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DBASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
    8193, 12289, 16385, 24577,
];
const DEXT: [u8; 30] =
    [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

/// Raw deflate data -> bytes (at most `max` of them).
pub fn inflate(d: &[u8], max: usize) -> Result<Vec<u8>, ()> {
    let mut out: Vec<u8> = Vec::new();
    let mut b = Bits { d, pos: 0, buf: 0, cnt: 0 };
    loop {
        let last = b.bits(1)?;
        match b.bits(2)? {
            0 => {
                b.buf = 0;
                b.cnt = 0;
                let len = u16le(d, b.pos).ok_or(())? as usize;
                let nlen = u16le(d, b.pos + 2).ok_or(())?;
                if len as u16 != !nlen {
                    return Err(());
                }
                b.pos += 4;
                out.extend_from_slice(d.get(b.pos..b.pos + len).ok_or(())?);
                b.pos += len;
            }
            1 => {
                let mut l = [0u8; 288];
                l[..144].fill(8);
                l[144..256].fill(9);
                l[256..280].fill(7);
                l[280..].fill(8);
                let lit = Huff::new(&l)?;
                let dist = Huff::new(&[5u8; 30])?;
                codes(&mut b, &mut out, &lit, &dist, max)?;
            }
            2 => {
                let nlen = b.bits(5)? as usize + 257;
                let ndist = b.bits(5)? as usize + 1;
                let ncode = b.bits(4)? as usize + 4;
                const ORD: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
                let mut lens = [0u8; 320];
                for &o in ORD.iter().take(ncode) {
                    lens[o] = b.bits(3)? as u8;
                }
                let lc = Huff::new(&lens[..19])?;
                let mut i = 0;
                let mut all = [0u8; 320];
                while i < nlen + ndist {
                    let s = lc.decode(&mut b)?;
                    if s < 16 {
                        all[i] = s as u8;
                        i += 1;
                    } else {
                        let (v, n) = match s {
                            16 => {
                                if i == 0 {
                                    return Err(());
                                }
                                (all[i - 1], 3 + b.bits(2)?)
                            }
                            17 => (0, 3 + b.bits(3)?),
                            _ => (0, 11 + b.bits(7)?),
                        };
                        for _ in 0..n {
                            if i >= nlen + ndist {
                                return Err(());
                            }
                            all[i] = v;
                            i += 1;
                        }
                    }
                }
                let lit = Huff::new(&all[..nlen])?;
                let dist = Huff::new(&all[nlen..nlen + ndist])?;
                codes(&mut b, &mut out, &lit, &dist, max)?;
            }
            _ => return Err(()),
        }
        if out.len() > max {
            return Err(());
        }
        if last == 1 {
            return Ok(out);
        }
    }
}

fn codes(b: &mut Bits, out: &mut Vec<u8>, lit: &Huff, dist: &Huff, max: usize) -> Result<(), ()> {
    loop {
        let s = lit.decode(b)? as usize;
        if s < 256 {
            out.push(s as u8);
        } else if s == 256 {
            return Ok(());
        } else {
            let s = s - 257;
            if s >= 29 {
                return Err(());
            }
            let len = LBASE[s] as usize + b.bits(LEXT[s] as u32)? as usize;
            let ds = dist.decode(b)? as usize;
            if ds >= 30 {
                return Err(());
            }
            let d = DBASE[ds] as usize + b.bits(DEXT[ds] as u32)? as usize;
            if d > out.len() {
                return Err(());
            }
            let start = out.len() - d;
            for k in 0..len {
                let c = out[start + k];
                out.push(c);
            }
        }
        if out.len() > max {
            return Err(());
        }
    }
}

// ------------------------------------------------------------------ zip
struct Entry {
    method: u16,
    csize: u64,
    usize_: u64,
    off: u64,
}

pub struct Zip {
    f: File,
    entries: Vec<(String, Entry)>,
}

impl Zip {
    pub fn open(p: &Path) -> Option<Zip> {
        let f = File::open(p).ok()?;
        let len = f.metadata().ok()?.len();
        let tail = len.min(65557 + 22);
        let mut t = vec![0u8; tail as usize];
        f.read_exact_at(&mut t, len - tail).ok()?;
        let e = (0..t.len().saturating_sub(21)).rev().find(|&i| u32le(&t, i) == Some(0x0605_4b50))?;
        let n = u16le(&t, e + 10)? as usize;
        let cd_size = u32le(&t, e + 12)? as u64;
        let cd_off = u32le(&t, e + 16)? as u64;
        if cd_size > 64 << 20 || cd_off + cd_size > len {
            return None;
        }
        let mut cd = vec![0u8; cd_size as usize];
        f.read_exact_at(&mut cd, cd_off).ok()?;
        let mut entries = Vec::with_capacity(n);
        let mut o = 0;
        while u32le(&cd, o) == Some(0x0201_4b50) {
            let method = u16le(&cd, o + 10)?;
            let csize = u32le(&cd, o + 20)? as u64;
            let usize_ = u32le(&cd, o + 24)? as u64;
            let nl = u16le(&cd, o + 28)? as usize;
            let xl = u16le(&cd, o + 30)? as usize;
            let cl = u16le(&cd, o + 32)? as usize;
            let off = u32le(&cd, o + 42)? as u64;
            let name = String::from_utf8_lossy(cd.get(o + 46..o + 46 + nl)?).into_owned();
            entries.push((name, Entry { method, csize, usize_, off }));
            o += 46 + nl + xl + cl;
        }
        Some(Zip { f, entries })
    }

    pub fn has(&self, name: &str) -> bool {
        self.entries.iter().any(|(n, _)| n == name)
    }

    /// One entry's bytes (stored or deflate), None when missing, broken or over `max`.
    ///
    /// r12 bughunt B3: nothing over `max` is allocated. A stored entry must say the same size
    /// before and after (csize == usize) and be at most `max`; a deflate entry's compressed data
    /// is at most `max` too (it used to be let through up to 4 x max + 1 KiB, 256 MiB for the
    /// 64 MiB resources.arsc, read whole into memory before inflating). NetProxy reads no APK:
    /// PackageManager draws the icon and the daemon takes at most 256 KiB of it
    /// (httpapi/apps.go readAppIcon).
    pub fn read(&self, name: &str, max: usize) -> Option<Vec<u8>> {
        let (_, e) = self.entries.iter().find(|(n, _)| n == name)?;
        let lim = max as u64;
        let fits = match e.method {
            0 => e.csize == e.usize_ && e.usize_ <= lim,
            8 => e.csize <= lim && e.usize_ <= lim,
            _ => false,
        };
        if !fits {
            return None;
        }
        let mut h = [0u8; 30];
        self.f.read_exact_at(&mut h, e.off).ok()?;
        if u32le(&h, 0)? != 0x0403_4b50 {
            return None;
        }
        let data_off = e.off + 30 + u16le(&h, 26)? as u64 + u16le(&h, 28)? as u64;
        let mut c = vec![0u8; e.csize as usize];
        self.f.read_exact_at(&mut c, data_off).ok()?;
        match e.method {
            0 => Some(c),
            8 => inflate(&c, max).ok(),
            _ => None,
        }
    }
}

// ------------------------------------------------------------------ string pools
struct Pool {
    strs: Vec<String>,
}

fn pool(d: &[u8], at: usize) -> Option<Pool> {
    let hs = u16le(d, at + 2)? as usize;
    let n = u32le(d, at + 8)? as usize;
    let flags = u32le(d, at + 16)?;
    let start = u32le(d, at + 20)? as usize;
    let utf8 = flags & (1 << 8) != 0;
    let mut strs = Vec::with_capacity(n.min(1 << 20));
    for i in 0..n {
        let so = u32le(d, at + hs + i * 4)? as usize;
        let p = at + start + so;
        let s = if utf8 {
            // utf-16 length, then utf-8 length (each 1 or 2 bytes), then the bytes
            let mut q = p;
            let a = *d.get(q)?;
            q += if a & 0x80 != 0 { 2 } else { 1 };
            let b = *d.get(q)? as usize;
            let (len, step) = if b & 0x80 != 0 { (((b & 0x7f) << 8) | *d.get(q + 1)? as usize, 2) } else { (b, 1) };
            q += step;
            String::from_utf8_lossy(d.get(q..q + len)?).into_owned()
        } else {
            let a = u16le(d, p)? as usize;
            let (len, q) =
                if a & 0x8000 != 0 { ((((a & 0x7fff) << 16) | u16le(d, p + 2)? as usize), p + 4) } else { (a, p + 2) };
            let mut u = Vec::with_capacity(len);
            for k in 0..len {
                u.push(u16le(d, q + k * 2)?);
            }
            String::from_utf16_lossy(&u)
        };
        strs.push(s);
    }
    Some(Pool { strs })
}

impl Pool {
    fn get(&self, i: u32) -> Option<&str> {
        self.strs.get(i as usize).map(|s| s.as_str())
    }
}

// ------------------------------------------------------------------ binary XML
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Val {
    pub kind: u8,
    pub data: u32,
}

const T_REF: u8 = 0x01;
const T_STR: u8 = 0x03;

pub const ATTR_ICON: u32 = 0x0101_0002;
pub const ATTR_DRAWABLE: u32 = 0x0101_0199;
pub const ATTR_ROUND_ICON: u32 = 0x0101_052c;

pub struct Elem {
    pub name: String,
    /// (resource id of the attribute or 0, attribute name, value, string value when a string)
    pub attrs: Vec<(u32, String, Val, Option<String>)>,
}

impl Elem {
    pub fn attr(&self, id: u32, name: &str) -> Option<(Val, Option<String>)> {
        self.attrs
            .iter()
            .find(|a| a.0 == id)
            .or_else(|| self.attrs.iter().find(|a| a.0 == 0 && a.1 == name))
            .map(|a| (a.2, a.3.clone()))
    }
}

/// Start tags of a binary XML document, in order.
pub fn axml(d: &[u8]) -> Option<Vec<Elem>> {
    if u16le(d, 0)? != 0x0003 {
        return None;
    }
    let mut o = u16le(d, 2)? as usize;
    let mut sp: Option<Pool> = None;
    let mut resmap: Vec<u32> = Vec::new();
    let mut out = Vec::new();
    while o + 8 <= d.len() {
        let ty = u16le(d, o)?;
        let hs = u16le(d, o + 2)? as usize;
        let size = u32le(d, o + 4)? as usize;
        if size < 8 || o + size > d.len() {
            break;
        }
        match ty {
            0x0001 => sp = pool(d, o),
            0x0180 => resmap = (0..(size - hs) / 4).filter_map(|i| u32le(d, o + hs + i * 4)).collect(),
            0x0102 => {
                let sp = sp.as_ref()?;
                let e = o + hs;
                let name = sp.get(u32le(d, e + 4)?).unwrap_or("").to_string();
                let astart = u16le(d, e + 8)? as usize;
                let asize = u16le(d, e + 10)? as usize;
                let acount = u16le(d, e + 12)? as usize;
                let mut attrs = Vec::new();
                for i in 0..acount {
                    let a = e + astart + i * asize;
                    let ni = u32le(d, a + 4)?;
                    let raw = u32le(d, a + 8)?;
                    let kind = *d.get(a + 15)?;
                    let data = u32le(d, a + 16)?;
                    let id = resmap.get(ni as usize).copied().unwrap_or(0);
                    let an = sp.get(ni).unwrap_or("").to_string();
                    let sv = if kind == T_STR {
                        sp.get(data).map(|s| s.to_string())
                    } else if raw != 0xffff_ffff {
                        sp.get(raw).map(|s| s.to_string())
                    } else {
                        None
                    };
                    attrs.push((id, an, Val { kind, data }, sv));
                }
                out.push(Elem { name, attrs });
            }
            _ => {}
        }
        o += size;
    }
    Some(out)
}

// ------------------------------------------------------------------ resource table
pub struct Table {
    d: Vec<u8>,
    strings: Option<Pool>,
    /// (package id, type id, type chunk offset)
    types: Vec<(u8, u8, usize)>,
}

/// One value of a resource in one configuration.
#[derive(Debug, Clone)]
pub struct ResVal {
    pub density: u16,
    pub val: Val,
}

impl Table {
    pub fn parse(d: Vec<u8>) -> Option<Table> {
        if u16le(&d, 0)? != 0x0002 {
            return None;
        }
        let mut t = Table { strings: None, types: Vec::new(), d: Vec::new() };
        let mut o = u16le(&d, 2)? as usize;
        while o + 8 <= d.len() {
            let ty = u16le(&d, o)?;
            let hs = u16le(&d, o + 2)? as usize;
            let size = u32le(&d, o + 4)? as usize;
            if size < 8 || o + size > d.len() {
                break;
            }
            match ty {
                0x0001 => t.strings = pool(&d, o),
                0x0200 => {
                    let pid = u32le(&d, o + 8)? as u8;
                    let mut q = o + hs;
                    while q + 8 <= o + size {
                        let qt = u16le(&d, q)?;
                        let qs = u32le(&d, q + 4)? as usize;
                        if qs < 8 || q + qs > o + size {
                            break;
                        }
                        if qt == 0x0201 {
                            t.types.push((pid, *d.get(q + 8)?, q));
                        }
                        q += qs;
                    }
                }
                _ => {}
            }
            o += size;
        }
        t.d = d;
        Some(t)
    }

    pub fn string(&self, i: u32) -> Option<&str> {
        self.strings.as_ref()?.get(i)
    }

    /// Every configuration's value of resource `id` (references not followed).
    pub fn values(&self, id: u32) -> Vec<ResVal> {
        let (pid, tid, eid) = ((id >> 24) as u8, ((id >> 16) & 0xff) as u8, (id & 0xffff) as usize);
        let d = &self.d;
        let mut out = Vec::new();
        for &(p, t, c) in &self.types {
            if p != pid || t != tid {
                continue;
            }
            if let Some(v) = self.entry(c, eid) {
                let cfg = c + 20;
                out.push(ResVal { density: u16le(d, cfg + 14).unwrap_or(0), val: v });
            }
        }
        out
    }

    fn entry(&self, c: usize, eid: usize) -> Option<Val> {
        let d = &self.d;
        let hs = u16le(d, c + 2)? as usize;
        let flags = *d.get(c + 9)?;
        let count = u32le(d, c + 12)? as usize;
        let estart = u32le(d, c + 16)? as usize;
        let off = if flags & 0x01 != 0 {
            // sparse: (entry index u16, offset / 4 u16) pairs sorted by index
            (0..count).find_map(|i| {
                let idx = u16le(d, c + hs + i * 4)? as usize;
                (idx == eid).then(|| u16le(d, c + hs + i * 4 + 2).map(|v| v as usize * 4)).flatten()
            })?
        } else if eid >= count {
            return None;
        } else if flags & 0x02 != 0 {
            let v = u16le(d, c + hs + eid * 2)?;
            if v == 0xffff {
                return None;
            }
            v as usize * 4
        } else {
            let v = u32le(d, c + hs + eid * 4)?;
            if v == 0xffff_ffff {
                return None;
            }
            v as usize
        };
        let e = c + estart + off;
        let esize = u16le(d, e)? as usize;
        let eflags = u16le(d, e + 2)?;
        if eflags & 0x0008 != 0 {
            // compact entry: key u16, flags u16 (high byte = data type), data u32
            return Some(Val { kind: (eflags >> 8) as u8, data: u32le(d, e + 4)? });
        }
        if eflags & 0x0001 != 0 {
            return None; // a map (style, plural ...)
        }
        let v = e + esize;
        Some(Val { kind: *d.get(v + 3)?, data: u32le(d, v + 4)? })
    }
}

// ------------------------------------------------------------------ icon / label
fn raster(path: &str) -> bool {
    let l = path.to_ascii_lowercase();
    (l.ends_with(".png") && !l.ends_with(".9.png"))
        || l.ends_with(".webp")
        || l.ends_with(".jpg")
        || l.ends_with(".jpeg")
}

fn dens_rank(d: u16) -> u32 {
    match d {
        0 => 160,
        0xfffe => 1, // nodpi
        0xffff => 0, // anydpi (XML)
        v => v as u32,
    }
}

/// Files a resource stands for, (density rank, path), references followed a few levels.
fn files(t: &Table, id: u32, depth: u32, out: &mut Vec<(u32, String)>) {
    if depth > 4 || id >> 24 == 0x01 {
        return;
    }
    for rv in t.values(id) {
        match rv.val.kind {
            T_STR => {
                if let Some(s) = t.string(rv.val.data) {
                    out.push((dens_rank(rv.density), s.to_string()));
                }
            }
            T_REF if rv.val.data != 0 && rv.val.data != id => files(t, rv.val.data, depth + 1, out),
            _ => {}
        }
    }
}

/// Best bitmap path for drawable resource `id`; adaptive icons give their foreground's.
fn best_bitmap(z: &Zip, t: &Table, id: u32, depth: u32) -> Option<String> {
    if depth > 3 {
        return None;
    }
    let mut fs = Vec::new();
    files(t, id, 0, &mut fs);
    if let Some((_, p)) = fs.iter().filter(|(_, p)| raster(p) && z.has(p)).max_by_key(|(r, _)| *r) {
        return Some(p.clone());
    }
    // adaptive icon (res/mipmap-anydpi-v26/ic_launcher.xml or an obfuscated name): foreground,
    // then background when only that is a bitmap
    for (_, p) in fs.iter().filter(|(_, p)| p.to_ascii_lowercase().ends_with(".xml")) {
        let Some(x) = z.read(p, 1 << 20) else { continue };
        let Some(els) = axml(&x) else { continue };
        for layer in ["foreground", "background"] {
            for e in els.iter().filter(|e| e.name == layer) {
                if let Some((v, _)) = e.attr(ATTR_DRAWABLE, "drawable") {
                    if v.kind == T_REF {
                        if let Some(b) = best_bitmap(z, t, v.data, depth + 1) {
                            return Some(b);
                        }
                    }
                }
            }
        }
    }
    None
}

/// Largest launcher icon the panel shows (an xxxhdpi PNG is 20-80 KB; NetProxy's icon cache
/// takes at most 256 KiB, httpapi/apps.go readAppIcon)
pub const ICON_MAX: usize = 512 << 10;

/// Largest resources.arsc read for an icon (r12 bughunt B3: was 64 MiB, with two reads at once).
/// An APK whose table is larger gets no icon (the panel's placeholder, remembered as `.none`).
pub const ARSC_MAX: usize = 16 << 20;

/// Launcher icon bytes of an APK (PNG / WebP / JPEG, at most ICON_MAX), None when it has none
/// the panel can show.
pub fn icon(apk: &Path) -> Option<Vec<u8>> {
    let z = Zip::open(apk)?;
    let man = z.read("AndroidManifest.xml", 8 << 20)?;
    let els = axml(&man)?;
    let app = els.into_iter().find(|e| e.name == "application")?;
    let t = z.read("resources.arsc", ARSC_MAX).and_then(Table::parse)?;
    for id in [ATTR_ICON, ATTR_ROUND_ICON] {
        let Some((v, _)) = app.attr(id, if id == ATTR_ICON { "icon" } else { "roundIcon" }) else { continue };
        if v.kind != T_REF {
            continue;
        }
        if let Some(p) = best_bitmap(&z, &t, v.data, 0) {
            // bitmaps only (r13 http-review #6: appicon serves no SVG)
            let b = z.read(&p, ICON_MAX).filter(|b| crate::api::bitmap_type(b).is_some());
            if b.is_some() {
                return b;
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inflate_fixed_and_stored() {
        let d = [0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8, 0x40, 0x27, 0x01];
        assert_eq!(inflate(&d, 1000).unwrap(), b"hello hello hello hello");
        // one stored block: "abc"
        let s = [0x01, 0x03, 0x00, 0xfc, 0xff, b'a', b'b', b'c'];
        assert_eq!(inflate(&s, 1000).unwrap(), b"abc");
        assert!(inflate(&d, 5).is_err());
        assert!(inflate(&[0xff, 0xff], 100).is_err());
    }

    /// A zip of (name, method, data as stored, size after unpacking as the central directory says)
    fn zip_raw(entries: &[(&str, u16, &[u8], u32)]) -> Vec<u8> {
        let (mut out, mut cd) = (Vec::new(), Vec::new());
        for (name, method, data, usize_) in entries {
            let off = out.len() as u32;
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&[20, 0, 0, 0]);
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&[0; 8]); // time, date, crc
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&usize_.to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);
            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&[20, 0, 20, 0, 0, 0]);
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&[0; 8]);
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&usize_.to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&[0; 12]); // extra, comment, disk, attributes
            cd.extend_from_slice(&off.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out
    }

    #[test]
    fn entry_sizes_bounded_before_reading() {
        // r12 bughunt B3: stored entries need csize == usize <= max, deflate entries csize <= max
        let d = std::env::temp_dir().join(format!("concordd-apk-b3-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&d);
        let f = d.join("t.apk");
        // "abc" as one stored deflate block: 8 bytes packed, 3 unpacked
        let abc = [0x01, 0x03, 0x00, 0xfc, 0xff, b'a', b'b', b'c'];
        std::fs::write(
            &f,
            zip_raw(&[
                ("s", 0, &b"hello"[..], 5),
                ("lie", 0, &b"hello"[..], 3),
                ("big", 0, &b"hello"[..], u32::MAX),
                ("d", 8, &abc[..], 3),
                ("odd", 7, &b"hello"[..], 5),
            ]),
        )
        .unwrap();
        let z = Zip::open(&f).expect("zip");
        assert_eq!(z.read("s", 5).as_deref(), Some(&b"hello"[..]));
        assert_eq!(z.read("s", 4), None, "stored over max");
        assert_eq!(z.read("lie", 100), None, "stored with two sizes");
        assert_eq!(z.read("big", 100), None, "declared size over max: nothing read");
        assert_eq!(z.read("d", 8).as_deref(), Some(&b"abc"[..]));
        // unpacked 3 <= 5, but 8 packed bytes > 5: refused (was allowed up to 4 x max + 1 KiB)
        assert_eq!(z.read("d", 5), None, "deflate data over max");
        assert_eq!(z.read("odd", 100), None, "unknown method");
        assert_eq!(z.read("missing", 100), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn oversized_resource_table_means_no_icon() {
        // r12 bughunt B3: resources.arsc is read up to ARSC_MAX (16 MiB, was 64 MiB); a larger
        // one is refused on its declared size, before any byte is read, and the APK has no icon
        assert!(ARSC_MAX <= 16 << 20);
        let d = std::env::temp_dir().join(format!("concordd-apk-arsc-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&d);
        let f = d.join("big.apk");
        // the table claims ARSC_MAX + 1 bytes stored; only 4 are there
        std::fs::write(&f, zip_raw(&[("resources.arsc", 0, &b"\x02\x00\x0c\x00"[..], ARSC_MAX as u32 + 1)])).unwrap();
        let z = Zip::open(&f).expect("zip");
        assert_eq!(z.read("resources.arsc", ARSC_MAX), None);
        assert_eq!(icon(&f), None);
        let _ = std::fs::remove_dir_all(&d);
    }
}

//! Test APKs and zips (once for concordd's APK icon / label reader, src/apk.rs, deleted in b3: the panel e2e still lists the test apps), written from scratch
//! (was tests/apk/mkapk.py): binary AndroidManifest.xml (UTF-16 string pool), resources.arsc
//! (UTF-8 pools, a plain and a sparse type chunk, densities, locales), deflated and stored zip
//! entries.
//!   make(OUTDIR) -> OUTDIR/{chat,video,plain}.apk and OUTDIR/expect/<name>.{icon,label}
//!   chat:  obfuscated bitmap names (res/a0.png mdpi, res/zB.png xxxhdpi) + an adaptive XML; the
//!          xxxhdpi PNG must win; label @string/app_name, zh-CN "聊天" over default "Chat"
//!   video: only an adaptive icon (res/mipmap-anydpi-v26/ic_launcher.xml) whose foreground is a
//!          WebP (sparse type chunk); literal label "Video Player"
//!   plain: icon @android:drawable/sym_def_app_icon (framework) -> no icon, no label
use std::path::Path;

fn u16le(v: u32) -> [u8; 2] {
    (v as u16).to_le_bytes()
}
fn u32le(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}

/// Bytes put together field by field (struct.pack with "<").
#[derive(Default)]
struct B(Vec<u8>);
impl B {
    fn h(mut self, v: u32) -> Self {
        self.0.extend_from_slice(&u16le(v));
        self
    }
    fn i(mut self, v: u32) -> Self {
        self.0.extend_from_slice(&u32le(v));
        self
    }
    fn b(mut self, v: u8) -> Self {
        self.0.push(v);
        self
    }
    fn raw(mut self, v: &[u8]) -> Self {
        self.0.extend_from_slice(v);
        self
    }
}

pub fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    !c
}

/// A size x size RGB PNG of one colour.
pub fn png(rgb: [u8; 3], size: u32) -> Vec<u8> {
    let mut raw = Vec::new();
    for _ in 0..size {
        raw.push(0);
        for _ in 0..size {
            raw.extend_from_slice(&rgb);
        }
    }
    let chunk = |t: &[u8], d: &[u8]| -> Vec<u8> {
        let mut td = t.to_vec();
        td.extend_from_slice(d);
        let mut o = (d.len() as u32).to_be_bytes().to_vec();
        o.extend_from_slice(&td);
        o.extend_from_slice(&crc32(&td).to_be_bytes());
        o
    };
    let mut ihdr = size.to_be_bytes().to_vec();
    ihdr.extend_from_slice(&size.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    let mut o = b"\x89PNG\r\n\x1a\n".to_vec();
    o.extend(chunk(b"IHDR", &ihdr));
    o.extend(chunk(b"IDAT", &miniz_oxide::deflate::compress_to_vec_zlib(&raw, 6)));
    o.extend(chunk(b"IEND", b""));
    o
}

/// A 1x1 lossless WebP.
pub const WEBP: [u8; 34] = [
    0x52, 0x49, 0x46, 0x46, 0x1a, 0x00, 0x00, 0x00, 0x57, 0x45, 0x42, 0x50, 0x56, 0x50, 0x38, 0x4c, 0x0d, 0x00, 0x00,
    0x00, 0x2f, 0x00, 0x00, 0x00, 0x10, 0x07, 0x10, 0x11, 0x11, 0x88, 0x88, 0xfe, 0x07, 0x00,
];

fn len8(n: usize) -> Vec<u8> {
    if n > 0x7F {
        vec![0x80 | (n >> 8) as u8, (n & 0xFF) as u8]
    } else {
        vec![n as u8]
    }
}

fn pool(strings: &[&str], utf8: bool) -> Vec<u8> {
    let mut data = Vec::new();
    let mut offs = Vec::new();
    for s in strings {
        offs.push(data.len() as u32);
        if utf8 {
            data.extend(len8(s.encode_utf16().count()));
            data.extend(len8(s.len()));
            data.extend_from_slice(s.as_bytes());
            data.push(0);
        } else {
            let u: Vec<u16> = s.encode_utf16().collect();
            data.extend_from_slice(&(u.len() as u16).to_le_bytes());
            for c in u {
                data.extend_from_slice(&c.to_le_bytes());
            }
            data.extend_from_slice(&[0, 0]);
        }
    }
    while data.len() % 4 != 0 {
        data.push(0);
    }
    let start = 28 + 4 * strings.len() as u32;
    let mut b = B::default()
        .h(1)
        .h(28)
        .i(start + data.len() as u32)
        .i(strings.len() as u32)
        .i(0)
        .i(if utf8 { 0x100 } else { 0 })
        .i(start)
        .i(0);
    for o in offs {
        b = b.i(o);
    }
    b.raw(&data).0
}

const T_REF: u8 = 0x01;
const T_STR: u8 = 0x03;
const T_INT: u8 = 0x10;
const ANDROID: &str = "http://schemas.android.com/apk/res/android";

enum Val {
    Num(u8, u32),
    Str(String),
}

/// elements: (name, [(attr name, value)]); attribute names listed in attr_ids come first in the
/// pool (the resource map covers them).
fn axml(elements: &[(&str, Vec<(&str, Val)>)], attr_ids: &[(&str, u32)]) -> Vec<u8> {
    let mut strings: Vec<String> = attr_ids.iter().map(|(n, _)| n.to_string()).collect();
    let mut idx = |s: &str| -> u32 {
        if let Some(i) = strings.iter().position(|x| x == s) {
            return i as u32;
        }
        strings.push(s.to_string());
        (strings.len() - 1) as u32
    };
    idx(ANDROID);
    let mut body = Vec::new();
    let mut names = Vec::new();
    for (name, attrs) in elements {
        let mut enc = Vec::new();
        for (an, v) in attrs {
            // (pool order as the Python original: a string value, then the namespace, then the name)
            enc.extend(match v {
                Val::Str(s) => {
                    let si = idx(s);
                    let (ns, a) = (idx(ANDROID), idx(an));
                    B::default().i(ns).i(a).i(si).h(8).b(0).b(T_STR).i(si).0
                }
                Val::Num(ty, d) => {
                    let (ns, a) = (idx(ANDROID), idx(an));
                    B::default().i(ns).i(a).i(0xFFFF_FFFF).h(8).b(0).b(*ty).i(*d).0
                }
            });
        }
        let ni = idx(name);
        names.push(ni);
        let ext = B::default().i(0xFFFF_FFFF).i(ni).h(20).h(20).h(attrs.len() as u32).h(0).h(0).h(0).0;
        body.extend(
            B::default()
                .h(0x0102)
                .h(16)
                .i((16 + ext.len() + enc.len()) as u32)
                .i(1)
                .i(0xFFFF_FFFF)
                .raw(&ext)
                .raw(&enc)
                .0,
        );
    }
    for ni in names.iter().rev() {
        body.extend(B::default().h(0x0103).h(16).i(24).i(1).i(0xFFFF_FFFF).i(0xFFFF_FFFF).i(*ni).0);
    }
    let refs: Vec<&str> = strings.iter().map(String::as_str).collect();
    let sp = pool(&refs, false);
    let mut rm = Vec::new();
    for (_, id) in attr_ids {
        rm.extend_from_slice(&u32le(*id));
    }
    let rmap = B::default().h(0x0180).h(8).i(8 + rm.len() as u32).raw(&rm).0;
    let mut doc = sp;
    doc.extend(rmap);
    doc.extend(body);
    B::default().h(0x0003).h(8).i(8 + doc.len() as u32).raw(&doc).0
}

fn config(density: u16, lang: &[u8; 2], country: &[u8; 2]) -> Vec<u8> {
    let mut c = vec![0u8; 64];
    c[0..4].copy_from_slice(&u32le(64));
    c[8..10].copy_from_slice(lang);
    c[10..12].copy_from_slice(country);
    c[14..16].copy_from_slice(&density.to_le_bytes());
    c
}

/// entries: (index, key, type, data), by index
fn type_chunk(tid: u8, cfg: &[u8], entries: &[(u32, u32, u8, u32)], count: u32, sparse: bool) -> Vec<u8> {
    let mut blob = Vec::new();
    let mut offs: Vec<(u32, u32)> = Vec::new();
    let mut sorted = entries.to_vec();
    sorted.sort_by_key(|e| e.0);
    for (i, k, ty, d) in &sorted {
        offs.push((*i, blob.len() as u32));
        blob.extend(B::default().h(8).h(0).i(*k).h(8).b(0).b(*ty).i(*d).0);
    }
    let (table, n) = if sparse {
        let mut t = Vec::new();
        for (i, o) in &offs {
            t.extend(B::default().h(*i).h(o / 4).0);
        }
        (t, offs.len() as u32)
    } else {
        let mut t = Vec::new();
        for i in 0..count {
            t.extend_from_slice(&u32le(offs.iter().find(|(x, _)| *x == i).map(|(_, o)| *o).unwrap_or(0xFFFF_FFFF)));
        }
        (t, count)
    };
    let hs = 20 + cfg.len() as u32;
    let start = hs + table.len() as u32;
    B::default()
        .h(0x0201)
        .h(hs)
        .i(start + blob.len() as u32)
        .b(tid)
        .b(u8::from(sparse))
        .h(0)
        .i(n)
        .i(start)
        .raw(cfg)
        .raw(&table)
        .raw(&blob)
        .0
}

fn arsc(gstrings: &[&str], types: &[&str], keys: &[&str], chunks: &[Vec<u8>]) -> Vec<u8> {
    let g = pool(gstrings, true);
    let (ts, ks) = (pool(types, true), pool(keys, true));
    let hs = 288u32;
    let mut body = ts.clone();
    body.extend(ks);
    for c in chunks {
        body.extend_from_slice(c);
    }
    let mut name: Vec<u8> = "com.example".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
    name.resize(256, 0);
    let pkg = B::default()
        .h(0x0200)
        .h(hs)
        .i(hs + body.len() as u32)
        .i(0x7F)
        .raw(&name)
        .i(hs)
        .i(types.len() as u32)
        .i(hs + ts.len() as u32)
        .i(keys.len() as u32)
        .i(0)
        .raw(&body)
        .0;
    B::default().h(0x0002).h(12).i((12 + g.len() + pkg.len()) as u32).i(1).raw(&g).raw(&pkg).0
}

const ATTRS: [(&str, u32); 3] = [("label", 0x01010001), ("icon", 0x01010002), ("drawable", 0x01010199)];

fn manifest(icon: u32, label: Option<Val>) -> Vec<u8> {
    let mut app = vec![("icon", Val::Num(T_REF, icon))];
    if let Some(l) = label {
        app.push(("label", l));
    }
    let mut els: Vec<(&str, Vec<(&str, Val)>)> = vec![("manifest", vec![("versionCode", Val::Num(T_INT, 1))])];
    // enough permissions that the deflated manifest uses dynamic Huffman blocks
    for i in 0..60 {
        els.push(("uses-permission", vec![("name", Val::Str(format!("android.permission.TEST_PERMISSION_{i:03}")))]));
    }
    els.push(("application", app));
    let mut ids = ATTRS.to_vec();
    ids.push(("name", 0x01010003));
    axml(&els, &ids)
}

fn adaptive(fg: u32, bg: Option<u32>) -> Vec<u8> {
    let mut els: Vec<(&str, Vec<(&str, Val)>)> = vec![("adaptive-icon", vec![])];
    if let Some(bg) = bg {
        els.push(("background", vec![("drawable", Val::Num(T_REF, bg))]));
    }
    els.push(("foreground", vec![("drawable", Val::Num(T_REF, fg))]));
    axml(&els, &ATTRS)
}

/// A zip (no data descriptors, 2026-01-01 00:00 timestamps); resources.arsc stored, the rest
/// deflated (as an APK has them).
pub fn zip(files: &[(&str, Vec<u8>)]) -> Vec<u8> {
    zip_with(files, |name| name == "resources.arsc")
}

/// A zip whose entries are stored (`stored(name)`) or deflated.
pub fn zip_with(files: &[(&str, Vec<u8>)], stored: impl Fn(&str) -> bool) -> Vec<u8> {
    let (time, date) = (0u32, ((2026 - 1980) << 9) | (1 << 5) | 1);
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in files {
        let stored = stored(name);
        let comp = if stored { data.clone() } else { miniz_oxide::deflate::compress_to_vec(data, 6) };
        let (method, crc) = (if stored { 0 } else { 8 }, crc32(data));
        let off = out.len() as u32;
        out.extend(
            B::default()
                .i(0x0403_4b50)
                .h(20)
                .h(0)
                .h(method)
                .h(time)
                .h(date)
                .i(crc)
                .i(comp.len() as u32)
                .i(data.len() as u32)
                .h(name.len() as u32)
                .h(0)
                .raw(name.as_bytes())
                .raw(&comp)
                .0,
        );
        central.extend(
            B::default()
                .i(0x0201_4b50)
                .h(0x0314)
                .h(20)
                .h(0)
                .h(method)
                .h(time)
                .h(date)
                .i(crc)
                .i(comp.len() as u32)
                .i(data.len() as u32)
                .h(name.len() as u32)
                .h(0)
                .h(0)
                .h(0)
                .h(0)
                .i(0o600 << 16)
                .i(off)
                .raw(name.as_bytes())
                .0,
        );
    }
    let (cd_off, cd_len) = (out.len() as u32, central.len() as u32);
    out.extend(central);
    let n = files.len() as u32;
    out.extend(B::default().i(0x0605_4b50).h(0).h(0).h(n).h(n).i(cd_len).i(cd_off).h(0).0);
    out
}

pub fn make(out: &Path) {
    let w = |p: &str, d: &[u8]| std::fs::write(out.join(p), d).unwrap_or_else(|e| panic!("{p}: {e}"));
    std::fs::create_dir_all(out.join("expect")).unwrap();
    // chat: mipmap type 1 (ic_launcher=0, ic_bg=1), string type 2 (app_name=0)
    let (small, big) = (png([200, 30, 30], 2), png([30, 160, 60], 8));
    let t = arsc(
        &["res/a0.png", "res/zB.png", "res/Q1.xml", "Chat", "聊天", "res/b9.png"],
        &["mipmap", "string"],
        &["ic_launcher", "ic_bg", "app_name"],
        &[
            type_chunk(1, &config(160, b"\0\0", b"\0\0"), &[(0, 0, T_STR, 0)], 2, false),
            type_chunk(1, &config(640, b"\0\0", b"\0\0"), &[(0, 0, T_STR, 1)], 2, false),
            type_chunk(1, &config(0xFFFF, b"\0\0", b"\0\0"), &[(0, 0, T_STR, 2), (1, 1, T_STR, 5)], 2, false),
            type_chunk(2, &config(0, b"\0\0", b"\0\0"), &[(0, 2, T_STR, 3)], 1, false),
            type_chunk(2, &config(0, b"zh", b"CN"), &[(0, 2, T_STR, 4)], 1, false),
        ],
    );
    let mut dex = b"dex\n035\0".to_vec();
    dex.resize(dex.len() + 64, 0);
    w(
        "chat.apk",
        &zip(&[
            ("AndroidManifest.xml", manifest(0x7F010000, Some(Val::Num(T_REF, 0x7F020000)))),
            ("resources.arsc", t),
            ("res/a0.png", small.clone()),
            ("res/zB.png", big.clone()),
            ("res/Q1.xml", adaptive(0x7F010001, None)),
            ("res/b9.png", small),
            ("classes.dex", dex),
        ]),
    );
    w("expect/chat.icon", &big);
    w("expect/chat.label", "聊天".as_bytes());
    // video: ic_launcher (0) only as an adaptive XML, ic_fg (1) a WebP in a sparse chunk
    let t = arsc(
        &["res/mipmap-anydpi-v26/ic_launcher.xml", "res/x1.webp", "#ff000000"],
        &["mipmap", "color"],
        &["ic_launcher", "ic_fg", "bg"],
        &[
            type_chunk(1, &config(0xFFFF, b"\0\0", b"\0\0"), &[(0, 0, T_STR, 0)], 2, false),
            type_chunk(1, &config(480, b"\0\0", b"\0\0"), &[(1, 1, T_STR, 1)], 2, true),
            type_chunk(2, &config(0, b"\0\0", b"\0\0"), &[(0, 2, 0x1C, 0xFF000000)], 1, false),
        ],
    );
    w(
        "video.apk",
        &zip(&[
            ("AndroidManifest.xml", manifest(0x7F010000, Some(Val::Str("Video Player".into())))),
            ("resources.arsc", t),
            ("res/mipmap-anydpi-v26/ic_launcher.xml", adaptive(0x7F010001, Some(0x7F020000))),
            ("res/x1.webp", WEBP.to_vec()),
        ]),
    );
    w("expect/video.icon", &WEBP);
    w("expect/video.label", b"Video Player");
    // plain: the framework's default icon, no label
    w(
        "plain.apk",
        &zip(&[
            ("AndroidManifest.xml", manifest(0x01080093, None)),
            ("resources.arsc", arsc(&["x"], &["mipmap"], &["a"], &[])),
        ]),
    );
}

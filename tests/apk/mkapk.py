#!/usr/bin/env python3
"""Test APKs for concordd's icon / label reader (native/concordd/src/apk.rs), written from
scratch: binary AndroidManifest.xml (UTF-16 string pool), resources.arsc (UTF-8 pools, a plain and
a sparse type chunk, densities, locales), deflated and stored zip entries.
  mkapk.py OUTDIR   -> OUTDIR/{chat,video,plain}.apk and OUTDIR/expect/<name>.{icon,label}
  chat:  obfuscated bitmap names (res/a0.png mdpi, res/zB.png xxxhdpi) + an adaptive XML;
         the xxxhdpi PNG must win; label @string/app_name, zh-CN "聊天" over default "Chat"
  video: only an adaptive icon (res/mipmap-anydpi-v26/ic_launcher.xml) whose foreground is a
         WebP (sparse type chunk); literal label "Video Player"
  plain: icon @android:drawable/sym_def_app_icon (framework) -> no icon, no label
"""
import base64
import os
import struct
import sys
import zipfile
import zlib


def png(rgb, size=2):
    raw = b"".join(b"\0" + bytes(rgb) * size for _ in range(size))

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)

    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")


WEBP = base64.b64decode("UklGRhoAAABXRUJQVlA4TA0AAAAvAAAAEAcQERGIiP4HAA==")


def len8(n):
    return bytes([0x80 | (n >> 8), n & 0xFF]) if n > 0x7F else bytes([n])


def pool(strings, utf8):
    data, offs = b"", []
    for s in strings:
        offs.append(len(data))
        if utf8:
            b = s.encode()
            data += len8(len(s.encode("utf-16-le")) // 2) + len8(len(b)) + b + b"\0"
        else:
            u = s.encode("utf-16-le")
            data += struct.pack("<H", len(u) // 2) + u + b"\0\0"
    while len(data) % 4:
        data += b"\0"
    start = 28 + 4 * len(strings)
    return struct.pack("<HHIIIIII", 1, 28, start + len(data), len(strings), 0, 0x100 if utf8 else 0, start, 0) + b"".join(struct.pack("<I", o) for o in offs) + data


T_REF, T_STR, T_INT = 0x01, 0x03, 0x10
ANDROID = "http://schemas.android.com/apk/res/android"


def axml(elements, attr_ids):
    """elements: [(name, [(attr_name, type, data_or_str)])]; attr names listed in attr_ids
    come first in the pool (the resource map covers them)."""
    strings = list(attr_ids.keys())

    def idx(s):
        if s not in strings:
            strings.append(s)
        return strings.index(s)

    idx(ANDROID)
    body = b""
    for name, attrs in elements:
        enc = b""
        for an, ty, val in attrs:
            if ty == T_STR:
                si = idx(val)
                enc += struct.pack("<IIIHBBI", idx(ANDROID), idx(an), si, 8, 0, T_STR, si)
            else:
                enc += struct.pack("<IIIHBBI", idx(ANDROID), idx(an), 0xFFFFFFFF, 8, 0, ty, val)
        ext = struct.pack("<IIHHHHHH", 0xFFFFFFFF, idx(name), 20, 20, len(attrs), 0, 0, 0)
        body += struct.pack("<HHIII", 0x0102, 16, 16 + len(ext) + len(enc), 1, 0xFFFFFFFF) + ext + enc
    for name, _ in reversed(elements):
        body += struct.pack("<HHIIIII", 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, idx(name))
    sp = pool(strings, False)
    rm = b"".join(struct.pack("<I", v) for v in attr_ids.values())
    rmap = struct.pack("<HHI", 0x0180, 8, 8 + len(rm)) + rm
    doc = sp + rmap + body
    return struct.pack("<HHI", 0x0003, 8, 8 + len(doc)) + doc


def config(density=0, lang=b"\0\0", country=b"\0\0"):
    c = bytearray(64)
    struct.pack_into("<I", c, 0, 64)
    c[8:10] = lang
    c[10:12] = country
    struct.pack_into("<H", c, 14, density)
    return bytes(c)


def type_chunk(tid, cfg, entries, count, sparse=False):
    """entries: {index: (key, type, data)}"""
    blob, offs = b"", {}
    for i in sorted(entries):
        offs[i] = len(blob)
        k, ty, d = entries[i]
        blob += struct.pack("<HHI", 8, 0, k) + struct.pack("<HBBI", 8, 0, ty, d)
    if sparse:
        table = b"".join(struct.pack("<HH", i, offs[i] // 4) for i in sorted(offs))
        n = len(offs)
    else:
        table = b"".join(struct.pack("<I", offs.get(i, 0xFFFFFFFF)) for i in range(count))
        n = count
    hs = 20 + len(cfg)
    start = hs + len(table)
    return struct.pack("<HHIBBHII", 0x0201, hs, start + len(blob), tid, 1 if sparse else 0, 0, n, start) + cfg + table + blob


def arsc(gstrings, types, keys, chunks):
    g = pool(gstrings, True)
    ts, ks = pool(types, True), pool(keys, True)
    hs = 288
    body = ts + ks + b"".join(chunks)
    name = "com.example".encode("utf-16-le").ljust(256, b"\0")
    pkg = struct.pack("<HHII", 0x0200, hs, hs + len(body), 0x7F) + name + struct.pack("<IIIII", hs, len(types), hs + len(ts), len(keys), 0) + body
    return struct.pack("<HHII", 0x0002, 12, 12 + len(g) + len(pkg), 1) + g + pkg


ATTRS = {"label": 0x01010001, "icon": 0x01010002, "drawable": 0x01010199}


def manifest(pkg, icon, label):
    app = [("icon", T_REF, icon)]
    if label is not None:
        app.append(("label",) + label)
    # enough permissions that the deflated manifest uses dynamic Huffman blocks
    perms = [("uses-permission", [("name", T_STR, f"android.permission.TEST_PERMISSION_{i:03d}")]) for i in range(60)]
    return axml([("manifest", [("versionCode", T_INT, 1)])] + perms + [("application", app)], dict(ATTRS, name=0x01010003))


def adaptive(fg, bg=None):
    els = [("adaptive-icon", [])]
    if bg:
        els.append(("background", [("drawable", T_REF, bg)]))
    els.append(("foreground", [("drawable", T_REF, fg)]))
    return axml(els, ATTRS)


def write(path, files):
    with zipfile.ZipFile(path, "w") as z:
        for n, data in files.items():
            z.writestr(zipfile.ZipInfo(n, (2026, 1, 1, 0, 0, 0)), data, zipfile.ZIP_STORED if n == "resources.arsc" else zipfile.ZIP_DEFLATED)


def main(out):
    os.makedirs(os.path.join(out, "expect"), exist_ok=True)
    # chat: mipmap type 1 (ic_launcher=0, ic_bg=1), string type 2 (app_name=0)
    small, big = png((200, 30, 30)), png((30, 160, 60), 8)
    g = ["res/a0.png", "res/zB.png", "res/Q1.xml", "Chat", "聊天", "res/b9.png"]
    t = arsc(
        g,
        ["mipmap", "string"],
        ["ic_launcher", "ic_bg", "app_name"],
        [
            type_chunk(1, config(160), {0: (0, T_STR, 0)}, 2),
            type_chunk(1, config(640), {0: (0, T_STR, 1)}, 2),
            type_chunk(1, config(0xFFFF), {0: (0, T_STR, 2), 1: (1, T_STR, 5)}, 2),
            type_chunk(2, config(), {0: (2, T_STR, 3)}, 1),
            type_chunk(2, config(0, b"zh", b"CN"), {0: (2, T_STR, 4)}, 1),
        ],
    )
    write(os.path.join(out, "chat.apk"), {"AndroidManifest.xml": manifest("com.example.chat", 0x7F010000, (T_REF, 0x7F020000)), "resources.arsc": t, "res/a0.png": small, "res/zB.png": big, "res/Q1.xml": adaptive(0x7F010001), "res/b9.png": small, "classes.dex": b"dex\n035\0" + b"\0" * 64})
    open(os.path.join(out, "expect", "chat.icon"), "wb").write(big)
    open(os.path.join(out, "expect", "chat.label"), "w").write("聊天")
    # video: ic_launcher (0) only as an adaptive XML, ic_fg (1) a WebP in a sparse chunk
    g = ["res/mipmap-anydpi-v26/ic_launcher.xml", "res/x1.webp", "#ff000000"]
    t = arsc(
        g,
        ["mipmap", "color"],
        ["ic_launcher", "ic_fg", "bg"],
        [
            type_chunk(1, config(0xFFFF), {0: (0, T_STR, 0)}, 2),
            type_chunk(1, config(480), {1: (1, T_STR, 1)}, 2, sparse=True),
            type_chunk(2, config(), {0: (2, 0x1C, 0xFF000000)}, 1),
        ],
    )
    write(os.path.join(out, "video.apk"), {"AndroidManifest.xml": manifest("com.example.video", 0x7F010000, (T_STR, "Video Player")), "resources.arsc": t, "res/mipmap-anydpi-v26/ic_launcher.xml": adaptive(0x7F010001, 0x7F020000), "res/x1.webp": WEBP})
    open(os.path.join(out, "expect", "video.icon"), "wb").write(WEBP)
    open(os.path.join(out, "expect", "video.label"), "w").write("Video Player")
    # plain: the framework's default icon, no label
    write(os.path.join(out, "plain.apk"), {"AndroidManifest.xml": manifest("com.example.plain", 0x01080093, None), "resources.arsc": arsc(["x"], ["mipmap"], ["a"], [])})


if __name__ == "__main__":
    main(sys.argv[1])

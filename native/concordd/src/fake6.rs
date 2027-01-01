//! Read-only status of IPV6_FAKE for the panel (status API `fake6`, r8-fix31): what the settings
//! ask for, what kited applied (run/kited/state.json), the supervisor's feature line
//! (run/ebpf.features), whether the kernel can create the dummy link (run/ebpf.probe.json), and
//! two counters read straight from kited's pinned statistics map. Only files and two bpf(2)
//! calls: cheap enough for the panel's status poll, nothing is started.
use std::path::Path;

use crate::settings::{fake6_configured, Ini};
use crate::util::{json_str, pid_alive, read_text, Paths};

/// The indices of kited's KITED_STATS map that this status reads. They were read from
/// native/core-ebpf/common/src/lib.rs (`pub const FAKE6_DROP: u32 = 17;`, `REDIRECTED6 = 14`), which
/// was retired with the r9 kited library in r30 (native/concordd/tests/MIGRATION.md): the layout is
/// frozen, so the two values are kept here unchanged.
const KITED_STATS_INDICES: &[(&str, u32)] = &[("REDIRECTED6", 14), ("FAKE6_DROP", 17)];

fn stat_index(name: &str) -> Option<u32> {
    KITED_STATS_INDICES.iter().find(|(n, _)| *n == name).map(|(_, i)| *i)
}

// ------------------------------------------------------------------ a small JSON reader
#[derive(Debug, Clone, PartialEq)]
pub enum J {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    pub fn get(&self, k: &str) -> Option<&J> {
        match self {
            J::Obj(v) => v.iter().find(|(x, _)| x == k).map(|(_, j)| j),
            _ => None,
        }
    }
    pub fn str(&self) -> Option<&str> {
        match self {
            J::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn num(&self) -> Option<f64> {
        match self {
            J::Num(n) => Some(*n),
            _ => None,
        }
    }
    pub fn arr(&self) -> &[J] {
        match self {
            J::Arr(v) => v,
            _ => &[],
        }
    }
}

pub fn parse(s: &str) -> Option<J> {
    let b = s.as_bytes();
    let mut i = 0;
    let v = value(b, &mut i, 0)?;
    ws(b, &mut i);
    (i == b.len()).then_some(v)
}

fn ws(b: &[u8], i: &mut usize) {
    while *i < b.len() && b[*i].is_ascii_whitespace() {
        *i += 1;
    }
}

fn value(b: &[u8], i: &mut usize, depth: u32) -> Option<J> {
    if depth > 32 {
        return None;
    }
    ws(b, i);
    match *b.get(*i)? {
        b'{' => {
            *i += 1;
            let mut v = Vec::new();
            ws(b, i);
            if b.get(*i) == Some(&b'}') {
                *i += 1;
                return Some(J::Obj(v));
            }
            loop {
                ws(b, i);
                let J::Str(k) = string(b, i)? else { return None };
                ws(b, i);
                (b.get(*i) == Some(&b':')).then_some(())?;
                *i += 1;
                v.push((k, value(b, i, depth + 1)?));
                ws(b, i);
                match b.get(*i)? {
                    b',' => *i += 1,
                    b'}' => {
                        *i += 1;
                        return Some(J::Obj(v));
                    }
                    _ => return None,
                }
            }
        }
        b'[' => {
            *i += 1;
            let mut v = Vec::new();
            ws(b, i);
            if b.get(*i) == Some(&b']') {
                *i += 1;
                return Some(J::Arr(v));
            }
            loop {
                v.push(value(b, i, depth + 1)?);
                ws(b, i);
                match b.get(*i)? {
                    b',' => *i += 1,
                    b']' => {
                        *i += 1;
                        return Some(J::Arr(v));
                    }
                    _ => return None,
                }
            }
        }
        b'"' => string(b, i),
        b't' if b[*i..].starts_with(b"true") => {
            *i += 4;
            Some(J::Bool(true))
        }
        b'f' if b[*i..].starts_with(b"false") => {
            *i += 5;
            Some(J::Bool(false))
        }
        b'n' if b[*i..].starts_with(b"null") => {
            *i += 4;
            Some(J::Null)
        }
        _ => {
            let st = *i;
            while *i < b.len() && (b[*i].is_ascii_digit() || b"+-.eE".contains(&b[*i])) {
                *i += 1;
            }
            std::str::from_utf8(&b[st..*i]).ok()?.parse().ok().map(J::Num)
        }
    }
}

fn string(b: &[u8], i: &mut usize) -> Option<J> {
    (b.get(*i) == Some(&b'"')).then_some(())?;
    *i += 1;
    let mut out: Vec<u8> = Vec::new();
    loop {
        let c = *b.get(*i)?;
        *i += 1;
        match c {
            b'"' => return String::from_utf8(out).ok().map(J::Str),
            b'\\' => {
                let e = *b.get(*i)?;
                *i += 1;
                match e {
                    b'n' => out.push(b'\n'),
                    b't' => out.push(b'\t'),
                    b'r' => out.push(b'\r'),
                    b'b' => out.push(8),
                    b'f' => out.push(12),
                    b'u' => {
                        let h = std::str::from_utf8(b.get(*i..*i + 4)?).ok()?;
                        *i += 4;
                        let ch = char::from_u32(u32::from_str_radix(h, 16).ok()?).unwrap_or('\u{fffd}');
                        out.extend_from_slice(ch.to_string().as_bytes());
                    }
                    x => out.push(x),
                }
            }
            x => out.push(x),
        }
    }
}

// ------------------------------------------------------------------ pinned statistics map
/// Sum over CPUs of entries of a pinned BPF_MAP_TYPE_PERCPU_ARRAY of u64 (kited's KITED_STATS).
/// None when it cannot be read (not root, no such pin, older kernel).
fn percpu_u64(pin: &Path, idx: &[u32]) -> Option<Vec<u64>> {
    use std::os::unix::ffi::OsStrExt;
    let ncpu = possible_cpus()?;
    let mut path = pin.as_os_str().as_bytes().to_vec();
    path.push(0);
    // union bpf_attr for BPF_OBJ_GET: pathname (u64), bpf_fd (u32), file_flags (u32)
    let mut a = [0u64; 4];
    a[0] = path.as_ptr() as u64;
    a[1] = (1u64 << 3) << 32; // file_flags = BPF_F_RDONLY
    const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
    const BPF_OBJ_GET: libc::c_long = 7;
    let size = std::mem::size_of_val(&a) as libc::c_long;
    let fd = unsafe { libc::syscall(libc::SYS_bpf, BPF_OBJ_GET, a.as_mut_ptr(), size) };
    if fd < 0 {
        return None;
    }
    let mut out = Vec::new();
    let mut vals = vec![0u64; ncpu];
    for &k in idx {
        let key = k;
        // map_fd (u32) + pad, key (u64 ptr), value (u64 ptr), flags (u64)
        let mut l = [0u64; 4];
        l[0] = fd as u64;
        l[1] = &key as *const u32 as u64;
        l[2] = vals.as_mut_ptr() as u64;
        let r = unsafe { libc::syscall(libc::SYS_bpf, BPF_MAP_LOOKUP_ELEM, l.as_mut_ptr(), size) };
        if r < 0 {
            unsafe { libc::close(fd as i32) };
            return None;
        }
        out.push(vals.iter().sum());
    }
    unsafe { libc::close(fd as i32) };
    Some(out)
}

/// Number of possible CPUs (/sys/devices/system/cpu/possible, e.g. "0-7"), as the kernel sizes a
/// per-CPU value.
fn possible_cpus() -> Option<usize> {
    let t = read_text(Path::new("/sys/devices/system/cpu/possible"))?;
    cpu_count(t.trim())
}

fn cpu_count(t: &str) -> Option<usize> {
    let mut n = 0;
    for part in t.split(',') {
        match part.split_once('-') {
            Some((a, b)) => n += b.trim().parse::<usize>().ok()? - a.trim().parse::<usize>().ok()? + 1,
            None => {
                part.trim().parse::<usize>().ok()?;
                n += 1
            }
        }
    }
    (n > 0).then_some(n)
}

// ------------------------------------------------------------------ status
fn opt_num(v: Option<u64>) -> String {
    v.map(|n| n.to_string()).unwrap_or_else(|| "null".into())
}

/// The `fake6` object of the status API (all keys always present).
pub fn status_json(p: &Paths, ini: &Ini) -> String {
    let enabled = ini.get("IPV6_FAKE") == "1";
    let prefer = if ini.get("FAKE6_PREFER") == "ipv6" { "ipv6" } else { "ipv4" };
    let configured = fake6_configured(ini);
    // what kited applied: only while that kited runs
    let st = read_text(&p.run.join("kited/state.json")).and_then(|t| parse(&t));
    let running = st.as_ref().and_then(|s| s.get("pid")?.num()).is_some_and(|pid| pid > 0.0 && pid_alive(pid as u32));
    let f6 = st.as_ref().filter(|_| running).and_then(|s| s.get("fake6")).filter(|f| **f != J::Null);
    let address = f6.and_then(|f| f.get("addr")?.str()).unwrap_or("").to_string();
    let tables: Vec<String> = f6
        .map(|f| f.get("tables").map(|t| t.arr()).unwrap_or(&[]))
        .unwrap_or(&[])
        .iter()
        .filter_map(|t| t.num())
        .map(|t| (t as u64).to_string())
        .collect();
    let nets: Vec<String> = f6
        .map(|f| f.get("nets").map(|t| t.arr()).unwrap_or(&[]))
        .unwrap_or(&[])
        .iter()
        .filter_map(|t| t.str())
        .map(json_str)
        .collect();
    let feat = read_text(&p.run.join("ebpf.features")).unwrap_or_default();
    let state = feat.lines().find_map(|l| l.strip_prefix("fake6=")).unwrap_or("").to_string();
    let dummy = read_text(&p.run.join("ebpf.probe.json")).and_then(|t| parse(t.trim())).and_then(|j| {
        j.get("checks")?.arr().iter().find(|c| c.get("name").and_then(J::str) == Some("dummy_link")).and_then(|c| {
            match c.get("ok") {
                Some(J::Bool(b)) => Some(*b),
                _ => None,
            }
        })
    });
    let counters = if running && enabled {
        let pin = st.as_ref().and_then(|s| s.get("pin_dir")?.str().map(str::to_string)).filter(|d| !d.is_empty());
        match (pin, stat_index("FAKE6_DROP"), stat_index("REDIRECTED6")) {
            (Some(d), Some(a), Some(b)) => percpu_u64(&Path::new(&d).join("KITED_STATS"), &[a, b]),
            _ => None,
        }
    } else {
        None
    };
    format!(
        "{{\"enabled\":{},\"prefer\":\"{}\",\"configured\":{},\"address\":{},\"state\":{},\"dummyLink\":{},\"tables\":[{}],\"nets\":[{}],\"fake6Drop\":{},\"redirected6\":{}}}",
        enabled,
        prefer,
        json_str(&configured),
        json_str(&address),
        json_str(&state),
        dummy.map(|b| b.to_string()).unwrap_or_else(|| "null".into()),
        tables.join(","),
        nets.join(","),
        opt_num(counters.as_ref().map(|c| c[0])),
        opt_num(counters.as_ref().map(|c| c[1])),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_indices_from_kited() {
        assert_eq!(stat_index("FAKE6_DROP"), Some(17));
        assert_eq!(stat_index("REDIRECTED6"), Some(14));
        assert_eq!(stat_index("NOPE"), None);
    }

    #[test]
    fn json_reader() {
        let j = parse(r#"{"pid":42,"fake6":{"addr":"fd00:c0c0::1","tables":[1020,1030],"nets":["1020 (wlan0)","a\"b\u00e9"]},"x":null,"t":true,"f":-1.5e1}"#).unwrap();
        assert_eq!(j.get("pid").and_then(J::num), Some(42.0));
        let f = j.get("fake6").unwrap();
        assert_eq!(f.get("addr").and_then(J::str), Some("fd00:c0c0::1"));
        assert_eq!(f.get("tables").unwrap().arr().len(), 2);
        assert_eq!(f.get("nets").unwrap().arr()[1].str(), Some("a\"bé"));
        assert_eq!(j.get("x"), Some(&J::Null));
        assert_eq!(j.get("f").and_then(J::num), Some(-15.0));
        assert!(parse("{").is_none());
        assert!(parse("{\"a\":1} x").is_none());
        assert_eq!(parse(" [ ] "), Some(J::Arr(vec![])));
    }

    #[test]
    fn cpus() {
        assert_eq!(cpu_count("0-7"), Some(8));
        assert_eq!(cpu_count("0"), Some(1));
        assert_eq!(cpu_count("0-3,6-7"), Some(6));
        assert_eq!(cpu_count(""), None);
    }

    #[test]
    fn status_from_files() {
        let d = std::env::temp_dir().join(format!("concordd-f6-{}", std::process::id()));
        let run = d.join("run");
        std::fs::create_dir_all(run.join("kited")).unwrap();
        let p = Paths { dir: d.clone(), run: run.clone(), ..Paths::from_env() };
        // nothing yet: settings only
        let ini = Ini::parse("IPV6_FAKE=1\n");
        let s = parse(&status_json(&p, &ini)).unwrap();
        assert_eq!(s.get("enabled"), Some(&J::Bool(true)));
        assert_eq!(s.get("prefer").and_then(J::str), Some("ipv4"));
        assert_eq!(s.get("configured").and_then(J::str), Some("fd00:c0c0::1"));
        assert_eq!(s.get("address").and_then(J::str), Some(""));
        assert_eq!(s.get("dummyLink"), Some(&J::Null));
        assert_eq!(s.get("fake6Drop"), Some(&J::Null));
        // kited running (this process stands in for it), probe and feature files present
        let me = std::process::id();
        std::fs::write(
            run.join("kited/state.json"),
            format!(r#"{{"pid":{me},"pin_dir":"/nonexistent","fake6":{{"ifname":"concord6","ifindex":90,"addr":"fd00:c0c0::1","link_created":true,"tables":[1020],"metric":4096,"nets":["1020 (wlan0)"]}}}}"#),
        )
        .unwrap();
        std::fs::write(run.join("ebpf.features"), "v6=active\nfake6=active\n").unwrap();
        std::fs::write(
            run.join("ebpf.probe.json"),
            r#"{"checks":[{"name":"dummy_link","ok":true,"critical":false}],"ok":true}"#,
        )
        .unwrap();
        let s = parse(&status_json(&p, &Ini::parse("IPV6_FAKE=1\nFAKE6_PREFER=ipv6\n"))).unwrap();
        assert_eq!(s.get("prefer").and_then(J::str), Some("ipv6"));
        assert_eq!(s.get("configured").and_then(J::str), Some("2001:db8:c0c0::1"));
        assert_eq!(s.get("address").and_then(J::str), Some("fd00:c0c0::1"));
        assert_eq!(s.get("state").and_then(J::str), Some("active"));
        assert_eq!(s.get("dummyLink"), Some(&J::Bool(true)));
        assert_eq!(s.get("tables").unwrap().arr(), &[J::Num(1020.0)]);
        assert_eq!(s.get("nets").unwrap().arr()[0].str(), Some("1020 (wlan0)"));
        // the pin cannot be read here: counters stay null, nothing fails
        assert_eq!(s.get("redirected6"), Some(&J::Null));
        std::fs::remove_dir_all(&d).unwrap();
    }
}

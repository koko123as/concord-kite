//! JSON documents: an ordered value tree, a strict parser and the writer that formats like
//! `JSON.stringify(v, null, 2)` (the format the generated profiles had since r8-fix30). Shared by
//! the profile generator (gen), the YAML loader (yaml) and the update checks (update).
use std::fmt::Write as _;

/// A JSON / YAML data value. Maps keep their insertion order; a repeated key replaces the value
/// in place (what JavaScript objects did).
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Value>),
    Obj(Map),
}

#[derive(Clone, Debug, Default)]
pub struct Map {
    items: Vec<(String, Value)>,
    /// key -> position in `items`, kept once the map has more than INDEX_FROM keys (r13
    /// http-review #11: every insert scanned the keys, so a map of N keys cost O(N²) to build and
    /// a subscription with a few hundred thousand keys ran the generator into its time limit).
    /// A repeated key keeps its first position, as the scan found it.
    index: Option<std::collections::HashMap<String, usize>>,
}

/// Keys up to which a linear scan is used (profiles have maps of a few dozen keys; below this a
/// scan beats hashing)
const INDEX_FROM: usize = 32;

/// Maps are equal by their entries (the index is only a lookup aid)
impl PartialEq for Map {
    fn eq(&self, other: &Map) -> bool {
        self.items == other.items
    }
}

impl Map {
    pub fn new() -> Map {
        Map { items: Vec::new(), index: None }
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    fn pos(&self, k: &str) -> Option<usize> {
        match &self.index {
            Some(ix) => ix.get(k).copied(),
            None => self.items.iter().position(|(x, _)| x == k),
        }
    }
    /// the index after `items` changed other than by a push: built again (or dropped when small)
    fn reindex(&mut self) {
        self.index = None;
        if self.items.len() > INDEX_FROM {
            let mut ix = std::collections::HashMap::with_capacity(self.items.len());
            for (i, (k, _)) in self.items.iter().enumerate() {
                ix.entry(k.clone()).or_insert(i);
            }
            self.index = Some(ix);
        }
    }
    /// `items` got one more entry at the end
    fn pushed(&mut self) {
        let i = self.items.len() - 1;
        match &mut self.index {
            Some(ix) => {
                ix.entry(self.items[i].0.clone()).or_insert(i);
            }
            None if self.items.len() > INDEX_FROM => self.reindex(),
            None => {}
        }
    }
    pub fn get(&self, k: &str) -> Option<&Value> {
        self.pos(k).map(|i| &self.items[i].1)
    }
    pub fn get_mut(&mut self, k: &str) -> Option<&mut Value> {
        match self.pos(k) {
            Some(i) => Some(&mut self.items[i].1),
            None => None,
        }
    }
    pub fn contains(&self, k: &str) -> bool {
        self.pos(k).is_some()
    }
    /// set: replaces in place when the key exists, else appends
    pub fn insert(&mut self, k: impl Into<String>, v: Value) {
        let k = k.into();
        match self.pos(&k) {
            Some(i) => self.items[i].1 = v,
            None => {
                self.items.push((k, v));
                self.pushed();
            }
        }
    }
    /// append without looking for the key (the caller knows it is new)
    pub fn push_new(&mut self, k: String, v: Value) {
        self.items.push((k, v));
        self.pushed();
    }
    pub fn remove(&mut self, k: &str) -> Option<Value> {
        let i = self.pos(k)?;
        let v = self.items.remove(i).1;
        if self.index.is_some() {
            self.reindex();
        }
        Some(v)
    }
    pub fn iter(&self) -> impl Iterator<Item = (&String, &Value)> {
        self.items.iter().map(|(k, v)| (k, v))
    }
    pub fn keys(&self) -> impl Iterator<Item = &String> {
        self.items.iter().map(|(k, _)| k)
    }
    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut Value> {
        self.items.iter_mut().map(|(_, v)| v)
    }
    pub fn retain(&mut self, mut f: impl FnMut(&str, &mut Value) -> bool) {
        let n = self.items.len();
        self.items.retain_mut(|(k, v)| f(k, v));
        if self.index.is_some() && self.items.len() != n {
            self.reindex();
        }
    }
}

impl IntoIterator for Map {
    type Item = (String, Value);
    type IntoIter = std::vec::IntoIter<(String, Value)>;
    fn into_iter(self) -> Self::IntoIter {
        self.items.into_iter()
    }
}

impl Value {
    pub fn str(s: impl Into<String>) -> Value {
        Value::Str(s.into())
    }
    pub fn as_obj(&self) -> Option<&Map> {
        match self {
            Value::Obj(m) => Some(m),
            _ => None,
        }
    }
    pub fn as_obj_mut(&mut self) -> Option<&mut Map> {
        match self {
            Value::Obj(m) => Some(m),
            _ => None,
        }
    }
    pub fn as_arr(&self) -> Option<&Vec<Value>> {
        match self {
            Value::Arr(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn get(&self, k: &str) -> Option<&Value> {
        self.as_obj().and_then(|m| m.get(k))
    }
    /// `String(v)` of JavaScript, for scalars (names, group types, rule targets)
    pub fn js_string(&self) -> String {
        match self {
            Value::Null => "null".into(),
            Value::Bool(b) => b.to_string(),
            Value::Num(n) => num_str(*n),
            Value::Str(s) => s.clone(),
            Value::Arr(a) => a
                .iter()
                .map(|v| if matches!(v, Value::Null) { String::new() } else { v.js_string() })
                .collect::<Vec<_>>()
                .join(","),
            Value::Obj(_) => "[object Object]".into(),
        }
    }
}

// ------------------------------------------------------------------ writer

/// Number as JavaScript prints it (shortest round trip; exponent from 1e21 and below 1e-6);
/// NaN and the infinities are `null` in JSON.
pub fn num_str(n: f64) -> String {
    if !n.is_finite() {
        return "null".into();
    }
    if n == 0.0 {
        return "0".into();
    }
    if n.fract() == 0.0 && n.abs() < 9007199254740992.0 {
        return format!("{n:.0}");
    }
    // shortest digits from Rust's exponent format: "d.ddddeE"
    let e = format!("{:e}", n.abs());
    let (mant, exp) = e.split_once('e').unwrap_or((&e, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let digits: String = mant.chars().filter(|c| c.is_ascii_digit()).collect();
    let k = digits.len() as i32;
    let sign = if n < 0.0 { "-" } else { "" };
    let nexp = exp + 1; // decimal point position
    let body = if nexp > -6 && nexp <= 0 {
        format!("0.{}{}", "0".repeat((-nexp) as usize), digits)
    } else if nexp > 0 && nexp <= 21 {
        if k <= nexp {
            format!("{}{}", digits, "0".repeat((nexp - k) as usize))
        } else {
            format!("{}.{}", &digits[..nexp as usize], &digits[nexp as usize..])
        }
    } else {
        let m = if k == 1 { digits.clone() } else { format!("{}.{}", &digits[..1], &digits[1..]) };
        format!("{m}e{}{}", if nexp > 0 { "+" } else { "-" }, (nexp - 1).abs())
    };
    format!("{sign}{body}")
}

/// String literal as JSON.stringify writes it.
pub fn quote(s: &str, o: &mut String) {
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            '\u{8}' => o.push_str("\\b"),
            '\u{c}' => o.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
}

fn write_val(v: &Value, ind: usize, o: &mut String) {
    match v {
        Value::Null => o.push_str("null"),
        Value::Bool(b) => o.push_str(if *b { "true" } else { "false" }),
        Value::Num(n) => o.push_str(&num_str(*n)),
        Value::Str(s) => quote(s, o),
        Value::Arr(a) => {
            if a.is_empty() {
                o.push_str("[]");
                return;
            }
            o.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    o.push(',');
                }
                o.push('\n');
                pad(o, ind + 2);
                write_val(x, ind + 2, o);
            }
            o.push('\n');
            pad(o, ind);
            o.push(']');
        }
        Value::Obj(m) => {
            if m.is_empty() {
                o.push_str("{}");
                return;
            }
            o.push('{');
            for (i, (k, x)) in m.iter().enumerate() {
                if i > 0 {
                    o.push(',');
                }
                o.push('\n');
                pad(o, ind + 2);
                quote(k, o);
                o.push_str(": ");
                write_val(x, ind + 2, o);
            }
            o.push('\n');
            pad(o, ind);
            o.push('}');
        }
    }
}

fn pad(o: &mut String, n: usize) {
    for _ in 0..n {
        o.push(' ');
    }
}

/// `JSON.stringify(v, null, 2) + "\n"`
pub fn pretty(v: &Value) -> String {
    pretty_after(String::new(), v)
}

/// `head` followed by pretty(v), in one buffer (a large profile is not copied again)
pub fn pretty_after(mut o: String, v: &Value) -> String {
    write_val(v, 0, &mut o);
    o.push('\n');
    o
}

/// `{"KEY": [ITEMS...]}` written like pretty() without building the object (no copies)
pub fn pretty_list_doc<'a>(key: &str, items: impl Iterator<Item = &'a Value>) -> String {
    let mut o = String::from("{\n  ");
    quote(key, &mut o);
    o.push_str(": [");
    let mut any = false;
    for (i, x) in items.enumerate() {
        if i > 0 {
            o.push(',');
        }
        o.push_str("\n    ");
        write_val(x, 4, &mut o);
        any = true;
    }
    o.push_str(if any { "\n  ]\n}\n" } else { "]\n}\n" });
    o
}

/// One line, no spaces (machine answers).
pub fn compact(v: &Value) -> String {
    fn w(v: &Value, o: &mut String) {
        match v {
            Value::Arr(a) => {
                o.push('[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        o.push(',');
                    }
                    w(x, o);
                }
                o.push(']');
            }
            Value::Obj(m) => {
                o.push('{');
                for (i, (k, x)) in m.iter().enumerate() {
                    if i > 0 {
                        o.push(',');
                    }
                    quote(k, o);
                    o.push(':');
                    w(x, o);
                }
                o.push('}');
            }
            _ => write_val(v, 0, o),
        }
    }
    let mut o = String::new();
    w(v, &mut o);
    o
}

// ------------------------------------------------------------------ parser

/// Strict JSON (RFC 8259): one value, nothing after it but whitespace; repeated keys: the last
/// one wins (JSON.parse). Nesting deeper than 512 is refused.
pub fn parse(text: &str) -> Result<Value, String> {
    let mut p = P { b: text.as_bytes(), i: 0, depth: 0 };
    p.ws();
    let v = p.value()?;
    p.ws();
    if p.i != p.b.len() {
        return Err(p.err("unexpected data after the JSON value"));
    }
    Ok(v)
}

struct P<'a> {
    b: &'a [u8],
    i: usize,
    depth: usize,
}

impl P<'_> {
    fn err(&self, m: &str) -> String {
        format!("{m} at byte {}", self.i)
    }
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }
    fn lit(&mut self, s: &str, v: Value) -> Result<Value, String> {
        if self.b[self.i..].starts_with(s.as_bytes()) {
            self.i += s.len();
            Ok(v)
        } else {
            Err(self.err("invalid literal"))
        }
    }
    fn value(&mut self) -> Result<Value, String> {
        let Some(&c) = self.b.get(self.i) else { return Err(self.err("unexpected end")) };
        match c {
            b'{' => {
                self.nest()?;
                self.i += 1;
                let mut m = Map::new();
                self.ws();
                if self.b.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    self.depth -= 1;
                    return Ok(Value::Obj(m));
                }
                loop {
                    self.ws();
                    if self.b.get(self.i) != Some(&b'"') {
                        return Err(self.err("expected a key"));
                    }
                    let k = self.string()?;
                    self.ws();
                    if self.b.get(self.i) != Some(&b':') {
                        return Err(self.err("expected ':'"));
                    }
                    self.i += 1;
                    self.ws();
                    let v = self.value()?;
                    m.insert(k, v);
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            break;
                        }
                        _ => return Err(self.err("expected ',' or '}'")),
                    }
                }
                self.depth -= 1;
                Ok(Value::Obj(m))
            }
            b'[' => {
                self.nest()?;
                self.i += 1;
                let mut a = Vec::new();
                self.ws();
                if self.b.get(self.i) == Some(&b']') {
                    self.i += 1;
                    self.depth -= 1;
                    return Ok(Value::Arr(a));
                }
                loop {
                    self.ws();
                    a.push(self.value()?);
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            break;
                        }
                        _ => return Err(self.err("expected ',' or ']'")),
                    }
                }
                self.depth -= 1;
                Ok(Value::Arr(a))
            }
            b'"' => Ok(Value::Str(self.string()?)),
            b't' => self.lit("true", Value::Bool(true)),
            b'f' => self.lit("false", Value::Bool(false)),
            b'n' => self.lit("null", Value::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(self.err("unexpected character")),
        }
    }
    fn nest(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > 512 {
            return Err(self.err("nested too deeply"));
        }
        Ok(())
    }
    fn number(&mut self) -> Result<Value, String> {
        let s = self.i;
        if self.b[self.i] == b'-' {
            self.i += 1;
        }
        let digits = |p: &mut Self| {
            let st = p.i;
            while p.i < p.b.len() && p.b[p.i].is_ascii_digit() {
                p.i += 1;
            }
            p.i - st
        };
        let int_start = self.i;
        let n = digits(self);
        if n == 0 || (n > 1 && self.b[int_start] == b'0') {
            return Err(self.err("invalid number"));
        }
        if self.b.get(self.i) == Some(&b'.') {
            self.i += 1;
            if digits(self) == 0 {
                return Err(self.err("invalid number"));
            }
        }
        if matches!(self.b.get(self.i), Some(b'e') | Some(b'E')) {
            self.i += 1;
            if matches!(self.b.get(self.i), Some(b'+') | Some(b'-')) {
                self.i += 1;
            }
            if digits(self) == 0 {
                return Err(self.err("invalid number"));
            }
        }
        let t = std::str::from_utf8(&self.b[s..self.i]).map_err(|_| self.err("invalid number"))?;
        let n = t.parse::<f64>().map_err(|_| self.err("invalid number"))?;
        // r13 http-review #10: 1e400 parsed to inf and was written back as null without a word;
        // refused like Go's encoding/json, which NetProxy decodes with (httpapi/request.go:56:
        // a number out of float64's range is an error, not an infinity)
        if !n.is_finite() {
            return Err(self.err("number out of range"));
        }
        Ok(Value::Num(n))
    }
    fn hex4(&mut self) -> Result<u32, String> {
        let h = self.b.get(self.i..self.i + 4).ok_or_else(|| self.err("bad \\u escape"))?;
        let s = std::str::from_utf8(h).map_err(|_| self.err("bad \\u escape"))?;
        let v = u32::from_str_radix(s, 16).map_err(|_| self.err("bad \\u escape"))?;
        self.i += 4;
        Ok(v)
    }
    fn string(&mut self) -> Result<String, String> {
        self.i += 1; // opening quote
        let mut out: Vec<u8> = Vec::new();
        loop {
            let Some(&c) = self.b.get(self.i) else { return Err(self.err("unterminated string")) };
            match c {
                b'"' => {
                    self.i += 1;
                    break;
                }
                b'\\' => {
                    self.i += 1;
                    let Some(&e) = self.b.get(self.i) else { return Err(self.err("unterminated string")) };
                    self.i += 1;
                    let ch = match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let a = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&a) && self.b[self.i..].starts_with(b"\\u") {
                                let back = self.i;
                                self.i += 2;
                                let lo = self.hex4()?;
                                if (0xDC00..0xE000).contains(&lo) {
                                    0x10000 + ((a - 0xD800) << 10) + (lo - 0xDC00)
                                } else {
                                    // r13 http-review #10: a high surrogate whose next escape is
                                    // no low one is U+FFFD by itself, and that escape is read
                                    // again as its own character (it used to be swallowed), as
                                    // Go's encoding/json unquote does (NetProxy's decoder)
                                    self.i = back;
                                    0xFFFD
                                }
                            } else {
                                a
                            };
                            char::from_u32(cp).unwrap_or('\u{FFFD}')
                        }
                        _ => return Err(self.err("bad escape")),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                0..=0x1f => return Err(self.err("control character in string")),
                _ => {
                    out.push(c);
                    self.i += 1;
                }
            }
        }
        String::from_utf8(out).map_err(|_| self.err("invalid UTF-8"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_like_javascript() {
        for (n, s) in [
            (1.0, "1"),
            (-0.5, "-0.5"),
            (0.1, "0.1"),
            (1e21, "1e+21"),
            (1.5e300, "1.5e+300"),
            (123456789012345680000.0, "123456789012345680000"),
            (1e-7, "1e-7"),
            (0.000001, "0.000001"),
            (2.5e-10, "2.5e-10"),
            (3.14159, "3.14159"),
            (f64::NAN, "null"),
        ] {
            assert_eq!(num_str(n), s, "{n}");
        }
    }

    #[test]
    fn round_trip_and_format() {
        let v = parse(r#"{"a":[1,{"b":"x\"y\u00e9\n"},[]],"c":{},"a":true}"#).unwrap();
        assert_eq!(pretty(&v), "{\n  \"a\": true,\n  \"c\": {}\n}\n");
        let l = parse(r#"[{"a":[1]},2]"#).unwrap();
        let mut m = Map::new();
        m.insert("p", l.clone());
        assert_eq!(pretty_list_doc("p", l.as_arr().unwrap().iter()), pretty(&Value::Obj(m)));
        let mut m = Map::new();
        m.insert("p", Value::Arr(vec![]));
        assert_eq!(pretty_list_doc("p", [].iter()), pretty(&Value::Obj(m)));
        let v = parse(r#"[1,{"b":"x\"y\u00e9\n"},[],null]"#).unwrap();
        assert_eq!(compact(&v), "[1,{\"b\":\"x\\\"yé\\n\"},[],null]");
        assert!(parse("[1,]").is_err());
        assert!(parse("01").is_err());
        assert!(parse("{\"a\":1} x").is_err());
        assert!(parse("\"a\u{1}\"").is_err());
        assert!(parse(&"[".repeat(600)).is_err());
    }

    #[test]
    fn surrogates_and_out_of_range_numbers() {
        // r13 http-review #10 (Go encoding/json, NetProxy httpapi/request.go:56): a high surrogate
        // followed by an escape that is no low one: U+FFFD, then that escape's own character
        assert_eq!(parse(r#""\ud83d\u0041""#).unwrap(), Value::str("\u{FFFD}A"));
        assert_eq!(parse(r#""\ud83d\ud83d\ude00""#).unwrap(), Value::str("\u{FFFD}😀"));
        assert_eq!(parse(r#""\ud83d\ude00""#).unwrap(), Value::str("😀"));
        assert_eq!(parse(r#""\ud83dx""#).unwrap(), Value::str("\u{FFFD}x"));
        assert_eq!(parse(r#""\ude00""#).unwrap(), Value::str("\u{FFFD}"));
        // numbers past f64: refused, never an infinity written back as null
        for bad in ["1e400", "-1e400", "[1, 2e309]"] {
            assert!(parse(bad).unwrap_err().contains("number out of range"), "{bad}");
        }
        assert_eq!(parse("1e308").unwrap(), Value::Num(1e308));
        assert_eq!(parse("1e-400").unwrap(), Value::Num(0.0));
    }

    #[test]
    fn big_maps_are_indexed() {
        // r13 http-review #11: past INDEX_FROM keys lookups go through the index; order, repeated
        // keys (replaced in place), removal and retain behave as with the scan
        let mut m = Map::new();
        for i in 0..200 {
            m.insert(format!("k{i}"), Value::Num(i as f64));
        }
        assert!(m.index.is_some());
        m.insert("k5", Value::Bool(true));
        assert_eq!(m.get("k5"), Some(&Value::Bool(true)));
        assert_eq!(m.keys().nth(5).map(String::as_str), Some("k5"));
        assert_eq!(m.remove("k0"), Some(Value::Num(0.0)));
        assert_eq!(m.get("k1"), Some(&Value::Num(1.0)));
        assert_eq!(m.keys().next().map(String::as_str), Some("k1"));
        m.retain(|k, _| k != "k7");
        assert!(!m.contains("k7") && m.get("k8") == Some(&Value::Num(8.0)));
        m.push_new("k199".into(), Value::Null);
        // a key pushed twice: the first one is found, as by the scan
        assert_eq!(m.get("k199"), Some(&Value::Num(199.0)));
        // equality ignores the index
        let small: Map = {
            let mut s = Map::new();
            s.insert("a", Value::Null);
            s
        };
        let mut built = Map::new();
        built.push_new("a".into(), Value::Null);
        assert_eq!(small, built);
        // 200 000 keys parse in well under a second's worth of work (was quadratic)
        let doc = format!("{{{}}}", (0..200_000).map(|i| format!("\"k{i}\":{i}")).collect::<Vec<_>>().join(","));
        let t0 = std::time::Instant::now();
        let v = parse(&doc).unwrap();
        assert_eq!(v.get("k199999"), Some(&Value::Num(199999.0)));
        assert!(t0.elapsed() < std::time::Duration::from_secs(10), "{:?}", t0.elapsed());
    }
}

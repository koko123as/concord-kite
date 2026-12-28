//! YAML profiles as data: saphyr-parser's events turned into a json::Value with the rules the
//! generator had on js-yaml (CORE_SCHEMA + merge, json mode) since r8-fix30:
//!   - plain scalars resolve by the YAML 1.2 core schema (null / bool / int / float, else a
//!     string); no timestamps, so dates stay strings; quoted scalars are strings;
//!   - anchors and aliases are resolved (copies; the expansion is bounded so an alias bomb cannot
//!     exhaust memory);
//!   - merge keys `<<` (YAML 1.1) take a map or a list of maps; their keys never replace a key the
//!     map sets itself, the first merged source wins;
//!   - a repeated key: the last one wins, in the place of the first;
//!   - keys become strings like JavaScript's String(key);
//!   - one document at most; a leading BOM and CRLF line ends are accepted.
use std::borrow::Cow;
use std::collections::HashMap;

use saphyr_parser::{Event, Parser, ScalarStyle, Tag};

use crate::json::{num_str, Map, Value};

/// Most values one document may produce through aliases (an alias copies its anchor's tree).
const ALIAS_BUDGET: usize = 20_000_000;

enum Key {
    Plain(String),
    Merge,
}

enum Frame {
    Seq { items: Vec<Value>, anchor: usize },
    Map { map: Map, anchor: usize, key: Option<Key> },
}

fn tag_name(t: &Tag) -> String {
    t.to_string()
}

fn core_tag(t: &Tag) -> Option<&str> {
    if t.is_yaml_core_schema() {
        Some(t.suffix.as_str())
    } else {
        None
    }
}

fn is_dec(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_digit() || b == b'_')
}

/// js-yaml's resolveYamlInteger (YAML 1.2 core: 0b / 0x / 0o, decimal with `_`)
fn int_of(s: &str) -> Option<f64> {
    let (neg, body) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if body.is_empty() {
        return None;
    }
    let radix = |digits: &str, r: u32| -> Option<f64> {
        if digits.is_empty() || digits.ends_with('_') || !digits.bytes().any(|b| b != b'_') {
            return None;
        }
        let mut v = 0f64;
        for c in digits.chars() {
            if c == '_' {
                continue;
            }
            v = v * r as f64 + c.to_digit(r)? as f64;
        }
        Some(v)
    };
    let v = if body == "0" {
        0.0
    } else if let Some(d) = body.strip_prefix("0b") {
        radix(d, 2)?
    } else if let Some(d) = body.strip_prefix("0x") {
        radix(d, 16)?
    } else if let Some(d) = body.strip_prefix("0o") {
        radix(d, 8)?
    } else {
        let d = if body.starts_with('0') { &body[1..] } else { body };
        if d.starts_with('_') || d.ends_with('_') || !is_dec(d) || !d.bytes().any(|b| b.is_ascii_digit()) {
            return None;
        }
        body.replace('_', "").parse::<f64>().ok()?
    };
    Some(if neg { -v } else { v })
}

/// js-yaml's YAML_FLOAT_PATTERN (core schema) and constructYamlFloat
fn float_of(s: &str) -> Option<f64> {
    if s.ends_with('_') {
        return None;
    }
    let (neg, body, signed) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..], true),
        Some(b'+') => (false, &s[1..], true),
        _ => (false, s, false),
    };
    let sg = |v: f64| if neg { -v } else { v };
    match body {
        ".inf" | ".Inf" | ".INF" => return Some(sg(f64::INFINITY)),
        ".nan" | ".NaN" | ".NAN" if !signed => return Some(f64::NAN),
        _ => {}
    }
    let b = body.as_bytes();
    let mut i = 0;
    let digits = |i: &mut usize, us: bool| {
        let st = *i;
        while *i < b.len() && (b[*i].is_ascii_digit() || (us && b[*i] == b'_')) {
            *i += 1;
        }
        *i - st
    };
    if b.first() == Some(&b'.') {
        // \.[0-9_]+ (no sign in js-yaml's pattern)
        if signed {
            return None;
        }
        i = 1;
        if digits(&mut i, true) == 0 {
            return None;
        }
    } else {
        if !b.first().is_some_and(|c| c.is_ascii_digit()) {
            return None;
        }
        digits(&mut i, true);
        if b.get(i) == Some(&b'.') {
            i += 1;
            digits(&mut i, true);
        }
    }
    if matches!(b.get(i), Some(b'e') | Some(b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+') | Some(b'-')) {
            i += 1;
        }
        if digits(&mut i, false) == 0 {
            return None;
        }
    }
    if i != b.len() {
        return None;
    }
    let t = body.replace('_', "").to_ascii_lowercase();
    let t = if t.ends_with('.') { &t[..t.len() - 1] } else { &t[..] };
    let t = t.replace(".e", "e");
    t.parse::<f64>().ok().map(sg)
}

fn plain(s: &str) -> Value {
    match s {
        "" | "~" | "null" | "Null" | "NULL" => Value::Null,
        "true" | "True" | "TRUE" => Value::Bool(true),
        "false" | "False" | "FALSE" => Value::Bool(false),
        _ => {
            if let Some(n) = int_of(s) {
                Value::Num(n)
            } else if let Some(n) = float_of(s) {
                Value::Num(n)
            } else {
                Value::Str(s.to_string())
            }
        }
    }
}

fn scalar(v: &str, style: ScalarStyle, tag: Option<&Tag>) -> Result<Value, String> {
    if let Some(t) = tag {
        if t.handle == "!" && t.suffix.is_empty() {
            return Ok(Value::Str(v.to_string()));
        }
        return match core_tag(t) {
            Some("str") => Ok(Value::Str(v.to_string())),
            Some("null") if plain(v) == Value::Null => Ok(Value::Null),
            Some("bool") => match plain(v) {
                b @ Value::Bool(_) => Ok(b),
                _ => Err(format!("cannot resolve a node with !<{}> explicit tag", tag_name(t))),
            },
            Some("int") => int_of(v)
                .map(Value::Num)
                .ok_or_else(|| format!("cannot resolve a node with !<{}> explicit tag", tag_name(t))),
            Some("float") => float_of(v)
                .or_else(|| int_of(v))
                .map(Value::Num)
                .ok_or_else(|| format!("cannot resolve a node with !<{}> explicit tag", tag_name(t))),
            _ => Err(format!("unknown tag !<{}>", tag_name(t))),
        };
    }
    Ok(match style {
        ScalarStyle::Plain => plain(v),
        _ => Value::Str(v.to_string()),
    })
}

fn key_string(v: &Value) -> String {
    match v {
        Value::Num(n) => num_str(*n),
        Value::Arr(a) => a
            .iter()
            .map(|x| match x {
                Value::Obj(_) | Value::Arr(_) => "[object Object]".to_string(),
                Value::Null => String::new(),
                x => x.js_string(),
            })
            .collect::<Vec<_>>()
            .join(","),
        v => v.js_string(),
    }
}

fn merge_into(map: &mut Map, src: Value) -> Result<(), String> {
    let add = |map: &mut Map, m: Map| {
        for (k, v) in m {
            if !map.contains(&k) {
                map.push_new(k, v);
            }
        }
    };
    match src {
        Value::Obj(m) => add(map, m),
        Value::Arr(list) => {
            for x in list {
                match x {
                    Value::Obj(m) => add(map, m),
                    _ => return Err("cannot merge mappings; the provided source object is unacceptable".into()),
                }
            }
        }
        _ => return Err("cannot merge mappings; the provided source object is unacceptable".into()),
    }
    Ok(())
}

fn count(v: &Value) -> usize {
    match v {
        Value::Arr(a) => 1 + a.iter().map(count).sum::<usize>(),
        Value::Obj(m) => 1 + m.iter().map(|(_, x)| count(x)).sum::<usize>(),
        _ => 1,
    }
}

/// Load one YAML document (the text may start with a BOM and use CRLF). An empty document is null.
pub fn load(text: &str) -> Result<Value, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let text: Cow<str> = if text.contains('\r') { Cow::Owned(text.replace("\r\n", "\n")) } else { Cow::Borrowed(text) };
    let mut parser = Parser::new_from_str(&text);
    let mut stack: Vec<Frame> = Vec::new();
    let mut anchors: HashMap<usize, Value> = HashMap::new();
    let mut doc: Option<Value> = None;
    let mut docs = 0;
    let mut budget = ALIAS_BUDGET;
    while let Some(ev) = parser.next_event() {
        let (ev, span) = ev.map_err(|e| e.to_string())?;
        let at = |m: String| format!("{m} ({}:{})", span.start.line(), span.start.col() + 1);
        // a finished node (scalar, alias, closed collection) and its anchor
        let done: Option<(Value, usize, bool)> = match ev {
            Event::StreamStart | Event::StreamEnd | Event::Nothing | Event::DocumentEnd => None,
            Event::DocumentStart(_) => {
                docs += 1;
                if docs > 1 {
                    return Err(at("expected a single document in the stream, but found more".into()));
                }
                None
            }
            Event::Alias(id) => {
                let v = anchors.get(&id).cloned().ok_or_else(|| at("unidentified alias".into()))?;
                let n = count(&v);
                if n > budget {
                    return Err(at("too many alias expansions (alias bomb?)".into()));
                }
                budget -= n;
                Some((v, 0, false))
            }
            Event::Scalar(v, style, anchor, tag) => {
                let is_merge_key = matches!(stack.last(), Some(Frame::Map { key: None, .. }))
                    && ((style == ScalarStyle::Plain && tag.is_none() && v == "<<")
                        || tag.as_deref().and_then(core_tag) == Some("merge"));
                if is_merge_key {
                    if let Some(Frame::Map { key, .. }) = stack.last_mut() {
                        *key = Some(Key::Merge);
                    }
                    continue;
                }
                Some((scalar(&v, style, tag.as_deref()).map_err(at)?, anchor, false))
            }
            Event::SequenceStart(anchor, tag) => {
                if let Some(t) = tag.as_deref() {
                    if core_tag(t) != Some("seq") {
                        return Err(at(format!("unknown tag !<{}>", tag_name(t))));
                    }
                }
                stack.push(Frame::Seq { items: Vec::new(), anchor });
                None
            }
            Event::MappingStart(anchor, tag) => {
                if let Some(t) = tag.as_deref() {
                    if core_tag(t) != Some("map") {
                        return Err(at(format!("unknown tag !<{}>", tag_name(t))));
                    }
                }
                stack.push(Frame::Map { map: Map::new(), anchor, key: None });
                None
            }
            Event::SequenceEnd => match stack.pop() {
                Some(Frame::Seq { items, anchor }) => Some((Value::Arr(items), anchor, true)),
                _ => return Err(at("unbalanced sequence".into())),
            },
            Event::MappingEnd => match stack.pop() {
                Some(Frame::Map { map, anchor, key }) => {
                    if key.is_some() {
                        return Err(at("mapping ended after a key".into()));
                    }
                    Some((Value::Obj(map), anchor, true))
                }
                _ => return Err(at("unbalanced mapping".into())),
            },
        };
        let Some((v, anchor, _)) = done else { continue };
        if anchor != 0 {
            anchors.insert(anchor, v.clone());
        }
        match stack.last_mut() {
            None => doc = Some(v),
            Some(Frame::Seq { items, .. }) => items.push(v),
            Some(Frame::Map { map, key, .. }) => match key.take() {
                None => *key = Some(Key::Plain(key_string(&v))),
                Some(Key::Merge) => merge_into(map, v).map_err(at)?,
                Some(Key::Plain(k)) => map.insert(k, v),
            },
        }
    }
    Ok(doc.unwrap_or(Value::Null))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::compact;

    fn j(y: &str) -> String {
        compact(&load(y).unwrap())
    }

    #[test]
    fn core_schema_scalars() {
        assert_eq!(
            j("a: 1\nb: 0x1F\nc: 0o17\nd: 1_000\ne: 1.5\nf: .inf\ng: true\nh: ~\ni: 2024-01-02\nj: '1'\nk: yes\nl: 012\nm: 1e3\nn: -0.5\no: 0b11\np: 1.\nq: .5\nr: 1:20\ns: 10e"),
            r#"{"a":1,"b":31,"c":15,"d":1000,"e":1.5,"f":null,"g":true,"h":null,"i":"2024-01-02","j":"1","k":"yes","l":12,"m":1000,"n":-0.5,"o":3,"p":1,"q":0.5,"r":"1:20","s":"10e"}"#
        );
        assert_eq!(j("a: !!str 12\nb: !!int '7'\nc:\n"), r#"{"a":"12","b":7,"c":null}"#);
        assert!(load("a: !!timestamp 2020-01-01").is_err());
        assert!(load("a: !custom x").is_err());
    }

    #[test]
    fn anchors_and_merge_keys() {
        let y = "base: &b {type: url-test, interval: 600}\nx: {<<: *b, name: A, interval: 5}\ny:\n  name: B\n  <<: [*b, {extra: 1, type: no}]\nz: *b\n";
        assert_eq!(
            j(y),
            r#"{"base":{"type":"url-test","interval":600},"x":{"type":"url-test","interval":5,"name":"A"},"y":{"name":"B","type":"url-test","interval":600,"extra":1},"z":{"type":"url-test","interval":600}}"#
        );
        // an explicit key before the merge also wins; a later repeated key replaces in place
        assert_eq!(j("a: &a {k: 1}\nb: {k: 2, <<: *a, k: 3}"), r#"{"a":{"k":1},"b":{"k":3}}"#);
        assert!(load("a: {<<: 1}").is_err());
    }

    #[test]
    fn bom_crlf_keys_documents() {
        assert_eq!(j("\u{feff}a: 1\r\nb:\r\n  - x\r\n"), r#"{"a":1,"b":["x"]}"#);
        assert_eq!(j("1: a\ntrue: b\nnull: c\n1.0: d"), r#"{"1":"d","true":"b","null":"c"}"#);
        assert_eq!(j(""), "null");
        assert!(load("a: 1\n---\nb: 2\n").is_err());
        assert!(load("a: [1, 2").is_err());
    }

    #[test]
    fn alias_bomb_is_refused() {
        let mut y = String::from("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n");
        for i in 1..9 {
            y.push_str(&format!("a{i}: &a{i} [{}]\n", vec![format!("*a{}", i - 1); 10].join(", ")));
        }
        assert!(load(&y).unwrap_err().contains("alias"));
    }
}

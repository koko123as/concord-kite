//! YAML -> canonical JSON for the generator goldens (was tests/gen/norm.py, PyYAML safe_load +
//! json.dump(sort_keys)): both sides of a comparison go through this, so anchors, aliases, merge
//! keys, quoting, flow / block style and key order do not matter, only the data. It is written
//! for the tests and independent of concordd's own loader (yaml.rs), so a loader bug cannot hide
//! itself; plain scalars resolve the way PyYAML's safe loader does (YAML 1.1: yes / no / on / off
//! are booleans, 0o / 0 octal, 0x, 0b, `_` in numbers), timestamps stay strings.
use saphyr_parser::{Event, Parser, ScalarStyle};
use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Debug, PartialEq)]
pub enum Y {
    Null,
    Bool(bool),
    Int(i128),
    Float(f64),
    Str(String),
    Seq(Vec<Y>),
    Map(BTreeMap<String, Y>),
}

fn int(s: &str) -> Option<i128> {
    let (neg, b) = match s.as_bytes().first()? {
        b'-' => (true, &s[1..]),
        b'+' => (false, &s[1..]),
        _ => (false, s),
    };
    let b = b.replace('_', "");
    let v = if let Some(h) = b.strip_prefix("0x") {
        i128::from_str_radix(h, 16).ok()?
    } else if let Some(h) = b.strip_prefix("0b") {
        i128::from_str_radix(h, 2).ok()?
    } else if let Some(h) = b.strip_prefix("0o") {
        i128::from_str_radix(h, 8).ok()?
    } else if b.len() > 1 && b.starts_with('0') {
        i128::from_str_radix(&b[1..], 8).ok()?
    } else if !b.is_empty()
        && b.bytes().all(|c| c.is_ascii_digit())
        && !s.trim_start_matches(['-', '+']).starts_with('_')
    {
        b.parse().ok()?
    } else {
        return None;
    };
    Some(if neg { -v } else { v })
}

fn float(s: &str) -> Option<f64> {
    let t = s.trim_start_matches(['-', '+']);
    let neg = s.starts_with('-');
    if matches!(t, ".inf" | ".Inf" | ".INF") {
        return Some(if neg { f64::NEG_INFINITY } else { f64::INFINITY });
    }
    if matches!(s, ".nan" | ".NaN" | ".NAN") {
        return Some(f64::NAN);
    }
    // [-+]?([0-9][0-9_]*)?\.[0-9_]*([eE][-+][0-9]+)?  with a digit somewhere before the exponent
    let (mant, exp) = match t.find(['e', 'E']) {
        Some(i) => (&t[..i], Some(&t[i + 1..])),
        None => (t, None),
    };
    let dot = mant.find('.')?;
    let (a, b) = (&mant[..dot], &mant[dot + 1..]);
    let digits = |x: &str| x.bytes().all(|c| c.is_ascii_digit() || c == b'_');
    if !digits(a) || !digits(b) || a.starts_with('_') || (a.is_empty() && !b.starts_with(|c: char| c.is_ascii_digit()))
    {
        return None;
    }
    if let Some(e) = exp {
        let e = e.strip_prefix(['-', '+'])?;
        if e.is_empty() || !e.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
    }
    s.replace('_', "").parse().ok()
}

fn plain(s: &str) -> Y {
    match s {
        "" | "~" | "null" | "Null" | "NULL" => Y::Null,
        "true" | "True" | "TRUE" | "yes" | "Yes" | "YES" | "on" | "On" | "ON" => Y::Bool(true),
        "false" | "False" | "FALSE" | "no" | "No" | "NO" | "off" | "Off" | "OFF" => Y::Bool(false),
        _ => int(s).map(Y::Int).or_else(|| float(s).map(Y::Float)).unwrap_or_else(|| Y::Str(s.to_string())),
    }
}

fn key(v: &Y) -> String {
    match v {
        Y::Str(s) => s.clone(),
        other => to_json(other, 0).replace('\n', ""),
    }
}

enum Frame {
    Seq(Vec<Y>, usize),
    Map(BTreeMap<String, Y>, usize, Option<Option<String>>), // pending key: Some(None) = merge key
}

/// Loads one YAML document (a BOM is skipped). An empty stream is null.
pub fn load(text: &str) -> Result<Y, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut p = Parser::new_from_str(text);
    let mut stack: Vec<Frame> = Vec::new();
    let mut anchors: HashMap<usize, Y> = HashMap::new();
    let mut doc = Y::Null;
    while let Some(ev) = p.next_event() {
        let (ev, _) = ev.map_err(|e| e.to_string())?;
        let (v, anchor) = match ev {
            Event::Alias(id) => (anchors.get(&id).cloned().ok_or("unknown alias")?, 0),
            Event::Scalar(s, style, anchor, tag) => {
                if matches!(stack.last(), Some(Frame::Map(_, _, None))) && style == ScalarStyle::Plain && s == "<<" {
                    if let Some(Frame::Map(_, _, k)) = stack.last_mut() {
                        *k = Some(None);
                    }
                    continue;
                }
                let v = match (style, tag.as_ref().map(|t| t.suffix.as_str())) {
                    (_, Some("str")) => Y::Str(s.to_string()),
                    (ScalarStyle::Plain, _) => plain(&s),
                    _ => Y::Str(s.to_string()),
                };
                (v, anchor)
            }
            Event::SequenceStart(anchor, _) => {
                stack.push(Frame::Seq(Vec::new(), anchor));
                continue;
            }
            Event::MappingStart(anchor, _) => {
                stack.push(Frame::Map(BTreeMap::new(), anchor, None));
                continue;
            }
            Event::SequenceEnd | Event::MappingEnd => match stack.pop() {
                Some(Frame::Seq(v, a)) => (Y::Seq(v), a),
                Some(Frame::Map(m, a, _)) => (Y::Map(m), a),
                None => return Err("unbalanced collection".into()),
            },
            _ => continue,
        };
        if anchor != 0 {
            anchors.insert(anchor, v.clone());
        }
        match stack.last_mut() {
            None => doc = v,
            Some(Frame::Seq(items, _)) => items.push(v),
            Some(Frame::Map(m, _, k)) => match k.take() {
                None => *k = Some(Some(key(&v))),
                Some(Some(name)) => {
                    m.insert(name, v);
                }
                Some(None) => {
                    // merge: explicit keys win, earlier sources first
                    let srcs = match v {
                        Y::Seq(s) => s,
                        other => vec![other],
                    };
                    for s in srcs {
                        if let Y::Map(sm) = s {
                            for (a, b) in sm {
                                m.entry(a).or_insert(b);
                            }
                        }
                    }
                }
            },
        }
    }
    Ok(doc)
}

fn esc(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// json.dump(v, sort_keys=True, ensure_ascii=False, indent=1)
pub fn to_json(v: &Y, depth: usize) -> String {
    let mut o = String::new();
    let pad = |d: usize| " ".repeat(d);
    match v {
        Y::Null => o.push_str("null"),
        Y::Bool(b) => o.push_str(if *b { "true" } else { "false" }),
        Y::Int(i) => o.push_str(&i.to_string()),
        Y::Float(f) if f.is_nan() => o.push_str("NaN"),
        Y::Float(f) if f.is_infinite() => o.push_str(if *f > 0.0 { "Infinity" } else { "-Infinity" }),
        Y::Float(f) => o.push_str(&format!("{f:?}")),
        Y::Str(s) => esc(s, &mut o),
        Y::Seq(items) if items.is_empty() => o.push_str("[]"),
        Y::Map(m) if m.is_empty() => o.push_str("{}"),
        Y::Seq(items) => {
            o.push_str("[\n");
            let parts: Vec<String> =
                items.iter().map(|i| format!("{}{}", pad(depth + 1), to_json(i, depth + 1))).collect();
            o.push_str(&parts.join(",\n"));
            o.push_str(&format!("\n{}]", pad(depth)));
        }
        Y::Map(m) => {
            o.push_str("{\n");
            let parts: Vec<String> = m
                .iter()
                .map(|(k, v)| {
                    let mut s = pad(depth + 1);
                    esc(k, &mut s);
                    s.push_str(": ");
                    s.push_str(&to_json(v, depth + 1));
                    s
                })
                .collect();
            o.push_str(&parts.join(",\n"));
            o.push_str(&format!("\n{}}}", pad(depth)));
        }
    }
    o
}

/// A YAML file as canonical JSON (with a final newline), or the parse error.
pub fn norm(path: &std::path::Path) -> Result<String, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(to_json(&load(&text)?, 0) + "\n")
}

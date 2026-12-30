//! Where kited's stderr and `--json` stdout went: the log file / `log` facade and the event
//! callback / events file / last events of the status.
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

use crate::api::{Event, EventSink};

struct Sinks {
    log_path: Option<PathBuf>,
    log: Option<File>,
    events_path: Option<PathBuf>,
    callback: Option<EventSink>,
    recent: VecDeque<Event>,
}

static SINKS: Mutex<Sinks> =
    Mutex::new(Sinks { log_path: None, log: None, events_path: None, callback: None, recent: VecDeque::new() });

/// Events kept for `Status::events`.
pub const RECENT: usize = 32;

fn lock() -> std::sync::MutexGuard<'static, Sinks> {
    SINKS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Set the sinks for a run (`log-file`, `events-file`, the callback).
pub fn configure(log_path: Option<PathBuf>, events_path: Option<PathBuf>, callback: Option<EventSink>) {
    let mut s = lock();
    s.log = log_path.as_ref().and_then(|p| OpenOptions::new().create(true).append(true).open(p).ok());
    s.log_path = log_path;
    s.events_path = events_path;
    if callback.is_some() {
        s.callback = callback;
    }
}

/// Change the files on a reload, keeping the callback and the recent events.
pub fn set_files(log_path: Option<PathBuf>, events_path: Option<PathBuf>) {
    let mut s = lock();
    if s.log_path != log_path {
        s.log = log_path.as_ref().and_then(|p| OpenOptions::new().create(true).append(true).open(p).ok());
        s.log_path = log_path;
    }
    s.events_path = events_path;
}

/// Drop the callback (the handle is gone).
pub fn clear() {
    let mut s = lock();
    s.callback = None;
    s.log = None;
    s.log_path = None;
    s.events_path = None;
}

/// One log line (kited's stderr).
pub fn log_line(line: &str) {
    let mut s = lock();
    if let Some(f) = s.log.as_mut() {
        let _ = writeln!(f, "{line}");
    } else {
        tracing::info!(target: "core_ebpf", "{line}");
    }
}

/// Keep the log file under `cap` bytes: past it, keep the newest half (kited's `log_big`
/// asked its supervisor to do the same).
pub fn trim_log(cap: u64) {
    let mut s = lock();
    let Some(p) = s.log_path.clone() else { return };
    if std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0) <= cap {
        return;
    }
    if let Ok(data) = std::fs::read(&p) {
        let keep = &data[data.len() - (cap as usize / 2).min(data.len())..];
        let start = keep.iter().position(|&b| b == b'\n').map(|i| i + 1).unwrap_or(0);
        let _ = std::fs::write(&p, &keep[start..]);
        s.log = OpenOptions::new().create(true).append(true).open(&p).ok();
    }
}

/// One event (kited's `up --json` line): callback, events file, recent list.
pub fn event(v: serde_json::Value) {
    let serde_json::Value::Object(mut fields) = v else { return };
    let name = fields.remove("event").and_then(|n| n.as_str().map(String::from)).unwrap_or_default();
    let ev = Event { time: crate::sys::now_unix(), name, fields };
    let mut s = lock();
    if let Some(p) = &s.events_path {
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(p) {
            let _ = writeln!(f, "{}", serde_json::to_string(&ev).unwrap_or_default());
        }
    }
    if let Some(cb) = &s.callback {
        cb(&ev);
    }
    if s.recent.len() == RECENT {
        s.recent.pop_front();
    }
    s.recent.push_back(ev);
}

/// The last events, oldest first.
pub fn recent() -> Vec<Event> {
    lock().recent.iter().cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn events_keep_kiteds_shape_and_the_last_32() {
        for i in 0..40 {
            event(json!({"event": "ifaces", "ifaces": [format!("if{i}")]}));
        }
        let r = recent();
        assert_eq!(r.len(), RECENT);
        assert_eq!(r[0].name, "ifaces");
        let line = serde_json::to_value(r.last().unwrap()).unwrap();
        assert_eq!(line["event"], "ifaces");
        assert_eq!(line["ifaces"][0], "if39");
        assert!(line["time"].as_u64().unwrap() > 0);
    }
}

//! The public API the concord core embeds: `Ebpf::start(cfg) -> Handle`, `Handle::reload`,
//! `Handle::status`, `Handle::stop` / `Drop`, plus the one-shot `probe` and `cleanup`.
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::config::Config;

/// Why `start` / `reload` / `cleanup` failed. `code()` is the exit status kited used for the same
/// failure, so concordd's handling (and its messages) keep working unchanged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "kind", content = "message", rename_all = "snake_case")]
pub enum Error {
    /// anything else (kited exit 1)
    #[error("{0}")]
    Error(String),
    /// the section is invalid (kited exit 2)
    #[error("{0}")]
    Config(String),
    /// the kernel / device cannot run it: verifier rejected the base programs, no clsact, EINVAL (4)
    #[error("{0}")]
    Unsupported(String),
    /// already running (another kited, or a second `start` in this process) (5)
    #[error("{0}")]
    Already(String),
    /// not root / EPERM (6)
    #[error("{0}")]
    Permission(String),
    /// nothing listens on the tproxy port and `allow-no-listener` is false (7)
    #[error("{0}")]
    NoListener(String),
    /// the tc priority or the fwmark bit is used by something else (8)
    #[error("{0}")]
    Conflict(String),
}

impl Error {
    /// kited's exit status for the same failure
    pub fn code(&self) -> i32 {
        match self {
            Error::Error(_) => 1,
            Error::Config(_) => 2,
            Error::Unsupported(_) => 4,
            Error::Already(_) => 5,
            Error::Permission(_) => 6,
            Error::NoListener(_) => 7,
            Error::Conflict(_) => 8,
        }
    }
}

/// One event, as kited printed it with `up --json` (`{"event":"ready",...}`): `ready`, `ifaces`,
/// `attach_error`, `stale`, `healthy`, `netchange`, `feature`, `shared`, `error`, `restart`, `down`.
/// `name` is the `event` field; `fields` the rest of the object.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// unix seconds
    pub time: u64,
    #[serde(rename = "event")]
    pub name: String,
    #[serde(flatten)]
    pub fields: serde_json::Map<String, serde_json::Value>,
}

/// One attached hook.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attachment {
    pub ifname: String,
    pub ifindex: u32,
    /// `egress` (uplink), `ingress` (hotspot downstream, lo)
    pub hook: String,
    /// program on the hook, e.g. kited_egress_eth_u6
    pub prog: String,
    pub prio: u16,
}

/// What `GET /ebpf` shows: serialisable, cheap to take (no kernel calls except the counters).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Status {
    /// the data plane is up (programs loaded, lo attached at least once)
    pub running: bool,
    /// every wanted hook carries its filter (no STALE episode)
    pub healthy: bool,
    /// a STALE episode: wanted interfaces without their filter, with the last error
    pub missing: BTreeMap<String, String>,
    /// lo ingress carries its program
    pub lo_attached: bool,
    pub attached: Vec<Attachment>,
    /// feature -> `off` | `active` | `inactive: <why>` | `failed: <verifier message>` (uid, v6, shared, shared6, fake6)
    pub features: BTreeMap<String, String>,
    /// the uplinks of Android's default network now (`wlan0`, `rmnet_data0 v4-rmnet_data0`)
    pub default_network: String,
    /// stats map counters (steered_tcp, bypass_mark, fake6_drop, …)
    pub counters: BTreeMap<String, u64>,
    /// IPv6 routing is active (the core listens on [::]:port and the v6 programs are attached)
    pub v6_active: bool,
    /// times the crate re-attached a filter someone removed
    pub reattached: u64,
    /// times the whole data plane was started (1 after `start`; +1 per restarting reload / stale restart)
    pub generation: u64,
    /// unix seconds of the last (re)start
    pub started_at: u64,
    /// the last error (start, reload, resync), cleared when healthy again
    pub last_error: Option<String>,
    /// the configuration in effect
    pub config: Config,
    /// the last events (newest last, at most 32)
    pub events: Vec<Event>,
}

/// Result of `probe`: kited `probe --json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Probe {
    pub ok: bool,
    pub checks: Vec<ProbeCheck>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeCheck {
    pub name: String,
    pub ok: bool,
    pub critical: bool,
    pub detail: String,
}

/// Callback for events (called on the crate's worker thread; keep it short and non-blocking,
/// e.g. push into a tokio channel with `try_send`).
pub type EventSink = Box<dyn Fn(&Event) + Send + Sync + 'static>;

/// Entry point.
pub struct Ebpf;

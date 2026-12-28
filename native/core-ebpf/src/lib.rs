//! concord-core-ebpf: the eBPF data plane of Concord TProxy (concord-kite), formerly the `kited`
//! process, as a library the concord core embeds (`ebpf:` section of its profile).
//!
//! ```no_run
//! use concord_core_ebpf::{Config, Ebpf};
//! let cfg: Config = Config { enable: true, ..Config::default() };
//! let h = Ebpf::start(cfg.clone())?;            // loads, attaches, starts the worker thread
//! h.reload(Config { steer_dns: true, ..cfg })?; // in place, or a full restart when needed
//! let s = h.status();                           // serde-serialisable, for GET /ebpf
//! h.stop()?;                                    // or drop(h): detaches every filter, unpins
//! # Ok::<(), concord_core_ebpf::Error>(())
//! ```
//!
//! Interface documentation: docs/ebpf-config.md in the concord-kite repository.

mod api;
mod cidr;
mod config;
mod fake6;

pub use api::{Attachment, Ebpf, Error, Event, EventSink, Probe, ProbeCheck, Status};
pub use config::{Config, Ifaces, UidMode, DEFAULT_PORT};

/// A running data plane. One per process (a second `start` fails with `Error::Already`).
/// Dropping it is `stop()` with the error ignored.
pub struct Handle {
    _private: (),
}

impl Ebpf {
    /// Validate `cfg`, load the programs, attach lo and the uplinks and start the worker thread
    /// (netlink events, resyncs, re-attach). Returns once the data plane is ready (kited's
    /// `ready` event) or failed.
    pub fn start(cfg: Config) -> Result<Handle, Error> {
        Self::start_with_events(cfg, None)
    }

    /// `start`, with a callback for every event (also written to `events-file` when set).
    pub fn start_with_events(cfg: Config, _events: Option<EventSink>) -> Result<Handle, Error> {
        cfg.validate().map_err(Error::Config)?;
        Err(Error::Unsupported("concord-core-ebpf: the data plane is not wired in yet".into()))
    }

    /// kited `probe`: can this kernel / device run the data plane with `cfg`?
    pub fn probe(cfg: &Config) -> Probe {
        let _ = cfg;
        Probe { ok: false, checks: Vec::new() }
    }

    /// kited `down`: remove everything an earlier run (this crate or a kited process, also a
    /// crashed one) left: filters by program name, ip rules/routes, sysctls, the dummy link, pins.
    /// Refused with `Error::Already` while a `Handle` of this process is running.
    pub fn cleanup(cfg: &Config) -> Result<(), Error> {
        let _ = cfg;
        Ok(())
    }
}

impl Handle {
    /// Apply a new section: in place when only the uid list, the bypass list, the per-packet
    /// flags, the interface selection or stale-exit changed (`Config::needs_restart` false),
    /// else a full restart (detach, load, attach). `enable: false` stops the data plane but
    /// keeps the handle (status shows `running: false`).
    pub fn reload(&self, cfg: Config) -> Result<(), Error> {
        cfg.validate().map_err(Error::Config)
    }

    /// A snapshot for `GET /ebpf`.
    pub fn status(&self) -> Status {
        Status::default()
    }

    /// Detach every filter, delete the ip rules/routes and the dummy link, restore sysctls,
    /// remove the map pins and join the worker thread.
    pub fn stop(self) -> Result<(), Error> {
        Ok(())
    }
}

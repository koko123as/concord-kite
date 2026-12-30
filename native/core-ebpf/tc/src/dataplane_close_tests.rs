//! C1-C6 of [`super`] (sing-ebpf @57b271b `runtime/tc_dataplane.go` line numbers).

use std::cell::RefCell;
use std::rc::Rc;

use super::*;

type Log = Rc<RefCell<Vec<String>>>;

struct Part {
    name: &'static str,
    log: Log,
    fails: u32,
    closed: bool,
}

impl Closable for Part {
    fn close(&mut self) -> Result<(), TcError> {
        self.log.borrow_mut().push(format!("close {}", self.name));
        if self.fails > 0 {
            self.fails -= 1;
            return Err(TcError::kernel(format!("{} busy", self.name)));
        }
        self.closed = true;
        Ok(())
    }
    fn is_closed(&self) -> bool {
        self.closed
    }
}

struct Backend {
    log: Log,
    fail_close: bool,
}

impl DataPlaneBackend for Backend {
    fn disable(&mut self) -> Result<(), TcError> {
        self.log.borrow_mut().push("disable".into());
        Ok(())
    }
    fn close(&mut self) -> Result<(), TcError> {
        self.log.borrow_mut().push("backend close".into());
        if self.fail_close {
            return Err(TcError::kernel("backend busy"));
        }
        Ok(())
    }
}

fn part(log: &Log, name: &'static str, fails: u32) -> Part {
    Part { name, log: log.clone(), fails, closed: false }
}

fn plane(log: &Log) -> DataPlaneParts<Backend, Part, Part, Part> {
    DataPlaneParts {
        backend: Some(Backend { log: log.clone(), fail_close: false }),
        routing: Some(part(log, "routing", 0)),
        delivery: Some(part(log, "delivery", 0)),
        attachments: vec![part(log, "a1", 0), part(log, "a2", 0)],
        retired_attachments: vec![part(log, "r1", 0)],
        retired_deliveries: vec![part(log, "rd1", 0)],
        closing: false,
    }
}

fn ns(log: &Log) -> impl FnOnce(&mut dyn FnMut() -> Result<(), TcError>) -> Result<(), TcError> + '_ {
    move |f| {
        log.borrow_mut().push("enter ns".into());
        f()
    }
}

/// C1 — :1108-1143, 1088-1096
#[test]
fn c1_order() {
    let log: Log = Default::default();
    let mut p = plane(&log);
    p.close(ns(&log)).unwrap();
    assert_eq!(
        *log.borrow(),
        [
            "disable",
            "close a2",
            "close a1",
            "close r1",
            "close rd1",
            "enter ns",
            "close routing",
            "close delivery",
            "backend close"
        ]
    );
    assert!(p.closing && p.is_closed());
}

/// C2 — :1119-1122
#[test]
fn c2_live_attachment_keeps_the_rest() {
    let log: Log = Default::default();
    let mut p = plane(&log);
    p.retired_attachments[0].fails = 1;
    assert_eq!(p.close(ns(&log)).unwrap_err().message, "r1 busy");
    assert!(p.routing.is_some() && p.delivery.is_some() && p.backend.is_some());
    assert!(p.attachments.is_empty());
    assert_eq!(p.retired_attachments.len(), 1);
    assert!(!log.borrow().iter().any(|l| l == "close routing"));
    p.close(ns(&log)).unwrap();
    assert!(p.is_closed());
}

/// C3 — :1123-1134
#[test]
fn c3_routing_or_delivery_left_keeps_backend() {
    let log: Log = Default::default();
    let mut p = plane(&log);
    p.routing.as_mut().unwrap().fails = 1;
    assert_eq!(p.close(ns(&log)).unwrap_err().message, "routing busy");
    assert!(p.routing.is_some() && p.delivery.is_none() && p.backend.is_some());
    let log2: Log = Default::default();
    let mut p = plane(&log2);
    p.retired_deliveries[0].fails = 1;
    assert!(p.close(ns(&log2)).is_err());
    assert!(p.routing.is_none() && p.delivery.is_none() && p.backend.is_some());
}

/// C4 — :1135-1142
#[test]
fn c4_backend_close_error_keeps_it_and_joins() {
    let log: Log = Default::default();
    let mut p = plane(&log);
    p.backend.as_mut().unwrap().fail_close = true;
    p.attachments[1].fails = 0;
    p.retired_deliveries.clear();
    assert_eq!(p.close(ns(&log)).unwrap_err().message, "backend busy");
    assert!(p.backend.is_some() && !p.is_closed());
    let log2: Log = Default::default();
    let mut p = plane(&log2);
    p.delivery.as_mut().unwrap().fails = 1;
    p.routing.as_mut().unwrap().fails = 1;
    assert_eq!(p.close(ns(&log2)).unwrap_err().message, "(routing busy | delivery busy)");
}

/// C5 — :1098-1106
#[test]
fn c5_is_closed() {
    let p: DataPlaneParts<Backend, Part, Part, Part> = DataPlaneParts::default();
    assert!(p.is_closed());
    let log: Log = Default::default();
    let mut p = DataPlaneParts::<Backend, Part, Part, Part>::default();
    p.retired_deliveries.push(part(&log, "rd", 0));
    assert!(!p.is_closed());
}

/// C6 — :1093-1094
#[test]
fn c6_retired_deliveries_kept_until_closed() {
    let log: Log = Default::default();
    let mut p = DataPlaneParts::<Backend, Part, Part, Part>::default();
    p.retired_deliveries = vec![part(&log, "x", 1), part(&log, "y", 0)];
    assert_eq!(p.close(ns(&log)).unwrap_err().message, "x busy");
    assert_eq!(p.retired_deliveries.len(), 1);
    assert_eq!(p.retired_deliveries[0].name, "x");
}

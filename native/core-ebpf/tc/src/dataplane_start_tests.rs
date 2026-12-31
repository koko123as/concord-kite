//! P1-P6 of [`super`] (sing-ebpf @57b271b `runtime/tc_dataplane.go` line numbers).

use std::cell::RefCell;
use std::rc::Rc;

use super::*;

type Log = Rc<RefCell<Vec<String>>>;

struct Part {
    name: &'static str,
    log: Log,
    stuck: bool,
    closed: bool,
}

impl Closable for Part {
    fn close(&mut self) -> Result<(), TcError> {
        self.log.borrow_mut().push(format!("close {}", self.name));
        if self.stuck {
            return Err(TcError::kernel(format!("{} busy", self.name)));
        }
        self.closed = true;
        Ok(())
    }
    fn is_closed(&self) -> bool {
        self.closed
    }
}

struct Backend(Log);

impl DataPlaneBackend for Backend {
    fn disable(&mut self) -> Result<(), TcError> {
        self.0.borrow_mut().push("disable".into());
        Ok(())
    }
    fn close(&mut self) -> Result<(), TcError> {
        self.0.borrow_mut().push("backend close".into());
        Ok(())
    }
}

struct Steps {
    log: Log,
    fail: Option<&'static str>,
    stuck_delivery: bool,
    /// a failed routing start hands back a routing (stuck or not)
    routing_left: Option<bool>,
}

impl Steps {
    fn step(&self, name: &'static str) -> Result<(), TcError> {
        self.log.borrow_mut().push(name.into());
        if self.fail == Some(name) {
            return Err(TcError::kernel(format!("{name} failed")));
        }
        Ok(())
    }
    fn part(&self, name: &'static str, stuck: bool) -> Part {
        Part { name, log: self.log.clone(), stuck, closed: false }
    }
}

impl StartSteps<Part, Part, Part> for Steps {
    fn reply_mtu(&mut self, _: &str, _: &[String]) -> Result<i32, TcError> {
        self.step("mtu").map(|()| 1500)
    }
    fn start_routing_in_namespace(&mut self) -> (Option<Part>, Result<(), TcError>) {
        let r = self.step("routing");
        match (&r, self.routing_left) {
            (Ok(()), _) => (Some(self.part("routing", false)), r),
            (Err(_), Some(stuck)) => (Some(self.part("routing", stuck)), r),
            (Err(_), None) => (None, r),
        }
    }
    fn routing_mark(&self, _: &Part) -> u32 {
        0x2023
    }
    fn set_routing_mark(&mut self, mark: u32) -> Result<(), TcError> {
        assert_eq!(mark, 0x2023);
        self.step("mark")
    }
    fn create_delivery(&mut self) -> (Option<Part>, Result<(), TcError>) {
        let r = self.step("delivery");
        (Some(self.part("delivery", self.stuck_delivery)), r)
    }
    fn attach_interfaces(&mut self, _: &str, _: &[String]) -> (Vec<Part>, Result<(), TcError>) {
        let r = self.step("attach");
        (vec![self.part("a1", false)], r)
    }
    fn update_host_addresses(&mut self, _: &[IpAddr]) -> Result<(), TcError> {
        self.step("hosts")
    }
    fn in_namespace(&mut self, f: &mut dyn FnMut() -> Result<(), TcError>) -> Result<(), TcError> {
        f()
    }
}

fn run(
    fail: Option<&'static str>,
    ns: bool,
    stuck: bool,
) -> (Log, Option<StartedPlane<Backend, Part, Part, Part>>, Result<(), TcError>) {
    let log: Log = Default::default();
    let mut steps = Steps { log: log.clone(), fail, stuck_delivery: stuck, routing_left: None };
    let host = ["192.0.2.1".parse().unwrap()];
    let (p, r) = start_tc_data_plane(&mut steps, Backend(log.clone()), ns, "wlan0", &["eth0".into()], &host);
    (log, p, r)
}

/// P1 — :233-235
#[test]
fn p1_no_namespace() {
    let (log, p, r) = run(None, false, false);
    assert!(p.is_none());
    assert_eq!(r.unwrap_err().message, "socket assignment requires a private listener namespace");
    assert_eq!(*log.borrow(), ["disable", "backend close"]);
}

/// P2 — :236-276
#[test]
fn p2_order() {
    let (log, p, r) = run(None, true, false);
    r.unwrap();
    assert_eq!(*log.borrow(), ["mtu", "routing", "mark", "delivery", "attach", "hosts"]);
    assert_eq!(p.unwrap().reply_mtu, 1500);
}

/// P3 — :251-253
#[test]
fn p3_error_wording() {
    assert_eq!(run(Some("mark"), true, false).2.unwrap_err().message, "set TC eBPF routing mark: mark failed");
    assert_eq!(run(Some("routing"), true, false).2.unwrap_err().message, "routing failed");
    assert_eq!(run(Some("hosts"), true, false).2.unwrap_err().message, "hosts failed");
}

/// P4 — :255-266: what a failed step created is closed by the cleanup.
#[test]
fn p4_failed_step_leftovers_closed() {
    let (log, p, _) = run(Some("attach"), true, false);
    assert!(p.is_none());
    let l = log.borrow();
    assert!(l.iter().any(|x| x == "close a1") && l.iter().any(|x| x == "close delivery"), "{l:?}");
    let (log, _, _) = run(Some("delivery"), true, false);
    assert!(log.borrow().iter().any(|x| x == "close delivery"));
}

/// P4 — :247-251 with tc_routing.go:64-70 (review §57): a routing the failed start could not close
/// is kept in the plane: the cleanup closes it, and a plane whose routing still does not close is
/// handed back.
#[test]
fn p4_failed_routing_leftover_is_closed() {
    for (stuck, handed_back) in [(false, false), (true, true)] {
        let log: Log = Default::default();
        let mut steps =
            Steps { log: log.clone(), fail: Some("routing"), stuck_delivery: false, routing_left: Some(stuck) };
        let (p, r) =
            start_tc_data_plane::<_, Part, Part, Part, _>(&mut steps, Backend(log.clone()), true, "wlan0", &[], &[]);
        assert!(log.borrow().iter().any(|x| x == "close routing"), "{:?}", log.borrow());
        assert_eq!(p.is_some(), handed_back);
        if stuck {
            assert_eq!(r.unwrap_err().message, "(routing failed | routing busy)");
            assert!(p.unwrap().parts.routing.is_some());
        } else {
            assert_eq!(r.unwrap_err().message, "routing failed");
        }
    }
}

/// P5 — :225-231
#[test]
fn p5_unclosed_plane_handed_back() {
    let (_, p, r) = run(Some("hosts"), true, true);
    assert_eq!(r.unwrap_err().message, "(hosts failed | delivery busy)");
    let p = p.expect("the delivery link is still open");
    assert!(p.parts.delivery.is_some() && p.parts.backend.is_some());
}

/// P6 — :267-276
#[test]
fn p6_recorded_after_success() {
    let (_, p, _) = run(None, true, false);
    let p = p.unwrap();
    assert_eq!(p.local_interface, "wlan0");
    assert_eq!(p.shared_interfaces, ["eth0"]);
    assert_eq!(p.host_addresses.len(), 1);
    let (_, p, _) = run(Some("hosts"), true, true);
    let p = p.unwrap();
    assert_eq!(p.local_interface, "wlan0");
    assert!(p.host_addresses.is_empty());
}

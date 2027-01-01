//! The TC data plane's Close (b.2 B2c, part 2): what is torn down in which order and what is
//! kept while something it depends on is still live.
//!
//! sing-ebpf @57b271b `runtime/tc_dataplane.go`: `closeRetired` (1088-1096), `IsClosed`
//! (1098-1106), `Close` (1108-1144); `tc_isolated_delivery.go::inNamespace` (49-54).
//!
//! Behaviour list (one test each, in `dataplane_close_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | C1 | order: backend Disable, attachments (reverse), retired attachments (reverse), retired deliveries; then routing (in the namespace), delivery, backend Close | :1108-1143, 1088-1096 |
//! | C2 | while an attachment (current or retired) still owns something, routing, delivery and backend stay | :1119-1122 |
//! | C3 | routing / delivery are dropped only once closed; while either (or a retired delivery) is left the backend stays | :1123-1134 |
//! | C4 | the backend is dropped only when its Close succeeded; every error is joined (`E.Errors`) | :1135-1142 |
//! | C5 | `IsClosed`: no backend, attachments, retired attachments, routing, delivery or retired deliveries | :1098-1106 |
//! | C6 | the retired deliveries that closed are dropped, the rest kept | :1093-1094 |

use crate::error::join;
use crate::TcError;

/// What the data plane closes; `is_closed` is the part's own `IsClosed`.
pub trait Closable {
    fn close(&mut self) -> Result<(), TcError>;
    fn is_closed(&self) -> bool;
}

/// The backend as Close uses it (`Disable`, `Close`).
pub trait DataPlaneBackend {
    fn disable(&mut self) -> Result<(), TcError>;
    fn close(&mut self) -> Result<(), TcError>;
}

/// `tcDataPlane`'s owned parts.
pub struct DataPlaneParts<B, R, D, A> {
    pub backend: Option<B>,
    pub routing: Option<R>,
    pub delivery: Option<D>,
    pub attachments: Vec<A>,
    pub retired_attachments: Vec<A>,
    pub retired_deliveries: Vec<D>,
    pub closing: bool,
}

impl<B, R, D, A> Default for DataPlaneParts<B, R, D, A> {
    fn default() -> Self {
        Self {
            backend: None,
            routing: None,
            delivery: None,
            attachments: Vec::new(),
            retired_attachments: Vec::new(),
            retired_deliveries: Vec::new(),
            closing: false,
        }
    }
}

fn close_reverse<A: Closable>(items: &mut Vec<A>, errs: &mut Vec<Option<TcError>>) {
    for a in items.iter_mut().rev() {
        errs.push(a.close().err());
    }
    items.retain(|a| !a.is_closed());
}

impl<B: DataPlaneBackend, R: Closable, D: Closable, A: Closable> DataPlaneParts<B, R, D, A> {
    /// C5
    pub fn is_closed(&self) -> bool {
        self.backend.is_none()
            && self.attachments.is_empty()
            && self.retired_attachments.is_empty()
            && self.routing.is_none()
            && self.delivery.is_none()
            && self.retired_deliveries.is_empty()
    }

    /// C6: `closeRetired`
    fn close_retired(&mut self, errs: &mut Vec<Option<TcError>>) {
        close_reverse(&mut self.retired_attachments, errs);
        for d in self.retired_deliveries.iter_mut() {
            errs.push(d.close().err());
        }
        self.retired_deliveries.retain(|d| !d.is_closed());
    }

    /// C6: `closeRetired` as `reconcile` / `repairInfrastructure` call it (tc_dataplane.go:1088-1096).
    pub fn close_retired_result(&mut self) -> Result<(), TcError> {
        let mut errs = Vec::new();
        self.close_retired(&mut errs);
        join(errs).map_or(Ok(()), Err)
    }

    /// C1-C4: `Close`; `in_namespace` runs the routing close inside the private namespace.
    pub fn close(
        &mut self,
        in_namespace: impl FnOnce(&mut dyn FnMut() -> Result<(), TcError>) -> Result<(), TcError>,
    ) -> Result<(), TcError> {
        self.closing = true;
        let mut errs: Vec<Option<TcError>> = Vec::new();
        if let Some(b) = self.backend.as_mut() {
            errs.push(b.disable().err());
        }
        close_reverse(&mut self.attachments, &mut errs);
        self.close_retired(&mut errs);
        if !self.attachments.is_empty() || !self.retired_attachments.is_empty() {
            return join(errs).map_or(Ok(()), Err);
        }
        let routing = &mut self.routing;
        errs.push(
            in_namespace(&mut || match routing.as_mut() {
                Some(r) => r.close(),
                None => Ok(()),
            })
            .err(),
        );
        if self.routing.as_ref().is_some_and(Closable::is_closed) {
            self.routing = None;
        }
        if let Some(d) = self.delivery.as_mut() {
            errs.push(d.close().err());
        }
        if self.delivery.as_ref().is_some_and(Closable::is_closed) {
            self.delivery = None;
        }
        if self.routing.is_some() || self.delivery.is_some() || !self.retired_deliveries.is_empty() {
            return join(errs).map_or(Ok(()), Err);
        }
        if let Some(b) = self.backend.as_mut() {
            match b.close() {
                Ok(()) => self.backend = None,
                Err(e) => errs.push(Some(e)),
            }
        }
        join(errs).map_or(Ok(()), Err)
    }
}

#[cfg(test)]
#[path = "dataplane_close_tests.rs"]
mod tests;

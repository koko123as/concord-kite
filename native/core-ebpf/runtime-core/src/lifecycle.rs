//! Close ordering, close-failure retention/retry, start rollback and network generation.
//!
//! Ported from sing-box protocol/ebpf/lifecycle_close.go::{Close,closeResources},
//! lifecycle_start.go::combineStartError and lifecycle_retry.go::{retainForRetry,
//! releaseRetained,retryRetainedInbounds,retainsResources}. Real resources implement
//! [`Resource`]; tests use fakes.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::cleanup::{cause, join_errors, SingError};

/// One owned kernel/runtime resource. `close` returning Err means it is still held.
pub trait Resource: Send {
    fn name(&self) -> &str;
    fn close(&mut self) -> Result<(), String>;
}

/// Resources split by the closeResources barrier: hooks (shared rewrite, TC data plane,
/// cgroup backend, listeners) first; dependencies (netns, local routes, self-bypass,
/// process tracker) only once every hook has detached, because removing routes or
/// self-bypass while a hook is attached redirects traffic into a dead path.
#[derive(Default)]
pub struct Resources {
    pub hooks: Vec<Box<dyn Resource>>,
    pub dependencies: Vec<Box<dyn Resource>>,
}

impl Resources {
    /// lifecycle_close.go::retainsResources.
    pub fn retains(&self) -> bool {
        !self.hooks.is_empty() || !self.dependencies.is_empty()
    }

    /// lifecycle_close.go::closeResources. Failed closes stay owned for the next attempt. Each
    /// failure is `name: err`, a cause, so a resource's own `(a | b)` stays one part of the
    /// returned `E.Errors`; the returned error is a [`SingError`] so the callers that join it
    /// again (the retry, the start rollback, the self-bypass close) expand it as sing does.
    pub fn close(&mut self) -> Result<(), SingError> {
        let mut errs = close_all(&mut self.hooks);
        if self.hooks.is_empty() {
            errs.extend(close_all(&mut self.dependencies));
        }
        join_errors(errs.into_iter().map(Some)).map_or(Ok(()), Err)
    }
}

fn close_all(list: &mut Vec<Box<dyn Resource>>) -> Vec<String> {
    let mut errs = Vec::new();
    list.retain_mut(|r| match r.close() {
        Ok(()) => false,
        Err(e) => {
            errs.push(format!("{}: {e}", r.name()));
            true
        }
    });
    errs
}

/// lifecycle_start.go::combineStartError (lifecycle_start.go:589-594):
/// `E.Errors(startErr, E.Cause(cleanupErr, "cleanup eBPF inbound"))`. A `(a | b)` start error is
/// expanded; the cleanup error is under a cause and stays whole.
pub fn combine_start_error(start_err: impl Into<SingError>, cleanup_err: Option<impl std::fmt::Display>) -> String {
    let start_err = start_err.into();
    match cleanup_err {
        None => start_err.into(),
        Some(c) => join_errors([Some(start_err), Some(SingError::new(cause(c, "cleanup eBPF inbound")))])
            .map(String::from)
            .unwrap_or_default(),
    }
}

/// Run ordered start steps; on the first failure close what was acquired (the
/// cleanupStartFailure path) and return the combined error.
pub fn start_with_rollback(
    resources: &mut Resources,
    steps: Vec<Box<dyn FnOnce(&mut Resources) -> Result<(), String>>>,
) -> Result<(), String> {
    for step in steps {
        if let Err(e) = step(resources) {
            return Err(combine_start_error(e, resources.close().err()));
        }
    }
    Ok(())
}

/// lifecycle_retry.go: instances whose Close left resources behind, retried before a new start.
#[derive(Default)]
pub struct RetryRegistry {
    retained: Vec<(u64, Resources)>,
}

impl RetryRegistry {
    /// Close; register for retry if anything is still held (retainForRetry/releaseRetained).
    pub fn close_instance(&mut self, id: u64, mut res: Resources) -> Result<(), SingError> {
        let r = res.close();
        if res.retains() {
            self.retained.push((id, res));
        }
        r
    }
    /// retryRetainedInbounds: retry every retained instance; the fully closed ones drop out. As
    /// ebpfcleanup.Retry, every instance's close error goes through one `E.Errors`, so their
    /// `(a | b)` errors are expanded, not nested, under the cause.
    pub fn retry(&mut self) -> Result<(), String> {
        let mut errs = Vec::new();
        self.retained.retain_mut(|(_, res)| {
            if let Err(e) = res.close() {
                errs.push(e);
            }
            res.retains()
        });
        join_errors(errs.into_iter().map(Some))
            .map_or(Ok(()), |e| Err(cause(e, "clean up resources retained by a previous eBPF inbound")))
    }
    pub fn len(&self) -> usize {
        self.retained.len()
    }
    pub fn is_empty(&self) -> bool {
        self.retained.is_empty()
    }
}

/// Network-change generation: each interface change bumps it; a reconcile result is applied
/// only if the generation it started under is still current.
#[derive(Default)]
pub struct Generation(AtomicU64);

impl Generation {
    pub fn bump(&self) -> u64 {
        self.0.fetch_add(1, Ordering::AcqRel) + 1
    }
    pub fn current(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
    pub fn is_current(&self, g: u64) -> bool {
        self.current() == g
    }
}

#[cfg(test)]
pub(crate) mod test_cells {
    /// `Cell` / `RefCell` that are `Send` (lifecycle::Resource requires it).
    #[derive(Default)]
    pub(crate) struct SCell<T: Copy>(std::sync::Mutex<T>);
    impl<T: Copy> SCell<T> {
        pub(crate) fn new(v: T) -> Self {
            SCell(std::sync::Mutex::new(v))
        }
        pub(crate) fn get(&self) -> T {
            *self.0.lock().unwrap()
        }
        pub(crate) fn set(&self, v: T) {
            *self.0.lock().unwrap() = v;
        }
    }
    #[derive(Default)]
    pub(crate) struct SRef<T>(std::sync::Mutex<T>);
    impl<T> SRef<T> {
        pub(crate) fn borrow(&self) -> std::sync::MutexGuard<'_, T> {
            self.0.lock().unwrap()
        }
        pub(crate) fn borrow_mut(&self) -> std::sync::MutexGuard<'_, T> {
            self.0.lock().unwrap()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_cells::SRef;
    use super::*;
    use std::sync::Arc;

    type Log = Arc<SRef<Vec<String>>>;
    struct Fake {
        name: &'static str,
        fail_times: usize,
        log: Log,
    }
    impl Resource for Fake {
        fn name(&self) -> &str {
            self.name
        }
        fn close(&mut self) -> Result<(), String> {
            self.log.borrow_mut().push(self.name.into());
            if self.fail_times > 0 {
                self.fail_times -= 1;
                return Err("busy".into());
            }
            Ok(())
        }
    }
    fn f(name: &'static str, fail_times: usize, log: &Log) -> Box<dyn Resource> {
        Box::new(Fake { name, fail_times, log: log.clone() })
    }

    #[test]
    fn hooks_close_before_dependencies() {
        let log = Log::default();
        let mut r = Resources {
            hooks: vec![f("tc", 0, &log), f("cgroup", 0, &log)],
            dependencies: vec![f("routes", 0, &log), f("selfbypass", 0, &log)],
        };
        assert!(r.close().is_ok());
        assert_eq!(*log.borrow(), ["tc", "cgroup", "routes", "selfbypass"]);
        assert!(!r.retains());
    }

    // Failed detaches retain owner and dependencies for the next Close.
    #[test]
    fn failed_hook_keeps_dependencies_then_retry_releases() {
        let log = Log::default();
        let r = Resources { hooks: vec![f("tc", 1, &log)], dependencies: vec![f("routes", 0, &log)] };
        let mut reg = RetryRegistry::default();
        let err = reg.close_instance(7, r).unwrap_err();
        assert!(err.contains("tc: busy"));
        assert_eq!(*log.borrow(), ["tc"], "routes must not be removed while a hook is attached");
        assert_eq!(reg.len(), 1);
        assert!(reg.retry().is_ok());
        assert!(reg.is_empty());
        assert_eq!(*log.borrow(), ["tc", "tc", "routes"]);
    }

    #[test]
    fn start_failure_rolls_back_and_combines_errors() {
        let log = Log::default();
        let l1 = log.clone();
        let l2 = log.clone();
        let mut r = Resources::default();
        let err = start_with_rollback(
            &mut r,
            vec![
                Box::new(move |r: &mut Resources| {
                    r.dependencies.push(f("selfbypass", 0, &l1));
                    Ok(())
                }),
                Box::new(move |r: &mut Resources| {
                    r.hooks.push(f("tc", 5, &l2));
                    Err("attach cgroup: EPERM".into())
                }),
            ],
        )
        .unwrap_err();
        assert_eq!(err, "(attach cgroup: EPERM | cleanup eBPF inbound: tc: busy)");
        assert!(r.retains());
        assert_eq!(combine_start_error("a", None::<String>), "a");
    }

    // E6 lifecycle_retry.go::retryRetainedInbounds over ebpfcleanup.Retry (one E.Errors over
    // every retained close, multi.go:24-38): two instances' `(a | b)` errors are expanded and
    // de-duplicated, not nested, under the cause.
    #[test]
    fn retry_expands_and_dedups_instances_errors() {
        let log = Log::default();
        let mut reg = RetryRegistry::default();
        let first = Resources { hooks: vec![f("tc", 9, &log), f("cgroup", 9, &log)], dependencies: vec![] };
        let second = Resources { hooks: vec![f("tc", 9, &log), f("udp", 9, &log)], dependencies: vec![] };
        assert_eq!(reg.close_instance(1, first).unwrap_err(), "(tc: busy | cgroup: busy)");
        assert!(reg.close_instance(2, second).unwrap_err().is_multi());
        assert_eq!(
            reg.retry().unwrap_err(),
            "clean up resources retained by a previous eBPF inbound: (tc: busy | cgroup: busy | udp: busy)"
        );
        assert_eq!(reg.len(), 2);
    }

    // E7 lifecycle_start.go:589-594 (combineStartError): a `(x | y)` start error is expanded; the
    // cleanup error is under E.Cause and stays one part.
    #[test]
    fn combine_start_error_expands_start_error_only() {
        let start = crate::cleanup::join_errors([Some("x"), Some("y")]).unwrap();
        let cleanup = crate::cleanup::join_errors([Some("p"), Some("q")]).unwrap();
        assert_eq!(combine_start_error(start, Some(cleanup)), "(x | y | cleanup eBPF inbound: (p | q))");
    }

    // closeResources names each failure (`name: err`, a cause): a resource's own `(a | b)` text
    // stays one part.
    #[test]
    fn named_resource_error_stays_whole() {
        struct Joined;
        impl Resource for Joined {
            fn name(&self) -> &str {
                "workers"
            }
            fn close(&mut self) -> Result<(), String> {
                Err("(a | b)".into())
            }
        }
        let mut r = Resources { hooks: vec![Box::new(Joined)], dependencies: vec![] };
        let err = r.close().unwrap_err();
        assert_eq!(err, "workers: (a | b)");
        assert!(!err.is_multi());
    }

    #[test]
    fn generation_invalidates_stale_reconcile() {
        let g = Generation::default();
        let started = g.bump();
        assert!(g.is_current(started));
        g.bump();
        assert!(!g.is_current(started));
    }
}

//! Error helpers mirroring sing `common/exceptions` (`E.New`, `E.Cause`, `E.Errors`).
//!
//! `E.Cause(err, msg)` renders `msg: err` and keeps the cause reachable (`errors.Is`);
//! [`cause`] keeps the original `io::Error` as the source so [`errno`] still finds its errno.
//! `E.Errors` drops nils, flattens nested multi-errors, de-duplicates by message and renders
//! `(a | b)`; one error is returned as is.

use std::fmt;
use std::io;

/// sing `E.New`.
pub fn new(msg: impl Into<String>) -> io::Error {
    io::Error::other(msg.into())
}

#[derive(Debug)]
struct Caused {
    msg: String,
    source: io::Error,
}

impl fmt::Display for Caused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.msg, self.source)
    }
}

impl std::error::Error for Caused {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// sing `E.Cause(err, msg)`.
pub fn cause(err: io::Error, msg: impl Into<String>) -> io::Error {
    io::Error::new(err.kind(), Caused { msg: msg.into(), source: err })
}

/// sing `multiError`.
#[derive(Debug)]
pub struct MultiError(pub Vec<io::Error>);

impl fmt::Display for MultiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("(")?;
        for (i, e) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(" | ")?;
            }
            write!(f, "{e}")?;
        }
        f.write_str(")")
    }
}

impl std::error::Error for MultiError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.first().map(|e| e as _)
    }
}

fn expand(err: io::Error, out: &mut Vec<io::Error>) {
    if err.get_ref().is_some_and(|r| r.is::<MultiError>()) {
        let inner = err.into_inner().expect("checked custom error");
        let multi = inner.downcast::<MultiError>().expect("checked type");
        for e in multi.0 {
            expand(e, out);
        }
    } else {
        out.push(err);
    }
}

/// sing `E.Errors`.
pub fn join(errs: impl IntoIterator<Item = Option<io::Error>>) -> Option<io::Error> {
    let mut flat = Vec::new();
    for e in errs.into_iter().flatten() {
        expand(e, &mut flat);
    }
    let mut seen = std::collections::HashSet::new();
    flat.retain(|e| seen.insert(e.to_string()));
    match flat.len() {
        0 => None,
        1 => flat.pop(),
        _ => {
            let kind = flat[0].kind();
            Some(io::Error::new(kind, MultiError(flat)))
        }
    }
}

/// `errors.Is(err, unix.Errno(n))`: the first raw OS error along the source chain (including
/// every member of a multi-error).
pub fn errno(err: &io::Error) -> Option<i32> {
    if let Some(n) = err.raw_os_error() {
        return Some(n);
    }
    let inner = err.get_ref()?;
    if let Some(m) = inner.downcast_ref::<MultiError>() {
        return m.0.iter().find_map(errno);
    }
    if let Some(c) = inner.downcast_ref::<Caused>() {
        return errno(&c.source);
    }
    // A cilium-worded bpf(2) failure (sys::map_create_error_text) and its EPERM explanation keep
    // the errno: `errors.Is(err, unix.EPERM)` sees through both upstream (bpf_permission.go:121-123).
    if let Some(m) = inner.downcast_ref::<crate::cgroup_attach::ErrnoMessage>() {
        return Some(m.code);
    }
    if let Some(p) = inner.downcast_ref::<crate::bpf_permission::BpfPermissionError>() {
        return errno(&p.err);
    }
    None
}

/// Shorthand for `errno(err) == Some(n)`.
pub fn is_errno(err: &io::Error, n: i32) -> bool {
    errno(err) == Some(n)
}

pub const ENOENT: i32 = 2;
pub const E2BIG: i32 = 7;
pub const EBUSY: i32 = 16;
pub const ECONNREFUSED: i32 = 111;

//! Blocking waits for the updater: a timerfd on CLOCK_BOOTTIME (keeps counting while the phone
//! sleeps, so a due time is not pushed back by suspend) plus an eventfd to wake it early when a
//! setting or a profile changed. No polling: the thread sleeps in poll(2) until one of them fires.
use std::io;
use std::time::Duration;

pub struct Waiter {
    tfd: i32,
    efd: i32,
}

#[derive(Debug, PartialEq)]
pub enum Woke {
    Timer,
    Event,
}

impl Waiter {
    pub fn new() -> io::Result<Waiter> {
        let tfd = unsafe { libc::timerfd_create(libc::CLOCK_BOOTTIME, libc::TFD_CLOEXEC) };
        // CLOCK_BOOTTIME timers need Linux 3.15; fall back to the monotonic clock
        let tfd = if tfd < 0 { unsafe { libc::timerfd_create(libc::CLOCK_MONOTONIC, libc::TFD_CLOEXEC) } } else { tfd };
        if tfd < 0 {
            return Err(io::Error::last_os_error());
        }
        let efd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
        if efd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Waiter { tfd, efd })
    }

    /// wake a thread blocked in `wait`
    pub fn notify(&self) {
        let one: u64 = 1;
        unsafe { libc::write(self.efd, &one as *const u64 as *const libc::c_void, 8) };
    }

    /// Block until `after` has passed (None: only an event) or `notify` was called.
    pub fn wait(&self, after: Option<Duration>) -> Woke {
        let mut its: libc::itimerspec = unsafe { std::mem::zeroed() };
        if let Some(d) = after {
            let d = d.max(Duration::from_millis(1));
            its.it_value.tv_sec = d.as_secs() as libc::time_t;
            its.it_value.tv_nsec = d.subsec_nanos() as libc::c_long;
        }
        unsafe { libc::timerfd_settime(self.tfd, 0, &its, std::ptr::null_mut()) };
        let mut fds = [
            libc::pollfd { fd: self.tfd, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: self.efd, events: libc::POLLIN, revents: 0 },
        ];
        loop {
            let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
            if n < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                std::thread::sleep(Duration::from_secs(1));
                return Woke::Timer;
            }
            break;
        }
        let mut buf = 0u64;
        if fds[1].revents & libc::POLLIN != 0 {
            unsafe { libc::read(self.efd, &mut buf as *mut u64 as *mut libc::c_void, 8) };
            return Woke::Event;
        }
        unsafe { libc::read(self.tfd, &mut buf as *mut u64 as *mut libc::c_void, 8) };
        Woke::Timer
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn timer_and_event() {
        let w = Waiter::new().unwrap();
        let t = Instant::now();
        assert_eq!(w.wait(Some(Duration::from_millis(50))), Woke::Timer);
        assert!(t.elapsed() >= Duration::from_millis(45));
        w.notify();
        assert_eq!(w.wait(None), Woke::Event);
        // a notify before the wait is not lost
        w.notify();
        assert_eq!(w.wait(Some(Duration::from_secs(5))), Woke::Event);
    }
}

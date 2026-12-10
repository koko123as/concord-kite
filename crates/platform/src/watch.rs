use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, SystemTime};

use tokio::time::sleep;

const POLL: Duration = Duration::from_secs(2);
const SETTLE: Duration = Duration::from_millis(100);

/// Read once, before the first provider watch, when the switch was not set in code: an
/// embedding app that refreshes its providers itself sets it to `0` before the core starts.
pub const PROVIDER_FILE_WATCH_ENV: &str = "CONCORD_PROVIDER_FILE_WATCH";

const SWITCH_UNSET: u8 = 0;
const SWITCH_ON: u8 = 1;
const SWITCH_OFF: u8 = 2;
static PROVIDER_FILE_WATCH: AtomicU8 = AtomicU8::new(SWITCH_UNSET);

/// Whether file providers poll their file. Off, a provider changes only on `provider.update`
/// or a new config; other file watches (inbound certificates) are not affected.
pub fn set_provider_file_watch(enabled: bool) {
    let value = if enabled { SWITCH_ON } else { SWITCH_OFF };
    PROVIDER_FILE_WATCH.store(value, Ordering::Release);
}

fn switch_from_env(value: Option<&str>) -> bool {
    !matches!(
        value.map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        Some("0" | "false" | "off" | "no")
    )
}

fn provider_file_watch() -> bool {
    match PROVIDER_FILE_WATCH.load(Ordering::Acquire) {
        SWITCH_ON => true,
        SWITCH_OFF => false,
        _ => {
            let enabled = switch_from_env(std::env::var(PROVIDER_FILE_WATCH_ENV).ok().as_deref());
            let value = if enabled { SWITCH_ON } else { SWITCH_OFF };
            let _ = PROVIDER_FILE_WATCH.compare_exchange(
                SWITCH_UNSET,
                value,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            PROVIDER_FILE_WATCH.load(Ordering::Acquire) == SWITCH_ON
        }
    }
}

type Stamp = Option<(SystemTime, u64)>;

fn stamp(path: &std::path::Path) -> Stamp {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.modified().ok()?, meta.len()))
}

/// Notices a file being written or replaced by looking at its modification time and
/// size, which needs no per-platform watcher and no standing thread.
pub struct FileWatch {
    path: PathBuf,
    seen: Stamp,
    poll: Duration,
    settle: Duration,
    enabled: bool,
}

impl FileWatch {
    pub fn new(path: PathBuf) -> Self {
        Self::with_timing(path, POLL, SETTLE)
    }

    /// A rule or proxy provider's file, watched only while `set_provider_file_watch` (or
    /// its environment variable) leaves polling on.
    pub fn provider(path: PathBuf) -> Self {
        let mut watch = Self::new(path);
        watch.enabled = provider_file_watch();
        watch
    }

    pub fn with_timing(path: PathBuf, poll: Duration, settle: Duration) -> Self {
        let seen = stamp(&path);
        FileWatch {
            path,
            seen,
            poll,
            settle,
            enabled: true,
        }
    }

    /// Completes once the file differs from how it was last seen and has stopped changing
    /// for the settling time. A file that disappears is not a change; its return is.
    /// Safe to drop and call again.
    pub async fn changed(&mut self) {
        if !self.enabled {
            return std::future::pending().await;
        }
        loop {
            sleep(self.poll).await;
            let now = stamp(&self.path);
            if now == self.seen || now.is_none() {
                continue;
            }
            let mut last = now;
            loop {
                sleep(self.settle).await;
                let again = stamp(&self.path);
                if again == last {
                    break;
                }
                last = again;
            }
            self.seen = last;
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn watch(path: PathBuf) -> FileWatch {
        FileWatch::with_timing(path, Duration::from_millis(10), Duration::from_millis(20))
    }

    #[tokio::test]
    async fn a_rewrite_is_noticed_and_an_untouched_file_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.yaml");
        std::fs::write(&path, "a").unwrap();
        let mut watch = watch(path.clone());

        assert!(
            tokio::time::timeout(Duration::from_millis(150), watch.changed())
                .await
                .is_err()
        );
        std::fs::write(&path, "bb").unwrap();
        tokio::time::timeout(Duration::from_secs(5), watch.changed())
            .await
            .expect("the rewrite was not noticed");
        assert!(
            tokio::time::timeout(Duration::from_millis(150), watch.changed())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_switched_off_watch_never_reports_a_rewrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.yaml");
        std::fs::write(&path, "a").unwrap();
        let mut watch = watch(path.clone());
        watch.enabled = false;
        std::fs::write(&path, "bb").unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), watch.changed())
                .await
                .is_err()
        );
    }

    #[test]
    fn the_environment_turns_polling_off_only_when_it_says_so() {
        assert!(switch_from_env(None));
        assert!(switch_from_env(Some("1")));
        assert!(switch_from_env(Some("")));
        for off in ["0", "false", "OFF", " no "] {
            assert!(!switch_from_env(Some(off)), "{off}");
        }
    }

    #[tokio::test]
    async fn a_file_that_goes_away_and_comes_back_counts_when_it_returns() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.yaml");
        std::fs::write(&path, "a").unwrap();
        let mut watch = watch(path.clone());
        std::fs::remove_file(&path).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(150), watch.changed())
                .await
                .is_err()
        );
        std::fs::write(&path, "other").unwrap();
        tokio::time::timeout(Duration::from_secs(5), watch.changed())
            .await
            .expect("the file's return was not noticed");
    }
}

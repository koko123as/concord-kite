//! Domain rule sets read from text or YAML, kept compiled under the home directory so that the
//! next load of the same source skips the parse.

use std::collections::HashSet;

use concord_common::budget::DEFAULT_RESOURCE_LIMIT;
use concord_config::provider::{RuleBehavior, RuleFormat, RuleProviderDef};
use concord_platform::{HomeDir, HomeEntry};
use concord_rules::{Format, ParsedRuleSet, RuleSet};

pub(super) const DIR: &str = "rule-set-cache";
const SUFFIX: &str = ".mrs";
/// `HomeDir::replace_atomic` stages `name` as `.name.<unique>.tmp`, which a crash leaves behind.
const STAGED_SUFFIX: &str = ".tmp";
/// Raised when the stored form, or how a source is read, changes between two builds of one
/// version.
const REVISION: u32 = 1;

/// The file `source` compiles to under this declaration; `None` when nothing is kept for it.
pub(super) fn file_name(def: &RuleProviderDef, source: &[u8; 32]) -> Option<String> {
    let behavior = match def.behavior {
        None => "auto",
        Some(RuleBehavior::Domain) => "domain",
        Some(RuleBehavior::IpCidr | RuleBehavior::Classical) => return None,
    };
    let format = match def.format {
        Some(RuleFormat::Mrs) => return None,
        format => format.map_or("auto", |format| Format::from(format).name()),
    };
    let source: String = source.iter().map(|byte| format!("{byte:02x}")).collect();
    let version = env!("CARGO_PKG_VERSION");
    Some(format!(
        "{source}-{behavior}-{format}-{version}-{REVISION}{SUFFIX}"
    ))
}

/// A file that does not read back is removed, so that `store` writes it again.
pub(super) fn load(
    home: &HomeDir,
    name: &str,
    format: Option<RuleFormat>,
    source: &[u8],
    mrs_inflate_limit: u64,
) -> Option<ParsedRuleSet> {
    let path = home.join(DIR).join(name);
    let compiled = home.read_bounded(&path, DEFAULT_RESOURCE_LIMIT).ok()?;
    let parsed = RuleSet::from_compiled(
        &compiled,
        format.map(Format::from),
        source,
        mrs_inflate_limit,
    );
    if parsed.is_none() {
        let _ = home.remove_file(path);
    }
    parsed
}

/// A failure only costs the next load a parse.
pub(super) fn store(home: &HomeDir, name: &str, set: &RuleSet, mrs_inflate_limit: u64) {
    let dir = home.join(DIR);
    if set.format() == Some(Format::Mrs) || home.open_read(dir.join(name)).is_ok() {
        return;
    }
    let Some(compiled) = set.to_compiled(mrs_inflate_limit) else {
        return;
    };
    let written = home
        .create_dir_all(&dir)
        .and_then(|()| Ok(home.replace_atomic(dir.join(name), &compiled)?));
    if let Err(err) = written {
        tracing::warn!("[Provider] cannot cache a compiled rule set: {err}");
    }
}

pub(super) fn prune(home: &HomeDir, keep: &HashSet<String>) {
    let dir = home.join(DIR);
    let Ok(HomeEntry::Dir(listing)) = home.open_read_entry(&dir) else {
        return;
    };
    let entries = match listing.read_entries() {
        Ok(entries) => entries,
        Err(err) => {
            tracing::warn!("[Provider] cannot list cached rule sets: {err}");
            return;
        }
    };
    for (name, is_dir) in entries {
        let staged = name.ends_with(STAGED_SUFFIX);
        if is_dir || !(staged || name.ends_with(SUFFIX)) {
            continue;
        }
        // A set in use may be being written right now.
        let used = if staged {
            keep.iter()
                .any(|kept| name.starts_with(&format!(".{kept}.")))
        } else {
            keep.contains(&name)
        };
        if !used {
            remove(home, &name);
        }
    }
}

/// A set that was never written, such as one holding IP ranges, has no file to remove.
pub(super) fn remove(home: &HomeDir, name: &str) {
    let path = home.join(DIR).join(name);
    if home.open_read(&path).is_ok()
        && let Err(err) = home.remove_file(path)
    {
        tracing::warn!("[Provider] cannot remove a cached rule set: {err}");
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;
    use concord_common::{EventSink, NullSink};
    use concord_config::provider::{HttpSource, RuleSource};
    use concord_group::{FetchError, FetchErrorKind, FetchHead, FetchRequest, Fetcher};
    use concord_rules::RuleSetStore;
    use concord_rules::geo::GeoStore;
    use tokio_util::sync::CancellationToken;
    use tokio_util::task::TaskTracker;

    use super::*;
    use crate::resources::GeoUpdater;
    use crate::resources::RuleProviders;
    use crate::route::RouteCounters;

    struct NoFetch;

    #[async_trait]
    impl Fetcher for NoFetch {
        async fn get_into(
            &self,
            _: FetchRequest,
            _: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
        ) -> Result<FetchHead, FetchError> {
            Err(FetchError::new(FetchErrorKind::Connection, "unused"))
        }
    }

    fn def(behavior: Option<RuleBehavior>, format: Option<RuleFormat>) -> RuleProviderDef {
        RuleProviderDef {
            name: "p".into(),
            behavior,
            format,
            interval: 0,
            source: RuleSource::File {
                path: "p.list".into(),
            },
            fallback: Vec::new(),
            path_in_bundle: String::new(),
            raw: Default::default(),
        }
    }

    fn providers(home: &Path) -> (Arc<RuleProviders>, Arc<GeoStore>) {
        providers_of(home, &[def(None, None)])
    }

    fn providers_of(home: &Path, defs: &[RuleProviderDef]) -> (Arc<RuleProviders>, Arc<GeoStore>) {
        let sink: Arc<dyn EventSink> = Arc::new(NullSink);
        let route = Arc::new(RouteCounters::new(sink.clone()));
        let geo_store = Arc::new(GeoStore::new(home));
        let geo = GeoUpdater::new(
            geo_store.clone(),
            sink.clone(),
            route.clone(),
            TaskTracker::new(),
        );
        let providers = RuleProviders::new(
            defs,
            &Arc::new(RuleSetStore::default()),
            &geo,
            Arc::new(HomeDir::new(home)),
            Arc::new(NoFetch),
            sink,
            route,
        )
        .unwrap();
        (Arc::new(providers), geo_store)
    }

    async fn loaded(home: &Path) -> (Arc<RuleProviders>, Arc<GeoStore>) {
        let (providers, geo) = providers(home);
        providers
            .initial(providers.get("p").unwrap())
            .await
            .unwrap();
        (providers, geo)
    }

    fn matches(providers: &RuleProviders, geo: &GeoStore, host: &str) -> bool {
        providers.get("p").unwrap().handle.match_domain(host, geo)
    }

    fn compiled(home: &Path) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(home.join(DIR)) else {
            return Vec::new();
        };
        let mut names: Vec<String> = entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.ends_with(SUFFIX))
            .collect();
        names.sort();
        names
    }

    async fn until(what: &str, check: impl Fn() -> bool) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !check() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect(what);
    }

    #[tokio::test]
    async fn a_domain_list_is_parsed_once_and_then_read_compiled() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::write(home.join("p.list"), "a.test\n").unwrap();
        let (first, geo) = loaded(home).await;
        assert!(matches(&first, &geo, "a.test"));
        until("a compiled file", || compiled(home).len() == 1).await;
        let name = compiled(home).remove(0);
        let file = home.join(DIR).join(&name);

        // Another set in its place shows only to a load that reads the compiled file.
        let other = concord_rules::compile_rule_set(b"b.test\n", false)
            .unwrap()
            .mrs
            .unwrap();
        std::fs::write(&file, other).unwrap();
        let (second, geo) = loaded(home).await;
        assert!(matches(&second, &geo, "b.test") && !matches(&second, &geo, "a.test"));

        std::fs::write(&file, b"torn").unwrap();
        let (third, geo) = loaded(home).await;
        assert!(matches(&third, &geo, "a.test"));
        until("the torn file rebuilt", || {
            std::fs::read(&file).is_ok_and(|bytes| bytes != b"torn")
        })
        .await;

        std::fs::write(home.join("p.list"), "10.0.0.0/8\n").unwrap();
        let provider = third.get("p").unwrap();
        third.pull(provider).await.unwrap();
        assert!(
            provider
                .handle
                .match_ip(std::net::Ipv4Addr::new(10, 1, 1, 1).into(), &geo)
        );

        std::fs::write(home.join("p.list"), "a.test\n").unwrap();
        std::fs::write(home.join(DIR).join("unused.mrs"), b"x").unwrap();
        let (fourth, _) = providers(home);
        let stop = CancellationToken::new();
        let answered = CancellationToken::new();
        answered.cancel();
        let tasks = TaskTracker::new();
        fourth.start(stop.clone(), answered, &tasks);
        until("the unused file removed", || {
            compiled(home) == [name.clone()]
        })
        .await;
        stop.cancel();
        tasks.close();
        tasks.wait().await;
    }

    #[tokio::test]
    async fn an_update_removes_the_compiled_file_it_replaces() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::write(home.join("p.list"), "a.test\n").unwrap();
        let (providers, _) = loaded(home).await;
        until("a compiled file", || compiled(home).len() == 1).await;
        for next in ["b.test\n", "c.test\n"] {
            let before = compiled(home);
            std::fs::write(home.join("p.list"), next).unwrap();
            providers.pull(providers.get("p").unwrap()).await.unwrap();
            until("only the new compiled file", || {
                let now = compiled(home);
                now.len() == 1 && now != before
            })
            .await;
        }
        std::fs::write(home.join("p.list"), "10.0.0.0/8\n").unwrap();
        providers.pull(providers.get("p").unwrap()).await.unwrap();
        until("no compiled file for IP ranges", || {
            compiled(home).is_empty()
        })
        .await;
    }

    #[tokio::test]
    async fn a_download_that_keeps_failing_does_not_hold_back_the_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::write(home.join("p.list"), "a.test\n").unwrap();
        std::fs::create_dir(home.join(DIR)).unwrap();
        for left in ["unused.mrs", ".unused.mrs.1.2.tmp"] {
            std::fs::write(home.join(DIR).join(left), b"x").unwrap();
        }
        let mut broken = def(None, None);
        broken.name = "q".into();
        broken.interval = 3600;
        broken.source = RuleSource::Http(HttpSource {
            url: "http://q.invalid/list".into(),
            path: "q.list".into(),
            proxy: String::new(),
            header: Default::default(),
            size_limit: 0,
        });
        let (providers, _) = providers_of(home, &[def(None, None), broken]);
        let stop = CancellationToken::new();
        let answered = CancellationToken::new();
        answered.cancel();
        let tasks = TaskTracker::new();
        providers.start(stop.clone(), answered, &tasks);
        until("the leftovers removed", || {
            std::fs::read_dir(home.join(DIR)).is_ok_and(|entries| {
                let names: Vec<_> = entries.map(|entry| entry.unwrap().file_name()).collect();
                names.len() == 1 && names[0].to_string_lossy().len() > 64
            })
        })
        .await;
        stop.cancel();
        tasks.close();
        tasks.wait().await;
    }

    #[tokio::test]
    async fn a_cache_that_cannot_be_written_does_not_fail_the_load() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("p.list"), "a.test\n").unwrap();
        std::fs::write(dir.path().join(DIR), b"in the way").unwrap();
        let (providers, geo) = loaded(dir.path()).await;
        assert!(matches(&providers, &geo, "a.test"));
    }

    #[test]
    fn cleanup_spares_a_file_still_being_staged() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join(DIR);
        std::fs::create_dir(&cache).unwrap();
        for name in ["a.mrs", ".a.mrs.1.2.tmp", "b.mrs", ".b.mrs.1.2.tmp", "note"] {
            std::fs::write(cache.join(name), b"x").unwrap();
        }
        prune(
            &HomeDir::new(dir.path()),
            &HashSet::from(["a.mrs".to_string()]),
        );
        let mut left: Vec<_> = std::fs::read_dir(&cache)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, [".a.mrs.1.2.tmp", "a.mrs", "note"]);
    }

    #[test]
    fn only_what_may_hold_domains_gets_a_compiled_file() {
        use RuleBehavior::{Classical, Domain, IpCidr};
        let source = [7; 32];
        for (behavior, format) in [
            (Some(IpCidr), None),
            (Some(Classical), None),
            (None, Some(RuleFormat::Mrs)),
        ] {
            assert_eq!(file_name(&def(behavior, format), &source), None);
        }
        let names: HashSet<String> = [
            (None, None),
            (Some(Domain), None),
            (Some(Domain), Some(RuleFormat::Text)),
            (Some(Domain), Some(RuleFormat::DomainSet)),
        ]
        .into_iter()
        .map(|(behavior, format)| file_name(&def(behavior, format), &source).unwrap())
        .collect();
        assert_eq!(names.len(), 4);
    }
}

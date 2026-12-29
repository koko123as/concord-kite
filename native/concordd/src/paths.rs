//! paths::Layout: every device path the module uses, derived in one place. Production code
//! asks the layout instead of joining paths itself; tests point it elsewhere through the env
//! (CONCORD_DIR and the other CONCORD_* variables below).
//!
//! The device layout is unchanged since r8 (one directory, /data/adb/concord, with the module's
//! scripts and binaries next to the user's data); see ARCHITECTURE.md.
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Android's system CA stores, the updatable one (conscrypt APEX, Android 14+) first: the two
/// directories upstream's own Android build reads (concord crates/platform/src/certs.rs; a CA the
/// user installed is not trusted, as there). The module's core is a musl build, which upstream
/// treats as desktop Linux: rustls-native-certs looks in /etc/ssl and friends, none of which a
/// phone has, unless SSL_CERT_DIR names the store (`Layout::core_cmd` does).
pub const ANDROID_CA_DIRS: [&str; 2] = ["/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts"];

/// SSL_CERT_DIR for the core: the directories of `dirs` that exist, `:`-joined (rustls-native-certs
/// reads every PEM file in each, Android's hash-named files included); None when none exists.
pub fn ca_dir_env<P: AsRef<Path>>(dirs: &[P]) -> Option<OsString> {
    let have: Vec<&Path> = dirs.iter().map(AsRef::as_ref).filter(|d| d.is_dir()).collect();
    if have.is_empty() {
        return None;
    }
    std::env::join_paths(have).ok()
}

#[derive(Clone, Debug)]
pub struct Layout {
    /// /data/adb/concord: binaries, scripts, settings and user data
    pub dir: PathBuf,
    /// run/: runtime state, logs, generated profile, caches (rebuildable)
    pub run: PathBuf,
    /// profiles/: one directory per subscription / profile
    pub prof: PathBuf,
    /// override/: custom rules and the override options
    pub ovr: PathBuf,
    /// the panel / controller token
    pub token: PathBuf,
    /// run/service.log
    pub svc: PathBuf,
    pub pkg_list: PathBuf,
    /// /data/user: one directory per Android user (per-app uids of every user)
    pub user_dir: PathBuf,
    /// /data/user_de: the device-encrypted twin of /data/user (readable before the user unlocks,
    /// e.g. a paused work profile; its package directories have their real names)
    pub user_de_dir: PathBuf,
    /// /data/adb/modules: other modules (transparent proxies that conflict with ours)
    pub modules_dir: PathBuf,
    /// kited's bpffs pins
    pub kited_pin: PathBuf,
    pub module_prop: PathBuf,
    pub diag_file: PathBuf,
}

impl Layout {
    pub fn from_env() -> Self {
        let env = |k: &str, d: &str| std::env::var_os(k).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(d));
        Layout::at(env("CONCORD_DIR", "/data/adb/concord"), env)
    }

    pub(crate) fn at(dir: PathBuf, env: impl Fn(&str, &str) -> PathBuf) -> Self {
        let run = dir.join("run");
        Layout {
            prof: dir.join("profiles"),
            ovr: dir.join("override"),
            token: dir.join("token"),
            svc: run.join("service.log"),
            pkg_list: env("CONCORD_PKG_LIST", "/data/system/packages.list"),
            user_dir: env("CONCORD_USER_DIR", "/data/user"),
            user_de_dir: env("CONCORD_USER_DE_DIR", "/data/user_de"),
            modules_dir: env("CONCORD_MODULES_DIR", "/data/adb/modules"),
            kited_pin: env("CONCORD_KITED_PIN_DIR", "/sys/fs/bpf/concord_kited"),
            module_prop: env("CONCORD_MODULE_PROP", "/data/adb/modules/concord_tproxy/module.prop"),
            diag_file: env("CONCORD_DIAG_FILE", "/sdcard/concord-diag.txt"),
            run,
            dir,
        }
    }

    /// the module's own directory under the module manager (/data/adb/modules/concord_tproxy:
    /// module.prop, the entry scripts, the `disable` flag)
    pub fn module_dir(&self) -> PathBuf {
        self.module_prop.parent().map(Path::to_path_buf).unwrap_or_default()
    }

    /// scripts/<name> (the module's data files: settings.def, override.mjs, the default profile)
    pub fn script(&self, name: &str) -> PathBuf {
        self.dir.join("scripts").join(name)
    }
    /// bin/<name> (concordd, kited, concord, curl, qjs, gidrun)
    pub fn bin(&self, name: &str) -> PathBuf {
        self.dir.join("bin").join(name)
    }
    /// bin/concord, run directly: the core is a static ELF since it is built from source
    /// (corebin); with `wrap` (bin/gidrun: the core's group) it runs as `wrap bin/concord`.
    /// SSL_CERT_DIR names Android's CA store (ANDROID_CA_DIRS), which the core reads next to the CA
    /// bundle it embeds (r9-fix1 had neither and failed every TLS handshake with UnknownIssuer).
    pub fn core_cmd(&self, wrap: &str) -> Command {
        self.core_cmd_with(wrap, &ANDROID_CA_DIRS)
    }
    fn core_cmd_with<P: AsRef<Path>>(&self, wrap: &str, ca_dirs: &[P]) -> Command {
        let mut c = if wrap.is_empty() {
            Command::new(self.bin("concord"))
        } else {
            let mut c = Command::new(wrap);
            c.arg(self.bin("concord"));
            c
        };
        if let Some(v) = ca_dir_env(ca_dirs) {
            c.env("SSL_CERT_DIR", v);
        }
        c
    }
    pub fn settings_ini(&self) -> PathBuf {
        self.dir.join("settings.ini")
    }
    /// profile.yaml: the user's own template / legacy full profile
    pub fn profile_yaml(&self) -> PathBuf {
        self.dir.join("profile.yaml")
    }
    /// the built-in template (nodes mode)
    pub fn default_template(&self) -> PathBuf {
        self.script("profile.default.yaml")
    }
    pub fn options(&self) -> PathBuf {
        self.ovr.join("options")
    }
    /// profiles/<id>/<file>
    pub fn profile_file(&self, id: &str, file: &str) -> PathBuf {
        self.prof.join(id).join(file)
    }
    /// run/providers/sub.yaml: the current subscription as the core's file provider
    pub fn sub_provider(&self) -> PathBuf {
        self.run.join("providers").join("sub.yaml")
    }
    /// run/skipped.txt: nodes the core could not parse, dropped by the generator
    pub fn skipped(&self) -> PathBuf {
        self.run.join("skipped.txt")
    }
    pub fn sanitize_cache(&self) -> PathBuf {
        self.run.join("sanitize.cache")
    }
    /// private scratch directory for one job: run/<what>.<pid>
    pub fn scratch(&self, what: &str) -> PathBuf {
        self.run.join(format!("{what}.{}", std::process::id()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("concordd-paths-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn android_ca_dirs_are_the_system_stores() {
        assert_eq!(ANDROID_CA_DIRS, ["/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts"]);
    }

    #[test]
    fn ca_dir_env_joins_the_existing_dirs_in_order() {
        let a = tmp("ca-a");
        let b = tmp("ca-b");
        let gone = a.join("missing");
        let v = ca_dir_env(&[&a, &gone, &b]).unwrap();
        assert_eq!(v, OsString::from(format!("{}:{}", a.display(), b.display())));
        assert_eq!(ca_dir_env(&[&b]).unwrap(), b.clone().into_os_string());
        assert_eq!(ca_dir_env(&[&gone]), None);
        assert_eq!(ca_dir_env::<&Path>(&[]), None);
        let _ = std::fs::remove_dir_all(&a);
        let _ = std::fs::remove_dir_all(&b);
    }

    #[test]
    fn the_core_gets_ssl_cert_dir() {
        let d = tmp("core-ca");
        let lay = Layout::at(d.join("mod"), |_, v| PathBuf::from(v));
        let env_of = |c: &Command| {
            c.get_envs().find(|(k, _)| *k == OsStr::new("SSL_CERT_DIR")).and_then(|(_, v)| v.map(OsStr::to_os_string))
        };
        let c = lay.core_cmd_with("", &[&d]);
        assert_eq!(c.get_program(), lay.bin("concord").as_os_str());
        assert_eq!(env_of(&c), Some(d.clone().into_os_string()));
        let c = lay.core_cmd_with("/x/gidrun", &[&d]);
        assert_eq!(c.get_program(), OsStr::new("/x/gidrun"));
        assert_eq!(c.get_args().collect::<Vec<_>>(), [lay.bin("concord").as_os_str()]);
        assert_eq!(env_of(&c), Some(d.clone().into_os_string()));
        // no store (a desktop test host): nothing set, the core's own lookup applies
        assert_eq!(env_of(&lay.core_cmd_with("", &[d.join("missing")])), None);
        let _ = std::fs::remove_dir_all(&d);
    }
}

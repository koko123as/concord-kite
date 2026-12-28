//! paths::Layout: every device path the module uses, derived in one place. Production code
//! asks the layout instead of joining paths itself; tests point it elsewhere through the env
//! (CONCORD_DIR and the other CONCORD_* variables below).
//!
//! The device layout is unchanged since r8 (one directory, /data/adb/concord, with the module's
//! scripts and binaries next to the user's data); see ARCHITECTURE.md.
use std::path::{Path, PathBuf};
use std::process::Command;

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

    fn at(dir: PathBuf, env: impl Fn(&str, &str) -> PathBuf) -> Self {
        let run = dir.join("run");
        Layout {
            prof: dir.join("profiles"),
            ovr: dir.join("override"),
            token: dir.join("token"),
            svc: run.join("service.log"),
            pkg_list: env("CONCORD_PKG_LIST", "/data/system/packages.list"),
            user_dir: env("CONCORD_USER_DIR", "/data/user"),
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
    /// (corebin); with `wrap` (bin/gidrun: the core's group) it runs as `wrap bin/concord`
    pub fn core_cmd(&self, wrap: &str) -> Command {
        if wrap.is_empty() {
            Command::new(self.bin("concord"))
        } else {
            let mut c = Command::new(wrap);
            c.arg(self.bin("concord"));
            c
        }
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

//! concord 通用扩展点（不参与编译）：内容与 `native/core-patches/0001-ext-registry.patch` 新增的
//! `crates/common/src/ext.rs` 逐字一致，以补丁为准；改扩展点时先改补丁，再把这里同步。
//!
//! 约定（AGENTS.md「补丁约定」）：核心不 fork；扩展点以 `native/core-patches/*.patch` 加进
//! concord 上游（`tools/core.lock` 固定的提交），补丁可以跨多个 crate，但只加通用扩展点，
//! eBPF 逻辑全部在 `native/core-ebpf`（构建时复制为 checkout 里的 `kite/core-ebpf`）。
//! 扩展点对 eBPF 一无所知：名字、类型、注释里都不出现 eBPF 语义，别的扩展也能用。
//!
//! 落点（concord 上游路径）：
//!
//! | 扩展点 | 补丁 | 接线 |
//! |---|---|---|
//! | ① listener 工厂 | 0002 | `crates/config/src/listener/{mod,parse}.rs`（`ListenerKind::Extension`，`parse_listener` 未知 `type` 先查已注册工厂，再报 `unsupport proxy type`；`ParseEnv` 来自 `profile.rs`）、`crates/engine/src/ext.rs`（新：`Hooks`、事件总线、`ExtensionListeners`）、`engine/listeners.rs`（`ListenerSet::hand_over` 协调、`stop` 先关扩展 listener） |
//! | ② engine hooks | 0002 | `engine.rs`（`Arc::new_cyclic`、`reset_network` 之后发网络变化）、`engine/install.rs`（`settle` 后 `Reloaded`）、`engine/update.rs`（`ModeChanged`）、`engine/views.rs`（`RuleStatusChanged`）、`resources/rule_providers.rs`（`RuleProviderUpdated`）、`crates/rules/src/ruleset/mod.rs`（`RuleSet::destination_ranges`） |
//! | ③ socket 注册钩子 | 0003 | `crates/net/src/sockets.rs::Sockets::route`（出站 / UDP / ICMP / 外来 socket，路由失败时 released；`listen_tcp` 经 `route_kept` 返回 `(TcpListener, Registered)`，EasyTier `Listener` 持有，`crates/common/src/outbound.rs`、`crates/proxy/src/easytier/{underlay,sockets,host}.rs`）、`crates/inbound/src/{bind,listeners,socks_udp}.rs`、`crates/platform/src/{listen,tproxy_udp}.rs`、`crates/engine/src/dns_server.rs`、`crates/controller/src/lib.rs`、`crates/tun/src/redirect/{listener,runtime}.rs`；出站 TCP：`Sockets::open_tcp` 路由后、connect 前调 `before_connect`，`connect_tcp` / `connect_endpoint` 按 `redial_after` 重拨 `CONNECT_RETRIES`（3）+1 次（sing-box `common/dialer/ebpf_self_bypass_linux.go::dialWithSelfBypassRetry`、`ebpf_outbound_port_linux.go::appendEBPFOutboundPortReservation`） |
//! | ④ 诊断路由（可选） | 0004 | `crates/controller/src/routes.rs`：`(GET, [route])` 交给已注册的 `DiagnosticsHook`（定案：诊断走 `concord tools ebpf status --json`） |
//! | ⑤ `concord tools <name>`、退出钩子、安装 | 0005 | `bins/desktop/src/{main,extensions,standalone}.rs`：feature `ebpf` 安装 `concord_core_ebpf_ext::extensions()`（`native/core-ebpf/ext`）；`run` 分支之前处理 `tools`；`standalone::run` 关停后跑 `on_exit` |
//! | ⑥ listener 级 dns-hijack | 0001 / 0002 | `ListenerDeps::dns`（`ListenerDns`：tun 的 `DnsMatcher` 规则 + `tunnel.live_dns()`） |
//!
//! 定案（2026-12-30）：socket 钩子按补丁 0001 定型——`RawSock` + 4 个角色
//! `Outbound / Listener / TransparentReply / Icmp`（`Dns` 已删：上游无此概念，DNS 上游与 NTP 为 `Outbound`）；`register_socket` 返回 `Registered`
//! 保留 token，监听 socket（`SocketRole::Listener`）关闭时 drop 它即调用 `released`；
//! `TransparentReply` 用 `Registered::forget`（记录随 socket 消失）。依赖核心类型的代码放在
//! `native/core-ebpf/ext` 子 crate。`SocketHook::before_connect` / `redial_after`（默认空操作）供出站
//! 端口预留（NetProxy 打包的 reF1nd sing-box 在 local socket_assign 下启用，见 docs/next-gaps/01）。
//!
//! sing-box 对照：`adapter.Inbound` + `inbound.Register`（①）、`adapter.NetworkManager` /
//! `adapter.Router` / `adapter.RuleSet` / `adapter.InterfaceUpdateListener`（②）、
//! `route/network_ebpf.go` + `common/dialer/ebpf_self_bypass_linux.go`（③）、
//! `adapter.EBPFDiagnosticsProvider`（④）、`cmd/sing-box/cmd_tools_ebpf.go`（⑤）。
//!
//! ---- 以下为 crates/common/src/ext.rs（补丁 0001）原文 ----
//!
//! Extension points a binary can fill before the engine starts: listener types the core does not
//! know, hooks into the engine's life, a callback for every socket the core creates, extra
//! controller routes, `concord tools <name>` subcommands, and work to do before the process exits.
//!
//! Nothing here knows what an extension does. A core whose binary installs nothing behaves exactly
//! as one without this module: every call site checks [`installed`] and skips.

use std::any::Any;
use std::ffi::OsString;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, OnceLock};

/// What an extension returns when it refuses or fails; shown to the user as it is.
pub type ExtError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Ends a subscription when dropped.
pub struct Subscription(Option<Box<dyn FnOnce() + Send + Sync>>);

impl Subscription {
    pub fn new(cancel: impl FnOnce() + Send + Sync + 'static) -> Self {
        Subscription(Some(Box::new(cancel)))
    }

    /// A subscription with nothing to end.
    pub fn none() -> Self {
        Subscription(None)
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        if let Some(cancel) = self.0.take() {
            cancel();
        }
    }
}

impl fmt::Debug for Subscription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Subscription")
    }
}

// ---------------------------------------------------------------------------------------------
// Listener types
// ---------------------------------------------------------------------------------------------

/// What a listener factory may read from the rest of the same profile while it parses.
#[derive(Clone, Debug, Default)]
pub struct ParseEnv {
    /// `dns.fake-ip-range`, when set.
    pub fake_ip_v4: Option<(Ipv4Addr, u8)>,
    /// `dns.fake-ip-range6`, when set.
    pub fake_ip_v6: Option<(Ipv6Addr, u8)>,
    /// The names of the profile's `rule-providers`.
    pub rule_provider_names: Vec<String>,
    /// The operating system the core runs on (`std::env::consts::OS`).
    pub os: &'static str,
    /// How many listeners of this factory's type the profile has.
    pub same_type_count: usize,
}

/// A listener of an extension's type, parsed. The engine keeps a running listener across a
/// reload while its new spec is [`same_as`](ListenerSpec::same_as) the old one.
pub trait ListenerSpec: Send + Sync + fmt::Debug + Any {
    fn same_as(&self, other: &dyn ListenerSpec) -> bool;

    fn as_any(&self) -> &dyn Any;

    /// The listener's own `dns-hijack` entries, in `tun.dns-hijack`'s syntax; empty hijacks
    /// nothing.
    fn dns_hijack(&self) -> &[String] {
        &[]
    }
}

/// A listener type an extension serves, by its `type` in `listeners`.
pub trait ListenerFactory: Send + Sync + 'static {
    /// Never one of the types the core serves itself.
    fn type_name(&self) -> &'static str;

    /// The listener's map as written, `name` and `type` included. An error fails the whole
    /// profile, like any other invalid listener.
    fn parse(
        &self,
        name: &str,
        raw: &serde_json::Map<String, serde_json::Value>,
        env: &ParseEnv,
    ) -> Result<Arc<dyn ListenerSpec>, ExtError>;

    /// A listener for `spec`, not yet initialized.
    #[cfg(feature = "io")]
    fn build(
        &self,
        name: &str,
        spec: Arc<dyn ListenerSpec>,
        deps: ListenerDeps,
    ) -> Result<Arc<dyn ExtensionListener>, ExtError>;
}

/// What the engine gives a listener it builds.
#[cfg(feature = "io")]
#[derive(Clone)]
pub struct ListenerDeps {
    /// Where the listener hands the flows it accepts: the rules and outbounds of the config in
    /// force, as every other listener does.
    pub handler: Arc<dyn crate::FlowHandler>,
    /// The listener's `dns-hijack`, when its spec names any.
    pub dns: Option<ListenerDns>,
    pub engine: Arc<dyn EngineHooks>,
    /// The listener's `routing-mark`.
    pub routing_mark: u32,
}

/// A listener's `dns-hijack`: the destinations it names, matched as TUN matches its own, and the
/// engine's resolver, which answers them as it answers TUN's.
#[cfg(feature = "io")]
#[derive(Clone)]
pub struct ListenerDns {
    pub matches: Arc<dyn Fn(std::net::SocketAddr) -> bool + Send + Sync>,
    pub resolver: Arc<dyn crate::dns_relay::DnsHijack>,
}

#[cfg(feature = "io")]
impl ListenerDns {
    /// How long TUN waits for the next query on a hijacked stream.
    pub const READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

    pub fn matches(&self, dst: std::net::SocketAddr) -> bool {
        (self.matches)(dst)
    }

    /// The answer to one datagram; `None` when it carries no question.
    pub async fn answer_datagram(&self, query: &[u8]) -> Option<Vec<u8>> {
        crate::dns_relay::answer_datagram(&*self.resolver, query, crate::dns_relay::DNS_TIMEOUT)
            .await
    }

    /// Answers the length-prefixed queries of a stream until it ends.
    pub async fn serve_stream<S>(&self, stream: S)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        crate::dns_relay::serve_stream(
            stream,
            &*self.resolver,
            Some(Self::READ_TIMEOUT),
            crate::dns_relay::DNS_TIMEOUT,
        )
        .await;
    }
}

impl fmt::Debug for dyn ExtensionListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExtensionListener")
    }
}

/// A running listener of an extension. The engine initializes then starts a new one, closes one
/// whose spec changed or that the profile dropped, and leaves one whose spec stayed the same.
/// `start` cleans up after itself when it fails; a failed `close` is logged and the listener
/// dropped, so any retry is the extension's own.
pub trait ExtensionListener: Send + Sync + 'static {
    fn initialize(&self) -> Result<(), ExtError>;
    fn start(&self) -> Result<(), ExtError>;
    fn close(&self) -> Result<(), ExtError>;
}

// ---------------------------------------------------------------------------------------------
// Engine hooks
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Rule,
    Global,
    Direct,
}

/// One rule of the config in force, as the controller lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleView {
    pub index: usize,
    /// `IP-CIDR`, `DST-PORT`, `RULE-SET`, `MATCH`, …
    pub kind: String,
    pub payload: String,
    pub target: String,
    pub disabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EngineEvent {
    /// A new config is in force (controller, signal or host).
    Reloaded,
    /// The mode changed without a reload.
    ModeChanged(Mode),
    /// Rules were disabled or enabled through the controller.
    RuleStatusChanged,
    /// The named rule provider loaded new content.
    RuleProviderUpdated { name: String },
}

/// A rule provider of the config in force, read-only.
pub trait RuleProviderView: Send + Sync {
    fn name(&self) -> &str;
    /// `domain`, `ipcidr` or `classical`.
    fn behavior(&self) -> &'static str;
    /// The destination ranges it holds as prefixes: the whole set for `ipcidr`, the bare
    /// ranges of a mixed list for `classical`; empty for `domain`.
    fn destination_cidrs(&self) -> Vec<(IpAddr, u8)>;
    /// `Some` only when every entry is a destination range (`ipcidr`).
    fn static_destination_prefixes(&self) -> Option<Vec<(IpAddr, u8)>>;
}

/// The engine, as an extension sees it. Callbacks run on a task of the engine's, outside its
/// locks, in the order the events happened; one must not wait on the engine.
pub trait EngineHooks: Send + Sync + 'static {
    fn mode(&self) -> Mode;
    fn rules(&self) -> Vec<RuleView>;
    fn rule_provider(&self, name: &str) -> Option<Arc<dyn RuleProviderView>>;
    /// Subscribe before reading what the events announce, so no change is missed between.
    fn subscribe(&self, on_event: Box<dyn Fn(EngineEvent) + Send + Sync>) -> Subscription;
    /// Called after the engine reset its network: connections closed, DNS cache dropped.
    fn subscribe_network_change(&self, on_change: Box<dyn Fn() + Send + Sync>) -> Subscription;
    /// Asks the engine to reset its network, as it does when the default interface changes.
    fn reset_network(&self);
    /// Whether routing reads the process of a flow (`find-process-mode`, process rules).
    fn need_find_process(&self) -> bool;
    /// The profile's `routing-mark`; 0 when unset.
    fn routing_mark(&self) -> u32;
}

// ---------------------------------------------------------------------------------------------
// Sockets the core creates
// ---------------------------------------------------------------------------------------------

/// A socket as `stream::RawSocket` holds it: the descriptor on Unix, the `SOCKET` on Windows.
pub type RawSock = i64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketRole {
    /// A connection or datagram socket toward a destination or a node, DNS upstreams and NTP
    /// included.
    Outbound,
    /// A listening socket of a listener, `dns.listen` or the controller.
    Listener,
    /// A socket that answers a transparent client from the address it asked for.
    TransparentReply,
    /// An ICMP echo socket.
    Icmp,
}

/// What `created` returned, handed back to `released`.
#[derive(Debug, PartialEq, Eq)]
pub struct SocketToken(pub u64);

/// Called for every socket the core creates, after it exists and before its first bind,
/// connect or send. An error keeps the socket from being used, as a refused protection does.
/// `released` is called when the core gives up a socket before using it (a failed setup) and
/// when a listening socket ([`SocketRole::Listener`], held as a [`Registered`]) closes; any other
/// socket that closes normally is not reported, so what `created` records for it must go away
/// with the socket by itself.
pub trait SocketHook: Send + Sync + 'static {
    fn created(&self, socket: RawSock, role: SocketRole) -> io::Result<SocketToken>;
    fn released(&self, token: SocketToken);
    /// An outbound TCP socket after it is routed (protection, interface, mark) and before it
    /// connects; `ipv6` is its family. The hook may bind its local port here. An error fails the
    /// dial (and is offered to [`redial_after`](SocketHook::redial_after)). The default does
    /// nothing.
    fn before_connect(&self, socket: RawSock, ipv6: bool) -> io::Result<()> {
        let _ = (socket, ipv6);
        Ok(())
    }
    /// Whether an outbound TCP dial that failed with `err` (setting up its socket or connecting
    /// it) is made again on a new socket; the core redials at most [`CONNECT_RETRIES`] times,
    /// then once more. The default never redials.
    fn redial_after(&self, err: &io::Error) -> bool {
        let _ = err;
        false
    }
}

/// How many times an outbound TCP dial is made again while [`SocketHook::redial_after`] asks for
/// it, before the last attempt.
pub const CONNECT_RETRIES: usize = 3;

// ---------------------------------------------------------------------------------------------
// Controller routes, subcommands, exit
// ---------------------------------------------------------------------------------------------

/// A `GET /<route>` the controller serves for an extension.
pub trait DiagnosticsHook: Send + Sync + 'static {
    fn route(&self) -> &'static str;
    /// The body; `None` answers 404. `deep` is set by the `deep` query parameter. Called on a
    /// blocking thread.
    fn snapshot(&self, deep: bool) -> Option<serde_json::Value>;
}

/// `concord tools <name> …`.
pub trait ToolCommand: Send + Sync + 'static {
    fn name(&self) -> &'static str;
    /// The arguments after the name; returns the exit code.
    fn run(&self, args: Vec<OsString>) -> i32;
}

#[derive(Default)]
pub struct Extensions {
    pub listeners: Vec<Arc<dyn ListenerFactory>>,
    pub socket_hook: Option<Arc<dyn SocketHook>>,
    pub diagnostics: Vec<Arc<dyn DiagnosticsHook>>,
    pub tools: Vec<Arc<dyn ToolCommand>>,
    /// Run in order before the process exits from `concord run`.
    pub on_exit: Vec<Box<dyn Fn() + Send + Sync>>,
}

static INSTALLED: OnceLock<Extensions> = OnceLock::new();

/// Once per process, before the engine is created; a second call hands its argument back.
pub fn install(extensions: Extensions) -> Result<(), Extensions> {
    INSTALLED.set(extensions)
}

pub fn installed() -> Option<&'static Extensions> {
    INSTALLED.get()
}

pub fn listener_factory(type_name: &str) -> Option<&'static Arc<dyn ListenerFactory>> {
    installed()?
        .listeners
        .iter()
        .find(|factory| factory.type_name() == type_name)
}

/// The installed hook's verdict on a new socket; `Ok(None)` without a hook.
pub fn socket_created(socket: RawSock, role: SocketRole) -> io::Result<Option<SocketToken>> {
    match installed().and_then(|ext| ext.socket_hook.as_ref()) {
        Some(hook) => hook.created(socket, role).map(Some),
        None => Ok(None),
    }
}

/// The installed hook's [`SocketHook::before_connect`]; `Ok(())` without a hook.
pub fn before_connect(socket: RawSock, ipv6: bool) -> io::Result<()> {
    match installed().and_then(|ext| ext.socket_hook.as_ref()) {
        Some(hook) => hook.before_connect(socket, ipv6),
        None => Ok(()),
    }
}

/// The installed hook's [`SocketHook::redial_after`]; `false` without a hook.
pub fn redial_after(err: &io::Error) -> bool {
    installed()
        .and_then(|ext| ext.socket_hook.as_ref())
        .is_some_and(|hook| hook.redial_after(err))
}

/// A socket the installed hook accepted, with the token `created` returned. Kept beside the
/// socket for as long as the socket lives: dropping it hands the token to `released`.
/// [`forget`](Registered::forget) drops the token unreported, for a socket whose record goes
/// away with it. Without a hook it holds nothing.
#[must_use = "dropping it reports the socket released"]
#[derive(Debug, Default)]
pub struct Registered(Option<SocketToken>);

impl Registered {
    /// Nothing registered.
    pub fn none() -> Self {
        Registered(None)
    }

    /// Lets the token go without reporting the socket released.
    pub fn forget(mut self) {
        self.0 = None;
    }
}

impl Drop for Registered {
    fn drop(&mut self) {
        socket_released(self.0.take());
    }
}

/// [`socket_created`] for a socket known by its raw value, the token kept in a [`Registered`].
pub fn register_raw(socket: RawSock, role: SocketRole) -> io::Result<Registered> {
    socket_created(socket, role).map(Registered)
}

/// [`socket_created`], the token kept in a [`Registered`].
#[cfg(unix)]
pub fn register_socket(
    socket: &impl std::os::fd::AsRawFd,
    role: SocketRole,
) -> io::Result<Registered> {
    register_raw(RawSock::from(socket.as_raw_fd()), role)
}

#[cfg(windows)]
pub fn register_socket(
    socket: &impl std::os::windows::io::AsRawSocket,
    role: SocketRole,
) -> io::Result<Registered> {
    register_raw(socket.as_raw_socket() as RawSock, role)
}

pub fn socket_released(token: Option<SocketToken>) {
    if let (Some(token), Some(hook)) = (token, installed().and_then(|e| e.socket_hook.as_ref())) {
        hook.released(token);
    }
}

pub fn diagnostics(route: &str) -> Option<&'static Arc<dyn DiagnosticsHook>> {
    installed()?
        .diagnostics
        .iter()
        .find(|hook| hook.route() == route)
}

pub fn tool(name: &str) -> Option<&'static Arc<dyn ToolCommand>> {
    installed()?.tools.iter().find(|tool| tool.name() == name)
}

pub fn run_exit_hooks() {
    for hook in installed()
        .map(|ext| ext.on_exit.as_slice())
        .unwrap_or_default()
    {
        hook();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_subscription_ends_once_when_dropped() {
        let ended = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = ended.clone();
        drop(Subscription::new(move || {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }));
        assert_eq!(ended.load(std::sync::atomic::Ordering::SeqCst), 1);
        drop(Subscription::none());
    }

    #[test]
    fn nothing_installed_finds_nothing_and_lets_every_socket_through() {
        // The test binary installs nothing.
        assert!(listener_factory("anything").is_none());
        assert!(diagnostics("anything").is_none());
        assert!(tool("anything").is_none());
        assert!(matches!(socket_created(-1, SocketRole::Outbound), Ok(None)));
        assert!(before_connect(-1, false).is_ok());
        assert!(!redial_after(&io::Error::from_raw_os_error(99)));
        drop(Registered::none());
        Registered::default().forget();
        run_exit_hooks();
    }
}

//! Every cause is raised by some profile, and is a warning only on the platforms it reaches.
//! The expectations are written out here, not read from the code.

use std::net::SocketAddr;

use concord_config::{Cause, Level, LoadOptions, Platform, Profile, Warning, load_str};

use Platform::{Android, Linux, Macos, Windows};

const EVERYWHERE: &[Platform] = &[Linux, Android, Macos, Windows];
const DESKTOP: &[Platform] = &[Linux, Macos, Windows];
const LINUX: &[Platform] = &[Linux];
const NOWHERE: &[Platform] = &[];

fn loaded(text: &str, platform: Platform) -> Profile {
    let options = LoadOptions {
        platform,
        ..LoadOptions::default()
    };
    load_str(text, &options).unwrap()
}

fn notice(text: &str, code: &str, path: &str, platform: Platform) -> Warning {
    let reported = loaded(text, platform).warnings();
    let found = reported
        .iter()
        .find(|warning| warning.code() == code && warning.path() == path);
    found
        .unwrap_or_else(|| panic!("no {code} at {path} in {reported:?}\n{text}"))
        .clone()
}

fn assert_warns_on(text: &str, code: &str, path: &str, platforms: &[Platform]) {
    for platform in Platform::ALL {
        let expected = if platforms.contains(&platform) {
            Level::Warning
        } else {
            Level::Info
        };
        let found = notice(text, code, path, platform);
        assert_eq!(found.level(), expected, "{path} on {platform:?}\n{text}");
    }
}

fn trigger(cause: Cause) -> (&'static str, &'static str, &'static [Platform]) {
    match cause {
        Cause::ProxyQuarantined => (
            "proxies:\n  - {name: ts, type: easytier}\n",
            "proxies.ts",
            EVERYWHERE,
        ),
        Cause::GroupMembersDropped => (
            "proxies:\n  - {name: ts, type: easytier}\n\
             proxy-groups:\n  - {name: g, type: select, proxies: [DIRECT, ts]}\n",
            "proxy-groups.g",
            EVERYWHERE,
        ),
        Cause::GroupRefused => (
            "proxies:\n  - {name: ts, type: easytier}\n\
             proxy-groups:\n  - {name: g, type: select, proxies: [ts]}\n",
            "proxy-groups.g",
            EVERYWHERE,
        ),
        Cause::GroupDefaultIgnored => (
            "proxies:\n  - {name: ts, type: easytier}\n\
             proxy-groups:\n  - {name: g, type: select, proxies: [DIRECT, ts], default-selected: ts}\n",
            "proxy-groups.g",
            EVERYWHERE,
        ),
        Cause::ProviderEmptied => (
            "proxy-providers:\n  sub:\n    type: inline\n    override:\n      override-expr: ['.udp = true']\n",
            "proxy-providers.sub",
            EVERYWHERE,
        ),
        Cause::RuleUnknownScript => (
            "rules:\n  - SCRIPT,gone,DIRECT\n  - MATCH,DIRECT\n",
            "rules[0]",
            EVERYWHERE,
        ),
        Cause::HostUnknownScript => (
            "hosts:\n  a.test: script:nope\n",
            "hosts.a.test",
            EVERYWHERE,
        ),
        Cause::DnsUpstreamSkipped => (
            "dns:\n  nameserver: ['et://node', 8.8.8.8]\n",
            "dns.nameserver[0]",
            EVERYWHERE,
        ),
        Cause::DnsFallbackDropped => (
            "dns:\n  nameserver: ['et://node']\n  fallback: [8.8.8.8]\n",
            "dns.fallback",
            EVERYWHERE,
        ),
        Cause::DhcpAsSystem => (
            "dns:\n  enable: true\n  nameserver: ['dhcp://en0']\n",
            "dns.nameserver",
            EVERYWHERE,
        ),
        Cause::ListenerSkipped => ("ss-config: \"not a url\"\n", "ss-config", EVERYWHERE),
        Cause::ListenerWithoutTls => (
            "listeners:\n  - {name: in, type: http, port: 7000, certificate: cert.pem}\n",
            "listeners[0]",
            EVERYWHERE,
        ),
        Cause::PortOutOfRange => ("mixed-port: 70000\n", "mixed-port", EVERYWHERE),
        Cause::MitmSection => ("mitm: {enable: true, hostname: 5}\n", "mitm", EVERYWHERE),
        Cause::MitmLine => (
            "mitm:\n  enable: true\n  hostname:\n    - a.test, bad host\n",
            "mitm.hostname[0]",
            EVERYWHERE,
        ),
        Cause::TunAddress => (
            "tun:\n  inet6-address: ['fdfe::1/126']\n",
            "tun.inet6-address",
            DESKTOP,
        ),
        Cause::TunCapture => ("tun:\n  auto-redirect: true\n", "tun.auto-redirect", LINUX),
        Cause::TunDnsMode => ("tun:\n  dns-mode: disabled\n", "tun.dns-mode", DESKTOP),
    }
}

#[test]
fn every_cause_warns_only_where_mihomo_does_what_was_asked() {
    for &cause in Cause::ALL {
        let (text, path, platforms) = trigger(cause);
        assert_warns_on(text, cause.code(), path, platforms);
    }
}

#[test]
fn each_tun_key_warns_where_mihomo_reads_it() {
    let table: [(&[Platform], &[&str]); 3] = [
        (DESKTOP, &["inet6-address", "loopback-address"]),
        (
            LINUX,
            &[
                "auto-redirect",
                "route-address-set",
                "route-exclude-address-set",
                "include-uid-range",
                "exclude-uid-range",
                "exclude-src-port-range",
                "exclude-dst-port-range",
                "include-mac-address",
                "exclude-mac-address",
            ],
        ),
        (
            NOWHERE,
            &[
                "include-package",
                "exclude-package",
                "include-android-user",
                "auto-redirect-input-mark",
                "iproute2-table-index",
            ],
        ),
    ];
    for (platforms, keys) in table {
        for key in keys {
            assert_warns_on(
                &format!("tun:\n  {key}: true\n"),
                "unsupported_key",
                &format!("tun.{key}"),
                platforms,
            );
        }
    }
}

#[test]
fn dns_mode_warns_only_when_it_asks_for_the_resolver_to_be_left_alone() {
    for (tun, platforms) in [
        ("dns-mode: disabled, auto-route: true", DESKTOP),
        ("dns-mode: disabled, auto-route: false", NOWHERE),
        ("dns-mode: hijack", NOWHERE),
        ("dns-mode: native", NOWHERE),
    ] {
        let text = format!("tun: {{{tun}}}\n");
        assert_warns_on(&text, "unsupported_key", "tun.dns-mode", platforms);
    }
    let reported = load_str("tun: {dns-mode: disabled}\n", &LoadOptions::default())
        .unwrap()
        .warnings();
    let about_it = reported.iter().filter(|w| w.path() == "tun.dns-mode");
    assert_eq!(about_it.count(), 1, "{reported:?}");
}

#[test]
fn a_notice_claims_a_difference_only_where_there_is_one() {
    let tun = |platform| {
        let text = "tun:\n  exclude-uid-range: ['1:2']\n";
        notice(text, "unsupported_key", "tun.exclude-uid-range", platform)
    };
    let ignored = "key is not supported by this core and is ignored";
    assert_eq!(
        tun(Linux).message(),
        format!("{ignored}, so the TUN captures other traffic than the profile says")
    );
    assert_eq!(tun(Macos).message(), ignored);
}

#[test]
fn a_key_mihomo_ignores_too_is_info_everywhere() {
    for key in ["routing-mark: 7", "interface-name: en0", "dialer-proxy: x"] {
        let text =
            format!("proxy-groups:\n  - {{name: g, type: select, proxies: [DIRECT], {key}}}\n");
        let name = key.split(':').next().unwrap();
        let path = format!("proxy-groups.g.{name}");
        assert_warns_on(&text, "not_applied", &path, NOWHERE);
    }
    for key in [
        "ws-path: /x",
        "ws-path: /x, ws-opts: {path: /y}",
        "ws-headers: {Host: h}",
        "ws-headers: {Host: h}, ws-opts: {headers: {Host: other}}",
    ] {
        assert_warns_on(&ws_node("ws", key), "proxy_option", "proxies[0]", NOWHERE);
    }
}

fn ws_node(network: &str, keys: &str) -> String {
    format!(
        "proxies:\n  - {{name: w, type: vmess, server: x, port: 1, uuid: u, cipher: auto, network: {network}, {keys}}}\n"
    )
}

#[test]
fn a_notice_about_a_node_names_the_key_and_the_node() {
    let found = notice(
        &ws_node("ws", "ws-path: /x"),
        "proxy_option",
        "proxies[0]",
        Linux,
    );
    assert_eq!(found.key(), Some("ws-path"));
    let subject = found.subject().unwrap();
    assert_eq!(
        (subject.kind.as_str(), subject.name.as_str()),
        ("node", "w")
    );
    assert!(found.message().starts_with("w: "), "{}", found.message());
}

fn about(warning: &Warning) -> (&str, &str) {
    let subject = warning.subject().unwrap();
    (subject.kind.as_str(), subject.name.as_str())
}

#[test]
fn an_ignored_key_is_named_at_info_too() {
    let found = notice(
        "tun: {include-package: [a]}\n",
        "unsupported_key",
        "tun.include-package",
        Linux,
    );
    assert_eq!(found.level(), Level::Info);
    assert_eq!(found.key(), Some("tun.include-package"));
}

#[test]
fn a_note_on_the_default_tuic_listener_is_about_it() {
    let found = notice(
        "tuic-server: {enable: true, listen: '127.0.0.1:7900', \
         users: {9d0cb9d0-964f-4ef6-897d-6c6b3ccf9e68: pw}, cwnd: 4294967296}\n",
        "listener_option",
        "tuic-server.cwnd",
        Linux,
    );
    assert_eq!(about(&found), ("listener", "DEFAULT-TUIC"));
}

#[test]
fn a_node_set_aside_for_its_dialer_is_named() {
    let found = notice(
        "proxies:\n  - {name: ts, type: easytier}\n  \
         - {name: b, type: socks5, server: 127.0.0.1, port: 1, dialer-proxy: ts}\n",
        "proxy_quarantined",
        "proxies.b",
        Linux,
    );
    assert_eq!(about(&found), ("node", "b"));
}

#[test]
fn a_notice_about_a_listener_option_names_the_listener() {
    let (text, path, _) = trigger(Cause::ListenerWithoutTls);
    let found = notice(text, "listener_option", path, Linux);
    assert_eq!(about(&found), ("listener", "in"));
    assert!(found.key().is_some());
    assert!(found.message().starts_with("in: "), "{}", found.message());
}

#[test]
fn a_removed_ws_key_says_what_is_in_effect_in_its_place() {
    const SAME_PATH: &str = ", and the path in effect is the same";
    const NO_PATH: &str = " and ws-opts.path is not set, so the path is /";
    const OTHER_PATH: &str = ", and ws-opts.path takes effect and differs";
    const SAME_HEADERS: &str = ", and ws-opts.headers has all of it";
    const NO_HEADERS: &str = " and ws-opts.headers is not set";
    const OTHER_HEADERS: &str = ", and ws-opts.headers takes effect and differs";
    const NOT_WS: &str = ", and the node does not use ws";
    let cases = [
        (
            "ws",
            "ws-path: /s3cr3t, ws-opts: {path: /s3cr3t}",
            SAME_PATH,
        ),
        ("ws", "ws-path: s3cr3t, ws-opts: {path: /s3cr3t}", SAME_PATH),
        ("ws", "ws-path: /", SAME_PATH),
        (
            "httpupgrade",
            "ws-path: /s3cr3t, ws-opts: {path: /s3cr3t}",
            SAME_PATH,
        ),
        ("ws", "ws-path: /s3cr3t", NO_PATH),
        ("httpupgrade", "ws-path: /s3cr3t", NO_PATH),
        (
            "ws",
            "ws-path: /s3cr3t, ws-opts: {path: /other}",
            OTHER_PATH,
        ),
        (
            "ws",
            "ws-path: [/s3cr3t], ws-opts: {path: /s3cr3t}",
            OTHER_PATH,
        ),
        ("tcp", "ws-path: /s3cr3t", NOT_WS),
        (
            "ws",
            "ws-headers: {Host: s3cr3t}, ws-opts: {headers: {Host: s3cr3t}}",
            SAME_HEADERS,
        ),
        (
            "ws",
            "ws-headers: {host: s3cr3t}, ws-opts: {headers: {Host: s3cr3t, A: b}}",
            SAME_HEADERS,
        ),
        (
            "ws",
            "ws-headers: {Host: s3cr3t}, ws-opts: {path: /p}",
            NO_HEADERS,
        ),
        (
            "ws",
            "ws-headers: {Host: s3cr3t}, ws-opts: {headers: {Host: other}}",
            OTHER_HEADERS,
        ),
        (
            "ws",
            "ws-headers: {Host: s3cr3t, A: b}, ws-opts: {headers: {Host: s3cr3t}}",
            OTHER_HEADERS,
        ),
        (
            "ws",
            "ws-headers: 'Host: s3cr3t', ws-opts: {headers: {Host: s3cr3t}}",
            OTHER_HEADERS,
        ),
        ("tcp", "ws-headers: {Host: s3cr3t}", NOT_WS),
    ];
    for (network, keys, tail) in cases {
        let text = ws_node(network, keys);
        let key = keys.split(':').next().unwrap();
        let found = notice(&text, "proxy_option", "proxies[0]", Linux);
        assert_eq!(
            found.message(),
            format!("w: {key} is ignored: it was removed{tail}"),
            "{network} {keys}"
        );
    }
}

const LOW_PORTS: &str = "\
port: 80
socks-port: 81
mixed-port: 1023
redir-port: 83
tproxy-port: 1
dns: {enable: true, listen: '0.0.0.0:53'}
listeners:
  - {name: low, type: http, port: 80}
  - {name: some, type: http, port: '1000-1030,443,0,8080'}
ss-config: ss://aes-128-gcm:pw@127.0.0.1:443,127.0.0.1:8443
vmess-config: vmess://u:b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:443
tuic-server: {enable: true, listen: '127.0.0.1:443', token: [t]}
tunnels: ['tcp,127.0.0.1:53,a.test:53', 'tcp,127.0.0.1:5353,a.test:53']
";

type Opened = (Vec<u16>, String, Vec<(String, Vec<u16>)>, Vec<u16>);

fn opened(profile: &Profile) -> Opened {
    let general = &profile.general;
    let listeners = profile.inbounds.listeners.iter().map(|def| {
        let ports = def.binds.addrs().iter().map(SocketAddr::port).collect();
        (def.name.clone(), ports)
    });
    let tunnels = profile.inbounds.tunnels.iter();
    (
        vec![
            general.port,
            general.socks_port,
            general.mixed_port,
            general.redir_port,
            general.tproxy_port,
        ],
        profile.dns.listen.clone(),
        listeners.collect(),
        tunnels.map(|tunnel| tunnel.address.port()).collect(),
    )
}

fn listener(name: &str, ports: impl IntoIterator<Item = u16>) -> (String, Vec<u16>) {
    (name.to_owned(), ports.into_iter().collect())
}

fn privileged(profile: &Profile) -> Vec<Warning> {
    let mut found = profile.warnings();
    found.retain(|warning| warning.code() == "privileged_port");
    found
}

#[test]
fn android_opens_no_port_below_1024_and_says_so_at_info() {
    let profile = loaded(LOW_PORTS, Android);
    let some = (1024..=1030).chain([0, 8080]);
    assert_eq!(
        opened(&profile),
        (
            vec![0; 5],
            String::new(),
            vec![
                listener("low", []),
                listener("some", some),
                listener("DEFAULT-SHADOWSOCKS", [8443]),
                listener("DEFAULT-VMESS", []),
                listener("DEFAULT-TUIC", []),
            ],
            vec![5353],
        )
    );
    let found = privileged(&profile);
    let named: Vec<_> = found
        .iter()
        .map(|warning| {
            assert_eq!(warning.level(), Level::Info, "{warning:?}");
            let subject = warning.subject().map(|subject| subject.name.as_str());
            (warning.path(), warning.key().unwrap(), subject)
        })
        .collect();
    assert_eq!(
        named,
        [
            ("listeners[0]", "port", Some("low")),
            ("listeners[1]", "port", Some("some")),
            ("ss-config", "ss-config", None),
            ("vmess-config", "vmess-config", None),
            ("tuic-server", "tuic-server", None),
            ("port", "port", None),
            ("socks-port", "socks-port", None),
            ("mixed-port", "mixed-port", None),
            ("redir-port", "redir-port", None),
            ("tproxy-port", "tproxy-port", None),
            ("dns.listen", "dns.listen", None),
            ("tunnels[0]", "tunnels", None),
        ]
    );
    for warning in found {
        let says_dns = warning.message().contains("the TUN still answers DNS");
        assert_eq!(says_dns, warning.path() == "dns.listen", "{warning:?}");
    }
}

#[test]
fn a_desktop_opens_the_ports_the_profile_names() {
    let some = (1000..=1030).chain([443, 0, 8080]);
    for platform in DESKTOP {
        let profile = loaded(LOW_PORTS, *platform);
        assert_eq!(
            opened(&profile),
            (
                vec![80, 81, 1023, 83, 1],
                "0.0.0.0:53".to_owned(),
                vec![
                    listener("low", [80]),
                    listener("some", some.clone()),
                    listener("DEFAULT-SHADOWSOCKS", [443, 8443]),
                    listener("DEFAULT-VMESS", [443]),
                    listener("DEFAULT-TUIC", [443]),
                ],
                vec![53, 5353],
            ),
            "{platform:?}"
        );
        assert_eq!(privileged(&profile), [], "{platform:?}");
    }
}

#[test]
fn android_leaves_alone_what_it_can_open_and_what_is_off() {
    for text in [
        "port: 0\nmixed-port: 1024\n",
        "dns: {enable: true, listen: ':1024'}\n",
        "dns: {enable: true, listen: '127.0.0.1:0'}\n",
        "dns: {enable: false, listen: ':53'}\n",
        "listeners:\n  - {name: in, type: http, port: 1024}\n",
        "listeners:\n  - {name: in, type: http}\n",
        "tunnels: ['tcp,127.0.0.1:1024,a.test:53']\n",
    ] {
        assert_eq!(privileged(&loaded(text, Android)), [], "{text}");
    }
    for listen in [":53", "localhost:53", "[::]:53"] {
        let text = format!("dns: {{enable: true, listen: '{listen}'}}\n");
        assert_eq!(loaded(&text, Android).dns.listen, "", "{listen}");
    }
}

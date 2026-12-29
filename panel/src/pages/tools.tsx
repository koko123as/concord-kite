import { useEffect, useState } from 'preact/hooks';
import { EBPF_PRECHECK_NOTE, ebpfDiagnostics, getJson, localPlaneSetting, type WifiPolicyStatus, getText, post, postText, setToken, type UpdateCheck, type UpdatePart } from '../api';
import { refreshStatus, useRunning } from '../data';
import { back, go } from '../router';
import { run, runOr, setState, setTheme, toast, usePending, useStore, type ThemeMode } from '../store';
import { saveOptions, useOptions, useSettings } from '../settings';
import { Button, confirmDialog, Empty, inputDialog, ListItem, optionsSheet, Page, Section, Segmented, Spinner, SwitchItem } from '../ui/kit';
import { MODE_NAMES } from './dashboard';
import { Providers } from './proxies';
import { Access } from './access';
import { Logs } from './logs';
import { Requests, RulesView } from './requests';
import { Resources } from './resources';

// ---------------------------------------------------------------- tools list (FlClash's ToolsView)
export function Tools() {
  const st = useStore((s) => s.status);
  const logout = async () => {
    if (!(await confirmDialog({ title: '退出登录', message: '清除这个浏览器里保存的面板密码？', confirmText: '退出' }))) return;
    setToken('');
    setState({ auth: 'login', status: null });
  };
  return (
    <Page title="工具">
      <Section>
        <ListItem icon="requests" title="请求" chevron onClick={() => go('tools', 'requests')} />
        <ListItem icon="rule" title="规则" chevron onClick={() => go('tools', 'rules')} />
        <ListItem icon="resources" title="资源" chevron onClick={() => go('tools', 'resources')} />
        <ListItem icon="logs" title="日志" chevron onClick={() => go('tools', 'logs')} />
      </Section>
      <Section title="内核">
        <ListItem icon="key" title="网络" chevron onClick={() => go('tools', 'network')} />
        <ListItem icon="dns" title="DNS" chevron onClick={() => go('tools', 'dns')} />
        <ListItem icon="apps" title="访问控制" chevron onClick={() => go('tools', 'access')} />
        <ListItem icon="puzzle" title="覆写" chevron onClick={() => go('tools', 'override')} />
      </Section>
      <Section title="设置">
        <ListItem icon="brush" title="主题" chevron onClick={() => go('tools', 'theme')} />
        <ListItem icon="settings" title="常规" chevron onClick={() => go('tools', 'general')} />
        <ListItem icon="update" title="更新" chevron onClick={() => go('tools', 'update')} />
      </Section>
      <Section title="其他">
        <ListItem icon="activity" title="诊断" chevron onClick={() => go('tools', 'diag')} />
        <ListItem icon="shield" title="eBPF 诊断" chevron onClick={() => go('tools', 'ebpf')} />
        <ListItem icon="terminal" title="模块日志" chevron onClick={() => go('tools', 'modlogs')} />
        <ListItem icon="info" title="关于" value={st?.version?.replace(/^v[\d.]+\+\d+-/, '') || ''} chevron onClick={() => go('tools', 'about')} />
        <ListItem icon="logout" title="退出登录" onClick={logout} />
      </Section>
    </Page>
  );
}

// ---------------------------------------------------------------- setting rows
function useBool(k: string) {
  const { get, save, s } = useSettings();
  return { value: get(k) === '1', set: (v: boolean) => save(k, v ? '1' : '0'), ready: !!s };
}

function Bool(props: { k: string; title: string; sub?: string; icon?: string; disabled?: boolean }) {
  const b = useBool(props.k);
  const saving = usePending().includes('正在保存设置');
  return <SwitchItem icon={props.icon} title={props.title} subtitle={props.sub} value={b.value} onChange={b.set} disabled={!b.ready || saving || props.disabled} />;
}

function TextSetting(props: { k: string; title: string; icon?: string; sub?: string; hint?: string; validate?: (v: string) => string; mono?: boolean; multiline?: boolean; keepSpaces?: boolean }) {
  const { get, save, s } = useSettings();
  const v = get(props.k);
  const edit = async () => {
    const n = await inputDialog({ title: props.title, label: props.k, value: v, hint: props.hint, validate: props.validate, mono: props.mono, multiline: props.multiline });
    if (n === undefined || n.trim() === v) return;
    // keepSpaces: the spaces inside a quoted value are part of it (Wi-Fi names)
    save(props.k, props.keepSpaces ? n.trim() : n.trim().replace(/\s+/g, ' '));
  };
  return <ListItem icon={props.icon} title={props.title} subtitle={props.sub ?? (v || '（空）')} chevron disabled={!s} onClick={edit} />;
}

function IntSetting(props: { k: string; title: string; icon?: string; min: number; max: number; unit: string }) {
  const { get, save, s } = useSettings();
  const v = get(props.k);
  const edit = async () => {
    const n = await inputDialog({
      title: props.title,
      label: `${props.min}–${props.max} ${props.unit}`,
      value: v,
      validate: (x) => (!/^\d+$/.test(x) || Number(x) < props.min || Number(x) > props.max ? `要在 ${props.min} 到 ${props.max} 之间` : ''),
    });
    if (n === undefined || n === v) return;
    save(props.k, n);
  };
  return <ListItem icon={props.icon} title={props.title} value={v ? `${v} ${props.unit}` : ''} chevron disabled={!s} onClick={edit} />;
}

const ipv4list = (v: string) => (v.trim() && v.trim().split(/\s+/).every((x) => /^(\d{1,3}\.){3}\d{1,3}$/.test(x)) ? '' : '空格分隔的 IPv4 地址');
/** Rust char::is_whitespace (Unicode White_Space), as wifidirect.rs parse_ssids uses. */
const WS = /[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]/;
/** Wi-Fi name list (WIFI_BLACKLIST / WIFI_WHITELIST, settings.def type ssids), split exactly as
 * concordd wifidirect.rs::parse_ssids: whitespace separated; a word starting with a single quote
 * runs to a quote followed by whitespace or the end (so `Bob's` stays one word, `'' ` is empty and
 * dropped); null when that closing quote is missing. */
function parseSsids(raw: string): string[] | null {
  const c = Array.from(raw);
  const sp = (x: string | undefined) => x !== undefined && WS.test(x);
  const out: string[] = [];
  let i = 0;
  while (i < c.length) {
    if (sp(c[i])) {
      i++;
      continue;
    }
    let name: string;
    if (c[i] === "'") {
      const start = i + 1;
      let j = start;
      for (;;) {
        if (j >= c.length) return null;
        if (c[j] === "'" && (j + 1 === c.length || sp(c[j + 1]))) break;
        j++;
      }
      name = c.slice(start, j).join('');
      i = j + 1;
    } else {
      const start = i;
      while (i < c.length && !sp(c[i])) i++;
      name = c.slice(start, i).join('');
    }
    if (name) out.push(name);
  }
  return out;
}
const utf8len = (x: string) => new TextEncoder().encode(x).length;
/** concordd wifidirect.rs::validate: no " ` $ \ or control characters (Rust char::is_control =
 * Unicode Cc), at most 1024 bytes, quotes closed, every name at most 32 bytes. */
const ssids = (v: string) => {
  // eslint-disable-next-line no-control-regex
  if (/["`$\\\u0000-\u001f\u007f-\u009f]/.test(v)) return '含不允许的字符（引号、反引号、$、反斜杠或控制字符）';
  if (utf8len(v) > 1024) return '太长（最多 1024 字节）';
  const names = parseSsids(v);
  if (!names) return "单引号没有闭合（含空格的名称写成 'My Wi-Fi'）";
  const long = names.find((x) => utf8len(x) > 32);
  return long ? `「${long}」超过 32 字节，不是有效的 Wi-Fi 名称` : '';
};

// ---------------------------------------------------------------- network (eBPF inbound, schema 6)
// Keys: files/scripts/settings.def (schema 6). Layout follows NetProxy manager inbound / wifi pages:
// two paths (本机 local / 共享 shared), each with enabled, data plane, DNS mode, IPv6, bypass.
const DNS_OPTS = [
  { value: 'hijack', label: '劫持', sub: '所有 53 端口 DNS 交给核心' },
  { value: 'respect_policy', label: '遵循策略', sub: '只劫持会被接管的 DNS（实际模式为直连时临时关闭）' },
  { value: 'off', label: '关闭', sub: '不劫持 DNS' },
];
const LOCAL_PLANE_OPTS = [
  { value: 'socket_assign', label: 'socket_assign（推荐）', sub: 'TC 层直接分配给核心套接字' },
  { value: 'cgroup', label: 'cgroup', sub: '手动兼容选择，不会自动回退' },
];
const SHARED_PLANE_OPTS = [
  { value: 'socket_assign', label: 'socket_assign（推荐）', sub: 'TC 层直接分配给核心套接字' },
  { value: 'packet_rewrite', label: 'packet_rewrite', sub: '手动兼容选择，不会自动回退' },
];
const ROOT_OPTS = [
  { value: 'include', label: '接管', sub: 'Root（UID 0）进程也走代理；空白名单时只接管 Root' },
  { value: 'exclude', label: '排除', sub: 'Root 进程始终直连' },
  { value: 'default', label: '默认', sub: '不单独处理 Root，跟随分应用名单' },
];
const WIFI_MODE_OPTS = [
  { value: 'blacklist', label: '黑名单', sub: '连上名单里的 Wi-Fi 时切到直连' },
  { value: 'whitelist', label: '白名单', sub: '只有名单里的 Wi-Fi 保持代理，其余 Wi-Fi 切到直连' },
];

/** What the running core says about the cgroup socket hooks (status localPlane.state). */
export function localPlaneState(state: string): { ok: boolean; text: string } {
  if (state === 'active') return { ok: true, text: '已生效：本机流量由 cgroup 套接字钩子接管' };
  if (state.startsWith('failed')) {
    const why = state.replace(/^failed:?\s*/, '');
    return { ok: false, text: `cgroup 钩子挂载失败${why ? `：${why}` : ''}。本机流量没有被接管，不会自动回退；可改回 socket_assign` };
  }
  if (state === 'off') return { ok: false, text: '核心没有启用 cgroup 套接字钩子，本机流量没有被接管' };
  return { ok: true, text: '等待核心报告状态' };
}

/** 网络 → 本机 → cgroup 接管状态: shown only while the core runs, the local path is on and both the
 *  saved EBPF_LOCAL_DATA_PLANE and the status report say cgroup (socket_assign has no extra state). */
function LocalPlaneState() {
  const lp = useStore((st) => st.status?.localPlane);
  const running = useRunning();
  const { get } = useSettings();
  if (!running || !lp || lp.enabled === false || localPlaneSetting(lp) !== 'cgroup') return null;
  if (get('EBPF_LOCAL_ENABLED') !== '1' || get('EBPF_LOCAL_DATA_PLANE') !== 'cgroup') return null;
  const r = localPlaneState(lp.state);
  return <ListItem class={r.ok ? undefined : 'danger'} icon={r.ok ? 'check' : 'close'} title="cgroup 接管状态" subtitle={r.text} />;
}

/** status.wifiPolicy as one line: what concordd's last pass saw and did. */
export function wifiPolicyText(w: WifiPolicyStatus | null | undefined): string {
  if (!w) return '等待模块报告';
  if (!w.enabled) return '未开启';
  const list = w.mode === 'whitelist' ? '白名单' : '黑名单';
  const where = w.wifi === false ? '当前非 Wi-Fi 网络' : w.ssid ? `Wi-Fi「${w.ssid}」` : '当前 Wi-Fi（名称未知）';
  const act = w.active ? '实际模式已切到直连' : `使用默认模式${w.defaultMode ? `「${MODE_NAMES[w.defaultMode] || w.defaultMode}」` : ''}`;
  return `${list}：${where}，${act}${w.note ? `。${w.note}` : ''}`;
}

function WifiPolicyState() {
  const running = useRunning();
  const w = useStore((s) => s.status?.wifiPolicy);
  if (!running || w === undefined) return null;
  return <ListItem title="状态" subtitle={wifiPolicyText(w)} />;
}

/** An enum key of settings.def shown as one row with an options sheet. */
export function EnumSetting(props: { k: string; title: string; sub?: string; options: { value: string; label: string; sub?: string }[]; fallback: string; disabled?: boolean }) {
  const { get, save, s } = useSettings();
  const saving = usePending().includes('正在保存设置');
  const v = get(props.k) || props.fallback;
  const cur = props.options.find((o) => o.value === v);
  const pick = async () => {
    const n = await optionsSheet({ title: props.title, options: props.options, value: v });
    if (n && n !== v) save(props.k, n);
  };
  return <ListItem title={props.title} subtitle={props.sub} value={cur ? cur.label.replace('（推荐）', '') : v} chevron disabled={!s || saving || props.disabled} onClick={pick} />;
}

const cidrs = (v: string) => (v.trim().split(/\s+/).every((x) => /^[0-9A-Fa-f:.]+\/\d{1,3}$/.test(x)) ? '' : '空格分隔的 CIDR，例如 10.0.0.0/8 fd00::/8');
const ports = (v: string) => (v.trim().split(/\s+/).every((x) => /^\d{1,5}$/.test(x) && +x > 0 && +x < 65536) ? '' : '空格分隔的端口 1–65535');
const portRanges = (v: string) => (v.trim().split(/\s+/).every((x) => /^\d{1,5}:\d{1,5}$/.test(x)) ? '' : '空格分隔的端口范围，例如 1000:2000');
const macs = (v: string) => (v.trim().split(/\s+/).every((x) => /^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/.test(x)) ? '' : '空格分隔的 MAC 地址');
const exactIfaces = (v: string) => (/^[A-Za-z0-9._ -]+$/.test(v) ? '' : '空格分隔的网卡精确名（不支持通配），例如 wlan2');

function NetworkPage() {
  const { get } = useSettings();
  const localOn = get('EBPF_LOCAL_ENABLED') === '1';
  const sharedOn = get('EBPF_SHARED_ENABLED') === '1';
  return (
    <Page title="网络" sub>
      <Section title="本机" icon="shield" footer="本机应用的流量由核心内的 eBPF 入站接管；修改后重新生成配置并重载核心，已有连接可能中断。">
        <Bool k="EBPF_LOCAL_ENABLED" title="接管本机流量" />
        <EnumSetting k="EBPF_LOCAL_DATA_PLANE" title="数据面" options={LOCAL_PLANE_OPTS} fallback="socket_assign" disabled={!localOn} />
        <LocalPlaneState />
        <EnumSetting k="EBPF_LOCAL_DNS_MODE" title="DNS 模式" options={DNS_OPTS} fallback="respect_policy" disabled={!localOn} />
        <Bool k="EBPF_LOCAL_IPV6" title="IPv6" sub="同时接管 IPv6" disabled={!localOn} />
        <Bool k="EBPF_LOCAL_BYPASS_PRIVATE_ADDRESS" title="绕过私有地址" disabled={!localOn} />
        <Bool k="EBPF_LOCAL_BYPASS_CN" title="绕过中国大陆 IP" sub="在 eBPF 层直连 CN IP，不进核心" disabled={!localOn} />
        <EnumSetting k="ROOT_POLICY" title="Root 进程" options={ROOT_OPTS} fallback="include" disabled={!localOn} />
        <TextSetting k="EBPF_LOCAL_BYPASS_RULE_SET" title="额外绕过规则集" hint="空格分隔的 rule-providers 名（只取其中目的 IP CIDR）" mono />
        <TextSetting k="EBPF_LOCAL_BYPASS_EXCLUDE" title="绕过排除" hint="空格分隔的 CIDR：即使在绕过名单里也接管" validate={cidrs} mono />
        <TextSetting k="EBPF_LOCAL_BYPASS_PORT" title="绕过端口" validate={ports} mono />
        <TextSetting k="EBPF_LOCAL_BYPASS_PORT_RANGE" title="绕过端口范围" validate={portRanges} mono />
      </Section>
      <Section title="共享（热点 / USB）" icon="hotspot" footer="共享给其他设备的网络。关闭时保留全部偏好，运行时只写 enabled: false。">
        <Bool k="EBPF_SHARED_ENABLED" title="接管共享流量" />
        <TextSetting k="EBPF_SHARED_INTERFACE" title="共享网卡" hint="空格分隔的精确网卡名，不要填上网网卡 wlan0" validate={exactIfaces} mono />
        <Bool k="EBPF_SHARED_ALLOW_DEFAULT_UPSTREAM_INTERFACE" title="允许默认上联网卡" sub="共享网卡同时是默认出口时也接管" disabled={!sharedOn} />
        <EnumSetting k="EBPF_SHARED_DATA_PLANE" title="数据面" options={SHARED_PLANE_OPTS} fallback="socket_assign" disabled={!sharedOn} />
        <EnumSetting k="EBPF_SHARED_DNS_MODE" title="DNS 模式" options={DNS_OPTS} fallback="hijack" disabled={!sharedOn} />
        <Bool k="EBPF_SHARED_IPV6" title="IPv6" disabled={!sharedOn} />
        <Bool k="EBPF_SHARED_BYPASS_PRIVATE_ADDRESS" title="绕过私有地址" disabled={!sharedOn} />
        <Bool k="EBPF_SHARED_BYPASS_CN" title="绕过中国大陆 IP" disabled={!sharedOn} />
        <TextSetting k="EBPF_SHARED_BYPASS_RULE_SET" title="额外绕过规则集" hint="空格分隔的 rule-providers 名" mono />
        <TextSetting k="EBPF_SHARED_BYPASS_EXCLUDE" title="绕过排除" validate={cidrs} mono />
        <TextSetting k="EBPF_SHARED_INCLUDE_SOURCE_CIDR" title="只接管来源网段" validate={cidrs} mono />
        <TextSetting k="EBPF_SHARED_EXCLUDE_SOURCE_CIDR" title="排除来源网段" validate={cidrs} mono />
        <TextSetting k="EBPF_SHARED_INCLUDE_MAC_ADDRESS" title="只接管设备 MAC" validate={macs} mono />
        <TextSetting k="EBPF_SHARED_EXCLUDE_MAC_ADDRESS" title="排除设备 MAC" validate={macs} mono />
        <TextSetting k="EBPF_SHARED_BYPASS_PORT" title="绕过端口" validate={ports} mono />
        <TextSetting k="EBPF_SHARED_BYPASS_PORT_RANGE" title="绕过端口范围" validate={portRanges} mono />
      </Section>
      <Section title="IPv6" icon="ipv6">
        <Bool k="IPV6_FAKE" title="虚拟 IPv6" sub="实验性：没有 IPv6 的网络上建 concord6 虚拟网卡" />
        <Fake6Prefer />
      </Section>
      <Fake6Status />
      <WifiPolicySection />
      <Section title="上游 DNS" icon="dns" footer="核心使用的上游 DNS，这些地址始终直连。">
        <TextSetting k="DNS_UPSTREAMS" title="上游 DNS 地址" hint="空格分隔的 IPv4" validate={ipv4list} mono />
      </Section>
    </Page>
  );
}

/** Wi-Fi 自动切换 (contract §12.4, NetProxy wifi-policy): only changes the actual mode, never the
 *  default mode; the switch and the list mode are independent, turning it off keeps the lists. */
function WifiPolicySection() {
  const { get } = useSettings();
  const on = get('WIFI_POLICY_ENABLED') === '1';
  const white = get('WIFI_POLICY_MODE') === 'whitelist';
  return (
    <Section
      title="Wi-Fi 自动切换"
      icon="globe"
      footer="按当前默认出口判断：黑名单命中或白名单未命中时实际模式切到直连，否则用默认模式；离开后恢复。空黑名单不绕过任何 Wi-Fi，空白名单绕过所有 Wi-Fi。名称完整匹配，区分大小写与空格。Android 10 起未开启定位时系统可能隐藏 Wi-Fi 名称。"
    >
      <Bool k="WIFI_POLICY_ENABLED" title="启用" />
      <EnumSetting k="WIFI_POLICY_MODE" title="名单模式" options={WIFI_MODE_OPTS} fallback="blacklist" />
      {white ? (
        <TextSetting k="WIFI_WHITELIST" title="白名单" hint="空格分隔；名称里有空格时用单引号括起来" validate={ssids} keepSpaces />
      ) : (
        <TextSetting k="WIFI_BLACKLIST" title="黑名单" hint="空格分隔；名称里有空格时用单引号括起来" validate={ssids} keepSpaces />
      )}
      <Bool k="WIFI_PROXY_ON_NON_WIFI" title="非 Wi-Fi 时代理" sub="移动数据或有线网络下使用默认模式；关闭则切到直连" disabled={!on} />
      <WifiPolicyState />
    </Section>
  );
}

// ---------------------------------------------------------------- fake IPv6 (IPV6_FAKE)
const FAKE6_OPTS = [
  { value: 'ipv4', label: '优先 IPv4（推荐）', sub: '假地址 fd00:c0c0::1（ULA）：双栈网站走 IPv4，只有 IPv6 的网站仍走虚拟 IPv6' },
  { value: 'ipv6', label: '优先 IPv6', sub: '假地址 2001:db8:c0c0::1：应用优先用 IPv6（旧行为）' },
];

/** FlClash's "IPv6 优先级" tile: which fake address concord6 gets. Meaningful with IPV6_FAKE=1. */
function Fake6Prefer() {
  const { get, save, s } = useSettings();
  const saving = usePending().includes('正在保存设置');
  const on = get('IPV6_FAKE') === '1';
  const v = get('FAKE6_PREFER') || 'ipv4';
  const cur = FAKE6_OPTS.find((o) => o.value === v);
  const pick = async () => {
    const n = await optionsSheet({ title: 'IPv6 优先级 / 假 IPv6 地址类型', options: FAKE6_OPTS, value: v });
    if (n && n !== v) save('FAKE6_PREFER', n);
  };
  return (
    <ListItem
      title="IPv6 优先级"
      subtitle={on ? '假 IPv6 地址类型，修改后重新应用数据面' : '打开「虚拟 IPv6」后生效'}
      value={cur ? cur.label.replace('（推荐）', '') : v}
      chevron
      disabled={!s || !on || saving}
      onClick={pick}
    />
  );
}

function fake6State(st: string): string {
  if (!st) return '还没有状态（数据面未运行）';
  if (st === 'active') return '已生效';
  if (st.startsWith('failed')) return `失败：${st.replace(/^failed:?\s*/, '')}`;
  return `未生效：${st.replace(/^inactive:?\s*/, '') || st}`;
}

/** Read-only view of what the core applied for fake IPv6 (status API fake6). */
function Fake6Status() {
  const f = useStore((s) => s.status?.fake6);
  if (!f || !f.enabled) return null;
  const n = (x: number | null) => (x === null || x === undefined ? '—' : String(x));
  return (
    <Section title="虚拟 IPv6 状态" icon="activity" footer="fake6_drop 是没被接管、在虚拟网卡里丢掉的包，正常应为 0；redirected6 是交给核心的 IPv6 包。">
      <ListItem title="状态" subtitle={fake6State(f.state)} />
      <ListItem title="内核支持 dummy 网卡" value={f.dummyLink === null ? '未检测' : f.dummyLink ? '支持' : '不支持'} />
      <ListItem title="当前假地址" subtitle={f.address || '（未生效）'} value={f.configured && f.address && f.configured !== f.address ? `设置为 ${f.configured}，重新应用后生效` : undefined} />
      <ListItem title="带假默认路由的网络" subtitle={f.nets.length ? f.nets.join('，') : f.tables.length ? f.tables.join('，') : '无（都有真实 IPv6，或没有网络）'} />
      <ListItem title="fake6_drop" value={n(f.fake6Drop)} />
      <ListItem title="redirected6" value={n(f.redirected6)} />
    </Section>
  );
}

function DnsPage() {
  return (
    <Page title="DNS" sub>
      <Section footer="订阅里有可用的 dns 配置时使用它（和 FlClash 一样），否则使用内置 DNS。">
        <Bool k="SUB_DNS" title="使用订阅的 DNS" />
      </Section>
    </Page>
  );
}

// ---------------------------------------------------------------- override (core options + profile tuning)
function OverridePage() {
  const o = useOptions();
  const savingOpt = usePending().includes('正在保存覆写');
  const levels = ['silent', 'error', 'warning', 'info', 'debug'];
  const pickLevel = async () => {
    const v = await optionsSheet({ title: '日志等级', options: levels.map((l) => ({ value: l, label: l })), value: o?.LOG_LEVEL || 'info' });
    if (v && v !== o?.LOG_LEVEL) saveOptions({ LOG_LEVEL: v });
  };
  return (
    <Page title="覆写" sub>
      <Section title="常规" icon="settings">
        <ListItem title="日志等级" value={o?.LOG_LEVEL || 'info'} chevron disabled={!o} onClick={pickLevel} />
        <SwitchItem title="IPv6" subtitle="核心解析和连接 IPv6" value={o?.IPV6 === '1'} disabled={!o || savingOpt} onChange={(v) => saveOptions({ IPV6: v ? '1' : '0' })} />
        <SwitchItem title="域名嗅探" subtitle="从连接里识别域名（TLS / HTTP / QUIC）" value={o?.SNIFFER !== '0'} disabled={!o || savingOpt} onChange={(v) => saveOptions({ SNIFFER: v ? '1' : '0' })} />
      </Section>
      <Section title="省电" icon="battery" footer="修改后会重新生成并应用配置。">
        <Bool k="HEALTH_TUNE" title="健康检查优化" sub="url-test / fallback 组懒检查，并放宽检查间隔" />
        <IntSetting k="HEALTH_MIN_INTERVAL" title="最短检查间隔" min={60} max={86400} unit="秒" />
        <Bool k="KEEPALIVE_TUNE" title="保活优化" sub="减少 TCP 保活唤醒" />
      </Section>
      <Section title="节点" icon="layers">
        <Bool k="SKIP_BAD_NODES" title="跳过无效节点" sub="核心不认识的节点直接去掉，而不是整个配置失败" />
      </Section>
    </Page>
  );
}

// ---------------------------------------------------------------- general
function GeneralPage() {
  return (
    <Page title="常规" sub>
      <Section title="启动" icon="power">
        <Bool k="AUTO_START" title="开机自启" sub="KernelSU / Magisk 启动后自动启动核心" />
        <Bool k="WEB_AUTO_START" title="面板后台开机自启" sub="不启动核心时也能打开面板" />
        <Bool k="WATCHDOG" title="核心守护" sub="核心退出时自动重启" />
      </Section>
      <Section title="订阅" icon="profiles">
        <TextSetting k="SUB_UA" title="User-Agent" hint="下载订阅时使用" validate={(v) => (!v.trim() ? 'UA 不能为空' : /["`$\\]/.test(v) ? '含不允许的字符' : '')} />
        <Bool k="SUB_TLS_VERIFY" title="校验证书" sub="https 订阅只在证书有效时下载" />
      </Section>
    </Page>
  );
}

// ---------------------------------------------------------------- update (auto updates + module upgrade)
// The core ships with the module (upstream's pinned commit + the module's patches, static, with the
// eBPF data plane): `concordd update core` refuses upstream's own releases, so the core row only
// reports the check and the core is updated by upgrading the module.
const CORE_WITH_MODULE = '核心随模块发布（上游固定版本 + 模块补丁，内置 eBPF 数据面），升级模块即更新核心；上游发布的核心不能直接替换。';
function partText(p?: UpdatePart): string {
  if (!p) return '';
  if (p.error) return p.error + (p.detail ? `：${p.detail}` : '');
  return p.available ? `可更新：${p.installed} → ${p.latest}` : `已是最新（${p.installed || p.latest || ''}）`;
}
/** the core row: upstream's newer release is news, not an upgrade (it comes with a module update) */
function coreText(p?: UpdatePart): string {
  if (!p) return '';
  if (p.error || !p.available) return partText(p);
  return `当前 ${p.installed}，上游已发布 ${p.latest}（随模块更新）`;
}

// the last check / diagnosis outlives the page (it can finish while another page is open)
type Kept<T> = { value: T | null; error: string };
const keptCheck: Kept<UpdateCheck> = { value: null, error: '' };
const keptDiag: Kept<string> = { value: null, error: '' };
const keptL = new Set<() => void>();
function useKept() {
  const [, bump] = useState(0);
  useEffect(() => {
    const l = () => bump((n) => n + 1);
    keptL.add(l);
    return () => {
      keptL.delete(l);
    };
  }, []);
}
async function keep<T>(k: Kept<T>, label: string, fn: () => Promise<T>) {
  k.error = '';
  keptL.forEach((l) => l());
  const r = await runOr(label, fn);
  if (r.ok) k.value = r.value;
  else {
    k.value = null;
    k.error = r.error;
  }
  keptL.forEach((l) => l());
}

function UpdatePage() {
  const pending = usePending();
  useKept();
  const chk = keptCheck.value;
  const err = keptCheck.error;
  const checking = pending.includes('正在检查更新');
  const check = () => (checking ? Promise.resolve() : keep(keptCheck, '正在检查更新', () => getJson<UpdateCheck>('update', { op: 'check' })));
  const upgrading = pending.includes('正在升级模块');
  const upgrade = async () => {
    if (!(await confirmDialog({ title: '升级模块', message: '下载新版模块并安装（核心随模块更新），重启手机后生效。', confirmText: '升级' }))) return;
    const r = await run('正在升级模块', () => post('update', { op: 'module' }));
    if (r?.ok) toast(r.message || '完成', 'success');
    refreshStatus();
    check();
  };
  // each row says its own result: a part that failed shows its reason, the other its version; when
  // the whole check failed both rows say so (the reason, from the daemon, is in the bar below)
  const sub = (p?: UpdatePart, first = false, text = partText) =>
    checking ? '检查中…' : err ? '检查失败（原因见下方）' : text(p) || (chk ? '没有结果' : first ? '点「检查更新」' : '—');
  const failed = !!err || !!chk?.module?.error || !!chk?.core?.error;
  return (
    <Page title="更新" sub>
      <Section title="自动更新" icon="clock">
        <Bool k="SUB_AUTO_UPDATE" title="自动更新订阅" sub="按每个配置的更新间隔下载" />
        <Bool k="GEO_AUTO_UPDATE" title="自动更新 Geo 数据" sub="Country.mmdb / GeoSite.dat（sha256 校验）" />
        <IntSetting k="GEO_UPDATE_HOURS" title="Geo 更新间隔" min={6} max={168} unit="小时" />
      </Section>
      <Section title="版本" icon="update" footer={CORE_WITH_MODULE} trailing={<Button kind="text" onClick={check} disabled={checking}>{checking ? '检查中…' : failed ? '重试' : '检查更新'}</Button>}>
        <ListItem title="模块" subtitle={sub(chk?.module || undefined, true)} trailing={chk?.module?.available ? <Button onClick={upgrade} disabled={upgrading}>升级</Button> : undefined} />
        <ListItem title="核心" subtitle={sub(chk?.core || undefined, false, coreText)} />
      </Section>
      <Section title="网络" icon="globe">
        <Bool k="UPDATE_VIA_CORE" title="检查更新 / 升级经核心" sub="开：核心运行时经核心的本机入站（按规则和所选节点）访问 GitHub；关：直连" />
      </Section>
      {err && !checking && (
        <div class="op-error gap-top" role="alert">
          <span>{err}</span>
          <button class="op-retry" onClick={check}>
            重试
          </button>
        </div>
      )}
    </Page>
  );
}

// ---------------------------------------------------------------- theme (local to this browser)
function ThemePage() {
  const theme = useStore((s) => s.theme);
  return (
    <Page title="主题" sub>
      <Section title="主题模式" icon="sun">
        {(
          [
            ['auto', '自动'],
            ['light', '浅色'],
            ['dark', '深色'],
          ] as [ThemeMode, string][]
        ).map(([v, l]) => (
          <ListItem key={v} class="no-lead" title={l} checked={theme === v} onClick={() => setTheme(v)} />
        ))}
      </Section>
    </Page>
  );
}

// ---------------------------------------------------------------- diagnostics / module logs / about
function DiagPage() {
  useKept();
  const text = keptDiag.value || '';
  const err = keptDiag.error;
  const running = usePending().includes('正在诊断');
  const runDiag = () => (running ? Promise.resolve() : keep(keptDiag, '正在诊断', () => postText('diag')));
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      toast('已复制', 'success');
    } catch {
      toast('复制失败', 'error');
    }
  };
  return (
    <Page title="诊断" sub actions={text ? [{ icon: 'copy', label: '复制', onClick: copy }] : []}>
      <Section footer="检查核心、数据面、DNS 和网络连通性（每项有时限，整份报告最多约 1 分钟），结果同时保存在 /sdcard/concord-diag.txt。">
        <ListItem icon="activity" title={running ? '正在诊断…' : err ? '重新诊断' : '运行诊断'} trailing={running ? <Spinner size={22} /> : undefined} onClick={runDiag} disabled={running} chevron={!running} />
      </Section>
      {err && !running && (
        <div class="op-error gap-top" role="alert">
          <span>诊断失败：{err}</span>
          <button class="op-retry" onClick={runDiag}>
            重试
          </button>
        </div>
      )}
      {text && !running && <pre class="pre gap-top">{text}</pre>}
    </Page>
  );
}

// ---------------------------------------------------------------- eBPF capability diagnosis
function EbpfProbePage() {
  const [text, setText] = useState('');
  const [err, setErr] = useState('');
  const running = usePending().includes('正在检测 eBPF');
  const probe = async () => {
    setErr('');
    const v = await runOr('正在检测 eBPF', () => ebpfDiagnostics());
    if (v.ok) setText(v.value);
    else setErr(v.error);
  };
  useEffect(() => {
    probe();
  }, []);
  return (
    <Page title="eBPF 诊断" sub actions={[{ icon: 'sync', label: '重新检测', onClick: () => !running && probe() }]}>
      <Section footer={EBPF_PRECHECK_NOTE}>
        {running && !text && <ListItem title="正在检测…" trailing={<Spinner size={22} />} />}
      </Section>
      {err && !running && (
        <div class="op-error gap-top" role="alert">
          <span>eBPF 诊断失败：{err}</span>
          <button class="op-retry" onClick={probe}>
            重试
          </button>
        </div>
      )}
      {text && <pre class="mono diag-text">{text}</pre>}
    </Page>
  );
}

function ModuleLogsPage() {
  const [f, setF] = useState<'service' | 'core' | 'web'>('service');
  const [text, setText] = useState<string | null>(null);
  const load = () => {
    setText(null);
    getText('logs', { f, n: 500 })
      .then(setText)
      .catch((e) => (setText(''), toast(e.message, 'error')));
  };
  useEffect(load, [f]);
  return (
    <Page title="模块日志" sub actions={[{ icon: 'sync', label: '刷新', onClick: load }]}>
      <Segmented
        value={f}
        onChange={setF}
        options={[
          { value: 'service', label: '模块' },
          { value: 'core', label: '核心' },
          { value: 'web', label: '面板' },
        ]}
      />
      <div class="gap-top">{text === null ? <div class="loading-full"><Spinner size={32} /></div> : text ? <pre class="pre">{text}</pre> : <Empty icon="logs" title="暂无日志" />}</div>
    </Page>
  );
}

function AboutPage() {
  const st = useStore((s) => s.status);
  const running = useRunning();
  const { s } = useSettings();
  const pending = usePending();
  const coreOp = async (op: 'restart') => {
    const r = await run('正在重启核心', () => post('core', { op }));
    if (r?.ok) toast('核心已重启', 'success');
    refreshStatus();
  };
  const apply = async () => {
    const r = await run('正在应用配置', () => post('apply'));
    if (r?.ok) toast(r.apply?.message || '已应用', r.apply && /^ERROR/.test(r.apply.state) ? 'error' : 'success');
    refreshStatus();
  };
  return (
    <Page title="关于" sub>
      <Section>
        <ListItem title="Concord TProxy" subtitle={st?.version || ''} />
        <ListItem title="核心" value={running ? `运行中 · pid ${st?.pid}` : '未运行'} />
        <ListItem title="核心守护" value={st?.watchdog?.startsWith('running') ? '运行中' : '已停止'} />
        <ListItem title="自动更新" value={st?.updater?.startsWith('running') ? '运行中' : '已停止'} />
      </Section>
      <Section title="操作" icon="terminal">
        <ListItem icon="restart" title={pending.includes('正在重启核心') ? '正在重启核心…' : '重启核心'} disabled={!running || pending.some((p) => ['正在启动', '正在停止', '正在重启核心'].includes(p))} onClick={() => coreOp('restart')} />
        <ListItem icon="sync" title={pending.includes('正在应用配置') ? '正在应用配置…' : '重新生成并应用配置'} disabled={pending.includes('正在应用配置')} onClick={apply} />
      </Section>
      <Section title="固定参数" icon="lock" footer="这些值只能在 settings.ini 里修改。">
        {s ? Object.entries(s.readonly).map(([k, v]) => <ListItem key={k} class="no-lead" title={k} value={v} />) : <ListItem title="加载中…" />}
      </Section>
    </Page>
  );
}

export function ToolPage(props: { page: string; arg: string }) {
  switch (props.page) {
    case 'requests':
      return <Requests />;
    case 'rules':
      return <RulesView />;
    case 'resources':
      return <Resources />;
    case 'logs':
      return <Logs />;
    case 'network':
      return <NetworkPage />;
    case 'dns':
      return <DnsPage />;
    case 'access':
      return <Access />;
    case 'override':
      return <OverridePage />;
    case 'general':
      return <GeneralPage />;
    case 'update':
      return <UpdatePage />;
    case 'theme':
      return <ThemePage />;
    case 'diag':
      return <DiagPage />;
    case 'ebpf':
      return <EbpfProbePage />;
    case 'modlogs':
      return <ModuleLogsPage />;
    case 'about':
      return <AboutPage />;
    case 'providers':
      return <Providers />;
  }
  back();
  return null;
}

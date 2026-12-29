import { useEffect, useState } from 'preact/hooks';
import { getJson, getText, post, postText, setToken, type CnDirectStatus, type EbpfProbe, type UpdateCheck, type WifiDirectStatus, type UpdatePart } from '../api';
import { getEbpf } from '../clash';
import { refreshStatus, useMode, useRunning } from '../data';
import { back, go } from '../router';
import { run, runOr, setState, setTheme, toast, usePending, useStore, type ThemeMode } from '../store';
import { saveOptions, useOptions, useSettings } from '../settings';
import { Button, confirmDialog, Empty, inputDialog, ListItem, optionsSheet, Page, Section, Segmented, Spinner, SwitchItem } from '../ui/kit';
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
/** WIFI_DIRECT_SSIDS split into names, as concordd's wifidirect.rs parse_ssids: separated by
 * spaces, a name with spaces between single quotes (a quote opens a name only at the start of a
 * word and closes it only before a space or the end, so `Bob's` stays one word); null when a
 * quote is left open. */
function parseSsids(raw: string): string[] | null {
  const out: string[] = [];
  let i = 0;
  const sp = (c: string | undefined) => c !== undefined && /\s/.test(c);
  while (i < raw.length) {
    if (sp(raw[i])) {
      i++;
      continue;
    }
    let name: string;
    if (raw[i] === "'") {
      let j = i + 1;
      while (j < raw.length && !(raw[j] === "'" && (j + 1 === raw.length || sp(raw[j + 1])))) j++;
      if (j >= raw.length) return null;
      name = raw.slice(i + 1, j);
      i = j + 1;
    } else {
      const s0 = i;
      while (i < raw.length && !sp(raw[i])) i++;
      name = raw.slice(s0, i);
    }
    if (name) out.push(name);
  }
  return out;
}
const ssids = (v: string) => {
  if (/["`$\\]/.test(v)) return '不能有双引号、反引号、$ 或反斜杠';
  const names = parseSsids(v);
  if (!names) return "单引号没有闭合（含空格的名称写成 'My Wi-Fi'）";
  return names.some((x) => new TextEncoder().encode(x).length > 32) ? '每个名称最多 32 字节' : '';
};
const ifaces = (v: string) => (/^[A-Za-z0-9+._ -]+$/.test(v) ? '' : '只能有字母、数字和 + . _ -');

// ---------------------------------------------------------------- network (eBPF data plane)
function NetworkPage() {
  const st = useStore((s) => s.status);
  const ign = st?.ebpfIgnored?.trim();
  return (
    <Page title="网络" sub>
      <Section title="数据面" icon="shield" footer="透明代理由核心内的 tc eBPF 数据面接管，修改后会重新生成配置并重新应用数据面。">
        <ListItem title="数据面" value="eBPF" subtitle={st?.dataplaneActive ? `当前：${st.dataplaneActive}` : undefined} />
        {ign && <ListItem title="未按设置生效" subtitle={ign.split('\n').join('；')} />}
      </Section>
      <Section title="热点" icon="hotspot">
        <Bool k="PROXY_HOTSPOT" title="代理热点 / USB 共享" sub="让共享网络的设备也走代理" />
        <TextSetting k="HOTSPOT_IFACES" title="共享网卡" hint="末尾 + 表示前缀，例如 ap+；不要填 Wi-Fi 上网网卡 wlan0" validate={ifaces} mono />
      </Section>
      <Section title="IPv6" icon="ipv6">
        <Bool k="IPV6_TPROXY" title="IPv6 透明代理" sub="应用的 IPv6 也交给核心（会重启核心）" />
        <Bool k="IPV6_FAKE" title="虚拟 IPv6" sub="实验性：没有 IPv6 的网络上建 concord6 虚拟网卡（需要 IPv6 透明代理）" />
        <Fake6Prefer />
        <Bool k="BLOCK_IPV6" title="阻止 IPv6" sub="没被接管的 IPv6 快速失败，让应用改用 IPv4" />
      </Section>
      <Fake6Status />
      <CnDirectSection />
      <LocalPlaneSection />
      <Section title="Wi-Fi 自动直连" icon="globe" footer="连上名单里的 Wi-Fi 时核心切到直连模式，离开后恢复原来的模式；期间手动改过模式就不再自动切换，直到离开这个 Wi-Fi。Android 10 起未开启定位时系统可能隐藏 Wi-Fi 名称。">
        <TextSetting k="WIFI_DIRECT_SSIDS" title="Wi-Fi 名称" hint="空格分隔，留空关闭；名称里有空格时用单引号括起来，例如 Home 'My Cafe 5G'" validate={ssids} keepSpaces />
        <WifiDirectState />
      </Section>
      <Section title="上游 DNS" icon="dns" footer="核心使用的上游 DNS，这些地址始终直连。">
        <TextSetting k="DNS_UPSTREAMS" title="上游 DNS 地址" hint="空格分隔的 IPv4" validate={ipv4list} mono />
      </Section>
    </Page>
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

// ---------------------------------------------------------------- eBPF CN direct (EBPF_DIRECT_CN)
const CN_OPTS = [
  { value: '0', label: '关闭', sub: '国内 IP 照常交给核心按规则分流' },
  { value: '1', label: '严格（推荐）', sub: '规则里 GEOIP,CN,DIRECT 之前没有可能把国内 IP 分到代理的规则时才生效，结果和核心一致' },
  { value: '2', label: '宽松', sub: '不看规则：国内 IP 总在 eBPF 层直连，不进核心；之前的规则对国内 IP 不再生效，全局模式也覆盖不了' },
];
const CN_MODE: Record<string, CnDirectStatus['mode']> = { '0': 'off', '1': 'strict', '2': 'loose' };

/** the mode the last generation used ('off' / 'strict' / 'loose'); older modules only say enabled */
const cnMode = (c: CnDirectStatus) => c.mode ?? (c.enabled ? 'strict' : 'off');

function cnDirectText(v: string, c: CnDirectStatus | null | undefined): string {
  const on = v !== '0';
  if (!c) return on ? '重新生成配置后显示' : '还没有生成过配置';
  if (cnMode(c) !== CN_MODE[v]) return on ? '已修改，重新生成配置后生效' : '已关闭，重新生成配置后生效';
  if (cnMode(c) === 'loose') return '已生效（宽松）：国内 IP 总在 eBPF 层直连，不经过核心';
  if (c.active) return '已生效：国内 IP 在 eBPF 层直连';
  if (!c.gateOk) return `${on ? '未生效' : '打开后也不会生效'}：${c.reason}`;
  return on ? '未生效' : '规则顺序满足条件，打开后生效';
}

/** 网络 → 国内直连: the three-way EBPF_DIRECT_CN choice (like Fake6Prefer), what the last
 * generation decided (status API cnDirect) and, in loose mode, the rules it overrides. */
/** Loose mode's warnings hold rule lines (「第 N 条规则…」), a 「另有 K 条…」 line for the rules
 *  past the list's cap, and notes that are no rule (the profile's mode, no GEOIP,CN,DIRECT):
 *  the title counts the rules, not the lines. */
function overriddenRules(warnings: string[]): number {
  let n = 0;
  for (const w of warnings) {
    if (w.startsWith('第 ')) n += 1;
    const m = /^另有 (\d+) 条/.exec(w);
    if (m) n += Number(m[1]);
  }
  return n;
}

function overriddenTitle(warnings: string[]): string {
  const n = overriddenRules(warnings);
  return n > 0 ? `被覆盖的规则（${n}）` : `注意事项（${warnings.length}）`;
}

/** Whether the running core applies direct-cn now (GET /ebpf config.direct-cn), read while `on`
 *  (strict mode, core in global mode); null when unknown (not asked, older core, request failed).
 *  Read once more after a moment: PATCH /configs reloads the core's data plane asynchronously. */
function useCoreDirectCn(on: boolean): boolean | null {
  const [v, setV] = useState<boolean | null>(null);
  useEffect(() => {
    setV(null);
    if (!on) return;
    let live = true;
    const read = () =>
      getEbpf()
        .then((e) => {
          const d = e?.config?.['direct-cn'];
          if (live) setV(typeof d === 'boolean' ? d : null);
        })
        .catch(() => {
          if (live) setV(null);
        });
    read();
    const t = setTimeout(read, 2500);
    return () => {
      live = false;
      clearTimeout(t);
    };
  }, [on]);
  return v;
}

function CnDirectSection() {
  const { get, save, s } = useSettings();
  const saving = usePending().includes('正在保存设置');
  const c = useStore((st) => st.status?.cnDirect);
  const raw = get('EBPF_DIRECT_CN') || '0';
  const v = CN_MODE[raw] ? raw : '0';
  const cur = CN_OPTS.find((o) => o.value === v);
  const pick = async () => {
    const n = await optionsSheet({ title: '国内 IP 直连', options: CN_OPTS, value: v });
    if (n && n !== v) save('EBPF_DIRECT_CN', n);
  };
  const loose = v === '2';
  const warnings = c && cnMode(c) === 'loose' ? (c.warnings ?? []) : [];
  const running = useRunning();
  const { mode: coreMode } = useMode();
  // strict mode is decided at generation for rule mode; a mode switched at run time (panel, other
  // clients) does not regenerate, but the section carries direct-cn-modes: [rule, direct] and the
  // core turns direct-cn off in global mode (F3-1); GET /ebpf says what the core actually applied
  const strictGlobal = !!(running && c && cnMode(c) === 'strict' && c.active && coreMode === 'global');
  const coreCn = useCoreDirectCn(strictGlobal);
  const uidRules = c && c.active ? (c.uidRules ?? []) : [];
  return (
    <Section
      title="国内直连"
      icon="globe"
      footer={
        loose
          ? '宽松：参考 NetProxy 的 geoip/cn 提前绕过。国内 IP 不进核心、不查规则；全局模式下国内 IP 仍直连。修改后重新生成配置。'
          : '实验性：国内 IPv4 / IPv6 在 eBPF 层直连，不经过核心。严格模式只在规则顺序满足时生效；修改后重新生成配置。'
      }
    >
      <ListItem title="国内 IP 直连" subtitle={cur ? cur.sub : undefined} value={cur ? cur.label.replace('（推荐）', '') : v} chevron disabled={!s || saving} onClick={pick} />
      <ListItem title="状态" subtitle={cnDirectText(v, c)} />
      {strictGlobal && coreCn === true && <ListItem icon="close" title="当前是全局模式" subtitle="核心仍在 eBPF 层直连国内 IP（GET /ebpf：direct-cn 开），与全局模式不一致，可能是核心还没重载完或核心版本过旧。要国内 IP 也走代理，请关闭国内直连。" />}
      {strictGlobal && coreCn !== true && <ListItem title="当前是全局模式" subtitle={`${coreCn === false ? '核心已暂停国内直连' : '严格档在全局模式下由核心暂停国内直连'}，国内 IP 也走核心；切回规则模式后自动恢复。`} />}
      {uidRules.length > 0 && <ListItem title={`按应用交给核心的规则（${uidRules.length} 条，${c?.excludeUids ?? 0} 个 uid）`} subtitle={<>{uidRules.map((r) => <div key={r.index} class="cn-warning">{`第 ${r.index} 条「${r.rule}」`}</div>)}</>} />}
      {loose && <ListItem title="全局模式" subtitle="全局模式下国内 IP 仍直连（eBPF 层先放行，核心的模式管不到）" />}
      {loose && warnings.length > 0 && <ListItem title={overriddenTitle(warnings)} subtitle={<>{warnings.map((w, i) => <div key={i} class="cn-warning">{w}</div>)}</>} />}
      {loose && c && cnMode(c) === 'loose' && warnings.length === 0 && <ListItem title="被覆盖的规则" subtitle="没有：GEOIP,CN,DIRECT 之前没有会改变国内 IP 去向的规则" />}
    </Section>
  );
}

// ---------------------------------------------------------------- local plane (EBPF_LOCAL_PLANE)
const PLANE_OPTS = [
  { value: 'tc', label: 'tc（推荐）', sub: '每个包在上行网卡出口判定，兼容性最好' },
  { value: 'cgroup', label: 'cgroup（实验性）', sub: '在 connect() / sendmsg() 时用 cgroup v2 套接字钩子判定；需要 Linux 5.7+ 和 cgroup v2，能力不足时核心不启动，不自动回退 tc' },
];

/** 网络 → 本机接管方式: EBPF_LOCAL_PLANE (saving it restarts the core; the start's eBPF
 * preflight refuses cgroup when the kernel lacks it, see 工具 → eBPF 诊断). */
/** What the running core says about the cgroup socket hooks (status localPlane.state). */
function localPlaneState(state: string): { ok: boolean; text: string } {
  if (state === 'active') return { ok: true, text: '已生效：本机流量由 cgroup 套接字钩子接管' };
  if (state.startsWith('failed')) {
    const why = state.replace(/^failed:?\s*/, '');
    return { ok: false, text: `cgroup 钩子挂载失败${why ? `：${why}` : ''}。本机流量没有被接管；可改回 tc` };
  }
  if (state === 'off') return { ok: false, text: '核心没有启用 cgroup 套接字钩子，本机流量没有被接管' };
  return { ok: true, text: '等待核心报告状态' };
}

function LocalPlaneSection() {
  const lp = useStore((st) => st.status?.localPlane);
  const running = useRunning();
  const { get, save, s } = useSettings();
  const saving = usePending().includes('正在保存设置');
  const v = get('EBPF_LOCAL_PLANE') === 'cgroup' ? 'cgroup' : 'tc';
  const cur = PLANE_OPTS.find((o) => o.value === v);
  const pick = async () => {
    const n = await optionsSheet({ title: '本机接管方式', options: PLANE_OPTS, value: v });
    if (n && n !== v) save('EBPF_LOCAL_PLANE', n);
  };
  return (
    <Section title="本机接管方式" icon="shield" footer="修改后核心重启；切换会中断现有连接。热点 / USB 共享客户端始终走 tc。先在「工具 → eBPF 诊断」确认 cgroup 套接字钩子可用。">
      <ListItem title="本机接管方式" subtitle={cur ? cur.sub : undefined} value={cur ? cur.label.replace('（推荐）', '').replace('（实验性）', '') : v} chevron disabled={!s || saving} onClick={pick} />
      {running && lp && lp.setting === 'cgroup' && (() => {
        const r = localPlaneState(lp.state);
        return <ListItem icon={r.ok ? 'check' : 'close'} title="cgroup 接管状态" subtitle={<span class={r.ok ? undefined : 'cn-warning'}>{r.text}</span>} />;
      })()}
    </Section>
  );
}

// ---------------------------------------------------------------- Wi-Fi auto direct (WIFI_DIRECT_SSIDS)
function wifiDirectText(w: WifiDirectStatus | null | undefined): string {
  if (!w || !w.enabled) return '未开启';
  if (w.error) return `切换失败：${w.error}`;
  if (!w.checkedAt) return '等待检测（核心运行时检测）';
  if (w.wifi && !w.ssid) return w.note || '读不到 Wi-Fi 名称';
  const net = w.wifi ? `当前 Wi-Fi「${w.ssid}」` : '当前不是 Wi-Fi';
  if (w.active) return `${net}，已自动切到直连（离开后恢复 ${w.prevMode || 'rule'}）`;
  if (w.manual) return `${net}，模式已被手动修改，离开这个 Wi-Fi 前不自动切换`;
  if (w.matched) return `${net}，在名单里（核心已是直连）`;
  return `${net}，不在名单里`;
}

/** Read-only: what the daemon saw and did (status API wifiDirect). */
function WifiDirectState() {
  const w = useStore((s) => s.status?.wifiDirect);
  return <ListItem title="状态" subtitle={wifiDirectText(w)} />;
}

function DnsPage() {
  return (
    <Page title="DNS" sub>
      <Section footer="关闭时 DNS 交给系统，核心靠嗅探（TLS SNI / HTTP Host / QUIC）识别域名。">
        <Bool k="DNS_HIJACK" title="接管 DNS" sub="把手机的 DNS（53 端口）交给核心的 fake-ip DNS" />
      </Section>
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
  const [r, setR] = useState<EbpfProbe | null>(null);
  const [err, setErr] = useState('');
  const running = usePending().includes('正在检测 eBPF');
  const probe = async () => {
    setErr('');
    const v = await runOr('正在检测 eBPF', () => getJson<EbpfProbe>('ebpf_probe'));
    if (v.ok) setR(v.value);
    else setErr(v.error);
  };
  useEffect(() => {
    probe();
  }, []);
  return (
    <Page title="eBPF 诊断" sub actions={[{ icon: 'sync', label: '重新检测', onClick: () => !running && probe() }]}>
      <Section footer="检查这台设备的内核能否运行 eBPF 数据面（TC 接管、直连表、cgroup 钩子、BTF）。只检查内核能力，实际接管以核心启动日志为准；缺少必要能力时模块不会启动，也不会自动换用其他接管方式。">
        {running && !r && <ListItem title="正在检测…" trailing={<Spinner size={22} />} />}
        {r && <ListItem icon={r.ok ? 'check' : 'close'} title={r.conclusion} subtitle={r.kernel ? `内核 ${r.kernel} · 本机接管方式 ${r.plane}` : undefined} />}
      </Section>
      {err && !running && (
        <div class="op-error gap-top" role="alert">
          <span>eBPF 诊断失败：{err}</span>
          <button class="op-retry" onClick={probe}>
            重试
          </button>
        </div>
      )}
      {r && r.reasons.length > 0 && (
        <Section title="原因" icon="info">
          {r.reasons.map((x) => (
            <ListItem key={x} class="no-lead" title={x} />
          ))}
        </Section>
      )}
      {r && (
        <Section title="检查项" icon="activity">
          {r.items.map((i) => (
            <ListItem
              key={i.key}
              class="no-lead"
              title={i.title}
              value={i.ok ? '通过' : i.required ? '缺少（必要）' : '不可用'}
              subtitle={i.ok ? i.detail : `${i.detail}；建议：${i.advice}`}
            />
          ))}
        </Section>
      )}
      {r && r.warnings.length > 0 && (
        <Section title="注意事项">
          {r.warnings.map((x) => (
            <ListItem key={x} class="no-lead" title={x} />
          ))}
        </Section>
      )}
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

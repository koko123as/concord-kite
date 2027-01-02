import { useState } from 'preact/hooks';
import { applyFailed, type WifiPolicyStatus, post, runLimitFor } from '../api';
import { setCoreMode as setMode } from '../api';
import {
  orderedGroups,
  profilesErr,
  refreshMode,
  refreshProfiles,
  refreshStatus,
  setCoreModeLocal,
  useLive,
  useMode,
  useProfiles,
  useProxies,
  useRunning,
} from '../data';
import { bytes, bytesParts, daysLeft, speedParts } from '../fmt';
import { go, switchTab } from '../router';
import { getState, run, runOr, toast, usePending, useStore } from '../store';
import { Icon } from '../ui/icons';
import { GroupIcon } from '../ui/groupicon';
import { Card, Chip, IconButton, InfoHeader, Page, Progress, Segmented, Spinner } from '../ui/kit';

// ---------------------------------------------------------------- status (FlClash's current outbound card)
// No exit address: concordd's exit lookup through the core (a=exitip) was deleted in b3 (NetProxy has
// none, MIGRATION.md); the card shows the core state, the saved DNS modes and the profile.
const DNS_NAMES: Record<string, string> = { hijack: '劫持', respect_policy: '遵循策略', off: '关闭' };
/** status.dnsMode as one line: 本机 / 共享 saved EBPF_*_DNS_MODE ('—' when the module does not say). */
export function dnsModeText(d: { local: string; shared: string } | undefined): string {
  if (!d) return '—';
  const n = (v: string) => DNS_NAMES[v] || v || '—';
  return `本机 ${n(d.local)} · 共享 ${n(d.shared)}`;
}

/** Whether status.lastError reports a listener the core did not start or a server that failed
 * (concordd service.rs listener_faults: `listener <name> is not started: …`, `Start <x> server
 * error: …`, written to run/last_error as is or as `监听器没有启动：…`). Only the error card's title
 * reads it, and only while the core is stopped (a start that failed on its listeners). While the
 * core runs, the same text is what an apply / reload / rollback the core refused left behind, with
 * the running profile put back (review §251): the core is fine, so the badge stays 运行中 and the
 * card says 上次错误. */
export function listenerFault(lastError: string | undefined | null): boolean {
  const e = lastError || '';
  return /监听器没有启动/.test(e) || /(^|\n|: )listener \S+ is not started: /.test(e) || /(^|\n|: )Start \S+ server error: /.test(e);
}

/** N-5: run/last_error of a core stopped because the profile put back after a failed apply /
 * rollback / reload did not start its listeners either: `<what>失败，核心已停止：…` (concordd
 * service.rs stopped_error, what: 应用 / 回滚 / 重载). The stop is named after what caused it, not
 * 启动失败: the files were restored, the core's runtime is what stopped. */
const STOP_CAUSE = /^(应用|回滚|重载)失败，核心已停止：/;
export function stopCause(lastError: string | undefined | null): string {
  const m = STOP_CAUSE.exec(lastError || '');
  return m ? m[1] : '';
}

/** R1 (r12): the core had to be killed (concordd supervisor::FORCED_TEXT / CLEANUP_PAUSED, NetProxy
 * ErrForcedTermination): it is not started again until the device reboots */
export function forcedKill(lastError: string | undefined | null): boolean {
  return /核心已强制终止|核心在应用配置时被强制终止/.test(lastError || '');
}

/** The error card's title (N-5): what stopped the core first, then a start that failed on its
 * listeners, else the last error of a core that runs */
export function errorTitle(lastError: string, running: boolean, unreachable = false): string {
  if (unreachable) return '无法连接模块';
  const what = stopCause(lastError);
  if (what) return `${what}失败，核心已停止`;
  if (!running && forcedKill(lastError)) return '核心已强制终止';
  if (!running && listenerFault(lastError)) return '启动失败';
  return '上次错误';
}

/** The status badge of a core that is not running (N-5): 已停止 when an apply / rollback / reload
 * or a forced kill stopped it (the files are restored, the runtime is what is down), 启动失败 for
 * any other error, 未运行 without one */
export function stoppedBadge(lastError: string | undefined | null): '已停止' | '启动失败' | '异常退出' | '未运行' {
  if (!lastError) return '未运行';
  if (stopCause(lastError) || forcedKill(lastError)) return '已停止';
  // r14 A1-5: a running core that exited by itself (supervisor.rs on_exit 「核心意外退出（状态 N）…」)
  // did not fail to start; NetProxy calls that state failed / 服务异常 (service/control.go:131-136
  // 「sing-box 进程已退出」, dashboard_service_failed), not 服务启动失败
  if (/核心意外退出/.test(lastError)) return '异常退出';
  return '启动失败';
}

/** A soft 8-lobed cookie, the shape FlClash's start button takes while running. */
function cookiePath(r = 50, lobes = 8, depth = 0.08): string {
  const pts: string[] = [];
  for (let i = 0; i <= 96; i++) {
    const a = (i / 96) * Math.PI * 2;
    const rr = r * (1 - depth + depth * Math.cos(lobes * a));
    pts.push(`${(50 + rr * Math.cos(a)).toFixed(2)},${(50 + rr * Math.sin(a)).toFixed(2)}`);
  }
  return `M${pts.join('L')}Z`;
}
const COOKIE = cookiePath();
const BLOB = cookiePath(48, 5, 0.12);

/** the module actions that start / stop the core (one at a time) */
const CORE_OPS = ['正在启动', '正在停止', '正在重启核心'];
/** A1-6: the busy marker of an outbound mode switch (store.ts run / runOr) */
const MODE_OP = '正在切换模式';

function StatusCard() {
  const st = useStore((s) => s.status);
  const pending = usePending();
  const running = !!st?.running;
  const [opErr, setOpErr] = useState('');
  const failed = !running && !!st?.lastError;
  const coreBusy = pending.some((p) => CORE_OPS.includes(p));
  const toggle = async () => {
    // A1-11: the store's pending list, not the render's coreBusy: a second click in the same frame
    // (before the disabled button re-renders) would POST core again and come back 409 as 启动失败
    if (getState().pending.some((p) => CORE_OPS.includes(p))) return;
    const op = running ? 'stop' : 'start';
    setOpErr('');
    const r = await runOr(op === 'start' ? '正在启动' : '正在停止', () => post('core', { op }), runLimitFor('core', { op }));
    // what the daemon really did, whatever the answer was
    await refreshStatus();
    if (r.ok && r.value?.ok) toast(op === 'start' ? '已启动' : '已停止', 'success');
    else if (!r.ok) {
      const msg = `${op === 'start' ? '启动' : '停止'}失败：${r.error}`;
      setOpErr(msg);
      toast(msg, 'error');
    }
  };
  return (
    <Card class="status-card span2">
      <svg class="status-blob" viewBox="0 0 100 100" aria-hidden="true">
        <path d={BLOB} fill="currentColor" />
      </svg>
      <InfoHeader
        icon="status"
        title="状态"
        badge={
          running ? (
            <Chip tone="success" dot>
              运行中
            </Chip>
          ) : failed ? (
            <Chip tone="error" dot>
              {stoppedBadge(st?.lastError)}
            </Chip>
          ) : (
            <Chip>未运行</Chip>
          )
        }
      />
      <div class="status-body">
        <div class="status-info">
          <div class="status-ip">
            <span class="status-flag">
              <Icon name="globe" size={22} />
            </span>
            <span class="status-big">Concord</span>
          </div>
          <div class="status-chips">
            <Chip tone={running ? 'success' : 'plain'}>eBPF</Chip>
          </div>
        </div>
        <button class={`power ${coreBusy ? 'busy' : ''}`} aria-label={running ? '停止' : '启动'} aria-busy={coreBusy} disabled={coreBusy} onClick={toggle}>
          {running ? (
            <svg class="shape" viewBox="0 0 100 100" aria-hidden="true">
              <path d={COOKIE} fill="currentColor" />
            </svg>
          ) : (
            <>
              <span class="power-halo" />
              <span class="power-core" />
            </>
          )}
          {coreBusy ? <Spinner size={30} /> : <Icon name={running ? 'pause' : 'power'} />}
        </button>
      </div>
      {opErr && !coreBusy && (
        <div class="op-error" role="alert">
          <span>{opErr}</span>
          <button class="op-retry" onClick={toggle}>
            重试
          </button>
        </div>
      )}
      <div class="status-meta">
        <div>
          <div class="meta-label">配置</div>
          <div class="meta-value">{st?.currentName || '—'}</div>
        </div>
        <div style={{ minWidth: 0 }}>
          <div class="meta-label">DNS</div>
          <div class="meta-value">{dnsModeText(st?.dnsMode)}</div>
        </div>
      </div>
    </Card>
  );
}

// ---------------------------------------------------------------- network speed
function Spark(props: { data: number[] }) {
  const d = props.data;
  const max = Math.max(1, ...d);
  const w = 100;
  const h = 40;
  const pts = d.map((v, i) => [(i / (d.length - 1)) * w, h - 4 - (v / max) * (h - 10)]);
  let line = `M${pts[0][0]},${pts[0][1]}`;
  for (let i = 1; i < pts.length; i++) {
    const [x0, y0] = pts[i - 1];
    const [x1, y1] = pts[i];
    const mx = (x0 + x1) / 2;
    line += ` C${mx},${y0} ${mx},${y1} ${x1},${y1}`;
  }
  return (
    <svg class="spark" viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" aria-hidden="true">
      <path d={`${line} L${w},${h} L0,${h} Z`} fill="currentColor" opacity="0.16" />
      <path d={line} fill="none" stroke="currentColor" stroke-width="1.6" vector-effect="non-scaling-stroke" />
    </svg>
  );
}

function SpeedCard() {
  const l = useLive();
  const [uv, uu] = speedParts(l.up);
  const [dv, du] = speedParts(l.down);
  return (
    <Card class="span2">
      <InfoHeader icon="speed" title="网络速度" />
      <div class="speed-blocks">
        <div class="speed-block">
          <span class="speed-label">
            <Icon name="up" size={16} />
            上传
          </span>
          <span class="figure">
            {uv}
            <small>{uu}</small>
          </span>
          <span class="speed-total">总计 {bytes(l.upTotal)}</span>
          <Spark data={l.upHist} />
        </div>
        <div class="speed-block">
          <span class="speed-label">
            <Icon name="down" size={16} />
            下载
          </span>
          <span class="figure">
            {dv}
            <small>{du}</small>
          </span>
          <span class="speed-total">总计 {bytes(l.downTotal)}</span>
          <Spark data={l.downHist} />
        </div>
      </div>
    </Card>
  );
}

// ---------------------------------------------------------------- outbound mode
export const MODE_NAMES: Record<string, string> = { rule: '规则', global: '全局', direct: '直连' };

/** Where the mode came from, when the Wi-Fi policy (optional status wifiPolicy) switched it to
 * direct; '' when concordd does not report it or the policy is not acting. */
export function modeSource(mode: string, w: WifiPolicyStatus | null | undefined): string {
  if (!w || !w.enabled || !w.active || mode !== 'direct') return '';
  const on = w.wifi === false ? '当前非 Wi-Fi 网络' : w.ssid ? `Wi-Fi「${w.ssid}」` : '当前 Wi-Fi';
  const back = w.defaultMode || '';
  const tail = back ? `，离开后恢复「${MODE_NAMES[back] || back}」` : '';
  return `由 Wi-Fi 自动切换设为直连：${on}${tail}。`;
}

function ModeCard() {
  const running = useRunning();
  const { mode: cur, error } = useMode();
  const mode = cur || 'rule';
  const note = modeSource(mode, useStore((s) => s.status?.wifiPolicy));
  const pending = usePending();
  const change = async (m: string) => {
    // A1-1: a click on the highlighted mode is no change (Segmented fires on it too): it would
    // save that mode as the default one (a=mode POST saves the default, NetProxy
    // host/mode.go::ApplyMode), e.g. 直连 shown while the Wi-Fi policy keeps the core direct
    if (m === mode) return;
    // A1-7: also while the core is stopped, as NetProxy (CatalogDashboardContent.kt:229 enables the
    // mode whatever the service state; host/mode.go ApplyMode saves it and returns when the core
    // is not running; concordd a=mode answers how:"saved")
    // A1-6: one switch at a time, not while the core starts / stops (the daemon's state lock
    // would answer the second one 409 after 20 s and put the highlight back to a stale value)
    if (getState().pending.some((p) => p === MODE_OP || CORE_OPS.includes(p))) return;
    const prev = mode;
    setCoreModeLocal(m);
    const res = await runOr(MODE_OP, () => setMode(m), runLimitFor('mode', { mode: m }, true, 1));
    if (res.ok) {
      const r = res.value;
      // A1-1: the POST saves the default mode; the core is brought to the actual one, which the
      // Wi-Fi policy keeps direct on a network it bypasses (mode.rs actual_for; NetProxy
      // ApplyMode answers the runtime_mode beside the saved mode). Say so instead of letting the
      // highlight jump back to 直连 with no word.
      const actual = r?.actualMode || '';
      if (actual && actual !== m) toast(`已把默认模式设为「${MODE_NAMES[m] || m}」；当前网络由 Wi-Fi 自动切换保持「${MODE_NAMES[actual] || actual}」，离开后生效`, 'info');
      else toast('出站模式已切换', 'success');
    } else {
      setCoreModeLocal(prev);
      toast(`切换出站模式失败：${res.error}`, 'error');
    }
    await refreshMode();
  };
  const busy = pending.includes(MODE_OP);
  const locked = busy || pending.some((p) => CORE_OPS.includes(p));
  return (
    <Card class="mode-card span2">
      <InfoHeader icon="outbound" title="出站模式" badge={busy ? <Spinner size={18} /> : undefined} />
      <Segmented
        stacked
        disabled={locked}
        value={mode}
        onChange={change}
        options={[
          { value: 'rule', label: '规则', icon: 'rule' },
          { value: 'global', label: '全局', icon: 'globe' },
          { value: 'direct', label: '直连', icon: 'direct' },
        ]}
      />
      {running && note && (
        <div class="mode-note">
          <Icon name="globe" size={16} />
          <span>{note}</span>
        </div>
      )}
      {running && error && (
        <div class="op-error" role="alert">
          <span>{error}</span>
          <button class="op-retry" onClick={() => refreshMode()}>
            重试
          </button>
        </div>
      )}
    </Card>
  );
}

// ---------------------------------------------------------------- profile
function ProfileCard() {
  const { profiles } = useProfiles();
  const updating = usePending().includes('正在更新配置');
  const cur = profiles.find((p) => p.current);
  const ui = cur?.userinfo;
  const used = ui ? ui.upload + ui.download : 0;
  const update = async () => {
    if (!cur) return;
    const r = await run('正在更新配置', () => post('profile_update', { id: cur.id }), runLimitFor('profile_update', { id: cur.id }));
    // the update of the current profile is applied; r13 #1: an apply that did not keep it is put
    // back and answered as an error (run() shows it), so an ok answer is an update in force
    if (r?.ok) toast(r.apply?.message || (applyFailed(r.apply) ? '应用失败' : '已更新'), applyFailed(r.apply) ? 'error' : 'success');
    refreshProfiles();
  };
  return (
    <Card class="span2">
      <InfoHeader icon="profiles" title="配置">
        {cur?.type === 'url' && <IconButton icon="sync" label="更新" spin={updating} disabled={updating} onClick={update} />}
        <IconButton icon="chevronRight" label="配置" onClick={() => switchTab('profiles')} />
      </InfoHeader>
      {!cur && profilesErr() ? (
        <div class="usage-line">
          <span class="error-text">{profilesErr()}</span>
          <button class="btn btn-text" onClick={() => refreshProfiles()}>
            重试
          </button>
        </div>
      ) : cur ? (
        <>
          <div class="profile-card-name">
            <b>{cur.name}</b>
            {ui?.expire ? <span>{daysLeft(ui.expire) > 0 ? `剩余 ${daysLeft(ui.expire)} 天` : '已过期'}</span> : <span>{cur.type === 'url' ? '远程' : '本地'}</span>}
          </div>
          {ui && ui.total > 0 ? (
            <>
              <div class="usage-line">
                <span>
                  <b>{Math.round((used / ui.total) * 100)}%</b> 已用
                </span>
                <span>
                  {bytes(used)} / {bytes(ui.total)}
                </span>
              </div>
              <Progress value={used / ui.total} />
            </>
          ) : (
            <div class="usage-line">
              <span>{cur.mode === 'full' ? '完整配置' : '仅节点'}</span>
            </div>
          )}
        </>
      ) : (
        <div class="usage-line">
          <span>还没有配置</span>
          <button class="btn btn-text" onClick={() => switchTab('profiles')}>
            添加配置
          </button>
        </div>
      )}
    </Card>
  );
}

// ---------------------------------------------------------------- proxy groups
function GroupsCard() {
  const running = useRunning();
  const { proxies, error } = useProxies();
  const { mode } = useMode();
  // global mode routes everything through GLOBAL: show it first, as the proxies page does
  const groups = mode === 'global' && proxies.GLOBAL ? [proxies.GLOBAL, ...orderedGroups(proxies)] : orderedGroups(proxies);
  return (
    <Card class="span2">
      <InfoHeader icon="layers" title="策略组">
        {running && <Chip>{groups.length}</Chip>}
        <IconButton icon="chevronRight" label="代理" onClick={() => switchTab('proxies')} />
      </InfoHeader>
      <div class="mini-rows">
        {!running && <div class="muted small">核心没有运行</div>}
        {running && error && <div class="error-text small">{error}</div>}
        {groups.slice(0, 4).map((g) => (
          <button key={g.name} class="mini-row" onClick={() => switchTab('proxies')}>
            <GroupIcon name={g.name} icon={g.icon} />
            <span class="mini-main">
              <b>{g.name}</b>
              <span>{g.now || g.type}</span>
            </span>
          </button>
        ))}
      </div>
    </Card>
  );
}

// ---------------------------------------------------------------- memory / connections
function MemoryCard() {
  const l = useLive();
  const [v, u] = bytesParts(l.memory);
  return (
    <Card>
      <InfoHeader icon="memory" title="内存信息" />
      <div class="figure" style={{ marginTop: '12px' }}>
        {l.memory ? v : '—'}
        {l.memory ? <small>{u}</small> : null}
      </div>
      <div class="mem-bar">
        <i style={{ width: l.memory ? `${Math.min(90, Math.max(6, (l.memory / (256 * 1024 * 1024)) * 100))}%` : '0' }} />
        <i />
      </div>
      <div class="speed-total">核心占用</div>
    </Card>
  );
}

function ConnCard() {
  const l = useLive();
  return (
    <Card onClick={() => go('tools', 'requests')}>
      <InfoHeader icon="requests" title="连接">
        <Icon name="chevronRight" size={20} />
      </InfoHeader>
      <div class="figure" style={{ marginTop: '12px' }}>
        {l.conns}
        <small>个</small>
      </div>
      <div class="speed-total" style={{ marginTop: '18px' }}>
        ↑ {bytes(l.upTotal)} · ↓ {bytes(l.downTotal)}
      </div>
    </Card>
  );
}

/** Errors longer than this many characters (or with more lines) start folded to four lines. */
const ERROR_FOLD = 160;
export function errorFolds(msg: string): boolean {
  return msg.length > ERROR_FOLD || msg.split('\n').length > 4;
}

function ErrorCard() {
  const st = useStore((s) => s.status);
  const se = useStore((s) => s.statusError);
  const running = !!st?.running;
  const msg = se || st?.lastError || '';
  const [open, setOpen] = useState(false);
  if (!msg) return null;
  const title = errorTitle(msg, running, !!se);
  const folds = errorFolds(msg);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(msg);
      toast('已复制', 'success');
    } catch {
      toast('复制失败', 'error');
    }
  };
  return (
    <Card class="error-card span4">
      <InfoHeader icon="info" title={title}>
        <IconButton icon="copy" label="复制错误" onClick={copy} />
        <IconButton icon="chevronRight" label="诊断" onClick={() => go('tools', 'diag')} />
      </InfoHeader>
      <div class={`error-text ${folds && !open ? 'folded' : ''}`}>{msg}</div>
      {folds && (
        <div class="error-actions">
          <button class="btn btn-text error-toggle" aria-expanded={open} onClick={() => setOpen(!open)}>
            {open ? '收起' : '展开全部'}
          </button>
        </div>
      )}
    </Card>
  );
}

export function Dashboard() {
  return (
    <Page title="仪表盘">
      <div class="dash">
        <ErrorCard />
        <StatusCard />
        <SpeedCard />
        <ModeCard />
        <ProfileCard />
        <GroupsCard />
        <div class="grid2 span2">
          <MemoryCard />
          <ConnCard />
        </div>
      </div>
    </Page>
  );
}

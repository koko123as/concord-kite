import { useEffect, useState } from 'preact/hooks';
import { post } from '../api';
import { getConfigs, setMode } from '../clash';
import { orderedGroups, refreshProfiles, refreshStatus, useLive, useProfiles, useProxies, useRunning } from '../data';
import { bytes, bytesParts, daysLeft, speedParts } from '../fmt';
import { go, switchTab } from '../router';
import { run, runOr, toast, usePending, useStore } from '../store';
import { Icon } from '../ui/icons';
import { GroupIcon } from '../ui/groupicon';
import { Card, Chip, IconButton, InfoHeader, Page, Progress, Segmented, Spinner } from '../ui/kit';

// ---------------------------------------------------------------- status (FlClash's current outbound card)
interface IpInfo {
  ip: string;
  country?: string;
  city?: string;
  org?: string;
}

let ipCache: { at: number; running: boolean; info: IpInfo | null } | null = null;

async function lookupIp(running: boolean): Promise<IpInfo | null> {
  if (ipCache && ipCache.running === running && Date.now() - ipCache.at < 120000) return ipCache.info;
  let info: IpInfo | null = null;
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 6000);
  try {
    const r = await fetch('https://ipinfo.io/json', { signal: ctl.signal, cache: 'no-store' });
    if (r.ok) {
      const j = await r.json();
      if (j?.ip) info = { ip: j.ip, country: j.country, city: j.city, org: typeof j.org === 'string' ? j.org.replace(/^AS\d+\s+/, '') : undefined };
    }
  } catch {
    info = null;
  } finally {
    clearTimeout(t);
  }
  ipCache = { at: Date.now(), running, info };
  return info;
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

function StatusCard() {
  const st = useStore((s) => s.status);
  const pending = usePending();
  const running = !!st?.running;
  const [opErr, setOpErr] = useState('');
  const [ip, setIp] = useState<IpInfo | null>(ipCache?.info || null);
  useEffect(() => {
    let live = true;
    lookupIp(running).then((i) => live && setIp(i));
    return () => {
      live = false;
    };
  }, [running]);
  const failed = !running && !!st?.lastError;
  const coreBusy = pending.some((p) => CORE_OPS.includes(p));
  const toggle = async () => {
    if (coreBusy) return;
    const op = running ? 'stop' : 'start';
    setOpErr('');
    const r = await runOr(op === 'start' ? '正在启动' : '正在停止', () => post('core', { op }));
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
              启动失败
            </Chip>
          ) : (
            <Chip>未运行</Chip>
          )
        }
      />
      <div class="status-body">
        <div class="status-info">
          <div class="status-ip">
            <span class="status-flag">{ip?.country || <Icon name="globe" size={22} />}</span>
            <span class="status-big">{ip?.ip || (running ? '—' : 'Concord')}</span>
          </div>
          <div class="status-chips">
            {ip?.city && <Chip>{ip.city}</Chip>}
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
          <div class="meta-label">组织</div>
          <div class="meta-value">{ip?.org || '—'}</div>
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
function ModeCard() {
  const running = useRunning();
  const [mode, setM] = useState('rule');
  useEffect(() => {
    if (!running) return;
    getConfigs()
      .then((c) => c?.mode && setM(String(c.mode).toLowerCase()))
      .catch(() => {});
  }, [running]);
  const change = async (m: string) => {
    const prev = mode;
    setM(m);
    try {
      await setMode(m);
    } catch (e) {
      setM(prev);
      toast(e instanceof Error ? e.message : String(e), 'error');
    }
  };
  return (
    <Card class="mode-card span2">
      <InfoHeader icon="outbound" title="出站模式" />
      <Segmented
        stacked
        disabled={!running}
        value={mode}
        onChange={change}
        options={[
          { value: 'rule', label: '规则', icon: 'rule' },
          { value: 'global', label: '全局', icon: 'globe' },
          { value: 'direct', label: '直连', icon: 'direct' },
        ]}
      />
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
    const r = await run('正在更新配置', () => post('profile_update', { id: cur.id }));
    if (r?.ok) toast(r.apply?.message || '已更新', 'success');
    refreshProfiles();
  };
  return (
    <Card class="span2">
      <InfoHeader icon="profiles" title="配置">
        {cur?.type === 'url' && <IconButton icon="sync" label="更新" spin={updating} disabled={updating} onClick={update} />}
        <IconButton icon="chevronRight" label="配置" onClick={() => switchTab('profiles')} />
      </InfoHeader>
      {cur ? (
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
  const { proxies } = useProxies();
  const groups = orderedGroups(proxies);
  return (
    <Card class="span2">
      <InfoHeader icon="layers" title="策略组">
        {running && <Chip>{groups.length}</Chip>}
        <IconButton icon="chevronRight" label="代理" onClick={() => switchTab('proxies')} />
      </InfoHeader>
      <div class="mini-rows">
        {!running && <div class="muted small">核心没有运行</div>}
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

function ErrorCard() {
  const st = useStore((s) => s.status);
  const se = useStore((s) => s.statusError);
  const msg = se || st?.lastError || '';
  const ign = st?.ebpfIgnored || '';
  if (!msg && !ign) return null;
  return (
    <Card class="error-card span4">
      <InfoHeader icon="info" title={se ? '无法连接模块' : msg ? '上次错误' : '部分设置未生效'}>
        <IconButton icon="chevronRight" label="诊断" onClick={() => go('tools', 'diag')} />
      </InfoHeader>
      <div class="error-text">{msg || ign.split('\n').join('；')}</div>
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

import { useEffect, useMemo, useState } from 'preact/hooks';
import { closeAllConnections, closeConnection, type Conn, type ConnSnapshot, getRules, type Rule, stream } from '../clash';
import { useRunning } from '../data';
import { bytes, duration } from '../fmt';
import { toast } from '../store';
import { Chip, confirmDialog, DialogBox, Empty, IconButton, ListItem, Page, SearchField, Section, Segmented, Spinner, Button } from '../ui/kit';
import { openSheet, SheetHeader } from '../ui/kit';

function host(c: Conn): string {
  const m = c.metadata;
  const h = m.host || m.sniffHost || m.destinationIP;
  return `${h}${m.destinationPort ? ':' + m.destinationPort : ''}`;
}

function Detail(props: { c: Conn; close: () => void }) {
  const c = props.c;
  const m = c.metadata;
  const rows: [string, string][] = [
    ['目标', host(c)],
    ['网络', `${m.network.toUpperCase()} · ${m.type}`],
    ['来源', `${m.sourceIP}:${m.sourcePort}`],
    ['目标 IP', m.destinationIP || '—'],
    ['应用', m.process || (m.uid !== undefined ? `uid ${m.uid}` : '—')],
    ['规则', c.rulePayload ? `${c.rule}(${c.rulePayload})` : c.rule],
    ['链路', [...c.chains].reverse().join(' → ')],
    ['上传', bytes(c.upload)],
    ['下载', bytes(c.download)],
    ['时长', duration(Date.now() - Date.parse(c.start))],
  ];
  const kill = async () => {
    try {
      await closeConnection(c.id);
      toast('已关闭', 'success');
      props.close();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), 'error');
    }
  };
  return (
    <>
      <SheetHeader title="连接详情" onClose={props.close} action={<Button kind="danger" onClick={kill}>关闭</Button>} />
      <div class="sheet-body">
        <div class="card">
          <dl class="kv" style={{ margin: 0 }}>
            {rows.map(([k, v]) => (
              <>
                <dt key={k + 'k'}>{k}</dt>
                <dd key={k + 'v'}>{v}</dd>
              </>
            ))}
          </dl>
        </div>
      </div>
    </>
  );
}

export function Requests() {
  const running = useRunning();
  const [snap, setSnap] = useState<ConnSnapshot | null>(null);
  const [closed, setClosed] = useState<Conn[]>([]);
  const [tab, setTab] = useState<'active' | 'closed'>('active');
  const [q, setQ] = useState('');
  const [paused, setPaused] = useState(false);
  useEffect(() => {
    if (!running || paused) return;
    let prev: Conn[] = [];
    return stream<ConnSnapshot>('/connections?interval=1000', (d) => {
      const now = d.connections || [];
      const ids = new Set(now.map((c) => c.id));
      const gone = prev.filter((c) => !ids.has(c.id));
      if (gone.length) setClosed((x) => [...gone, ...x].slice(0, 200));
      prev = now;
      setSnap(d);
    });
  }, [running, paused]);
  const list = tab === 'active' ? snap?.connections || [] : closed;
  const shown = useMemo(() => {
    const s = q.toLowerCase();
    const l = s ? list.filter((c) => `${host(c)} ${c.metadata.process || ''} ${c.chains.join(' ')} ${c.rule}`.toLowerCase().includes(s)) : list;
    return [...l].sort((a, b) => Date.parse(b.start) - Date.parse(a.start));
  }, [list, q]);
  const closeAll = async () => {
    if (!(await confirmDialog({ title: '关闭连接', message: '关闭全部活动连接？', confirmText: '关闭', destructive: true }))) return;
    try {
      await closeAllConnections();
      toast('已关闭全部连接', 'success');
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), 'error');
    }
  };
  return (
    <Page
      title="请求"
      sub
      actions={
        running
          ? [
              { icon: paused ? 'play' : 'pause', label: paused ? '继续' : '暂停', onClick: () => setPaused(!paused) },
              { icon: 'trash', label: '关闭全部', onClick: closeAll },
            ]
          : []
      }
    >
      {!running ? (
        <Empty icon="requests" title="核心没有运行" />
      ) : (
        <>
          <div class="toolbar">
            <SearchField value={q} onInput={setQ} placeholder="搜索主机、应用、节点" />
          </div>
          <Segmented
            value={tab}
            onChange={setTab}
            options={[
              { value: 'active', label: `活动 ${snap?.connections?.length || 0}` },
              { value: 'closed', label: `已关闭 ${closed.length}` },
            ]}
          />
          <p class="counter gap-top">
            ↑ {bytes(snap?.uploadTotal)} · ↓ {bytes(snap?.downloadTotal)}
          </p>
          {snap === null ? (
            <div class="loading-full">
              <Spinner size={32} />
            </div>
          ) : !shown.length ? (
            <Empty icon="requests" title="暂无数据" />
          ) : (
            <div class="stack">
              {shown.slice(0, 300).map((c) => (
                <button key={c.id} class="conn pressable" onClick={() => openSheet((cl) => <Detail c={c} close={cl} />)}>
                  <span class="conn-top">
                    <span class="conn-host">{host(c)}</span>
                    {tab === 'active' && (
                      <IconButton
                        icon="close"
                        label="关闭连接"
                        size={18}
                        onClick={() => closeConnection(c.id).catch((e) => toast(e.message, 'error'))}
                      />
                    )}
                  </span>
                  <span class="conn-meta">
                    <Chip>{c.metadata.network.toUpperCase()}</Chip>
                    <Chip tone="primary">{c.chains[0] || 'DIRECT'}</Chip>
                    <span class="conn-line">{c.metadata.process || c.rule}</span>
                  </span>
                  <span class="conn-line">
                    ↑ {bytes(c.upload)} ↓ {bytes(c.download)} · {duration(Date.now() - Date.parse(c.start))}
                  </span>
                </button>
              ))}
            </div>
          )}
        </>
      )}
    </Page>
  );
}

// ---------------------------------------------------------------- runtime rules (the core's /rules)
export function RulesView() {
  const running = useRunning();
  const [rules, setRules] = useState<Rule[] | null>(null);
  const [q, setQ] = useState('');
  useEffect(() => {
    if (running)
      getRules()
        .then((r) => setRules(r.rules || []))
        .catch((e) => (setRules([]), toast(e.message, 'error')));
  }, [running]);
  const s = q.toLowerCase();
  const shown = (rules || []).filter((r) => !s || `${r.type} ${r.payload} ${r.proxy}`.toLowerCase().includes(s));
  return (
    <Page title="规则" sub>
      {!running ? (
        <Empty icon="rule" title="核心没有运行" />
      ) : rules === null ? (
        <div class="loading-full">
          <Spinner size={32} />
        </div>
      ) : (
        <>
          <div class="toolbar">
            <SearchField value={q} onInput={setQ} placeholder="搜索规则" />
          </div>
          <p class="counter">
            {shown.length} / {rules.length} 条
          </p>
          {shown.length ? (
            <Section>
              {shown.slice(0, 500).map((r, i) => (
                <ListItem key={i} class="no-lead" title={r.payload || r.type} subtitle={`${r.type} → ${r.proxy}${r.size && r.size > 0 ? ` · ${r.size}` : ''}`} />
              ))}
            </Section>
          ) : (
            <Empty icon="rule" title="暂无数据" />
          )}
        </>
      )}
    </Page>
  );
}

export { DialogBox };

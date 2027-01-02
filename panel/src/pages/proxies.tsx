import { useEffect, useState } from 'preact/hooks';
import { post, runLimitFor } from '../api';
import {
  CoreError,
  getProxyProviders,
  groupDelay,
  healthcheckProvider,
  lastDelay,
  proxyDelay,
  type Proxy,
  type ProxyProvider,
  selectProxy,
  updateProxyProvider,
} from '../clash';
import { coreKey, orderedGroups, patchProxy, refreshProxies, refreshStatus, useCoreKey, useMode, useProxies, useRunning } from '../data';
import { ago, bytes } from '../fmt';
import { go } from '../router';
import { run, toast } from '../store';
import { Icon } from '../ui/icons';
import { GroupIcon } from '../ui/groupicon';
import { Button, Chip, Empty, IconButton, ListItem, optionsSheet, Page, SearchField, Section, SelectionBadge, Spinner } from '../ui/kit';

const OPEN_KEY = 'concord/proxies-open';
function loadOpen(): string[] {
  try {
    return JSON.parse(localStorage.getItem(OPEN_KEY) || '[]');
  } catch {
    return [];
  }
}

// r14 A5R-10: how members are ordered, remembered (NetProxy PolicyScreen.kt:96 preference "sort",
// 305-310 默认 / 名称 / 协议 / 延迟, 368-376 displayMembers)
const SORT_KEY = 'concord/proxies-sort';
type Sort = 'default' | 'name' | 'type' | 'delay';
const SORTS: { value: Sort; label: string }[] = [
  { value: 'default', label: '默认' },
  { value: 'name', label: '名称' },
  { value: 'type', label: '协议' },
  { value: 'delay', label: '延迟' },
];
function loadSort(): Sort {
  try {
    const v = localStorage.getItem(SORT_KEY);
    return SORTS.some((s) => s.value === v) ? (v as Sort) : 'default';
  } catch {
    return 'default';
  }
}
/** the config's order (default); by lower-cased name; by protocol then name; by the delay shown,
 * nodes without one (untested, failed, not testable) last. Ties keep the config's order. */
function sortMembers(list: string[], sort: Sort, all: Record<string, Proxy>): string[] {
  if (sort === 'default') return list;
  const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
  const keyed = list.map((n, i) => {
    const p = all[n];
    const d = !canDelay(p) ? 0 : delays.has(n) ? delays.get(n) || 0 : lastDelay(p) || 0;
    return { n, i, low: n.toLowerCase(), type: p?.type || '', d: d > 0 ? d : Infinity };
  });
  keyed.sort((a, b) =>
    sort === 'delay'
      ? a.d - b.d || a.i - b.i
      : (sort === 'type' ? cmp(a.type, b.type) : 0) || cmp(a.low, b.low) || a.i - b.i,
  );
  return keyed.map((k) => k.n);
}

// delays tested in this session (name -> ms, 0 = timed out); falls back to the core's history
const delays = new Map<string, number>();
const testing = new Set<string>();
// r14 A5R-2: the session above belongs to one core instance and profile (coreKey). Another one
// forgets what was tested and what is being tested, and an answer from the old one is dropped
// (NetProxy PolicyViewModel.kt:233-235: another core identity cancels the tests and clears tested)
let sessionKey = '';
function session(key: string) {
  if (key === sessionKey) return;
  delays.clear();
  testing.clear();
  sessionKey = key;
}

// r14 A5R-6: reject outbounds are not tested (NetProxy PolicyRepository.kt:49 supportsDelay is
// false for "block"; PolicyViewModel.kt:64 shows no latency, 93 skips them as test targets).
// concord names them Reject / RejectDrop (crates/common outbound_kind.rs). A name that is not in
// /proxies (unknown type) is left testable.
const NO_DELAY = new Set(['Reject', 'RejectDrop']);
export function canDelay(p?: Proxy): boolean {
  return !p || !NO_DELAY.has(p.type);
}

export function Delay(props: { name: string; proxy?: Proxy; onTest?: () => void; busy?: boolean }) {
  if (!canDelay(props.proxy)) return null;
  const d = delays.has(props.name) ? delays.get(props.name) : lastDelay(props.proxy);
  if (props.busy) return <Spinner size={16} />;
  let cls = 'none';
  let text: string | preact.JSX.Element = <Icon name="bolt" size={16} />;
  if (d !== undefined) {
    if (d <= 0) {
      // r14 A5R-4: tested without a delay (timed out, failed, or not answered in a group test)
      // is 失败 (NetProxy PolicyViewModel.kt:63-69 "failed", PolicyNodeCard.kt:165, strings.xml:101)
      cls = 'bad';
      text = '失败';
    } else {
      // r14 A5R-3: 0-799 ms good, 800-1499 slow, 1500+ bad (NetProxy PolicyNodeCard.kt:171-175)
      cls = d < 800 ? 'good' : d < 1500 ? 'slow' : 'bad';
      text = `${d} ms`;
    }
  }
  return (
    <span
      class={`delay delay-btn ${cls}`}
      role="button"
      title="延迟测试"
      onClick={(e) => {
        e.stopPropagation();
        props.onTest?.();
      }}
    >
      {text}
    </span>
  );
}

function GroupBlock(props: { group: Proxy; all: Record<string, Proxy>; open: boolean; toggle: () => void; filter: string; selecting: boolean; setSelecting: (v: boolean) => void; sort: Sort }) {
  const g = props.group;
  const [, setN] = useState(0);
  const rerender = () => setN((n) => n + 1);
  const members = (g.all || []).filter((n) => !props.filter || n.toLowerCase().includes(props.filter.toLowerCase()));
  const selectable = g.type === 'Selector';
  // A5R-6: the members a delay test can measure; none → no group test (PolicyViewModel.kt:71-73)
  const testable = (g.all || []).filter((n) => canDelay(props.all[n]));
  const testGroup = async () => {
    if (testing.has(g.name)) return;
    const key = coreKey();
    const same = () => coreKey() === key;
    testing.add(g.name);
    rerender();
    try {
      const r = await groupDelay(g.name, (g.all || []).length, g.testUrl || undefined);
      if (same()) for (const n of testable) delays.set(n, r && typeof r[n] === 'number' ? r[n] : 0);
    } catch (e) {
      // no member answered in time: the core says 504 "get delay: all proxies timeout"
      // (controller routes.rs group_delay, mihomo groupbase.go:259). That is the result, as for
      // one node below; anything else is an error.
      if (!same()) {
        /* another core: not this one's result (A5R-2) */
      } else if (e instanceof CoreError && (e.status === 504 || e.status === 408)) for (const n of testable) delays.set(n, 0);
      else toast(e instanceof Error ? e.message : String(e), 'error');
    } finally {
      if (same()) testing.delete(g.name);
      rerender();
      refreshProxies();
    }
  };
  const testOne = async (n: string) => {
    const key = coreKey();
    const same = () => coreKey() === key;
    testing.add(`p:${n}`);
    rerender();
    try {
      const r = await proxyDelay(n, g.testUrl || undefined);
      if (same()) delays.set(n, r?.delay || 0);
    } catch (e) {
      if (!same()) return; // another core: not this one's result (A5R-2)
      // the core answers 504/408 (or "Timeout") for a node that did not answer in time and 503
      // "An error occurred in the delay test" for one whose test failed (concord routes.rs delay:
      // -1 → 504, any other failure → 503): both are the result, shown on the node (r14 A5R-5,
      // NetProxy PolicyViewModel.kt:63-69: a member's failure is its latency label; only a failed
      // request is a notice, 284-289). Anything else (core gone, unknown node) is an error.
      const st = e instanceof CoreError ? e.status : 0;
      const m = e instanceof Error ? e.message : String(e);
      delays.set(n, 0);
      if (st !== 504 && st !== 408 && st !== 503 && !/timeout/i.test(m)) toast(`${n} 测试失败：${m}`, 'error');
    } finally {
      if (same()) testing.delete(`p:${n}`);
      rerender();
    }
  };
  const select = async (n: string) => {
    if (!selectable) {
      toast(`${g.name} 是自动选择的策略组（${g.type}），不能手动选择`);
      return;
    }
    // r14 A5R-7: one selection at a time, and the core has the last word: afterwards the groups
    // are read again, also after a refusal (no local roll back to a value that may be stale)
    // (NetProxy PolicyViewModel.kt:78-80 canSelect needs !operating, 336-375; policy.go:286-295)
    if (props.selecting || g.now === n) return;
    props.setSelecting(true);
    try {
      await selectProxy(g.name, n);
      patchProxy(g.name, { now: n });
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), 'error');
    } finally {
      props.setSelecting(false);
      await refreshProxies();
    }
  };
  const locate = () => {
    const el = document.querySelector(`[data-proxy="${CSS.escape(g.name + '\u0000' + (g.now || ''))}"]`);
    el?.scrollIntoView({ block: 'center', behavior: 'smooth' });
  };
  if (props.filter && !members.length && !g.name.toLowerCase().includes(props.filter.toLowerCase())) return null;
  return (
    <div>
      <button class={`group-head ${props.open ? 'open' : ''}`} onClick={props.toggle} aria-expanded={props.open}>
        <GroupIcon name={g.name} icon={g.icon} />
        <span class="group-sum">
          <b>{g.name}</b>
          {g.now && <span>{g.now}</span>}
        </span>
        <span class="group-actions">
          {props.open ? (
            <span class="tonal-group">
              <IconButton icon="locate" label="定位" onClick={locate} />
              {testing.has(g.name) ? (
                <span class="icon-btn">
                  <Spinner size={20} />
                </span>
              ) : (
                testable.length > 0 && <IconButton icon="bolt" label="延迟测试" onClick={testGroup} />
              )}
            </span>
          ) : (
            <span class="group-type">{g.type}</span>
          )}
          <span class="icon-btn">
            <Icon name="caretDown" size={20} class={`caret ${props.open ? 'open' : ''}`} />
          </span>
        </span>
      </button>
      {/* r14 A5R-9: an open group without members says so (NetProxy PolicyScreen.kt:234-242,
          strings.xml:130 node_group_empty) */}
      {props.open && !(g.all || []).length && <p class="section-footer">该分组暂时没有节点</p>}
      {props.open && (
        <div class="proxy-grid">
          {sortMembers(members, props.sort, props.all).map((n) => {
            const p = props.all[n];
            const on = g.now === n;
            return (
              <button key={n} class={`proxy-card ${on ? 'selected' : ''}`} data-proxy={g.name + '\u0000' + n} disabled={props.selecting} onClick={() => select(n)}>
                <span class="proxy-top">
                  <span class="proxy-name">{n}</span>
                  {on && <SelectionBadge size={22} />}
                </span>
                <span class="proxy-desc">
                  <span class="proxy-type">{p?.type || ''}</span>
                  <Delay name={n} proxy={p} busy={testing.has(`p:${n}`) || testing.has(g.name)} onTest={() => testOne(n)} />
                </span>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}

export function Proxies() {
  const running = useRunning();
  session(useCoreKey());
  const { proxies, loaded, error } = useProxies();
  const [open, setOpen] = useState<string[]>(loadOpen);
  const mode = useMode().mode || 'rule';
  const [q, setQ] = useState('');
  const [search, setSearch] = useState(false);
  const [selecting, setSelecting] = useState(false);
  const [sort, setSort] = useState<Sort>(loadSort);
  const pickSort = async () => {
    const v = await optionsSheet({ title: '排序', options: SORTS, value: sort });
    if (!v) return;
    setSort(v);
    try {
      localStorage.setItem(SORT_KEY, v);
    } catch {
      /* ignore */
    }
  };
  const groups = orderedGroups(proxies, mode === 'global');
  const toggle = (n: string) => {
    const next = open.includes(n) ? open.filter((x) => x !== n) : [...open, n];
    setOpen(next);
    try {
      localStorage.setItem(OPEN_KEY, JSON.stringify(next));
    } catch {
      /* ignore */
    }
  };
  // r14 A5R-11: back in the foreground the groups are read again, not trusted from before
  // (NetProxy PolicyViewModel.kt:135-151 setVisible(true) → retry())
  useEffect(() => {
    if (!running) return;
    const onVis = () => {
      if (document.visibilityState === 'visible') refreshProxies();
    };
    document.addEventListener('visibilitychange', onVis);
    return () => document.removeEventListener('visibilitychange', onVis);
  }, [running]);
  const start = async () => {
    await run('正在启动', () => post('core', { op: 'start' }), runLimitFor('core', { op: 'start' }));
    await refreshStatus();
  };
  return (
    <Page
      title="代理"
      actions={
        running
          ? [
              { icon: 'search', label: '搜索', onClick: () => (setSearch(!search), setQ('')) },
              { icon: 'sort', label: '排序', onClick: pickSort },
              { icon: 'resources', label: '代理集合', onClick: () => go('proxies', 'providers') },
            ]
          : []
      }
    >
      {!running ? (
        <Empty icon="proxies" title="核心没有运行" desc="启动后可以在这里选择节点、测试延迟">
          <Button icon="power" onClick={start}>
            启动
          </Button>
        </Empty>
      ) : !loaded && error ? (
        <Empty icon="info" title="读取策略组失败" desc={error}>
          <Button icon="sync" onClick={() => refreshProxies()}>
            重试
          </Button>
        </Empty>
      ) : !loaded ? (
        <div class="loading-full">
          <Spinner size={32} />
        </div>
      ) : !groups.length ? (
        <Empty icon="layers" title="没有策略组" desc="当前配置里没有可选择的策略组" />
      ) : (
        <div class="proxies-wrap">
          {/* r14 A5R-8: a later read that failed is said; the groups below are the last ones read
              (NetProxy PolicyScreen.kt:208-216: StatusCard 无法读取节点 + 重试 above the list) */}
          {error && (
            <div class="op-error" role="alert" style={{ margin: '0 0 8px' }}>
              <span>无法读取节点，下面是上次读到的内容：{error}</span>
              <button class="op-retry" onClick={() => refreshProxies()}>
                重试
              </button>
            </div>
          )}
          {search && (
            <div style={{ marginBottom: '4px' }}>
              <SearchField value={q} onInput={setQ} placeholder="搜索节点" />
            </div>
          )}
          {groups.map((g) => (
            <GroupBlock key={g.name} group={g} all={proxies} open={open.includes(g.name) || !!q} toggle={() => toggle(g.name)} filter={q} selecting={selecting} setSelecting={setSelecting} sort={sort} />
          ))}
        </div>
      )}
    </Page>
  );
}

// ---------------------------------------------------------------- proxy providers (FlClash: 代理集合)
export function Providers() {
  const running = useRunning();
  const [list, setList] = useState<ProxyProvider[] | null>(null);
  const [busy, setBusy] = useState('');
  // r14 A5R-13: a failed read is an error with 重试, not 暂无数据 (NetProxy PolicyScreen.kt:188-194:
  // nodes_read_failed + onRetry when stale; the empty text only for a read that found nothing)
  const [err, setErr] = useState('');
  const load = () =>
    getProxyProviders()
      .then((r) => {
        setList(Object.values(r.providers || {}).filter((p) => p.vehicleType !== 'Compatible'));
        setErr('');
      })
      .catch((e) => {
        setErr(e instanceof Error ? e.message : String(e));
        setList((l) => l ?? []);
      });
  const retry = () => {
    setErr('');
    setList(null);
    load();
  };
  useEffect(() => {
    if (running) load();
  }, [running]);
  const act = async (name: string, kind: 'update' | 'check') => {
    setBusy(name + kind);
    try {
      if (kind === 'update') await updateProxyProvider(name);
      else await healthcheckProvider(name);
      toast(kind === 'update' ? `${name} 已更新` : `${name} 已测试`, 'success');
      await load();
      refreshProxies();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), 'error');
    } finally {
      setBusy('');
    }
  };
  return (
    <Page title="代理集合" sub>
      {!running ? (
        <Empty icon="resources" title="核心没有运行" />
      ) : list === null ? (
        <div class="loading-full">
          <Spinner size={32} />
        </div>
      ) : err && !list.length ? (
        <Empty icon="info" title="无法读取代理集合" desc={err}>
          <Button kind="tonal" icon="sync" onClick={retry}>
            重试
          </Button>
        </Empty>
      ) : !list.length ? (
        <Empty icon="resources" title="暂无数据" desc="当前配置没有代理集合（proxy-providers）" />
      ) : (
        <Section>
          {err && (
            <div class="op-error" role="alert" style={{ margin: '0 0 8px' }}>
              <span>无法读取代理集合，下面是上次读到的内容：{err}</span>
              <button class="op-retry" onClick={() => load()}>
                重试
              </button>
            </div>
          )}
          {list.map((p) => {
            const si = p.subscriptionInfo;
            const sub = [`${p.proxies?.length || 0} 个节点`, p.vehicleType, p.updatedAt ? ago(Math.floor(Date.parse(p.updatedAt) / 1000)) : '', si && si.Total ? `${bytes(si.Upload + si.Download)} / ${bytes(si.Total)}` : '']
              .filter(Boolean)
              .join(' · ');
            return (
              <ListItem
                key={p.name}
                icon="resources"
                title={p.name}
                subtitle={sub}
                trailing={
                  <span style={{ display: 'flex', gap: '2px' }}>
                    <IconButton icon="bolt" label="测试" spin={busy === p.name + 'check'} disabled={!!busy} onClick={() => act(p.name, 'check')} />
                    {p.vehicleType === 'HTTP' && <IconButton icon="sync" label="更新" spin={busy === p.name + 'update'} disabled={!!busy} onClick={() => act(p.name, 'update')} />}
                  </span>
                }
              />
            );
          })}
        </Section>
      )}
      {list && list.length > 0 && (
        <p class="section-footer">
          <Chip>{list.length}</Chip> 个代理集合
        </p>
      )}
    </Page>
  );
}

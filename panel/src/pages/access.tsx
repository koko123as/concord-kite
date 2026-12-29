// FlClash's 访问控制 (access control) mapped onto the module's per-app split:
//   白名单模式 = APP_MODE=proxy  (only PROXY_PACKAGES go through the proxy)
//   黑名单模式 = APP_MODE=bypass (BYPASS_PACKAGES go direct, everything else through the proxy)
import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { getImage, getJson, type AppEntry } from '../api';
import { back } from '../router';
import { saveSettings, useSettings } from '../settings';
import { toast, usePending } from '../store';
import { Icon } from '../ui/icons';
import { Button, Empty, ListItem, optionsSheet, Page, SearchField, Section, Segmented, Spinner, Switch } from '../ui/kit';

const split = (s: string) => s.split(/\s+/).filter(Boolean);
// an entry is `package` (every Android user) or `user:package` (that user only: 0 main user,
// 10 work profile, 999 app clones...)
const pkgOf = (e: string) => (e.includes(':') ? e.slice(e.indexOf(':') + 1) : e);
const userName = (u: number) => (u === 0 ? '主用户' : `用户 ${u}`);

// icons: fetched with the token header (an <img> cannot send it), 4 at a time, as they scroll in.
// Every row shows the placeholder until (unless) the app's own icon arrives; a failed or missing
// icon keeps the placeholder, never an empty space.
const PLACEHOLDER =
  'data:image/svg+xml;utf8,' +
  encodeURIComponent(
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><rect width="48" height="48" rx="13" fill="#8a8f98" fill-opacity=".18"/><g fill="#8a8f98"><rect x="12" y="12" width="10" height="10" rx="3"/><rect x="26" y="12" width="10" height="10" rx="3"/><rect x="12" y="26" width="10" height="10" rx="3"/><rect x="26" y="26" width="10" height="10" rx="5"/></g></svg>',
  );
const iconCache = new Map<string, string>();
const labelCache = new Map<string, string>();
let onLabel: ((p: string, l: string) => void) | null = null;
const queue: HTMLImageElement[] = [];
let active = 0;
function pump() {
  while (active < 4 && queue.length) {
    const el = queue.shift()!;
    const p = el.dataset.p!;
    active++;
    getImage('appicon', { p })
      .then(({ blob, label }) => {
        const u = blob ? URL.createObjectURL(blob) : '';
        iconCache.set(p, u);
        if (u) el.src = u;
        if (label) {
          labelCache.set(p, label);
          onLabel?.(p, label);
        }
      })
      .finally(() => {
        active--;
        pump();
      });
  }
}
const io =
  typeof IntersectionObserver !== 'undefined'
    ? new IntersectionObserver(
        (es) => {
          for (const e of es)
            if (e.isIntersecting) {
              io!.unobserve(e.target);
              queue.push(e.target as HTMLImageElement);
              pump();
            }
        },
        { rootMargin: '200px' },
      )
    : null;

function AppIcon(props: { p: string }) {
  const ref = useRef<HTMLImageElement>(null);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const c = iconCache.get(props.p);
    if (c !== undefined) {
      el.src = c || PLACEHOLDER;
      return;
    }
    el.src = PLACEHOLDER;
    if (!io) {
      queue.push(el);
      pump();
      return;
    }
    io.observe(el);
    return () => io.unobserve(el);
  }, [props.p]);
  // a broken image (bad bytes) falls back to the placeholder too
  return (
    <img
      ref={ref}
      class="app-icon"
      data-p={props.p}
      src={PLACEHOLDER}
      alt=""
      onError={(e) => {
        const el = e.currentTarget as HTMLImageElement;
        if (el.src !== PLACEHOLDER) el.src = PLACEHOLDER;
      }}
    />
  );
}

export function Access() {
  const { s } = useSettings();
  const saving = usePending().includes('正在保存设置');
  const [labels, setLabels] = useState<Record<string, string>>({});
  const [apps, setApps] = useState<AppEntry[] | null>(null);
  const [mode, setMode] = useState<'bypass' | 'proxy'>('bypass');
  const [sel, setSel] = useState<{ bypass: Set<string>; proxy: Set<string> }>({ bypass: new Set(), proxy: new Set() });
  const [q, setQ] = useState('');
  const [showSys, setShowSys] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [sort, setSort] = useState<'selected' | 'name'>('selected');

  // the saved values (reset when they change on the device and nothing is being edited)
  useEffect(() => {
    if (!s || dirty) return;
    setMode(s.editable.APP_MODE === 'proxy' ? 'proxy' : 'bypass');
    setSel({ bypass: new Set(split(s.editable.BYPASS_PACKAGES || '')), proxy: new Set(split(s.editable.PROXY_PACKAGES || '')) });
  }, [s]);
  useEffect(() => {
    onLabel = (p, l) => setLabels((x) => (x[p] === l ? x : { ...x, [p]: l }));
    return () => {
      onLabel = null;
    };
  }, []);
  useEffect(() => {
    getJson<{ apps: AppEntry[] }>('apps')
      .then((r) => {
        const l: Record<string, string> = {};
        for (const a of r.apps || []) if (a.n) l[a.p] = a.n;
        for (const [p, n] of labelCache) l[p] = n;
        setLabels(l);
        setApps(r.apps || []);
      })
      .catch((e) => (setApps([]), toast(e.message, 'error')));
  }, []);

  const cur = sel[mode];
  // packages with any entry (bare or per user)
  const curPkgs = useMemo(() => new Set([...cur].map(pkgOf)), [cur]);
  const usersOf = (p: string) => [...cur].filter((e) => e.includes(':') && pkgOf(e) === p).map((e) => Number(e.split(':')[0]));
  const shown = useMemo(() => {
    const qq = q.toLowerCase();
    const seen = new Set<string>();
    const l = (apps || []).filter((a) => {
      if (seen.has(a.p)) return false; // one row per package (every user / profile shares it)
      seen.add(a.p);
      if (!showSys && a.s && !curPkgs.has(a.p)) return false;
      return !qq || a.p.toLowerCase().includes(qq) || (labels[a.p] || '').toLowerCase().includes(qq);
    });
    // selected packages that are not installed (any more) stay visible so they can be removed
    for (const p of curPkgs) if (!seen.has(p) && (!qq || p.includes(qq))) (seen.add(p), l.push({ p, u: -1, s: 0 }));
    const name = (a: AppEntry) => labels[a.p] || a.p;
    return l.sort((a, b) => (sort === 'selected' ? Number(curPkgs.has(b.p)) - Number(curPkgs.has(a.p)) : 0) || name(a).localeCompare(name(b)));
  }, [apps, q, showSys, cur, curPkgs, sort, mode, labels]);

  // the row: any entry for the package -> remove them all; none -> the package for every user
  const toggle = (p: string) => {
    const n = new Set(cur);
    if (curPkgs.has(p)) [...n].forEach((e) => pkgOf(e) === p && n.delete(e));
    else n.add(p);
    setSel({ ...sel, [mode]: n });
    setDirty(true);
  };
  // one user's chip (apps in a work profile / clone): `user:package`; every user picked = the bare package
  const toggleUser = (a: AppEntry, u: number) => {
    const all = [0, ...(a.us || [])];
    const n = new Set(cur);
    let on = n.has(a.p) ? all : usersOf(a.p);
    [...n].forEach((e) => pkgOf(e) === a.p && n.delete(e));
    on = on.includes(u) ? on.filter((x) => x !== u) : [...on, u];
    if (on.length === all.length) n.add(a.p);
    else on.forEach((x) => n.add(`${x}:${a.p}`));
    setSel({ ...sel, [mode]: n });
    setDirty(true);
  };
  const changeMode = (m: 'bypass' | 'proxy') => {
    setMode(m);
    setDirty(true);
  };
  const more = async () => {
    const v = await optionsSheet({
      title: '更多',
      options: [
        { value: 'all', label: '全选（当前列表）', icon: 'check' },
        { value: 'none', label: '全部取消', icon: 'close' },
        { value: 'invert', label: '反选（当前列表）', icon: 'sync' },
        { value: 'sort', label: sort === 'selected' ? '按名称排序' : '已选的排在前面', icon: 'sort' },
      ],
    });
    if (!v) return;
    if (v === 'sort') return setSort(sort === 'selected' ? 'name' : 'selected');
    const n = new Set(cur);
    const drop = (p: string) => [...n].forEach((e) => pkgOf(e) === p && n.delete(e));
    if (v === 'all') shown.forEach((a) => (drop(a.p), n.add(a.p)));
    else if (v === 'none') n.clear();
    else shown.forEach((a) => (curPkgs.has(a.p) ? drop(a.p) : n.add(a.p)));
    setSel({ ...sel, [mode]: n });
    setDirty(true);
  };
  const save = async () => {
    if (!s) return;
    const patch: Record<string, string> = {};
    const bp = [...sel.bypass].sort().join(' ');
    const pp = [...sel.proxy].sort().join(' ');
    if (mode !== (s.editable.APP_MODE === 'proxy' ? 'proxy' : 'bypass')) patch.APP_MODE = mode;
    if (bp !== split(s.editable.BYPASS_PACKAGES || '').sort().join(' ')) patch.BYPASS_PACKAGES = bp;
    if (pp !== split(s.editable.PROXY_PACKAGES || '').sort().join(' ')) patch.PROXY_PACKAGES = pp;
    if (!Object.keys(patch).length) {
      setDirty(false);
      return;
    }
    if (await saveSettings(patch)) setDirty(false);
  };
  const discard = () => {
    setDirty(false);
    if (s) {
      setMode(s.editable.APP_MODE === 'proxy' ? 'proxy' : 'bypass');
      setSel({ bypass: new Set(split(s.editable.BYPASS_PACKAGES || '')), proxy: new Set(split(s.editable.PROXY_PACKAGES || '')) });
    }
  };
  return (
    <Page title="访问控制" sub actions={[{ icon: 'more', label: '更多', onClick: more }]}>
      <div class="access-head">
        <Segmented
          value={mode}
          onChange={changeMode}
          options={[
            { value: 'bypass', label: '黑名单模式' },
            { value: 'proxy', label: '白名单模式' },
          ]}
        />
        <p class="counter" style={{ padding: '0 4px' }}>
          {mode === 'proxy' ? '只有选中的应用走代理' : '选中的应用不走代理，其余都走代理'} · 已选 {curPkgs.size} 个
        </p>
        <SearchField value={q} onInput={setQ} placeholder="搜索应用名或包名" />
      </div>
      <Section>
        <ListItem icon="filter" title="显示系统应用" onClick={() => setShowSys(!showSys)} trailing={<Switch value={showSys} />} />
      </Section>
      <div style={{ height: '8px' }} />
      {apps === null ? (
        <div class="loading-full">
          <Spinner size={32} />
        </div>
      ) : !shown.length ? (
        <Empty icon="apps" title="暂无数据" />
      ) : (
        <Section>
          {shown.map((a) => {
            const per = usersOf(a.p);
            const all = cur.has(a.p);
            const multi = !!a.us?.length || per.length > 0;
            const users = [...new Set([0, ...(a.us || []), ...per])].sort((x, y) => x - y);
            return (
              <div key={a.p} class="access-app">
                <ListItem
                  leading={<AppIcon p={a.p} />}
                  title={labels[a.p] || a.p.split('.').slice(-1)[0] || a.p}
                  subtitle={
                    (a.u < 0 ? `${a.p} · 未安装` : `${a.p}${a.s ? ' · 系统' : ''}`) +
                    (multi ? (all ? ' · 所有用户' : per.length ? ` · ${per.map(userName).join('、')}` : '') : '')
                  }
                  onClick={() => toggle(a.p)}
                  trailing={
                    <span class={`checkbox ${all || per.length ? 'on' : ''}`} data-partial={!all && per.length ? '1' : undefined}>
                      {all && <Icon name="check" size={16} />}
                      {!all && per.length > 0 && <Icon name="remove" size={16} />}
                    </span>
                  }
                />
                {multi && (
                  <div class="access-users" style={{ display: 'flex', flexWrap: 'wrap', gap: '6px', padding: '0 16px 10px 72px' }}>
                    {users.map((u) => (
                      <button
                        type="button"
                        class={`chip ${all || per.includes(u) ? 'chip-primary' : ''}`}
                        data-user={u}
                        onClick={() => toggleUser(a, u)}
                      >
                        {userName(u)}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </Section>
      )}
      {dirty && (
        <div class="save-bar">
          <Button kind="tonal" onClick={discard}>
            放弃
          </Button>
          <Button onClick={save} disabled={saving}>
            {saving ? '保存中…' : '保存'}
          </Button>
        </div>
      )}
    </Page>
  );
}

export { back };

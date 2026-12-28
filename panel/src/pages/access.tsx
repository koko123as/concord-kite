// FlClash's 访问控制 (access control) mapped onto the module's per-app split:
//   白名单模式 = APP_MODE=proxy  (only PROXY_PACKAGES go through the proxy)
//   黑名单模式 = APP_MODE=bypass (BYPASS_PACKAGES go direct, everything else through the proxy)
import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { getJson, getToken, type AppEntry } from '../api';
import { back } from '../router';
import { saveSettings, useSettings } from '../settings';
import { toast, useStore } from '../store';
import { Icon } from '../ui/icons';
import { Button, Empty, ListItem, optionsSheet, Page, SearchField, Section, Segmented, Spinner, Switch } from '../ui/kit';

const split = (s: string) => s.split(/\s+/).filter(Boolean);

// icons: fetched with the token header (an <img> cannot send it), 4 at a time, as they scroll in
const iconCache = new Map<string, string>();
const queue: HTMLImageElement[] = [];
let active = 0;
function pump() {
  while (active < 4 && queue.length) {
    const el = queue.shift()!;
    const p = el.dataset.p!;
    active++;
    fetch(`/cgi-bin/api?a=appicon&p=${encodeURIComponent(p)}`, { headers: { 'X-Token': getToken() } })
      .then((r) => (r.ok && (r.headers.get('content-type') || '').startsWith('image/') ? r.blob() : null))
      .then((b) => {
        const u = b ? URL.createObjectURL(b) : '';
        iconCache.set(p, u);
        if (u) el.src = u;
        else el.style.visibility = 'hidden';
      })
      .catch(() => {
        el.style.visibility = 'hidden';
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
      if (c) el.src = c;
      else el.style.visibility = 'hidden';
      return;
    }
    io?.observe(el);
    return () => io?.unobserve(el);
  }, [props.p]);
  return <img ref={ref} class="app-icon" data-p={props.p} alt="" />;
}

export function Access() {
  const { s } = useSettings();
  const busy = useStore((x) => x.busy);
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
    getJson<{ apps: AppEntry[] }>('apps')
      .then((r) => setApps(r.apps || []))
      .catch((e) => (setApps([]), toast(e.message, 'error')));
  }, []);

  const cur = sel[mode];
  const shown = useMemo(() => {
    const qq = q.toLowerCase();
    const seen = new Set<string>();
    const l = (apps || []).filter((a) => {
      if (seen.has(a.p)) return false; // one row per package (every user / profile shares it)
      seen.add(a.p);
      if (!showSys && a.s && !cur.has(a.p)) return false;
      return !qq || a.p.toLowerCase().includes(qq);
    });
    // selected packages that are not installed (any more) stay visible so they can be removed
    for (const p of cur) if (!seen.has(p) && (!qq || p.includes(qq))) l.push({ p, u: -1, s: 0 });
    return l.sort((a, b) => (sort === 'selected' ? Number(cur.has(b.p)) - Number(cur.has(a.p)) : 0) || a.p.localeCompare(b.p));
  }, [apps, q, showSys, cur, sort, mode]);

  const toggle = (p: string) => {
    const n = new Set(cur);
    if (n.has(p)) n.delete(p);
    else n.add(p);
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
    if (v === 'all') shown.forEach((a) => n.add(a.p));
    else if (v === 'none') n.clear();
    else shown.forEach((a) => (n.has(a.p) ? n.delete(a.p) : n.add(a.p)));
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
          {mode === 'proxy' ? '只有选中的应用走代理' : '选中的应用不走代理，其余都走代理'} · 已选 {cur.size} 个
        </p>
        <SearchField value={q} onInput={setQ} placeholder="搜索包名" />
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
          {shown.map((a) => (
            <ListItem
              key={a.p}
              leading={<AppIcon p={a.p} />}
              title={a.p.split('.').slice(-1)[0] || a.p}
              subtitle={a.u < 0 ? `${a.p} · 未安装` : `${a.p}${a.s ? ' · 系统' : ''}`}
              onClick={() => toggle(a.p)}
              trailing={
                <span class={`checkbox ${cur.has(a.p) ? 'on' : ''}`}>
                  {cur.has(a.p) && <Icon name="check" size={16} />}
                </span>
              }
            />
          ))}
        </Section>
      )}
      {dirty && (
        <div class="save-bar">
          <Button kind="tonal" onClick={discard}>
            放弃
          </Button>
          <Button onClick={save} disabled={!!busy}>
            {busy === '正在保存设置' ? '保存中…' : '保存'}
          </Button>
        </div>
      )}
    </Page>
  );
}

export { back };

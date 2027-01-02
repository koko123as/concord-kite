// FlClash's 访问控制 (access control) mapped onto the module's per-app split:
//   白名单模式 = APP_MODE=proxy  (only PROXY_PACKAGES go through the proxy)
//   黑名单模式 = APP_MODE=bypass (BYPASS_PACKAGES go direct, everything else through the proxy)
import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { getJson, type AppEntry } from '../api';
import { back } from '../router';
import { loadSettings, savedSettings, saveSettings, useSettings } from '../settings';
import { toast, usePending } from '../store';
import { dropIcon, knownIcon, loadIcon, whenVisible } from '../ui/iconload';
import { Icon } from '../ui/icons';
import { Button, Empty, ListItem, optionsSheet, Page, SearchField, Section, Segmented, Spinner, Switch } from '../ui/kit';

const split = (s: string) => s.split(/\s+/).filter(Boolean);
// an entry is `package` (every Android user) or `user:package` (that user only: 0 main user,
// 10 work profile, 999 app clones...)
const pkgOf = (e: string) => (e.includes(':') ? e.slice(e.indexOf(':') + 1) : e);
const userName = (u: number) => (u === 0 ? '主用户' : `用户 ${u}`);

// App icons: in a root manager's WebUI that serves `ksu://icon/<package>` (KernelSU, KernelSU
// Next, APatch, MMRL; detected by its `ksu` object) that is tried first; otherwise, or when it
// fails, the module reads the icon from the APK (api appicon, iconload.ts: at most 2 at once, a
// busy answer waited out, "no icon" remembered). A row asks only once it is on screen. No labels:
// the package name is shown. Without an icon, while loading, or on any failure: the placeholder.
const PLACEHOLDER =
  'data:image/svg+xml;utf8,' +
  encodeURIComponent(
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><rect width="48" height="48" rx="13" fill="#8a8f98" fill-opacity=".18"/><g fill="#8a8f98"><rect x="12" y="12" width="10" height="10" rx="3"/><rect x="26" y="12" width="10" height="10" rx="3"/><rect x="12" y="26" width="10" height="10" rx="3"/><rect x="26" y="26" width="10" height="10" rx="5"/></g></svg>',
  );

// ksu://icon stops being tried for every row once one fails (a manager without it)
let ksuIcons = !!(window as unknown as { ksu?: object }).ksu;

function AppIcon(props: { pkg: string; missing?: boolean }) {
  const { pkg, missing } = props;
  const ref = useRef<HTMLImageElement>(null);
  const [src, setSrc] = useState<string>(() => knownIcon('appicon', pkg) || PLACEHOLDER);
  // asked for once the row is on screen (iconload.ts whenVisible)
  useEffect(() => {
    // r14 A4-8: a selected package that is not installed has no icon to ask for; asking
    // ksu://icon for it failed and turned ksu icons off for every row
    if (missing) {
      setSrc(PLACEHOLDER);
      return;
    }
    const k = knownIcon('appicon', pkg);
    if (k !== undefined) {
      setSrc(k || PLACEHOLDER);
      return;
    }
    let live = true;
    const ask = () => {
      if (!live) return;
      if (ksuIcons) {
        setSrc(`ksu://icon/${pkg}`);
        return;
      }
      loadIcon('appicon', pkg, { p: pkg }).then((u) => live && setSrc(u || PLACEHOLDER));
    };
    const el = ref.current;
    // (no element to place: asked for at once rather than never)
    if (!el) {
      ask();
      return () => {
        live = false;
      };
    }
    const stop = whenVisible(el, ask);
    return () => {
      live = false;
      stop();
    };
  }, [pkg, missing]);
  const failed = () => {
    if (src.startsWith('ksu:')) {
      // the manager has no ksu://icon: the module's APK reader from now on
      ksuIcons = false;
      setSrc(PLACEHOLDER);
      loadIcon('appicon', pkg, { p: pkg }).then((u) => ref.current && setSrc(u || PLACEHOLDER));
    } else if (src !== PLACEHOLDER) {
      dropIcon('appicon', pkg);
      setSrc(PLACEHOLDER);
    }
  };
  return <img ref={ref} class="app-icon" src={src} alt="" data-pkg={pkg} onError={failed} />;
}

export function Access() {
  const { s, get } = useSettings();
  // r14 A4-5: the lists only act on the local path (gen.rs eb_spec resolves uids only with it on)
  const localOff = !!s && get('EBPF_LOCAL_ENABLED') !== '1';
  const saving = usePending().includes('正在保存设置');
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
      .then((r) => {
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
      return !qq || a.p.toLowerCase().includes(qq);
    });
    // selected packages that are not installed (any more) stay visible so they can be removed
    for (const p of curPkgs) if (!seen.has(p) && (!qq || p.toLowerCase().includes(qq))) (seen.add(p), l.push({ p, u: -1, s: 0 }));
    const name = (a: AppEntry) => a.p;
    return l.sort((a, b) => (sort === 'selected' ? Number(curPkgs.has(b.p)) - Number(curPkgs.has(a.p)) : 0) || name(a).localeCompare(name(b)));
  }, [apps, q, showSys, cur, curPkgs, sort, mode]);

  // the row: any entry for the package -> remove them all; none -> the package for every user
  const toggle = (p: string) => {
    if (saving) return;
    const n = new Set(cur);
    if (curPkgs.has(p)) [...n].forEach((e) => pkgOf(e) === p && n.delete(e));
    else n.add(p);
    setSel({ ...sel, [mode]: n });
    setDirty(true);
  };
  // one user's chip (apps in a work profile / clone): `user:package`; every user picked = the bare package
  const toggleUser = (a: AppEntry, u: number) => {
    if (saving) return;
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
    if (saving) return;
    setMode(m);
    setDirty(true);
  };
  // r14 A4-1: no edits while a save runs (it ends by resetting the page to what was saved)
  const more = async () => {
    if (saving) return;
    const v = await optionsSheet({
      title: '更多',
      options: [
        { value: 'all', label: '全选（当前列表）', icon: 'check' },
        { value: 'none', label: '全部取消', icon: 'close' },
        { value: 'invert', label: '反选（当前列表）', icon: 'sync' },
        { value: 'sort', label: sort === 'selected' ? '按名称排序' : '已选的排在前面', icon: 'sort' },
      ],
    });
    if (!v || saving) return;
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
    // r14 A4-11: settings not read yet: read them again; still unread, say so (nothing is saved)
    const s = savedSettings() || (await loadSettings());
    if (!s) {
      toast('读取当前设置失败，未保存（请稍后重试）', 'error');
      return;
    }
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
    // r13 ⑤: saved: the page shows what the daemon holds now (read back by saveSettings), not its
    // own copy. Not saved (refused, or the apply was undone and settings.ini put back): the edits
    // stay, marked unsaved, and 放弃 goes back to the saved values
    if (await saveSettings(patch)) {
      resetTo(savedSettings());
      setDirty(false);
    }
  };
  const resetTo = (st: typeof s) => {
    if (!st) return;
    setMode(st.editable.APP_MODE === 'proxy' ? 'proxy' : 'bypass');
    setSel({ bypass: new Set(split(st.editable.BYPASS_PACKAGES || '')), proxy: new Set(split(st.editable.PROXY_PACKAGES || '')) });
  };
  const discard = () => {
    if (saving) return;
    setDirty(false);
    resetTo(savedSettings() || s);
  };
  return (
    <Page title="访问控制" sub actions={[{ icon: 'more', label: '更多', onClick: more }]}>
      <div class="access-head">
        <Segmented
          value={mode}
          onChange={changeMode}
          disabled={saving}
          options={[
            { value: 'bypass', label: '黑名单模式' },
            { value: 'proxy', label: '白名单模式' },
          ]}
        />
        <p class="counter" style={{ padding: '0 4px' }}>
          {mode === 'proxy' ? '只有选中的应用走代理' : '选中的应用不走代理，其余都走代理'} · 已选 {curPkgs.size} 个
        </p>
        {localOff && (
          <p class="counter" style={{ padding: '0 4px', color: 'var(--error, #b3261e)' }}>
            本机接管已关闭，名单不生效（工具 → 网络 → 接管本机流量）
          </p>
        )}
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
          {shown.map((a) => {
            const per = usersOf(a.p);
            const all = cur.has(a.p);
            const multi = !!a.us?.length || per.length > 0;
            const users = [...new Set([0, ...(a.us || []), ...per])].sort((x, y) => x - y);
            return (
              <div key={a.p} class="access-app">
                <ListItem
                  leading={<AppIcon pkg={a.p} missing={a.u < 0} />}
                  title={a.p.split('.').slice(-1)[0] || a.p}
                  subtitle={
                    (a.u < 0 ? `${a.p} · 未安装` : `${a.p}${a.s ? ' · 系统' : ''}`) +
                    (multi ? (all ? ' · 所有用户' : per.length ? ` · ${per.map(userName).join('、')}` : '') : '')
                  }
                  disabled={saving}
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
                        disabled={saving}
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
          <Button kind="tonal" onClick={discard} disabled={saving}>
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

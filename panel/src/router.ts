// Hash routes: #/<tab>[/<page>[/<arg>]]. Tabs replace the entry (like FlClash's navigation bar);
// pages push one, so the phone's back gesture closes them.
import { useEffect, useState } from 'preact/hooks';

export const TABS = ['dashboard', 'proxies', 'profiles', 'tools'] as const;
export type Tab = (typeof TABS)[number];

export interface Route {
  tab: Tab;
  page: string; // "" = the tab's root
  arg: string;
}

export function parse(hash = location.hash): Route {
  const path = hash.replace(/^#\/?/, '').split('?')[0];
  const [t, page = '', ...rest] = path.split('/');
  const tab = (TABS as readonly string[]).includes(t) ? (t as Tab) : 'dashboard';
  return { tab, page: decodeURIComponent(page), arg: decodeURIComponent(rest.join('/')) };
}

function href(tab: Tab, page = '', arg = ''): string {
  let h = `#/${tab}`;
  if (page) h += `/${encodeURIComponent(page)}`;
  if (arg) h += `/${encodeURIComponent(arg)}`;
  return h;
}

// entries this panel pushed since it loaded: back() pops one of them, or else goes up a level
// without leaving the panel (a page opened from a link has nothing of ours behind it)
let pushed = 0;

export function go(tab: Tab, page = '', arg = '') {
  pushed++;
  history.pushState(null, '', href(tab, page, arg));
  window.dispatchEvent(new HashChangeEvent('hashchange'));
}

export function switchTab(tab: Tab) {
  history.replaceState(null, '', href(tab));
  window.dispatchEvent(new HashChangeEvent('hashchange'));
}

export function back() {
  if (pushed > 0) {
    history.back();
    return;
  }
  const r = parse();
  history.replaceState(null, '', r.arg ? href(r.tab, r.page) : href(r.tab));
  window.dispatchEvent(new HashChangeEvent('hashchange'));
}

window.addEventListener('popstate', () => {
  if (pushed > 0) pushed--;
});

export function useRoute(): Route {
  const [r, setR] = useState(parse());
  useEffect(() => {
    const f = () => setR(parse());
    window.addEventListener('hashchange', f);
    window.addEventListener('popstate', f);
    return () => {
      window.removeEventListener('hashchange', f);
      window.removeEventListener('popstate', f);
    };
  }, []);
  return r;
}

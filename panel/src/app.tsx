import { useEffect, useState } from 'preact/hooks';
import { getToken, setToken, tryToken } from './api';
import { refreshStatus, startStatusPoll } from './data';
import { go, switchTab, useRoute, type Tab } from './router';
import { getState, setState, useStore } from './store';
import { Icon } from './ui/icons';
import { Button, DialogBox, Field, OverlayHost, Spinner } from './ui/kit';
import { Dashboard } from './pages/dashboard';
import { Providers, Proxies } from './pages/proxies';
import { Profiles, ProfilePage } from './pages/profiles';
import { Tools, ToolPage } from './pages/tools';

function useTheme() {
  const theme = useStore((s) => s.theme);
  useEffect(() => {
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const apply = () => {
      const dark = theme === 'dark' || (theme === 'auto' && mq.matches);
      document.documentElement.dataset.theme = dark ? 'dark' : 'light';
      document.querySelectorAll('meta[name="theme-color"]').forEach((m) => m.setAttribute('content', dark ? '#171212' : '#f6ebea'));
    };
    apply();
    mq.addEventListener('change', apply);
    return () => mq.removeEventListener('change', apply);
  }, [theme]);
}

function Login() {
  const [v, setV] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const submit = async (e?: Event) => {
    e?.preventDefault();
    const t = v.trim();
    if (!t) return;
    setBusy(true);
    setErr('');
    try {
      if (await tryToken(t)) {
        setToken(t);
        await refreshStatus();
      } else setErr('密码不对');
    } catch (x) {
      setErr(x instanceof Error ? x.message : String(x));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div class="login">
      <form onSubmit={submit} style={{ width: '100%', display: 'grid', placeItems: 'center' }}>
        <DialogBox
          title="Concord"
          actions={
            <Button type="submit" disabled={busy || !v.trim()} class="btn-block">
              {busy ? '正在验证…' : '登录'}
            </Button>
          }
        >
          <img class="login-logo" src="./favicon.svg" alt="" />
          <p class="login-sub">输入面板密码（token）</p>
          <Field label="密码" name="token" type="password" value={v} onInput={setV} autofocus error={err} hint="root 终端运行 /data/adb/concord/bin/concordd service token 查看；concordd service panel 会直接打开已登录的面板" />
        </DialogBox>
      </form>
    </div>
  );
}

function Banners() {
  const banners = useStore((s) => s.banners);
  return (
    <div class="banners" aria-live="polite">
      {banners.map((b) => (
        <div key={b.id} class={`banner ${b.level}`} role={b.level === 'error' ? 'alert' : 'status'}>
          <Icon name={b.level === 'success' ? 'check' : b.level === 'error' ? 'info' : 'info'} size={20} />
          <span>{b.text}</span>
        </div>
      ))}
    </div>
  );
}

const DOCK: { tab: Tab; icon: string; label: string }[] = [
  { tab: 'dashboard', icon: 'dashboard', label: '仪表盘' },
  { tab: 'proxies', icon: 'proxies', label: '代理' },
  { tab: 'profiles', icon: 'profiles', label: '配置' },
  { tab: 'tools', icon: 'tools', label: '工具' },
];

// wide screens: FlClash's desktop navigation also lists requests (and logs when open)
const SIDE: { tab: Tab; page?: string; icon: string; label: string }[] = [
  { tab: 'dashboard', icon: 'dashboard', label: '仪表盘' },
  { tab: 'proxies', icon: 'proxies', label: '代理' },
  { tab: 'profiles', icon: 'profiles', label: '配置' },
  { tab: 'tools', page: 'requests', icon: 'requests', label: '请求' },
  { tab: 'tools', page: 'logs', icon: 'logs', label: '日志' },
  { tab: 'tools', icon: 'tools', label: '工具' },
];

function Shell() {
  const r = useRoute();
  useEffect(() => {
    window.scrollTo(0, 0);
  }, [r.tab, r.page, r.arg]);
  let body;
  if (r.tab === 'dashboard') body = <Dashboard />;
  else if (r.tab === 'proxies') body = r.page === 'providers' ? <Providers /> : <Proxies />;
  else if (r.tab === 'profiles') body = r.page ? <ProfilePage page={r.page} arg={r.arg} /> : <Profiles />;
  else body = r.page ? <ToolPage page={r.page} arg={r.arg} /> : <Tools />;
  const sideOn = (s: (typeof SIDE)[number]) => s.tab === r.tab && (s.page ? r.page === s.page : !SIDE.some((x) => x.page && x.tab === r.tab && x.page === r.page));
  return (
    <div class="app">
      <nav class="side" aria-label="导航">
        <div class="side-brand">
          <img src="./favicon.svg" alt="" />
          Concord
        </div>
        {SIDE.map((s) => (
          <button key={s.label} class={`side-item ${sideOn(s) ? 'on' : ''}`} onClick={() => (s.page ? go(s.tab, s.page) : switchTab(s.tab))}>
            <Icon name={s.icon} />
            {s.label}
          </button>
        ))}
      </nav>
      <main class="main">{body}</main>
      {!r.page && (
        <nav class="dock" aria-label="导航">
          {DOCK.map((d) => (
            <button key={d.tab} class={`dock-item ${r.tab === d.tab ? 'on' : ''}`} onClick={() => switchTab(d.tab)} aria-current={r.tab === d.tab ? 'page' : undefined}>
              <Icon name={d.icon} filled size={28} />
              <span>{d.label}</span>
            </button>
          ))}
        </nav>
      )}
    </div>
  );
}

export function App() {
  useTheme();
  const auth = useStore((s) => s.auth);
  useEffect(() => {
    if (!getToken()) setState({ auth: 'login' });
    // A1-4: a failed first read opens the panel only while the answer was no answer (the module
    // unreachable, auth still 'checking'); a 401 (a stale stored password) has set 'login' already
    // and stays there, instead of showing the dashboard until the next 401 a second later
    else refreshStatus().then((s) => !s && getState().auth === 'checking' && setState({ auth: 'ok' }));
    startStatusPoll();
  }, []);
  return (
    <>
      {auth === 'checking' ? (
        <div class="loading-full">
          <Spinner size={32} />
        </div>
      ) : auth === 'login' ? (
        <Login />
      ) : (
        <Shell />
      )}
      <Banners />
      <OverlayHost />
    </>
  );
}

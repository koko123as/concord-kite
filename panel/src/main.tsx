import { render } from 'preact';
import { App } from './app';
import { setToken } from './api';
import { refreshStatus } from './data';
import './styles.css';

// `concordd service panel` and the KernelSU page open #/?token=...: keep it and drop it from the URL
// (also while the panel is open: the browser may reuse the tab, which only changes the hash)
function takeToken(): boolean {
  const h = location.hash;
  const i = h.indexOf('?');
  if (i < 0) return false;
  const q = new URLSearchParams(h.slice(i + 1));
  const t = q.get('token');
  if (!t) return false;
  setToken(t);
  q.delete('token');
  const rest = q.toString();
  history.replaceState(null, '', location.pathname + h.slice(0, i) + (rest ? `?${rest}` : ''));
  return true;
}
takeToken();
window.addEventListener('hashchange', () => {
  if (takeToken()) refreshStatus();
});

// the old panel (zashboard) registered a caching service worker; remove it and its caches
if ('serviceWorker' in navigator) {
  navigator.serviceWorker
    .getRegistrations()
    .then((rs) => rs.forEach((r) => r.unregister()))
    .catch(() => {});
}
if ('caches' in window) {
  caches
    .keys()
    .then((ks) => ks.forEach((k) => caches.delete(k)))
    .catch(() => {});
}

render(<App />, document.getElementById('app')!);

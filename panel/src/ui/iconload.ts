// Icons the module serves (a=appicon: an app's launcher icon read from its APK; a=groupicon: a
// proxy group's `icon:` downloaded once by the module), shared by access.tsx and groupicon.tsx.
//
// The protocol is concordd's (native/concordd/src/api.rs appicon / groupicon / icon_busy):
//   200 image/*              the icon (cached on the device; Cache-Control private, max-age=86400)
//   404 + Retry-After: N     busy: its slots are taken (2 for APK reads, 4 for downloads) or this
//                            icon is already being worked on; nothing is remembered, ask again
//                            after N seconds
//   404 without Retry-After  this app / group has no icon (the device remembers it too)
//   400                      a package name / address the module refuses
// So the panel asks at most as many at once as the module has slots, waits out a busy answer
// and asks again (a few times), and remembers a real "no icon" for the session; a failure that
// may pass (no answer, a timeout, 401, 5xx) shows the placeholder now and is asked again the
// next time the icon is shown.
import { getImage } from '../api';

export type IconKind = 'appicon' | 'groupicon';

/** requests at once per kind: concordd's APP_ICONS / GROUP_ICONS slots (api.rs) */
const MAX: Record<IconKind, number> = { appicon: 2, groupicon: 4 };
/** asks per icon while the module answers busy */
const TRIES = 4;
/** longest wait for one Retry-After, seconds */
const MAX_WAIT = 10;

const cache = new Map<string, string>(); // kind + key -> object URL, '' = no icon
const inflight = new Map<string, Promise<string>>();
const running: Record<IconKind, number> = { appicon: 0, groupicon: 0 };
const waiting: Record<IconKind, (() => void)[]> = { appicon: [], groupicon: [] };

const id = (kind: IconKind, key: string) => `${kind}\n${key}`;

function slot(kind: IconKind): Promise<() => void> {
  return new Promise((resolve) => {
    const go = () => {
      running[kind]++;
      resolve(() => {
        running[kind]--;
        waiting[kind].shift()?.();
      });
    };
    if (running[kind] < MAX[kind]) go();
    else waiting[kind].push(go);
  });
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** an object URL, '' for "no icon" (remembered), null for a failure that may pass (not remembered) */
async function fetchIcon(kind: IconKind, q: Record<string, string>): Promise<string | null> {
  for (let i = 1; ; i++) {
    const done = await slot(kind);
    const r = await getImage(kind, q).finally(done);
    if (r.blob) return URL.createObjectURL(r.blob);
    if (r.status === 404 && r.retryAfter > 0) {
      if (i >= TRIES) return null;
      await sleep(Math.min(r.retryAfter, MAX_WAIT) * 1000);
      continue;
    }
    // 404 no icon, 400 refused, 200 that is not an image: the same answer next time
    if (r.status === 404 || r.status === 400 || (r.status >= 200 && r.status < 300)) return '';
    return null;
  }
}

/** the icon already known for this session: a URL, '' (no icon) or undefined (not asked yet) */
export function knownIcon(kind: IconKind, key: string): string | undefined {
  return cache.get(id(kind, key));
}

/** The icon's object URL, '' when there is none or it could not be had (placeholder). One request
 * per icon at a time, at most MAX[kind] at once. */
export function loadIcon(kind: IconKind, key: string, q: Record<string, string>): Promise<string> {
  const k = id(kind, key);
  const c = cache.get(k);
  if (c !== undefined) return Promise.resolve(c);
  let p = inflight.get(k);
  if (!p) {
    p = fetchIcon(kind, q).then((u) => {
      inflight.delete(k);
      if (u !== null) cache.set(k, u);
      return u ?? '';
    });
    inflight.set(k, p);
  }
  return p;
}

/** an icon the browser could not draw: the placeholder from now on */
export function dropIcon(kind: IconKind, key: string) {
  const k = id(kind, key);
  const u = cache.get(k);
  if (u) URL.revokeObjectURL(u);
  cache.set(k, '');
}

// ---------------------------------------------------------------- on screen
// Rows ask for their icon only once they are on screen (or within MARGIN of it). Checked by
// position on a short timer while any row waits, not with IntersectionObserver: with it, a row
// added to a list already shown (显示系统应用) never asked for its icon in panel_e2e (headless
// Chromium; the observer not firing for it is the likely cause, not pinned down), and rows also
// move without a scroll when the list is filtered, which a position check sees as well.
const MARGIN = 200;
const watched = new Map<Element, () => void>();
let timer: ReturnType<typeof setInterval> | undefined;

function sweep() {
  const h = window.innerHeight + MARGIN;
  for (const [el, cb] of [...watched]) {
    if (!el.isConnected) {
      watched.delete(el);
      continue;
    }
    const r = el.getBoundingClientRect();
    if (r.bottom >= -MARGIN && r.top <= h) {
      watched.delete(el);
      cb();
    }
  }
  if (!watched.size && timer !== undefined) {
    clearInterval(timer);
    timer = undefined;
  }
}

/** `cb` once `el` is on screen; the returned function stops watching */
export function whenVisible(el: Element, cb: () => void): () => void {
  watched.set(el, cb);
  setTimeout(sweep, 0);
  if (timer === undefined) timer = setInterval(sweep, 300);
  return () => {
    watched.delete(el);
  };
}

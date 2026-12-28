// Proxy-group icons (the `icon:` of a proxy-groups entry, which the core's /proxies returns), as
// FlClash shows them next to the group name. An http(s) icon is fetched by the module
// (api groupicon: downloaded once with short time limits, cached on the device, served from
// this origin, so the panel needs no outside access and never waits long); a data: icon is used
// as it is. Without an icon, or while / when it cannot be loaded, the group's first letter.
import { useEffect, useState } from 'preact/hooks';
import { getImage } from '../api';

const cache = new Map<string, string>(); // icon -> object / data URL, '' = could not be loaded
const inflight = new Map<string, Promise<string>>();

function load(icon: string): Promise<string> {
  if (/^data:image\//i.test(icon)) return Promise.resolve(icon);
  if (!/^https?:\/\//i.test(icon)) return Promise.resolve('');
  let p = inflight.get(icon);
  if (!p) {
    p = getImage('groupicon', { u: icon }).then(({ blob }) => (blob ? URL.createObjectURL(blob) : ''));
    inflight.set(icon, p);
    p.then((u) => {
      cache.set(icon, u);
      inflight.delete(icon);
    });
  }
  return p;
}

export function GroupIcon(props: { name: string; icon?: string }) {
  const icon = (props.icon || '').trim();
  const [src, setSrc] = useState<string>(() => (icon ? cache.get(icon) || '' : ''));
  useEffect(() => {
    if (!icon) {
      setSrc('');
      return;
    }
    const c = cache.get(icon);
    if (c !== undefined) {
      setSrc(c);
      return;
    }
    let live = true;
    load(icon).then((u) => live && setSrc(u));
    return () => {
      live = false;
    };
  }, [icon]);
  if (src)
    return (
      <img
        class="group-icon"
        src={src}
        alt=""
        data-icon={icon}
        onError={() => {
          cache.set(icon, '');
          setSrc('');
        }}
      />
    );
  return (
    <span class="mono-tile" data-icon={icon || undefined}>
      {[...props.name][0]}
    </span>
  );
}

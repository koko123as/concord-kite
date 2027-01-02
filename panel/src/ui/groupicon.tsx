// Proxy-group icons (the `icon:` of a proxy-groups entry, which the core's /proxies returns), as
// FlClash shows them next to the group name. An http(s) icon is fetched by the module
// (api groupicon: downloaded once with short time limits, cached on the device, served from
// this origin, so the panel needs no outside access and never waits long; at most 4 at once and
// a busy answer waited out, iconload.ts); a data: icon is used as it is. Without an icon, or
// while / when it cannot be loaded, the group's first letter.
import { useEffect, useState } from 'preact/hooks';
import { dropIcon, knownIcon, loadIcon } from './iconload';

function resolve(icon: string): Promise<string> {
  if (/^data:image\//i.test(icon)) return Promise.resolve(icon);
  if (!/^https?:\/\//i.test(icon)) return Promise.resolve('');
  return loadIcon('groupicon', icon, { u: icon });
}

function known(icon: string): string {
  if (/^data:image\//i.test(icon)) return icon;
  return (icon && knownIcon('groupicon', icon)) || '';
}

export function GroupIcon(props: { name: string; icon?: string }) {
  const icon = (props.icon || '').trim();
  const [src, setSrc] = useState<string>(() => known(icon));
  useEffect(() => {
    if (!icon) {
      setSrc('');
      return;
    }
    const c = known(icon);
    if (c || knownIcon('groupicon', icon) !== undefined) {
      setSrc(c);
      return;
    }
    let live = true;
    resolve(icon).then((u) => live && setSrc(u));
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
          if (/^https?:\/\//i.test(icon)) dropIcon('groupicon', icon);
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

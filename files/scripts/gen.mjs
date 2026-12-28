// Concord TProxy: structured profile generation (QuickJS + js-yaml), called by gen.sh / lib.sh.
//   qjs -m gen.mjs base KIND TPL OUT [URL]   KIND: legacy-url | legacy-direct | nodes-file | nodes-url
//   qjs -m gen.mjs build PARAMS.json OUT      the profile the core runs (see gen.sh for PARAMS)
//   qjs -m gen.mjs proxies IN OUT            only the top-level proxies (sanitize's provider file);
//                                            prints how many; exit 3 when there are none
//   qjs -m gen.mjs names IN                  node names, one per line, in order
//   qjs -m gen.mjs tojson IN OUT             the same document as JSON (parsed once, later steps
//                                            read it with JSON.parse)
//   qjs -m gen.mjs drop IN OUT "I J .." [groups]  remove nodes by original index; with "groups"
//                                            also take their names out of the proxy-groups (a
//                                            group left empty gets DIRECT) and print the names
// Messages for the user go to stderr as "WARN: " / "INFO: " / "ERROR: " lines (gen.sh passes them
// on). Files written are JSON documents (a YAML subset). YAML is parsed as data (anchors, aliases and merge keys resolved; no timestamps, so dates
// stay strings; duplicate keys: the last one wins) and written back without references.
import * as std from 'qjs:std';
import yaml from './js-yaml.mjs';

const SCHEMA = yaml.CORE_SCHEMA.extend({ implicit: [yaml.types.merge] });
const err = (s) => std.err.puts(s + '\n');
const fail = (m) => { err('ERROR: ' + m); std.exit(1); };
const read = (f) => { const s = std.loadFile(f); if (s == null) fail('cannot read ' + f); return s; };
const clean = (s) => s.replace(/^\uFEFF/, '').replace(/\r$/gm, '');
const parse = (text, what) => {
  text = clean(text);
  // our own intermediate files are JSON (a YAML subset the core reads too): parse them fast
  const body = text.replace(/^(#[^\n]*\n|[ \t]*\n)*/, '');
  if (body.startsWith('{')) { try { return JSON.parse(body); } catch (e) { /* YAML flow map: below */ } }
  try { return yaml.load(text, { schema: SCHEMA, json: true }); }
  catch (e) { fail(what + ': ' + String(e.message).split('\n')[0]); }
};
const load = (f, what) => parse(read(f), what || f);
const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
// output is JSON (valid YAML 1.2, read by the core as is): js-yaml's dump costs as much as its
// load on QuickJS, JSON.stringify almost nothing (r8-fix30 measurements in CHANGELOG)
const dump = (o) => JSON.stringify(o, null, 2) + '\n';
const write = (f, s) => { const h = std.open(f, 'w'); if (!h) fail('cannot write ' + f); h.puts(s); h.close(); };

// ------------------------------------------------------------------ base profiles
function base(kind, tplF, outF, url) {
  const tpl = load(tplF, 'template');
  if (!isObj(tpl)) fail('template is not a YAML map');
  const pp = isObj(tpl['proxy-providers']) ? tpl['proxy-providers'] : {};
  if (kind === 'legacy-url' || kind === 'nodes-url') {
    // the template's subscription placeholder becomes the address
    for (const p of Object.values(pp)) if (isObj(p) && p.url === '__SUB_URL__') p.url = url;
  } else if (kind === 'nodes-file') {
    // provider "sub" becomes a local file provider (we download it ourselves)
    if (isObj(pp.sub)) { if (pp.sub.type === 'http') pp.sub.type = 'file'; delete pp.sub.url; }
  } else if (kind === 'legacy-direct') {
    // first install, nothing to proxy yet: no providers, groups keep only their own members
    delete tpl['proxy-providers'];
    for (const g of Array.isArray(tpl['proxy-groups']) ? tpl['proxy-groups'] : []) {
      if (!isObj(g)) continue;
      delete g.use;
      if (!Array.isArray(g.proxies)) g.proxies = ['DIRECT'];
    }
  } else fail('unknown base kind ' + kind);
  write(outF, dump(tpl));
}

// ------------------------------------------------------------------ build
const DROP = ['port', 'socks-port', 'redir-port', 'mixed-port', 'tproxy-port', 'allow-lan', 'bind-address',
  'routing-mark', 'external-controller', 'external-controller-tls', 'external-controller-unix',
  'external-controller-pipe', 'external-controller-cors', 'secret', 'external-ui', 'external-ui-url',
  'external-ui-name', 'external-doh-server', 'tun', 'listeners', 'interface-name', 'log-level', 'ipv6', 'dns',
  'sniffer', 'lan-allowed-ips', 'lan-disallowed-ips', 'tuic-server', 'ss-config', 'vmess-config',
  'shadowsocks-config', 'profile'];
const KEEPALIVE_DROP = ['keep-alive-interval', 'keep-alive-idle', 'disable-keep-alive', 'tcp-concurrent'];
const LEVELS = ['silent', 'error', 'warning', 'info', 'debug'];
const TUNED = ['url-test', 'fallback', 'load-balance', 'smart'];
const BUILTIN_TARGETS = ['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE', 'GLOBAL'];

// rule-set names referenced by a string ("rule-set:a" or "rule-set:a,b")
function ruleSetRefs(s) {
  const out = [];
  const re = /rule-set:([^"' \t\]]+)/g;
  let m;
  while ((m = re.exec(s)) !== null) for (const n of m[1].split(',')) if (n) out.push(n);
  return out;
}

// drop every dns entry that references a rule-set the profile does not define
function dropRuleSets(node, keep) {
  let n = 0;
  const bad = (s) => typeof s === 'string' && ruleSetRefs(s).some((r) => !keep.has(r));
  if (Array.isArray(node)) {
    for (let i = node.length - 1; i >= 0; i--) {
      if (bad(node[i])) { node.splice(i, 1); n++; } else n += dropRuleSets(node[i], keep);
    }
  } else if (isObj(node)) {
    for (const k of Object.keys(node)) {
      if (bad(k) || bad(node[k])) { delete node[k]; n++; } else n += dropRuleSets(node[k], keep);
    }
  }
  return n;
}

const num = (v) => (typeof v === 'number' ? v : typeof v === 'string' && /^[0-9]+$/.test(v.trim()) ? Number(v) : null);

// url-test / fallback / load-balance groups and provider health checks: lazy, interval >= min
function tuneHealth(cfg, min) {
  for (const g of Array.isArray(cfg['proxy-groups']) ? cfg['proxy-groups'] : []) {
    if (!isObj(g) || !TUNED.includes(String(g.type))) continue;
    const iv = num(g.interval);
    if (g.interval === undefined) g.interval = min;
    else if (iv !== null && iv > 0 && iv < min) g.interval = min;
    g.lazy = true;
  }
  for (const p of isObj(cfg['proxy-providers']) ? Object.values(cfg['proxy-providers']) : []) {
    const hc = isObj(p) ? p['health-check'] : null;
    if (!isObj(hc)) continue;
    const iv = num(hc.interval);
    if (iv !== null && iv > 0 && iv < min) hc.interval = min;
    hc.lazy = true;
  }
}

function targetNames(cfg) {
  const n = new Set(BUILTIN_TARGETS);
  for (const k of ['proxies', 'proxy-groups']) {
    for (const x of Array.isArray(cfg[k]) ? cfg[k] : []) if (isObj(x) && x.name != null && x.name !== '') n.add(String(x.name));
  }
  return n;
}

function build(paramsF, outF) {
  const P = JSON.parse(read(paramsF));
  const baseText = read(P.base);
  const b = parse(baseText, 'profile');
  if (!isObj(b) || !['proxies', 'proxy-providers', 'proxy-groups', 'rules'].some((k) => k in b)) {
    fail('not a Clash/mihomo YAML profile');
  }
  const tpl = load(P.tpl, 'template');
  let level = P.logLevel || (typeof b['log-level'] === 'string' ? b['log-level'] : '');
  if (!LEVELS.includes(level)) level = 'warning';
  const v6 = !!P.ipv6;

  // DNS block
  let dns = null, fromSub = false;
  if (P.subDns && !P.noSubDns) {
    const src = P.dnsSrc ? std.loadFile(P.dnsSrc) : null;
    if (src != null && src.length > 0) {
      const s = P.dnsSrc === P.base ? b : parse(src, 'subscription');
      const d = isObj(s) ? s.dns : null;
      if (isObj(d) && Object.keys(d).some((k) => k.includes('nameserver'))) {
        const keep = new Set(P.mode === 'full' && isObj(b['rule-providers']) ? Object.keys(b['rule-providers']) : []);
        delete d.listen; delete d.ipv6;
        const dropped = dropRuleSets(d, keep);
        dns = { listen: '0.0.0.0:' + P.dnsPort, ipv6: v6, ...d };
        if (!('default-nameserver' in dns)) dns['default-nameserver'] = ['223.5.5.5', '119.29.29.29'];
        if (dropped) err('rule-set entries dropped: ' + dropped);
        fromSub = true;
      } else err('WARN: subscription has no usable dns block, using built-in DNS');
    } else err('WARN: subscription not downloaded yet, using built-in DNS');
  }
  if (!dns) {
    dns = isObj(tpl.dns) ? tpl.dns : { enable: true };
    dns.listen = '0.0.0.0:' + P.dnsPort;
    dns.ipv6 = v6;
  }
  const sniffer = P.sniffer ? (isObj(tpl.sniffer) ? tpl.sniffer : { enable: true }) : { enable: false };

  const out = {
    'mixed-port': 0,
    'tproxy-port': P.tproxyPort,
    'allow-lan': true,
    'bind-address': '*',
    'routing-mark': P.routingMark,
    'external-controller': '127.0.0.1:' + P.controllerPort,
    secret: String(P.secret),
    'external-ui': 'ui',
    'log-level': level,
    ipv6: v6,
    profile: { 'store-selected': true, 'store-fake-ip': true },
  };
  // the panel's exit-address lookup (concordd exitip.rs) goes through the core here: HTTP only,
  // 127.0.0.1 only, the panel token as password, routed by the rules like any app
  if (P.probePort > 0) {
    out.listeners = [{ name: 'concord-probe', type: 'http', port: P.probePort, listen: '127.0.0.1', users: [{ username: 'probe', password: String(P.secret) }] }];
  }
  const drop = new Set(P.keepalive ? DROP.concat(KEEPALIVE_DROP) : DROP);
  if (P.keepalive) Object.assign(out, { 'keep-alive-interval': 60, 'keep-alive-idle': 600, 'tcp-concurrent': false });
  for (const [k, v] of Object.entries(b)) if (!drop.has(k)) out[k] = v;
  out.sniffer = sniffer;
  out.dns = dns;

  if (P.healthTune) tuneHealth(out, P.healthMin);

  // custom rules go first; a rule whose target does not exist in this profile is skipped
  if (P.rulesFile) {
    const rt = std.loadFile(P.rulesFile);
    if (rt) {
      const names = targetNames(out);
      const add = [];
      for (let r of rt.split('\n')) {
        r = r.replace(/\r$/, '');
        if (/^[ \t]*$/.test(r) || r.startsWith('#')) continue;
        const f = r.split(',');
        let t = f[f.length - 1];
        if ((t === 'no-resolve' || t === 'src') && f.length > 1) t = f[f.length - 2];
        if (names.has(t)) add.push(r);
        else err('WARN: custom rule skipped, target not in this profile: ' + t);
      }
      if (add.length) out.rules = add.concat(Array.isArray(out.rules) ? out.rules : []);
    }
  }
  write(outF, '# generated by Concord TProxy (' + P.mode + ') - edit the profile in the panel, not this file\n' + dump(out));
  if (fromSub) err("INFO: using the subscription's dns block");
}

// ------------------------------------------------------------------ sanitize helpers
const nodeName = (p) => (isObj(p) && p.name != null ? String(p.name) : '?');

function proxiesOnly(inF, outF) {
  const c = load(inF, 'profile');
  const px = isObj(c) && Array.isArray(c.proxies) ? c.proxies : [];
  if (!px.length) std.exit(3);
  write(outF, dump({ proxies: px }));
  std.out.puts(px.length + '\n');
}

function names(inF) {
  const c = load(inF, 'profile');
  for (const p of isObj(c) && Array.isArray(c.proxies) ? c.proxies : []) std.out.puts(nodeName(p) + '\n');
}

function dropNodes(inF, outF, idx, groups) {
  const c = load(inF, 'profile');
  const px = isObj(c) && Array.isArray(c.proxies) ? c.proxies : [];
  const D = new Set(String(idx || '').split(/\s+/).filter(Boolean).map(Number));
  const gone = new Set();
  c.proxies = px.filter((p, i) => { if (D.has(i)) { gone.add(nodeName(p)); return false; } return true; });
  if (groups) {
    for (const g of Array.isArray(c['proxy-groups']) ? c['proxy-groups'] : []) {
      if (!isObj(g) || !Array.isArray(g.proxies)) continue;
      const before = g.proxies.length;
      g.proxies = g.proxies.filter((n) => !gone.has(String(n)));
      if (!g.proxies.length && before) g.proxies = ['DIRECT'];
    }
    px.forEach((p, i) => { if (D.has(i)) std.out.puts(nodeName(p) + '\n'); });
  }
  write(outF, dump(c));
}

const [, cmd, a1, a2, a3, a4] = scriptArgs;
switch (cmd) {
  case 'base': base(a1, a2, a3, a4); break;
  case 'build': build(a1, a2); break;
  case 'proxies': proxiesOnly(a1, a2); break;
  case 'names': names(a1); break;
  case 'tojson': { const c = load(a1, 'profile'); write(a2, dump(c)); break; }
  case 'drop': dropNodes(a1, a2, a3, a4 === 'groups'); break;
  default: fail('usage: gen.mjs base|build|proxies|names|drop ...');
}

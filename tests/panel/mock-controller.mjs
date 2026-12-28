// A stand-in for the core's Clash-compatible external controller, for the panel end-to-end test
// (native/concordd/tests/panel_e2e.rs). Node only, no packages. Serves the routes the panel uses,
// the websocket streams (traffic / memory / logs / connections) and a subscription file, with mihomo-style
// CORS and secret checks. Every request is appended to CALLS (one JSON line each).
// Usage: node mock-controller.mjs PORT SECRET CALLS SUB_FILE
import { createServer } from 'node:http';
import { createHash } from 'node:crypto';
import { appendFileSync, readFileSync } from 'node:fs';

const [port, secret, callsFile, subFile] = process.argv.slice(2);
const log = (o) => appendFileSync(callsFile, JSON.stringify(o) + '\n');

// a 4x4 PNG (zlib-compressed RGB), the icon of the PROXY group
const ICON_PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAQAAAAECAIAAAAmkwkpAAAAEElEQVR4nGPQqLgDRwzEcQBekhfB6VjiUQAAAABJRU5ErkJggg==', 'base64');
const node = (name, type, delay) => ({ name, type, udp: true, history: delay ? [{ time: new Date().toISOString(), delay }] : [] });
const proxies = {
  'HK 01': node('HK 01', 'Shadowsocks', 120),
  'JP-02': node('JP-02', 'Trojan', 0),
  'US 03': node('US 03', 'Vmess', 780),
  DIRECT: node('DIRECT', 'Direct'),
  REJECT: node('REJECT', 'Reject'),
  // the core returns each group's `icon:` (concord crates/controller shapes.rs group()); one that
  // loads, one whose address answers 404 (the panel falls back to the first letter)
  PROXY: { name: 'PROXY', type: 'Selector', now: 'HK 01', all: ['AUTO', 'HK 01', 'JP-02', 'US 03', 'DIRECT'], history: [], udp: true, icon: `http://127.0.0.1:${port}/icons/proxy.png` },
  AUTO: { name: 'AUTO', type: 'URLTest', now: 'HK 01', all: ['HK 01', 'JP-02', 'US 03'], history: [], udp: true, icon: `http://127.0.0.1:${port}/icons/missing.png` },
  GLOBAL: { name: 'GLOBAL', type: 'Selector', now: 'PROXY', all: ['PROXY', 'AUTO', 'DIRECT', 'REJECT'], history: [], udp: true },
};
let mode = 'rule';
let conns = [1, 2, 3].map((i) => ({
  id: `c${i}`,
  upload: 1000 * i,
  download: 50000 * i,
  start: new Date(Date.now() - i * 60000).toISOString(),
  chains: ['HK 01', 'PROXY'],
  rule: 'DOMAIN-SUFFIX',
  rulePayload: 'example.com',
  metadata: { network: 'tcp', type: 'TPROXY', sourceIP: '10.0.0.2', sourcePort: String(40000 + i), destinationIP: '93.184.216.34', destinationPort: '443', host: `host${i}.example.com`, uid: 10123 },
}));
const rules = [
  { type: 'DomainSuffix', payload: 'example.com', proxy: 'PROXY' },
  { type: 'GeoIP', payload: 'CN', proxy: 'DIRECT' },
  { type: 'Match', payload: '', proxy: 'PROXY' },
];

function cors(req, res) {
  res.setHeader('Access-Control-Allow-Origin', req.headers.origin || '*');
  res.setHeader('Vary', 'Origin');
  res.setHeader('Access-Control-Allow-Private-Network', 'true');
}
function send(res, code, body) {
  res.statusCode = code;
  if (body === undefined) return res.end();
  res.setHeader('Content-Type', 'application/json');
  res.end(JSON.stringify(body));
}
function authed(req, url) {
  const h = req.headers.authorization || '';
  return h === `Bearer ${secret}` || url.searchParams.get('token') === secret;
}
async function body(req) {
  let b = '';
  for await (const c of req) b += c;
  try {
    return b ? JSON.parse(b) : {};
  } catch {
    return {};
  }
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const path = decodeURIComponent(url.pathname);
  cors(req, res);
  if (req.method === 'OPTIONS') {
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE');
    res.setHeader('Access-Control-Allow-Headers', req.headers['access-control-request-headers'] || 'Authorization, Content-Type');
    return send(res, 204);
  }
  if (path === '/sub.yaml') {
    log({ m: req.method, p: path, ua: req.headers['user-agent'] });
    res.setHeader('subscription-userinfo', 'upload=1048576; download=5242880; total=107374182400; expire=1900000000');
    res.setHeader('Content-Type', 'text/yaml');
    return res.end(readFileSync(subFile));
  }
  // proxy-group icons (`icon:` in proxy-groups), fetched by concordd (api groupicon), no secret
  if (path.startsWith('/icons/')) {
    log({ m: req.method, p: path });
    if (path === '/icons/proxy.png') {
      res.writeHead(200, { 'Content-Type': 'image/png' });
      return res.end(ICON_PNG);
    }
    return send(res, 404, { message: 'not found' });
  }
  if (!authed(req, url)) return send(res, 401, { message: 'Unauthorized' });
  const b = ['PUT', 'PATCH', 'POST'].includes(req.method) ? await body(req) : undefined;
  log({ m: req.method, p: path, q: url.search, b });
  let m;
  if (req.method === 'GET' && path === '/version') return send(res, 200, { version: 'mock-1.0', meta: true });
  if (req.method === 'GET' && path === '/configs') return send(res, 200, { mode, 'log-level': 'info' });
  if (req.method === 'PATCH' && path === '/configs') {
    if (b.mode) mode = b.mode;
    return send(res, 204);
  }
  if (req.method === 'GET' && path === '/proxies') return send(res, 200, { proxies });
  if ((m = path.match(/^\/proxies\/(.+)\/delay$/)) && req.method === 'GET') {
    const p = proxies[m[1]];
    if (!p) return send(res, 404, { message: 'not found' });
    if (m[1] === 'JP-02') return send(res, 504, { message: 'Timeout' });
    return send(res, 200, { delay: 88 });
  }
  if ((m = path.match(/^\/proxies\/([^/]+)$/)) && req.method === 'PUT') {
    const g = proxies[m[1]];
    if (!g || !g.all || !g.all.includes(b.name)) return send(res, 400, { message: 'bad proxy' });
    g.now = b.name;
    return send(res, 204);
  }
  if ((m = path.match(/^\/group\/([^/]+)\/delay$/)) && req.method === 'GET') {
    const g = proxies[m[1]];
    if (!g) return send(res, 404, { message: 'not found' });
    const r = {};
    g.all.forEach((n, i) => n !== 'JP-02' && (r[n] = 50 + i * 10));
    return send(res, 200, r);
  }
  if (path === '/connections' && req.method === 'GET') return send(res, 200, { downloadTotal: 9e6, uploadTotal: 3e5, connections: conns, memory: 0 });
  if (path === '/connections' && req.method === 'DELETE') {
    conns = [];
    return send(res, 204);
  }
  if ((m = path.match(/^\/connections\/(.+)$/)) && req.method === 'DELETE') {
    conns = conns.filter((c) => c.id !== m[1]);
    return send(res, 204);
  }
  if (path === '/rules') return send(res, 200, { rules });
  if (path === '/providers/proxies') return send(res, 200, { providers: { sub1: { name: 'sub1', type: 'Proxy', vehicleType: 'HTTP', proxies: [proxies['HK 01']], updatedAt: new Date().toISOString() }, default: { name: 'default', type: 'Proxy', vehicleType: 'Compatible', proxies: [] } } });
  if ((m = path.match(/^\/providers\/proxies\/([^/]+)(\/healthcheck)?$/))) return send(res, 204);
  if (path === '/providers/rules') return send(res, 200, { providers: { ads: { name: 'ads', behavior: 'domain', ruleCount: 1234, type: 'Rule', updatedAt: new Date().toISOString(), vehicleType: 'HTTP' } } });
  if ((m = path.match(/^\/providers\/rules\/([^/]+)$/)) && req.method === 'PUT') return send(res, 204);
  return send(res, 404, { message: 'no route' });
});

// ---------------------------------------------------------------- websockets (server frames, text only)
function frame(s) {
  const p = Buffer.from(s);
  const h = p.length < 126 ? Buffer.from([0x81, p.length]) : p.length < 65536 ? Buffer.from([0x81, 126, p.length >> 8, p.length & 255]) : null;
  return Buffer.concat([h, p]);
}
server.on('upgrade', (req, sock) => {
  const url = new URL(req.url, 'http://x');
  log({ m: 'WS', p: url.pathname, q: url.search });
  if (!authed(req, url)) {
    sock.end('HTTP/1.1 401 Unauthorized\r\n\r\n');
    return;
  }
  const acc = createHash('sha1').update(req.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  sock.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${acc}\r\n\r\n`);
  let n = 0;
  const tick = () => {
    n++;
    let msg;
    if (url.pathname === '/traffic') msg = { up: 1000 + n * 300, down: 40000 + (n % 5) * 9000, upTotal: 3e5 + n * 1000, downTotal: 9e6 + n * 40000 };
    else if (url.pathname === '/memory') msg = { inuse: 48 * 1024 * 1024 + n * 1024, oslimit: 0 };
    else if (url.pathname === '/logs') msg = { type: ['info', 'warning', 'debug', 'error'][n % 4], payload: `[TCP] 10.0.0.2:4000${n % 10} --> host${n}.example.com:443 match DomainSuffix(example.com) using PROXY[HK 01]` };
    else if (url.pathname === '/connections') msg = { downloadTotal: 9e6, uploadTotal: 3e5, connections: conns, memory: 0 };
    else return;
    if (!sock.destroyed) sock.write(frame(JSON.stringify(msg)));
  };
  tick();
  const iv = setInterval(tick, 1000);
  sock.on('data', (d) => {
    if ((d[0] & 0x0f) === 8) sock.end();
  });
  sock.on('close', () => clearInterval(iv));
  sock.on('error', () => clearInterval(iv));
});

server.listen(Number(port), '127.0.0.1', () => console.log(`mock controller on ${port}`));

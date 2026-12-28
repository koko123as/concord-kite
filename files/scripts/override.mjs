// Concord TProxy: run a FlClash-style override script: const main = (config) => config
//   qjs -m override.mjs IN.json SCRIPT.js OUT.json   (started by concordd gen, see gen.rs)
// The profile comes in as JSON (concordd parsed the YAML) and goes back as JSON.
import * as std from 'qjs:std';
const [, inF, scriptF, outF] = scriptArgs;
const die = (m) => { std.err.puts(String(m).split('\n')[0].slice(0, 300) + '\n'); std.exit(1); };
let config, code;
try { config = JSON.parse(std.loadFile(inF)); } catch (e) { die('input: ' + e.message); }
code = std.loadFile(scriptF);
if (code == null) die('cannot read script');
let fn;
try { fn = new Function('config', code + '\n;return typeof main === "function" ? main(config) : undefined;'); }
catch (e) { die('syntax: ' + e.message); }
let res;
try { res = fn(config); if (res && typeof res.then === 'function') res = await res; }
catch (e) { die('runtime: ' + (e && e.message || e)); }
if (res === undefined) die('main(config) is missing or returned nothing');
if (res === null || typeof res !== 'object' || Array.isArray(res)) die('main(config) must return the config object');
let out;
try { out = JSON.stringify(res); } catch (e) { die('output: ' + e.message); }
const f = std.open(outF, 'w'); if (!f) die('cannot write output'); f.puts(out); f.close();

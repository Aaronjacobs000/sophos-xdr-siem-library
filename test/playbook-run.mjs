// Runs a whole playbook template offline, for tests: every task in order, loops included, with the test
// CEL evaluator (cel-eval.mjs) and an answer() that stands in for every connector action, sub-playbook
// and interface. A time is a number of seconds that string() writes out as Sophos Fusion does.
import { readFileSync } from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseYaml, toJS, get } from '../tools/lib/yaml.mjs';
import { evalCel } from './cel-eval.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
class Expr { constructor(text) { this.text = text; } }
// A value of a task: a single-quoted string is text, and any other string is an expression.
const value = (n) => (n.kind === 'map' ? Object.fromEntries(n.entries.map((e) => [e.key, value(e.value)])) : n.kind === 'seq' ? n.items.map(value)
  : typeof n.value === 'string' && n.style !== 'single' ? new Expr(n.value) : n.value);

/** A template from playbooks/, or from its text: the parsed file, with its tasks kept as expressions and text. */
export function loadPlaybook(rel, text = readFileSync(path.join(ROOT, 'playbooks', rel, 'template.yaml'), 'utf8')) {
  const root = parseYaml(text);
  return { ...toJS(root), tasks: get(get(root, 'dsl'), 'tasks').items.map(value) };
}

const isMap = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const NOW = Date.parse('2027-01-15T08:00:00Z') / 1000;
const UNITS = { s: 1, m: 60, h: 3600 };

// Sophos Fusion's two argument has(value, 'a.b[0]'): whether the path is there and holds something.
function has(o, p) {
  let v = o;
  for (const k of p.split(/[.[\]]/).filter(Boolean)) {
    if (v === null || typeof v !== 'object' || !(k in v)) return false;
    v = v[k];
  }
  return v !== null && v !== undefined;
}
function inNetwork(ip, nets) {
  const list = new net.BlockList();
  for (const n of nets.filter((x) => x.includes('/'))) list.addSubnet(n.split('/')[0], Number(n.split('/')[1]), n.includes(':') ? 'ipv6' : 'ipv4');
  return list.check(ip, ip.includes(':') ? 'ipv6' : 'ipv4');
}
const FNS = {
  has,
  type: (v) => (Array.isArray(v) ? 'list' : v === null ? 'null' : typeof v === 'object' ? 'map' : typeof v),
  toString: (v) => (typeof v === 'string' ? v : JSON.stringify(v)),
  string: (v) => (typeof v === 'number' && v > 1e9 ? new Date(v * 1000).toISOString().replace('.000Z', 'Z') : typeof v === 'object' ? JSON.stringify(v) : String(v)),
  now: () => NOW,
  timestamp: (s) => (typeof s === 'string' ? Date.parse(s) / 1000 : s),
  duration: (d) => parseInt(d, 10) * UNITS[d.at(-1)],
  append: (l, x) => [...l, x],
  flatten: (l) => l.flat(),
  take: (l, n) => l.slice(0, n),
  unique: (l) => [...new Set(l)],
  isIP: (s) => net.isIP(s) !== 0,
  isPrivateIP: (ip) => inNetwork(ip, ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fd00::/8']),
  ipInNetwork: inNetwork,
  isUUID: (s) => /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(s),
  decodeJSON: (s) => JSON.parse(s),
  generateString: (n) => 'ABCDEFGHJKLMNPQRSTUVWXYZ'.slice(0, n),
  createShareLink: () => 'the case link',
  caseId: (i) => i.case?.id ?? '',
  caseTenantId: (i) => (i.case ? '1' : ''),
  caseComment: (i) => i.case?.delta?.comment?.comment ?? '',
  caseCommentAuthorId: (i) => i.case?.delta?.comment?.authorId ?? '',
  detectionId: (i) => i.alert2?.id ?? '',
  detectionTenantId: (i) => (i.alert2 ? '1' : ''),
  detectionTitle: (d) => d.metadata?.title ?? '',
  detectionSeverityNice: (d) => { const s = d.metadata?.severity ?? 0; return s >= 0.8 ? 'Critical' : s >= 0.6 ? 'High' : s >= 0.4 ? 'Medium' : 'Low'; },
  detectionEntities: (d) => (d.metadata ? d.entities?.entities ?? [] : ''),
  detectionAttackTechniqueIds: (d) => d.attack_technique_ids ?? [],
  findingCheck: () => '', findingPrimaryReference: () => '', findingIdentityExternalId: () => '', findingTenantId: () => '',
  findingIdentityUsernames: () => [], findingIdentityEmails: () => [], findingIdentityPrimaryUsername: () => '',
};
const evaluated = (v, vars) => (v instanceof Expr ? evalCel(v.text, vars, FNS) : Array.isArray(v) ? v.map((x) => evaluated(x, vars))
  : isMap(v) ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, evaluated(x, vars)])) : v);

function runTasks(tasks, vars, answer, loop) {
  for (const t of tasks) {
    const name = t.name.text;
    vars[name] = {};
    if (t.condition !== undefined && !evaluated(t.condition, vars)) continue;
    if (t.for) {
      vars[name] = { variables: evaluated(t.variables ?? {}, vars) };
      for (const item of evaluated(t.range, vars)) {
        vars[name].value = item;
        runTasks(t.for, vars, answer, vars[name].variables);
      }
    } else if (t.let) {
      // In a loop, a let that writes one of the loop's own variables updates it.
      vars[name] = { variables: evaluated(t.let, vars) };
      for (const k of Object.keys(vars[name].variables)) if (loop && k in loop) loop[k] = vars[name].variables[k];
    } else if (t.sleep !== undefined) vars[name] = { name };
    else vars[name] = answer((t.action || t.call || t.exec).text, evaluated(t.inputs ?? {}, vars), name);
  }
}

/** One run. answer(name, inputs, task) returns {outputs}, or {status: {error}} as a failed step does. */
export function runPlaybook(playbook, inputs, answer) {
  const vars = { inputs, TDR: { tenant: 1 } };
  runTasks(playbook.tasks, vars, answer, null);
  return { vars, status: evalCel(playbook.dsl.outcomeStatus, vars, FNS), message: evalCel(playbook.dsl.outcomeMessage, vars, FNS) };
}

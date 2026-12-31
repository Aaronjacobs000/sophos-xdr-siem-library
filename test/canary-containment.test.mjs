// Thinkst Canary containment: what stops a block or an isolation, what doesn't, and what happens with
// one tenant and with two. Runs the playbook's own expressions, and those of the activity it calls once
// for each connection set, with the test CEL evaluator, on a touch 10 minutes old and made-up tenants.
import { test } from 'node:test';
import assert from 'node:assert/strict';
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
function template(p) {
  const root = parseYaml(readFileSync(path.join(ROOT, 'playbooks', p, 'template.yaml'), 'utf8'));
  return { ...toJS(root), outputs: value(get(get(root, 'dsl'), 'outputs')), tasks: get(get(root, 'dsl'), 'tasks').items.map(value) };
}
const PLAYBOOK = template('thinkst/thinkst-canary-containment');
const ACTIVITY = template('sophos/sophos-endpoint-containment-activity');
const NOW = 1_800_000_000;
const IP = '10.1.2.3';

// Sophos Fusion's ipInNetwork ignores an entry with no prefix length, so this one does too.
function inNetwork(ip, nets) {
  const list = new net.BlockList();
  for (const n of nets.filter((x) => x.includes('/'))) list.addSubnet(n.split('/')[0], Number(n.split('/')[1]), n.includes(':') ? 'ipv6' : 'ipv4');
  return list.check(ip, ip.includes(':') ? 'ipv6' : 'ipv4');
}
function has(o, p) {
  let v = o;
  for (const k of p.split(/[.[\]]/).filter(Boolean)) {
    if (v === null || typeof v !== 'object' || !(k in v)) return false;
    v = v[k];
  }
  return v !== null && v !== undefined;
}
const FNS = {
  has,
  type: (v) => (Array.isArray(v) ? 'list' : v === null ? 'null' : typeof v === 'object' ? 'map' : typeof v),
  toString: (v) => (typeof v === 'string' ? v : JSON.stringify(v)),
  isIP: (s) => net.isIP(s) !== 0,
  ipInNetwork: inNetwork,
  isPrivateIP: (ip) => inNetwork(ip, ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fd00::/8']),
  flatten: (l) => l.flat(),
  unique: (l) => [...new Set(l)],
  now: () => NOW,
  timestamp: (s) => (typeof s === 'string' ? Date.parse(s) / 1000 : s),
  duration: (d) => parseInt(d, 10) * 60,
};

const evaluated = (v, vars) => (v instanceof Expr ? evalCel(v.text, vars, FNS) : Array.isArray(v) ? v.map((x) => evaluated(x, vars))
  : v !== null && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, evaluated(x, vars)])) : v);

// Runs a template's tasks in order, from the one named, on the variables given. call() stands in for
// what each action or interface answers: {outputs} or, as when a step fails, {status: {error}}.
function runTasks(tpl, vars, from, to, call) {
  const names = tpl.tasks.map((t) => t.name.text);
  const at = (n, end) => { assert.ok(n === null || names.includes(n), `no task ${n}`); return n === null ? end : names.indexOf(n); };
  for (const t of tpl.tasks.slice(at(from, 0), at(to, names.length - 1) + 1)) {
    vars[t.name.text] = {};
    if (t.condition !== undefined && !evaluated(t.condition, vars)) continue;
    vars[t.name.text] = t.let ? { variables: evaluated(t.let, vars) } : call((t.action || t.call || t.exec).text, evaluated(t.inputs || {}, vars));
  }
  return vars;
}

// A tenant of the Sophos Endpoint API: its devices, its block list, and the calls that fail.
class Tenant {
  constructor(name, { devices = [], fail = {}, blocked = [] } = {}) { Object.assign(this, { name, devices, fail, blocked, isolated: [], calls: [] }); }

  api(fn, inputs) {
    this.calls.push(fn);
    if (this.fail[fn]) return { status: { error: this.fail[fn] } };
    if (fn === 'findDevicesByIp') return { outputs: { items: this.devices } };
    if (fn === 'listBlockedAddresses') return { outputs: { items: this.blocked } };
    if (fn === 'blockAddress') {
      const b = { id: `${this.name}-block`, item: inputs.ip_address, comment: inputs.comment, blockedUntil: '2027-01-16T08:00:00.000Z' };
      this.blocked.push(b);
      return { outputs: { items: [b] } };
    }
    assert.equal(fn, 'isolateDevice');
    this.isolated.push(inputs.endpoint_id);
    return { outputs: { items: [{ id: inputs.endpoint_id }], errors: [] } };
  }

  // The activity, run on this tenant's connection, as the interface answers it.
  activity(inputs) {
    const vars = runTasks(ACTIVITY, { inputs: JSON.parse(JSON.stringify(inputs)) }, null, null, (name, i) => this.api(name.split('.').pop(), i));
    return { playbook: 'activity', connections: [this.name], outputs: evaluated(ACTIVITY.outputs, vars) };
  }
}

const PC = { id: 'a1', hostname: 'WKS-0042', type: 'computer', online: true, ipv4Addresses: [IP], isolation: { status: 'notIsolated' } };
const ON = { block_source_address: true, isolate_source_device: true, dry_run: false };

// One run of the playbook over the given tenants, from the lists on, with every setting but `settings` as it ships.
function run(tenants, { ips = [IP], hosts = [], age = 10, cut = '', eventsCut = '', ...settings } = {}) {
  const configuration = { allowed_addresses: ['10.9.0.0/16'], ...ON, post_to_chat: true, ...settings };
  const posts = [];
  const comments = [];
  const inputs = { configuration, tenant: { name: 'Main tenant' } };
  const vars = { inputs, TDR: { tenant: 1 } };
  FNS.caseId = () => 'c1'; FNS.caseTenantId = () => '1'; FNS.createShareLink = () => 'the case link';
  const call = (name, i) => {
    if (name === 'Taegis.ExecuteEndpointCommand') return { outputs: tenants.map((x) => x.activity(i)) };
    if (name === 'Taegis.SendNotificationMessage') { posts.push(i); return { outputs: [{ outputs: { success: true } }] }; }
    if (name === 'Taegis.Case.queryCustom') return { outputs: { case: { id: 'c1', shortId: 'F-00001', managedBy: 'CUSTOMER', primaryStatus: { isClosed: false } } } };
    assert.equal(name, 'Taegis.Case.addComment');
    comments.push(i.comment);
    return { outputs: { comment: { id: 'x' } } };
  };
  runTasks(PLAYBOOK, vars, null, 'check', call);
  vars.detections_read = { variables: { failed: false, cut } };
  vars.events_read = { variables: { cut: eventsCut } };
  vars.touches = { variables: { list: [{}] } };
  vars.source = { variables: { ips, ip: ips.length === 1 ? ips[0] : '', hosts, touched: NOW - age * 60, show: { what: 'SSH Login Attempt', canary: 'files01', item: '', user: '' } } };
  runTasks(PLAYBOOK, vars, 'lists', null, call);
  assert.equal(posts.length, 1);
  assert.equal(comments.length, 1);
  const results = vars.results.variables.list;
  for (const r of results) assert.ok(posts[0].message.includes(r.text) && comments[0].includes(r.text), `the post and the comment both say: ${r.text}`);
  return {
    results, comment: comments[0], message: posts[0].message, status: vars.finish.variables.status,
    block: results.filter((r) => r.action === 'block').map((r) => r.text), isolate: results.find((r) => r.action === 'isolate').text,
    codes: results.map((r) => `${r.action} ${r.tenant || '-'} ${r.result}`),
  };
}
const nothingDone = (...tenants) => tenants.every((t) => !t.calls.some((c) => c === 'blockAddress' || c === 'isolateDevice'));

test('canary: blocking, isolating and leaving dry run are all off until someone turns them on', () => {
  const s = PLAYBOOK.inputs.properties.configuration.properties;
  assert.deepEqual([s.dry_run.default, s.block_source_address.default, s.isolate_source_device.default], [true, false, false]);
});

test('canary: the containment connector is only called by the activity, so each connection set is one tenant', () => {
  assert.ok(!PLAYBOOK.connectors.some((c) => c.startsWith('Unofficial_')));
  assert.deepEqual(ACTIVITY.connectors, ['Unofficial_SophosEndpointContainment:1.0.0']);
  assert.ok(PLAYBOOK.interfaces.includes(ACTIVITY.implements));
});

// ---------------------------------------------------------------- one tenant: as version 1.0.0

test('canary, one tenant: a fresh touch from one online device goes ahead, in the words of version 1.0.0', () => {
  const t = new Tenant('Servers', { devices: [PC] });
  const r = run([t], { hosts: ['wks-0042.corp.example.com'] });
  assert.deepEqual(r.block, [`Blocked ${IP} on every Windows and Linux device running Sophos Endpoint until 2027-01-16 08:00:00 UTC.`]);
  assert.equal(r.isolate, `Asked Sophos to isolate WKS-0042, which has ${IP} now. It isolates when it next checks in.`);
  assert.ok(r.comment.includes('- Sophos device at that address: WKS-0042 (online)\n'));
  assert.ok(r.comment.includes(`- To lift the block sooner: Global Settings > Protection and Remediation > Allow and Block > Network > Block compromised IP addresses, delete ${IP}. Block ID: Servers-block.`));
  assert.ok(!r.comment.includes('Servers '), 'one tenant is not named');
  assert.equal(t.blocked[0].comment, 'Touched a Thinkst Canary, case F-00001. Blocked by the Thinkst Canary containment playbook (unofficial)');
  assert.equal(r.status, 'SUCCESS');
});

test('canary, one tenant: Tenant acted in names it', () => {
  const r = run([new Tenant('x', { devices: [PC] })], { tenant_label: 'Staff' });
  assert.match(r.block[0], /running Sophos Endpoint in Staff until/);
  assert.match(r.isolate, /isolate WKS-0042 in Staff, which/);
  assert.ok(r.comment.includes('WKS-0042 (online) in Staff'));
});

test('canary, one tenant: each guard rail stops the block and the isolation', () => {
  const dev = (o) => [{ ...PC, ...o }];
  for (const [why, change, tenant = {}] of [
    ['Allowed addresses is empty', { allowed_addresses: [] }],
    ['is on Allowed addresses', { allowed_addresses: [IP] }],
    ['is on Allowed addresses', { allowed_addresses: ['10.1.0.0/16'] }],
    ['not an IP address or CIDR range', { allowed_addresses: ['10.9.0.1-10.9.0.9'] }],
    ['names no source address', { ips: [] }],
    ['more than one source address', { ips: [IP, '10.1.2.4'] }],
    ['loopback, link-local', { ips: ['fe80::1'] }],
    ['older than Max age', { age: 61 }],
    ['the device lookup failed (Sophos Endpoint API error (403): Forbidden).', {}, { fail: { findDevicesByIp: 'Sophos Endpoint API error (403): {"error":"x","message":"Forbidden"}' } }],
    ['more than one device could have had 10.1.2.3 (WKS-0042, WKS-0043)', {}, { devices: [PC, { ...PC, id: 'b2', hostname: 'WKS-0043' }] }],
    ['WKS-0042 is on Excluded devices', { excluded_devices: ['wks-0042'] }],
    ['WKS-0042 is a server and Include servers is off', {}, { devices: dev({ type: 'server' }) }],
    ['it may have moved', { hosts: ['wks-0099.corp.example.com'] }],
  ]) {
    const t = new Tenant('Servers', { devices: [PC], ...tenant });
    const r = run([t], change);
    assert.ok(r.block.length === 1 && r.block[0].includes(why), `${why}: ${r.block}`);
    assert.equal(r.isolate, r.block[0].replace('Not blocked', 'Not isolated'));
    assert.ok(nothingDone(t));
  }
});

test('canary, one tenant: Never block and public addresses stop only the block, and an offline or missing device only the isolation', () => {
  const one = (devices, change) => { const r = run([new Tenant('Servers', { devices })], change); return [r.codes[0].split(' ').pop(), r.codes[1].split(' ').pop(), r]; };
  assert.deepEqual(one([PC], { never_block: ['10.1.2.0/24'] }).slice(0, 2), ['skipped', 'done']);
  assert.match(one([], { ips: ['203.0.113.7'] })[2].block[0], /public address/);
  assert.equal(one([], { ips: ['203.0.113.7'], block_public_addresses: true })[0], 'done');
  assert.equal(one([])[2].isolate, `Not isolated: no Sophos device has ${IP} now.`);
  const lately = new Date((NOW - 60) * 1000).toISOString();
  assert.match(one([{ ...PC, online: false, lastSeenAt: lately }])[2].isolate, /WKS-0042 is offline/);
});

test('canary, one tenant: dry run and a block already there change nothing', () => {
  const t = new Tenant('Servers', { devices: [PC] });
  assert.deepEqual(run([t], { dry_run: true }).codes, ['block Servers would', 'isolate Servers would']);
  assert.ok(nothingDone(t));
  const b = new Tenant('Servers', { blocked: [{ item: IP, blockedUntil: null }] });
  assert.equal(run([b]).block[0], `Already blocked: ${IP}, until someone removes it.`);
  assert.ok(nothingDone(b));
});

test('canary: when only some of the case\'s detections or events were read, it acts on what it read and ends PARTIAL, or FAIL when something failed', () => {
  for (const short of [{ cut: 'The case has 3 detections; only 2 were read.' }, { eventsCut: 'The case has 3 events; only 2 were read.' }]) {
    const t = new Tenant('Servers', { devices: [PC] });
    const live = run([t], short);
    assert.deepEqual(live.codes, ['block Servers done', 'isolate Servers done']);
    assert.deepEqual([t.blocked.length, t.isolated], [1, ['a1']]);
    for (const text of [live.comment, live.message]) assert.ok(text.includes(Object.values(short)[0]), text);
    assert.equal(live.status, 'PARTIAL');
    assert.equal(run([new Tenant('Servers', { devices: [PC] })], { ...short, dry_run: true }).status, 'PARTIAL');
    assert.equal(run([new Tenant('Servers', { devices: [PC], fail: { blockAddress: DENIED } })], short).status, 'FAIL');
  }
  assert.equal(run([new Tenant('Servers', { devices: [PC] })]).status, 'SUCCESS');
});

// ---------------------------------------------------------------- two tenants in one run

const DENIED = 'Sophos Endpoint API error (403): {"error":"x","message":"Forbidden"}';

test('canary, two tenants: the address is blocked in both, and the device isolated in its own', () => {
  for (const where of ['Servers', 'Staff']) {
    const [a, b] = [new Tenant('Servers', { devices: where === 'Servers' ? [PC] : [] }), new Tenant('Staff', { devices: where === 'Staff' ? [PC] : [] })];
    const r = run([a, b]);
    assert.deepEqual(r.codes, ['block Servers done', 'block Staff done', `isolate ${where} done`]);
    assert.deepEqual([a.blocked.length, b.blocked.length], [1, 1]);
    assert.deepEqual([a.isolated, b.isolated], where === 'Servers' ? [['a1'], []] : [[], ['a1']]);
    assert.ok(r.comment.includes(where === 'Staff' ? 'Sophos device at that address: Servers: none; Staff: WKS-0042 (online)' : 'Servers: WKS-0042 (online); Staff: none'));
    assert.ok(r.isolate.includes(`isolate WKS-0042 in ${where},`));
    assert.ok(r.comment.includes('Block ID: Servers-block.') && r.comment.includes('Block ID: Staff-block.'));
    assert.match(b.blocked[0].comment, /case F-00001 in Main tenant\./);
    assert.equal(r.status, 'SUCCESS');
  }
});

test('canary, two tenants: the same address on a device in each stops both', () => {
  const [a, b] = [new Tenant('Servers', { devices: [PC] }), new Tenant('Staff', { devices: [{ ...PC, id: 'b2', hostname: 'LAPTOP-17' }] })];
  const r = run([a, b]);
  assert.deepEqual(r.block, [`Not blocked in Servers or Staff: more than one device could have had ${IP} (WKS-0042 in Servers, LAPTOP-17 in Staff).`]);
  assert.match(r.isolate, /more than one device/);
  assert.ok(nothingDone(a, b));
});

test('canary, two tenants: a failed block in one leaves the other blocked, and says which', () => {
  for (const bad of ['Servers', 'Staff']) {
    const [a, b] = ['Servers', 'Staff'].map((n) => new Tenant(n, { fail: n === bad ? { blockAddress: DENIED } : {} }));
    const good = bad === 'Servers' ? 'Staff' : 'Servers';
    const r = run([a, b]);
    assert.ok(r.block.some((t) => t.startsWith(`Blocked ${IP} on every`) && t.includes(` in ${good} until`)));
    assert.ok(r.block.includes(`Blocking ${IP} in ${bad} failed: Sophos Endpoint API error (403): Forbidden.`));
    assert.equal(r.status, 'FAIL');
  }
});

test('canary, two tenants: a failed lookup in either stops both, and says which', () => {
  for (const bad of ['Servers', 'Staff']) {
    const [a, b] = ['Servers', 'Staff'].map((n) => new Tenant(n, { devices: n === bad ? [] : [PC], fail: n === bad ? { findDevicesByIp: DENIED } : {} }));
    const r = run([a, b]);
    assert.deepEqual(r.block, [`Not blocked in Servers or Staff: the device lookup failed in ${bad} (Sophos Endpoint API error (403): Forbidden), and it only acts when it can look the address up in every tenant.`]);
    assert.ok(r.comment.includes(`${bad}: could not be looked up`) && r.comment.includes('WKS-0042 (online)'));
    assert.ok(nothingDone(a, b));
    assert.equal(r.status, 'FAIL');
  }
});

test('canary, two tenants: the guard rails apply to the device whichever tenant has it', () => {
  for (const [why, dev, change] of [
    ['SRV-1 in Staff is a server and Include servers is off', { hostname: 'SRV-1', type: 'server' }, {}],
    ['WKS-0042 in Staff is on Excluded devices', {}, { excluded_devices: ['WKS-0042'] }],
    ['but WKS-0042 in Staff has the address', {}, { hosts: ['other.corp.example.com'] }],
    ['is on Allowed addresses', {}, { allowed_addresses: ['10.1.0.0/16'] }],
    ['older than Max age', {}, { age: 61 }],
  ]) {
    const [a, b] = [new Tenant('Servers'), new Tenant('Staff', { devices: [{ ...PC, ...dev }] })];
    const r = run([a, b], change);
    assert.ok(r.block.length === 1 && r.block[0].startsWith('Not blocked in Servers or Staff: ') && r.block[0].includes(why), `${why}: ${r.block}`);
    assert.ok(nothingDone(a, b));
  }
  const [a, b] = [new Tenant('Servers'), new Tenant('Staff', { devices: [PC] })];
  assert.deepEqual(run([a, b], { never_block: ['10.1.2.0/24'] }).codes, ['block - skipped', 'isolate Staff done']);
});

test('canary, two tenants: dry run changes nothing in either', () => {
  const [a, b] = [new Tenant('Servers'), new Tenant('Staff', { devices: [PC] })];
  assert.deepEqual(run([a, b], { dry_run: true }).codes, ['block Servers would', 'block Staff would', 'isolate Staff would']);
  assert.ok(nothingDone(a, b));
});

test('canary, two tenants: two connections with the same name stop the run, since the comment could not tell the tenants apart', () => {
  const [a, b] = [new Tenant('Servers', { devices: [PC] }), new Tenant('Servers')];
  assert.match(run([a, b]).block[0], /two connection sets have the same connection name/);
  assert.ok(nothingDone(a, b));
});

// ---------------------------------------------------------------- the activity by itself

test('containment activity: it knows its three commands, and dry run is on unless the caller turns it off', () => {
  const t = new Tenant('Servers', { devices: [PC] });
  const ask = (command, params, hosts = []) => t.activity({ tenant_id: '1', command, hosts, params: { ip_address: IP, ...params } }).outputs;
  assert.deepEqual([ask('block_address', {}).details.results[0].status, ask('isolate_device', {}, ['a1']).details.results[0].status], ['would', 'would']);
  assert.equal(ask('isolate_device', { dry_run: false }, ['b2']).details.results[0].status, 'not_here');
  assert.deepEqual([ask('block_threat_ip_windows', { dry_run: false }).success, ask('block_threat_ip_windows', {}).error.message], [false, 'this activity has no command block_threat_ip_windows']);
  assert.ok(nothingDone(t));
});

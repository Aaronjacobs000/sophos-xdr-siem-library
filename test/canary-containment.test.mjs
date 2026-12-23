// Thinkst Canary containment: what stops a block or an isolation, and what doesn't. Runs the
// template's own gate and plan expressions with the test CEL evaluator, on a touch 10 minutes old.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseYaml, toJS } from '../tools/lib/yaml.mjs';
import { evalCel } from './cel-eval.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const TEMPLATE = toJS(parseYaml(readFileSync(path.join(ROOT, 'playbooks/thinkst/thinkst-canary-containment/template.yaml'), 'utf8')));
const lets = (name) => TEMPLATE.dsl.tasks.find((t) => t.name === name).let;
const NOW = 1_800_000_000;

// Sophos Fusion's ipInNetwork ignores an entry with no prefix length, so this one does too.
function inNetwork(ip, nets) {
  const list = new net.BlockList();
  for (const n of nets.filter((x) => x.includes('/'))) list.addSubnet(n.split('/')[0], Number(n.split('/')[1]), n.includes(':') ? 'ipv6' : 'ipv4');
  return list.check(ip, ip.includes(':') ? 'ipv6' : 'ipv4');
}
const FNS = {
  type: (v) => (Array.isArray(v) ? 'list' : v === null ? 'null' : typeof v === 'object' ? 'map' : typeof v),
  isIP: (s) => net.isIP(s) !== 0,
  ipInNetwork: inNetwork,
  isPrivateIP: (ip) => inNetwork(ip, ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fd00::/8']),
  now: () => NOW,
  timestamp: (s) => s,
  duration: (d) => parseInt(d, 10) * 60,
};
const PC = { id: 'a1', name: 'WKS-0042', connected: true, server: false, isolated: false, user: '' };

function decide({ ips = ['10.1.2.3'], hosts = [], age = 10, allowed = ['10.9.0.0/16'], never = [], devices = [PC], read = true, ...settings } = {}) {
  const vars = {
    setup: { variables: { allowed, never, excluded: [], servers: false, match_name: true, max_age: 60, block_public: false, in_tenant: '', ...settings } },
    touches: { variables: { list: [{}] } },
    source: { variables: { ips, ip: ips.length === 1 ? ips[0] : '', hosts, touched: NOW - age * 60 } },
    find_devices: {},
    devices: { variables: { read, current: devices } },
    device: { variables: { one: devices.length === 1 ? devices[0] : { ...PC, id: '', name: '', connected: false } } },
  };
  for (const name of ['lists', 'gate', 'plan']) {
    vars[name] = { variables: Object.fromEntries(Object.entries(lets(name)).map(([k, v]) => [k, evalCel(String(v), vars, FNS)])) };
  }
  return { block: vars.plan.variables.block_skip, isolate: vars.plan.variables.isolate_skip };
}

test('canary: blocking, isolating and leaving dry run are all off until someone turns them on', () => {
  const s = TEMPLATE.inputs.properties.configuration.properties;
  assert.deepEqual([s.dry_run.default, s.block_source_address.default, s.isolate_source_device.default], [true, false, false]);
});

test('canary: a fresh touch from one online device goes ahead', () => {
  assert.deepEqual(decide(), { block: '', isolate: '' });
  assert.deepEqual(decide({ hosts: ['wks-0042.corp.example.com'] }), { block: '', isolate: '' });
});

test('canary: each guard rail stops the block and the isolation', () => {
  for (const [why, change] of [
    ['Allowed addresses is empty', { allowed: [] }],
    ['is on Allowed addresses', { allowed: ['10.1.2.3'] }],
    ['is on Allowed addresses', { allowed: ['10.1.0.0/16'] }],
    ['not an IP address or CIDR range', { allowed: ['10.9.0.1-10.9.0.9'] }],
    ['names no source address', { ips: [] }],
    ['more than one source address', { ips: ['10.1.2.3', '10.1.2.4'] }],
    ['loopback, link-local', { ips: ['fe80::1'] }],
    ['older than Max age', { age: 61 }],
    ['device lookup failed', { read: false, devices: [] }],
    ['more than one device', { devices: [PC, { ...PC, id: 'b2', name: 'WKS-0043' }] }],
    ['is on Excluded devices', { excluded: ['wks-0042'] }],
    ['Include servers is off', { devices: [{ ...PC, server: true }] }],
    ['it may have moved', { hosts: ['wks-0099.corp.example.com'] }],
  ]) {
    const run = decide(change);
    assert.ok(run.block.includes(why), `${why}: ${run.block}`);
    assert.equal(run.isolate, run.block);
  }
});

test('canary: Never block and public addresses stop only the block, and an offline or missing device only the isolation', () => {
  assert.deepEqual(decide({ never: ['10.1.2.0/24'] }), { block: '10.1.2.3 is on Never block', isolate: '' });
  assert.match(decide({ ips: ['203.0.113.7'], devices: [] }).block, /public address/);
  assert.equal(decide({ ips: ['203.0.113.7'], devices: [], block_public: true }).block, '');
  assert.deepEqual(decide({ devices: [] }), { block: '', isolate: 'no Sophos device has 10.1.2.3 now' });
  assert.match(decide({ devices: [{ ...PC, connected: false }] }).isolate, /is offline/);
});

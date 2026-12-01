// Auto-block network IOCs runs IOC reputation verdict as a sub-playbook. Sophos Fusion wants a
// connection for every connector in that chain, so the two must list the same reputation connectors,
// the version it runs must be the verdict's own, and every setting it passes must be one the verdict reads.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseYaml, toJS } from '../tools/lib/yaml.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const load = (rel) => toJS(parseYaml(readFileSync(path.join(ROOT, rel), 'utf8')));
const json = (rel) => JSON.parse(readFileSync(path.join(ROOT, rel), 'utf8'));
const BLOCK = load('playbooks/sophos/auto-block-network-iocs/template.yaml');
const VERDICT = load('playbooks/sophos/ioc-reputation-verdict/template.yaml');

test('auto-block: runs the library\'s IOC reputation verdict at its current version, with the same reputation connectors', () => {
  assert.ok(BLOCK.playbooks.includes(`${VERDICT.name}:${VERDICT.version}`));
  const unofficial = (t) => t.connectors.filter((c) => c.startsWith('Unofficial_')).sort();
  assert.deepEqual(unofficial(BLOCK), unofficial(VERDICT));
  assert.deepEqual(json('playbooks/sophos/auto-block-network-iocs/meta.json').connector, json('playbooks/sophos/ioc-reputation-verdict/meta.json').connector);
  const exec = BLOCK.dsl.tasks.find((t) => t.exec === VERDICT.name);
  assert.ok(exec, 'a task runs the verdict');
});

test('auto-block: every setting it passes to the verdict is one the verdict reads', () => {
  const passed = BLOCK.dsl.tasks.find((t) => t.name === 'rep_settings').let.configuration;
  const keys = [...passed.matchAll(/'([a-z_]+)':/g)].map((m) => m[1]);
  const known = Object.keys(VERDICT.inputs.properties.configuration.properties);
  assert.ok(keys.length >= 5);
  for (const k of keys) assert.ok(known.includes(k), k);
});

test('auto-block: each block interface has its unblock twin, and each type is called through both', () => {
  for (const kind of ['IP', 'Domain', 'URL']) {
    assert.ok(BLOCK.interfaces.some((i) => i.startsWith(`Taegis.Block${kind}:`)), kind);
    assert.ok(BLOCK.interfaces.some((i) => i.startsWith(`Taegis.UnBlock${kind}:`)), kind);
  }
  const calls = JSON.stringify(BLOCK.dsl.tasks).match(/"call":"Taegis\.[A-Za-z]+"/g).map((c) => c.slice(8, -1)).sort();
  assert.deepEqual(calls, BLOCK.interfaces.map((i) => i.split(':')[0]).sort());
});

test('auto-block: calls Sophos Firewall itself for each type, block and unblock, and only when it checked or was told to', () => {
  const json = JSON.stringify(BLOCK.dsl.tasks);
  for (const kind of ['IP', 'Domain', 'URL']) {
    for (const verb of ['Block', 'UnBlock']) {
      const name = `Taegis.${verb}_${kind}_Sophos_Firewall`;
      assert.ok(json.includes(`"exec":"${name}"`), name);
      assert.ok(BLOCK.playbooks.some((p) => p.startsWith(`${name}:`)), name);
    }
  }
  const settings = BLOCK.inputs.properties.configuration.properties;
  assert.equal(settings.skip_not_set_up.default, true);
  assert.ok(json.includes('fw_plan.variables.call'));
  assert.ok(BLOCK.connectors.some((c) => c.startsWith('Taegis.SophosFirewall:')));
});

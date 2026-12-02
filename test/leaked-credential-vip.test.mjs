// Leaked credential and VIP exposure alerts: a user Sophos ITDR marks as a VIP is left for a person,
// even with VIP users and VIP groups empty. ITDR's flag is the identity record's is_vip in the Identity
// Findings event, beside the is_admin that Sophos Fusion's findingIdentityIsAdmin reads. A missing,
// null or non-true value must not make anyone a VIP. Runs the template's own let expressions with the
// test CEL evaluator.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseYaml, toJS } from '../tools/lib/yaml.mjs';
import { evalCel } from './cel-eval.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const TEMPLATE = toJS(parseYaml(readFileSync(path.join(ROOT, 'playbooks/sophos/leaked-credential-and-vip-exposure-alerts/template.yaml'), 'utf8')));
const task = (name) => TEMPLATE.dsl.tasks.find((t) => t.name === name);
const FNS = { type: (v) => (Array.isArray(v) ? 'list' : v === null ? 'null' : typeof v === 'object' ? 'map' : typeof v) };
const ABSENT = Symbol('absent');

// The vip and scope tasks for a password leak finding on user@example.com, in Domains, found in Entra ID.
function decide(identity, { category = 'CREDENTIAL_LEAK', vipUsers = [], isAdmin = false } = {}) {
  const findings = { new: { check: { category } } };
  if (identity !== ABSENT) findings.identity = identity;
  const vars = {
    inputs: { identityFindings: findings },
    setup: { variables: { vip_users: vipUsers, vip_groups: [], admins_are_vips: true, domains: ['example.com'], excluded: [] } },
    finding: { variables: { category, is_admin: isAdmin, names: ['user@example.com'] } },
    who: { variables: { found: true, upn: 'user@example.com', mail: 'user@example.com', error: '' } },
    check: { variables: { stop: '' } },
    kind: { variables: { leak: category === 'CREDENTIAL_LEAK' } },
    groups: {},
  };
  vars.vip = { variables: { reason: evalCel(String(task('vip').let.reason), vars, FNS) } };
  const scope = task('scope').let;
  return { reason: vars.vip.variables.reason, act: evalCel(String(scope.act), vars, FNS), whyNot: evalCel(String(scope.why_not), vars, FNS) };
}

test('a user ITDR marks as a VIP is left for a person, with VIP users and VIP groups empty', () => {
  const run = decide({ is_vip: true, is_admin: false });
  assert.equal(run.reason, 'ITDR marks the user as a VIP');
  assert.equal(run.act, false);
  assert.equal(run.whyNot, 'A VIP (ITDR marks the user as a VIP), so it was left for a person.');
});

test('a missing, null or non-true is_vip makes no one a VIP', () => {
  for (const identity of [{ is_vip: false }, { is_vip: null }, { is_admin: false }, { is_vip: 'true' }, { is_vip: 1 }, null, ABSENT]) {
    const run = decide(identity);
    assert.equal(run.reason, '', JSON.stringify(identity ?? 'null'));
    assert.equal(run.act, true, JSON.stringify(identity ?? 'null'));
  }
});

test('the other VIP checks are unchanged', () => {
  assert.equal(decide({ is_vip: true }, { category: 'VIP_EXPOSURE' }).reason, 'ITDR raised a VIP exposure finding');
  assert.equal(decide({ is_vip: false }, { vipUsers: ['user@example.com'] }).reason, 'on VIP users');
  assert.equal(decide(ABSENT, { isAdmin: true }).reason, 'an admin, and Leave admins for a person is on');
});

test('the 1.0.1 change notes describe the ITDR VIP fix', () => {
  assert.equal(TEMPLATE.version, '1.0.1');
  assert.match(TEMPLATE.changeNotes, /ITDR marks as a VIP/);
});

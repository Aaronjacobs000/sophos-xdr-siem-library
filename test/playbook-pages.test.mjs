// The playbook pages: what they say about a playbook turning on when it's saved, and the facts and
// import steps of a playbook that calls a library activity and of the activity itself. Draws the real
// entries' pages on a stand-in for the few DOM calls they make.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadAutomation, playbookCalls } from '../tools/lib/fs-automation.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const automation = await loadAutomation(ROOT);
const textOf = (e, name) => (e.files.find((f) => f.path === name) || { content: '' }).content;
const isActivity = (e) => /^implements:/m.test(textOf(e, 'template.yaml'));
const hasDryRun = (e) => /^\s*dry_run:/m.test(textOf(e, 'template.yaml'));

// ---------------------------------------------------------------- wording

// Sophos Fusion turns a new playbook on when it's saved, so nothing may say that a saved one is off.
// A setting such as Include Sophos-managed cases can still say leave it off.
const SAYS_OFF = /\bplaybooks?\b[^.\n]{0,60}\bstays? off\b|\bstays off until you turn it on|\bsave it and leave it off|\bsave it, then turn it on|\b(leave|keep)\b[^.\n]{0,30}\bplaybooks?\b[^.\n]{0,20}\boff\b|\bplaybooks? (ships?|starts?|comes?) off\b/i;
const TURNS_ON = /Sophos Fusion turns a new playbook on when you save it/;

const under = (dir) => readdirSync(path.join(ROOT, dir), { recursive: true, withFileTypes: true }).filter((d) => d.isFile() && /\.(js|html|md|ya?ml|json)$/.test(d.name)).map((d) => path.relative(ROOT, path.join(d.parentPath, d.name)));

test('no playbook page, README, form or site text says a saved playbook stays off', () => {
  for (const wrong of ['The playbook ships with dry run on and stays off until you turn it on.', 'Save it and leave it off.', 'Leave the playbook off until a test run.', 'and leave the configured playbook off until a test run',
    'Each configured playbook stays off until you turn it on', 'Every playbook ships off', 'Save it, then turn it on with dry run still on.']) assert.match(wrong, SAYS_OFF);
  for (const right of ["so turn it off on its page until you're ready for the next step.", 'leave it off unless you\'ve agreed it with the Sophos MDR team.']) assert.doesNotMatch(right, SAYS_OFF);
  const files = ['README.md', 'CONTRIBUTING.md', ...['playbooks', 'connectors', 'chat-bridge', 'studio', '.github'].flatMap(under)];
  assert.ok(files.length > 150, `${files.length} files`);
  for (const f of files) assert.doesNotMatch(readFileSync(path.join(ROOT, f), 'utf8'), SAYS_OFF, f);
});

test('every playbook\'s setup says saving turns it on, and one with no dry run says it acts for real', () => {
  const configured = automation.playbooks.filter((e) => !isActivity(e));
  assert.ok(configured.length > 25 && configured.some((e) => !hasDryRun(e)));
  for (const e of configured) {
    const setup = textOf(e, 'SETUP.md');
    assert.match(setup, TURNS_ON, e.id);
    if (hasDryRun(e)) assert.doesNotMatch(setup, /has no dry run/, e.id);
    else assert.match(setup, /It has no dry run, so [^.]* from the moment you save it in step/, e.id);
  }
  for (const f of ['README.md', 'CONTRIBUTING.md']) assert.match(readFileSync(path.join(ROOT, f), 'utf8'), /Sophos Fusion turns a new playbook on when (you|they) save it/, f);
});

// ---------------------------------------------------------------- the pages

class El {
  constructor(tag, text = '') { this.tag = tag; this.own = text; this.kids = []; this.attrs = {}; this.dataset = {}; }
  append(...k) { this.kids.push(...k); }
  setAttribute(k, v) { this.attrs[k] = v; }
  addEventListener() {}
  get firstChild() { return this.kids[0] || null; }
  removeChild(k) { this.kids = this.kids.filter((x) => x !== k); }
  set textContent(v) { this.kids = []; this.own = String(v); }
  get textContent() { return this.own + this.kids.map((k) => k.textContent).join(''); }
  all(tag) { return this.kids.flatMap((k) => [...(k.tag === tag ? [k] : []), ...k.all(tag)]); }
}

async function page(id) {
  Object.assign(globalThis, { Node: El, document: { createElement: (t) => new El(t), createTextNode: (t) => new El('#text', t) } });
  try {
    const { state } = await import('../studio/app/store.js');
    const { renderAutomationEntry } = await import('../studio/app/views/automation.js');
    const calls = playbookCalls(automation.playbooks);
    const listed = (list) => list.map((e) => ({ id: e.id, meta: e.meta, files: e.files.map((f) => f.path), calls: calls.get(e.id) || [], texts: Object.fromEntries(e.files.map((f) => [f.path, f.content])), loaded: true }));
    Object.assign(state.library, { status: 'ready', playbooks: listed(automation.playbooks), connectors: listed(automation.connectors) });
    const root = new El('main');
    renderAutomationEntry(root, 'playbooks', id);
    await new Promise((r) => { setImmediate(r); });
    const dl = root.all('dl')[0];
    assert.ok(dl, root.textContent);
    const values = dl.all('dd');
    const links = (el) => el.all('a').map((a) => a.attrs.href);
    const steps = root.all('ol')[0].kids;
    return {
      first: root.all('div').find((d) => d.className === 'callout').textContent,
      facts: Object.fromEntries(dl.all('dt').map((dt, i) => [dt.textContent, { text: values[i].textContent, links: links(values[i]) }])),
      steps: steps.map((s) => s.textContent), stepLinks: steps.map(links),
    };
  } finally {
    delete globalThis.document;
    delete globalThis.Node;
  }
}

const ACTIVITY = '#/playbooks/sophos/sophos-endpoint-containment-activity';
const CANARY = '#/playbooks/thinkst/thinkst-canary-containment';

test('page: Thinkst Canary containment names the library activity it calls and that activity\'s connector', async () => {
  const p = await page('thinkst/thinkst-canary-containment');
  assert.deepEqual(p.facts['Library connector'], { text: 'Sophos Endpoint containment (unofficial)', links: ['#/connectors/sophos/sophos-endpoint-containment'] });
  assert.deepEqual(p.facts.Calls, { text: 'Sophos Endpoint containment activity', links: [ACTIVITY] });
  // The connector, then the activity, then this template.
  assert.match(p.steps[0], /^Import the library connector it needs under/);
  assert.match(p.steps[1], /^Import template\.yaml from Sophos Endpoint containment activity, which this playbook calls/);
  assert.deepEqual(p.stepLinks[1], [ACTIVITY]);
  assert.match(p.steps[2], /^Download template\.yaml below/);
  assert.equal(p.steps.length, 5);
});

test('page: an activity is imported and picked in the playbook that calls it, never configured by itself', async () => {
  const p = await page('sophos/sophos-endpoint-containment-activity');
  assert.match(p.first, /^Read firstThis is an activity\. It does nothing until a playbook calls it/);
  assert.match(p.facts.Trigger.text, /^None\. It doesn't run by itself/);
  assert.equal(p.facts['Trigger to set'], undefined);
  assert.deepEqual(p.facts['Called by'], { text: 'Thinkst Canary containment', links: [CANARY] });
  assert.equal(p.steps.length, 3);
  assert.match(p.steps[0], /^Import the library connector it needs under/);
  assert.match(p.steps[1], /Don't choose Use this Template on it/);
  assert.match(p.steps[2], /^Configure the playbook that calls it, such as Thinkst Canary containment\./);
  assert.deepEqual(p.stepLinks[2], [CANARY]);
  assert.doesNotMatch(p.steps.join(' '), /turn it (on|off)|when you save it/);
});

test('page: the import steps say saving turns the playbook on, with a dry run and without one', async () => {
  const dry = await page('sophos/sophos-mobile-lock');
  assert.match(dry.first, TURNS_ON);
  assert.match(dry.steps.at(-2), TURNS_ON);
  assert.match(dry.steps.at(-1), /^Turn it on with dry run still on/);
  assert.equal(dry.facts.Calls, undefined);
  const real = await page('slack/slack-case-chat-sync');
  assert.match(real.steps.at(-2), /It has no dry run, and Sophos Fusion turns a new playbook on when you save it, so it can act for real from that moment/);
  assert.equal(real.facts['Library connector'].text, 'None');
});

test('calls: a playbook in the template\'s list, and an activity only when the entry names it', () => {
  const pb = (id, title, yaml, connections = []) => ({ id, meta: { title, connections }, files: [{ path: 'template.yaml', content: yaml }] });
  const list = [
    pb('acme/lock', 'Acme lock activity', 'name: Acme_Lock\nimplements: Taegis.LockHost:1.0.0\n'),
    pb('acme/verdict', 'Acme verdict', 'name: Acme_Verdict\n'),
    pb('acme/both', 'Acme both', 'name: Acme_Both\nplaybooks:\n    - Acme_Verdict:1.0.0\ninterfaces:\n    - Taegis.LockHost:1.0.0\n', ['Acme lock activity 1.0.0, which this playbook calls']),
    pb('acme/other', 'Acme other', 'name: Acme_Other\ninterfaces:\n    - Taegis.LockHost:1.0.0\n', ['The Lock Host interface, set to Sophos\'s own activity']),
    pb('acme/broken', 'Acme broken', 'name: [\n'),
  ];
  assert.deepEqual([...playbookCalls(list)], [['acme/lock', []], ['acme/verdict', []], ['acme/both', ['playbooks/acme/lock', 'playbooks/acme/verdict']], ['acme/other', []], ['acme/broken', []]]);
  assert.deepEqual(playbookCalls(automation.playbooks).get('sophos/auto-block-network-iocs'), ['playbooks/sophos/ioc-reputation-verdict']);
});

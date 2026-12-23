// Playbooks and connectors: lists, and a page for each with its metadata, setup steps and YAML.
// The page shows the files as they are in the library; there is no editor.

import { h, clear, pill, ext, copyText, toast, download } from '../dom.js';
import { state } from '../store.js';
import { loadAutomationEntry, githubUrl, siteUrl } from '../library-client.js';
import { renderMarkdown } from '../markdown.js';
import { notesView, searchList } from './common.js';
import { starSlot, popularSlot } from '../stars.js';
import { automationSearchText } from '../../core/library.js';

const HANDLE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const TIER_PILL = { lookup: 'green', notify: 'blue', 'reversible action': 'amber', destructive: 'red' };
const TIERS = {
  lookup: 'Reads data and changes nothing.',
  notify: 'Sends a message or adds a comment, and changes nothing else.',
  'reversible action': 'Changes something on a device or account that can be undone, such as a lock.',
  destructive: 'Changes something that can\'t be undone. Needs a recorded run in a real tenant before it can be in the library.',
};
const KIND = {
  playbooks: { one: 'playbook', file: 'template.yaml', title: 'Playbooks', search: 'Search vendor, product, title, tier or author', sub: 'Sophos Fusion playbook templates that people share. Playbooks that change tickets or devices ship with dry run on; those that only post to chat, comment on the case, open a ticket for a failed playbook or send a case to Rewst have none. You set up each one\'s trigger and connections in your tenant.' },
  connectors: { one: 'connector', file: 'connector.yaml', title: 'Connectors', search: 'Search vendor, product, function, tier or author', sub: 'Custom connectors for Sophos Fusion playbooks, for products that have no connector from Sophos. Each one calls only hosts its vendor documents.' },
};

const tierPill = (t) => pill(t || 'no tier', TIER_PILL[t] || 'grey');
function testedText(t, folder) {
  if (t && t.tenant && t.tenant.date) return `Ran in a tenant in the ${t.tenant.region} region on ${t.tenant.date}.`;
  if (t && t.validated) return folder === 'playbooks' ? `Passed playbookValidateDSLV2 in a tenant on ${t.validated}. Not run in a tenant yet.` : `Imported into a tenant on ${t.validated}. Not run against the product yet.`;
  return 'Not validated in a tenant yet.';
}
const testedPill = (t) => (t && t.tenant && t.tenant.date ? pill(`tenant-tested ${t.tenant.date}`, 'green') : t && t.validated ? pill('validated, not run', 'amber') : pill('untested', 'grey'));

const READ_FIRST = {
  playbooks: 'Playbooks act on your tenant. Sophos Fusion turns a new playbook on when you save it, so turn it off on its page until you\'re ready to test it. The ones that change devices or accounts start with dry run on. Some, such as the chat posts, have no dry run and act for real from the moment you save them. Sophos doesn\'t make, maintain or support them. Run each one against a test target, and read what it did before you rely on it.',
  activity: 'This is an activity. It does nothing until a playbook calls it, and then it acts on your tenant. Run that playbook with dry run on first, and read what it did before you rely on it. Sophos doesn\'t make, maintain or support it.',
  connectors: 'A connector calls an outside API with a credential you store in Sophos Fusion. Give the credential the least role that works. Sophos doesn\'t make, maintain or support these connectors.',
};
function readFirst(kind) {
  return h('div', { class: 'callout' }, pill('Read first', 'amber'), h('span', { text: READ_FIRST[kind] }));
}

export function renderAutomationList(root, folder) {
  const k = KIND[folder];
  const L = state.library;
  root.append(h('div', { class: 'libhead' },
    h('div', {}, h('h1', { text: k.title }), h('p', { class: 'sub', text: k.sub })),
    h('div', { class: 'actions' }, h('a', { class: 'btn quiet', href: githubUrl(`/tree/main/${folder}`), target: '_blank', rel: 'noopener noreferrer', text: 'Browse on GitHub' }))));
  root.append(readFirst(folder));
  searchList(root, { section: folder, entries: L[folder] || [], placeholder: k.search, label: `Search the ${folder}`, text: (m) => automationSearchText(folder, m), card: folder === 'playbooks' ? playbookCard : connectorCard, none: `No ${folder} yet.` });
  if (folder === 'playbooks') root.append(tierLegend());
}

function playbookCard(e) {
  const m = e.meta;
  const a = h('a', { class: 'card', href: `#/playbooks/${e.id}` });
  a.append(h('span', { class: 'vendor', text: `${m.vendor} · ${m.product}` }), h('h2', { text: m.title }));
  const pills = h('span', { class: 'pills' }, popularSlot(`playbooks/${e.id}`), tierPill(m.risk_tier));
  if (m.connector) pills.append(pill('needs a library connector', 'cyan'));
  a.append(pills, h('span', { class: 'sub', text: m.use_case }));
  a.append(h('span', { class: 'foot2' }, h('span', { text: HANDLE.test(m.author || '') ? `@${m.author}` : '' }), testedPill(m.tested)));
  return h('div', { class: 'cardwrap' }, a, starSlot(`playbooks/${e.id}`, m.title));
}

function connectorCard(e) {
  const m = e.meta;
  const a = h('a', { class: 'card', href: `#/connectors/${e.id}` });
  a.append(h('span', { class: 'vendor', text: m.vendor }), h('h2', { text: m.title }));
  const tiers = [...new Set(Object.values(m.functions || {}))];
  const pills = h('span', { class: 'pills' }, popularSlot(`connectors/${e.id}`), pill(`${Object.keys(m.functions || {}).length} functions`, 'grey'));
  for (const t of tiers) pills.append(tierPill(t));
  a.append(pills, h('span', { class: 'sub', text: m.auth }));
  a.append(h('span', { class: 'foot2' }, h('span', { text: HANDLE.test(m.author || '') ? `@${m.author}` : '' }), testedPill(m.tested)));
  return h('div', { class: 'cardwrap' }, a, starSlot(`connectors/${e.id}`, m.title));
}

function tierLegend() {
  const row = (t) => h('div', { class: 'lgrow' }, tierPill(t), h('span', { text: TIERS[t] }));
  return h('div', { class: 'legend' }, h('h3', { text: 'What the risk tiers mean' }), ...Object.keys(TIERS).map(row),
    h('p', { class: 'sub', text: 'The library\'s checks work out the least tier from the functions a playbook calls, so an entry can\'t claim less. Wipe-type actions are refused for now.' }));
}

export function renderAutomationEntry(root, folder, id) {
  const k = KIND[folder];
  const e = (state.library[folder] || []).find((x) => x.id === id);
  root.append(h('div', { class: 'libhead' }, h('div', {}, h('a', { href: `#/${folder}`, text: `← ${k.title}` }))));
  if (!e) {
    root.append(h('p', { class: 'empty', text: state.library.status === 'ready' ? `No ${k.one} ${id}.` : 'Loading the library…' }));
    return;
  }
  const holder = h('div', {}, h('p', { class: 'empty', text: `Loading the ${k.one}…` }));
  root.append(holder);
  loadAutomationEntry(folder, e)
    .then(() => { clear(holder); (folder === 'playbooks' ? drawPlaybook : drawConnector)(holder, e); })
    .catch((err) => { clear(holder); holder.append(h('div', { class: 'callout' }, h('span', { text: `Couldn't load ${id}: ${err.message}` }))); });
}

function kv(rows) {
  const dl = h('dl', { class: 'kv' });
  for (const [k, v] of rows) if (v !== null && v !== undefined && v !== '') dl.append(h('dt', { text: k }), h('dd', {}, v));
  return dl;
}

function docsLinks(m) {
  if (!Array.isArray(m.docs) || !m.docs.length) return null;
  const d = h('span');
  m.docs.filter((u) => /^https:\/\//.test(u)).forEach((u, i) => { if (i) d.append(h('br')); d.append(ext(u, u.replace(/^https:\/\//, '').slice(0, 70))); });
  return d;
}

// The YAML with Copy and Download, as it is in the library: import this file as it is.
function yamlPanel(folder, e, file) {
  const text = e.texts[file] || '';
  const code = h('pre', { class: 'code codeview yamlview', tabindex: '0', 'aria-label': file });
  code.textContent = text;
  return h('section', { class: 'panel yamlpanel', 'aria-label': file },
    h('div', { class: 'editortools' }, h('h2', { text: file }), h('span', { class: 'btnrow' },
      h('button', { class: 'btn quiet small', onclick: () => copyText(text, `Copied ${file}`), text: 'Copy' }),
      h('button', { class: 'btn primary small', onclick: () => { download(`${e.id.replace('/', '-')}-${file}`, text, 'application/yaml'); toast(`Downloaded ${file}`); }, text: 'Download' }))),
    h('p', { class: 'sub', text: `Import this file as it is. ${folder === 'playbooks' ? 'A single-quoted value in a template is text and anything else is an expression, so don\'t let an editor rewrite the quoting.' : 'Your credential goes in the connection, never in this file.'}` }),
    code);
}

function mdPanel(title, text, base) {
  return h('section', { class: 'panel mdpanel' }, h('h2', { text: title }), h('div', { class: 'mdview' }, renderMarkdown(text, { base })));
}

// The summary opens the About box, as on a parser entry. Nothing when there is none.
function summaryView(m) {
  return typeof m.summary === 'string' && m.summary.trim() ? h('p', { class: 'lead', text: m.summary }) : null;
}

function steps(items) {
  const ol = h('ol', { class: 'steps-list' });
  for (const s of items) ol.append(h('li', {}, s));
  return ol;
}

// The picture an entry can carry of what it sends, such as the card a chat playbook posts.
function examplePanel(folder, e) {
  return h('section', { class: 'panel examplepanel' }, h('h2', { text: 'Example output' }),
    h('img', { src: siteUrl(`${folder}/${e.id}/example.png`), alt: `Example output of ${e.meta.title}`, loading: 'lazy' }));
}

function drawPlaybook(root, e) {
  const m = e.meta;
  root.append(h('div', { class: 'libhead' }, h('div', {}, h('span', { class: 'sub', text: `${m.vendor} · ${m.product}` }), h('h1', { text: m.title })),
    h('div', { class: 'actions' }, tierPill(m.risk_tier), testedPill(m.tested), starSlot(`playbooks/${e.id}`, m.title))));
  const template = e.texts['template.yaml'] || '';
  // An activity implements an interface: a playbook calls it, and nobody configures it by itself.
  const activity = /^implements:/m.test(template);
  root.append(readFirst(activity ? 'activity' : 'playbooks'));
  const playbooks = state.library.playbooks || [];
  const calls = playbooks.filter((p) => (e.calls || []).includes(`playbooks/${p.id}`));
  const callers = playbooks.filter((p) => (p.calls || []).includes(`playbooks/${e.id}`));
  const pbLinks = (list) => h('span', {}, ...list.flatMap((p, i) => [i ? ', ' : '', h('a', { href: `#/playbooks/${p.id}`, text: p.meta.title })]));
  // The library connectors it needs, and those of the library playbooks it calls.
  const needs = [...new Set([m, ...calls.map((p) => p.meta)].flatMap((x) => x.connector).filter((c) => typeof c === 'string'))];
  const libLink = (p) => { const c = (state.library.connectors || []).find((x) => `connectors/${x.id}` === p); return c ? h('a', { href: `#/${p}`, text: c.meta.title }) : p; };
  const grid = h('div', { class: 'grid g-entry' });
  root.append(grid);
  const left = h('section', { class: 'panel' }, h('h2', { text: `About this ${activity ? 'activity' : 'playbook'}` }), summaryView(m), kv([
    ['Use case', m.use_case],
    ['Risk tier', h('span', {}, tierPill(m.risk_tier), ' ', TIERS[m.risk_tier] || '')],
    [activity ? 'Trigger' : 'Trigger to set', m.trigger],
    ['Connections', Array.isArray(m.connections) ? h('ul', { class: 'plain' }, ...m.connections.map((c) => h('li', { text: c }))) : null],
    [needs.length > 1 ? 'Library connectors' : 'Library connector', needs.length ? h('span', {}, ...needs.flatMap((p, i) => [i ? ', ' : '', libLink(p)])) : 'None'],
    ['Calls', calls.length ? pbLinks(calls) : null],
    ['Called by', callers.length ? pbLinks(callers) : null],
    ['Requires', m.requires],
    ['MDR', m.mdr_note],
    ['Rollback', m.rollback],
    ['Tested', testedText(m.tested, 'playbooks')],
    ['Author', HANDLE.test(m.author || '') ? ext(`https://github.com/${m.author}`, `@${m.author}`) : 'unknown'],
    ['License', m.license],
    ['Docs', docsLinks(m)],
  ]));
  if (typeof m.notes === 'string' && m.notes.trim()) left.append(notesView(m.notes));
  left.append(h('p', { class: 'sub' }, ext(githubUrl(`/tree/main/playbooks/${e.id}`), 'View the files on GitHub')));
  const right = h('section', { class: 'panel' }, h('h2', { text: 'Import it' }), steps([
    needs.length > 1 ? 'Import the library connectors it needs under Security Operations > Automations > Connectors > Connector Library > Import, then add a connection to each.'
      : needs.length ? 'Import the library connector it needs under Security Operations > Automations > Connectors > Connector Library > Import, then add a connection to it.' : 'Check you have a connection for each connector it lists.',
    ...calls.map((p) => ['Import template.yaml from ', pbLinks([p]), ', which this playbook calls, under Security Operations > Automations > Playbooks > Templates > Import. Don\'t choose Use this Template on it: you set it up as part of this playbook.']),
    `Download template.yaml below and import it under Security Operations > Automations > Playbooks > Templates > Import.${activity ? ' Don\'t choose Use this Template on it: it does nothing by itself.' : ''}`,
    ...(activity ? [
      ['Configure the playbook that calls it', ...(callers.length ? [', such as ', pbLinks(callers)] : []), '. Tick this activity under Select Activities, and pick its connections under Configure Activities.'],
    ] : /^\s*dry_run:/m.test(template) ? [
      'Choose Use this Template, set it up as the steps below say, and save it. Sophos Fusion turns a new playbook on when you save it, so turn it off with the toggle at the top right of its page, unless the steps below say to leave it on.',
      'Turn it on with dry run still on, run it once against a test target, and read what it would have done. Turn dry run off only when that\'s what you want.',
    ] : [
      'Choose Use this Template and set it up as the steps below say. It has no dry run, and Sophos Fusion turns a new playbook on when you save it, so it can act for real from that moment. If you aren\'t ready to test it, turn it off as soon as it\'s saved, with the toggle at the top right of its page.',
      'With it on, run it once against a test case, and read what it sent before you leave it on.',
    ]),
  ]));
  grid.append(left, right);
  if (e.files.includes('example.png')) root.append(examplePanel('playbooks', e));
  if (e.texts['SETUP.md']) root.append(mdPanel('Setup', e.texts['SETUP.md'], githubUrl(`/blob/main/playbooks/${e.id}/`)));
  root.append(yamlPanel('playbooks', e, 'template.yaml'));
  if (e.texts['README.md']) root.append(mdPanel('README', e.texts['README.md'], githubUrl(`/blob/main/playbooks/${e.id}/`)));
}

function drawConnector(root, e) {
  const m = e.meta;
  root.append(h('div', { class: 'libhead' }, h('div', {}, h('span', { class: 'sub', text: m.vendor }), h('h1', { text: m.title })),
    h('div', { class: 'actions' }, testedPill(m.tested), starSlot(`connectors/${e.id}`, m.title))));
  root.append(readFirst('connectors'));
  const fns = h('table', { class: 'rec fntable' });
  for (const [f, t] of Object.entries(m.functions || {})) fns.append(h('tr', {}, h('td', { text: f }), h('td', {}, tierPill(t))));
  const usedBy = (state.library.playbooks || []).filter((p) => p.meta.connector === `connectors/${e.id}` || (Array.isArray(p.meta.connector) && p.meta.connector.includes(`connectors/${e.id}`)));
  const grid = h('div', { class: 'grid g-entry' });
  root.append(grid);
  const left = h('section', { class: 'panel' }, h('h2', { text: 'About this connector' }), summaryView(m), kv([
    ['Product', m.product],
    ['Sign-in', m.auth],
    ['Tested', testedText(m.tested, 'connectors')],
    ['Used by', usedBy.length ? h('span', {}, ...usedBy.flatMap((p, i) => [i ? ', ' : '', h('a', { href: `#/playbooks/${p.id}`, text: p.meta.title })])) : 'No library playbook yet'],
    ['Author', HANDLE.test(m.author || '') ? ext(`https://github.com/${m.author}`, `@${m.author}`) : 'unknown'],
    ['License', m.license],
    ['Docs', docsLinks(m)],
  ]), h('h3', { text: 'Functions' }), fns);
  if (typeof m.notes === 'string' && m.notes.trim()) left.append(notesView(m.notes));
  left.append(h('p', { class: 'sub' }, ext(githubUrl(`/tree/main/connectors/${e.id}`), 'View the files on GitHub')));
  const right = h('section', { class: 'panel' }, h('h2', { text: 'Import it' }), steps([
    'Download connector.yaml below and import it under Security Operations > Automations > Connectors > Connector Library > Import.',
    'Add a connection to it with your own credential, as its README says.',
    'Use Test on the connection, then import the playbooks that use it.',
  ]));
  grid.append(left, right);
  if (e.texts['README.md']) root.append(mdPanel('README', e.texts['README.md'], githubUrl(`/blob/main/connectors/${e.id}/`)));
  root.append(yamlPanel('connectors', e, 'connector.yaml'));
}

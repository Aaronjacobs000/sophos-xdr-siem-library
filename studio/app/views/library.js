import { h, clear, pill, ext, copyText, toast, download } from '../dom.js';
import { state } from '../store.js';
import { go } from '../nav.js';
import { loadEntry, loadBridge, engineParsers, githubUrl, bridgeFolder } from '../library-client.js';
import { hasBridge, bridgeOf, searchText } from '../../core/library.js';
import { renderMarkdown } from '../markdown.js';
import { highlightSample, highlightScript } from '../highlight.js';
import { call } from '../emulator-client.js';
import { resultCard, resultDetail } from './test.js';
import { problemRow, SHIP_LABELS, FORMAT_LABELS, notesView, searchList } from './common.js';
import { analyse } from '../plan.js';
import { parserSets, setTitle, setSize, formValues, addIntro, addSteps, readsText, sampleLineFor, setSearches, isGlobalChild, richParts } from '../../core/addsteps.js';
import { starSlot, popularSlot } from '../stars.js';
import { rulesPanel, rulesFor, ruleHitsPanel } from './rules.js';

const HANDLE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;

function sourceLine() {
  const L = state.library;
  const wrap = h('div', { class: 'status' });
  if (L.status !== 'ready') { wrap.append(h('span', { class: 'dot grey' }), 'Loading the library…'); return wrap; }
  const at = L.at ? new Date(L.at).toISOString().replace('T', ' ').slice(0, 16) + ' UTC' : '';
  if (L.source === 'site') wrap.append(h('span', { class: 'dot' }), `Published from the main branch${L.sha ? ` (${L.sha.slice(0, 7)})` : ''} at ${at}`);
  else wrap.append(h('span', { class: 'dot red' }), `The library couldn't load: ${L.error}`);
  wrap.append(' ', h('button', { class: 'linkbtn', onclick: () => window.dispatchEvent(new Event('parser-studio:refresh-library')), text: 'Refresh' }));
  return wrap;
}

export function renderLibrary(root) {
  const head = h('div', { class: 'libhead' },
    h('div', {}, h('h1', { text: 'Parsers' }), h('p', { class: 'sub', text: 'Parsers people have shared, each with synthetic samples and the emulator\'s expected output. Open one to read it, test it against your own line, or fork it.' })),
    h('div', { class: 'actions' }, h('a', { class: 'btn quiet', href: githubUrl('/tree/main/parsers'), target: '_blank', rel: 'noopener noreferrer', text: 'Browse on GitHub' }), h('a', { class: 'btn primary', href: '#/build/sample', text: 'Build a parser' })));
  root.append(head, sourceLine());
  searchList(root, { section: 'parsers', entries: state.library.entries, placeholder: 'Search vendor, product, schema, author or bridge', label: 'Search the library', text: searchText, card, none: 'No entries match.' });
  root.append(legend());
  root.append(h('div', { class: 'callout blue' }, pill('Read first', 'blue'), h('span', { text: 'Library parsers have passed the emulator and the repo checks, not Sophos. Test every parser with Run Test in Sophos Fusion before you turn it on. Sophos does not maintain or support custom parsers.' })));
}

function legend() {
  const row = (p, text) => h('div', { class: 'lgrow' }, p, h('span', { text }));
  return h('div', { class: 'legend' }, h('h3', { text: 'What the badges mean' }),
    row(pill('tenant-tested YYYY-MM-DD', 'green'), 'The parsers passed Run Test on the real NG-SIEM engine in a Sophos Fusion tenant on that date, using the entry\'s synthetic samples. Your own logs, and the built-in parsers in your tenant, can still behave differently. The entry\'s notes say what ran and where a built-in parser took some lines.'),
    row(pill('emulator only', 'amber'), 'The parsers passed the Parser Studio emulator and the repo checks but haven\'t run in a tenant yet.'),
    row(pill('needs a bridge', 'cyan'), 'The logs need a bridge to reach Sophos NG-SIEM: a small script you run that pulls them from the vendor\'s API, or a relay that takes the vendor\'s webhooks and adds the header HTTP Ingest needs. The entry page has the Python code to copy or download.'));
}

function card(e) {
  const m = e.meta;
  const schemas = [...new Set((m.parsers || []).flatMap((p) => String(p.schema || '').split(',').map((s) => s.trim())).filter((s) => s && s !== 'scwx.generic'))];
  const a = h('a', { class: 'card', href: `#/parsers/${e.id}` });
  a.append(h('span', { class: 'vendor', text: m.vendor }), h('h2', { text: m.product }));
  const pills = h('span', { class: 'pills' }, popularSlot(`parsers/${e.id}`), pill(FORMAT_LABELS[m.format] || m.format, 'grey'), pill(SHIP_LABELS[m.ship_method] || m.ship_method, 'grey'));
  if (hasBridge(m)) pills.append(pill('needs a bridge', 'cyan'));
  for (const s of schemas) pills.append(pill(s, 'blue'));
  a.append(pills);
  a.append(h('span', { class: 'sub', text: `${(m.parsers || []).length} parser${(m.parsers || []).length === 1 ? '' : 's'}${m.versions && m.versions.length ? ` · versions ${m.versions.join(', ')}` : ''}` }));
  a.append(h('span', { class: 'foot2' }, h('span', { text: HANDLE.test(m.author || '') ? `@${m.author}` : '' }), m.tested && m.tested.tenant ? pill(`tenant-tested ${m.tested.tenant}`, 'green') : pill('emulator only', 'amber')));
  return h('div', { class: 'cardwrap' }, a, starSlot(`parsers/${e.id}`, `${m.vendor} ${m.product}`));
}

export function renderEntry(root, id) {
  const e = state.library.entries.find((x) => x.id === id);
  root.append(h('div', { class: 'libhead' }, h('div', {}, h('a', { href: '#/parsers', text: '← Parsers' }))));
  if (!e) {
    root.append(h('p', { class: 'empty', text: state.library.status === 'ready' ? `No library entry ${id}.` : 'Loading the library…' }));
    return;
  }
  const holder = h('div');
  root.append(holder);
  holder.append(h('p', { class: 'empty', text: 'Loading the entry…' }));
  loadEntry(e).then(() => { clear(holder); drawEntry(holder, e); }).catch((err) => { clear(holder); holder.append(h('div', { class: 'callout' }, h('span', { text: `Couldn't load ${id}: ${err.message}` }))); });
}

function drawEntry(root, e) {
  const m = e.meta;
  const head = h('div', { class: 'libhead' },
    h('div', {}, h('span', { class: 'sub', text: m.vendor }), h('h1', { text: m.product })),
    h('div', { class: 'actions' },
      starSlot(`parsers/${e.id}`, `${m.vendor} ${m.product}`),
      h('button', { class: 'btn quiet', onclick: () => openInStudio(e, 'library'), text: 'Open in the studio' }),
      h('button', { class: 'btn primary', onclick: () => openInStudio(e, 'fork'), text: 'Fork it' })));
  root.append(head, addPanel(e));
  if (hasBridge(m)) root.append(bridgeSection(e));
  const rp = rulesPanel(e);
  if (rp) root.append(rp);
  const grid = h('div', { class: 'grid g-entry' });
  root.append(grid);
  const left = h('section', { class: 'panel' });
  const right = h('section', { class: 'panel' });
  grid.append(left, right);

  // About
  const dl = h('dl', { class: 'kv' });
  const row = (k, v) => dl.append(h('dt', { text: k }), h('dd', {}, v));
  row('Format', FORMAT_LABELS[m.format] || m.format);
  row('Shipped by', SHIP_LABELS[m.ship_method] || m.ship_method);
  row('Versions', m.versions && m.versions.length ? m.versions.join(', ') : 'not stated');
  row('Author', HANDLE.test(m.author || '') ? ext(`https://github.com/${m.author}`, `@${m.author}`) : 'unknown');
  row('License', m.license);
  row('Samples', m.sample_source === 'vendor-docs' ? 'from public vendor docs' : 'synthetic');
  row('Tested', m.tested && m.tested.tenant ? `passed Run Test in a tenant on ${m.tested.tenant}` : `emulator only (Parser Studio ${m.tested ? m.tested.emulator : ''})`);
  if (m.forked_from) row('Forked from', h('a', { href: `#/parsers/${m.forked_from}`, text: m.forked_from }));
  const ruleEntries = rulesFor(e.id);
  if (ruleEntries.length) row('Rules', h('span', {}, ...ruleEntries.flatMap((r, i) => [i ? ', ' : '', h('a', { href: `#/rules/${r.id}`, text: r.meta.title })])));
  if (Array.isArray(m.docs) && m.docs.length) {
    const d = h('span');
    m.docs.filter((u) => /^https:\/\//.test(u)).forEach((u, i) => { if (i) d.append(h('br')); d.append(ext(u, u.replace(/^https:\/\//, '').slice(0, 70))); });
    row('Vendor docs', d);
  }
  left.append(h('h2', { text: 'About this entry' }));
  if (typeof m.summary === 'string' && m.summary.trim()) left.append(h('p', { class: 'lead', text: m.summary }));
  left.append(dl);
  if (typeof m.notes === 'string' && m.notes.trim()) left.append(notesView(m.notes));
  left.append(h('p', { class: 'sub' }, e.files.includes('README.md') ? [ext(githubUrl(`/blob/main/parsers/${e.id}/README.md`), 'Read this entry\'s README on GitHub'), ' · '] : null, ext(githubUrl(`/tree/main/parsers/${e.id}`), 'View the files on GitHub')));

  left.append(h('h3', { text: `Samples (${e.samples.length})` }));
  const sv = h('div', { class: 'code codeview' });
  e.samples.forEach((l, i) => sv.append(h('div', { class: 'row' }, h('span', { class: 'ln', text: String(i + 1) }), h('span', { class: 'txt' }, highlightSample(l)))));
  left.append(sv);

  // Test with your own line
  right.append(h('h2', { text: 'Test it with your own lines' }), h('p', { class: 'sub', text: 'Paste lines from your source. They run through these parsers in this tab and go nowhere else.' }));
  const ta = h('textarea', { class: 'code', placeholder: 'Paste one or more lines…', 'aria-label': 'Your sample lines', spellcheck: 'false' });
  ta.style.minHeight = '120px';
  const out = h('div');
  const runBtn = h('button', { class: 'btn primary', text: 'Run the parsers' });
  const useLib = h('button', { class: 'btn quiet', text: 'Run the entry\'s samples' });
  const withRules = ruleEntries.some((r) => r.meta.kind === 'detection') ? h('button', { class: 'btn quiet', text: 'Run the rules too' }) : null;
  right.append(ta, h('div', { class: 'actions' }, useLib, runBtn, withRules), out);
  let sel = 0;
  async function run(lines, rules = false) {
    clear(out);
    if (!lines.length) { out.append(h('p', { class: 'empty', text: 'Paste at least one line.' })); return; }
    out.append(h('p', { class: 'sub', text: 'Running…' }));
    try {
      const lint = await call('lint', { parsers: engineParsers(e), samples: lines, now: m.reference_time });
      sel = 0;
      const paint = () => {
        clear(out);
        const cards = h('div', { class: 'linecards' });
        lint.results.forEach((r, i) => cards.append(resultCard(r, i === sel, () => { sel = i; paint(); })));
        out.append(cards);
        if (lint.results[sel]) out.append(resultDetail(lint.results[sel]));
        const unmatched = lint.results.filter((r) => !r.extractor_path).length;
        if (unmatched) out.append(h('div', { class: 'callout' }, h('span', { text: `${unmatched} line${unmatched === 1 ? '' : 's'} matched none of these parsers. Your source may send a different format or version than the samples; fork the entry to adapt it.` })));
        const errs = lint.problems.filter((p) => p.level === 'error' && p.code === 'runtime');
        if (errs.length) { const l = h('div', { class: 'problems' }); errs.forEach((p) => l.append(problemRow(p))); out.append(l); }
        if (rules) out.append(ruleHitsPanel(e.id, lint.results));
      };
      paint();
    } catch (err) {
      clear(out);
      out.append(h('div', { class: 'callout' }, h('span', { text: err.message })));
    }
  }
  runBtn.addEventListener('click', () => run(ta.value.split(/\r?\n/).filter((l) => l.trim())));
  useLib.addEventListener('click', () => run(e.samples));
  if (withRules) withRules.addEventListener('click', () => { const lines = ta.value.split(/\r?\n/).filter((l) => l.trim()); run(lines.length ? lines : e.samples, true); });
  right.append(h('div', { class: 'callout blue' }, pill('Emulator', 'blue'), h('span', { text: withRules
    ? 'These results come from the Parser Studio emulator. Run Test in your own tenant before you turn a parser on. Run the rules too shows which library rule each parsed line would trigger: the same check the repo runs, not Sophos\'s rule engine.'
    : 'These results come from the Parser Studio emulator. Run Test in your own tenant before you turn a parser on.' })));
}

// The first thing on an entry page: each parser with its name, script and form values, and the steps
// to add it in Sophos Fusion. core/addsteps.js works all of it out from meta.json and the samples.
function addPanel(e) {
  const parsers = e.meta.parsers;
  const addAll = e.meta.add_all === true;
  const sets = parserSets(parsers, { addAll });
  const searches = setSearches(parsers, e.expected, { addAll });
  const intro = addIntro(parsers, { addAll });
  const { before, steps } = addSteps(parsers, { bridge: hasBridge(e.meta), addAll });
  const sec = h('section', { class: 'panel addpanel', 'aria-labelledby': 'add-h' },
    h('h2', { id: 'add-h', text: `Add ${parsers.length === 1 ? 'this parser' : 'these parsers'} to Sophos Fusion` }));
  const first = e.meta.read_first;
  if (first) sec.append(h('div', { class: 'callout' }, h('span', {}, first.text, first.guide ? [' ', ext(first.guide, 'Open Sophos\'s setup guide')] : null)));
  if (intro) sec.append(h('p', { class: 'sub', text: intro }));
  const how = h('div', { class: 'addhow' }, h('h3', { text: 'Steps' }));
  if (before) how.append(h('p', { class: 'addbefore', text: before }));
  how.append(h('ol', { class: 'steps-list' }, steps.map((s) => h('li', {}, rich(s.text), s.more.length ? h('ul', { class: 'more' }, s.more.map((t) => h('li', {}, rich(t)))) : null))));
  const list = h('div', { class: 'addsets' });
  for (const [n, set] of sets.entries()) {
    const several = sets.length > 1;
    const box = h('section', { class: 'addset' });
    const title = several ? setTitle(set) : '';
    if (title) box.append(h('h3', { text: title }));
    if (title && setSize(set)) box.append(h('p', { class: 'sub', text: setSize(set) }));
    const ordered = set.kind === 'family';
    box.append(h(ordered ? 'ol' : 'ul', { class: 'addcards' }, set.parsers.map((p, i) => addCard(e, p, { order: ordered ? i + 1 : 0, reads: readsText(p, set, several && i === 0 && set.kind !== 'builtin') }))));
    const { query, note } = searches[n];
    if (query) {
      box.append(h('div', { class: 'addcheck' }, h('span', { class: 'sub', text: 'Search that shows it\'s working' }),
        h('div', { class: 'addline' }, h('code', { class: 'fname', text: query }), h('button', { class: 'btn quiet small', onclick: () => copyText(query, 'Copied the search'), text: 'Copy search' })),
        note ? h('p', { class: 'sub', text: note }) : null));
    }
    list.append(box);
  }
  sec.append(h('div', { class: 'grid g-add' }, how, list));
  return sec;
}

const rich = (text) => richParts(text).map((p) => (p.b ? h('b', { text: p.b }) : p.code ? h('code', { text: p.code }) : p.text));

const ROLE_LABELS = { parent: 'Parent', child: 'Child', standalone: 'Standalone' };

// order: the parser's place in its set, or 0 when the order doesn't matter.
function addCard(e, p, { order, reads }) {
  const text = e.texts[p.name] || '';
  const sample = sampleLineFor(p.name, text, e.samples, e.expected);
  const { rows, note } = formValues(p, e.meta.parsers, e.meta.format);
  const code = h('pre', { class: 'code codeview scriptview', id: `script-${p.name}`, tabindex: '0', role: 'region', 'aria-label': `${p.name} script`, hidden: true });
  const btn = (label, onclick, attrs = {}) => h('button', { class: 'btn quiet small', 'aria-label': `${label}: ${p.name}`, onclick, text: label, ...attrs });
  const show = btn('Show script', () => toggle(code.hidden), { 'aria-expanded': 'false', 'aria-controls': code.id });
  const toggle = (open) => {
    if (open && !code.firstChild) code.append(highlightScript(text));
    code.hidden = !open;
    show.textContent = open ? 'Hide script' : 'Show script';
    show.setAttribute('aria-label', `${show.textContent}: ${p.name}`);
    show.setAttribute('aria-expanded', String(open));
  };
  if (e.meta.parsers.length === 1) toggle(true);
  return h('li', { class: 'addcard' },
    h('div', { class: 'addrole' }, order ? h('span', { class: 'addnum', text: String(order) }) : null,
      pill(isGlobalChild(p, e.meta.parsers) ? 'Child of a built-in parser' : ROLE_LABELS[p.role] || p.role, p.role === 'parent' ? 'cyan' : 'blue'),
      reads ? h('span', { class: 'sub', text: reads }) : null),
    h('div', { class: 'addname' }, p.name.split(/(?<=_)/).flatMap((part, i) => (i ? [h('wbr'), part] : [part]))),
    h('div', { class: 'btnrow' },
      btn('Copy name', () => copyText(p.name, `Copied the name ${p.name}`)),
      btn('Copy script', () => copyText(text, `Copied the script of ${p.name}`)),
      sample ? btn('Copy sample line', () => copyText(sample, `Copied a sample line for ${p.name}`)) : null, show),
    h('dl', { class: 'addform' }, rows.map((r) => h('div', {}, h('dt', { text: r.label }), h('dd', r.name ? { class: 'mono' } : {}, r.value)))),
    note ? h('p', { class: 'sub', text: note }) : null, code);
}

// Sources that need a bridge: its README and script, from the same commit as the entry.
function bridgeSection(e) {
  const path = bridgeOf(e.meta);
  const sec = h('section', { class: 'panel bridge', 'aria-labelledby': 'bridge-h' },
    h('div', { class: 'bridgehead' }, h('h2', { id: 'bridge-h', text: 'Get the logs to Sophos NG-SIEM' }), pill('needs a bridge', 'cyan')),
    h('p', { class: 'sub', text: 'Some or all of these logs need a bridge to reach Sophos Fusion. The bridge below polls the vendor\'s API or relays its webhooks, and sends each record to an HTTP Ingest integration in Sophos Fusion. You run it yourself; it isn\'t part of Sophos. The maintainer reviews every bridge before it merges. Read the code and run it with --dry-run first.' }));
  const body = h('div', {}, h('p', { class: 'empty', text: 'Loading the bridge…' }));
  sec.append(body);
  loadBridge(state.library.bridges, path)
    .then((b) => { clear(body); drawBridge(body, b); })
    .catch((err) => { clear(body); body.append(h('div', { class: 'callout' }, h('span', {}, `Couldn't load ${path}: ${err.message}. `, ext(githubUrl(`/tree/main/${bridgeFolder(state.library.bridges, e.meta)}`), 'Open it on GitHub')))); });
  return sec;
}

function drawBridge(root, b) {
  const dir = b.path;
  const folder = githubUrl(`/tree/main/${dir}`);
  root.append(h('p', { class: 'sub' }, ext(folder, `${dir} on GitHub`)));
  const grid = h('div', { class: 'grid g-bridge' });
  root.append(grid);
  grid.append(h('div', { class: 'bridgecol' }, h('h3', { text: 'README' }),
    h('div', { class: 'mdview' }, b.readme ? renderMarkdown(b.readme, { base: githubUrl(`/blob/main/${dir}/`) }) : h('p', { class: 'empty', text: 'This bridge has no README.' }))));
  const col = h('div', { class: 'bridgecol' }, h('h3', { text: 'Script' }));
  grid.append(col);
  if (!b.scripts.length) { col.append(h('p', { class: 'empty', text: 'This bridge has no script.' })); return; }
  let cur = 0;
  const tabs = h('div', { class: 'tabs', role: 'tablist' });
  const name = h('span', { class: 'fname' });
  const code = h('pre', { class: 'code codeview pyview', tabindex: '0', 'aria-label': 'Bridge script' });
  const show = () => {
    clear(tabs);
    b.scripts.forEach((s, i) => tabs.append(h('button', { class: `tab${i === cur ? ' on' : ''}`, onclick: () => { cur = i; show(); }, text: s.name })));
    name.textContent = b.scripts[cur].name;
    code.textContent = b.scripts[cur].text;
  };
  show();
  if (b.scripts.length > 1) col.append(tabs);
  col.append(h('div', { class: 'editortools' }, name, h('span', { class: 'btnrow' },
    h('button', { class: 'btn quiet small', onclick: () => copyText(b.scripts[cur].text, `Copied ${b.scripts[cur].name}`), text: 'Copy' }),
    h('button', { class: 'btn quiet small', onclick: () => { download(b.scripts[cur].name, b.scripts[cur].text, 'text/x-python'); toast(`Downloaded ${b.scripts[cur].name}`); }, text: 'Download' }))), code);
}

function openInStudio(e, kind) {
  state.lines = [...e.samples];
  state.raw = e.samples.join('\n');
  state.fileName = `${e.id.replace('/', '-')}.log`;
  state.analysis = analyse(state.lines);
  state.confirm = null;
  state.unitSchemas = null;
  state.plan = null;
  state.parsers = e.meta.parsers.map((p) => ({ name: p.name, role: p.role, parent: p.parent, schema: p.schema, reads: p.reads, text: e.texts[p.name] || '' }));
  state.edited = true;
  state.testTab = 0;
  state.selectedLine = 0;
  state.lint = null;
  state.now = e.meta.reference_time;
  state.source = { vendor: e.meta.vendor, product: e.meta.product, version: (e.meta.versions || [])[0] || '', shipMethod: e.meta.ship_method };
  state.origin = { kind, id: e.id, meta: e.meta };
  state.shareAuthor = kind === 'library' ? e.meta.author : '';
  toast(kind === 'fork' ? `Forked ${e.id}. Edit it, then share it back.` : `Opened ${e.id}`);
  go('#/build/test');
}

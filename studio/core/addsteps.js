// How to add an entry's parsers in Sophos Fusion: which parsers belong together, what to pick for
// each one in the New Custom Parser form, and the steps. The library's entry pages, Parser Studio's
// Test step and the test pack all take their wording from here.
//
// The labels are the console's own, read in a lab tenant on 2026-12-23. What it did there:
//   - a parent that is off is in the Parent parser list, by name; built-in parsers never are
//   - Parse Message and Run Test on a child whose parent is off fail with "parent <name> not found"
//   - a child can't be turned on before its parent, and a parent can be tested while it is off
//   - the form hides its two checkboxes for a child and for a standalone parser
//   - Run Test opens its result in a window over the editor, with a Close button
//   - the list cuts a name of about 20 characters or more short
//   - the list's Parent column says XDR Main Parser (root) for a child of a built-in parser
//   - Destination Schema stays at scwx.generic for a parent and for a child of a built-in parser,
//     and the script's !SCHEMA line decides
//
// Text here marks bold as **text** and code as `text`; richParts splits it for the page and
// plainText strips it for a text file.

import { GENERIC } from './schemas.js';
import { qlName, qlString } from './ql.js';

export const PARSERS_PATH = 'Security Operations > Integrations > Custom Parsers';

// The form's Source data format. It has four, and only picks the starter script you replace.
const SOURCE_FORMATS = { json: 'JSON', cef: 'CEF', leef: 'LEEF' };
export const sourceFormat = (format) => SOURCE_FORMATS[format] || 'Unstructured';

const schemasOf = (p) => String(p.schema || '').split(',').map((s) => s.trim()).filter(Boolean);
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

// The parsers that go together, in the order to add them:
//   {kind: 'family', parsers}       a parent, then its children
//   {kind: 'standalone', parsers}   one parser on its own
//   {kind: 'builtin', parsers}      every child of a parser built into Sophos Fusion
// addAll: the entry's sets read the same logs between them ("add_all" in meta.json). The children of
// built-in parsers come first, since a built-in takes their lines until they are on.
export function parserSets(parsers, { addAll = false } = {}) {
  const list = (parsers || []).filter((p) => p && p.name);
  const byName = new Map(list.map((p) => [p.name, p]));
  const sets = [];
  const done = new Set();
  let builtin = null;
  const add = (p, set) => {
    if (done.has(p.name)) return;
    done.add(p.name);
    set.parsers.push(p);
    for (const c of list) if (c.parent === p.name) add(c, set);
  };
  for (const p of list) {
    if (p.parent && byName.has(p.parent)) continue;
    if (p.role === 'child') {
      if (!builtin) sets.push(builtin = { kind: 'builtin', parsers: [] });
      add(p, builtin);
    } else {
      const set = { kind: 'standalone', parsers: [] };
      add(p, set);
      if (p.role === 'parent' || set.parsers.length > 1) set.kind = 'family';
      sets.push(set);
    }
  }
  // Parsers that only name each other as parent.
  for (const p of list) if (!done.has(p.name)) { const set = { kind: 'family', parsers: [] }; add(p, set); sets.push(set); }
  return addAll ? [...sets.filter((s) => s.kind === 'builtin'), ...sets.filter((s) => s.kind !== 'builtin')] : sets;
}

export const isGlobalChild = (p, parsers) => p.role === 'child' && !(parsers || []).some((x) => x.name === p.parent);

// The built-in parsers a set's children go under, each once.
const builtinsOf = (set) => [...new Set(set.parsers.map((p) => p.parent))];

// What to call a set when an entry has several: what its first parser reads, or its shape. A
// standalone parser with no reads has none: its card says all there is to say.
export function setTitle(set) {
  if (set.kind === 'builtin' && !(set.parsers.length === 1 && set.parsers[0].reads)) {
    const parents = builtinsOf(set);
    return parents.length === 1 ? `Children of the built-in ${parents[0]}` : 'Children of built-in parsers';
  }
  const { reads } = set.parsers[0];
  return reads ? reads[0].toUpperCase() + reads.slice(1) : set.kind === 'family' ? 'Parent and children' : '';
}

// How many parsers a set has, or '' for one standalone parser.
export function setSize(set) {
  if (set.kind === 'standalone') return '';
  if (set.kind === 'builtin') return plural(set.parsers.length, 'parser');
  const n = set.parsers.length - 1;
  return n ? `One parent and ${plural(n, 'child', 'children')}` : 'One parent';
}

// What a parser's card says it reads, or ''. titled: the set's heading already says it.
export function readsText(p, set, titled = false) {
  if (p.role === 'parent' && set.parsers.some((c) => c.parent === p.name)) return 'Takes every line and passes it to the child that reads it';
  return p.reads && !titled ? `Reads ${p.reads}` : '';
}

// The New Custom Parser form for one parser: {rows: [{label, value, name}], note}. name marks a
// value that is a parser's name.
export function formValues(p, parsers, format) {
  const schemas = schemasOf(p);
  const global = isGlobalChild(p, parsers);
  const rows = [];
  if (global) rows.push({ label: 'Set Global Parent in Parser Script', value: 'Ticked' });
  rows.push({ label: 'Type', value: global || p.role === 'parent' ? 'Parent parser (default)' : p.role === 'child' ? 'Child parser' : 'Standalone parser' });
  if (p.role === 'child' && !global) rows.push({ label: 'Parent parser', value: p.parent, name: true });
  rows.push({ label: 'Source data format', value: sourceFormat(format) });
  const fixed = global || p.role === 'parent';
  rows.push({ label: 'Destination Schema', value: fixed ? `${GENERIC} (already set)` : schemas[0] || 'The one on the script\'s !SCHEMA line' });
  let note = '';
  if (global) note = `Keep Parent parser (default), though this is a child: the script sets the real parent, ${p.parent}, and the schema${schemas.length ? `, ${schemas.join(' and ')}` : ''}.`;
  else if (fixed && schemas.length && schemas.join() !== GENERIC) note = `The script sets the schema, ${schemas.join(' and ')}.`;
  else if (!fixed && schemas.length > 1) note = `The script writes to ${schemas.join(' and ')}.`;
  return { rows, note };
}

// What the entry holds, in a sentence or two: '' for one standalone parser, which needs none.
export function addIntro(parsers, { addAll = false } = {}) {
  const sets = parserSets(parsers, { addAll });
  const n = (parsers || []).length;
  const only = sets.length === 1 ? sets[0] : null;
  if (only && only.kind === 'family') return n === 1 ? '' : `Add all ${n} parsers. The parent reads each log line and passes it to the child that fits.`;
  if (only && only.kind === 'builtin') {
    const parents = builtinsOf(only);
    const under = parents.length === 1 ? `${parents[0]}, a parser` : 'parsers';
    return n === 1 ? `This parser is a child of ${under} built into Sophos Fusion, so there is no parent to add.`
      : `These ${n} parsers are children of ${under} built into Sophos Fusion, so there is no parent to add. Each one reads different log lines. If you aren't sure which you need, add them all.`;
  }
  if (!only && sets.every((s) => s.kind === 'standalone')) return `This entry has ${n} separate parsers. Each one reads different log lines, so add the ones for the logs you send. If you aren't sure, add them all.`;
  if (!only && addAll) {
    const builtin = sets.find((s) => s.kind === 'builtin');
    const why = builtin ? ` ${builtinsOf(builtin).join(' and ')}, built into Sophos Fusion, can take some of these logs before the parent here does, and passes them to its own children.` : '';
    return `Add all ${n} parsers, not just one set. The ${sets.length} sets read the same logs between them.${why} A log gives the same record whichever set reads it.`;
  }
  if (!only) return `This entry has ${sets.length} separate sets of parsers. Each set reads different logs, so you only need the sets for the logs you send. Add every parser in a set you use.`;
  return '';
}

// The steps: {before, steps: [{text, more: [text]}]}. before says how the steps repeat, or ''.
// where: 'page' (the values are on each parser's card, with copy buttons) or 'pack' (the test
// pack's README, next to samples.log). bridge: a bridge sends some or all of the logs. addAll: see
// parserSets.
export function addSteps(parsers, { where = 'page', bridge = false, addAll = false } = {}) {
  const sets = parserSets(parsers, { addAll });
  const shared = addAll && sets.length > 1;
  const has = (kind) => sets.some((s) => s.kind === kind);
  const family = sets.some((s) => s.kind === 'family' && s.parsers.length > 1);
  const builtin = has('builtin');
  const several = (parsers || []).length > 1;
  const page = where === 'page';
  const values = page ? 'on its card' : 'listed for it above';
  let before = '';
  if (family) before = `${sets.length > 1 ? 'In a set with a parent, do' : 'Do'} steps 1 to 5 for the parent first, then for each child. A child can't be tested or turned on while its parent is off.`;
  else if (several) before = 'Do steps 1 to 5 for each parser you add, in any order.';

  const tick = !builtin ? 'Leave the **Override Global Parser** and **Set Global Parent in Parser Script** checkboxes clear. The form hides them for a child or standalone parser.'
    : sets.length === 1 ? 'Tick **Set Global Parent in Parser Script** and leave **Override Global Parser** clear.'
      : `Tick **Set Global Parent in Parser Script** only for a parser that has it ${values}. Leave **Override Global Parser** clear.`;
  const names = [
    family ? 'The names are only suggestions. What links a child to its parent is the one you pick in the **Parent parser** list, so if you rename the parent, pick its new name there.' : 'The name is only a suggestion.',
    builtin ? 'There is no built-in parent to pick: the script names it on its `!PARENT` line.' : '',
    '**Source data format** only picks the starter script, which you replace in step 3.',
  ].filter(Boolean);
  return {
    before,
    steps: [
      { text: `In Sophos Fusion, go to **${PARSERS_PATH}** and select **Add Custom Parser**.`, more: [] },
      { text: `${page ? 'Use **Copy name** and paste it into' : 'Enter the parser\'s name in'} **Parser name**, pick the values ${values}, and select **Create**.`, more: [tick, ...names] },
      { text: `${page ? 'Use **Copy script** and replace' : 'Replace'} everything in **Parser Script** with ${page ? 'it' : 'the parser\'s file'}, then select **Save and Continue**. The parser stays off.`,
        more: builtin ? [`${sets.length > 1 ? 'If the script has a `!PARENT` line, keep it.' : 'Keep the `!PARENT` line.'} If the save fails with "code contains restricted syntax: !PARENT", turn on **Set Global Parent in Parser Script** under the script and save again.`] : [] },
      { text: 'Paste a log line into **Message** and select **Parse Message**. Then select **Run Test** and **Close** its result, 12 to 15 times. **Extractor path** should end with the parser\'s name every time.' + (shared ? ' The name of another parser in this entry is fine too: the sets share some lines.' : ''),
        more: [
          `Use a line this parser reads: your own${bridge ? ' (for logs a bridge sends, the line its `--dry-run` prints)' : ''}, or ${page ? 'the one **Copy sample line** gives you' : 'one from samples.log'}.`,
          family ? 'If a child\'s test says its parent is "not found", the parent is still off.' : '',
          shared ? '' : 'If the path ends with another name in some runs, that parser reads these lines too and will take some of your logs. You can still turn yours on.',
          `If it ends with ${shared ? 'any other name' : 'another name every time'}, check the script and the line${page ? ', and see **About this entry** for built-in parsers known to take these lines' : ''}.`,
        ].filter(Boolean) },
      { text: 'Select **Exit**. In the parser\'s **Actions** column, select the play icon (**Enable**), then **Enable** to confirm.',
        more: ['The list can cut long names short. The parser you just tested is the one still **Disabled**.',
          ...(builtin ? ['The **Parent** column shows XDR Main Parser (root) for a child of a built-in parser. That\'s expected.'] : [])] },
      { text: `When new logs arrive, run the search ${!page ? 'above' : (parsers || []).length === 1 ? 'under the parser' : shared ? 'under the last parser' : 'under its parsers'} in **Security Operations > Data Lake Search**. ${several ? 'It counts the records of each parser: a row that ends with a parser\'s name means that parser is working.' : 'Records in the results mean it\'s working.'}`,
        more: several ? [`A parser has no row until a log it reads arrives${family ? ', and a parent has one only for lines no child takes' : ''}.${shared ? ' One that shares its lines with another set may never have one.' : ''}`] : [] },
    ],
  };
}

// Parser Studio's Test step: what to do next, in a sentence or two.
export function nextStep(parsers) {
  const n = (parsers || []).length;
  const family = parserSets(parsers).some((s) => s.kind === 'family' && s.parsers.length > 1);
  return family
    ? 'Next, in Sophos Fusion, add the parent, test it with Run Test and turn it on, then do the same for each child. A child can\'t be tested or turned on while its parent is off.'
    : `Next, in Sophos Fusion, add ${n === 1 ? 'the' : 'each'} parser, test it with Run Test, then turn it on.`;
}

// The first sample line a parser reads, as an index into expected.json's results, or -1: a line it
// finished, or for a parent with none, a line it passed to a child.
export function sampleIndexFor(name, expected) {
  const paths = (Array.isArray(expected) ? expected : []).map((r) => String((r && r.extractor_path) || '').split(' > '));
  const own = paths.findIndex((p) => p[p.length - 1] === name);
  return own !== -1 ? own : paths.findIndex((p) => p.includes(name));
}

// The line to test a parser with: that sample line, or the one its script carries when expected.json
// gives its lines to another set (see addAll in parserSets). '' when it has neither.
export function sampleLineFor(name, script, samples, expected) {
  return (samples || [])[sampleIndexFor(name, expected)] || (/^!SAMPLE=(.*)$/m.exec(script || '') || [])[1] || '';
}

// The search that shows a set works: its schemas and the sensor types its samples give, or '' when no
// sample line gives one. byParser counts the records of each parser, for an entry with several.
export function checkQuery(set, expected, byParser = false) {
  const names = new Set(set.parsers.map((p) => p.name));
  const schemas = [...new Set(set.parsers.flatMap(schemasOf))];
  const types = [...new Set((Array.isArray(expected) ? expected : [])
    .filter((r) => r && r.normalized && names.has(String(r.extractor_path || '').split(' > ').pop()))
    .map((r) => r.normalized.sensor_type).filter((t) => typeof t === 'string' && t))];
  if (!schemas.length || !types.length) return '';
  const quoted = types.map(qlString);
  return `FROM ${schemas.map(qlName).join(', ')} WHERE sensor_type ${quoted.length === 1 ? `= ${quoted[0]}` : `IN (${quoted.join(', ')})`}${byParser ? ' | aggregate count by normalizer_revision' : ''}`;
}

// Each set's search and its note, in the order of parserSets, with '' for none. Sets that read the same
// logs share one, after the last set.
export function setSearches(parsers, expected, { addAll = false } = {}) {
  const sets = parserSets(parsers, { addAll });
  const search = (set) => ({ query: checkQuery(set, expected, parsers.length > 1), note: queryNote(set) });
  if (!addAll) return sets.map(search);
  return sets.map((s, i) => (i < sets.length - 1 ? { query: '', note: '' } : search({ parsers: sets.flatMap((x) => x.parsers) })));
}

// One parser's form values on a line, for a heading above its script.
export function formLine(p, parsers, format) {
  return formValues(p, parsers, format).rows.map((r) => `${r.label}: ${r.value}`).join(' | ');
}

// The schemas whose name in a search isn't their own, for a note under it, or ''.
export function queryNote(set) {
  return [...new Set(set.parsers.flatMap(schemasOf))].filter((s) => `scwx.${qlName(s)}` !== s).map((s) => `In a search, ${s} is ${qlName(s)}.`).join(' ');
}

// **bold** and `code` as [{b}, {code}, {text}], in order.
export function richParts(text) {
  return String(text).split(/(\*\*[^*]+\*\*|`[^`]+`)/).filter(Boolean)
    .map((s) => (/^\*\*.+\*\*$/.test(s) ? { b: s.slice(2, -2) } : /^`.+`$/.test(s) ? { code: s.slice(1, -1) } : { text: s }));
}

export const plainText = (text) => richParts(text).map((p) => p.b ?? p.code ?? p.text).join('');

// The parsers, their values and the steps as lines of plain text, for the test pack's README.
// readFirst: the entry's "read_first", which comes before them.
export function addText(parsers, format, expected, { addAll = false, readFirst = null } = {}) {
  const sets = parserSets(parsers, { addAll });
  const searches = setSearches(parsers, expected, { addAll });
  const out = [];
  if (readFirst) out.push(readFirst.text, ...(readFirst.guide ? [`Sophos's setup guide: ${readFirst.guide}`] : []), '');
  const intro = addIntro(parsers, { addAll });
  if (intro) out.push(intro, '');
  let n = 0;
  for (const [i, set] of sets.entries()) {
    const title = sets.length > 1 ? setTitle(set) : '';
    if (title) out.push(`${title}:`);
    for (const p of set.parsers) {
      const f = formValues(p, parsers, format);
      const titled = title && p === set.parsers[0] && set.kind !== 'builtin';
      out.push(`  ${++n}. ${p.name}`, ...(readsText(p, set, titled) ? [`       ${readsText(p, set, titled)}`] : []), ...f.rows.map((r) => `       ${r.label}: ${r.value}`), ...(f.note ? [`       ${f.note}`] : []));
    }
    const { query, note } = searches[i];
    if (query) out.push(`  Search: ${query}`, ...(note ? [`    ${note}`] : []));
    out.push('');
  }
  const { before, steps } = addSteps(parsers, { where: 'pack', addAll });
  out.push('Steps:');
  if (before) out.push(before);
  steps.forEach((s, i) => out.push(`  ${i + 1}. ${plainText(s.text)}`, ...s.more.map((m) => `     - ${plainText(m)}`)));
  return out;
}

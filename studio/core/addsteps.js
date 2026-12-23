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
export function parserSets(parsers) {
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
  return sets;
}

export const isGlobalChild = (p, parsers) => p.role === 'child' && !(parsers || []).some((x) => x.name === p.parent);

// What to call a set when an entry has several: what its first parser reads, or its shape. A
// standalone parser with no reads has none: its card says all there is to say.
export function setTitle(set) {
  if (set.kind === 'builtin') {
    const parents = [...new Set(set.parsers.map((p) => p.parent))];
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
export function addIntro(parsers) {
  const sets = parserSets(parsers);
  const n = (parsers || []).length;
  const only = sets.length === 1 ? sets[0] : null;
  if (only && only.kind === 'family') return n === 1 ? '' : `Add all ${n} parsers. The parent reads each log line and passes it to the child that fits.`;
  if (only && only.kind === 'builtin') {
    return n === 1 ? `This parser is a child of ${only.parsers[0].parent}, a parser built into Sophos Fusion, so there is no parent to add.`
      : `These ${n} parsers are children of parsers built into Sophos Fusion, so there is no parent to add. Each one reads different log lines. If you aren't sure which you need, add them all.`;
  }
  if (!only && sets.every((s) => s.kind === 'standalone')) return `This entry has ${n} separate parsers. Each one reads different log lines, so add the ones for the logs you send. If you aren't sure, add them all.`;
  if (!only) return `This entry has ${sets.length} separate sets of parsers. Each set reads different logs, so you only need the sets for the logs you send. Add every parser in a set you use.`;
  return '';
}

// The steps: {before, steps: [{text, more: [text]}]}. before says how the steps repeat, or ''.
// where: 'page' (the values are on each parser's card, with copy buttons) or 'pack' (the test
// pack's README, next to samples.log).
export function addSteps(parsers, { where = 'page' } = {}) {
  const sets = parserSets(parsers);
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
        more: builtin ? ['Keep the `!PARENT` line. If the save fails with "code contains restricted syntax: !PARENT", turn on **Set Global Parent in Parser Script** under the script and save again.'] : [] },
      { text: 'Paste a log line into **Message** and select **Parse Message**, then select **Run Test** 12 to 15 times. **Extractor path** should end with the parser\'s name every time.',
        more: [
          `Use a line this parser reads: your own, or ${page ? 'the one **Copy sample line** gives you' : 'one from samples.log'}.`,
          family ? 'If a child\'s test says its parent is "not found", the parent is still off.' : '',
          `If the path ends with another name in some runs, that parser reads these lines too and will take some of your logs. You can still turn yours on.${page ? ' **About this entry** lists any built-in parsers known to do this.' : ''}`,
          'If the path never ends with the parser\'s name, check the script and the line.',
        ].filter(Boolean) },
      { text: 'Select **Close** on the test result, then **Exit**. In the parser\'s **Actions** column, select the play icon (**Enable**), then **Enable** to confirm.',
        more: builtin ? ['The **Parent** column shows XDR Main Parser (root) for a child of a built-in parser. That\'s expected.'] : [] },
      { text: `When new logs arrive, run the search ${!page ? 'above' : (parsers || []).length === 1 ? 'under the parser' : 'under its parsers'} in **Security Operations > Data Lake Search**. ${several ? 'It counts the records of each parser: a row that ends with a parser\'s name means that parser is working.' : 'Records in the results mean it\'s working.'}`,
        more: several ? [`${family ? 'A parent usually has no row, since its children make the records. ' : ''}A ${family ? 'child' : 'parser'} has no row until a log it reads arrives.`] : [] },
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

// The search that shows a set works: its schemas and the sensor types its samples give, or '' when no
// sample line gives one. byParser counts the records of each parser, for an entry with several. The
// generic records a parent keeps are left out, since most logs never leave any.
export function checkQuery(set, expected, byParser = false) {
  const names = new Set(set.parsers.map((p) => p.name));
  const all = [...new Set(set.parsers.flatMap(schemasOf))];
  const schemas = all.some((s) => s !== GENERIC) ? all.filter((s) => s !== GENERIC) : all;
  const types = [...new Set((Array.isArray(expected) ? expected : [])
    .filter((r) => r && r.normalized && names.has(String(r.extractor_path || '').split(' > ').pop()))
    .map((r) => r.normalized.sensor_type).filter((t) => typeof t === 'string' && t))];
  if (!schemas.length || !types.length) return '';
  const quoted = types.map(qlString);
  return `FROM ${schemas.map(qlName).join(', ')} WHERE sensor_type ${quoted.length === 1 ? `= ${quoted[0]}` : `IN (${quoted.join(', ')})`}${byParser ? ' | aggregate count by normalizer_revision' : ''}`;
}

// One parser's form values on a line, for a heading above its script.
export function formLine(p, parsers, format) {
  return formValues(p, parsers, format).rows.map((r) => `${r.label}: ${r.value}`).join(' | ');
}

// **bold** and `code` as [{b}, {code}, {text}], in order.
export function richParts(text) {
  return String(text).split(/(\*\*[^*]+\*\*|`[^`]+`)/).filter(Boolean)
    .map((s) => (/^\*\*.+\*\*$/.test(s) ? { b: s.slice(2, -2) } : /^`.+`$/.test(s) ? { code: s.slice(1, -1) } : { text: s }));
}

export const plainText = (text) => richParts(text).map((p) => p.b ?? p.code ?? p.text).join('');

// The parsers, their values and the steps as lines of plain text, for the test pack's README.
export function addText(parsers, format, expected) {
  const sets = parserSets(parsers);
  const out = [];
  const intro = addIntro(parsers);
  if (intro) out.push(intro, '');
  let n = 0;
  for (const set of sets) {
    const title = sets.length > 1 ? setTitle(set) : '';
    if (title) out.push(`${title}:`);
    for (const p of set.parsers) {
      const f = formValues(p, parsers, format);
      const titled = title && p === set.parsers[0] && set.kind !== 'builtin';
      out.push(`  ${++n}. ${p.name}`, ...(p.reads && !titled ? [`       Reads ${p.reads}`] : []), ...f.rows.map((r) => `       ${r.label}: ${r.value}`), ...(f.note ? [`       ${f.note}`] : []));
    }
    const q = checkQuery(set, expected, parsers.length > 1);
    if (q) out.push(`  Search: ${q}`);
    out.push('');
  }
  const { before, steps } = addSteps(parsers, { where: 'pack' });
  out.push('Steps:');
  if (before) out.push(before);
  steps.forEach((s, i) => out.push(`  ${i + 1}. ${plainText(s.text)}`, ...s.more.map((m) => `     - ${plainText(m)}`)));
  return out;
}

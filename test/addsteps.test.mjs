// The "Add these parsers to Sophos Fusion" panel: which parsers go together, the form values, the
// order and the search, for each shape an entry can have and for every library entry.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { parserSets, isGlobalChild, setTitle, setSize, sourceFormat, formValues, formLine, addIntro, addSteps, nextStep, sampleIndexFor, sampleLineFor, checkQuery, setSearches, queryNote, richParts, plainText, addText } from '../studio/core/addsteps.js';
import { parseQuery } from '../studio/core/ql.js';
import { validateMeta, READS_MAX, READ_FIRST_MAX } from '../studio/core/library.js';
import { runParsers } from '../studio/core/engine.js';
import { loadLibrary } from '../tools/lib/fs-library.mjs';
import { trackedEntries, isTracked } from './tracked.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const P = (name, role, schema, parent) => ({ name, file: `${name}.parser.txt`, role, schema, ...(parent ? { parent } : {}) });
const values = (p, all, format) => Object.fromEntries(formValues(p, all, format).rows.map((r) => [r.label, r.value]));

const family = [P('ACME_CHILD_HTTP', 'child', 'scwx.http', 'ACME_PARENT'), P('ACME_PARENT', 'parent', 'scwx.generic'), P('ACME_CHILD_AUTH', 'child', 'scwx.auth', 'ACME_PARENT')];
const alone = [P('ACME_STANDALONE_AUTH', 'standalone', 'scwx.auth')];
const builtin = [P('ACME_CHILD_A', 'child', 'scwx.auth', 'Vendor_Master'), P('ACME_CHILD_B', 'child', 'scwx.http', 'Vendor_Event')];

test('sets: a parent comes before its children, whatever order meta.json lists them in', () => {
  assert.deepEqual(parserSets(family).map((s) => [s.kind, s.parsers.map((p) => p.name)]), [['family', ['ACME_PARENT', 'ACME_CHILD_HTTP', 'ACME_CHILD_AUTH']]]);
  assert.deepEqual(parserSets(alone).map((s) => [s.kind, s.parsers.length]), [['standalone', 1]]);
  assert.deepEqual(parserSets(builtin).map((s) => [s.kind, s.parsers.length]), [['builtin', 2]]);
  assert.deepEqual(parserSets([]), []);
  assert.deepEqual(parserSets(undefined), []);
});

test('sets: every parser of an entry is in one set only, even if two name each other as parent', () => {
  const loop = [P('A_CHILD_X', 'child', 'scwx.auth', 'A_CHILD_Y'), P('A_CHILD_Y', 'child', 'scwx.auth', 'A_CHILD_X'), ...alone];
  assert.deepEqual(parserSets(loop).flatMap((s) => s.parsers.map((p) => p.name)).sort(), ['ACME_STANDALONE_AUTH', 'A_CHILD_X', 'A_CHILD_Y']);
});

test('the form values use the console\'s own labels for each kind of parser', () => {
  assert.deepEqual(values(family[1], family, 'syslog'), { Type: 'Parent parser (default)', 'Source data format': 'Unstructured', 'Destination Schema': 'scwx.generic (already set)' });
  assert.deepEqual(values(family[0], family, 'json'), { Type: 'Child parser', 'Parent parser': 'ACME_PARENT', 'Source data format': 'JSON', 'Destination Schema': 'scwx.http' });
  assert.deepEqual(values(alone[0], alone, 'cef'), { Type: 'Standalone parser', 'Source data format': 'CEF', 'Destination Schema': 'scwx.auth' });
  // A built-in parser isn't in the Parent parser list: the option and the script set it.
  assert.deepEqual(values(builtin[0], builtin, 'leef'), { 'Set Global Parent in Parser Script': 'Ticked', Type: 'Parent parser (default)', 'Source data format': 'LEEF', 'Destination Schema': 'scwx.generic (already set)' });
  assert.match(formValues(builtin[0], builtin, 'leef').note, /real parent, Vendor_Master, and the schema, scwx\.auth/);
  for (const f of ['kv', 'syslog', 'csv', 'xml', 'other', undefined]) assert.equal(sourceFormat(f), 'Unstructured');
  // A parser that writes to two schemas: the form takes one.
  const two = P('ACME_STANDALONE', 'standalone', 'scwx.auth, scwx.http');
  assert.equal(values(two, [two], 'json')['Destination Schema'], 'scwx.auth');
  assert.match(formValues(two, [two], 'json').note, /scwx\.auth and scwx\.http/);
  assert.equal(formLine(family[0], family, 'json'), 'Type: Child parser | Parent parser: ACME_PARENT | Source data format: JSON | Destination Schema: scwx.http');
});

test('the intro and the steps fit the entry\'s shape', () => {
  const all = (parsers, opts) => { const s = addSteps(parsers, opts); return [s.before, ...s.steps.flatMap((x) => [x.text, ...x.more])].join('\n'); };
  // One standalone parser: no parent, no built-in parser, nothing to repeat.
  assert.equal(addIntro(alone), '');
  assert.equal(addSteps(alone).before, '');
  assert.doesNotMatch(all(alone), /parent is off|Parent parser|!PARENT|XDR Main Parser|has no row/);
  assert.match(all(alone), /Leave the \*\*Override Global Parser\*\* and \*\*Set Global Parent in Parser Script\*\* checkboxes clear/);
  // A parent with children: the parent goes through every step first.
  assert.match(addIntro(family), /^Add all 3 parsers/);
  assert.match(addSteps(family).before, /^Do steps 1 to 5 for the parent first, then for each child/);
  assert.match(all(family), /A parser has no row until a log it reads arrives, and a parent has one only for lines no child takes/);
  assert.match(all(builtin), /A parser has no row until a log it reads arrives\./);
  assert.match(all(family), /the one you pick in the \*\*Parent parser\*\* list, so if you rename the parent/);
  // Children of built-in parsers.
  assert.match(addIntro(builtin), /no parent to add/);
  assert.match(addIntro([builtin[0]]), /child of Vendor_Master/);
  assert.match(addIntro([builtin[0], { ...builtin[1], parent: 'Vendor_Master' }]), /^These 2 parsers are children of Vendor_Master, a parser built into Sophos Fusion, so there is no parent to add/);
  assert.match(addIntro(builtin), /^These 2 parsers are children of parsers built into Sophos Fusion/);
  assert.match(all(builtin), /Tick \*\*Set Global Parent in Parser Script\*\*/);
  assert.match(all(builtin), /Keep the `!PARENT` line/);
  assert.match(all(builtin), /XDR Main Parser \(root\) for a child of a built-in parser/);
  assert.match(addSteps(builtin).before, /in any order/);
  // Several sets.
  assert.match(addIntro([...family, ...alone]), /2 separate sets/);
  assert.match(addSteps([...family, ...alone]).before, /^In a set with a parent, do steps 1 to 5/);
  assert.match(all([...alone, ...builtin]), /only for a parser that has it on its card/);
  assert.match(all([...alone, ...builtin]), /If the script has a `!PARENT` line, keep it/);
  // A log a bridge sends looks the way the bridge writes it, not the way the vendor does.
  assert.match(all(alone, { bridge: true }), /the line its `--dry-run` prints/);
  assert.doesNotMatch(all(alone), /--dry-run/);
  // Every shape turns the parser on after its test, and checks for records last.
  for (const parsers of [alone, family, builtin, [...family, ...alone], [...alone, ...builtin]]) {
    const texts = addSteps(parsers).steps.map((s) => s.text);
    assert.equal(texts.length, 6);
    assert.ok(texts.findIndex((t) => /Run Test/.test(t)) < texts.findIndex((t) => /\*\*Enable\*\*/.test(t)));
    assert.match(texts[5], /Data Lake Search/);
  }
  assert.match(nextStep(family), /turn it on, then do the same for each child/);
  assert.doesNotMatch(nextStep(alone), /child/);
  assert.match(nextStep([...alone, P('B_STANDALONE', 'standalone', 'scwx.auth')]), /each parser/);
});

test('the sample line is one the parser reads, and the search finds what the set writes', () => {
  const r = (path, sensor) => ({ extractor_path: path, normalized: sensor ? { sensor_type: sensor } : null });
  const expected = [r(null), r('ACME_PARENT > ACME_CHILD_AUTH', 'Acme GW'), r('ACME_PARENT > ACME_CHILD_HTTP', "Acme's"), r('OTHER_CHILD_AUTH', 'Other')];
  assert.equal(sampleIndexFor('ACME_CHILD_HTTP', expected), 2);
  assert.equal(sampleIndexFor('ACME_PARENT', expected), 1, 'a parent with no line of its own takes one it passed on');
  assert.equal(sampleIndexFor('ACME_PARENT', [...expected, r('ACME_PARENT', 'Acme GW')]), 4);
  assert.equal(sampleIndexFor('NONE', expected), -1);
  assert.equal(sampleIndexFor('NONE', null), -1);
  const q = checkQuery(parserSets(family)[0], expected);
  assert.equal(q, "FROM generic, http, auth WHERE sensor_type IN ('Acme GW', e'Acme\\'s')");
  assert.deepEqual(parseQuery(q).schemas, ['generic', 'http', 'auth']);
  assert.equal(checkQuery(parserSets(family)[0], []), '');
  // An entry with several parsers counts the records of each one.
  assert.equal(checkQuery(parserSets(alone)[0], [r('ACME_STANDALONE_AUTH', 'Acme GW')], true), "FROM auth WHERE sensor_type = 'Acme GW' | aggregate count by normalizer_revision");
});

test('add_all: sets that read the same logs are all added, the built-in\'s children first, with one search', () => {
  const meta = [...family, { ...builtin[0], parent: 'Vendor_Master' }];
  const on = { addAll: true };
  assert.deepEqual(parserSets(meta, on).map((s) => s.kind), ['builtin', 'family']);
  assert.deepEqual(parserSets(meta).map((s) => s.kind), ['family', 'builtin']);
  assert.match(addIntro(meta, on), /^Add all 4 parsers, not just one set\. The 2 sets read the same logs between them\. Vendor_Master, built into Sophos Fusion, can take some/);
  assert.doesNotMatch(addIntro(meta, on), /only need the sets/);
  assert.match(addIntro([...family, ...alone], on), /^Add all 4 parsers, not just one set\. The 2 sets read the same logs between them\. A log gives/);
  // One set has nothing to share: the page reads as it does without the flag.
  assert.equal(addIntro(family, on), addIntro(family));
  assert.deepEqual(addSteps(family, on), addSteps(family));
  const { steps } = addSteps(meta, on);
  assert.match(steps[3].text, /The name of another parser in this entry is fine too/);
  assert.doesNotMatch(steps[3].more.join(), /will take some of your logs/);
  assert.match(steps[3].more.join(), /If it ends with any other name, check/);
  assert.match(steps[5].text, /under the last parser/);
  // The samples' records name the family's parsers, so the search covers every set and comes last.
  const expected = [{ extractor_path: 'ACME_PARENT > ACME_CHILD_AUTH', normalized: { sensor_type: 'Acme GW' } }];
  assert.deepEqual(setSearches(meta, expected, on).map((s) => s.query), ['', "FROM auth, generic, http WHERE sensor_type = 'Acme GW' | aggregate count by normalizer_revision"]);
  assert.deepEqual(setSearches(meta, expected).map((s) => Boolean(s.query)), [true, false]);
  assert.match(addText(meta, 'json', expected, on).join('\n'), /1\. ACME_CHILD_A\n[^]*2\. ACME_PARENT\n[^]*Search: FROM auth, generic, http/);
  // A parser that no sample's record names is tested with the line its own script carries.
  assert.equal(sampleLineFor('ACME_CHILD_AUTH', '!SAMPLE=own', ['first'], expected), 'first');
  assert.equal(sampleLineFor('ACME_CHILD_A', '!SAMPLE=own\n!PARENT=Vendor_Master', ['first'], expected), 'own');
  assert.equal(sampleLineFor('ACME_CHILD_A', '', ['first'], expected), '');
});

test('bold and code marks split for the page and drop out of plain text', () => {
  assert.deepEqual(richParts('Pick **Create** on `!PARENT`.'), [{ text: 'Pick ' }, { b: 'Create' }, { text: ' on ' }, { code: '!PARENT' }, { text: '.' }]);
  assert.equal(plainText('Pick **Create** on `!PARENT`.'), 'Pick Create on !PARENT.');
});

test('the test pack\'s text lists every parser once, parents first, with its values and the steps', () => {
  const text = addText([...family, ...alone], 'json', []).join('\n');
  const at = (s) => text.indexOf(s);
  assert.ok(at('1. ACME_PARENT') > 0 && at('1. ACME_PARENT') < at('2. ACME_CHILD_HTTP') && at('3. ACME_CHILD_AUTH') < at('4. ACME_STANDALONE_AUTH'));
  assert.match(text, /Parent parser: ACME_PARENT/);
  assert.match(text, /one from samples\.log/);
  // What a parser reads is under its name, unless its set's heading says it.
  const labelled = addText([...family.map((p) => ({ ...p, reads: `${p.name} logs` })), { ...alone[0], reads: 'sign-in logs' }], 'json', []);
  assert.ok(labelled.includes('ACME_CHILD_HTTP logs:') === false && labelled.includes('Sign-in logs:') && labelled.includes('ACME_PARENT logs:'));
  assert.deepEqual(labelled.filter((l) => /^ +Reads /.test(l)).map((l) => l.trim()), ['Reads ACME_CHILD_HTTP logs', 'Reads ACME_CHILD_AUTH logs']);
  assert.equal(labelled.filter((l) => /Takes every line and passes it to the child that reads it/.test(l)).length, 1);
  // thirdparty is the one schema a search calls something else.
  assert.equal(queryNote(parserSets([P('ACME_STANDALONE', 'standalone', 'scwx.thirdpartyalert')])[0]), 'In a search, scwx.thirdpartyalert is thirdparty.');
  assert.equal(queryNote(parserSets(family)[0]), '');
  assert.doesNotMatch(text, /\*\*|card|Copy (name|script|sample line)|About this entry/);
});

test('"reads" is optional, one short line, and names its set on the page', () => {
  const meta = { vendor: 'Acme', product: 'Gateway', versions: [], format: 'json', ship_method: 'syslog', author: 'octocat', license: 'MIT', sample_source: 'synthetic', reference_time: '2026-10-13T00:00:00Z', tested: { emulator: '0.1.0', tenant: null }, summary: 'This parser reads Acme Gateway JSON logs sent over syslog to the data collector. Every line goes to Auth.', parsers: alone };
  const errors = (reads) => validateMeta({ ...meta, parsers: [{ ...alone[0], ...(reads === undefined ? {} : { reads }) }] }).filter((p) => p.level === 'error').map((p) => p.message).join('\n');
  assert.equal(errors(undefined), '');
  assert.equal(errors('sign-in logs'), '');
  for (const bad of ['', ' ', ' padded', 7, null, ['x'], 'two\nlines', 'ends with a period.', 'x'.repeat(READS_MAX + 1)]) assert.match(errors(bad), /reads must say which logs/, JSON.stringify(bad));
  assert.equal(setTitle(parserSets([{ ...alone[0], reads: 'sign-in logs' }])[0]), 'Sign-in logs');
  assert.equal(setTitle(parserSets(alone)[0]), '');
  assert.equal(setTitle(parserSets(family)[0]), 'Parent and children');
  assert.equal(setTitle(parserSets(builtin)[0]), 'Children of built-in parsers');
  assert.equal(setTitle(parserSets([builtin[0]])[0]), 'Children of the built-in Vendor_Master');
  assert.equal(setTitle(parserSets([{ ...builtin[0], reads: 'access logs' }])[0]), 'Access logs');
  assert.deepEqual([family, alone, builtin].map((x) => setSize(parserSets(x)[0])), ['One parent and 2 children', '', '2 parsers']);
});

test('"add_all" is true or left out', () => {
  const meta = { vendor: 'Acme', product: 'Gateway', versions: [], format: 'json', ship_method: 'syslog', author: 'octocat', license: 'MIT', sample_source: 'synthetic', reference_time: '2026-10-13T00:00:00Z', tested: { emulator: '0.1.0', tenant: null }, summary: 'This parser reads Acme Gateway JSON logs sent over syslog to the data collector. Every line goes to Auth.', parsers: alone };
  const errors = (add_all) => validateMeta({ ...meta, add_all }).filter((p) => p.level === 'error').map((p) => p.message).join('\n');
  assert.equal(errors(undefined), '');
  assert.equal(errors(true), '');
  for (const bad of [false, null, 'yes', 1]) assert.match(errors(bad), /add_all must be true/, JSON.stringify(bad));
});

test('"read_first" is optional, one paragraph with an optional docs.sophos.com guide, and comes before the parsers', () => {
  const meta = { vendor: 'Acme', product: 'Gateway', versions: [], format: 'json', ship_method: 'syslog', author: 'octocat', license: 'MIT', sample_source: 'synthetic', reference_time: '2026-10-13T00:00:00Z', tested: { emulator: '0.1.0', tenant: null }, summary: 'This parser reads Acme Gateway JSON logs sent over syslog to the data collector. Every line goes to Auth.', parsers: alone };
  const errors = (read_first) => validateMeta({ ...meta, read_first }).filter((p) => p.level === 'error').map((p) => p.message).join('\n');
  const text = 'Skip these parsers if you can change the gateway.';
  const guide = 'https://docs.sophos.com/fusion/acme/index.html';
  for (const ok of [undefined, { text }, { text, guide }]) assert.equal(errors(ok), '', JSON.stringify(ok));
  for (const bad of [null, text, [text], {}, { guide }, { text: '' }, { text: ` ${text}` }, { text: 'two\nlines' }, { text: 7 }, { text: 'x'.repeat(READ_FIRST_MAX + 1) }]) assert.match(errors(bad), /read_first\.text must say/, JSON.stringify(bad));
  for (const bad of [null, '', 'http://docs.sophos.com/x', 'https://docs.sophos.com.example.com/x', 'https://example.com/docs.sophos.com/', `${guide} x`]) assert.match(errors({ text, guide: bad }), /read_first\.guide must be/, JSON.stringify(bad));
  assert.deepEqual(addText(alone, 'json', [], { readFirst: { text, guide } }).slice(0, 3), [text, `Sophos's setup guide: ${guide}`, '']);
  assert.deepEqual(addText(alone, 'json', [], { readFirst: { text } }).slice(2), addText(alone, 'json', []));
});

test('AWS Network Firewall: people add both sets, and either set gives a log the same record', async () => {
  const e = (await loadLibrary(ROOT)).find((x) => x.id === 'amazon-web-services/aws-network-firewall');
  assert.equal(e.meta.add_all, true);
  const sets = parserSets(e.meta.parsers, { addAll: true });
  assert.deepEqual(sets.map((s) => [s.kind, s.parsers.length]), [['builtin', 2], ['family', 3]]);
  assert.match(addIntro(e.meta.parsers, { addAll: true }), /^Add all 5 parsers, not just one set\. .*suricata_generic, built into Sophos Fusion/);
  // The emulator gives every line to the parent, so run each child of suricata_generic by itself.
  for (const p of sets[0].parsers) {
    const twin = p.name.replace('_SURICATA_CHILD_', '_CHILD_');
    const own = e.expected.map((r, i) => ({ ...r, sample: e.samples[i] })).filter((r) => String(r.extractor_path).endsWith(twin));
    assert.ok(own.length >= 4, p.name);
    const parser = [{ name: p.name, text: e.texts[p.name], role: p.role, parent: p.parent }];
    const run = (lines) => runParsers(parser, lines, { now: e.meta.reference_time });
    assert.deepEqual(run(own.map((r) => r.sample)).map((r) => [r.schema, r.normalized]), own.map((r) => [r.schema, r.normalized]), p.name);
    const others = e.samples.filter((s) => !own.some((r) => r.sample === s));
    assert.ok(run(others).every((r) => r.extractor_path === null), p.name);
    // suricata_generic only takes a record whose event starts with these two, so the line to test with must.
    assert.match(sampleLineFor(p.name, e.texts[p.name], e.samples, e.expected), /"event":\{"timestamp":"[^"]+","flow_id":\d+,/, p.name);
  }
});

test('F5 BIG-IP: three named sets, each with its own parsers', async () => {
  const meta = JSON.parse(await readFile(path.join(ROOT, 'parsers/f5/big-ip-asm-and-apm/meta.json'), 'utf8'));
  const sets = parserSets(meta.parsers);
  assert.deepEqual(sets.map((s) => [s.kind, s.parsers.length]), [['family', 3], ['builtin', 1], ['family', 3]]);
  assert.deepEqual(sets.map((s) => setTitle(s).split(' ')[0]), ['ASM', 'APM', 'AFM']);
});

test('every library entry: each parser is on the page once, after its parent, with values that match its script', async () => {
  const tracked = trackedEntries(ROOT);
  const entries = (await loadLibrary(ROOT)).filter((e) => isTracked(tracked, e.id));
  assert.ok(entries.length >= 5);
  for (const e of entries) {
    const all = e.meta.parsers;
    const addAll = e.meta.add_all === true;
    const sets = parserSets(all, { addAll });
    const order = sets.flatMap((s) => s.parsers);
    assert.deepEqual(order.map((p) => p.name).sort(), all.map((p) => p.name).sort(), e.id);
    for (const p of all) {
      const at = `${e.id} ${p.name}`;
      const text = e.texts[p.name];
      assert.ok(sampleLineFor(p.name, text, e.samples, e.expected), `${at}: no line to test it with`);
      const v = values(p, all, e.meta.format);
      const directive = (k) => (new RegExp(`^!${k}=(.*)$`, 'm').exec(text) || [])[1];
      if (isGlobalChild(p, all)) {
        assert.equal(directive('PARENT').trim(), p.parent, at);
        assert.equal(v['Set Global Parent in Parser Script'], 'Ticked', at);
      } else {
        assert.equal(directive('PARENT'), undefined, at);
        assert.equal(v['Parent parser'], p.role === 'child' ? p.parent : undefined, at);
        if (p.parent) assert.ok(order.findIndex((x) => x.name === p.parent) < order.findIndex((x) => x.name === p.name), at);
        const schema = directive('SCHEMA').split(',')[0].trim();
        assert.equal(v['Destination Schema'].replace(' (already set)', ''), p.role === 'parent' ? 'scwx.generic' : schema, at);
      }
    }
    if (addAll) assert.ok(sets.length > 1, `${e.id}: add_all, but one set of parsers`);
    const searches = setSearches(all, e.expected, { addAll });
    for (const [i, s] of sets.entries()) {
      if (addAll && i < sets.length - 1) continue;
      assert.ok(searches[i].query, `${e.id}: no search for ${setTitle(s)}`);
      parseQuery(searches[i].query);
    }
  }
});

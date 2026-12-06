#!/usr/bin/env node
// Checks a library entry against real records in a Sophos NG-SIEM tenant. A maintenance tool: it
// needs an API credential and a tenant that ingests the entry's source with its parsers.
//
//   node tools/ql-check.mjs parsers/<vendor>/<product> [--env-file <path>] [--tenant <id>]
//     [--earliest -7d] [--latest <time>] [--max 1000] [--where '<QL condition>'] [--reuse]
//     [--show-values] [--no-emulator]
//   node tools/ql-check.mjs --discover [--env-file <path>] [--tenant <id>] [--earliest -7d]
//     [--latest <time>] [--sample 100] [--no-emulator] [--reuse]
//   node tools/ql-check.mjs rules/<vendor>/<name> [--env-file <path>] [--tenant <id>]
//     [--earliest -7d] [--latest <time>] [--max 1000] [--where '<QL condition>'] [--reuse]
//
// It runs a QL search through the Sophos Fusion Search GraphQL API for the records the entry's
// parsers made (by parser path, normalizer_revision), one for each schema they write to, compares
// their fields with expected.json, and runs the entry's parsers through the emulator on each
// record's raw line (original_data) to compare the values. A schema expected.json has records in is
// searched again when it returns none, and one that still returns none is reported as no records,
// not as fields the records lack. It only searches: it sends createSearch or getOrCreateSearch,
// search and searchResults, nothing else.
//
// A detection rule entry is search-tested: each rule's query runs in Data Lake Search, and so does a
// search for every record of the entry's sensor types. The rules then run offline on those records,
// the way the library's checks run them on the emulator's, and the two have to return the same
// records. A search that returns nothing when records were expected is sent again before it counts.
// Records whose raw line is a line of the parser entry's samples.log are held to tests.json too.
// When they all agree, the entry can record tested.search. --where narrows every search, such as to
// one test batch.
//
// --discover lists the library entries a tenant ingests, so the next tenant that sends a library
// source can be checked without guessing. One search counts the tenant's records by parser path
// across every library schema: a path that names a library parser is an entry the tenant runs. Then
// it reads up to --sample records of each other parser path and runs every entry's parsers on their
// raw lines in the emulator: an entry that claims lines is a source the tenant receives under another
// parser. For each find it prints the ql-check run that checks it. It prints names and counts only.
//
// Credentials: SOPHOS_CLIENT_ID and SOPHOS_CLIENT_SECRET (and SOPHOS_TENANT_ID for a partner or
// organization credential) from the environment, or from the env file --env-file names. Keep that
// file outside the repo. The report prints field names and counts; --show-values adds the first
// differing value of each field, which is tenant data, so don't paste that output anywhere public.

import path from 'node:path';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { loadEntryFromDir, loadLibrary } from './lib/fs-library.mjs';
import { loadCredentials, SearchClient, searchRows, searchRowsRetryEmpty, MAX_PAGE, ROW_CAP } from './lib/fusion-search.mjs';
import { buildQueries, parserNames, groupRows, expectedRecords, compareFields, compareValues, formatFieldReport, formatValueReport, qlSchema } from './lib/ql-compare.mjs';
import { discover, formatDiscovery, DEFAULT_SAMPLE } from './lib/ql-discover.mjs';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { ruleQueries, compareRuleSearches, formatRuleReport, offlineMatches } from './lib/ql-rules.mjs';
import { parsedRules } from './lib/rules.mjs';
import { loadRuleEntry } from './lib/fs-rules.mjs';

const USAGE = 'usage: ql-check.mjs parsers/<vendor>/<product> [--env-file <path>] [--tenant <id>] [--earliest -7d] [--latest <time>] [--max 1000] [--where \'<QL condition>\'] [--reuse] [--show-values] [--no-emulator]\n       ql-check.mjs rules/<vendor>/<name> [--env-file <path>] [--tenant <id>] [--earliest -7d] [--latest <time>] [--max 1000] [--where \'<QL condition>\'] [--reuse]\n       ql-check.mjs --discover [--env-file <path>] [--tenant <id>] [--earliest -7d] [--latest <time>] [--sample 100] [--no-emulator] [--reuse]';

export function parseArgs(argv) {
  const o = { dir: null, envFile: null, tenant: null, earliest: '-7d', latest: null, max: MAX_PAGE, where: null, reuse: false, showValues: false, emulator: true, discover: false, sample: DEFAULT_SAMPLE };
  const given = new Set();
  const need = (i) => { if (i >= argv.length) throw new Error(`${argv[i - 1]} needs a value`); return argv[i]; };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) given.add(a);
    if (a === '--env-file') o.envFile = need(++i);
    else if (a === '--tenant') o.tenant = need(++i);
    else if (a === '--earliest') o.earliest = need(++i);
    else if (a === '--latest') o.latest = need(++i);
    else if (a === '--max') o.max = Number(need(++i));
    else if (a === '--where') o.where = need(++i);
    else if (a === '--reuse') o.reuse = true;
    else if (a === '--show-values') o.showValues = true;
    else if (a === '--no-emulator') o.emulator = false;
    else if (a === '--discover') o.discover = true;
    else if (a === '--sample') o.sample = Number(need(++i));
    else if (a.startsWith('--')) throw new Error(`unknown option ${a}`);
    else if (!o.dir) o.dir = a;
    else throw new Error(`one entry at a time: ${a}`);
  }
  if (o.discover) {
    if (o.dir) throw new Error('--discover looks at every library entry, so name no entry folder');
    for (const flag of ['--where', '--max', '--show-values']) if (given.has(flag)) throw new Error(`${flag} doesn't apply to --discover`);
    if (!Number.isInteger(o.sample) || o.sample < 0 || o.sample > MAX_PAGE) throw new Error(`--sample must be a whole number from 0 to ${MAX_PAGE}`);
    return o;
  }
  if (given.has('--sample')) throw new Error('--sample only applies to --discover');
  if (!o.dir) throw new Error('name an entry folder');
  if (!Number.isInteger(o.max) || o.max < 1 || o.max > ROW_CAP) throw new Error(`--max must be a whole number from 1 to ${ROW_CAP}`);
  return o;
}

// Searches each schema of the entry on its own (see buildQueries). A schema that expected.json has
// records in is searched again when it returns none. Returns [{schema, text, expected, rows, total,
// partial, partitionErrors, capped, attempts}].
export async function searchEntry(client, entry, opts = {}, { log = () => {}, retryMs, sleepImpl, pollMs, maxWaitMs } = {}) {
  const out = [];
  for (const q of buildQueries(entry, opts)) {
    const expected = expectedRecords(entry.expected, q.schema).length;
    const common = { reuse: opts.reuse, max: opts.max, log, pollMs, maxWaitMs };
    const res = expected ? await searchRowsRetryEmpty(client, q.text, { ...common, retryMs, sleepImpl }) : { ...(await searchRows(client, q.text, common)), attempts: 1 };
    out.push({ ...q, expected, ...res });
  }
  return out;
}

// Runs the rule entry's searches: every record of its sensor types, then each rule's query. A rule
// search that returns nothing while the offline check finds records for it is sent again, as is an
// empty search for every record. Returns {all, byRule, notes}.
export async function searchRuleEntry(client, q, rules, opts = {}, { log = () => {}, retryMs, sleepImpl, pollMs, maxWaitMs } = {}) {
  const common = { reuse: opts.reuse, max: opts.max, log, pollMs, maxWaitMs };
  const notes = [];
  const all = await searchRowsRetryEmpty(client, q.universe, { ...common, retryMs, sleepImpl });
  if (all.partial || all.capped) notes.push('The search for every record came back partial or capped, so the comparison is not complete.');
  const byRule = new Map();
  for (const r of q.rules) {
    const rule = rules.find((x) => x.name === r.name);
    const predicted = rule ? offlineMatches(rule, all.rows) : 0;
    const res = predicted ? await searchRowsRetryEmpty(client, r.text, { ...common, retryMs, sleepImpl }) : { ...(await searchRows(client, r.text, common)), attempts: 1 };
    if (res.partial || res.capped) notes.push(`${r.name}: the search came back ${res.partial ? 'partial' : 'capped'}, so this rule's comparison is not complete.`);
    if (!res.rows.length && predicted) notes.push(`${r.name}: no records returned after ${res.attempts} searches, though the offline check finds ${predicted}.`);
    byRule.set(r.name, res.rows);
  }
  return { all, byRule, notes };
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (e) {
    console.error(`${e.message}\n${USAGE}`);
    process.exit(2);
  }
  if (opts.discover) return discoverMain(opts);
  if (existsSync(path.join(opts.dir, 'rules.yaml'))) return rulesMain(opts);
  if (existsSync(path.join(opts.dir, 'case-rule.yaml'))) {
    console.error(`${opts.dir} is a case rule, which has no query to search. Install it with tools/case-rule-install.mjs and read its Rule Logs.`);
    process.exit(2);
  }
  const entry = await loadEntryFromDir(opts.dir);
  if (!entry.meta.parsers || !entry.meta.parsers.length) {
    console.error(`${opts.dir} has no parsers in meta.json`);
    process.exit(2);
  }
  const log = (m) => console.error(`  ${m}`);
  const creds = await loadCredentials({ envFile: opts.envFile });
  if (opts.tenant) creds.tenantId = opts.tenant;
  const client = new SearchClient(creds, { log });
  const searches = await searchEntry(client, entry, opts, { log });
  const rows = [];
  for (const res of searches) {
    console.log(`${entry.id}: ${res.text}`);
    if (res.partial) console.log(`PARTIAL: some search partitions failed, so this is not every record${res.partitionErrors.length ? `: ${res.partitionErrors.join('; ')}` : ''}`);
    if (res.capped) console.log(`The search hit its ${ROW_CAP}-row cap, so it read the newest ones only.`);
    console.log(`${res.rows.length} record${res.rows.length === 1 ? '' : 's'} read${res.total !== null && res.total > res.rows.length ? ` of ${res.total}` : ''}${res.attempts > 1 ? ` (searched ${res.attempts} times)` : ''}`);
    rows.push(...res.rows);
  }

  const names = parserNames(entry);
  const { groups, other } = groupRows(rows, names, { anyParser: Boolean(opts.where) });
  if (other) console.log(`${other} record${other === 1 ? '' : 's'} from a parser whose name only contains an entry parser's name, left out`);
  if (!groups.length) {
    console.log('No records from these parsers in that time range. Check the tenant ingests the source with these parser names, or widen --earliest (a search covers at most 31 days).');
    return;
  }
  const empty = searches.filter((s) => s.expected && !s.rows.length);
  for (const s of empty) console.log(`No records returned from ${qlSchema(s.schema)}, so its ${s.expected} expected.json record${s.expected === 1 ? ' was' : 's were'} not compared. That says nothing about their fields.`);
  let differ = 0, noRecord = 0, compared = 0, noColumn = 0, valueNoColumn = 0;
  for (const g of groups) {
    console.log('');
    const fields = compareFields(expectedRecords(entry.expected, g.schema, g.entryParser ? g.parser : null), g.rows, g.schema);
    console.log(formatFieldReport(fields, g.parser, { entryParser: g.entryParser }));
    noColumn += fields.noColumn.length;
    if (opts.emulator) {
      const values = compareValues(entry, g.rows, g.schema);
      console.log(formatValueReport(values, { showValues: opts.showValues, entryParser: g.entryParser }));
      for (const [, f] of values.fields) { differ += f.differ + f.emulatorOnly + f.realOnly; valueNoColumn += f.noColumn; }
      if (g.entryParser) differ += values.pathDiffer;
      noRecord += values.noRecord;
      compared += values.records - values.noRecord;
    }
  }
  const schemas = new Set(groups.map((g) => qlSchema(g.schema)));
  console.log(`\n${groups.length} parser and schema pair${groups.length === 1 ? '' : 's'} checked across ${[...schemas].join(', ')}.`);
  if (noColumn) console.log(`The search returned no column for ${noColumn} field${noColumn === 1 ? '' : 's'} expected.json sets, so ${noColumn === 1 ? 'it was' : 'they were'} not compared; see above.`);
  if (opts.emulator) {
    if (noRecord) console.log(`The emulator put ${noRecord} raw line${noRecord === 1 ? '' : 's'} in another schema than the real record, so ${noRecord === 1 ? 'it was' : 'they were'} not compared.`);
    if (valueNoColumn) console.log(`The search returned no column for ${valueNoColumn} value${valueNoColumn === 1 ? '' : 's'} the emulator gives, so ${valueNoColumn === 1 ? 'it was' : 'they were'} not compared.`);
    if (differ) console.log(`The emulator and the real records differ in ${differ} field value${differ === 1 ? '' : 's'} or parser path${differ === 1 ? '' : 's'}; see above.`);
    else if (!compared && !noRecord) console.log('No real record had a raw line the emulator could compare.');
    else if (!noRecord && !valueNoColumn) console.log('The emulator matched every real record.');
  }
}

async function rulesMain(opts) {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const entry = await loadRuleEntry(opts.dir, root);
  const meta = entry.meta || {};
  const rules = parsedRules(entry) || [];
  if (meta.kind !== 'detection' || !rules.length) {
    console.error(`${opts.dir} is not a detection rule entry with rules`);
    process.exit(2);
  }
  const parser = typeof meta.parser === 'string' && existsSync(path.join(root, meta.parser)) ? await loadEntryFromDir(path.join(root, meta.parser), root) : null;
  let tests = null;
  try { tests = JSON.parse(await readFile(path.join(opts.dir, 'tests.json'), 'utf8')); } catch { tests = null; }
  const log = (m) => console.error(`  ${m}`);
  const creds = await loadCredentials({ envFile: opts.envFile });
  if (opts.tenant) creds.tenantId = opts.tenant;
  const client = new SearchClient(creds, { log });
  const q = ruleQueries(meta, rules, opts);
  console.log(`${entry.id}: ${q.universe}`);
  for (const r of q.rules) console.log(`${r.name}: ${r.text}`);
  const { all, byRule, notes } = await searchRuleEntry(client, q, rules, opts, { log });
  for (const n of notes) console.log(n);
  const report = compareRuleSearches(rules, all.rows, byRule, { samples: parser ? parser.samples : [], tests });
  console.log('');
  console.log(formatRuleReport(report).text);
}

async function discoverMain(opts) {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const lib = await loadLibrary(root);
  const log = (m) => console.error(`  ${m}`);
  const creds = await loadCredentials({ envFile: opts.envFile });
  if (opts.tenant) creds.tenantId = opts.tenant;
  const client = new SearchClient(creds, { log });
  const report = await discover(client, lib, { earliest: opts.earliest, latest: opts.latest, reuse: opts.reuse, sample: opts.sample, emulator: opts.emulator, log });
  console.log(formatDiscovery(report));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((e) => {
    console.error(`ql-check: ${e.message}`);
    process.exit(1);
  });
}

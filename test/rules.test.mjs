// Rule entries: the query language subset, the checks CI runs on detection rule sets and case rules,
// the report and merge rules, the search test that ql-check runs, and the case rule install tool.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile, writeFile, mkdtemp, mkdir, cp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { parseQuery, matches, ruleQueryProblems, regexLimits, pinnedSensorTypes, schemaFromQlName, valuesAt, QlError } from '../studio/core/ql.js';
import { compileRules, ruleHits, compareTests, testedState, parserLabel, groupByLabel, ruleSearchText } from '../studio/core/rules.js';
import { aliasesOf } from '../studio/core/library.js';
import { validateRuleEntry, crossLibraryProblems, coveragePatterns, sharedTechniques, readCaseRuleYaml, caseRuleTitles } from '../tools/lib/rules.mjs';
import { loadRules, loadRuleEntry, loadCoverage } from '../tools/lib/fs-rules.mjs';
import { loadLibrary } from '../tools/lib/fs-library.mjs';
import { parseYamlDocuments, toJS, YamlError } from '../tools/lib/yaml.mjs';
import { reviewReasons } from '../tools/lib/merge-rules.mjs';
import { ruleQueries, compareRuleSearches, formatRuleReport } from '../tools/lib/ql-rules.mjs';
import { parseArgs as installArgs, templateText, ruleText, install, readEntry } from '../tools/case-rule-install.mjs';
import { createInput, resaveInput, templatePlan, severityOf, CASE_DOCUMENTS } from '../tools/lib/fusion-cases.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DET = 'thinkst/opencanary-honeypot-activity';
const CASE = 'thinkst/opencanary-one-case-per-source-ip';
const library = await loadLibrary(ROOT);
const rules = await loadRules(ROOT);
const { coverage } = await loadCoverage(ROOT);
const PLAYBOOKS = ['playbooks/microsoft/teams-case-chat-sync', 'playbooks/slack/slack-case-chat-sync'];
const opts = (over = {}) => ({ library, rules, coverage, playbooks: PLAYBOOKS, ...over });

// A copy of a rule entry with one file changed: edit(text) returns the new text.
function variant(id, file, edit) {
  const e = rules.find((x) => x.id === id);
  const files = e.files.map((f) => (f.path === file ? { ...f, content: edit(f.content) } : f));
  const meta = file === 'meta.json' ? JSON.parse(files.find((f) => f.path === 'meta.json').content) : e.meta;
  return { ...e, files, meta };
}
const errors = (v) => v.problems.filter((p) => p.level === 'error').map((p) => p.message).join('\n');
const metaEdit = (fn) => (text) => { const m = JSON.parse(text); fn(m); return JSON.stringify(m, null, 2); };

// ---------------------------------------------------------------- the query language

test('QL: parses a rule query with AND, OR, NOT, parentheses, lists and both kinds of string', () => {
  const p = parseQuery("FROM thirdparty WHERE sensor_type = 'OpenCanary' AND (log_type IN ('5002', '5003') OR NOT title CONTAINS e'it\\'s') AND port >= 22");
  assert.deepEqual(p.schemas, ['thirdparty']);
  assert.equal(p.where.type, 'and');
  assert.equal(p.whereText, "sensor_type = 'OpenCanary' AND (log_type IN ('5002', '5003') OR NOT title CONTAINS e'it\\'s') AND port >= 22");
  assert.equal(p.pipeline, null);
  // A plain string keeps its backslashes, as a regex needs.
  assert.equal(parseQuery("from nids where x matches_regex 'a\\d+'").where.value.value, 'a\\d+');
  assert.deepEqual(parseQuery("from nids where a = 1 earliest=-7d | aggregate count").time, [{ key: 'EARLIEST', value: '-7d' }]);
  assert.equal(parseQuery("from nids where a = 1 | aggregate count by b").pipeline, 'aggregate count by b');
});

test('QL: refuses what the query language refuses, such as NOT IN, with the reason', () => {
  assert.throws(() => parseQuery("from thirdparty where log_type not in ('5001')"), /write !IN rather than NOT IN/);
  assert.throws(() => parseQuery("from nids where x = 'open"), QlError);
  assert.throws(() => parseQuery('where x = 1'), /expected FROM/);
});

test('QL: runs a query on a record the way Data Lake Search and rules do', () => {
  const rec = { sensor_type: 'OpenCanary', log_type: '5002', severity: 'MEDIUM', title: 'OpenCanary: Nmap OS scan', source_address: '203.0.113.99', additional_data: { record: [{ key: 'honeycred', value: 'true' }] } };
  const m = (q) => matches(parseQuery(`from thirdparty where ${q}`).where, rec);
  assert.ok(m("sensor_type = 'opencanary'"), '= is case-insensitive');
  assert.ok(m("log_type in ('5002', '5003')") && !m("log_type !in ('5002')"));
  assert.ok(m("title contains 'nmap'") && m("title !contains 'ssh'"));
  assert.ok(m("title matches 'OpenCanary: Nmap*'") && !m("title matches 'Nmap*'"));
  assert.ok(m("title matches_regex 'nmap (os|null)'"));
  // !MATCHES_REGEX is in the query language docs' operator table, and Sophos's own rules use it.
  assert.ok(m("title !matches_regex 'ssh'") && !m("title !matches_regex 'nmap (os|null)'") && m("missing_field !matches_regex 'x'"));
  assert.equal(parseQuery("from nids where x !MATCHES_REGEX 'a\\d'").where.op, '!matches_regex');
  assert.ok(m("severity = 'medium'") && m("severity != 'HIGH'"));
  assert.ok(m("source_address = '203.0.113.0/24'") && !m("source_address = '198.51.100.0/24'"), 'CIDR on an address');
  assert.ok(m("additional_data.record.key = 'honeycred'"), 'a path through a repeated field matches any element');
  // A missing field passes the negated operators and fails the rest, as a lab tenant showed for !=.
  assert.ok(m("missing_field != 'x'") && m("missing_field !in ('x')") && !m("missing_field = 'x'") && !m("missing_field contains 'x'"));
  assert.ok(m('missing_field is null') && m('title is not null') && !m('title is null'));
  assert.ok(m("not (log_type = '5001')") && !m("log_type = '5001' or log_type = '5000'"));
  assert.deepEqual(valuesAt({ a: [{ b: 1 }, { b: [2, 3] }] }, 'a.b'), [1, 2, 3]);
});

test('QL: a rule query reads one schema and fields rules can match, with enums by name', () => {
  const probs = (q, schemaId = null) => ruleQueryProblems(parseQuery(q), { schemaId }).map((p) => `${p.level} ${p.message}`).join('\n');
  assert.equal(probs("from thirdparty where sensor_type = 'OpenCanary' and severity = 'HIGH'", 'scwx.thirdpartyalert'), '');
  assert.match(probs("from thirdparty where severity = 4"), /severity is an enum.*refuses a number/);
  assert.match(probs("from thirdparty where severity = 'NOPE'"), /severity is an enum/);
  assert.match(probs("from nids, netflow where sensor_type = 'x'"), /names 2/);
  assert.match(probs("from nids where sensor_type = 'x' | aggregate count"), /pipeline/);
  assert.match(probs("from nids where sensor_type = 'x' earliest=-1d"), /EARLIEST/);
  assert.match(probs("from auth where src_ipgeo_summary.country = 'x'"), /can't match src_ipgeo_summary on auth/);
  assert.match(probs("from nids where hostname = 'x'"), /can't match hostname/);
  assert.match(probs("from nids where sensor_id = 'abc'"), /never sensor_id/);
  assert.match(probs("from nids where nope = 'x'"), /nope is not a field of scwx.nids/);
  assert.match(probs("from nids where sensor_type = 'x'", 'scwx.auth'), /the entry is for scwx.auth/);
  assert.match(probs("from widgets where a = 1"), /not a schema/);
  assert.equal(schemaFromQlName('thirdpartyalert'), 'scwx.thirdpartyalert');
  // Rules take FROM thirdpartyalert, but Data Lake Search refuses it, so a rule query can't use it.
  assert.match(probs("from thirdpartyalert where sensor_type = 'OpenCanary'", 'scwx.thirdpartyalert'), /write FROM thirdparty: Data Lake Search refuses FROM thirdpartyalert/);
  assert.match(probs("FROM Third_Party_Alert where sensor_type = 'OpenCanary'"), /write FROM thirdparty/);
  assert.equal(probs("FROM ThirdParty where sensor_type = 'OpenCanary'"), '');
  assert.equal(schemaFromQlName('management_event'), 'scwx.managementevent');
  assert.deepEqual(pinnedSensorTypes(parseQuery("from nids where sensor_type in ('a', 'b') and priority = 1")), ['a', 'b']);
  assert.deepEqual(pinnedSensorTypes(parseQuery("from nids where sensor_type = 'a' or priority = 1")), [], 'an OR doesn\'t pin it');
});

test('QL: regex stays inside the rule engine\'s limits', () => {
  assert.deepEqual(regexLimits('^ssh-\\d+\\.[a-z]+$'), []);
  assert.deepEqual(regexLimits('[(?=]+\\(\\?=x'), [], 'escaped and in a class, these are text');
  assert.deepEqual(regexLimits('(a)\\1'), ['a backreference']);
  assert.deepEqual(regexLimits('a(?=b)'), ['a lookahead or lookbehind']);
  assert.deepEqual(regexLimits('(?<!a)b'), ['a lookahead or lookbehind']);
  assert.ok(regexLimits('(?>a|ab)c').includes('an atomic group'));
  assert.ok(regexLimits('a++b').includes('a possessive quantifier'));
  assert.ok(regexLimits('a{2}+').includes('a possessive quantifier'));
  assert.match(regexLimits('(a')[0], /doesn't compile/);
  const p = ruleQueryProblems(parseQuery("from thirdparty where title matches_regex '(a)\\1'"));
  assert.ok(p.some((x) => x.code === 'regex' && /backreference/.test(x.message)));
  const n = ruleQueryProblems(parseQuery("from thirdparty where title !matches_regex 'a(?=b)'"));
  assert.ok(n.some((x) => x.code === 'regex' && /!MATCHES_REGEX 'a\(\?=b\)' uses a lookahead/.test(x.message)));
});

// ---------------------------------------------------------------- the entries in the library

test('every rule entry in the library passes its checks', () => {
  assert.ok(rules.length >= 2);
  const results = new Map(rules.map((e) => [e.id, validateRuleEntry(e, opts())]));
  for (const [id, v] of results) assert.equal(v.ok, true, `${id}\n${errors(v)}`);
  assert.deepEqual(crossLibraryProblems(rules, results), {});
});

test('the OpenCanary rules trigger exactly the lines tests.json lists', async () => {
  const e = rules.find((x) => x.id === DET);
  const parser = library.find((x) => x.id === 'thinkst/opencanary');
  const { runParsers } = await import('../studio/core/engine.js');
  const hits = ruleHits(compileRules(e.parsedRules), runParsers(parser.parsers, parser.samples, { now: parser.meta.reference_time }));
  const tests = JSON.parse(e.files.find((f) => f.path === 'tests.json').content);
  assert.deepEqual(compareTests(tests, hits, e.ruleNames), []);
  assert.deepEqual(hits[11], ['OpenCanary login with a planted credential']);
  assert.deepEqual(hits[0], [], 'OpenCanary\'s own start-up line stays generic and quiet');
});

test('tests.json is held exactly: a missing, extra or doubled line fails', () => {
  const names = ['A', 'B'];
  const hits = [['A'], [], ['B'], []];
  assert.deepEqual(compareTests({ triggers: { A: [1], B: [3] }, quiet: [2, 4] }, hits, names), []);
  assert.match(compareTests({ triggers: { A: [1, 2], B: [3] }, quiet: [4] }, hits, names).join(), /line 2 should trigger "A"/);
  assert.match(compareTests({ triggers: { A: [1] }, quiet: [2] }, hits, names).join(), /"B" has no lines|line 3 triggers "B"/);
  assert.match(compareTests({ triggers: { A: [1], B: [3] }, quiet: [] }, hits, names).join(), /needs "quiet"/);
  assert.match(compareTests({ triggers: { A: [1], B: [3, 9] }, quiet: [2] }, hits, names).join(), /9 under "B" is not a line/);
  assert.match(compareTests({ triggers: { A: [1], B: [3] }, quiet: [1] }, hits, names).join(), /both quiet and under "A"/);
  assert.match(compareTests({ triggers: { A: [1], B: [1] }, quiet: [2] }, [['A', 'B'], [], [], []], names).join(), /triggers 2 rules/);
});

test('detection checks: the contributor rules CI can check fail when broken', () => {
  const check = (file, edit, more = {}) => errors(validateRuleEntry(variant(DET, file, edit), opts(more)));
  const firstQuery = "from thirdparty\n      where sensor_type = 'OpenCanary'\n        and alert_category = 'Login attempt'\n        and severity = 'HIGH'";
  const swapQuery = (q) => (t) => t.replace(firstQuery, q);
  // 1. The parser must be in the library, and the query must pin a sensor type it writes.
  assert.match(check('meta.json', metaEdit((m) => { m.parser = 'parsers/acme/nothing'; })), /not a parser entry in the library/);
  assert.match(check('meta.json', metaEdit((m) => { m.sensor_types = ['OpenCanary', 'Other']; })), /Other isn't a sensor type parsers\/thinkst\/opencanary writes/);
  assert.match(check('rules.yaml', swapQuery("from thirdparty where alert_category = 'Login attempt' and severity = 'HIGH'")), /must pin the sensor type/);
  // 2. A sensor type Sophos's own rules name is a built-in one.
  const denied = { ...coverage, schemas: { ...coverage.schemas, 'scwx.nids': { ...coverage.schemas['scwx.nids'], named_sensor_types: ['^OpenCanary$'] } } };
  assert.match(errors(validateRuleEntry(rules.find((x) => x.id === DET), opts({ coverage: denied }))), /OpenCanary is a sensor type Sophos's own rules name/);
  // 3. No IOC rules.
  assert.match(check('rules.yaml', swapQuery("from thirdparty where sensor_type = 'OpenCanary' and source_address in ('203.0.113.9', '198.51.100.4')")), /only matches literal IP addresses/);
  assert.match(check('rules.yaml', swapQuery("from thirdparty where sensor_type = 'OpenCanary' and domain_name = 'bad.example.net'")), /only matches literal IP addresses/);
  // A dotted event name, such as vault.export, looks like a domain but isn't an IOC.
  assert.doesNotMatch(check('rules.yaml', swapQuery("from thirdparty where sensor_type = 'OpenCanary' and alert_category in ('vault.export', 'repo.destroy')")), /only matches literal IP addresses/);
  // 6. A condition beyond sensor_type, and Low rules ship off.
  assert.match(check('rules.yaml', swapQuery("from thirdparty where sensor_type = 'OpenCanary'")), /needs a condition beyond sensor_type/);
  assert.match(check('rules.yaml', (t) => t.replace('severity: critical', 'severity: low')), /is low, so it ships off/);
  assert.match(check('meta.json', metaEdit((m) => { delete m.volume; })), /volume is required/);
  // 8. The MDR note is in public words.
  assert.match(check('meta.json', metaEdit((m) => { m.mdr_note = 'MDR Premier will work these on its roadmap.'; })), /reads as an internal tier/);
  // The fields of the Create Rule form only, valid MITRE IDs, and the query checks.
  assert.match(check('rules.yaml', (t) => t.replace('    enabled_by_default: true\n', '    enabled_by_default: true\n    group_key: x\n')), /"group_key" is not a field/);
  assert.match(check('rules.yaml', (t) => t.replace('- T1078', '- Credential Access')), /MITRE ATT&CK technique IDs/);
  assert.match(check('rules.yaml', swapQuery("from thirdparty where sensor_type = 'OpenCanary' and severity = 4")), /severity is an enum/);
  // tests.json is held to the rules.
  assert.match(check('tests.json', (t) => t.replace('"OpenCanary Nmap scan": [16, 17, 18, 19]', '"OpenCanary Nmap scan": [16, 17, 18]')), /sample line 19 triggers "OpenCanary Nmap scan"/);
  // The folder follows vendor and title, and links resolve.
  assert.match(check('meta.json', metaEdit((m) => { m.title = 'Something else'; })), /vendor and title make it rules\/thinkst\/something-else/);
  assert.match(check('meta.json', metaEdit((m) => { m.links.playbooks = ['playbooks/acme/nothing']; })), /not a playbook in the library/);
  // Secrets and personal data: the same scan as every entry.
  assert.match(check('rules.yaml', (t) => t.replace("sensor_type = 'OpenCanary'\n        and log_type = '5000'", "sensor_type = 'OpenCanary'\n        and log_type = '5000'\n        and source_address != '8.8.8.8'")), /8\.8\.8\.8/);
});

test('detection checks: rule names are unique across the library, and no line triggers two entries', () => {
  const copy = { ...rules.find((x) => x.id === DET), id: 'thinkst/opencanary-copy' };
  const all = [...rules, copy];
  assert.match(errors(validateRuleEntry(copy, opts({ rules: all }))), /same name as a rule in rules\/thinkst\/opencanary-honeypot-activity/);
  const results = new Map(all.map((e) => [e.id, validateRuleEntry(e, opts({ rules: all }))]));
  const cross = crossLibraryProblems(all, results);
  assert.match(cross[DET].map((p) => p.message).join(), /sample line 4 triggers .* in rules\/thinkst\/opencanary-copy/);
});

test('detection checks: overlap with Sophos\'s rules and regex are warnings for the reviewer', () => {
  const shared = { ...coverage, schemas: { ...coverage.schemas, 'scwx.thirdpartyalert': { ...coverage.schemas['scwx.thirdpartyalert'], any_sensor_techniques: ['T1110.001'] } } };
  const v = validateRuleEntry(rules.find((x) => x.id === DET), opts({ coverage: shared }));
  assert.equal(v.ok, true);
  assert.match(v.problems.filter((p) => p.code === 'review').map((p) => p.message).join('\n'), /shares T1110 with Sophos rules on scwx.thirdpartyalert/);
  assert.deepEqual(sharedTechniques(shared, 'scwx.thirdpartyalert', ['T1110', 'T1046']), ['T1110']);
  const { exact, patterns } = coveragePatterns({ schemas: { 'scwx.nids': { named_sensor_types: ['^SuricataEve$', 'Zeek', '^(MICROSOFT_GRAPH_SIGN_IN|MICROSOFT_OFFICE_MANAGEMENT)$', '(Cisco eStreamer|isensor)', '(microsoft|azure)'] } } });
  assert.deepEqual([...exact.keys()].sort(), ['microsoft_graph_sign_in', 'microsoft_office_management', 'suricataeve', 'zeek']);
  assert.deepEqual(patterns.map((p) => p.pattern), ['(Cisco eStreamer|isensor)', '(microsoft|azure)'], 'an unanchored alternation matches any sensor type containing a name');
  const rx = errors(validateRuleEntry(variant(DET, 'rules.yaml', (t) => t.replace("and log_type = '5000'", "and log_type = '5000'\n        and title matches_regex 'SMB.*'")), opts()));
  assert.equal(rx, '');
  const notRx = validateRuleEntry(variant(DET, 'rules.yaml', (t) => t.replace("and log_type = '5000'", "and log_type = '5000'\n        and title !matches_regex '^zz.*nope'")), opts());
  assert.equal(errors(notRx), '');
  assert.match(notRx.problems.filter((p) => p.code === 'review').map((p) => p.message).join('\n'), /uses MATCHES_REGEX\. Rules and Data Lake Search use different regex engines/);
});

test('case checks: the filter takes only the entry\'s own Medium and higher custom detections', () => {
  const check = (edit) => errors(validateRuleEntry(variant(CASE, 'case-rule.yaml', edit), opts()));
  assert.match(check((t) => t.replace('state: TEST', 'state: ENABLED')), /state must be TEST/);
  assert.match(check((t) => t.replace("metadata.creator.detector.detector_id = 'app:event-filter-ql' and ", '')), /must take only custom detections/);
  assert.match(check((t) => t.replace("and title in (", "or title in (")), /must take only custom detections|must name the rules/);
  assert.match(check((t) => t.replace("'OpenCanary Nmap scan'", "'Somebody elses rule'")), /isn't a rule in rules\/thinkst\/opencanary-honeypot-activity/);
  assert.match(check((t) => t.replace("ip + ' opencanary_one_case_per_source_ip'", 'ip')), /must carry the rule's name/);
  assert.match(check((t) => t.replace('    status: OPEN\n', '    status: OPEN\n    assignee: 12345\n')), /leave out the assignee/);
  assert.match(check((t) => t.replace('type: SECURITY_INVESTIGATION', 'type: INCIDENT_RESPONSE')), /SECURITY_INVESTIGATION/);
  assert.match(check((t) => t.replace('template_name: opencanary_honeypot_unofficial', 'template_name: other_template')), /template_name must be the template in the same file/);
  assert.match(check((t) => t.split('---')[0]), /two documents/);
  // A Low rule can't be collected: case rules act only on Medium and higher detections.
  const lowRules = rules.map((e) => (e.id === DET ? { ...e, parsedRules: e.parsedRules.map((r) => (r.name === 'OpenCanary Nmap scan' ? { ...r, severity: 'low' } : r)) } : e));
  assert.match(errors(validateRuleEntry(rules.find((x) => x.id === CASE), opts({ rules: lowRules }))), /a low rule\. Case rules act only on Medium/);
  const v = validateRuleEntry(variant(CASE, 'case-rule.yaml', (t) => t.replace('append_filter: ""', "append_filter: from detection where severity >= 0.6")), opts());
  assert.match(v.problems.map((p) => p.message).join('\n'), /Review: append_filter adds detections/);
  assert.deepEqual(caseRuleTitles("from detection where metadata.creator.detector.detector_id = 'app:event-filter-ql' and title = 'One'"), ['One']);
});

test('case checks: a case rule on FileMod detections groups on hostId, since they carry no host name', () => {
  const QNAP = 'qnap/qnap-one-case-per-nas';
  assert.equal(errors(validateRuleEntry(rules.find((x) => x.id === QNAP), opts())), '');
  const byHost = (t) => t.replace(/\$\{alertEntities\(inputs\)\.filter\(e, e\.startsWith\('hostId:'\)\)\.map\(e, e\.substring\(e\.indexOf\(':'\) \+ 1\) \+ ' qnap_one_case_per_nas'\)\}/, "${alertHostnames(inputs).map(h, h + ' qnap_one_case_per_nas')}");
  assert.notEqual(byHost(rules.find((x) => x.id === QNAP).files.find((f) => f.path === 'case-rule.yaml').content), rules.find((x) => x.id === QNAP).files.find((f) => f.path === 'case-rule.yaml').content, 'the test edit applies');
  assert.match(errors(validateRuleEntry(variant(QNAP, 'case-rule.yaml', byHost), opts())), /a FileMod detection carries no host name.*hostId/);
  // Other schemas have a host name, and alertHostnames groups their detections.
  assert.doesNotMatch(errors(validateRuleEntry(rules.find((x) => x.id === 'airlock-digital/airlock-digital-one-case-per-host'), opts())), /host name/);
});

test('case checks: a group_by that keeps only split(\':\')[1] of an entity is flagged, since it cuts values that hold a colon', () => {
  const hint = (v) => v.problems.filter((p) => p.code === 'group' && p.level === 'warning').map((p) => p.message).join('\n');
  const QNAP = 'qnap/qnap-one-case-per-nas';
  const REST = "e.substring(e.indexOf(':') + 1)";
  const qnapYaml = rules.find((x) => x.id === QNAP).files.find((f) => f.path === 'case-rule.yaml').content;
  assert.ok(qnapYaml.includes(REST), 'the QNAP rule keeps everything after the first colon');
  const to = (s) => (t) => t.replace(REST, s);
  const split = validateRuleEntry(variant(QNAP, 'case-rule.yaml', to("e.split(':')[1]")), opts());
  assert.equal(errors(split), '', 'a hint, not an error');
  assert.match(hint(split), /group_by takes split\(':'\)\[1\] of an entity, which cuts a value that holds a colon.*e\.substring\(e\.indexOf\(':'\) \+ 1\)/);
  const at = split.problems.find((p) => p.code === 'group' && p.level === 'warning');
  assert.deepEqual([at.file, at.line], ['case-rule.yaml', 12], 'the group_by line');
  // Double quotes and spaces are the same split.
  assert.match(hint(validateRuleEntry(variant(QNAP, 'case-rule.yaml', to('e.split( ":" ) [ 1 ]')), opts())), /split\(':'\)\[1\]/);
  // Everything after the first colon, a source address list and another index are not flagged.
  assert.equal(hint(validateRuleEntry(rules.find((x) => x.id === QNAP), opts())), '');
  assert.equal(hint(validateRuleEntry(variant(QNAP, 'case-rule.yaml', to("e.split(':')[2]")), opts())), '');
  assert.equal(hint(validateRuleEntry(rules.find((x) => x.id === CASE), opts())), '');
  // No library case rule takes split(':')[1]: in a lab tenant the substring form kept a user name
  // that holds colons whole, and grouped on it.
  const flagged = rules.filter((x) => x.meta && x.meta.kind === 'case' && hint(validateRuleEntry(x, opts())) !== '').map((x) => x.id);
  assert.deepEqual(flagged, []);
});

test('case checks: links must point both ways, and a case entry has no search record', () => {
  const v = validateRuleEntry(variant(CASE, 'meta.json', metaEdit((m) => { m.tested.search = '2026-11-22'; m.links.detection_rules = 'rules/thinkst/nothing'; })), opts());
  assert.match(errors(v), /tested.search is for detection rules/);
  assert.match(errors(v), /not a detection rule entry in the library/);
  assert.equal(testedState({ tested: { search: '2026-11-22', tenant: null } }).key, 'search');
  assert.equal(testedState({ tested: { search: null, tenant: { date: '2026-11-22', region: 'us01' } } }).label, 'ran in a tenant 2026-11-22');
});

test('YAML: a case rule file reads as its two documents, with lines from the whole file', async () => {
  const text = await readFile(path.join(ROOT, 'rules', CASE, 'case-rule.yaml'), 'utf8');
  const docs = parseYamlDocuments(text);
  assert.deepEqual(docs.map((d) => toJS(d).kind), ['rule', 'template']);
  const doc = readCaseRuleYaml(text);
  assert.equal(doc.lines.filter, 10);
  assert.ok(doc.templateLine > 15);
  assert.throws(() => parseYamlDocuments('a: 1\n---\nb: [\n'), (e) => e instanceof YamlError && e.line === 3);
});

// ---------------------------------------------------------------- report and merge

test('merge: rules never merge on their own, with the playbook reason', () => {
  assert.match(reviewReasons(['rules/thinkst/opencanary-honeypot-activity/rules.yaml']).join(), /changes rules, which act on tenants like playbooks and can take detections from other case rules, so the owner always reviews them/);
  assert.doesNotMatch(reviewReasons(['rules/thinkst/x/meta.json']).join(), /outside parsers/);
  assert.match(reviewReasons(['rules/sophos-coverage.json']).join(), /changes rules/);
});

async function ciRun(change) {
  const dir = await mkdtemp(path.join(tmpdir(), 'xsl-rules-ci-'));
  try {
    const base = path.join(dir, 'base');
    const pr = path.join(dir, 'pr');
    for (const d of [base, pr]) {
      await mkdir(d, { recursive: true });
      for (const f of ['parsers', 'rules', 'playbooks', 'connectors']) await cp(path.join(ROOT, f), path.join(d, f), { recursive: true });
    }
    const changed = await change(pr);
    await writeFile(path.join(dir, 'changed.txt'), changed.join('\n'));
    let code = 0;
    try {
      execFileSync(process.execPath, [path.join(ROOT, 'tools/validate-library.mjs'), '--root', pr, '--base', base, '--changed-files', path.join(dir, 'changed.txt'), '--author', 'Aaronjacobs000', '--report', path.join(dir, 'report.json'), '--markdown', path.join(dir, 'report.md')], { stdio: 'pipe' });
    } catch (e) { code = e.status; }
    return { code, report: JSON.parse(await readFile(path.join(dir, 'report.json'), 'utf8')), md: await readFile(path.join(dir, 'report.md'), 'utf8') };
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test('CI: a rule change is checked, reported with reviewer warnings, and waits for the owner', async () => {
  const { code, report, md } = await ciRun(async () => [`rules/${DET}/rules.yaml`]);
  assert.equal(code, 0, md);
  assert.equal(report.passed, true);
  assert.equal(report.eligible, false);
  assert.deepEqual(report.entries.map((e) => e.id).sort(), [`rules/${DET}`, `rules/${CASE}`].sort(), 'the case entry that collects it is checked too');
  assert.match(md, /\*\*rules\/thinkst\/opencanary-honeypot-activity\*\* \(changed\): passed/);
  assert.match(md, /Warning in `meta.json`: Review: check the stated volume/);
  assert.match(md, /This change needs a maintainer review: changes rules/);
  assert.match(md, /Rule checks are offline too: run each query in Data Lake Search before a rule goes live/);
});

test('CI: a broken rule fails the checks, and a parser change checks the rules that need it', async () => {
  const broken = await ciRun(async (pr) => {
    const f = path.join(pr, 'rules', DET, 'tests.json');
    await writeFile(f, (await readFile(f, 'utf8')).replace('[16, 17, 18, 19]', '[16, 17]'));
    return [`rules/${DET}/tests.json`];
  });
  assert.equal(broken.code, 1);
  assert.match(broken.md, /sample line 18 triggers "OpenCanary Nmap scan"/);
  const parser = await ciRun(async (pr) => {
    const f = path.join(pr, 'parsers/thinkst/opencanary/meta.json');
    await writeFile(f, await readFile(f, 'utf8'));
    return ['parsers/thinkst/opencanary/meta.json'];
  });
  assert.equal(parser.code, 0, parser.md);
  assert.ok(parser.report.entries.some((e) => e.id === `rules/${DET}`));
  assert.equal(parser.report.eligible, true, 'a parser-only change still merges on its own');
});

// ---------------------------------------------------------------- search test and install tool

test('ql-check rules: the searches it sends, and how it compares them with the offline check', () => {
  const e = rules.find((x) => x.id === DET);
  const q = ruleQueries(e.meta, e.parsedRules, { earliest: '-14d', where: "host_id = 'opencanary-1'" });
  assert.equal(q.universe, "from thirdparty where sensor_type in ('OpenCanary') and (host_id = 'opencanary-1') earliest=-14d");
  assert.match(q.rules[3].text, /^from thirdparty where \(sensor_type = 'OpenCanary'\s+and alert_category = 'Port scan'\s+and log_type != '5001'\) and \(host_id = 'opencanary-1'\) earliest=-14d$/);
  const parser = library.find((x) => x.id === 'thinkst/opencanary');
  const tests = JSON.parse(e.files.find((f) => f.path === 'tests.json').content);
  // Data Lake rows: the parser's records with the raw line, and unset strings as "".
  const rows = parser.expected.filter((x) => x.schema === 'scwx.thirdpartyalert').map((x, i) => ({ resource_id: `r${i}`, alert_category: '', ...x.normalized, original_data: parser.samples[x.line - 1] }));
  const byRule = new Map(e.parsedRules.map((r) => [r.name, rows.filter((row) => matches(parseQuery(r.query).where, row))]));
  const report = compareRuleSearches(e.parsedRules, rows, byRule, { samples: parser.samples, tests });
  const out = formatRuleReport(report);
  assert.equal(out.agree, true, out.text);
  assert.match(out.text, /OpenCanary Nmap scan: Data Lake Search returned 4, the offline check predicts 4, the same records/);
  byRule.set('OpenCanary Nmap scan', byRule.get('OpenCanary Nmap scan').slice(1));
  const off = formatRuleReport(compareRuleSearches(e.parsedRules, rows, byRule, { samples: parser.samples, tests }));
  assert.equal(off.agree, false);
  assert.match(off.text, /1 only offline/);
});

// The two sets of case types tenants list, with the statuses each offers, as read on 07/12/2026.
const OLDER_TYPES = [{ id: 'ty-ir', name: 'incident_response', managedBy: 'CUSTOMER' }, { id: 'ty-sc', name: 'security_case', managedBy: 'CUSTOMER' }, { id: 'ty-th', name: 'threat_hunt', managedBy: 'CUSTOMER' }, { id: 'ty-inf', name: 'informational', managedBy: 'CUSTOMER' }];
const OLDER_STATUSES = [{ id: 'st-open', name: 'open' }, { id: 'st-active', name: 'active' }, { id: 'st-closed', name: 'closed' }];
const NEWER_TYPES = [{ id: 'ty-hc', name: 'health_check', managedBy: 'PROVIDER', supportedPrimaryStatusIds: ['st-new', 'st-closed'] }, { id: 'ty-th', name: 'threat_hunt', managedBy: 'PROVIDER', supportedPrimaryStatusIds: ['st-new', 'st-closed'] }, { id: 'ty-other', name: 'other', managedBy: null, supportedPrimaryStatusIds: ['st-new', 'st-closed'] }, { id: 'ty-inv', name: 'investigation', managedBy: null, supportedPrimaryStatusIds: ['st-new', 'st-progress', 'st-closed'] }];
const NEWER_STATUSES = [{ id: 'st-await', name: 'awaiting_sophos_assignment' }, { id: 'st-progress', name: 'in_progress' }, { id: 'st-new', name: 'new' }, { id: 'st-closed', name: 'closed' }];

function fakeCases({ rules: start = [], templates = [], types = OLDER_TYPES, statuses = OLDER_STATUSES } = {}) {
  const state = { rules: start.map((r) => ({ ...r })), templates: [...templates], calls: [] };
  const client = {
    resolveTenant: async () => 'tenant', getToken: async () => 'token',
    async request(op, v) {
      state.calls.push(op);
      if (!CASE_DOCUMENTS[op]) throw new Error(`unknown ${op}`);
      if (op === 'caseRules') return { totalCount: state.rules.length, rules: state.rules };
      if (op === 'caseRule') return state.rules.find((r) => (v.a.id ? r.id === v.a.id : r.name === v.a.name)) || null;
      if (op === 'caseTemplate') { const t = state.templates.find((x) => x.name === v.a.name); if (!t) throw new Error('record not found'); return t; }
      if (op === 'caseTypes') return { types };
      if (op === 'casePrimaryStatuses') return { primaryStatuses: statuses };
      if (op === 'createCaseTemplate') { const t = { id: 'made-tpl', name: v.i.name, title: v.i.title, caseTypeId: v.i.caseTypeId }; state.templates.push(t); state.createTemplate = v.i; return t; }
      if (op === 'updateCaseRule') { const r = state.rules.find((x) => x.id === v.i.id); Object.assign(r, { updatedAt: 'later' }); state.update = v.i; return r; }
      if (op === 'createCaseRule') { const t = state.templates.find((x) => x.id === v.i.templateId); const r = { ...v.i, id: 'new-rule', updatedAt: 'now', template: { id: t.id, name: t.name, caseTypeId: t.caseTypeId } }; state.rules.push(r); state.create = v.i; return r; }
      throw new Error(op);
    },
  };
  return { client, state };
}

// The rule the import makes from a file, linked by template_name to a template already in the fake tenant.
const importedRule = (entry, tpl, order) => ({ id: 'imp', name: entry.rule.name, order, state: 'TEST', updatedAt: 'x', title: entry.rule.title, filter: entry.rule.filter, groupBy: entry.rule.group_by, groupCount: 1, skipDetectionPrioritization: true, isGlobal: false, template: { id: tpl.id, name: tpl.name, caseTypeId: tpl.caseTypeId } });

test('case-rule-install: reads the entry, and only writes with --install', async () => {
  assert.deepEqual(installArgs([`rules/${CASE}`, '--install']), { dir: `rules/${CASE}`, envFile: null, tenant: null, method: 'import', install: true });
  assert.throws(() => installArgs([`rules/${CASE}`, '--method', 'paste']), /import or create/);
  const entry = await readEntry(path.join(ROOT, 'rules', CASE));
  assert.equal(entry.rule.name, 'opencanary_one_case_per_source_ip');
  await assert.rejects(readEntry(path.join(ROOT, 'rules', DET)), /Only a case rule installs this way/);
  assert.match(templateText(entry.yaml), /^apiVersion: v0\.0\.1\nkind: template\n/);
  const tenant = [{ id: 't1', name: 'tenant_rule', order: 1, state: 'ENABLED', updatedAt: 'a' }, { id: 't2', name: 'other', order: 2, state: 'TEST', updatedAt: 'b' }];
  const dry = fakeCases({ rules: tenant });
  const lines = [];
  assert.deepEqual(await install(dry.client, entry, { log: (m) => lines.push(m) }), { installed: false, model: 'older', caseType: 'security_case' });
  assert.deepEqual([...new Set(dry.state.calls)].sort(), ['casePrimaryStatuses', 'caseRules', 'caseTemplate', 'caseTypes'], 'a dry run only reads');
  assert.match(lines.join('\n'), /at order 3.*Would import case-rule.yaml/s);
  await assert.rejects(install(fakeCases({ rules: [...tenant, { id: 'x', name: 'opencanary_one_case_per_source_ip', order: 3, state: 'TEST' }] }).client, entry, { write: true }), /already has a case rule named/);
});

test('case-rule-install: import, then one save with no change; or the template, then createCaseRule after the last rule', async () => {
  const tenant = [{ id: 't1', name: 'tenant_rule', order: 1, state: 'ENABLED', updatedAt: 'a' }];
  const entry = await readEntry(path.join(ROOT, 'rules', CASE));
  const wait = { tries: 1, waitMs: 0 };
  // The import path: importYaml is a multipart POST, so the fake client's fetch takes it.
  const imp = fakeCases({ rules: tenant });
  imp.client.fetch = async (url, init) => {
    assert.ok(init.body instanceof FormData);
    const map = JSON.parse(init.body.get('map'));
    assert.deepEqual(map, { 0: ['variables.input.file'] });
    assert.equal(await init.body.get('0').text(), entry.yaml, 'an older tenant gets the whole file, rule and template');
    imp.state.rules.push(importedRule(entry, { id: 'tpl', name: entry.template.name, caseTypeId: 'ty-sc' }, 2));
    return new Response(JSON.stringify({ data: { importInvestigationResources: [{ __typename: 'InvestigationRule', id: 'imp' }] } }), { status: 200 });
  };
  const a = await install(imp.client, entry, { write: true, wait });
  assert.deepEqual([a.installed, a.order, a.state, a.template, a.caseType, a.moved], [true, 2, 'TEST', 'opencanary_honeypot_unofficial', 'security_case', []]);
  assert.ok(!imp.state.calls.includes('createCaseTemplate'));
  assert.equal(imp.state.update.id, 'imp');
  assert.equal(imp.state.update.order, undefined, 'the save names no order, so nothing moves');
  assert.equal(imp.state.update.templateId, 'tpl');
  // The create path.
  const cre = fakeCases({ rules: tenant });
  cre.client.fetch = async (url, init) => {
    const file = await init.body.get('0').text();
    assert.match(file, /^apiVersion: v0\.0\.1\nkind: template\n/);
    cre.state.templates.push({ id: 'tpl2', name: entry.template.name, caseTypeId: 'ty-sc' });
    return new Response(JSON.stringify({ data: { importInvestigationResources: [{ __typename: 'InvestigationTemplate', id: 'tpl2' }] } }), { status: 200 });
  };
  const b = await install(cre.client, entry, { method: 'create', write: true, wait });
  assert.deepEqual([b.installed, b.order, b.moved], [true, 2, []]);
  assert.deepEqual(cre.state.create, createInput(entry.rule, 'tpl2', 2));
  assert.equal(cre.state.create.skipDetectionPrioritization, true);
  assert.equal(cre.state.create.state, 'TEST');
  assert.deepEqual(Object.keys(resaveInput({ id: 'x', order: 4, title: 't', filter: 'f', template: { id: 'y' } })).sort(), ['filter', 'id', 'templateId', 'title']);
});

test('case-rule-install: a tenant with the newer case types gets the template from createCaseTemplate as an investigation case', async () => {
  const tenant = [{ id: 't1', name: 'tenant_rule', order: 1, state: 'ENABLED', updatedAt: 'a' }];
  const entry = await readEntry(path.join(ROOT, 'rules', CASE));
  const wait = { tries: 1, waitMs: 0 };
  const expectTemplate = (input) => {
    assert.deepEqual(input, {
      name: entry.template.name, title: entry.template.title, description: entry.template.description, tags: [],
      caseTypeId: 'ty-inv', caseSeverity: 8, caseTitle: entry.template.investigation.title, caseTags: entry.template.investigation.tags,
      caseKeyFindingsPrompts: [], caseAssignee: '', casePrimaryStatusId: 'st-new', caseManagedBy: 'CUSTOMER', usages: ['AUTO_INVESTIGATION'], generateKeyFindings: false,
    });
  };
  // A dry run reads the case types and says what it would do.
  const dry = fakeCases({ rules: tenant, types: NEWER_TYPES, statuses: NEWER_STATUSES });
  const lines = [];
  assert.deepEqual(await install(dry.client, entry, { log: (m) => lines.push(m) }), { installed: false, model: 'newer', caseType: 'investigation' });
  assert.ok(!dry.state.calls.includes('createCaseTemplate'), 'a dry run only reads');
  assert.match(lines.join('\n'), /newer set \(health_check, threat_hunt, other, investigation\).*investigation case, severity 8, status new, Managed By Self, no assignee.*Would create the template .* with createCaseTemplate, import the rule .* on its own/s);
  // Import: the template first, then the rule document alone, which the import links by name, then one save.
  const imp = fakeCases({ rules: tenant, types: NEWER_TYPES, statuses: NEWER_STATUSES });
  imp.client.fetch = async (url, init) => {
    const file = await init.body.get('0').text();
    assert.match(file, /^apiVersion: v0\.0\.1\nkind: rule\n/);
    assert.doesNotMatch(file, /kind: template|SECURITY_INVESTIGATION/, 'the import gets no template, which a newer tenant refuses');
    assert.match(file, new RegExp(`template_name: ${entry.template.name}\\n?$`));
    assert.deepEqual(imp.state.calls.filter((c) => c === 'createCaseTemplate'), ['createCaseTemplate'], 'the template is in before the rule');
    imp.state.rules.push(importedRule(entry, imp.state.templates.find((t) => t.name === entry.template.name), 2));
    return new Response(JSON.stringify({ data: { importInvestigationResources: [{ __typename: 'InvestigationRule', id: 'imp' }] } }), { status: 200 });
  };
  const a = await install(imp.client, entry, { write: true, wait });
  expectTemplate(imp.state.createTemplate);
  assert.deepEqual([a.installed, a.order, a.state, a.template, a.caseType, a.moved], [true, 2, 'TEST', entry.template.name, 'investigation', []]);
  assert.equal(imp.state.update.id, 'imp');
  assert.equal(imp.state.update.templateId, 'made-tpl');
  // Create: the template, then createCaseRule, and no import at all.
  const cre = fakeCases({ rules: tenant, types: NEWER_TYPES, statuses: NEWER_STATUSES });
  cre.client.fetch = async () => { throw new Error('no import on this path'); };
  const b = await install(cre.client, entry, { method: 'create', write: true, wait });
  expectTemplate(cre.state.createTemplate);
  assert.deepEqual(cre.state.create, createInput(entry.rule, 'made-tpl', 2));
  assert.deepEqual([b.installed, b.order, b.caseType, b.moved], [true, 2, 'investigation', []]);
  // A rule import that fails leaves the template, and the error says so.
  const bad = fakeCases({ rules: tenant, types: NEWER_TYPES, statuses: NEWER_STATUSES });
  bad.client.fetch = async () => new Response(JSON.stringify({ errors: [{ message: 'boom' }] }), { status: 200 });
  await assert.rejects(install(bad.client, entry, { write: true, wait }), /boom\. The template opencanary_honeypot_unofficial \(made-tpl\) is in the tenant with no rule, so delete it/);
});

test('case-rule-install: no sensible case type means a clear message and no write', async () => {
  const entry = await readEntry(path.join(ROOT, 'rules', CASE));
  const refuse = async (opts, pattern) => {
    const f = fakeCases(opts);
    f.client.fetch = async () => { throw new Error('nothing may be imported'); };
    await assert.rejects(install(f.client, entry, { write: true }), pattern);
    assert.deepEqual([...new Set(f.state.calls)].sort(), ['casePrimaryStatuses', 'caseRules', 'caseTemplate', 'caseTypes'], 'only reads');
  };
  const providerOnly = NEWER_TYPES.filter((t) => t.name !== 'investigation');
  await refuse({ types: providerOnly, statuses: NEWER_STATUSES }, /case types are health_check, threat_hunt, other\. None is security_case \(older tenants\) or investigation \(newer tenants\), so SECURITY_INVESTIGATION has no case type to take\. Nothing was written/);
  await refuse({ types: [], statuses: [] }, /case types are none\./);
  await refuse({ types: NEWER_TYPES.map((t) => (t.name === 'investigation' ? { ...t, managedBy: 'PROVIDER' } : t)), statuses: NEWER_STATUSES }, /investigation case type is managed by Sophos MDR only/);
  await refuse({ types: NEWER_TYPES, statuses: NEWER_STATUSES.filter((s) => s.name !== 'new') }, /no new status for investigation cases/);
  // The plan on its own: an older tenant takes the file as it is, whatever statuses it has.
  const tpl = entry.template;
  assert.deepEqual(templatePlan(tpl, OLDER_TYPES, []), { model: 'older', caseType: 'security_case', types: OLDER_TYPES.map((t) => t.name) });
  assert.equal(templatePlan(tpl, [...OLDER_TYPES, ...NEWER_TYPES], NEWER_STATUSES).model, 'older', 'a tenant with both takes the import');
  assert.throws(() => templatePlan({ ...tpl, investigation: { ...tpl.investigation, type: 'INCIDENT_RESPONSE' } }, NEWER_TYPES, NEWER_STATUSES), /investigation\.type is INCIDENT_RESPONSE, and this tool only places SECURITY_INVESTIGATION/);
  assert.throws(() => templatePlan({ ...tpl, investigation: { ...tpl.investigation, status: 'CLOSED' } }, NEWER_TYPES, NEWER_STATUSES), /only OPEN maps/);
  assert.deepEqual(['1', '2', '3', '4', 3].map(severityOf), [4, 6, 8, 10, 8]);
  for (const p of ['0', '5', '2.5', '', null, undefined, 'high']) assert.throws(() => severityOf(p), /not 1 to 4/, String(p));
  assert.equal(templatePlan({ ...tpl, investigation: { ...tpl.investigation, priority: '4', assignee: 'someone' } }, NEWER_TYPES, NEWER_STATUSES).input.caseSeverity, 10);
  assert.equal(templatePlan({ ...tpl, investigation: { ...tpl.investigation, assignee: null } }, NEWER_TYPES, NEWER_STATUSES).input.caseAssignee, '');
  assert.match(ruleText(entry.yaml), /^apiVersion: v0\.0\.1\nkind: rule\n[\s\S]*template_name: opencanary_honeypot_unofficial\n$/);
  assert.match(templateText(entry.yaml), /^apiVersion: v0\.0\.1\nkind: template\n/);
});

test('the rule entries load from disk with their parsed rules, and the snapshot reads', async () => {
  const e = await loadRuleEntry(path.join(ROOT, 'rules', DET), ROOT);
  assert.equal(e.id, DET);
  assert.equal(e.ruleNames.length, 4);
  assert.ok(coverage && coverage.schemas['scwx.thirdpartyalert']);
  const s = coverage.schemas['scwx.thirdpartyalert'];
  assert.deepEqual(Object.keys(s).sort(), ['any_sensor_rules', 'any_sensor_techniques', 'named_sensor_types', 'rules'], 'counts, techniques and sensor types only: no rule names or logic');
  assert.doesNotMatch(JSON.stringify(coverage), /"(name|query|filter|description)"\s*:/);
});

test('parserLabel names a parser entry without saying the vendor twice', () => {
  assert.equal(parserLabel({ vendor: 'Thinkst', product: 'OpenCanary' }), 'Thinkst OpenCanary');
  assert.equal(parserLabel({ vendor: '1Password', product: '1Password Business' }), '1Password Business');
  assert.equal(parserLabel({ vendor: 'GitHub', product: 'GitHub Enterprise Cloud audit log' }), 'GitHub Enterprise Cloud audit log');
  assert.equal(parserLabel({ vendor: 'Acme', product: '' }), 'Acme');
});

test('the Rules search finds rule entries by the aliases of the parser they need', () => {
  const meta = { kind: 'detection', title: 'Acme admin changes', vendor: 'Acme', product: 'Gateway', parser: 'parsers/acme/gateway' };
  assert.ok(ruleSearchText(meta, [], ['Roadrunner/400']).includes('roadrunner/400'));
  assert.equal(ruleSearchText(meta, []).includes('roadrunner'), false);
  assert.equal(ruleSearchText(meta, [], 'not a list').includes('not a list'), false);
  // Both IBM i rule entries, through the IBM i parser entry's aliases.
  const parserOf = (m) => library.find((e) => `parsers/${e.id}` === m.parser);
  for (const q of ['as400', 'as/400', 'iseries']) {
    const found = rules.filter((r) => ruleSearchText(r.meta, [], aliasesOf(parserOf(r.meta) && parserOf(r.meta).meta)).includes(q)).map((r) => r.id).sort();
    assert.deepEqual(found, ['ibm/ibm-i-one-case-per-system', 'ibm/ibm-i-security-changes-and-intrusion-events'], q);
  }
});

test('the page names every address a case rule groups by', async () => {
  const label = async (id) => groupByLabel((await readCaseRuleYaml(await readFile(path.join(ROOT, 'rules', id, 'case-rule.yaml'), 'utf8'))).rule.group_by);
  assert.match(await label('huawei/huawei-usg-one-case-per-inside-host'), /^Source IP, with the rule's name/);
  assert.match(await label('cyber-evolution/lecs-one-case-per-source-and-destination-pair'), /^Source IP and destination IP, with the rule's name/);
  assert.equal(await label('qnap/qnap-one-case-per-nas'), null);
  assert.equal(groupByLabel([]), null);
  assert.equal(groupByLabel(undefined), null);
});

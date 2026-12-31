// Parent and child routing, normalization into schema fields, and Go regex handling.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { runParsers, expectedShape } from '../studio/core/engine.js';
import { compileGo, checkRe2, groupCount } from '../studio/core/goregex.js';
import { parseScript } from '../studio/core/language.js';
import { splitSyslog } from '../studio/core/formats.js';
import { lintParsers } from '../studio/core/lint.js';

const PARENT = `!CONFIRMWITH=PATTERN
!CONFIRMSTRING=acmegw\\[\\d+\\]:\\s*\\{"type"
!SCHEMA=scwx.generic
!TRIMALLOFF
m = originalData$|(\\{.*})$
json = JSON(m[1])
eventType$ = json["$.type"]
sensorType$ = "Acme Gateway"`;

const AUTH = `!CONFIRMWITH=EXPRESSION
!CONFIRMSTRING=eventType$=="login"
!SCHEMA=scwx.auth
targetUserName$ = json["$.user"]
sourceAddress$ = json["$.src"]
sourcePortNumber$ = json["$.sport"]
eventTimeUsec$ = DATETIME(json["$.ts"], "2006-01-02T15:04:05Z07:00")
ok = json["$.result"] == "ok"
action$ = IF ok THEN "LOGON" ELSE "FAILURE"
actionResult$ = IF ok THEN "SUCCESS" ELSE "FAILED"
mfaUsed$ = json["$.mfa"]
notAField$ = "dropped"`;

const NETFLOW = `!CONFIRMWITH=EXPRESSION
!CONFIRMSTRING=eventType$=="flow"
!SCHEMA=scwx.netflow
sourceAddress$ = json["$.src"]
destinationAddress$ = json["$.dst"]
destinationPort$ = json["$.dport"]
txByteCount$ = json["$.bytes"]
flowAction$ = IF json["$.act"] == "deny" THEN "FW_BLOCKED" ELSE "FW_ALLOWED"
rule.key$ = "rule"
rule.value$ = json["$.rule"]
eventMetadata$.record$ = [rule]`;

const parsers = [
  { name: 'ACME_GW_JSON_PARENT', text: PARENT },
  { name: 'ACME_GW_JSON_CHILD_AUTH', text: AUTH, parent: 'ACME_GW_JSON_PARENT' },
  { name: 'ACME_GW_JSON_CHILD_NETFLOW', text: NETFLOW, parent: 'ACME_GW_JSON_PARENT' },
];
const lines = [
  'Oct  7 22:00:01 gw01 acmegw[42]: {"type":"login","user":"jdoe","src":"192.0.2.10","sport":51000,"ts":"2026-10-07T22:00:01Z","result":"ok","mfa":true}',
  'Oct  7 22:00:02 gw01 acmegw[42]: {"type":"flow","src":"192.0.2.10","dst":"198.51.100.5","dport":"443","bytes":1200,"act":"deny","rule":"N/A"}',
  'Oct  7 22:00:03 gw01 acmegw[42]: {"type":"heartbeat"}',
  'Oct  7 22:00:04 gw01 otherapp[7]: hello',
];

test('routes each line through the parent to the matching child', () => {
  const r = runParsers(parsers, lines);
  assert.equal(r[0].extractor_path, 'ACME_GW_JSON_PARENT > ACME_GW_JSON_CHILD_AUTH');
  assert.equal(r[0].schema, 'scwx.auth');
  assert.equal(r[1].extractor_path, 'ACME_GW_JSON_PARENT > ACME_GW_JSON_CHILD_NETFLOW');
  assert.equal(r[2].extractor_path, 'ACME_GW_JSON_PARENT');
  assert.equal(r[2].schema, 'scwx.generic');
  // The generic event keeps the common fields the parent set, and the engine fills
  // event_time_fidelity (checked in a lab tenant).
  assert.deepEqual(r[2].normalized, { sensor_type: 'Acme Gateway', sensor_id: 'gw01', event_time_usec: Date.UTC(2026, 9, 7, 22, 0, 3) * 1000, event_time_fidelity: 'MICRO' });
  assert.equal(r[3].extractor_path, null);
  assert.equal(r[3].normalized, null);
});

test('normalizes into schema field names and types', () => {
  const [auth, flow] = runParsers(parsers, lines);
  // The root parser's defaults (sensor_id from the syslog host, event_time_fidelity) come first.
  assert.deepEqual(auth.normalized, {
    sensor_type: 'Acme Gateway', sensor_id: 'gw01', event_time_usec: Date.UTC(2026, 9, 7, 22, 0, 1) * 1000, event_time_fidelity: 'MICRO',
    target_user_name: 'jdoe', source_address: '192.0.2.10', source_port_number: 51000, action: 'LOGON', action_result: 'SUCCESS', mfa_used: true,
  });
  assert.ok(auth.notes.some((n) => n.code === 'not-a-field' && n.field === 'notAField$'));
  assert.equal(flow.normalized.destination_port, 443);
  assert.equal(flow.normalized.flow_action, 'FW_BLOCKED');
  // SANITIZE_ALL only touches top-level fields, so "N/A" stays inside event_metadata.
  assert.deepEqual(flow.normalized.event_metadata, { record: [{ key: 'rule', value: 'N/A' }] });
  assert.equal(expectedShape(flow).extractor_path, 'ACME_GW_JSON_PARENT > ACME_GW_JSON_CHILD_NETFLOW');
});

test('enums take names in any case or numbers; anything else fails the event', () => {
  const base = '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=av\n!SCHEMA=scwx.antivirus\nfileHash$.sha1$ = "abc"\nfileHash$.crc$ = "x"\n';
  const [r] = runParsers([{ name: 'X_AV', text: `${base}actionTaken$ = " Deleted "\nthreatType$ = 2\nthreatCategory$ = "3"` }], ['av event']);
  assert.equal(r.normalized.action_taken, 'DELETED');
  assert.equal(r.normalized.threat_type, 'FILE');
  assert.equal(r.normalized.threat_category, 'VIRUS');
  assert.ok(r.notes.some((n) => n.code === 'sub-field'));
  assert.deepEqual(r.normalized.file_hash, { sha1: 'abc' });
  const [bad] = runParsers([{ name: 'X_AV', text: `${base}actionTaken$ = "Removed"` }], ['av event']);
  assert.match(bad.error, /not a Antivirus.ActionTaken name or number/);
  assert.equal(bad.normalized, null);
});

test('integers, booleans and time follow the engine', () => {
  const t = '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=x\n!SCHEMA=scwx.netflow\nsourcePort$ = " 88 "\ndestinationPort$ = "1.5"\ntxByteCount$ = "abc"\nrxByteCount$ = "-5"\nprotocol$ = 99999999999\nstartTimestampUsec$ = DATETIME("2026-10-07 22:00:00", "2006-01-02 15:04:05") + 1000000';
  const [r] = runParsers([{ name: 'A_B', text: t }], ['x']);
  assert.equal(r.normalized.source_port, 88);
  assert.equal(r.normalized.destination_port, 1);
  assert.equal(r.normalized.tx_byte_count, undefined);
  assert.equal(r.normalized.rx_byte_count, 18446744073709551616 - 5);
  assert.equal(r.normalized.protocol, 1215752191);
  assert.equal(r.normalized.start_timestamp_usec, Date.UTC(2026, 9, 7, 22, 0, 1) * 1000);
  const b = '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=x\n!SCHEMA=scwx.auth\nmfaUsed$ = "no"';
  assert.equal(runParsers([{ name: 'A_B', text: b }], ['x'])[0].normalized.mfa_used, true);
  assert.equal(runParsers([{ name: 'A_B', text: b.replace('"no"', '" FALSE "') }], ['x'])[0].normalized.mfa_used, false);
});

test('TRIM_ALL takes the brackets off STRING() of a list in a top-level field', () => {
  const t = '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=x\n!SCHEMA=scwx.auth\ntargetUserName$ = STRING(["a", "b"])\nuserDisplayName$ = STRING(["a"])\nr.key$ = "k"\nr.value$ = STRING(["a", "b"])\neventMetadata$.record$ = [r]';
  const [r] = runParsers([{ name: 'A_B', text: t }], ['x']);
  assert.equal(r.normalized.target_user_name, '"a","b"');
  assert.equal(r.normalized.user_display_name, '"a"');
  assert.equal(r.normalized.event_metadata.record[0].value, '["a","b"]');
  assert.ok(r.notes.some((n) => n.code === 'trim-braces' && n.field === 'target_user_name'));
  assert.equal(runParsers([{ name: 'A_B', text: t.replace('!SCHEMA=scwx.auth', '!SCHEMA=scwx.auth\n!TRIMALLOFF') }], ['x'])[0].normalized.target_user_name, '["a","b"]');
});

test('the Auth schema stores Auth0 log type codes in event_metadata as they are', () => {
  // The engine did this for all 104 codes it replaced with their descriptions in October 2026
  // (checked on the engine, 2026-12-31).
  const t = '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=x\n!SCHEMA=scwx.auth\na.key$ = "type"\na.value$ = "f"\nb.key$ = "other"\nb.value$ = "FS"\neventMetadata$.record$ = [a, b]';
  const [r] = runParsers([{ name: 'A_B', text: t }], ['x']);
  assert.deepEqual(r.normalized.event_metadata.record.map((x) => x.value), ['f', 'FS']);
});

test('the docs\' append pattern fails until the list exists', () => {
  const t = '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=x\n!SCHEMA=scwx.nids\nr.key$ = "k"\nr.value$ = "v"\neventMetadata$.record$ = eventMetadata$.record$ + [r]';
  const [bad] = runParsers([{ name: 'A_B', text: t }], ['x']);
  assert.match(bad.error, /variable does not exist: eventMetadata\$\.record\$/);
  const [good] = runParsers([{ name: 'A_B', text: t.replace('eventMetadata$.record$ = eventMetadata$.record$ + [r]', 'eventMetadata$.record$ = [r]\neventMetadata$.record$ = eventMetadata$.record$ + [r]') }], ['x']);
  assert.equal(good.normalized.event_metadata.record.length, 2);
});

test('captures keep every match, and an unset variable fails the event', () => {
  const t = '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=x\n!SCHEMA=scwx.auth\nm = originalData$|n=(\\d)\ntargetUserName$ = m[1]\nmiss = originalData$|zzz(\\d)\nsourceUserName$ = IF miss[1] != "" THEN "hit" ELSE "miss"';
  const [r] = runParsers([{ name: 'A_B', text: t }], ['x n=1 n=2 n=3']);
  assert.equal(r.normalized.target_user_name, '1,2,3');
  assert.equal(r.normalized.source_user_name, 'miss');
  const [cmp] = runParsers([{ name: 'A_B', text: t + '\nauthSystem$ = IF miss != NULL THEN "a" ELSE "b"' }], ['x n=1']);
  assert.match(cmp.error, /cannot convert regex to string/);
  const [unset] = runParsers([{ name: 'A_B', text: '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=x\n!SCHEMA=scwx.auth\ntargetUserName$ = nothing' }], ['x']);
  assert.match(unset.error, /variable does not exist: nothing/);
  const [indexed] = runParsers([{ name: 'A_B', text: '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=x\n!SCHEMA=scwx.auth\nacct = originalData$|user=(\\S+)\nname = acct[1]|^(\\w+)\ntargetUserName$ = name[1]' }], ['x user=alice$']);
  assert.equal(indexed.normalized.target_user_name, 'alice');
});

test('TRIM_ALL removes one enclosing pair; TRIM removes them all', () => {
  const t = '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=x\n!SCHEMA=scwx.auth\ntargetUserName$ = " {jdoe} "\nsourceUserName$ = "((a))"\nauthSystem$ = TRIM("[\\"a\\"]")\nuserAgent$ = "a}"';
  const [r] = runParsers([{ name: 'A_B', text: t }], ['x']);
  assert.equal(r.normalized.target_user_name, 'jdoe');
  assert.equal(r.normalized.source_user_name, '(a)');
  assert.equal(r.normalized.auth_system, 'a');
  assert.equal(r.normalized.user_agent, 'a}');
});

test('!SCHEMA can list several schemas', () => {
  const t = '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=x\n!SCHEMA=scwx.auth,scwx.cloudaudit\ntargetUserName$ = "u"\nuserName$ = "v"';
  const [r] = runParsers([{ name: 'A_B', text: t }], ['x']);
  assert.equal(r.normalized.target_user_name, 'u');
  assert.equal(r.also[0].schema, 'scwx.cloudaudit');
  assert.equal(r.also[0].normalized.user_name, 'v');
  // A field of the other schema isn't one to warn about; a field of neither is.
  const notes = runParsers([{ name: 'A_B', text: `${t}\nnoSuchField$ = "z"` }], ['x'])[0].notes.filter((n) => n.code === 'not-a-field').map((n) => n.field);
  assert.deepEqual(notes, ['noSuchField$', 'noSuchField$']);
  // The lint checks a field against each listed schema that has it, enum values included: FAILED
  // is a Thirdparty action, not an Auth one, so only the Auth record fails.
  const lint = (body) => lintParsers([{ name: 'A_B', text: `!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=x\n!SCHEMA=scwx.thirdpartyalert,scwx.auth\n${body}` }]).problems;
  assert.deepEqual(lint('targetUserName$ = "u"\ntitle$ = "t"').filter((p) => p.code === 'not-a-field'), []);
  assert.deepEqual(lint('action$ = "FAILED"').filter((p) => p.code === 'enum').map((p) => p.message.split(':')[0] + ':' + /Auth\.Action|Thirdparty\.Action/.exec(p.message)[0]), ['action$:Auth.Action']);
  assert.deepEqual(lint('action$ = 1').filter((p) => p.code === 'enum'), []);
  assert.equal(lint('noSuchField$ = "z"').filter((p) => p.code === 'not-a-field').length, 1);
});

test('TRIM_ALL strips braces unless !TRIMALLOFF', () => {
  const base = '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=x\n!SCHEMA=scwx.auth\ntargetUserName$ = "  {jdoe}  "';
  const [on] = runParsers([{ name: 'A_B', text: base }], ['x']);
  assert.equal(on.normalized.target_user_name, '  jdoe  '.trim());
  assert.ok(on.notes.some((n) => n.code === 'trim-braces'));
  const [off] = runParsers([{ name: 'A_B', text: base.replace('!SCHEMA', '!TRIMALLOFF\n!SCHEMA') }], ['x']);
  assert.equal(off.normalized.target_user_name, '  {jdoe}  ');
});

test('SANITIZE_ALL can be turned off', () => {
  const t = '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=x\n!SCHEMA=scwx.auth\ntargetUserName$ = "N/A"';
  assert.equal(runParsers([{ name: 'A_B', text: t }], ['x'])[0].normalized.target_user_name, undefined);
  assert.equal(runParsers([{ name: 'A_B', text: t.replace('!SCHEMA', '!SANITIZEALLOFF\n!SCHEMA') }], ['x'])[0].normalized.target_user_name, 'N/A');
});

test('reports runtime errors with the parser and line, and keeps the line generic', () => {
  const t = '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=x\n!SCHEMA=scwx.auth\n\nn = INT("abc", 10)';
  const [r] = runParsers([{ name: 'A_B', text: t }], ['x']);
  assert.match(r.error, /^A_B line 5: INT could not read/);
  assert.equal(r.schema, 'scwx.generic');
});

test('warns when two top-level parsers match the same line', () => {
  const a = { name: 'A_ONE', text: '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=hello\n!SCHEMA=scwx.auth\nauthSystem$ = "a"' };
  const b = { name: 'B_TWO', text: '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=hel+o\n!SCHEMA=scwx.auth\nauthSystem$ = "b"' };
  const [r] = runParsers([a, b], ['hello world']);
  assert.ok(r.notes.some((n) => n.code === 'overlap'));
});

test('!IMPORT runs a shared parser inline and !IMPORTONLY parsers never match', () => {
  const lib = { name: 'SHARED_FIELDS', text: '!IMPORTONLY\nauthSystem$ = "shared"' };
  const main = { name: 'MAIN_AUTH', text: '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=x\n!SCHEMA=scwx.auth\n!IMPORT=SHARED_FIELDS\ntargetUserName$ = "u"' };
  const [r] = runParsers([lib, main], ['x']);
  assert.equal(r.extractor_path, 'MAIN_AUTH');
  assert.equal(r.normalized.auth_system, 'shared');
});

test('the syslog header comes off for `message`', () => {
  assert.equal(splitSyslog('<134>Oct  8 09:14:22 vpn01 acmevpn[2211]: hello').body, 'acmevpn[2211]: hello');
  assert.equal(splitSyslog('<34>1 2026-10-07T22:14:15.003Z host01 su - ID47 - msg').body, 'su - ID47 - msg');
  assert.equal(splitSyslog('Aug 21 12:12:20 192.0.2.254 1 1566000000.000000000 IDOFDEVICE flows').body, '1 1566000000.000000000 IDOFDEVICE flows');
  assert.equal(splitSyslog('{"a":1}'), null);
});

// What Run Test gave for each line in a lab tenant.
test('in Run Test the root parser only takes a plain BSD header off the line', () => {
  const t = '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=zzprobe\n!SCHEMA=scwx.nids\nr1.key$ = "message"\nr1.value$ = message\nr2.key$ = "sensorId"\nr2.value$ = sensorId$\neventMetadata$.record$ = [r1, r2]';
  const lines = [
    '<134>Oct 14 01:02:03 probe.example.com zzprobe hello',
    'Oct 14 01:02:03 probe.example.com zzprobe hello',
    '<134>1 2026-10-14T01:02:03Z probe.example.com app - - - zzprobe hello',
    'Oct 14 01:02:03 relay.example.com Oct 14 01:02:03 probe.example.com zzprobe hello',
    '2026-10-14T01:02:03Z probe.example.com zzprobe hello',
  ];
  const now = '2026-10-14T03:00:00Z';
  const syslog = Date.UTC(2026, 9, 14, 1, 2, 3) * 1000;
  const got = runParsers([{ name: 'A_B', text: t }], lines, { now }).map((r) => [r.normalized.event_metadata.record.map((x) => x.value), r.normalized.sensor_id, r.normalized.event_time_usec]);
  assert.deepEqual(got, [
    [[lines[0], undefined], undefined, Date.parse(now) * 1000],
    [['zzprobe hello', 'probe.example.com'], 'probe.example.com', syslog],
    [[lines[2], undefined], undefined, Date.parse(now) * 1000],
    [['zzprobe hello', 'probe.example.com'], 'probe.example.com', syslog],
    [[lines[4], undefined], undefined, Date.parse(now) * 1000],
  ]);
});

// What Run Test gave for each line in a lab tenant, with its ingest time as now. The stored
// event time is the same as before; only what the parser can read changed.
test('with no plain BSD header, eventTimeUsec$ starts as the ingest time in microseconds', () => {
  const t = '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=psr3e\n!SCHEMA=scwx.nids\nr1.key$ = "s"\nr1.value$ = STRING(eventTimeUsec$)\nr2.key$ = "l"\nr2.value$ = STRING([eventTimeUsec$])\nr3.key$ = "p"\nr3.value$ = STRING([eventTimeUsec$ + 0])\neventMetadata$.record$ = [r1, r2, r3]';
  const lines = [
    'psr3e {"a":1}',
    '<134>Oct 14 01:02:03 probe.example.com psr3e hello',
    'Oct 14 01:02:03 probe.example.com psr3e hello',
    '<134>1 2026-10-14T01:02:03Z probe.example.com app - - - psr3e hello',
    '2026-10-14T01:02:03Z probe.example.com psr3e hello',
    'Oct 14 01:02:03 relay.example.com Oct 14 01:02:03 probe.example.com psr3e hello',
  ];
  const now = '2026-10-13T23:31:23Z';
  const ingest = Date.parse(now) * 1000;
  const syslog = Date.UTC(2026, 9, 14, 1, 2, 3) * 1000;
  const r = runParsers([{ name: 'A_B', text: t }], lines, { now });
  const got = r.map((x) => [x.normalized.event_metadata.record.map((y) => y.value), x.normalized.event_time_usec]);
  const fromIngest = [[String(ingest), `[${ingest}]`, `[${ingest}]`], ingest];
  // The header time is 1.5 hours ahead of ingest, so the engine moves it back 2 hours.
  const fromHeader = [['2026-10-14 01:02:03 +0000 UTC', '[{}]', `[${syslog}]`], syslog - 2 * 3600e6];
  assert.deepEqual(got, [fromIngest, fromIngest, fromHeader, fromIngest, fromIngest, fromHeader]);
  // The parser never set a time, so the note about the ingest time stays.
  assert.ok(r[0].notes.some((n) => n.code === 'ingest-time'));
  assert.ok(!r[2].notes.some((n) => n.code === 'ingest-time'));
});

// What the engine stored for each record value in a lab tenant.
test('a number joined to text or stored in a string field is written like Go\'s FormatFloat with -1 precision', () => {
  const big = `(1000000000000000000 / 1)${' * 1000000000000000000'.repeat(16)}`;
  const tiny = `(1 / 1000000000000000000)${' / 1000000000000000000'.repeat(16)}`;
  const rows = [
  ['9223372036854775807', '9223372036854776000'],
  ['9007199254740993', '9007199254740992'],
  ['9223372036854775807 + 0', '9223372036854776000'],
  ['9223372036854775807 + 1', '9223372036854776000'],
  ['9223372036854775807 - 1', '9223372036854776000'],
  ['-9223372036854775807 - 2', '-9223372036854776000'],
  ['-9223372036854775808', '-9223372036854776000'],
  ['9007199254740993 * 1', '9007199254740992'],
  ['3037000500 * 3037000500', '9223372037000250000'],
  ['4611686018427387904 * 2', '9223372036854776000'],
  ['1000000000000 * 1000000000', '1000000000000000000000'],
  ['4611686018427387903 * 2', '9223372036854776000'],
  ['3037000499 * 3037000499', '9223372030926249000'],
  ['9007199254740993 + 2', '9007199254740994'],
  ['(6 / 2) * 3074457345618258603', '9223372036854776000'],
  ['(1000000000000 / 1) * 1000000000', '1000000000000000000000'],
  ['LENGTH("abc") * 3074457345618258603', '9223372036854776000'],
  ['9223372036854775807 % 10', '-8'],
  ['9007199254740993 % 10', '2'],
  ['-9223372036854775807 - 1 - 1', '-9223372036854776000'],
  ['INT("9223372036854775807", 10)', '9223372036854776000'],
  ['INT("9007199254740993", 10) + 0', '9007199254740992'],
  ['9007199254740993 / 1', '9007199254740992'],
  ['9223372036854775807 * 1', '9223372036854776000'],
  ['-9223372036854775807 * 2', '-18446744073709552000'],
  ['2147483647 * 2147483647', '4611686014132420600'],
  ['9007199254740993 - 0', '9007199254740992'],
  ['123456789012345678 + 0', '123456789012345680'],
  ['123456789012345678 * 1', '123456789012345680'],
  ['123456789012345678 - 1', '123456789012345680'],
  ['123456789012345678 * 2', '246913578024691360'],
  ['123456789012345678', '123456789012345680'],
  ['-123456789012345678', '-123456789012345680'],
  ['-9223372036854775807 - 1', '-9223372036854776000'],
  ['INT("-9223372036854775808", 10)', '-9223372036854776000'],
  ['123456789012345678 % 1000', '680'],
  ['-1 * 9223372036854775807 * 2', '-18446744073709552000'],
  ['9223372036854775807 * -1', '-9223372036854776000'],
  ['4611686018427387904 * -2', '-9223372036854776000'],
  ['1000000000000 * -1000000000', '-1000000000000000000000'],
  ['9223372036854775807 + 9223372036854775807', '18446744073709552000'],
  ['1 / 3', '0.3333333333333333'],
  ['2 / 3', '0.6666666666666666'],
  ['1 / 10000000', '0.0000001'],
  ['0 / -1', '-0'],
  ['1 / 1000000000000000000', '0.000000000000000001'],
  ['(1 / 1000000000000000000) / 1000000000000000000', '0.0000000000000000000000000000000000010000000000000001'],
  ['(1000000000000000000 / 1) * 1000000000000000000', '1000000000000000000000000000000000000'],
  ['(1 / 10) + (2 / 10)', '0.30000000000000004'],
  ['-1 / 3', '-0.3333333333333333'],
  ['-1 / 10000000', '-0.0000001'],
  ['4 / 2', '2'],
  ['(3 / 2) * 1000000000000', '1500000000000'],
  ['123456789 / 1000', '123456.789'],
  ['1 / 1024', '0.0009765625'],
  ['(100000000000 / 1) * 1000000000', '100000000000000000000'],
  ['9007199254740992 / 1', '9007199254740992'],
  ['9223372036854775807 / 1', '9223372036854776000'],
  ['JSON("{\\"a\\":1e-7}")["$.a"]', '0.0000001'],
  ['JSON("{\\"a\\":1e21}")["$.a"]', '1000000000000000000000'],
  ['JSON("{\\"a\\":12345678901234567890}")["$.a"]', '12345678901234567000'],
  ['JSON("{\\"a\\":5}")["$.a"]', '5'],
  ['JSON("{\\"a\\":-0.0}")["$.a"]', '-0'],
  ['1 / 7', '0.14285714285714285'],
  ['(1 / 1000000) * 1', '0.000001'],
  ['1 / 100000', '0.00001'],
  ['(-3 / 2) * 1000000000000000000000', '-1500000000000000000000'],
  ['"a" + (1 / 10000000)', 'a0.0000001'],
  ['"a" + 9223372036854775807', 'a9223372036854776000'],
  ['"a" + ((1000000000000 / 1) * 1000000000)', 'a1000000000000000000000'],
  ['"a" + (0 / -1)', 'a-0'],
  ['"a" + (3 / 2)', 'a1.5'],
  ['"a" + 9007199254740993', 'a9007199254740992'],
  ['"a" + 123456789012345678', 'a123456789012345680'],
  ['REPLACE(1 / 10000000, "x", "y")', '0.0000001'],
  ['[9223372036854775807] + "a"', '9223372036854776000,a'],
  ['"a" + 1000000', 'a1000000'],
  ['"a" + (100000000000000000000 / 1)', 'a100000000000000000000'],
  ['"a" + (1 / 1000000)', 'a0.000001'],
  ['"a" + (1 / 3)', 'a0.3333333333333333'],
  ['CONTAINS(9007199254740993, "992")', 'true'],
  ['REPLACE(0 / -1, "x", "y")', '-0'],
  ['"a" + ((1000000000000 / 1) * -1000000000000000000000)', 'a-1000000000000000000000000000000000'],
  ['"a" + 0', 'a0'],
  ['"a" + -5', 'a-5'],
  ['"a" + (1 / 100000000000000000000)', 'a0.00000000000000000001'],
    [big, `1${'0'.repeat(306)}`],
    [tiny, `0.${'0'.repeat(305)}10000000000000003`],
  ];
  const recs = rows.map(([expr], i) => `r${i}.key$ = "k${i}"\nr${i}.value$ = ${expr}`).join('\n');
  const t = `!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=x\n!SCHEMA=scwx.nids\n${recs}\neventMetadata$.record$ = [${rows.map((_, i) => `r${i}`).join(', ')}]`;
  const [r] = runParsers([{ name: 'A_B', text: t }], ['x']);
  assert.equal(r.error, undefined);
  const got = new Map(r.normalized.event_metadata.record.map((x) => [x.key, x.value]));
  rows.forEach(([expr, want], i) => assert.equal(got.get(`k${i}`), want, expr));
});

// What Run Test stored in a lab tenant. A record whose DATETIME member comes first is empty;
// once in nine runs the engine also dropped the member set before it, so that case isn't here.
test('a DATETIME key or value in a record stops the engine reading that record', () => {
  const t = `!CONFIRMWITH=PATTERN
!CONFIRMSTRING=zq4
!SCHEMA=scwx.nids
t = DATETIME("2026-10-14T01:02:03Z", "2006-01-02T15:04:05Z07:00")
r0.key$ = "val"
r0.value$ = t
r1.key$ = "list"
r1.value$ = [t, "x"]
r2.key$ = t
r2.value$ = "keyt"
r3.key$ = "str"
r3.value$ = STRING(t)
r4.key$ = "listone"
r4.value$ = [t]
r5.value$ = t
r5.key$ = "k3"
r6.key$ = "plus"
r6.value$ = t + 0
r7.key$ = "after"
r7.value$ = "after"
eventMetadata$.record$ = [r0, r1, r2, r3, r4, r5, r6, r7]`;
  const [r] = runParsers([{ name: 'A_B', text: t }], ['zq4 a']);
  assert.deepEqual(r.normalized.event_metadata.record, [
    { key: 'val' }, { key: 'list' }, {}, { key: 'str', value: '2026-10-14 01:02:03 +0000 UTC' }, { key: 'listone' }, {},
    { key: 'plus', value: '1791939723000000' }, { key: 'after', value: 'after' },
  ]);
  assert.equal(r.notes.filter((n) => n.code === 'time-in-record').length, 5);
});

test('Go regex translation and RE2 checks', () => {
  assert.equal(compileGo('(?P<user>\\w+)@').exec('jdoe@example.com').groups.user, 'jdoe');
  assert.ok(compileGo('(?i)error').test('ERROR'));
  assert.ok(compileGo('\\Aabc\\z').test('abc'));
  assert.ok(compileGo('[[:digit:]]+').test('42'));
  assert.ok(compileGo('\\%ASA').test('%ASA'));
  assert.ok(!compileGo('a.c').test('a\nc'));
  assert.ok(compileGo('(?s)a.c').test('a\nc'));
  assert.ok(compileGo('\\{.*}$').test('x {"a":1}'));
  assert.equal(groupCount('(a)(?P<b>b)(?:c)'), 2);
  const bad = (p) => checkRe2(p).filter((x) => x.level === 'error').map((x) => x.message).join(' ');
  assert.match(bad('foo(?=bar)'), /lookahead/);
  assert.match(bad('(a)\\1'), /backreference/);
  assert.match(bad('a{1001}'), /1000/);
  assert.match(bad('a++'), /possessive/);
  assert.equal(bad('\\\\1'), '');
  assert.ok(checkRe2('(a+)+$').some((x) => x.level === 'warning'));
});

test('statement parsing reports problems with line numbers', () => {
  const s = parseScript('!CONFIRMWITH=PATTERN\n!NOPE=1\nx = IF a THEN b\n# comment\ny = 1');
  assert.deepEqual(s.problems.map((p) => [p.line, p.code]), [[2, 'unknown-directive'], [3, 'syntax']]);
  assert.equal(s.statements.length, 1);
});

// Engine behaviors checked with Run Test in a lab tenant.
const NOW = '2026-10-14T00:00:00Z';

test('enum fields set to their zero value are left out, except Auth logon_type', () => {
  const t = '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=x\n!SCHEMA=scwx.auth\naction$ = "UNCLASSIFIED"\nactionResult$ = 0\nlogonType$ = "SYSTEMONLY"\ntargetUserName$ = "u"';
  const [r] = runParsers([{ name: 'A_B', text: t }], ['x'], { now: NOW });
  assert.equal(r.normalized.action, undefined);
  assert.equal(r.normalized.action_result, undefined);
  assert.equal(r.normalized.logon_type, 'SYSTEMONLY');
  assert.ok(r.notes.some((n) => n.code === 'enum-zero' && n.field === 'action'));
  const [av] = runParsers([{ name: 'A_B', text: '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=x\n!SCHEMA=scwx.antivirus\nthreatType$ = "UNKNOWN_THREATTYPE"\nactionTaken$ = "DELETED"' }], ['x'], { now: NOW });
  assert.equal(av.normalized.threat_type, undefined);
  assert.equal(av.normalized.action_taken, 'DELETED');
});

test('the engine stores a few fields the docs\' tables leave out, only in their schemas', () => {
  const head = (schema) => `!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=x\n!SCHEMA=${schema}\n`;
  const [av] = runParsers([{ name: 'A_B', text: `${head('scwx.antivirus')}eventType$ = "Threat_Event"\nsensorVersion$ = "9.9"\nsourceAddress$ = "192.0.2.1"\nfooBar$ = "fb"\nthreatName$ = "t"` }], ['x'], { now: NOW });
  assert.deepEqual([av.normalized.event_type, av.normalized.sensor_version, av.normalized.source_address], ['Threat_Event', '9.9', '192.0.2.1']);
  assert.ok(av.notes.some((n) => n.code === 'not-a-field' && n.field === 'fooBar$'));
  const [mgmt] = runParsers([{ name: 'A_B', text: `${head('scwx.managementevent')}sourceAddress$ = "192.0.2.1"\neventType$ = "et"\noperation$ = "op"` }], ['x'], { now: NOW });
  assert.equal(mgmt.normalized.source_address, '192.0.2.1');
  assert.equal(mgmt.normalized.event_type, undefined);
  // A variable isn't mapped just because it is named like a field: Auth has no event_type.
  const [auth] = runParsers([{ name: 'A_B', text: `${head('scwx.auth')}eventType$ = "et"\nhostId$ = "h"` }], ['x'], { now: NOW });
  assert.equal(auth.normalized.event_type, undefined);
});

test('a DATETIME value in a top-level string field fails the parser', () => {
  const head = '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=ZZPROBER5E\n!SCHEMA=scwx.thirdpartyalert\n\nt = DATETIME("2026-10-14T01:02:03Z", "2006-01-02T15:04:05Z07:00")\nsummary$ = "ok"\n';
  const [bad] = runParsers([{ name: 'P', text: `${head}title$ = t` }], ['ZZPROBER5E line'], { now: NOW });
  assert.match(bad.error, /title: cannot convert time to string/);
  assert.equal(bad.normalized, null);
  const [ok] = runParsers([{ name: 'P', text: `${head}title$ = STRING(t)` }], ['ZZPROBER5E line'], { now: NOW });
  assert.equal(ok.normalized.title, '2026-10-14 01:02:03 +0000 UTC');
  // The same goes for a repeated string field, with the value alone or in a list.
  const email = head.replace('scwx.thirdpartyalert', 'scwx.email').replace('summary$', 'subject$');
  for (const set of ['fromEmailAddress$ = t', 'fromEmailAddress$ = [t]']) {
    assert.match(runParsers([{ name: 'P', text: email + set }], ['ZZPROBER5E line'], { now: NOW })[0].error, /from_email_address(\[0\])?: cannot convert time to string/, set);
  }
});

test('a single value in a repeated field goes through SANITIZE_ALL and TRIM_ALL; list items don\'t', () => {
  // What the engine stored in a lab tenant for each set of flags.
  const head = '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=ZZPROBER5E\n!SCHEMA=scwx.email\n';
  const run1 = (flags, body) => {
    const r = runParsers([{ name: 'P', text: `${head}${flags}\nsubject$ = "s"\n${body}` }], ['ZZPROBER5E line'], { now: NOW })[0].normalized;
    return Object.fromEntries(Object.entries(r).filter(([k]) => k.endsWith('_email_address')));
  };
  const empty = 'fromEmailAddress$ = ""\ntoEmailAddress$ = ["a@example.com", "", "b@example.com"]\nccEmailAddress$ = [""]\nbccEmailAddress$ = "N/A"';
  assert.deepEqual(run1('', empty), { to_email_address: ['a@example.com', '', 'b@example.com'], cc_email_address: [''] });
  assert.deepEqual(run1('!SANITIZEALLOFF', empty), { from_email_address: [''], to_email_address: ['a@example.com', '', 'b@example.com'], cc_email_address: [''], bcc_email_address: ['N/A'] });
  const brackets = 'fromEmailAddress$ = "<a@example.com>"\ntoEmailAddress$ = ["<b@example.com>"]\nccEmailAddress$ = " c@example.com "\nbccEmailAddress$ = [" d@example.com "]';
  assert.deepEqual(run1('', brackets), { from_email_address: ['a@example.com'], to_email_address: ['<b@example.com>'], cc_email_address: ['c@example.com'], bcc_email_address: [' d@example.com '] });
  assert.deepEqual(run1('!TRIMALLOFF', brackets), { from_email_address: ['<a@example.com>'], to_email_address: ['<b@example.com>'], cc_email_address: [' c@example.com '], bcc_email_address: [' d@example.com '] });
});

test('the generic schema stores sensorVersion$ as sensor_version', () => {
  const [r] = runParsers([{ name: 'REPRO_GENERIC', text: '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=ZZREPRO\n!SCHEMA=scwx.generic\n\nsensorType$ = "Repro"\nsensorVersion$ = "1.2.3"' }], ['ZZREPRO generic sensor version'], { now: NOW });
  assert.equal(r.normalized.sensor_type, 'Repro');
  assert.equal(r.normalized.sensor_version, '1.2.3');
});

test('a string field stores the value JSON() returned as its JSON, and an object the way STRING() writes it, alone or joined to text', () => {
  // What the engine stored for each field, with and without !TRIMALLOFF, 2026-12-31.
  const code = `!CONFIRMWITH=PATTERN
!CONFIRMSTRING=ZZPROBER5C
!SCHEMA=scwx.thirdpartyalert
m = originalData$|^ZZPROBER5C (?P<j>\\{.*\\}) (?P<c>CEF:.*)$
j = JSON(m["j"])
p = j["$.d"]
c = CEF(m["c"])
k = JSON("5")
r.b$ = "<r>"
r.a$ = NULL
title$ = j
summary$ = "pre-" + j
alertCategory$ = p
vendor$ = c
subProvider$ = "pre-" + k
providerVersion$ = k
ontology$ = r
domainName$ = j["$.c"]
confidence$ = j["$.e"]
actionReason$ = "pre-" + j["$.e"]
logType$ = "pre-" + p
provider$ = "pre-" + c
sessionId$ = "pre-" + r
status$ = "pre-" + j["$.c"]`;
  const line = 'ZZPROBER5C {"b":"<x>&","a":null,"c":[1,null,"y<"],"d":{"z":1,"y":true,"x":null,"w":"q>"},"e":{}} CEF:0|V<|P|1|100|N|5|src=192.0.2.1 msg=a<b>&c act=x';
  const want = {
    title: '{"a":null,"b":"\\u003cx\\u003e\\u0026","c":[1,null,"y\\u003c"],"d":{"w":"q\\u003e","x":null,"y":true,"z":1},"e":{}}',
    summary: 'pre-{"a":null,"b":"\\u003cx\\u003e\\u0026","c":[1,null,"y\\u003c"],"d":{"w":"q\\u003e","x":null,"y":true,"z":1},"e":{}}',
    alert_category: '{"w":"q\\u003e","x":0,"y":true,"z":1}',
    vendor: '{"0":"CEF:0","1":"V\\u003c","2":"P","3":"1","4":"100","5":"N","6":"5","act":"x","msg":"a\\u003cb\\u003e\\u0026c","src":"192.0.2.1"}',
    sub_provider: 'pre-5',
    provider_version: '5',
    ontology: '{"a$":0,"b$":"\\u003cr\\u003e"}',
    domain_name: '1,,y<',
    confidence: '{}',
    action_reason: 'pre-{}',
    log_type: 'pre-{"w":"q\\u003e","x":0,"y":true,"z":1}',
    provider: 'pre-{"0":"CEF:0","1":"V\\u003c","2":"P","3":"1","4":"100","5":"N","6":"5","act":"x","msg":"a\\u003cb\\u003e\\u0026c","src":"192.0.2.1"}',
    session_id: 'pre-{"a$":0,"b$":"\\u003cr\\u003e"}',
    // An array part joined to text adds as a list, so the string field joins its items.
    status: 'pre-,1,,y<',
  };
  for (const trim of ['!TRIMALLOFF\n', '']) {
    const [r] = runParsers([{ name: 'P', text: trim + code }], [line], { now: NOW });
    // With TRIM_ALL on, the engine also took the <> off the member of the record stored in
    // ontology$. sessionId$ keeps them: it became text before TRIM_ALL ran.
    const w = trim ? want : { ...want, ontology: '{"a$":0,"b$":"r"}' };
    assert.deepEqual(Object.fromEntries(Object.keys(w).map((k) => [k, r.normalized[k]])), w, trim || 'TRIM_ALL on');
  }
});

test('with TRIM_ALL on, a record in a string field has its text members trimmed, and nothing deeper', () => {
  // What the engine stored in a lab tenant.
  const run1 = (flags, body) => runParsers([{ name: 'P', text: `!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=ZZPROBER6E\n!SCHEMA=scwx.thirdpartyalert\n${flags}\nsummary$ = "ok"\n${body}` }], ['ZZPROBER6E line'], { now: NOW })[0].normalized.ontology;
  assert.equal(run1('', 'r.a.b$ = " <x> "\nr.c$ = " (y) "\nontology$ = r'), '{"a":{"b$":" \\u003cx\\u003e "},"c$":"y"}');
  assert.equal(run1('', 'r.l$ = [" <x> "]\nr.n$ = "N/A"\nr.s$ = " s "\nontology$ = r'), '{"l$":[" \\u003cx\\u003e "],"n$":"N/A","s$":"s"}');
  assert.equal(run1('!TRIMALLOFF', 'r.l$ = [" <x> "]\nr.n$ = "N/A"\nr.s$ = " s "\nontology$ = r'), '{"l$":[" \\u003cx\\u003e "],"n$":"N/A","s$":" s "}');
});

test('a record list takes a CEF object with the record\'s sub-fields set on it', () => {
  // The engine stored the key and value and dropped the CEF keys, and r kept them (checked in a
  // lab tenant).
  const [r] = runParsers([{ name: 'P', text: '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=ZZPROBER5E\n!SCHEMA=scwx.thirdpartyalert\nr = CEF("CEF:0|V|P|1|100|N|5|a=b")\nr.key$ = "k"\nr.value$ = "v"\nadditionalData$.record$ = [r]\ntitle$ = r["a"]' }], ['ZZPROBER5E line'], { now: NOW });
  assert.deepEqual(r.normalized.additional_data, { record: [{ key: 'k', value: 'v' }] });
  assert.equal(r.normalized.title, 'b');
});

test('the event time settles like the engine: the ingest time when missing, a future time moved back or replaced', () => {
  const t = '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=pss\n!SCHEMA=scwx.auth\njson = JSON(originalData$)\neventTimeUsec$ = DATETIME(json["$.ts"], "2006-01-02T15:04:05Z07:00")\ntargetUserName$ = "u"';
  const N = Date.parse(NOW) * 1000;
  const at = (s) => `{"pss":1,"ts":"${new Date(Date.parse(NOW) + s * 1000).toISOString().replace('.000', '')}"}`;
  // Seconds ahead of ingest, and where the engine put each one in a lab tenant.
  const cases = [[-600, -600], [282, 0], [602, -2998], [882, -2718], [4182, 0], [7182, -18], [86382, -18], [88182, 0]];
  const r = runParsers([{ name: 'A_B', text: t }], ['{"pss":1}', '{"pss":1,"ts":"garbage"}', ...cases.map(([s]) => at(s))], { now: NOW });
  assert.deepEqual(r.map((x) => (x.normalized.event_time_usec - N) / 1e6), [0, 0, ...cases.map(([, want]) => want)]);
  assert.ok(r[0].notes.some((n) => n.code === 'ingest-time'));
  assert.ok(r[5].notes.some((n) => n.code === 'future-time' && /moves it back 1 hour/.test(n.message)));
  assert.ok(r[6].notes.some((n) => n.code === 'future-time' && /ingest time instead/.test(n.message)));
  // The same applies to the time the root parser reads from a BSD header.
  const [hdr] = runParsers([{ name: 'A_B', text: '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=pss\n!SCHEMA=scwx.auth\ntargetUserName$ = "u"' }], ['Oct 14 23:30:00 h01 app: pss'], { now: NOW });
  assert.equal(hdr.normalized.event_time_usec, Date.UTC(2026, 9, 13, 23, 30) * 1000);
});

test('with TRIM_ALL on, an object in a string field has its text members trimmed, header fields included', () => {
  // What the engine stored in a lab tenant.
  const run1 = (flags, body) => runParsers([{ name: 'P', text: `!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=ZZPROBER7E\n!SCHEMA=scwx.thirdpartyalert\n${flags}\nsummary$ = "ok"\n${body}` }], ['ZZPROBER7E line'], { now: NOW })[0].normalized.ontology;
  const cef = 'c = CEF("CEF:0|<V>|P|1|100|N|5|a=<b> s= (y) ")\nontology$ = c';
  assert.equal(run1('', cef), '{"0":"CEF:0","1":"V","2":"P","3":"1","4":"100","5":"N","6":"5","a":"b","s":"y"}');
  assert.equal(run1('!TRIMALLOFF', cef), '{"0":"CEF:0","1":"\\u003cV\\u003e","2":"P","3":"1","4":"100","5":"N","6":"5","a":"\\u003cb\\u003e","s":" (y)"}');
  assert.equal(run1('', 'l = LEEF("LEEF:1.0|<V>|P|1|100|a=<b>\\tc= (d) ")\nontology$ = l'), '{"0":"LEEF:1.0","1":"V","2":"P","3":"1","4":"100","a":"b","c":"d"}');
  assert.equal(run1('', 'o = SPLIT_NAME_VALUES("a=<b> c=(d)", " ", "=", "\\"")\nontology$ = o'), '{"a":"b","c":"d"}');
  assert.equal(run1('', 'u = URL_PARSE("http://example.com/x#<f>")\nontology$ = u'), '{"fragment":"f","host":"example.com","host_raw":"example.com","path":"/x","path_raw":"/x","port":"","query":"","query_raw":"","raw":"http://example.com/x#\\u003cf\\u003e","scheme":"http","user":""}');
});

test('a record inside a list in a string field is written the way STRING() writes it', () => {
  // What the engine stored in a lab tenant, with TRIM_ALL on: the record's members aren't trimmed.
  const run1 = (body) => runParsers([{ name: 'P', text: `!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=ZZPROBER7E\n!SCHEMA=scwx.thirdpartyalert\nsummary$ = "ok"\n${body}` }], ['ZZPROBER7E line'], { now: NOW })[0].normalized.ontology;
  assert.equal(run1('r.s$ = "<x>"\nontology$ = [r]'), '{"s$":"\\u003cx\\u003e"}');
  assert.equal(run1('r.s$ = "<x>"\nr.n$ = 5\nr.a.b$ = "&"\nr.l$ = ["<y>"]\nontology$ = ["a", r, 5, TRUE]'), 'a,{"a":{"b$":"\\u0026"},"l$":["\\u003cy\\u003e"],"n$":5,"s$":"\\u003cx\\u003e"},5,true');
});

test('a syntax error makes Run Test reject the whole parser, so no line gets a record', () => {
  // Run Test returned only the error, for a statement and for a confirm expression (checked in a
  // lab tenant).
  const lines = ['ZZPROBER7X one', 'ZZPROBER7X two'];
  const head = '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=ZZPROBER7X\n!SCHEMA=scwx.thirdpartyalert\n';
  const statement = runParsers([{ name: 'P', text: `${head}title$ = "t"\nx = 'it''s'\nsummary$ = "ok"` }], lines, { now: NOW });
  assert.deepEqual(statement.map(expectedShape), lines.map((_, i) => ({ line: i + 1, extractor_path: null, schema: 'scwx.generic', normalized: null, error: true })));
  assert.match(statement[0].error, /^P line 5: syntax error: /);
  assert.ok(statement.every((r) => r.rejected));
  const confirm = runParsers([{ name: 'P', text: '!CONFIRMWITH=EXPRESSION\n!CONFIRMSTRING=CONTAINS(originalData$, "ZZPROBER7X"\n!SCHEMA=scwx.thirdpartyalert\ntitle$ = "confirmed"\nsummary$ = "ok"' }], lines, { now: NOW });
  assert.ok(confirm.every((r) => r.rejected && r.normalized === null && /^P line 2: syntax error: confirm expression: /.test(r.error)));
  // A child's syntax error rejects the set too.
  const parent = { name: 'PARENT', text: `!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=ZZPROBER7X\n!SCHEMA=scwx.generic\nkind = "a"` };
  const child = { name: 'CHILD', parent: 'PARENT', text: '!CONFIRMWITH=EXPRESSION\n!CONFIRMSTRING=kind == "a"\n!SCHEMA=scwx.thirdpartyalert\ntitle$ = 1.5' };
  assert.ok(runParsers([parent, child], lines, { now: NOW }).every((r) => r.rejected && r.normalized === null && /^CHILD line 4: syntax error: /.test(r.error)));
});

// A parser string literal holding text, for the JSON() tests below.
const lit = (s) => `"${s.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
const run8 = (flags, body) => runParsers([{ name: 'P', text: `!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=ZZPROBER8E\n!SCHEMA=scwx.thirdpartyalert\n${flags}\nsummary$ = "ok"\n${body}` }], ['ZZPROBER8E line'], { now: NOW })[0].normalized.ontology;
const DOC8 = `j = JSON(${lit(JSON.stringify({
  o: { a: ' (x) ', b: '<y>', n: { c: ' (z) ' }, l: [' (w) ', '[v]'], num: 5, nul: null, t: true, e: '<&>', q: '"k"', s: '  plain  ' },
  arr: [' (p) ', '<q>', null, 1, { k: ' (m) ' }],
  nest: [['a', '<b>'], 'c', { k: '<', z: null }, [], [['d']]],
}))})\n`;

test('with TRIM_ALL on, an object part of a JSON value in a string field has its text members trimmed, and nothing deeper', () => {
  // What the engine stored in a lab tenant.
  assert.equal(run8('', `${DOC8}ontology$ = j["$.o"]`), '{"a":"x","b":"y","e":"\\u0026","l":[" (w) ","[v]"],"n":{"c":" (z) "},"nul":0,"num":5,"q":"k","s":"plain","t":true}');
  assert.equal(run8('!TRIMALLOFF', `${DOC8}ontology$ = j["$.o"]`), '{"a":" (x) ","b":"\\u003cy\\u003e","e":"\\u003c\\u0026\\u003e","l":[" (w) ","[v]"],"n":{"c":" (z) "},"nul":0,"num":5,"q":"\\"k\\"","s":"  plain  ","t":true}');
  assert.equal(run8('', `${DOC8}ontology$ = j["$.o.n"]`), '{"c":"z"}');
  // An array part isn't trimmed, as before.
  assert.equal(run8('', `${DOC8}ontology$ = j["$.arr"]`), ' (p) ,<q>,,1,{"k":" (m) "}');
});

test('a list in a string field joins a list inside it in its place, and writes an object the way STRING() does', () => {
  // What the engine stored in a lab tenant, with TRIM_ALL on.
  const cef = 'c = CEF("CEF:0|V|P|1|100|N|5|a=<b> s= (y) ")\n';
  const head = '"0":"CEF:0","1":"V","2":"P","3":"1","4":"100","5":"N","6":"5"';
  for (const [body, want] of [
    [`${cef}ontology$ = ["x", c, "<y>"]`, `x,{${head},"a":"\\u003cb\\u003e","s":" (y)"},<y>`],
    [`${DOC8}ontology$ = ["x", j["$.o"], "y"]`, 'x,{"a":" (x) ","b":"\\u003cy\\u003e","e":"\\u003c\\u0026\\u003e","l":[" (w) ","[v]"],"n":{"c":" (z) "},"nul":0,"num":5,"q":"\\"k\\"","s":"  plain  ","t":true},y'],
    ['ontology$ = [["a", "<b>"], "c"]', 'a,<b>,c'],
    ['ontology$ = [[["a"], ["b", "c"]], "d", [[["e"]]]]', 'a,b,c,d,e'],
    ['ontology$ = [["a", NULL, 5, TRUE], [], "c"]', 'a,,5,true,,c'],
    [`${cef}ontology$ = [[c, "z"], "y"]`, `{${head},"a":"\\u003cb\\u003e","s":" (y)"},z,y`],
    ['r.s$ = "<x>"\nr.n$ = NULL\nontology$ = [[r], "y"]', '{"n$":0,"s$":"\\u003cx\\u003e"},y'],
    [`${DOC8}ontology$ = ["x", j["$.arr"]]`, 'x, (p) ,<q>,,1,{"k":" (m) "}'],
    [`${DOC8}ontology$ = j["$.nest"]`, 'a,<b>,c,{"k":"\\u003c","z":0},,d'],
    [`${DOC8}ontology$ = ["x", j["$.nest"]]`, 'x,a,<b>,c,{"k":"\\u003c","z":0},,d'],
    ['l = LEEF("LEEF:1.0|V|P|1|100|a=<b>\\tc=d")\nontology$ = ["x", l]', 'x,{"0":"LEEF:1.0","1":"V","2":"P","3":"1","4":"100","a":"\\u003cb\\u003e","c":"d"}'],
    ['o = SPLIT_NAME_VALUES("b=<1> a=2", " ", "=", "\\"")\nontology$ = [o, "z"]', '{"a":"2","b":"\\u003c1\\u003e"},z'],
  ]) assert.equal(run8('', body), want, body);
});

test('a list in a string field writes the value JSON() returned as its JSON', () => {
  // What the engine stored, 2026-12-31.
  for (const [flags, body, want] of [
    ['', 'd = JSON("{\\"a\\":\\"<1>\\"}")\nontology$ = ["x", d]', 'x,{"a":"\\u003c1\\u003e"}'],
    ['', 'd = JSON("[1,\\"<2>\\"]")\nontology$ = ["x", d]', 'x,[1,"\\u003c2\\u003e"]'],
    ['', 'd = JSON("5")\nontology$ = ["x", d]', 'x,5'],
    ['', 'd = JSON("\\"s\\"")\nontology$ = ["x", d]', 'x,"s"'],
    ['', 'd = JSON("null")\nontology$ = ["x", d, "y"]', 'x,,y'],
    ['', 'd = JSON("{\\"a\\":1}")\nontology$ = [["x", d], "y"]', 'x,{"a":1},y'],
    ['', 'd = JSON("{\\"a\\":1}")\nr.j$ = d\nontology$ = ["x", r]', 'x,{"j$":{}}'],
    ['', 'd = JSON("{\\"a\\":1}")\nontology$ = [d]', '{"a":1}'],
    ['!TRIMALLOFF', 'd = JSON("{\\"a\\":1}")\nontology$ = ["x", d]', 'x,{"a":1}'],
    ['', 'd = JSON("{\\"o\\":{\\"a\\":1}}")\nontology$ = ["x", d["$.o"], d]', 'x,{"a":1},{"o":{"a":1}}'],
  ]) assert.equal(run8(flags, body), want, body);
});

test('the value JSON() returned fails the event in a number or bool field', () => {
  // Checked on the engine, 2026-12-31: "cannot convert json to a number" and "to bool".
  const run13 = (schema, body) => runParsers([{ name: 'P', text: `!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=ZZPROBER13\n!SCHEMA=${schema}\nd = JSON("5")\n${body}` }], ['ZZPROBER13 line'], { now: NOW })[0];
  assert.match(run13('scwx.netflow', 'sourcePort$ = d').error, /cannot convert json to a number/);
  assert.match(run13('scwx.auth', 'mfaUsed$ = d').error, /cannot convert json to bool/);
  // As the event time it is ignored, and JSON("null") leaves a string field unset.
  assert.equal(run13('scwx.thirdpartyalert', 'summary$ = "ok"\neventTimeUsec$ = d').error, undefined);
  assert.equal(run13('scwx.thirdpartyalert', 'summary$ = "ok"\ntitle$ = JSON("null")').normalized.title, undefined);
});

test('a DATETIME value in a string field fails that line only, in a list too', () => {
  // The other line in the test kept its record (checked on the engine, 2026-12-31).
  const t = 'DATETIME("2026-10-13", "2006-01-02")';
  for (const value of [`title$ = IF originalData$ == "ZZPROBER13 bad" THEN ${t} ELSE "x"`, `ontology$ = IF originalData$ == "ZZPROBER13 bad" THEN ["a", ${t}] ELSE "x"`, `ontology$ = IF originalData$ == "ZZPROBER13 bad" THEN ["a", ["b", ${t}]] ELSE "x"`]) {
    const [bad, good] = runParsers([{ name: 'P', text: `!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=ZZPROBER13\n!SCHEMA=scwx.thirdpartyalert\nsummary$ = "ok"\n${value}` }], ['ZZPROBER13 bad', 'ZZPROBER13 good'], { now: NOW });
    assert.match(bad.error, /cannot convert time to string/, value);
    assert.equal(good.normalized.summary, 'ok', value);
  }
});

test('the spaces, tabs and newlines around a line go before any parser reads it', () => {
  // What Run Test gave the parser for each line (checked 2026-12-31).
  const text = '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=ZZPROBER13\n!SCHEMA=scwx.thirdpartyalert\n!TRIMALLOFF\ntitle$ = "[" + originalData$ + "]"';
  for (const [line, want] of [
    ['ZZPROBER13 x', '[ZZPROBER13 x]'],
    [' \t\nZZPROBER13 x \n\t', '[ZZPROBER13 x]'],
    ['ZZPROBER13 x\r\n', '[ZZPROBER13 x\r]'],
    ['\rZZPROBER13 x', '[\rZZPROBER13 x]'],
    ['ZZPROBER13 x\v\f', '[ZZPROBER13 x\v\f]'],
    ['ZZPROBER13 x\u00a0', '[ZZPROBER13 x\u00a0]'],
    ['ZZPROBER13  a\t\tb \n c', '[ZZPROBER13  a\t\tb \n c]'],
    ['  Dec 30 12:00:00 zzhost ZZPROBER13 x', '[Dec 30 12:00:00 zzhost ZZPROBER13 x]'],
  ]) assert.equal(runParsers([{ name: 'P', text }], [line], { now: NOW })[0].normalized.title, want, JSON.stringify(line));
});

test('a list plus the value JSON() returned fails the event, whichever side the list is on', () => {
  // The engine failed each with "cannot convert json to list" (checked in a lab tenant).
  const run10 = (body) => runParsers([{ name: 'P', text: `!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=ZZPROBER10E\n!SCHEMA=scwx.thirdpartyalert\nsummary$ = "ok"\n${body}` }], ['ZZPROBER10E line'], { now: NOW })[0];
  for (const body of [
    'd = JSON("{\\"a\\":1}")\nontology$ = ["x"] + d',
    'd = JSON("[1,2]")\nontology$ = ["x"] + d',
    'd = JSON("5")\nontology$ = ["x"] + d',
    'd = JSON("null")\nontology$ = ["x"] + d',
    'd = JSON("{\\"a\\":1}")\nontology$ = d + ["x"]',
    // An array part of a JSON value adds as a list, so it fails beside the doc too.
    'd = JSON("{\\"arr\\":[1,2]}")\nontology$ = d["$.arr"] + d',
    'd = JSON("{\\"arr\\":[1,2]}")\nontology$ = d + d["$.arr"]',
  ]) assert.match(run10(body).error ?? '', /cannot convert json to list/, body);
  // Beside a list, an array part still adds as a list.
  assert.equal(run10('d = JSON("{\\"arr\\":[1,2]}")\nontology$ = ["x"] + d["$.arr"]').normalized.ontology, 'x,1,2');
});

test('a bad escape in a confirm expression rejects the parser', () => {
  // Run Test returned only a parse error (checked in a lab tenant).
  const lines = ['ZZPROBER8E one'];
  const bad = runParsers([{ name: 'P', text: '!CONFIRMWITH=EXPRESSION\n!CONFIRMSTRING=CONTAINS(message, "ZZPROBER8E\\q")\n!SCHEMA=scwx.thirdpartyalert\nsummary$ = "ok"' }], lines, { now: NOW });
  assert.ok(bad.every((r) => r.rejected && /^P line 2: syntax error: confirm expression: \\q inside double quotes/.test(r.error)), bad[0].error);
  const good = runParsers([{ name: 'P', text: '!CONFIRMWITH=EXPRESSION\n!CONFIRMSTRING=CONTAINS(message, "ZZPROBER8E")\n!SCHEMA=scwx.thirdpartyalert\nsummary$ = "ok"' }], lines, { now: NOW });
  assert.equal(good[0].normalized.summary, 'ok');
});

test('the ingest time is a whole second, as the engine\'s is', () => {
  // In a lab tenant eventTimeUsec$, ingest_time_usec and event_time_usec were whole seconds on every
  // line with no plain BSD header (round 11 probes E1 to E3).
  const text = '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=ZZPROBE\n!SCHEMA=scwx.thirdpartyalert\nsummary$ = "ok"\ntitle$ = STRING(eventTimeUsec$)';
  for (const line of ['ZZPROBE line', '<134>ZZPROBE line']) {
    const [r] = runParsers([{ name: 'P', text }], [line], { now: '2026-10-15T10:00:00.678Z' });
    assert.deepEqual([r.normalized.title, r.normalized.event_time_usec], ['1792058400000000', 1792058400000000], line);
  }
  const [live] = runParsers([{ name: 'P', text }], ['ZZPROBE line']);
  assert.equal(live.normalized.event_time_usec % 1e6, 0);
});

test('a variable read before it is set fails only the events where the read runs', () => {
  // What the engine returned in a lab tenant on 2026-12-11 (round 12 probes, round 11's U1 to U8
  // again): no static check any more. A read in an IF branch that isn't taken is fine, and a read
  // that runs fails that event with "variable does not exist".
  const run1 = (body, lines = ['ZZPROBE line', 'other line']) => runParsers([{ name: 'P', text: `!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=ZZPROBE\n!SCHEMA=scwx.thirdpartyalert\nsummary$ = "ok"\n${body}\ntitle$ = "h=[" + STRING(h) + "]"` }], lines, { now: NOW });
  for (const body of [
    'h = IF TRUE THEN "a" ELSE hostId$',
    'h = IF TRUE THEN "a" ELSE fooVar',
    'h = IF TRUE THEN "a" ELSE UPPERCASE(hostId$)',
    'h = IF TRUE THEN "a" ELSE hostId$\nhostId$ = "x"',
    'r.x$ = "1"\nh = IF TRUE THEN "a" ELSE r.y$',
  ]) {
    const [hit, other] = run1(body);
    assert.deepEqual([hit.normalized && hit.normalized.title, hit.rejected, other.extractor_path], ['h=[a]', undefined, null], body);
  }
  for (const [body, error] of [
    ['h = hostId$', 'P line 5: variable does not exist: hostId$'],
    ['h = UPPERCASE(zz)', 'P line 5: variable does not exist: zz'],
    ['h = q.y$', 'P line 5: variable does not exist: q.y$'],
    ['m = zz|(?P<a>.*)\nh = "x"', 'P line 5: variable does not exist: zz'],
    ['h = TRUE AND zz', 'P line 5: unable to AND: variable does not exist: zz'],
    ['h = FALSE OR zz', 'P line 5: unable to OR: variable does not exist: zz'],
  ]) {
    const [hit, other] = run1(body);
    assert.deepEqual([hit.error, hit.rejected, hit.extractor_path, other.extractor_path], [error, undefined, 'P', null], body);
  }
  // A field a record or object doesn't have makes Run Test answer "Internal system error" for the
  // whole test, with no record for any line (round 12 probes P1, Q1, Q9 and G1).
  for (const body of ['r.x$ = "1"\nh = r.y$', 'o = SPLIT_NAME_VALUES("a=1", ";", "=", `"`)\nh = o.b$', 'r.x$ = "1"\nh = IF message == "ZZPROBE hit" THEN r.y$ ELSE "fine"']) {
    const rs = run1(body, ['other line', 'ZZPROBE hit', 'ZZPROBE safe']);
    assert.ok(rs.every((r) => r.rejected && r.rejectedFor === 'internal-error' && r.normalized === null && /^Internal system error: P line 6: \w\.\w\$ was never set/.test(r.error)), `${body}: ${JSON.stringify(rs.map((r) => r.error))}`);
  }
  const crash = lintParsers([{ name: 'P', text: '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=ZZPROBE\n!SCHEMA=scwx.thirdpartyalert\nr.x$ = "1"\nsummary$ = r.y$' }], { samples: ['ZZPROBE'], now: NOW }).problems.find((p) => p.code === 'rejected');
  assert.deepEqual([crash.line, /^Run Test answers only "Internal system error"/.test(crash.message)], [5, true]);
  // Functions in a branch that isn't taken don't run: CEF() of text with no header is fine there.
  assert.equal(run1('h = IF FALSE THEN CEF("no header here") ELSE "ok"', ['ZZPROBE line'])[0].normalized.title, 'h=[ok]');
  // A child reads what its parent set; an unset read in a child fails only when it runs.
  const parent = { name: 'PARENT', text: '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=ZZPROBE\n!SCHEMA=scwx.generic\nkind = "a"' };
  const child = (body) => ({ name: 'CHILD', parent: 'PARENT', text: `!CONFIRMWITH=EXPRESSION\n!CONFIRMSTRING=kind == "a"\n!SCHEMA=scwx.thirdpartyalert\n${body}` });
  assert.equal(runParsers([parent, child('title$ = kind')], ['ZZPROBE'], { now: NOW })[0].normalized.title, 'a');
  assert.equal(runParsers([parent, child('title$ = IF TRUE THEN kind ELSE nope')], ['ZZPROBE'], { now: NOW })[0].normalized.title, 'a');
  assert.equal(runParsers([parent, child('title$ = nope')], ['ZZPROBE'], { now: NOW })[0].error, 'CHILD line 4: variable does not exist: nope');
  // The lint flags the read, next to it, and no rejection.
  const lint = lintParsers([{ name: 'P', text: '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=ZZPROBE\n!SCHEMA=scwx.thirdpartyalert\nsummary$ = IF TRUE THEN "a" ELSE hostId$' }], { samples: ['ZZPROBE'], now: NOW });
  assert.ok(!lint.problems.some((p) => p.code === 'rejected'));
  const read = lint.problems.find((p) => p.code === 'undefined-var');
  assert.deepEqual([read.level, read.parser, read.line], ['error', 'P', 4]);
  assert.match(read.message, /hostId\$ is read before it is set, so the engine fails the event when the read runs \("variable does not exist: hostId\$"\)/);
});

test('a child of a built-in parent may read what that parent sets, so the lint only warns', () => {
  // In a lab tenant on 2026-12-11, a child of Azure_Monitor_Master read the parent's variable
  // category, and an unset read in an IF branch that isn't taken ran fine (round 12 probes D1 to D7).
  const global = { name: 'CHILD', text: '!PARENT=Azure_Monitor_Master\n!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=ZZPROBE\n!SCHEMA=scwx.thirdpartyalert\nsummary$ = "ok"\ntitle$ = category' };
  const lint = lintParsers([global], {});
  const read = lint.problems.find((p) => p.code === 'undefined-var');
  assert.deepEqual([read.level, read.line], ['warning', 6]);
  assert.match(read.message, /works only if the built-in parent Azure_Monitor_Master sets it/);
  assert.equal(runParsers([{ ...global, text: global.text.replace('title$ = category', 'title$ = IF TRUE THEN "a" ELSE category') }], ['ZZPROBE'], { now: NOW })[0].normalized.title, 'a');
});

test('the engine drops rule_context from Registry events and keeps sensor_event_id in generic ones', () => {
  // What the engine stored in a lab tenant (round 11 probes F1 and F2).
  const [reg] = runParsers([{ name: 'P', text: '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=ZZPROBE\n!SCHEMA=scwx.registry\nsensorType$ = "PROBE"\nc1.key$ = "event_type"\nc1.value$ = "SetValue"\nruleContext$ = [c1]\npath$ = "HKLM\\\\SOFTWARE\\\\x"' }], ['ZZPROBE'], { now: NOW });
  assert.equal(reg.normalized.rule_context, undefined);
  assert.equal(reg.normalized.path, 'HKLM\\SOFTWARE\\x');
  assert.ok(reg.notes.some((n) => n.code === 'engine-drops' && n.field === 'rule_context'));
  const [gen] = runParsers([{ name: 'P', text: '!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=ZZPROBE\n!SCHEMA=scwx.generic\nsensorType$ = "PROBE"\nsensorEventId$ = "12"\nhostId$ = "h1"' }], ['ZZPROBE'], { now: NOW });
  assert.deepEqual([gen.normalized.sensor_event_id, gen.normalized.host_id], ['12', 'h1']);
});

// One field set to a value on one line, for the tests below. Gives its stored value.
const typed = (schema, field, body, flags = '') => {
  const [r] = runParsers([{ name: 'P', text: `!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=ZZPROBER14\n!SCHEMA=${schema}\n${flags}\nd = JSON("{\\"o\\":{\\"a\\":1},\\"e\\":{},\\"l0\\":[],\\"l\\":[\\"5\\"],\\"l2\\":[5,6],\\"h\\":{\\"sha1\\":\\"aa\\"},\\"hd\\":{\\"sha1$\\":\\"aa\\"}}")\nr.a$ = "5"\n${body}` }], ['ZZPROBER14 line'], { now: NOW });
  return r.error ? new Error(r.error) : r.normalized[field];
};
const TIME = 'DATETIME("2026-10-13", "2006-01-02")';

test('a bool or number field a parser sets to FALSE or 0 is kept, though Run Test leaves it out', () => {
  // A live event reads false and 0 there (checked in stored Auth and Process events, 2027-01-01).
  assert.equal(typed('scwx.auth', 'mfa_used', 'mfaUsed$ = FALSE'), false);
  assert.equal(typed('scwx.auth', 'mfa_used', 'mfaUsed$ = "false"'), false);
  assert.equal(typed('scwx.auth', 'extra_keylength', 'extraKeylength$ = 0'), 0);
  assert.equal(typed('scwx.netflow', 'rx_byte_count', 'rxByteCount$ = "0"'), 0);
  assert.equal(typed('scwx.thirdpartyalert', 'risk_score', 'riskScore$ = 0'), 0);
  assert.equal(typed('scwx.auth', 'mfa_used', 'mfaUsed$ = NULL'), undefined);
});

// The next tests hold what the engine stored for each value, 2027-01-01.
test('a number field takes TRUE, a DATETIME value, numeric text and a list of one, and fails on a longer list or an object', () => {
  const port = (v, flags) => typed('scwx.netflow', 'source_port', `sourcePort$ = ${v}`, flags);
  for (const [v, want] of [
    ['TRUE', 1], ['["5"]', 5], ['d["$.l"]', 5], ['[["5"]]', 5], ['["1e3"]', 1000], ['[TRUE]', 1], ['[]', undefined], ['[[]]', undefined], ['d["$.l0"]', undefined], [TIME, 2129010688],
    ['"1e3"', 1000], ['"1_000"', 1000], ['"0x1p4"', 16], ['"+5"', 5], ['"5.9"', 5], ['"5%"', 5], ['"1,000"', 1000], ['"5 6"', 56], ['"1e3x"', 13], ['"5-3"', 53], ['"2026-10-13"', 20261013], ['"5-"', 5], ['"x-5"', 4294967291], ['"--5"', 4294967291], ['"-5x"', 4294967291], ['"5.x"', 5], ['"inf"', undefined], ['"N/A"', undefined],
    ['4294967301', 5], ['0 - 2147483649', 2147483647], ['100000000000000000000', 0],
  ]) assert.equal(port(v), want, v);
  for (const [v, error] of [
    ['["5","6"]', /cannot convert list to integer/], ['d["$.l2"]', /cannot convert list to integer/], ['[NULL]', /cannot convert null to int/], ['d["$.o"]', /cannot convert object to number/], ['r', /cannot convert object to number/], ['CEF("CEF:0|V|P|1|100|N|5|a=b")', /cannot convert object to number/],
    ['["x5"]', /strconv.ParseFloat/], ['["1,000"]', /strconv.ParseFloat/], ['[" 5"]', /strconv.ParseFloat/], ['[""]', /strconv.ParseFloat/], ['"1.2.3"', /strconv.ParseFloat/], ['"a-b"', /strconv.ParseFloat/], ['"."', /strconv.ParseFloat/], ['[d]', /cannot convert json to a number/],
  ]) assert.match(String(port(v)), error, v);
  assert.match(String(port('"-"', '!SANITIZEALLOFF')), /strconv.ParseFloat/);
  // Too big for the field.
  for (const [v, want] of [['4294967301', -2147483648], ['2147483648', -2147483648], ['0 - 2147483649', -2147483648], ['"-5"', -5]]) assert.equal(typed('scwx.auth', 'extra_keylength', `extraKeylength$ = ${v}`), want, v);
  for (const [v, want] of [['4294967301', 4294967301], ['100000000000000000000', 2 ** 63], ['10000000000000000000', 1e19]]) assert.equal(typed('scwx.netflow', 'rx_byte_count', `rxByteCount$ = ${v}`), want, v);
});

test('a float field holds a float32 and reads its value like the other number fields', () => {
  for (const [v, want] of [['200 / 3', 66.666664], ['1 / 3', 0.33333334], ['"66.66666666666667"', 66.666664], ['"9.8"', 9.8], ['1 / 10000000', 1e-7], ['16777217', 16777216], ['["7.5"]', 7.5], ['"1,000.5"', 1000.5], ['"-5.5x"', -5.5], ['TRUE', 1], ['0 - 5', -5]]) assert.equal(typed('scwx.thirdpartyalert', 'risk_score', `riskScore$ = ${v}`), want, v);
  assert.match(String(typed('scwx.thirdpartyalert', 'risk_score', 'riskScore$ = ["5","6"]')), /cannot convert list to integer/);
  assert.match(String(typed('scwx.thirdpartyalert', 'risk_score', 'riskScore$ = r')), /cannot convert object to number/);
});

test('a bool field reads a value the way IF does', () => {
  const mfa = (v, flags) => typed('scwx.auth', 'mfa_used', `mfaUsed$ = ${v}`, flags);
  for (const [v, want] of [['5', true], ['0', false], ['"0"', true], ['"FALSE"', false], ['"fAlSe"', true], ['" false "', false], ['["FALSE"]', false], ['["fAlSe"]', true], ['[" false "]', true], ['["N/A"]', true], ['[TRUE]', true], ['r', true], ['[r]', true], ['d["$.o"]', true], ['d["$.e"]', false], [TIME, true], ['[]', undefined], ['d["$.l0"]', undefined]]) assert.equal(mfa(v), want, v);
  for (const v of ['["true","true"]', 'd["$.l2"]', '[NULL, TRUE]']) assert.match(String(mfa(v)), /cannot convert list to bool/, v);
});

test('an enum field takes a list of one, text that reads as a number and TRUE as 1', () => {
  const sev = (v) => typed('scwx.thirdpartyalert', 'severity', `severity$ = ${v}`);
  const one = sev('1');
  for (const [v, want] of [['["HIGH"]', 'HIGH'], ['["high"]', 'HIGH'], ['[["HIGH"]]', 'HIGH'], ['["4"]', 'HIGH'], ['"4."', 'HIGH'], ['" 4 "', 'HIGH'], ['"1.9"', one], ['"1e0"', one], ['TRUE', one], ['[TRUE]', one], ['[]', undefined], ['[[]]', undefined], ['""', undefined]]) assert.equal(sev(v), want, v);
  for (const v of ['[" HIGH "]', '["-"]', '[""]', '[NULL]', '["HIGH","LOW"]', '99', '"99"', '"-1"', '"4x"', '"0x4"', '"true"', 'r', 'd["$.o"]']) assert.match(String(sev(v)), /not a .* name or number/, v);
});

test('the event time takes text that is a number as it is, and otherwise gets the ingest time', () => {
  const at = (v) => typed('scwx.thirdpartyalert', 'event_time_usec', `summary$ = "ok"\neventTimeUsec$ = ${v}`);
  const now = Date.parse(NOW) * 1000;
  for (const v of ['"1791849600000000"', '" 1791849600000000"', '"(1791849600000000)"', '"1.7918496e15"', '["1791849600000000"]', '1791849600000000', TIME]) assert.equal(at(v), 1791849600000000, v);
  for (const v of ['"1791849600000000us"', '"t=1791849600000000"', '["1791849600000000us"]', '"5 6"', '"x5"', '0', '"0"', 'FALSE', 'NULL', '[]', '["5","6"]', 'r', 'd["$.o"]']) assert.equal(at(v), now, v);
});

test('a record field takes a record or a JSON object, and fails on text, a number, TRUE or a DATETIME value', () => {
  const hash = (body) => typed('scwx.process', 'program_hash', body);
  for (const v of ['d["$.h"]', 'd["$.hd"]']) assert.deepEqual(hash(`programHash$ = ${v}`), { sha1: 'aa' }, v);
  for (const [v, want] of [['5', '5'], ['["aa","bb"]', 'aa,bb'], ['["aa"]', 'aa']]) assert.deepEqual(hash(`programHash$.sha1$ = ${v}`), { sha1: want }, v);
  for (const v of ['NULL', '""', '"N/A"', '["aa"]', 'd["$.l0"]']) assert.equal(hash(`programHash$ = ${v}`), undefined, v);
  for (const [v, type] of [['"aa"', 'string'], ['5', 'int'], ['0', 'int'], ['TRUE', 'bool'], [TIME, 'time'], ['d', 'json']]) assert.match(String(hash(`programHash$ = ${v}`)), new RegExp(`cannot convert ${type} to object`), v);
  assert.match(String(hash(`programHash$.sha1$ = ${TIME}`)), /cannot convert time to string/);
  const program = (body, flags) => typed('scwx.process', 'host_program', body, flags);
  assert.deepEqual(program('hostProgram$.path$ = "p"\nhostProgram$.size$ = [5]'), { path: 'p', size: 5 });
  assert.match(String(program('hostProgram$.size$ = [5,6]')), /cannot convert list to integer/);
  assert.match(String(program('hostProgram$.fileHash$ = "aa"')), /cannot convert string to object/);
});

test('TRIM_ALL trims a record\'s own text in a record field, and nothing deeper', () => {
  const program = (body, flags) => typed('scwx.process', 'host_program', body, flags);
  assert.deepEqual(program('hostProgram$.path$ = " p "\nhostProgram$.fileHash$.sha1$ = " aa "'), { path: 'p', file_hash: { sha1: ' aa ' } });
  assert.deepEqual(program('hostProgram$.path$ = " ( p ) "'), { path: ' p ' });
  assert.deepEqual(program('hostProgram$.path$ = "N/A"'), { path: 'N/A' });
  assert.deepEqual(program('hostProgram$.path$ = " p "', '!TRIMALLOFF'), { path: ' p ' });
  const resources = (v) => typed('scwx.cloudaudit', 'resources', `q.resourceId$ = " a "\nresources$ = ${v}`);
  assert.deepEqual(resources('q'), [{ resource_id: 'a' }]);
  assert.deepEqual(resources('[q]'), [{ resource_id: ' a ' }]);
});

test('a NULL in a list is "" in a text list and fails the event in a record list', () => {
  const to = (v) => typed('scwx.email', 'to_email_address', `toEmailAddress$ = ${v}`);
  for (const [v, want] of [['["a", NULL]', ['a', '']], ['[NULL]', ['']], ['[[]]', ['']], ['[5, TRUE, "a"]', ['5', 'true', 'a']], ['[["5","6"]]', ['5,6']], ['NULL', undefined], ['[]', undefined]]) assert.deepEqual(to(v), want, v);
  const meta = (v) => typed('scwx.netflow', 'event_metadata', `q.key$ = "k"\nq.value$ = "v"\neventMetadata$.record$ = ${v}`);
  assert.deepEqual(meta('q'), { record: [{ key: 'k', value: 'v' }] });
  for (const [v, type] of [['[q, NULL]', 'null'], ['["a"]', 'string'], ['[5]', 'int'], ['"a"', 'string'], ['[d]', 'json']]) assert.match(String(meta(v)), new RegExp(`cannot convert ${type} to object`), v);
});

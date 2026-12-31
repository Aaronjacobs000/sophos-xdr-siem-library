// What a playbook says when it can't read its case. Sophos's sub-playbook Taegis.GetCaseDetections answers
// a failed read with an empty list and succeeds, the same as for a case with no detections, so each playbook
// that runs it compares the list with the case's own count. Runs each whole template on a made-up case.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadPlaybook, runPlaybook } from './playbook-run.mjs';

const UNREAD = 'The case detections could not be read';
const HOST = '11111111-2222-4333-8444-555555555555';
const IOC = { id: 'd', metadata: { title: 'Made-up detection', severity: 0.9 }, entities: { entities: [`hostId:${HOST}`, 'domainName:bad.example.com'] }, event_ids: [] };

// The playbooks that read a case's detections: the most they read, whether a failed read goes on the case as
// well as in the run message, and what each says and how it ends on a case that has none.
const PLAYBOOKS = {
  'sophos/auto-block-network-iocs': { limit: 200, comments: true, none: ['SUCCESS', 'The detections name no IP address, domain or URL, so nothing was blocked. Recorded on the case.'] },
  'sophos/ioc-reputation-verdict': { limit: 200, comments: false, none: ['SUCCESS', 'No IP address, domain, URL or file hash to look up.'] },
  'sophos/ransomware-containment-chain': {
    limit: 200, comments: true,
    none: ['SUCCESS', '08:00:00 The detections name no device, so nothing was isolated or changed on a device. 08:00:00 The detections and devices name no user, so the user step was skipped. 08:00:00 The detections name no SHA-256 hash to block. 08:00:00 Paged on-call through chat. Recorded on the case.'],
  },
  'sophos/ransomware-containment-chain-without-microsoft-365': {
    limit: 200, comments: true,
    none: ['SUCCESS', '08:00:00 The detections name no device, so nothing was isolated or changed on a device. 08:00:00 The detections name no SHA-256 hash to block. 08:00:00 Paged on-call through chat. Recorded on the case.'],
  },
  'sophos/sophos-endpoint-reset-health-on-case-close': { limit: 200, comments: true, closed: true, none: ['SUCCESS', 'The case names no devices, so nothing was reset.'] },
  'sophos/sophos-endpoint-scan-case-devices': { limit: 200, comments: false, none: ['FAIL', 'The case names no devices, so nothing was scanned.'] },
  'thinkst/thinkst-canary-containment': { limit: 100, comments: true, none: ['FAIL', 'Not blocked: Block the source address is off. Not isolated: Isolate the source device is off. Posted to chat. Recorded on the case.'] },
  'microsoft/malicious-url-click-response': { limit: 200, comments: true, none: ['SUCCESS', 'No detection matches Detection titles, so nothing was done.'] },
  'microsoft/microsoft-365-account-takeover-cleanup': { limit: 200, comments: true, none: ['FAIL', 'No detection names a user principal name in its userName or targetUserName entities, so nothing was done.'] },
  'microsoft/phishing-triage-and-purge': { limit: 200, comments: true, none: ['FAIL', 'No email detection in the case names an Internet message ID, so nothing was done. Run the playbook by hand with the email\'s Internet message ID.'] },
};
const ERROR = { status: { error: 'Taegis API Error (503): upstream unavailable' } };

// One run from a case. held: how many detections the case has, or null when that can't be read. detections:
// what the read answers. Every other call fails, except the ones a case needs.
function run(name, { held = 0, detections = { outputs: { detections: [] } }, caseRead = true, closed = PLAYBOOKS[name].closed === true, assets = [], evidence, comments = [], configuration, delta, ...more } = {}) {
  const said = [];
  const acted = [];
  const answer = (fn, inputs) => {
    if (more[fn]) return more[fn](inputs);
    switch (fn) {
      case 'Taegis.Case.queryCustom':
        if (inputs.fields === 'id detectionsCount') return held === null ? ERROR : { outputs: { case: { id: 'c1', detectionsCount: held } } };
        return caseRead ? { outputs: { case: { id: 'c1', shortId: 'F-00001', managedBy: 'CUSTOMER', closedAt: closed ? '2027-01-15T07:58:00Z' : null, primaryStatus: { isClosed: closed } } } } : ERROR;
      case 'Taegis.GetCaseDetections': return detections;
      case 'Taegis.Wait_For_Case_Processing': return { outputs: {} };
      case 'Taegis.Case.getEvidence': return evidence ?? { outputs: { evidence: { assetsEvidence: assets.map((assetId) => ({ assetId })) } } };
      case 'Taegis.Asset.resolve': return { outputs: { hostId: inputs.id } };
      case 'Taegis.SophosEndpoint.lookupHostIdentifier': return { outputs: { id: inputs.endpoint_id, hostname: 'WKS-0042', group: { id: 'g1' }, type: 'computer' } };
      case 'Unofficial_SophosEndpoint.getEndpoints': return { outputs: { items: inputs.endpoint_ids.map((id) => ({ id, hostname: 'WKS-0042', group: { id: 'g1' }, os: { platform: 'windows' }, health: { overall: 'suspicious' } })) } };
      case 'Taegis.Case.getComments': return comments === null ? ERROR : { outputs: { comments } };
      case 'Taegis.SendNotificationMessage': return { outputs: [{ playbook_title: 'chat', outputs: { success: true } }] };
      case 'Taegis.Case.addComment': said.push(inputs.comment); return { outputs: { comment: { id: 'x' } } };
      default: acted.push(fn); return ERROR;
    }
  };
  const settings = configuration ?? { domains: ['example.com'], device_groups: ['g1'], min_severity: 'High' };
  const { status, message } = runPlaybook(loadPlaybook(name), { configuration: settings, case: { id: 'c1', ...(delta && { delta }) } }, answer);
  return { status, message, comment: said.join('\n'), acted };
}

for (const [name, p] of Object.entries(PLAYBOOKS)) {
  test(`${name}: a failed read of the case's detections is named, and the run ends FAIL`, () => {
    const empty = { outputs: { detections: [] } };
    for (const [what, options] of [
      ['an empty list for a case that has 3', { held: 3, detections: empty }],
      ['an empty list, and the count can\'t be read either', { held: null, detections: empty }],
      ['the sub-playbook itself failed', { held: 3, detections: ERROR }],
    ]) {
      const r = run(name, options);
      assert.equal(r.status, 'FAIL', what);
      assert.ok(r.message.includes(UNREAD), `${what}: ${r.message}`);
      assert.equal(r.comment.includes(UNREAD), p.comments, `${what}: ${r.comment}`);
      assert.doesNotMatch(r.message + r.comment, /names? no |No detection|No email|No IP address|on 0 detections|Skipped:/, what);
      assert.deepEqual(r.acted, [], what);
    }
  });

  test(`${name}: a case with no detections ends as it did`, () => {
    const r = run(name);
    assert.deepEqual([r.status, r.message], p.none);
    assert.ok(!r.comment.includes('could not be read'));
  });

  test(`${name}: says when it read only the first ${p.limit} detections`, () => {
    const full = { outputs: { detections: Array(p.limit).fill(IOC) } };
    const note = `The case has ${p.limit + 1} detections; only the first ${p.limit} were read.`;
    const over = run(name, { held: p.limit + 1, detections: full });
    assert.ok((over.message + over.comment).includes(note), over.message + over.comment);
    if (over.comment) assert.ok(over.comment.includes(note), over.comment);
    for (const held of [p.limit, null]) {
      const all = run(name, { held, detections: full });
      assert.doesNotMatch(all.message + all.comment, /only the first \d+ were read|detections could not be read/);
      assert.equal(over.status, all.status);
    }
  });

  test(`${name}: says when fewer detections were read than the case has, below the limit too`, () => {
    const read = (n) => ({ outputs: { detections: Array(n).fill(IOC) } });
    for (const [held, got, note] of [
      [3, 2, 'The case has 3 detections; only 2 were read.'],
      [2, 1, 'The case has 2 detections; only 1 was read.'],
      [p.limit + 40, p.limit - 1, `The case has ${p.limit + 40} detections; only ${p.limit - 1} were read.`],
    ]) {
      const short = run(name, { held, detections: read(got) });
      assert.ok((short.message + short.comment).includes(note), short.message + short.comment);
      if (short.comment) assert.ok(short.comment.includes(note), short.comment);
      assert.equal(short.status, run(name, { held: got, detections: read(got) }).status);
    }
    for (const held of [2, null]) {
      const all = run(name, { held, detections: read(2) });
      assert.doesNotMatch(all.message + all.comment, /The case has \d+ detections; only/);
    }
  });

  if (name === 'sophos/ioc-reputation-verdict') continue; // It reads the case only to record on it.
  test(`${name}: a case that can't be read ends FAIL, and one it has no business with ends as it did`, () => {
    const r = run(name, { caseRead: false });
    assert.equal(r.status, 'FAIL');
    assert.match(r.message, /^The case could not be read, so nothing was (done|reset|scanned)\.$/);
    if (name === 'sophos/sophos-endpoint-scan-case-devices') return; // It acts on closed cases too.
    const other = run(name, { closed: !p.closed });
    assert.equal(other.status, 'SUCCESS');
    assert.match(other.message, /^Skipped: The case is (not )?closed, so nothing was (done|reset)\.$/);
  });
}

test('scan and reset health: with the detections unread, act on the host assets, say so and end PARTIAL', () => {
  for (const name of ['sophos/sophos-endpoint-scan-case-devices', 'sophos/sophos-endpoint-reset-health-on-case-close']) {
    const part = run(name, { held: 3, assets: [HOST] });
    assert.equal(part.status, 'PARTIAL', name);
    assert.match(part.message, /^Dry run: would (scan|reset the health of) WKS-0042/);
    for (const text of [part.message, part.comment]) assert.ok(text.includes(`${UNREAD}, so this may not be every device the case names.`), text);
    const whole = run(name, { held: 0, assets: [HOST] });
    assert.equal(whole.status, 'SUCCESS', name);
    assert.ok(!whole.message.includes('could not be read'));
  }
});

test('scan and reset health: with the host assets unread, act on the detections, say so and end PARTIAL, or FAIL with no device', () => {
  for (const [name, verb] of [['sophos/sophos-endpoint-scan-case-devices', 'scanned'], ['sophos/sophos-endpoint-reset-health-on-case-close', 'reset']]) {
    const part = run(name, { held: 1, detections: { outputs: { detections: [IOC] } }, evidence: ERROR });
    assert.equal(part.status, 'PARTIAL', name);
    assert.match(part.message, /^Dry run: would (scan|reset the health of) WKS-0042/);
    for (const text of [part.message, part.comment]) assert.ok(text.includes('The case host assets could not be read, so this may not be every device the case names.'), text);
    const none = run(name, { evidence: ERROR });
    assert.deepEqual([none.status, none.message], ['FAIL', `The case host assets could not be read, so nothing was ${verb}.`]);
    const both = run(name, { held: 3, evidence: ERROR });
    assert.deepEqual([both.status, both.message], ['FAIL', `The case detections and host assets could not be read, so nothing was ${verb}.`]);
  }
});

test('reset health: case comments that can\'t be read end FAIL, not as a skip', () => {
  const r = run('sophos/sophos-endpoint-reset-health-on-case-close', { comments: null });
  assert.equal(r.status, 'FAIL');
  assert.equal(r.message, 'The case comments could not be read, so nothing was reset in case it already ran for this close.');
});

const DEVICES = [['sophos/sophos-endpoint-scan-case-devices', 'scanned'], ['sophos/sophos-endpoint-reset-health-on-case-close', 'reset']];
const LOST = '99999999-2222-4333-8444-555555555555';
// What Taegis.Asset.resolve answers for one asset when it fails, when the asset is gone, and when it has no host ID.
const UNRESOLVED = [['the read failed', ERROR], ['the asset is gone', { outputs: {} }], ['no host ID', { outputs: { id: LOST, hostId: null } }], ['an empty host ID', { outputs: { id: LOST, hostId: '' } }]];

test('scan and reset health: name a host asset that could not be resolved, act on the rest and end PARTIAL', () => {
  const line = `Host assets that could not be resolved to a device: ${LOST}.`;
  for (const [name] of DEVICES) {
    for (const [what, answer] of UNRESOLVED) {
      const r = run(name, { assets: [LOST, HOST], 'Taegis.Asset.resolve': (i) => (i.id === LOST ? answer : { outputs: { hostId: i.id } }) });
      assert.equal(r.status, 'PARTIAL', `${name}: ${what}`);
      assert.match(r.message, /^Dry run: would (scan|reset the health of) WKS-0042/);
      for (const text of [r.message, r.comment]) assert.ok(text.includes(line), `${name}: ${what}: ${text}`);
    }
    const all = run(name, { assets: [HOST] });
    assert.equal(all.status, 'SUCCESS');
    assert.ok(!all.message.includes('could not be resolved'));
  }
});

test('scan and reset health: with no host asset resolved and no other device, say so and end FAIL, not that the case names no devices', () => {
  for (const [name, verb] of DEVICES) {
    for (const [what, answer] of UNRESOLVED) {
      const r = run(name, { assets: [LOST], 'Taegis.Asset.resolve': () => answer });
      assert.deepEqual([r.status, r.message], ['FAIL', `No host asset of the case could be resolved to a device, so nothing was ${verb}. Host assets that could not be resolved to a device: ${LOST}.`], `${name}: ${what}`);
    }
  }
});

test('scan and reset health: say when the case has more host assets than the 50 that are read', () => {
  const some = (n) => Array.from({ length: n }, (_, i) => `${10000000 + i}-2222-4333-8444-555555555555`);
  const note = 'The case has 51 host assets; only the first 50 were read.';
  for (const [name] of DEVICES) {
    const over = run(name, { assets: some(51) });
    for (const text of [over.message, over.comment]) assert.ok(text.includes(note), text);
    const all = run(name, { assets: some(50) });
    assert.doesNotMatch(all.message + all.comment, /only the first 50 were read/);
    assert.equal(over.status, all.status);
  }
});

test('reset health: only a run that ended SUCCESS counts as already run for the close', () => {
  const name = 'sophos/sophos-endpoint-reset-health-on-case-close';
  const live = { configuration: { device_groups: ['g1'], dry_run: false } };
  const reset = { 'Unofficial_SophosEndpoint.resetHealth': (i) => ({ outputs: { items: i.endpoints.map((id) => ({ id })) } }) };
  const again = (first) => run(name, { assets: [HOST], comments: [{ comment: first.comment, createdAt: '2027-01-15T07:59:00Z' }] });
  for (const [what, status, options] of [
    ['the detections could not be read', 'FAIL', { held: 3 }],
    ['the devices could not be read', 'FAIL', { assets: [HOST], 'Unofficial_SophosEndpoint.getEndpoints': () => ERROR }],
    ['no device groups set', 'FAIL', { assets: [HOST], configuration: {} }],
    ['the reset failed', 'FAIL', { assets: [HOST], ...live }],
    ['a list of devices that may be short', 'PARTIAL', { held: 3, assets: [HOST], ...live, ...reset }],
  ]) {
    const first = run(name, options);
    assert.equal(first.status, status, what);
    assert.match(first.comment, /^\*\*Sophos Endpoint reset health \(unofficial playbook\), not finished\*\*\n- /, what);
    const next = again(first);
    assert.equal(next.status, 'SUCCESS', what);
    assert.match(next.message, /^Dry run: would reset the health of WKS-0042/, what);
    // Another change to the closed case, such as the comment itself, doesn't start it again.
    const change = run(name, { assets: [HOST], comments: [{ comment: first.comment, createdAt: '2027-01-15T07:59:00Z' }], delta: { changes: {}, updatedFields: ['comment'] } });
    assert.deepEqual([change.message, change.comment], ['Skipped: This change to the case did not close it, so nothing was reset.', ''], what);
  }
  for (const options of [{ assets: [HOST] }, { assets: [HOST], ...live, ...reset }]) {
    const first = run(name, options);
    assert.equal(first.status, 'SUCCESS');
    assert.match(first.comment, /^\*\*Sophos Endpoint reset health \(unofficial playbook\)\*\*\n- /);
    const next = again(first);
    assert.deepEqual([next.status, next.message, next.comment], ['SUCCESS', 'Skipped: The playbook already ran for this close, so nothing was reset again.', '']);
  }
});

// One live Canary run on a case with `held` detections, of which `got` are read, with `events` events between
// them. answer: what the event read gives back for the events asked for, all from one source address.
function canary({ held, got = held, events = got, answer = (l) => ({ outputs: l }) }) {
  const touch = { sensor_type: 'Thinkst Canary', title: 'SSH Login Attempt', source_address: '192.0.2.7', created_time_usec: Date.parse('2027-01-15T07:50:00Z') * 1000 };
  const ids = Array.from({ length: events }, (_, i) => ({ id: `e${i}` }));
  const blocked = [];
  let asked = 0;
  const r = run('thinkst/thinkst-canary-containment', {
    held, detections: { outputs: { detections: Array.from({ length: got }, (_, i) => ({ id: `d${i}`, event_ids: ids.filter((_e, n) => n % got === i) })) } },
    configuration: { allowed_addresses: ['198.51.100.0/24'], block_source_address: true, block_public_addresses: true, dry_run: false },
    'Taegis.Event.events': (i) => { asked = i.ids.length; return answer(i.ids.map((id) => ({ id, values: touch }))); },
    'Taegis.ExecuteEndpointCommand': (i) => {
      const find = i.command === 'find_devices';
      if (!find) blocked.push(i.params.ip_address);
      return { outputs: [{ connections: ['Servers'], outputs: { success: true, details: { devices: [], results: [{ id: '', status: find ? 'read' : 'done' }], until: '2027-01-16 08:00:00 UTC', block_id: 'b1' } } }] };
    },
  });
  return { ...r, asked, blocked };
}
const BLOCKED = 'Blocked 192.0.2.7 on every Windows and Linux device running Sophos Endpoint until 2027-01-16 08:00:00 UTC. Not isolated: Isolate the source device is off. Posted to chat. Recorded on the case.';

test('canary: a case with more detections than were read blocks the address it found and ends PARTIAL', () => {
  const short = canary({ held: 3, got: 2 });
  assert.deepEqual([short.status, short.message, short.blocked], ['PARTIAL', `The case has 3 detections; only 2 were read. ${BLOCKED}`, ['192.0.2.7']]);
});

test('canary: a case with more than 100 events blocks the address it found, says how many were read and ends PARTIAL', () => {
  const over = canary({ held: 2, events: 101 });
  const note = 'The case has 101 events; only the first 100 were read.';
  assert.deepEqual([over.status, over.message, over.asked, over.blocked], ['PARTIAL', `${note} ${BLOCKED}`, 100, ['192.0.2.7']]);
  assert.ok(over.comment.includes(`- ${note}\n`), over.comment);
  // With the detections short as well, the events counted are only those of the detections it read.
  const both = canary({ held: 3, got: 2, events: 101 });
  assert.deepEqual([both.status, both.message], ['PARTIAL', `The case has 3 detections; only 2 were read. The detections that were read have 101 events; only the first 100 were read. ${BLOCKED}`]);
});

test('canary: when fewer events come back than were asked for, it blocks the address it found, says how many were read and ends PARTIAL', () => {
  const drop = (n) => (l) => ({ outputs: l.slice(n) });
  for (const [events, answer, note] of [
    [3, drop(1), 'The case has 3 events; only 2 were read.'],
    [2, drop(1), 'The case has 2 events; only 1 was read.'],
    [100, drop(1), 'The case has 100 events; only 99 were read.'],
    [140, drop(3), 'The case has 140 events; only 97 were read.'],
    [3, (l) => ({ outputs: [l[0], null, { id: l[2].id }] }), 'The case has 3 events; only 1 was read.'],
  ]) {
    const short = canary({ held: 2, events, answer });
    assert.deepEqual([short.status, short.message, short.blocked], ['PARTIAL', `${note} ${BLOCKED}`, ['192.0.2.7']]);
    assert.ok(short.comment.includes(`- ${note}\n`), short.comment);
  }
});

test('canary: with none of the events read, it says so, blocks nothing and still ends FAIL', () => {
  for (const answer of [() => ERROR, () => ({ outputs: [] }), () => ({ outputs: null })]) {
    const none = canary({ held: 2, answer });
    assert.equal(none.status, 'FAIL');
    assert.match(none.message, /^The case has 2 events; none could be read\. Not blocked: the case has no Thinkst Canary touch that could be read\. /);
    assert.deepEqual(none.blocked, []);
  }
});

test('canary: with every event read, up to exactly 100, it says nothing about the read and ends SUCCESS', () => {
  for (const events of [1, 2, 99, 100]) {
    const all = canary({ held: 1, events });
    assert.deepEqual([all.status, all.message, all.asked, all.blocked], ['SUCCESS', BLOCKED, events, ['192.0.2.7']]);
    assert.doesNotMatch(all.comment, /The case has|were read|was read|could be read/);
  }
});

// The playbooks that read a case but not its detections: the event that starts each, and what each says when the case can't be read.
const DECISION = '[chat-sync] Approval decision: approve AP-7K2M9QX4 by Jane Analyst via Teams.';
const CASE_READERS = {
  'microsoft/teams-case-chat-sync': { inputs: { event: 'Create' }, unread: 'The case could not be read, so nothing was posted.', other: 'The case is below the minimum severity, so nothing was posted.' },
  'slack/slack-case-chat-sync': { inputs: { event: 'Create' }, unread: 'The case could not be read, so nothing was posted.', other: 'The case is below the minimum severity, so nothing was posted.' },
  'rewst/rewst-case-handoff': { inputs: { event: 'Create' }, unread: 'The case could not be read, so nothing was sent.', other: 'The case is below the minimum severity, so nothing was sent.' },
  'microsoft/approval-before-acting': {
    inputs: { event: 'Comment Added', configuration: { bridge_author: 'bridge' }, delta: { comment: { id: 'd1', comment: DECISION, authorId: 'bridge' } } },
    unread: 'The case could not be read, so nothing was done.',
    other: 'Skipped: The decision was not written by the chat bridge (Chat bridge author ID), or was edited, so it was ignored and nothing was written to the case.',
  },
};
function readCase(name, theCase, comments = { outputs: { comments: [] } }) {
  const { delta, ...inputs } = CASE_READERS[name].inputs;
  const acted = [];
  const answer = (fn) => {
    if (fn === 'Taegis.Case.queryCustom') return theCase;
    if (fn === 'Taegis.Case.getComments') return comments;
    acted.push(fn);
    return ERROR;
  };
  const { status, message } = runPlaybook(loadPlaybook(name), { ...inputs, case: { id: 'c1', ...(delta && { delta }) } }, answer);
  return { status, message, acted };
}
for (const [name, p] of Object.entries(CASE_READERS)) {
  test(`${name}: a case that can't be read ends FAIL, and one it has no business with ends as it did`, () => {
    for (const theCase of [ERROR, { outputs: {} }, { outputs: { case: null } }]) assert.deepEqual(readCase(name, theCase), { status: 'FAIL', message: p.unread, acted: [] });
    assert.deepEqual(readCase(name, { outputs: { case: { id: 'c1', severity: 2 } } }), { status: 'SUCCESS', message: p.other, acted: [] });
  });
}

test('approval before acting: case comments that can\'t be read end FAIL, and a decision with no readable request ID is still ignored', () => {
  const name = 'microsoft/approval-before-acting';
  assert.deepEqual(readCase(name, { outputs: { case: { id: 'c1' } } }, ERROR), { status: 'FAIL', message: 'The case comments could not be read, so nothing was done.', acted: [] });
  const bad = { configuration: { bridge_author: 'bridge' }, case: { id: 'c1', delta: { comment: { id: 'd1', comment: '[chat-sync] Approval decision: approve it by Jane Analyst via Teams.' } } } };
  const r = runPlaybook(loadPlaybook(name), bad, () => ERROR);
  assert.deepEqual([r.status, r.message], ['SUCCESS', 'Skipped: The approval decision could not be read, so it was ignored.']);
});

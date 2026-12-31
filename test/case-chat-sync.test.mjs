// The case chat sync playbooks, run task by task on sample cases with the test CEL evaluator: what the
// Teams card says for key findings and recommendations, and that an internal comment posts nothing.
// The samples are made up; the ITDR one copies the shape of ITDR finding cases, with whole paragraphs
// on heading lines and <br> for line breaks, and the HTML one the tables MDR investigations write.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseYaml, toJS } from '../tools/lib/yaml.mjs';
import { evalCel } from './cel-eval.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const load = (rel) => toJS(parseYaml(readFileSync(path.join(ROOT, rel), 'utf8')));
const TEAMS = load('playbooks/microsoft/teams-case-chat-sync/template.yaml');
const SLACK = load('playbooks/slack/slack-case-chat-sync/template.yaml');

const SETTINGS = {
  min_severity: 4, managed_by: 'any', post_comments: true, bridge_name: '', comment_prefix: '[chat-sync]', ignore_authors: '',
  show_case_details: true, show_key_findings: true, show_recommendations: true, recent_comments: 3, section_length: 600,
};

// The platform functions the templates call, reading the event the way Sophos Fusion's do: the
// comment from case.delta.comment (a case event) or case.comment (a manual run).
const eventComment = (inputs) => inputs?.case?.delta?.comment ?? inputs?.case?.comment ?? {};
const FNS = {
  caseComment: (inputs) => eventComment(inputs).comment ?? '',
  caseCommentAuthorId: (inputs) => eventComment(inputs).authorId ?? '',
  caseFieldChanged: (inputs, f) => (inputs?.case?.delta?.updatedFields ?? []).includes(f),
  caseId: (inputs) => inputs.case.id,
  caseTitle: (inputs) => inputs.case.title ?? '',
  caseTenantId: (inputs) => inputs.case.tenantId ?? '',
  resolveSubjectName: (id) => (id === 'aj-test-user' ? 'AJ Test User' : id),
  createShareLink: (inputs) => `https://central.example.com/aj-test/secops/cases/${inputs.case.id}/summary`,
};

// Runs the template's tasks in order up to finish. Action tasks are stood in for: the case read
// returns `kase`, the comment read returns `comments`, and a post is recorded, not sent. The reads
// named in `fail` end in an error, or answer what it gives for them.
function run(template, { event = 'manual', kase, comments = [], settings = SETTINGS, comment, tenant, fail = {} } = {}) {
  const inputs = { event, settings, case: { id: kase.id, title: kase.title, tenantId: '1', ...(comment ? { delta: { comment, updatedFields: ['comment'] } } : {}) }, ...(tenant ? { tenant } : {}) };
  const vars = { inputs };
  const posts = [];
  const reads = [];
  for (const task of template.dsl.tasks) {
    if (task.name === 'finish') break;
    if (task.condition && !evalCel(task.condition, vars, FNS)) { vars[task.name] = {}; continue; }
    if (fail[task.name]) { vars[task.name] = fail[task.name]; continue; }
    if (task.let) {
      vars[task.name] = { variables: {} };
      for (const [k, expr] of Object.entries(task.let)) vars[task.name].variables[k] = evalCel(String(expr), vars, FNS);
    } else if (task.action === 'Taegis.Case.queryCustom') {
      reads.push(task.name);
      vars[task.name] = { outputs: { case: kase } };
    } else if (task.action === 'Taegis.Case.getComments') {
      vars[task.name] = { outputs: { comments } };
    } else {
      posts.push(task.action);
      vars[task.name] = {};
    }
  }
  const v = (t, k) => vars[t]?.variables?.[k];
  return { vars, posts, reads, skip: v('decide', 'skip'), findings: v('card', 'findings'), recommendations: v('card', 'recommendations'), body: v('build', 'body') };
}

const caseWith = (content, extra = {}) => ({
  id: 'case-1', shortId: 'CSE00001', title: 'AJ Test Case', severity: 6, managedBy: 'PROVIDER',
  primaryStatus: { name: 'open', title: 'Open', isClosed: false }, type: { title: 'ITDR Finding' }, tenant: { name: 'AJ Test Tenant' },
  detectionsCount: 1, assetsCount: 0, eventsCount: 1, tags: [],
  keyFindings: { documentType: 'MARKDOWN', content }, ...extra,
});

const ITDR = [
  "### ITDR Finding This case was opened automatically because Sophos ITDR found a new Medium risk finding in the AJ Test directory. It isn't an active threat, but it is a risk to the directory's identity security posture. <br>",
  '### Finding Details: **Finding:** Guests can invite other guests for AJ-TEST-DIRECTORY **Finding Details:** Detects when guest users may invite more guests into the directory.',
  '',
  'Details: This check reads the external collaboration settings of the AJ Test directory and flags a setting that lets any guest invite more guests.',
  '',
  'Risk: An invited guest could bring in more outside accounts without review. <br><br> --- ### Recommendations: Please review the recommendations on Identity Findings page.',
].join('\n');

const MDR = [
  '## Primary Detection',
  '',
  'AJ test finding: the primary Detection is [AJ Test Detection](/secops/detections/aj-test/summary), with a Threat Score of `7.5`.',
  '',
  '## Key Entities Involved',
  '',
  '- AJ-TEST-LAPTOP',
  '- aj.test@example.com',
  '',
  '## Recommended Next Steps',
  '',
  '1. Ask the user whether they ran the script.',
  '2. Isolate AJ-TEST-LAPTOP if they did not.',
].join('\n');

test('Teams: an ITDR finding case shows its paragraphs as text, <br> as line breaks, and its recommendation', () => {
  const r = run(TEAMS, { kase: caseWith(ITDR), settings: { ...SETTINGS, section_length: 2000 } });
  assert.equal(r.skip, '');
  assert.equal(r.findings, [
    "ITDR Finding This case was opened automatically because Sophos ITDR found a new Medium risk finding in the AJ Test directory. It isn't an active threat, but it is a risk to the directory's identity security posture.",
    '',
    '**Finding Details**',
    '**Finding:** Guests can invite other guests for AJ-TEST-DIRECTORY **Finding Details:** Detects when guest users may invite more guests into the directory.',
    '',
    'Details: This check reads the external collaboration settings of the AJ Test directory and flags a setting that lets any guest invite more guests.',
    '',
    'Risk: An invited guest could bring in more outside accounts without review.',
  ].join('\n'));
  assert.equal(r.recommendations, 'Please review the recommendations on Identity Findings page.');
  const text = JSON.stringify(r.body);
  assert.doesNotMatch(text, /<br/i);
  assert.doesNotMatch(text, /#|---/);
  // No line is a whole paragraph in bold.
  for (const line of r.findings.split('\n')) assert.ok(!(line.startsWith('**') && line.endsWith('**') && line.length > 84), line);
});

test('Teams: real short headings stay bold, and the recommended next steps are their own section', () => {
  const r = run(TEAMS, { kase: caseWith(MDR) });
  assert.equal(r.findings, [
    '**Primary Detection**',
    '',
    'AJ test finding: the primary Detection is AJ Test Detection, with a Threat Score of 7.5.',
    '',
    '**Key Entities Involved**',
    '',
    '- AJ-TEST-LAPTOP',
    '- aj.test@example.com',
  ].join('\n'));
  assert.equal(r.recommendations, '1. Ask the user whether they ran the script.\n2. Isolate AJ-TEST-LAPTOP if they did not.');
});

test('Teams: heading and line break variants', () => {
  const content = [
    '  ### Endpoint: AJ-TEST-LAPTOP',
    'First line<br/>second line<br />third line<BR>fourth line',
    '---',
    '### **Bold heading**',
    'Text under it, with C# and #2 left alone.',
    '### This heading line is long enough to be a paragraph, and its colon comes far too late to be a label: so it stays text',
    '#### Timeline: 09:00 sign-in, 09:05 rule change, 09:10 mailbox export, all from the same address.',
  ].join('\n');
  const r = run(TEAMS, { kase: caseWith(content) });
  assert.equal(r.findings, [
    '**Endpoint: AJ-TEST-LAPTOP**',
    'First line',
    'second line',
    'third line',
    'fourth line',
    '',
    '**Bold heading**',
    'Text under it, with C# and #2 left alone.',
    'This heading line is long enough to be a paragraph, and its colon comes far too late to be a label: so it stays text',
    '**Timeline**',
    '09:00 sign-in, 09:05 rule change, 09:10 mailbox export, all from the same address.',
  ].join('\n'));
  assert.equal(r.recommendations, '');
  // A run of line breaks and blank lines leaves one blank line.
  assert.equal(run(TEAMS, { kase: caseWith('One<br><br><br><br>Two\n\n\n\n  \nThree <br> <br>\n---\n\nFour') }).findings, 'One\n\nTwo\n\nThree\n\nFour');
});

test('Teams: Section length still cuts long findings at a line break', () => {
  const long = Array.from({ length: 12 }, (_, i) => `AJ test paragraph ${i + 1}, padded out with enough words to fill the line.<br>`).join('');
  const r = run(TEAMS, { kase: caseWith(`### Summary\n${long}`), settings: { ...SETTINGS, section_length: 300 } });
  assert.ok(r.findings.endsWith(' ...'), r.findings);
  assert.ok(r.findings.length <= 304, r.findings.length);
  assert.ok(r.findings.startsWith('**Summary**\nAJ test paragraph 1,'));
  assert.doesNotMatch(r.findings, /<br/);
});

test('Teams: key findings that are empty, missing or rich text add no section', () => {
  for (const kf of [{ documentType: 'MARKDOWN', content: '' }, { documentType: 'RICH_TEXT', content: '<p>x</p>' }]) {
    const r = run(TEAMS, { kase: caseWith('', { keyFindings: kf }) });
    assert.equal(r.findings, '');
    assert.equal(r.recommendations, '');
  }
});

// Simple HTML, an HTML table as pandas writes it in MDR investigation findings, and a Markdown table.
const HTML = [
  '## Sign-in Summary',
  '',
  'AJ test finding: the account <b>aj.test@example.com</b> signed in from a <i>new</i> address &amp; changed its MFA method.<br><br>',
  '',
  '<div>',
  '<style scoped>',
  '    .dataframe tbody tr th {',
  '        vertical-align: top;',
  '    }',
  '</style>',
  '<table border="1" class="dataframe">',
  '  <thead>',
  '    <tr style="text-align: right;">',
  '      <th></th>',
  '      <th>EventTime</th>',
  '      <th>SourceAddress</th>',
  '      <th>Country</th>',
  '    </tr>',
  '  </thead>',
  '  <tbody>',
  '    <tr>',
  '      <th>0</th>',
  '      <td>2026-01-02 03:04:05</td>',
  '      <td>192.0.2.10</td>',
  '      <td>AJ Testland</td>',
  '    </tr>',
  '    <tr>',
  '      <th>1</th>',
  '      <td>2026-01-02 03:09:00</td>',
  '      <td>198.51.100.7</td>',
  '      <td></td>',
  '    </tr>',
  '  </tbody>',
  '</table>',
  '</div>',
  '',
  '<small>Source: AJ test lookup</small> <span class="note">checked</span>',
  '',
  '## Recommended Next Steps',
  '',
  '1. Reset the password for <strong>aj.test@example.com</strong>.',
  '2. Review the <em>MFA</em> methods.',
].join('\n');

const TABLE = [
  '## Activity Timeline',
  '',
  '| Time (UTC) | Detection | Threat Score |',
  '| --- | :---: | ---: |',
  '| 2026-01-02 03:04:05 | [AJ Test Detection](/secops/detections/aj-test/summary) | 7.5 |',
  '| 2026-01-02 03:05:00 | AJ Test **Blocked** | |',
  '',
  'Text after the table, with a pipe | in it, and a<b and c>d left alone.',
  '',
  '## Recommended Next Steps',
  '',
  '- Isolate AJ-TEST-LAPTOP.',
].join('\n');

const RAW = /<\/?(b|i|strong|em|small|span|div|style|table|thead|tbody|tr|th|td|br)\b|&amp;|^\s*\|.*\|\s*$/im;

test('Teams: simple HTML shows as bold, italic or plain text, and an HTML table as one line per row', () => {
  const r = run(TEAMS, { kase: caseWith(HTML), settings: { ...SETTINGS, section_length: 2000 } });
  assert.equal(r.findings, [
    '**Sign-in Summary**',
    '',
    'AJ test finding: the account **aj.test@example.com** signed in from a *new* address & changed its MFA method.',
    '',
    '- 0 · EventTime: 2026-01-02 03:04:05 · SourceAddress: 192.0.2.10 · Country: AJ Testland',
    '- 1 · EventTime: 2026-01-02 03:09:00 · SourceAddress: 198.51.100.7',
    '',
    'Source: AJ test lookup checked',
  ].join('\n'));
  assert.equal(r.recommendations, '1. Reset the password for **aj.test@example.com**.\n2. Review the *MFA* methods.');
  assert.doesNotMatch(JSON.stringify(r.body), /<\/?(b|i|strong|em|small|span|div|style|table|tr|th|td)\b|vertical-align|&amp;/);
});

test('Teams: a Markdown table shows as one line per row, and text that only looks like a tag stays', () => {
  const r = run(TEAMS, { kase: caseWith(TABLE) });
  assert.equal(r.findings, [
    '**Activity Timeline**',
    '',
    '- Time (UTC): 2026-01-02 03:04:05 · Detection: AJ Test Detection · Threat Score: 7.5',
    '- Time (UTC): 2026-01-02 03:05:00 · Detection: AJ Test **Blocked**',
    '',
    'Text after the table, with a pipe | in it, and a<b and c>d left alone.',
  ].join('\n'));
  assert.equal(r.recommendations, '- Isolate AJ-TEST-LAPTOP.');
  // A table with no blank line before it, right under a heading, with a bold tag in a cell. Spaces inside
  // the tag move outside the marks, since Markdown doesn't bold ** text **.
  const tight = run(TEAMS, { kase: caseWith('### Entities\n|Type|Name|\n|-|-|\n|Host|<b> AJ-TEST-LAPTOP </b>|\n|User|aj.test@example.com|') });
  assert.equal(tight.findings, '**Entities**\n- Type: Host · Name:  **AJ-TEST-LAPTOP** \n- Type: User · Name: aj.test@example.com');
});

test('Teams: comments show simple HTML and tables the same way', () => {
  const html = 'AJ test comment with <b>bold</b> and a table:\n\n| Host | Action |\n| --- | --- |\n| AJ-TEST-LAPTOP | Isolated |\n\nNo <u>raw</u> tags &amp; no @aj-test-user change.';
  const want = 'AJ test comment with **bold** and a table:\n\n- Host: AJ-TEST-LAPTOP · Action: Isolated\n\nNo raw tags & no @aj-test-user change.';
  const comments = [
    { id: 'c-9', authorId: 'aj-test-user', createdAt: '2026-01-02T03:04:05.000Z', comment: html },
    { id: 'c-8', authorId: 'aj-test-user', createdAt: '2026-01-02T03:00:00.000Z', comment: 'AJ test plain comment' },
  ];
  const shared = run(TEAMS, { kase: caseWith(MDR), comments });
  assert.deepEqual(shared.vars.sections.variables.recent.map((c) => c.text), [want, 'AJ test plain comment']);
  const one = run(TEAMS, { kase: caseWith(MDR), comments, settings: { ...SETTINGS, recent_comments: 1 } });
  assert.deepEqual(one.vars.sections.variables.recent.map((c) => c.text), [want]);
  const card = run(TEAMS, { event: 'Comment Added', kase: caseWith(MDR), comment: { id: 'c-10', authorId: 'aj-test-user', comment: html } });
  assert.equal(card.vars.card.variables.comment_text, want);
  assert.doesNotMatch(JSON.stringify(card.body), RAW);
});

test('Slack: a comment shows simple HTML as plain text and a table as one line per row', () => {
  const html = '<p>AJ test comment with <b>bold</b> and <i>italic</i> text.</p>\n\n| Host | Action |\n| --- | --- |\n| AJ-TEST-LAPTOP | Isolated |';
  const r = run(SLACK, { event: 'Comment Added', kase: caseWith(MDR), comment: { id: 'c-11', authorId: 'aj-test-user', comment: html } });
  assert.equal(r.skip, '');
  assert.equal(r.vars.card.variables.comment_text, 'AJ test comment with bold and italic text.\n\n- Host: AJ-TEST-LAPTOP · Action: Isolated');
  const plain = run(SLACK, { event: 'Comment Added', kase: caseWith(MDR), comment: { id: 'c-12', authorId: 'aj-test-user', comment: 'AJ test: score < 5 and > 3, @aj-test-user' } });
  assert.equal(plain.vars.card.variables.comment_text, 'AJ test: score < 5 and > 3, @aj-test-user');
});

const normal = { id: 'c-1', authorId: 'aj-test-user', comment: 'AJ test comment: the user confirmed the sign-in.' };
const internal = { ...normal, id: 'c-2', comment: 'AJ test internal note: not for the channel.', isInternal: true };

for (const [name, template, action] of [['Teams', TEAMS, 'Taegis.MicrosoftTeams.sendWorkflowMessage'], ['Slack', SLACK, 'Taegis.SalesforceSlack.sendMessage']]) {
  test(`${name}: an internal comment posts nothing, a normal one still posts`, () => {
    const kase = caseWith(MDR);
    // A case event carries the comment in case.delta.comment; a normal comment has no isInternal key.
    const skipped = run(template, { event: 'Comment Added', kase, comment: internal });
    assert.equal(skipped.skip, 'The comment is internal, so it was not posted.');
    assert.deepEqual(skipped.posts, []);
    const posted = run(template, { event: 'Comment Added', kase, comment: normal });
    assert.equal(posted.skip, '');
    assert.deepEqual(posted.posts, [action]);
    assert.match(JSON.stringify(posted.vars), /the user confirmed the sign-in/);
    assert.equal(run(template, { event: 'Comment Added', kase, comment: { ...normal, isInternal: false } }).skip, '');
    // A manual run can pass the comment as case.comment instead.
    const inputs = { event: 'Comment Added', settings: SETTINGS, case: { id: kase.id, title: kase.title, tenantId: '1', comment: internal } };
    assert.equal(evalCel(template.dsl.tasks.find((t) => t.name === 'read').let.internal_comment, { inputs, setup: { variables: { event: 'comment added' } } }, FNS), true);
    // Other events never count as internal.
    assert.equal(run(template, { event: 'Update', kase, comment: internal }).vars.read.variables.internal_comment, false);
  });
}

test('Teams: the card names the tenant and links the case, and each can be turned off', () => {
  const facts = (r) => r.body.find((b) => b.type === 'FactSet').facts;
  const actions = (r) => r.vars.build.variables.actions;
  // A case event names the tenant, so it isn't read again.
  const shared = run(TEAMS, { kase: caseWith(MDR), tenant: { name: 'AJ Test Event Tenant' } });
  assert.deepEqual(facts(shared)[0], { title: 'Tenant', value: 'AJ Test Event Tenant' });
  assert.deepEqual(shared.reads, ['fetch_case']);
  assert.deepEqual(actions(shared), [{ type: 'Action.OpenUrl', title: 'Open in Sophos Fusion', url: 'https://central.example.com/aj-test/secops/cases/case-1/summary' }]);
  // A run by hand or from a case carries no tenant, so the playbook reads it.
  const manual = run(TEAMS, { kase: caseWith(MDR) });
  assert.deepEqual(manual.reads, ['fetch_case', 'fetch_tenant']);
  assert.deepEqual(facts(manual)[0], { title: 'Tenant', value: 'AJ Test Tenant' });
  // Turned off: no Tenant row, no read for it, and no button.
  const off = run(TEAMS, { kase: caseWith(MDR), settings: { ...SETTINGS, show_tenant: false, show_case_link: false } });
  assert.equal(facts(off)[0].title, 'Severity');
  assert.deepEqual(off.reads, ['fetch_case']);
  assert.deepEqual(actions(off), []);
  // No name anywhere leaves the row out.
  const none = run(TEAMS, { kase: caseWith(MDR, { tenant: null }) });
  assert.equal(facts(none)[0].title, 'Severity');
});

test('Teams: the card says when the tenant name or the comments could not be read', () => {
  const ERROR = { status: { error: 'Taegis API Error (503): upstream unavailable' } };
  const text = (r) => r.body.filter((b) => b.type === 'TextBlock').map((b) => b.text);
  const tenantRow = (r) => r.body.find((b) => b.type === 'FactSet').facts.find((f) => f.title === 'Tenant');
  const UNREAD = 'The case comments could not be read.';
  const kase = caseWith(MDR);
  for (const answer of [ERROR, { outputs: {} }, {}]) {
    const comments = run(TEAMS, { kase, fail: { fetch_comments: answer } });
    assert.deepEqual(text(comments).slice(-2), ['Recent comments', UNREAD]);
    assert.deepEqual(tenantRow(comments), { title: 'Tenant', value: 'AJ Test Tenant' });
    const tenant = run(TEAMS, { kase, fail: { fetch_tenant: answer } });
    assert.deepEqual(tenantRow(tenant), { title: 'Tenant', value: 'Could not be read' });
    assert.ok(!text(tenant).includes(UNREAD));
    // The rest of the card still posts.
    for (const r of [comments, tenant]) assert.deepEqual([r.skip, r.posts], ['', ['Taegis.MicrosoftTeams.sendWorkflowMessage']]);
  }
  // Nothing to say when the reads answer with no comments, or weren't needed.
  for (const none of [{ outputs: { comments: [] } }, { outputs: { comments: null } }]) assert.ok(!text(run(TEAMS, { kase, fail: { fetch_comments: none } })).includes('Recent comments'));
  const off = run(TEAMS, { kase, settings: { ...SETTINGS, show_tenant: false, recent_comments: 0 } });
  assert.ok(!text(off).includes('Recent comments'));
  assert.equal(tenantRow(off), undefined);
  assert.deepEqual(tenantRow(run(TEAMS, { kase, tenant: { name: 'AJ Test Event Tenant' }, fail: { fetch_tenant: ERROR } })), { title: 'Tenant', value: 'AJ Test Event Tenant' });
});

test('Teams: with a bridge name the reply line names the statuses a Sophos MDR tenant uses, and without one there is none', () => {
  const reply = (r) => r.body.filter((b) => b.type === 'TextBlock' && String(b.text).startsWith('Reply in this channel')).map((b) => b.text);
  const kase = caseWith(MDR, { shortId: 'CSE00002' });
  assert.deepEqual(reply(run(TEAMS, { kase, settings: { ...SETTINGS, bridge_name: 'Fusion' } })), [
    'Reply in this channel: @Fusion in_progress CSE00002 | @Fusion customer_action_required CSE00002 | @Fusion close CSE00002 <verdict> <note> | @Fusion comment CSE00002 <text>',
  ]);
  assert.deepEqual(reply(run(TEAMS, { kase })), []);
});

// An approval request as the library's account takeover cleanup writes it, with a made-up user.
const REQUEST = [
  '**Approval needed: Microsoft 365 account takeover cleanup**',
  'From the detection Suspicious inbox forwarding.',
  '',
  'Nothing changes until someone approves request AP-7K2M9QX4. It is open until 2026-11-16 10:15:15 UTC.',
  '- Teams: @Fusion approve CSE00002 AP-7K2M9QX4, or @Fusion deny CSE00002 AP-7K2M9QX4',
  '- Slack: Approve or Deny on the message',
  '',
  '```',
  'approval-request: AP-7K2M9QX4',
  'approval-expires: 2026-11-16T10:15:15Z',
  'approval-source: Microsoft 365 account takeover cleanup',
  'approval-action: entra.revoke_sessions; user=00000000-0000-4000-8000-000000000001; label=aj.test@example.com',
  '```',
].join('\n');
const request = { id: 'c-20', authorId: 'playbook-subject', comment: REQUEST };
const strict = { ...SETTINGS, min_severity: 8, managed_by: 'self', post_comments: false, bridge_name: 'Fusion' };

test('Teams: an approval request always posts as Approval needed, without its approval- lines', () => {
  const kase = caseWith(MDR, { shortId: 'CSE00002', severity: 2 });
  const r = run(TEAMS, { event: 'Comment Added', kase, comment: request, settings: strict });
  assert.equal(r.skip, '');
  assert.deepEqual(r.posts, ['Taegis.MicrosoftTeams.sendWorkflowMessage']);
  assert.equal(r.vars.card.variables.headline, 'Approval needed');
  const text = r.vars.card.variables.comment_text;
  assert.doesNotMatch(text, /approval-|```|approves request/);
  // Under the headline: the request ID, its expiry and the two exact reply lines, and no general reply line.
  const lines = r.body.filter((b) => b.type === 'TextBlock').map((b) => b.text);
  assert.equal(lines[2], '**Request AP-7K2M9QX4**, open until {{DATE(2026-11-16T10:15:15Z, SHORT)}} {{TIME(2026-11-16T10:15:15Z)}}. Reply in this channel with one of these lines:');
  assert.deepEqual(lines.slice(3, 5), ['@Fusion approve CSE00002 AP-7K2M9QX4', '@Fusion deny CSE00002 AP-7K2M9QX4']);
  assert.equal(lines.some((l) => l.startsWith('Reply in this channel: ')), false);
  // The filters still hold for any other comment.
  assert.equal(run(TEAMS, { event: 'Comment Added', kase, comment: normal, settings: strict }).skip, 'The case is below the minimum severity, so nothing was posted.');
  // An internal or bridge comment that holds a request line still posts nothing.
  assert.equal(run(TEAMS, { event: 'Comment Added', kase, comment: { ...request, isInternal: true }, settings: strict }).skip, 'The comment is internal, so it was not posted.');
  assert.equal(run(TEAMS, { event: 'Comment Added', kase, comment: { ...request, comment: '[chat-sync] ' + REQUEST }, settings: strict }).skip, 'The comment came from the chat bridge, so it was not posted back.');
});

// A request whose human part runs past every cut still shows its ID and reply lines; the bridge name comes from the request when the setting is empty.
const LONG = REQUEST.replace('From the detection Suspicious inbox forwarding.', 'From the detection Suspicious inbox forwarding.\n\n' + Array.from({ length: 60 }, (_, i) => `- Inbox rule ${i}: forwards to rule${i}@example.com`).join('\n'));

test('Teams: a long approval request keeps its request ID and reply lines, in the card and in Recent comments', () => {
  const kase = caseWith(MDR, { shortId: 'CSE00002', severity: 2 });
  const r = run(TEAMS, { event: 'Comment Added', kase, comment: { ...request, comment: LONG }, settings: { ...strict, bridge_name: '' } });
  assert.ok(r.vars.card.variables.comment_text.endsWith('...'));
  const lines = r.body.filter((b) => b.type === 'TextBlock').map((b) => b.text);
  assert.deepEqual(lines.slice(3, 5), ['@Fusion approve CSE00002 AP-7K2M9QX4', '@Fusion deny CSE00002 AP-7K2M9QX4']);
  // A later card lists the request in Recent comments with its ID and reply lines, not cut mid-rule.
  const later = run(TEAMS, { event: 'Comment Added', kase: caseWith(MDR, { shortId: 'CSE00002' }), comment: normal, settings: { ...SETTINGS, bridge_name: 'Fusion' }, comments: [{ ...request, id: 'c-21', comment: LONG }] });
  const recent = later.body.filter((b) => b.type === 'Container').map((c) => c.items[c.items.length - 1].text);
  assert.equal(recent.length, 1);
  assert.match(recent[0], /^\*\*Approval needed: Microsoft 365 account takeover cleanup\*\*/);
  assert.ok(recent[0].endsWith('Request AP-7K2M9QX4: @Fusion approve CSE00002 AP-7K2M9QX4, or @Fusion deny CSE00002 AP-7K2M9QX4'), recent[0]);
});

test('Slack: an approval request posts with Approve and Deny buttons in place of the status buttons', () => {
  const kase = caseWith(MDR, { shortId: 'CSE00002', severity: 2 });
  const r = run(SLACK, { event: 'Comment Added', kase, comment: request, settings: { ...strict, two_way: true } });
  assert.equal(r.skip, '');
  assert.equal(r.vars.card.variables.headline, 'Approval needed');
  assert.doesNotMatch(r.vars.card.variables.comment_text, /approval-|```|approves request/);
  const blocks = r.vars.blocks.variables.list;
  assert.equal(blocks[2].text.text, '*Request AP-7K2M9QX4*, open until 2026-11-16 10:15:15 UTC. Approve or Deny below.\nIn Teams: `@Fusion approve CSE00002 AP-7K2M9QX4` or `@Fusion deny CSE00002 AP-7K2M9QX4`');
  const off = run(SLACK, { event: 'Comment Added', kase, comment: { ...request, comment: LONG }, settings: strict }).vars.blocks.variables.list;
  assert.equal(off[2].text.text, '*Request AP-7K2M9QX4*, open until 2026-11-16 10:15:15 UTC. Turn on Two-way buttons to approve or deny it here.\nIn Teams: `@Fusion approve CSE00002 AP-7K2M9QX4` or `@Fusion deny CSE00002 AP-7K2M9QX4`');
  const buttons = r.vars.build.variables.buttons;
  assert.deepEqual(buttons.map((b) => b.action_id), ['fusion_open', 'fusion_approve', 'fusion_deny']);
  assert.deepEqual(buttons.slice(1).map((b) => b.value), ['case-1|CSE00002|AP-7K2M9QX4', 'case-1|CSE00002|AP-7K2M9QX4']);
  assert.equal(buttons[1].confirm.confirm.text, 'Approve');
  // Without Two-way buttons only the link is there; on any other comment the status buttons are the Sophos MDR ones by default.
  assert.deepEqual(run(SLACK, { event: 'Comment Added', kase, comment: request, settings: strict }).vars.build.variables.buttons.map((b) => b.action_id), ['fusion_open']);
  const other = run(SLACK, { event: 'Comment Added', kase: caseWith(MDR), comment: normal, settings: { ...SETTINGS, two_way: true } });
  assert.deepEqual(other.vars.build.variables.buttons.map((b) => b.action_id), ['fusion_open', 'fusion_status_in_progress', 'fusion_status_customer_action_required', 'fusion_close', 'fusion_comment']);
});

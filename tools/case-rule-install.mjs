#!/usr/bin/env node
// Installs a library case rule, with its case template, in a Sophos Fusion tenant through the
// Cases GraphQL API. Without --install it only reads the tenant and says what it would do.
//
//   node tools/case-rule-install.mjs rules/<vendor>/<name> [--env-file <path>] [--tenant <id>]
//     [--method import|create] [--install]
//
// --method import (the default) sends case-rule.yaml, rule and template together, to the import
// that Automatic Cases uses, then saves the rule once more with updateCaseRule and no change. In a
// lab tenant an imported rule opened no case until that second save. Import puts the rule after
// the tenant's own rules, so it moves none of them.
// --method create imports the template alone, then makes the rule with createCaseRule, at the
// order after the tenant's last rule, so it moves none of them either.
//
// It reads the tenant's case types first. Older tenants list security_case, and the import makes
// the template's SECURITY_INVESTIGATION one. Newer tenants list investigation instead, and their
// import refuses the template, so the tool makes it with createCaseTemplate as an investigation case
// (severity from the file's priority, status new, Managed By Self, no assignee), then imports the
// rule on its own (it links to the template by name) or makes it with createCaseRule. A tenant with
// neither type gets a message and no write.
//
// Either way the rule keeps the state in the file, Test for a library entry, so it only writes Rule
// Logs until you turn it on. The tool refuses when the tenant already has a case rule or template
// with the entry's names. It never deletes anything and never touches a case.
//
// Credentials: SOPHOS_CLIENT_ID and SOPHOS_CLIENT_SECRET (and SOPHOS_TENANT_ID for a partner or
// organization credential) from the environment, or from the env file --env-file names. Keep that
// file outside the repo.

import path from 'node:path';
import { readFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { loadCredentials } from './lib/fusion-search.mjs';
import { casesClient, importYaml, allCaseRules, readUntil, createInput, resaveInput, templatePlan } from './lib/fusion-cases.mjs';
import { readCaseRuleYaml } from './lib/rules.mjs';

const USAGE = 'usage: case-rule-install.mjs rules/<vendor>/<name> [--env-file <path>] [--tenant <id>] [--method import|create] [--install]';

export function parseArgs(argv) {
  const o = { dir: null, envFile: null, tenant: null, method: 'import', install: false };
  const need = (i) => { if (i >= argv.length) throw new Error(`${argv[i - 1]} needs a value`); return argv[i]; };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--env-file') o.envFile = need(++i);
    else if (a === '--tenant') o.tenant = need(++i);
    else if (a === '--method') o.method = need(++i);
    else if (a === '--install') o.install = true;
    else if (a.startsWith('--')) throw new Error(`unknown option ${a}`);
    else if (!o.dir) o.dir = a;
    else throw new Error(`one entry at a time: ${a}`);
  }
  if (!o.dir) throw new Error('name a case rule entry folder');
  if (!['import', 'create'].includes(o.method)) throw new Error('--method is import or create');
  return o;
}

// The template document of a case-rule.yaml, on its own, for --method create.
export function templateText(yaml) {
  const parts = String(yaml).replace(/\r\n?/g, '\n').split(/^---\s*$/m);
  return parts[parts.length - 1].replace(/^\n/, '');
}

// The rule document of a case-rule.yaml, on its own, for a tenant whose import refuses the template.
export function ruleText(yaml) {
  const parts = String(yaml).replace(/\r\n?/g, '\n').split(/^---\s*$/m);
  return parts.find((p) => p.trim()).replace(/^\n/, '');
}

// Reads the entry and returns {yaml, rule, template}, or throws with what is wrong.
export async function readEntry(dir) {
  const meta = JSON.parse(await readFile(path.join(dir, 'meta.json'), 'utf8'));
  if (meta.kind !== 'case') throw new Error(`${dir} is a ${meta.kind} entry. Only a case rule installs this way; add detection rules by hand.`);
  const yaml = await readFile(path.join(dir, 'case-rule.yaml'), 'utf8');
  const doc = readCaseRuleYaml(yaml);
  if (!doc) throw new Error('case-rule.yaml doesn\'t read as a rule and its template. Run npm run validate.');
  return { yaml, rule: doc.rule, template: doc.template };
}

const same = (a, b) => a.order === b.order && a.state === b.state && a.updatedAt === b.updatedAt;
const an = (word) => `${/^[aeiou]/i.test(word) ? 'an' : 'a'} ${word}`;

// Installs the entry and returns a report. log gets one line per step.
export async function install(client, { yaml, rule, template }, { method = 'import', write = false, log = () => {}, wait = {} } = {}) {
  const before = await allCaseRules(client);
  const clash = before.find((r) => r.name === rule.name);
  if (clash) throw new Error(`the tenant already has a case rule named ${rule.name} (order ${clash.order}, ${clash.state}). Delete it first or leave it.`);
  const existing = await client.request('caseTemplate', { a: { name: template.name } }).catch(() => null);
  if (existing && existing.id) throw new Error(`the tenant already has a case template named ${template.name}. Delete it first or leave it.`);
  const types = (await client.request('caseTypes', {})).types || [];
  const statuses = (await client.request('casePrimaryStatuses', {})).primaryStatuses || [];
  const plan = templatePlan(template, types, statuses);
  const last = before.reduce((m, r) => Math.max(m, r.order || 0), 0);
  log(`The tenant has ${before.length} case rule${before.length === 1 ? '' : 's'}; the new rule goes after them, at order ${last + 1}.`);
  const inv = template.investigation || {};
  log(plan.model === 'older'
    ? `Its case types are the older set (${plan.types.join(', ')}): the import makes the template's ${inv.type} ${an(plan.caseType)} case.`
    : `Its case types are the newer set (${plan.types.join(', ')}), whose import refuses the template: it goes in with createCaseTemplate as ${an(plan.caseType)} case, severity ${plan.input.caseSeverity}, status new, Managed By Self, ${plan.input.caseAssignee ? `assignee ${plan.input.caseAssignee}` : 'no assignee'}.`);
  if (!write) {
    const steps = plan.model === 'newer'
      ? (method === 'import'
        ? `Would create the template ${template.name} with createCaseTemplate, import the rule ${rule.name} in ${rule.state} on its own, then save the rule once more with updateCaseRule.`
        : `Would create the template ${template.name} with createCaseTemplate, then create the rule ${rule.name} in ${rule.state} with createCaseRule.`)
      : (method === 'import'
        ? `Would import case-rule.yaml (rule ${rule.name} in ${rule.state}, template ${template.name}), then save the rule once more with updateCaseRule.`
        : `Would import the template ${template.name}, then create the rule ${rule.name} in ${rule.state} with createCaseRule.`);
    log(`${steps} Add --install to do it.`);
    return { installed: false, model: plan.model, caseType: plan.caseType };
  }
  let made;
  if (method === 'import' && plan.model === 'older') {
    await importYaml(client, yaml);
    log('Imported case-rule.yaml.');
    made = await resave(client, rule, wait, log);
  } else {
    const t = await addTemplate(client, yaml, template, plan, wait, log);
    try {
      if (method === 'import') {
        await importYaml(client, ruleText(yaml));
        log(`Imported the rule ${rule.name} on its own; the import links it to the template ${template.name} by name.`);
        made = await resave(client, rule, wait, log);
      } else {
        made = await client.request('createCaseRule', { i: createInput(rule, t.id, last + 1) });
        log(`Created ${rule.name} with createCaseRule at order ${last + 1}.`);
      }
    } catch (e) {
      throw new Error(`${e.message}. The template ${template.name} (${t.id}) is in the tenant with no rule, so delete it before you run this again`);
    }
  }
  const back = await readUntil(() => client.request('caseRule', { a: { id: made.id } }), (v) => v && v.id === made.id && v.template && v.template.name === template.name, wait);
  const after = await allCaseRules(client);
  const moved = before.filter((b) => { const a = after.find((x) => x.id === b.id); return !a || !same(a, b); }).map((b) => b.name);
  const typeId = back && back.template ? back.template.caseTypeId : null;
  const caseType = typeId ? (types.find((x) => x.id === typeId) || { name: typeId }).name : null;
  const report = { installed: true, id: back && back.id, order: back && back.order, state: back && back.state, template: back && back.template ? back.template.name : null, caseType, moved };
  log(`Read back: ${rule.name}, order ${report.order}, ${report.state}, template ${report.template}${caseType ? `, ${an(caseType)} case` : ''}.`);
  log(moved.length ? `CHECK: these case rules changed while it installed: ${moved.join(', ')}` : 'None of the tenant\'s other case rules changed.');
  if (report.state !== rule.state) log(`CHECK: the rule reads back ${report.state}, not ${rule.state} as in the file.`);
  if (caseType !== plan.caseType) log(`CHECK: the template reads back as ${caseType ? `${an(caseType)} case` : 'no case type'}, not ${plan.caseType}.`);
  return report;
}

// Reads an imported rule back by name and saves it once more with updateCaseRule and no change.
async function resave(client, rule, wait, log) {
  const read = await readUntil(() => client.request('caseRule', { a: { name: rule.name } }), (v) => v && v.id, wait);
  if (!read || !read.id) throw new Error(`the import answered, but no case rule named ${rule.name} reads back`);
  const made = await client.request('updateCaseRule', { i: resaveInput(read) });
  log(`Saved ${rule.name} once more with updateCaseRule, with no change.`);
  return made;
}

// Puts the template in on its own and returns it as it reads back: the import on older tenants,
// createCaseTemplate on newer ones.
async function addTemplate(client, yaml, template, plan, wait, log) {
  if (plan.model === 'newer') await client.request('createCaseTemplate', { i: plan.input });
  else await importYaml(client, templateText(yaml), { fileName: 'case-template.yaml' });
  const t = await readUntil(() => client.request('caseTemplate', { a: { name: template.name } }), (v) => v && v.id, wait);
  if (!t || !t.id) throw new Error(`${plan.model === 'newer' ? 'createCaseTemplate' : 'the import'} answered, but no case template named ${template.name} reads back`);
  log(plan.model === 'newer' ? `Created the template ${template.name} with createCaseTemplate.` : `Imported the template ${template.name}.`);
  return t;
}

async function main() {
  let opts;
  try { opts = parseArgs(process.argv.slice(2)); } catch (e) { console.error(`${e.message}\n${USAGE}`); process.exit(2); }
  const entry = await readEntry(opts.dir);
  const creds = await loadCredentials({ envFile: opts.envFile });
  if (opts.tenant) creds.tenantId = opts.tenant;
  const client = casesClient(creds, { log: (m) => console.error(`  ${m}`) });
  const report = await install(client, entry, { method: opts.method, write: opts.install, log: (m) => console.log(m) });
  if (report.installed) console.log('Installed in Test state. Read its Rule Logs under Security Operations > Cases > Automatic Cases before you set it to Enabled.');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((e) => {
    console.error(`case-rule-install: ${e.message}`);
    process.exit(1);
  });
}

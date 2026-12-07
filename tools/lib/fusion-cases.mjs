// A client for the Sophos Fusion Cases GraphQL API that installs a library case rule, for
// tools/case-rule-install.mjs. It sends only the documents below: reads of case rules, templates,
// case types and statuses, the YAML import, createCaseTemplate, createCaseRule and updateCaseRule.
// Never a delete, and nothing that touches a case. Credentials and the token never reach the output.
//
// What a lab tenant showed (20/11 to 22/11/2026): importInvestigationResources takes the YAML that
// Automatic Cases exports, creates the template and the rule and links them by name, keeps the file's
// state, and puts the rule after the tenant's own rules whatever order the file has. An imported
// rule opened no case until it was saved once more with updateCaseRule and no change; a rule made
// with createCaseRule worked at once. createCaseRule inserts at the order it is given and moves the
// tenant's rules from there down one, so the install gives it the order after the last rule.
//
// Tenants list one of two sets of case types (07/12/2026). The older set is incident_response,
// security_case, threat_hunt and informational, seen on XDR tenants without Sophos MDR; there the
// import makes SECURITY_INVESTIGATION a security_case case. The newer set is investigation, other,
// health_check and threat_hunt, and more on some tenants, seen on Sophos MDR tenants; there the
// import refuses every template ("invalid investigation type provided"), whatever type it names,
// but takes a rule document on its own and links it to an existing template by name. So on those
// tenants the template is made with createCaseTemplate, which wants a case type ID, an even
// severity from 2 to 10, a status ID and an assignee (an empty string is none).

import { SearchClient, GRAPHQL_URL } from './fusion-search.mjs';

const RULE = 'id name title description tags type order state filter appendFilter appendComment groupBy groupCount groupDuration groupExtendOnAppend searchQueries searchWindow tenantFilter skipDetectionPrioritization isGlobal updatedAt template { id name caseTypeId }';

export const CASE_DOCUMENTS = {
  caseRules: `query CaseRuleInstallRules($a: CaseRulesArguments!) {
  caseRules(arguments: $a) { totalCount rules { id name title order state updatedAt template { id name } } }
}`,
  caseRule: `query CaseRuleInstallRule($a: CaseRuleArguments!) {
  caseRule(arguments: $a) { ${RULE} }
}`,
  caseTemplate: `query CaseRuleInstallTemplate($a: CaseTemplateArguments!) {
  caseTemplate(arguments: $a) { id name title caseTypeId }
}`,
  caseTypes: `query CaseRuleInstallTypes {
  caseTypes(arguments: {}) { types { id name title managedBy supportedPrimaryStatusIds } }
}`,
  casePrimaryStatuses: `query CaseRuleInstallStatuses {
  casePrimaryStatuses(arguments: {}) { primaryStatuses { id name title isClosed } }
}`,
  createCaseTemplate: `mutation CaseRuleInstallCreateTemplate($i: CreateCaseTemplateInput!) {
  createCaseTemplate(input: $i) { id name title caseTypeId }
}`,
  createCaseRule: `mutation CaseRuleInstallCreate($i: CreateCaseRuleInput!) {
  createCaseRule(input: $i) { ${RULE} }
}`,
  updateCaseRule: `mutation CaseRuleInstallUpdate($i: UpdateCaseRuleInput!) {
  updateCaseRule(input: $i) { ${RULE} }
}`,
};

export const IMPORT_DOCUMENT = 'mutation CaseRuleInstallImport($input: ImportInvestigationResourcesInput!) { importInvestigationResources(input: $input) { __typename ... on InvestigationRule { id name title order state template { id name } } ... on InvestigationTemplate { id name title } } }';

// The fields updateCaseRule takes back unchanged. The order is left out: a rule keeps its place
// when the update doesn't name one.
export const UPDATE_KEYS = ['title', 'description', 'tags', 'state', 'filter', 'appendFilter', 'appendComment', 'groupBy', 'groupCount', 'groupDuration', 'groupExtendOnAppend', 'searchQueries', 'searchWindow', 'tenantFilter', 'skipDetectionPrioritization', 'isGlobal'];

export function casesClient(creds, opts = {}) {
  return new SearchClient(creds, { ...opts, documents: CASE_DOCUMENTS, retry: ['caseRules', 'caseRule', 'caseTemplate', 'caseTypes', 'casePrimaryStatuses'] });
}

// Sends a YAML file to importInvestigationResources, as the GraphQL multipart upload it takes.
// Returns the resources it created or updated: [{__typename, id, name, ...}].
export async function importYaml(client, yamlText, { fileName = 'case-rule.yaml' } = {}) {
  const tenant = await client.resolveTenant();
  const token = await client.getToken();
  const form = new FormData();
  form.append('operations', JSON.stringify({ query: IMPORT_DOCUMENT, variables: { input: { file: null } } }));
  form.append('map', JSON.stringify({ 0: ['variables.input.file'] }));
  form.append('0', new Blob([yamlText], { type: 'application/x-yaml' }), fileName);
  const res = await client.fetch(GRAPHQL_URL, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'X-Tenant-ID': tenant, Accept: 'application/json', 'Apollo-Require-Preflight': 'true' },
    body: form,
    redirect: 'manual',
  });
  if (res.status >= 300 && res.status < 400) throw new Error(`${new URL(GRAPHQL_URL).host} answered with a redirect (HTTP ${res.status}), which this tool refuses to follow`);
  const text = await res.text();
  let body = null;
  try { body = JSON.parse(text); } catch { body = null; }
  const errors = body && Array.isArray(body.errors) ? body.errors.map((e) => e.message).join('; ') : '';
  if (!res.ok || !body || errors || !body.data || !body.data.importInvestigationResources) throw new Error(`importInvestigationResources failed (HTTP ${res.status}): ${errors || text.slice(0, 300)}`);
  return body.data.importInvestigationResources;
}

export async function allCaseRules(client) {
  const out = [];
  for (let page = 1; page < 50; page++) {
    const d = await client.request('caseRules', { a: { page, perPage: 100 } });
    out.push(...(d.rules || []));
    if (out.length >= d.totalCount || !(d.rules || []).length) break;
  }
  return out;
}

// Reads until the read returns something that passes ok, since reads can lag a write.
export async function readUntil(read, ok, { tries = 10, waitMs = 2000 } = {}) {
  let v = null;
  for (let i = 0; i < tries; i++) {
    try { v = await read(); } catch { v = null; }
    if (ok(v)) return v;
    await new Promise((r) => setTimeout(r, waitMs));
  }
  return v;
}

// The createCaseRule input for the rule document of a case-rule.yaml, at the given order.
export function createInput(rule, templateId, order) {
  const out = {
    name: rule.name, title: rule.title, tags: rule.tags || [], type: rule.type || 'STATIC', order, state: rule.state,
    filter: rule.filter, appendFilter: rule.append_filter || '', groupBy: rule.group_by, groupCount: rule.group_count,
    skipDetectionPrioritization: rule.skip_alert_prioritization === true, isGlobal: rule.is_global === true, templateId,
  };
  if (rule.description) out.description = rule.description;
  return out;
}

// The updateCaseRule input that saves a rule again with every value it holds.
export function resaveInput(current) {
  const out = { id: current.id };
  for (const k of UPDATE_KEYS) if (current[k] !== null && current[k] !== undefined) out[k] = current[k];
  out.templateId = current.template && current.template.id;
  return out;
}

// The case type a template's investigation.type takes on each set of case types. The library's
// templates are all SECURITY_INVESTIGATION, the type you manage: Security Case on older tenants,
// Investigation on newer ones.
export const CASE_TYPE_MAP = { SECURITY_INVESTIGATION: { older: 'security_case', newer: 'investigation' } };

// A template's priority, "1" to "4", as the case severity createCaseTemplate takes: 4 Low, 6 Medium,
// 8 High, 10 Critical. An older tenant's export writes severity 6, 8 and 10 as "2", "3" and "4".
export function severityOf(priority) {
  const p = Number(priority);
  if (!Number.isInteger(p) || p < 1 || p > 4) throw new Error(`the template's priority is ${JSON.stringify(priority)}, not 1 to 4, so it has no case severity`);
  return p * 2 + 2;
}

// How the template goes in, from the tenant's case types and primary statuses. older: the import
// takes the file as it is. newer: the import refuses the template, so it carries the createCaseTemplate
// input. Throws when the tenant has nothing to map the template to; nothing has been written then.
export function templatePlan(template, types = [], statuses = []) {
  const inv = (template && template.investigation) || {};
  const names = types.map((t) => t.name);
  const want = CASE_TYPE_MAP[inv.type];
  if (!want) throw new Error(`the template's investigation.type is ${inv.type}, and this tool only places ${Object.keys(CASE_TYPE_MAP).join(', ')}. Nothing was written.`);
  if (names.includes(want.older)) return { model: 'older', caseType: want.older, types: names };
  const type = types.find((t) => t.name === want.newer);
  if (!type) throw new Error(`the tenant's case types are ${names.join(', ') || 'none'}. None is ${want.older} (older tenants) or ${want.newer} (newer tenants), so ${inv.type} has no case type to take. Nothing was written.`);
  if (type.managedBy === 'PROVIDER') throw new Error(`the tenant's ${want.newer} case type is managed by Sophos MDR only, so a case rule's own cases can't take it. Nothing was written.`);
  // OPEN, the status the import sets on older tenants, is new on newer ones.
  if (inv.status !== 'OPEN') throw new Error(`the template's investigation.status is ${inv.status}, and only OPEN maps to a status on newer tenants. Nothing was written.`);
  const allowed = Array.isArray(type.supportedPrimaryStatusIds) ? type.supportedPrimaryStatusIds : null;
  const status = statuses.find((s) => s.name === 'new' && (!allowed || allowed.includes(s.id)));
  if (!status) throw new Error(`the tenant has no new status for ${want.newer} cases, so the template has no status to start in. Nothing was written.`);
  const input = templateInput(template, { caseTypeId: type.id, casePrimaryStatusId: status.id, caseSeverity: severityOf(inv.priority) });
  return { model: 'newer', caseType: want.newer, types: names, input };
}

// The createCaseTemplate input for the template document of a case-rule.yaml. Cases from your own
// case rules are Managed By Self, as the import makes them on older tenants.
export function templateInput(template, { caseTypeId, casePrimaryStatusId, caseSeverity }) {
  const inv = template.investigation || {};
  const out = {
    name: template.name, title: template.title, tags: template.tags || [],
    caseTypeId, caseSeverity, caseTitle: inv.title, caseTags: inv.tags || [], caseKeyFindingsPrompts: [],
    caseAssignee: typeof inv.assignee === 'string' ? inv.assignee : '', casePrimaryStatusId, caseManagedBy: 'CUSTOMER',
    usages: inv.usages || ['AUTO_INVESTIGATION'], generateKeyFindings: inv.generate_key_findings === true,
  };
  if (template.description) out.description = template.description;
  return out;
}

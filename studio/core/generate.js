// Writes parser scripts from the studio's plan: a standalone parser, or a parent plus one
// child per event type. Every script starts with a header that says it is an emulator
// result and has not been run in Sophos NG-SIEM.

import { TOOL_NAME, TOOL_VERSION, REPO } from './version.js';
import { schemaInfo, fieldsByParser, hasEventMetadata, GENERIC } from './schemas.js';
import { hasYear } from './gotime.js';
import { LEEF_PIPES, cefValuePattern } from './formats.js';
import { runParsers } from './engine.js';
import { RESTRICTED } from './lint.js';

export function upperSlug(s) {
  return String(s || '').toUpperCase().normalize('NFKD').replace(/[̀-ͯ]/g, '').replace(/[^A-Z0-9]+/g, '_').replace(/^_+|_+$/g, '');
}

export function baseName(vendor, product, format) {
  const v = upperSlug(vendor);
  let p = upperSlug(product);
  if (v && p.startsWith(`${v}_`)) p = p.slice(v.length + 1);
  if (p === v) p = '';
  return [v || 'VENDOR', p || null, upperSlug(format || 'LOG')].filter(Boolean).join('_');
}

const FORMAT_NAME = { json: 'JSON', cef: 'CEF', leef: 'LEEF', kv: 'key=value', csv: 'delimited text', xml: 'XML', text: 'plain text', syslog: 'plain text' };

export function headerComment(plan, extra = []) {
  const vendor = plan.vendor && plan.product && plan.product.toLowerCase().startsWith(plan.vendor.toLowerCase()) ? '' : plan.vendor;
  const src = [vendor, plan.product, plan.version].filter(Boolean).join(' ');
  return [
    `# ${TOOL_NAME} ${TOOL_VERSION}: https://github.com/${REPO}`,
    '# Emulator result, not run in Sophos NG-SIEM. Test with Parse Message and Run Test before you turn it on.',
    src ? `# Source: ${src}, ${FORMAT_NAME[plan.format] || plan.format || 'unknown format'} over ${shipLabel(plan.shipMethod)}.` : null,
    ...extra.map((x) => `# ${x}`),
  ].filter(Boolean);
}

export function shipLabel(m) {
  return { syslog: 'syslog to the data collector', 'http-ingest': 'HTTP Ingest', s3: 'Amazon S3', azure: 'Azure Event Hubs', other: 'another transport' }[m] || 'an unknown transport';
}

// Sophos Fusion won't save a parser with *= anywhere in it, and text from the sample can hold one. So
// a string is split there, a pattern gets [=] for the =, or \= inside a character class, and a
// comment gets a space. A pattern someone typed with \Q in it is left as it is, for the lint to flag.
const q = (s) => `"${String(s).replace(/\\/g, '\\\\').replace(/"/g, '\\"').replaceAll('*=', '*" + "=')}"`;
// Reads *= or \*=, any other escape, or a whole character class.
const PATTERN_PIECE = /\\?\*=|\\[^]|\[\^?\]?(?:\[:\^?\w+:\]|\\[^]|[^\]\\])*\]/g;
const savablePattern = (p) => (p.includes('\\Q') ? p : p.replace(PATTERN_PIECE, (m) => (m.startsWith('[') ? m.replaceAll('*=', '*\\=') : m.replace(/\*=$/, '*[=]'))));
const script = (lines) => lines.map((l) => (l.startsWith('#') ? l.replaceAll('*=', '* =') : l)).join('\n') + '\n';

function escapeRe(s) { return String(s).replace(/[\\^$.*+?()[\]{}|]/g, '\\$&'); }

// The syslog header (an optional <PRI>, then a version, a BSD or ISO time and the host) and the
// program tag the studio takes off a line before reading its columns, as a Go pattern.
const SYSLOG_CUT = '^(?:<\\d{1,3}>)?(?:(?:\\d\\s+)?(?:(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\\s+\\d{1,2}\\s+\\d{2}:\\d{2}:\\d{2}|\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:?\\d{2})?)\\s+\\S+\\s)?(?:[A-Za-z0-9_./-]+(?:\\[\\d+\\])?:\\s+)?';

// Lines that split the message, and how to read one field from the result.
export function extraction(plan) {
  const x = plan.extract || {};
  switch (plan.format) {
    case 'json':
      return {
        lines: x.jsonAtEnd
          ? [
            '# Cut the JSON object off the end of the line, then parse it. JSON() of a capture that',
            '# didn\'t match fails the event, so a line with no JSON object at its end gets no fields.',
            'jsonMatch = originalData$|(\\{.*})$',
            'json = IF jsonMatch[1] != "" THEN JSON(jsonMatch[1]) ELSE NULL',
          ]
          : ['json = JSON(originalData$)'],
        read: (m) => `json[${q(m.path || `$.${m.key}`)}]`,
      };
    case 'cef': {
      // A key named by a label CEF() doesn't resolve is read from the key that has that label,
      // checked on each line, since the label can sit on another key in another line.
      const labelled = new Map((plan.keys || []).filter((k) => k.labels && k.labels.length).map((k) => [k.key, k.labels]));
      const cefRead = (m) => {
        if (m.index !== undefined && m.index !== null) return `values[${m.index}]`;
        let out = `values[${q(m.key)}]`;
        for (const b of [...(labelled.get(m.key) || [])].reverse()) out = `(IF STRING(values[${q(`${b}Label`)}]) == ${q(m.key)} THEN values[${q(b)}] ELSE ${out})`;
        return out;
      };
      // A key the sample shows cut by an unescaped = in its value is read from the line.
      const cut = (plan.keys || []).filter((k) => k.cut);
      const whole = new Map(cut.map((k) => [k.key, `${k.cut.replace(/[^A-Za-z0-9_]/g, '_')}Whole`]));
      const lines = ['values = CEF(originalData$)'];
      if (cut.length) {
        lines.push(
          '',
          '# A value with an unescaped = in it, as in GET /search?q=1, makes CEF() cut it at the word before',
          '# the = and start a new key there. When the value holds one, it is read from the line up to the',
          '# next key name and = instead; otherwise CEF()\'s value stands.',
        );
      }
      for (const k of cut) {
        const v = k.cut.replace(/[^A-Za-z0-9_]/g, '_');
        lines.push(
          `${v}Line = originalData$|${cefValuePattern(k.cut)}`,
          `${v}Raw = STRING(${v}Line["v"])`,
          `${v}Eq = ${v}Raw|(?:^|[^\\\\])(?P<e>[=])`,
          `${v}Whole = IF ${v}Eq["e"] != "" THEN ${v}Raw ELSE ${cefRead(k)}`,
        );
      }
      const read = (m) => ((m.index === undefined || m.index === null) && whole.has(m.key) ? whole.get(m.key) : cefRead(m));
      return { lines, read };
    }
    case 'leef': {
      const read = (m) => (m.index !== undefined && m.index !== null ? `values[${m.index}]` : `values[${q(m.key)}]`);
      if (!x.leefPipes) return { lines: ['values = LEEF(originalData$)'], read };
      return {
        lines: [
          '# Some lines put | between their pairs. LEEF() reads the first pair of such a line as its',
          '# delimiter field, so those lines are read with | as the delimiter. Their first pair stays values[5].',
          `leefPipes = originalData$|${LEEF_PIPES}`,
          'values = IF leefPipes[0] != "" THEN LEEF(originalData$, "|") ELSE LEEF(originalData$)',
        ],
        read,
      };
    }
    case 'kv': {
      const delim = x.delim ?? ' ';
      const sep = x.sep ?? '=';
      // The sample's lines start their pairs at one of these keys.
      const first = x.firstKey ? [x.firstKey] : x.firstKeys || [];
      const start = first.length ? `(${first.length > 1 ? `(?:${first.map(escapeRe).join('|')})` : escapeRe(first[0])}${escapeRe(sep)}.*)$` : '(.*)$';
      return {
        lines: [
          `# Everything from the first ${first.length === 1 ? first[0] : 'key'}${sep} on is ${delim === ' ' ? 'space' : JSON.stringify(delim)}-separated key${sep}value pairs.`,
          `body = originalData$|${savablePattern(start)}`,
          `vals = SPLIT_NAME_VALUES(body[1], ${q(delim)}, ${q(sep)}, "\\"")`,
        ],
        read: (m) => `vals[${q(m.key)}]`,
      };
    }
    case 'csv': {
      const delim = x.delim ?? ',';
      return {
        lines: [
          '# Delimited fields, read by position. SPLIT() reads CSV quotes, so a quoted value keeps the delimiters inside it.',
          x.syslogCut ? '# The columns start after the syslog header and program tag, so both come off the line first.' : null,
          x.syslogCut ? `body = originalData$|${SYSLOG_CUT}(.*)$` : x.prefix ? `body = originalData$|${escapeRe(x.prefix)}(.*)$` : null,
          `parts = SPLIT(${x.syslogCut || x.prefix ? 'body[1]' : 'message'}, ${q(delim)})`,
        ].filter(Boolean),
        read: (m) => `parts[${m.index}]`,
      };
    }
    default:
      if (x.pattern) {
        return {
          lines: ['# No key/value structure, so one capture pattern with named groups reads the line.', '# A capture runs to the end of the line, so keep comments off it.', `m = originalData$|${savablePattern(x.pattern)}`],
          read: (m) => `m[${q(m.key)}]`,
        };
      }
      return {
        lines: ['# No structure was found. Write capture patterns, for example:', '# m = originalData$|user=(?P<user>\\S+) from (?P<src>\\S+)'],
        read: () => 'NULL',
      };
  }
}

function varName(key, used) {
  let v = 'md_' + String(key).toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 30);
  while (used.has(v)) v += '_';
  used.add(v);
  return v;
}

// INT() fails the event on anything but a whole number, "" and "N/A" included, so the value goes
// through a capture that only matches one, and anything else gives NULL (checked in a lab tenant).
// A capture can't read a function call, so STRING() goes in a variable first.
function intLines(field, src, scale = '') {
  const v = field.replace(/\$/g, '').replace(/[^A-Za-z0-9_]/g, '_');
  return [
    `${v}Text = STRING(${src})`,
    `${v}Num = ${v}Text|^\\s*(?P<n>[-+]?\\d{1,18})\\s*$`,
    `${field} = IF ${v}Num["n"] != "" THEN INT(${v}Num["n"], 10)${scale} ELSE NULL`,
  ];
}

// One mapping -> statements.
export function mappingLines(m, read, sampleValues = []) {
  const src = read(m);
  const t = m.transform || { kind: 'none' };
  const field = m.field;
  switch (t.kind) {
    case 'int': return intLines(field, src);
    // LOWERCASE() and UPPERCASE() fail the event on a number, TRUE or FALSE, so the value goes
    // through STRING() first, which gives "" for a missing value (checked in a lab tenant).
    case 'lower': return [`${field} = LOWERCASE(STRING(${src}))`];
    case 'upper': return [`${field} = UPPERCASE(STRING(${src}))`];
    case 'string': return [`${field} = STRING(${src})`];
    case 'replace': return [`${field} = REPLACE(${src}, ${q(t.from ?? '')}, ${q(t.to ?? '')})`];
    case 'bool': return [`${field} = LOWERCASE(STRING(${src})) == "true"`];
    case 'epoch-s': return [`# ${m.key} is epoch seconds; the field takes microseconds.`, ...intLines(field, src, ' * 1000000')];
    case 'epoch-ms': return [`# ${m.key} is epoch milliseconds; the field takes microseconds.`, ...intLines(field, src, ' * 1000')];
    case 'datetime': {
      const layout = t.layout || '2006-01-02T15:04:05Z07:00';
      const value = t.join ? `${src} + " " + ${read({ key: t.join, path: `$.${t.join}` })}` : src;
      const twoDigit = hasYear(layout) ? '' : ', TRUE';
      // A time before 1970, such as the zero date 0001-01-01T00:00:00Z some sources send for "not
      // set", wraps the unsigned field to a huge number, so it gives NULL and the event keeps the
      // ingest time. A DATETIME value compares with a number as its microseconds, and NULL > 0 is
      // false (checked in a lab tenant).
      const v = `${field.replace(/\$/g, '').replace(/[^A-Za-z0-9_]/g, '_')}Time`;
      return [
        `# A time before 1970, such as the zero date 0001-01-01T00:00:00Z, would wrap ${field}, so it gives NULL.`,
        `${v} = DATETIME(${value}, ${q(layout)}${twoDigit})`,
        `${field} = IF ${v} > 0 THEN ${v} ELSE NULL`,
      ];
    }
    case 'dns-type': return [
      '# query_type takes the DNS type number; the log sends the name.',
      `qtype = UPPERCASE(STRING(${src}))`,
      `${field} = NULL`,
      ...[['A', 1], ['NS', 2], ['CNAME', 5], ['SOA', 6], ['PTR', 12], ['MX', 15], ['TXT', 16], ['AAAA', 28], ['SRV', 33], ['HTTPS', 65], ['ANY', 255]].map(([n, v]) => `${field} = IF qtype == "${n}" THEN ${v} ELSE ${field}`),
    ];
    case 'dns-rcode': return [
      '# response_code takes the DNS RCODE number; the log sends the name.',
      `rcode = UPPERCASE(STRING(${src}))`,
      `${field} = NULL`,
      ...[['NOERROR', 0], ['FORMERR', 1], ['SERVFAIL', 2], ['NXDOMAIN', 3], ['NOTIMP', 4], ['REFUSED', 5]].map(([n, v]) => `${field} = IF rcode == "${n}" THEN ${v} ELSE ${field}`),
    ];
    case 'protocol': {
      const numeric = sampleValues.length && sampleValues.every((v) => /^\d+$/.test(String(v)));
      if (numeric) return intLines(field, src);
      return [
        '# The field takes the IANA protocol number; the log sends a name.',
        `proto = UPPERCASE(STRING(${src}))`,
        `${field} = IF proto == "TCP" THEN 6 ELSE 0`,
        `${field} = IF proto == "UDP" THEN 17 ELSE ${field}`,
        `${field} = IF proto == "ICMP" THEN 1 ELSE ${field}`,
      ];
    }
    case 'priority': {
      // The standard CEF bands. LEEF's sev runs 1 to 10 the same way, without the names.
      const v = `${field.replace(/\$/g, '').replace(/[^A-Za-z0-9_]/g, '_')}Raw`;
      const any = (xs) => xs.map((x) => `${v} == ${q(x)}`).join(' OR ');
      return [
        `# ${field} runs from 1 (highest) to 5 (lowest). The severity runs 0 to 10, or Low, Medium, High and`,
        '# Very-High: 9 to 10 is 1, 7 to 8 is 2, 4 to 6 is 3, 1 to 3 is 4 and 0 is 5. Unknown and anything else give NULL.',
        `${v} = LOWERCASE(STRING(${src}))`,
        `${field} = NULL`,
        `${field} = IF ${any(['9', '10', 'very-high'])} THEN 1 ELSE ${field}`,
        `${field} = IF ${any(['7', '8', 'high'])} THEN 2 ELSE ${field}`,
        `${field} = IF ${any(['4', '5', '6', 'medium'])} THEN 3 ELSE ${field}`,
        `${field} = IF ${any(['1', '2', '3', 'low'])} THEN 4 ELSE ${field}`,
        `${field} = IF ${v} == "0" THEN 5 ELSE ${field}`,
      ];
    }
    case 'enum': {
      const v = `${field.replace(/\$$/, '').replace(/\./g, '_')}Raw`;
      const lines = [
        `# ${field} takes a ${t.type} name. Values not listed fall to ${t.default}.`,
        `${v} = LOWERCASE(STRING(${src}))`,
        `${field} = ${q(t.default)}`,
      ];
      for (const r of t.map || []) {
        if (!r.member || r.match === undefined || r.match === '') continue;
        const cond = r.kind === 'equals' ? `${v} == ${q(String(r.match).toLowerCase())}` : `CONTAINS(${v}, ${q(String(r.match).toLowerCase())})`;
        lines.push(`${field} = IF ${cond} THEN ${q(r.member)} ELSE ${field}`);
      }
      return lines;
    }
    case 'const': return [`${field} = ${q(t.value ?? '')}`];
    default: return [`${field} = ${src}`];
  }
}

function sampleFor(unit, lines) {
  const i = (unit.lines && unit.lines.length) ? unit.lines[0] : 0;
  return lines[i] ?? lines[0] ?? '';
}

// A script whose !SAMPLE line Sophos Fusion won't save gets the first other line it reads. When there
// is none, it goes without one, and its header says so.
function savableSamples(parsers, sampleLines) {
  const refused = (l) => RESTRICTED.some((r) => l.includes(r));
  const first = (p) => p.text.slice(0, p.text.indexOf('\n'));
  if (!parsers.some((p) => refused(first(p)))) return parsers;
  const results = runParsers(parsers, sampleLines);
  return parsers.map((p) => {
    if (!refused(first(p))) return p;
    const lines = p.text.split('\n');
    const other = results.findIndex((r, i) => !refused(sampleLines[i]) && String(r.extractor_path || '').split(' > ').includes(p.name));
    if (other !== -1) lines[0] = `!SAMPLE=${sampleLines[other]}`;
    else {
      lines.shift();
      // After the header comment, which sits between the first two empty lines.
      lines.splice(lines.indexOf('', lines.indexOf('') + 1), 0, '# No !SAMPLE line: Sophos Fusion won\'t save one with a * right before an =, and the sample has no other line this parser reads.');
    }
    return { ...p, text: lines.join('\n') };
  });
}

// A mapping with alts reads another key on the lines of some event types, which lack its own key.
function altRead(m, read) {
  const cond = (a) => a.values.map((v) => `STRING(${read(a.when)}) == ${q(v)}`).join(' OR ');
  const src = m.alts.reduceRight((acc, a) => `(IF ${cond(a)} THEN ${read(a)} ELSE ${acc})`, read(m));
  return (x) => (x === m ? src : read(x));
}

function unitBody(plan, unit, read, keysByName) {
  const out = [];
  for (const m of unit.mappings || []) {
    if (!m.field) continue;
    const k = keysByName.get(m.key);
    if (m.alts && m.alts.length) {
      for (const a of m.alts) out.push(`# ${m.field} reads ${a.key} where ${a.when.key} is ${a.values.join(' or ')}, since those lines have no ${m.key}.`);
      out.push(...mappingLines(m, altRead(m, read), k ? k.values : []));
      continue;
    }
    out.push(...mappingLines(m, read, k ? k.values : []));
  }
  if (unit.metadata && hasEventMetadata(unit.schema)) {
    const mapped = new Set((unit.mappings || []).filter((m) => m.field).flatMap((m) => [m.key, ...(m.alts || []).map((a) => a.key)]));
    const extra = (unit.keys || []).filter((k) => !mapped.has(k.key) && k.key !== (plan.split && plan.split.key) && !k.header).slice(0, 25);
    if (extra.length) {
      const used = new Set();
      out.push('', '# Keys with no field of their own go to event_metadata as key/value records.');
      const names = [];
      for (const k of extra) {
        const v = varName(k.key, used);
        names.push(v);
        out.push(`${v}.key$ = ${q(k.key)}`, `${v}.value$ = STRING(${read(k)})`);
      }
      out.push(`eventMetadata$.record$ = [${names.join(', ')}]`);
    }
  }
  return out;
}

// plan: {vendor, product, version, format, shipMethod, sensorType, baseName, confirm, extract,
//   split: {key, path, index} | null, units: [{name, eventType, schema, mappings, metadata, keys, lines}]}
// sampleLines: all sample lines. Returns [{name, role, parent, schema, text}].
export function generateParsers(plan, sampleLines) {
  const ex = extraction(plan);
  const keysByName = new Map((plan.keys || []).map((k) => [k.key, k]));
  const json = plan.format === 'json';
  const confirmLines = (c) => [`!CONFIRMWITH=${c.kind || 'PATTERN'}`, `!CONFIRMSTRING=${c.kind === 'EXPRESSION' ? c.text || '' : savablePattern(c.text || '')}`];
  const sensor = plan.sensorType ? [`sensorType$ = ${q(plan.sensorType)}`] : [];
  if (!plan.split || (plan.units || []).length <= 1 && !plan.forceParent) {
    const unit = plan.units[0];
    const lines = [
      `!SAMPLE=${sampleFor(unit, sampleLines)}`,
      ...confirmLines(plan.confirm || {}),
      `!SCHEMA=${unit.schema}`,
      ...(json ? ['!TRIMALLOFF'] : []),
      '',
      ...headerComment(plan, [`Standalone parser for the ${schemaInfo(unit.schema)?.name || unit.schema} schema.`]),
      '',
      ...ex.lines,
      '',
      ...sensor,
      ...unitBody(plan, unit, ex.read, keysByName),
    ];
    return savableSamples([{ name: unit.name, role: 'standalone', schema: unit.schema, text: script(lines) }], sampleLines);
  }
  const parentName = plan.parentName || `${plan.baseName}_PARENT`;
  const splitRead = ex.read(plan.split);
  const parent = [
    `!SAMPLE=${sampleLines[0] ?? ''}`,
    ...confirmLines(plan.confirm || {}),
    `!SCHEMA=${GENERIC}`,
    ...(json ? ['!TRIMALLOFF'] : []),
    '',
    ...headerComment(plan, ['Parent: recognizes every message from this source and hands the parsed fields to its children.', ...(json ? ['!TRIMALLOFF stops TRIM_ALL() stripping braces from JSON values.'] : [])]),
    '',
    ...ex.lines,
    '',
    '# Variables and $ fields set here are visible to every child.',
    `eventType$ = ${splitRead}`,
    ...sensor,
  ];
  const out = [{ name: parentName, role: 'parent', schema: GENERIC, text: script(parent) }];
  for (const unit of plan.units) {
    if (!unit.schema || unit.schema === GENERIC) continue;
    const lines = [
      `!SAMPLE=${sampleFor(unit, sampleLines)}`,
      '!CONFIRMWITH=EXPRESSION',
      `!CONFIRMSTRING=eventType$==${q(unit.eventType)}`,
      `!SCHEMA=${unit.schema}`,
      ...(json ? ['!TRIMALLOFF'] : []),
      '',
      ...headerComment(plan, [`Child of ${parentName}: ${unit.eventType} to the ${schemaInfo(unit.schema)?.name || unit.schema} schema.`, `${plan.format === 'json' ? 'json' : plan.format === 'kv' ? 'vals' : plan.format === 'csv' ? 'parts' : 'values'}, eventType$ and sensorType$ come from the parent.`]),
      '',
      ...unitBody(plan, unit, ex.read, keysByName),
    ];
    out.push({ name: unit.name, role: 'child', parent: parentName, schema: unit.schema, text: script(lines) });
  }
  return savableSamples(out, sampleLines);
}

export function childName(base, schemaId, eventType, taken) {
  const s = upperSlug((schemaInfo(schemaId) || {}).name || 'GENERIC');
  let name = `${base}_CHILD_${s}`;
  if (taken.has(name)) name = `${base}_CHILD_${upperSlug(eventType).slice(0, 24).replace(/_$/, '') || s}`;
  while (taken.has(name)) name += '_2';
  taken.add(name);
  return name;
}

export function fieldExists(schemaId, field) {
  return fieldsByParser(schemaId).has(String(field).split('.')[0]);
}

// Built-in functions from the Fusion "Custom parser syntax" page.
// Each entry: [minArgs, maxArgs, implementation(ctx, args, rawArgs)]. Most take evaluated
// arguments; TENANT_LOOKUP takes its third argument unevaluated, as the docs describe.

import {
  JsonValue, ObjValue, RecordValue, TimeValue, MatchValue, RuntimeError, ParseErrorSignal,
  toStr, toPlain, wrapJson, isList, typeName, truthy, goJson, goJsonList, goJsonPlain,
} from './values.js';
import { exists } from './jsonpath.js';
import { goParse, goParseAuto } from './gotime.js';
import { goReplaceAll } from './goregex.js';
import { parseCef, parseLeef, splitCsv, splitNameValues, urlParse, idxOfTld, isValidIp, isRfc1918 } from './formats.js';

const str = (v) => (v === null || v === undefined ? null : toStr(v));

function utf8Length(s) {
  return new TextEncoder().encode(s).length;
}

function lengthOf(v, mode) {
  if (mode !== undefined && mode !== null) {
    const m = String(mode).toLowerCase();
    if (m === 'list') {
      if (v === null) return 0;
      if (isList(v)) return v.length;
      if (v instanceof JsonValue && Array.isArray(v.value)) return v.value.length;
      if (typeof v === 'string') return v.trim() ? 1 : 0;
      return null;
    }
    if (m === 'bytes' || m === 'string') return v === null ? 0 : typeof v === 'string' ? utf8Length(v) : null;
    if (m === 'keys' || m === 'object') {
      if (v === null) return 0;
      if (v instanceof ObjValue) return v.map.size;
      if (v instanceof JsonValue && v.value && typeof v.value === 'object' && !Array.isArray(v.value)) return Object.keys(v.value).length;
      return null;
    }
    throw new RuntimeError(`LENGTH mode "${mode}" is not one of list, bytes, string, keys, object`);
  }
  if (v === null) return 0;
  if (v instanceof JsonValue && v.doc) throw new RuntimeError('LENGTH does not support value type: JSONDATA. Count a part of the JSON, as in LENGTH(json["$.items"]), or use LENGTH(STRING(json)).', 'type');
  if (typeof v === 'string') return utf8Length(v);
  if (isList(v)) return v.length;
  if (v instanceof ObjValue) return v.map.size;
  if (v instanceof JsonValue) {
    if (Array.isArray(v.value)) return v.value.length;
    if (v.value && typeof v.value === 'object') return Object.keys(v.value).length;
  }
  throw new RuntimeError(`LENGTH does not take a ${typeName(v)}`);
}

function unwrapList(v) {
  if (v === null || v === undefined) return [];
  if (isList(v)) return v;
  if (v instanceof JsonValue && Array.isArray(v.value)) return v.value.map(wrapJson);
  return [v];
}

function objectEntries(v) {
  if (v instanceof ObjValue) return [...v.map];
  if (v instanceof JsonValue && v.value && typeof v.value === 'object' && !Array.isArray(v.value)) return Object.entries(v.value);
  return null;
}

// INT() is strict, like Go's strconv.ParseInt: "1 " with a trailing space is an error that
// fails the event (checked in a lab tenant). The base is required: the engine rejects a parser
// that calls INT(value) with one argument.
function parseIntGo(s, base) {
  if (typeof s === 'number') return Math.trunc(s);
  if (s === null || s === undefined) return null;
  const b = Number(base ?? 10);
  let t = String(s);
  let neg = false;
  if (t.startsWith('-') || t.startsWith('+')) { neg = t[0] === '-'; t = t.slice(1); }
  const digits = '0123456789abcdefghijklmnopqrstuvwxyz'.slice(0, b);
  if (!t || [...t.toLowerCase()].some((c) => !digits.includes(c))) throw new RuntimeError(`INT could not read "${s}" in base ${b}`, 'int');
  const n = parseInt(t, b);
  return neg ? -n : n;
}

// FLATTEN sorts keys and keeps string leaves only; numbers, booleans and nulls are dropped
// (checked in a lab tenant).
function flatten(v, keyLabel, valueLabel) {
  const kf = (keyLabel ?? 'key').endsWith('$') ? keyLabel ?? 'key' : `${keyLabel ?? 'key'}$`;
  const vf = (valueLabel ?? 'value').endsWith('$') ? valueLabel ?? 'value' : `${valueLabel ?? 'value'}$`;
  const out = [];
  const walk = (prefix, node) => {
    if (Array.isArray(node)) node.forEach((x, i) => walk(prefix ? `${prefix}.${i}` : String(i), x));
    else if (node && typeof node === 'object') Object.keys(node).sort().forEach((k) => walk(prefix ? `${prefix}.${k}` : k, node[k]));
    else if (typeof node === 'string') out.push(new RecordValue(new Map([[kf, prefix], [vf, node]])));
  };
  walk('', toPlain(v));
  return out;
}

// TRIM() and TRIM_ALL(): strip space, tab and newline (not \r), then remove a matching
// enclosing pair of {} [] () <> "" or ''. TRIM() repeats; TRIM_ALL removes one pair.
const PAIRS = { '{': '}', '[': ']', '(': ')', '<': '>', '"': '"', "'": "'" };
function enclosed(t) {
  return t.length >= 2 && PAIRS[t[0]] === t[t.length - 1];
}

export function trimPairs(s, repeat) {
  let t = s.replace(/^[ \t\n]+|[ \t\n]+$/g, '');
  while (enclosed(t)) {
    t = t.slice(1, -1);
    if (!repeat) break;
    t = t.replace(/^[ \t\n]+|[ \t\n]+$/g, '');
  }
  return t;
}

// STRING(): a float loses its fraction, NULL becomes "", and a list, JSON object or JSON array,
// SPLIT_NAME_VALUES object or record comes out as JSON the way Go's encoding/json writes it
// (checked in a lab tenant): ["a","b"] with no spaces, object keys sorted, <, > and & escaped, a
// NULL item or member written as 0 and a DATETIME one as {}. A NULL inside the value JSON()
// returned stays null (see JsonValue), but that value inside a list or a record is written as {}.
// TRIM_ALL then takes the brackets off a top-level field, leaving "a","b". STRING() of the value
// JSON() returned writes it as JSON whatever it holds, so JSON("\"s<\"") gives "s\u003c" with
// its quotes, JSON("5") gives 5 and JSON("null") gives null. A number becomes an
// int64 first: the whole part in full, or -9223372036854775808 when it doesn't fit, as with
// (3 / 2) * 9223372036854775807 and 9223372036854775807 itself, which is the float 2^63.
const INT64_LIMIT = 2 ** 63;
export function stringOf(v) {
  if (v === null || v === undefined) return '';
  if (typeof v === 'number') { const t = Math.trunc(v); return t < INT64_LIMIT && t >= -INT64_LIMIT ? BigInt(t).toString() : '-9223372036854775808'; }
  if (isList(v)) return goJsonList(v);
  if (v instanceof JsonValue && v.doc) return goJsonPlain(v.value, 'null');
  if (v instanceof JsonValue && v.value !== null && typeof v.value === 'object') return goJsonPlain(v.value, '0');
  if (v instanceof ObjValue || v instanceof RecordValue) return goJson(v);
  return toStr(v);
}

// CEF() and LEEF() objects also hold their header fields under the keys "0", "1" and on, so
// STRING() writes them, LENGTH() and OBJKEYS() count them and values["0"] reads one. An extension
// with the same key, such as 0=x, takes its place (checked in a lab tenant).
function withHeaderKeys(o) {
  return o ? new ObjValue(new Map([...o.header.map((h, i) => [String(i), h]), ...o.map]), o.header) : o;
}

// The engine's name for a value's type in its "invalid argument type" errors (checked in a lab
// tenant for NULL, NUMBER, BOOLEAN, LIST, OBJECT and TIME). The value JSON() returned is JSONDATA.
function engineType(v) {
  if (v === null || v === undefined) return 'NULL';
  if (typeof v === 'string') return 'STRING';
  if (typeof v === 'number') return 'NUMBER';
  if (typeof v === 'boolean') return 'BOOLEAN';
  if (v instanceof JsonValue && v.doc) return 'JSONDATA';
  if (isList(v) || (v instanceof JsonValue && Array.isArray(v.value))) return 'LIST';
  if (v instanceof TimeValue) return 'TIME';
  return 'OBJECT';
}

// IS_VALID_IP() and IS_PRIVATE_IP() take text only. NULL, a number, TRUE or a list fails the
// event: "invalid argument type for IS_VALID_IP() (expected string): NULL" (checked on the engine,
// 2026-12-31).
function ipText(fn, v) {
  if (typeof v === 'string') return v;
  throw new RuntimeError(`invalid argument type for ${fn}() (expected string): ${engineType(v)}. Check the value is set and use STRING() on anything that isn't text.`, 'type');
}

// UPPERCASE() and LOWERCASE() take text, and NULL, which gives NULL. A number, TRUE, a list, an
// object or a DATETIME value fails the event: "invalid argument type for UPPERCASE(): NUMBER"
// (checked on the engine, 2026-12-31).
function caseText(fn, v) {
  if (v === null || v === undefined) return null;
  if (typeof v === 'string') return fn === 'UPPERCASE' ? v.toUpperCase() : v.toLowerCase();
  throw new RuntimeError(`invalid argument type for ${fn}(): ${engineType(v)}. Use STRING() on the value first.`, 'type');
}

export const FUNCTIONS = {
  // The separator is read as the first character of a CSV separator (see splitCsv).
  SPLIT: [2, 3, (c, [s, d, greedy]) => {
    if (s === null) return null;
    const parts = splitCsv(toStr(s), toStr(d) ?? '');
    return truthy(greedy) ? parts.filter((p) => p !== '') : parts;
  }],
  // The quote character is required: the engine rejects a parser that calls SPLIT_NAME_VALUES
  // with 3 arguments ("requires 4 parameters", checked in a lab tenant).
  SPLIT_NAME_VALUES: [4, 4, (c, [s, d, sep, q]) => splitNameValues(str(s), str(d), str(sep), str(q))],
  // JSON() reads text and gives NULL for anything it can't read: "", text that isn't JSON or has more
  // after it, NULL, a number, TRUE, a list, an object, a part of a JSON value and a DATETIME value.
  // The value JSON() returned comes back as it is (checked on the engine, 2026-12-31; in October 2026
  // all of these failed the event).
  JSON: [1, 1, (c, [s]) => {
    if (s === null || s === undefined || (s instanceof JsonValue && s.doc)) return s ?? null;
    try {
      if (typeof s !== 'string') throw new Error(`it got ${engineType(s)}, not text`);
      return new JsonValue(JSON.parse(s), true);
    } catch (e) {
      c.note('warning', 'json-failed', `JSON() could not read the data: ${e.message}. The engine leaves the result NULL.`);
      return null;
    }
  }],
  // CEF(NULL) fails the event the way CEF("") does (checked in a lab tenant).
  CEF: [1, 1, (c, [s]) => {
    if (s === null || s === undefined) throw new RuntimeError('message is not in LEEF format: CEF() got NULL. Check the value is set before you read it as CEF.', 'cef-header');
    return withHeaderKeys(parseCef(str(s)));
  }],
  // LEEF(NULL) fails the event too, with or without a delimiter, and so does text with no LEEF:
  // (see parseLeef). A delimiter that is "" or NULL fails it first, whatever the text (checked in a
  // lab tenant).
  LEEF: [1, 2, (c, [s, d]) => {
    if (d !== undefined && (d === null || str(d) === '')) throw new RuntimeError(`LEEF delimiter override cannot be empty: LEEF() got ${d === null ? 'NULL' : '""'} as its delimiter. Leave the delimiter out to use the one the line names, or a tab.`, 'leef-delimiter');
    if (s === null || s === undefined) throw new RuntimeError('message is not in LEEF format: LEEF() got NULL. Check the value is set before you read it as LEEF.', 'leef-header');
    return withHeaderKeys(parseLeef(str(s), d === undefined ? null : str(d)));
  }],
  DATETIME: [1, 3, (c, [s, layout, two]) => {
    if (s === null) return null;
    if (s instanceof TimeValue) return s;
    const opts = { handle2DigitYear: truthy(two ?? false), now: c.now };
    // A value DATETIME can't read gives NULL, not an error (checked in a lab tenant).
    try {
      if (layout === undefined || layout === null) return goParseAuto(s, opts);
      return goParse(toStr(layout), toStr(s), opts);
    } catch (e) {
      c.note('warning', 'datetime-failed', `${e.message}. The engine leaves the result NULL.`);
      return null;
    }
  }],
  IS_PRIVATE_IP: [1, 1, (c, [s]) => isRfc1918(ipText('IS_PRIVATE_IP', s))],
  IS_VALID_IP: [1, 1, (c, [s]) => isValidIp(ipText('IS_VALID_IP', s))],
  REPLACE: [3, 3, (c, [s, a, b]) => (s === null ? null : toStr(s).split(toStr(a) ?? '').join(toStr(b) ?? ''))],
  REPLACE_REGEX: [3, 3, (c, [s, p, b]) => (s === null ? null : goReplaceAll(toStr(s), toStr(p), toStr(b) ?? ''))],
  LENGTH: [1, 2, (c, [v, mode]) => lengthOf(v, mode)],
  UPPERCASE: [1, 1, (c, [s]) => caseText('UPPERCASE', s)],
  LOWERCASE: [1, 1, (c, [s]) => caseText('LOWERCASE', s)],
  // Anything but text comes back as it is (checked on the engine, 2026-12-31).
  TRIM: [1, 1, (c, [s]) => (typeof s === 'string' ? trimPairs(s, true) : s)],
  SANITIZE_ALL: [0, 0, (c) => { c.sanitizeNow(); return null; }],
  TRIM_ALL: [0, 0, (c) => { c.trimNow(); return null; }],
  ADDFIELD: [3, 3, (c, [coll, name, values]) => {
    const vals = unwrapList(values);
    const field = toStr(name);
    if (coll === null || coll === undefined) return vals.map((x) => new RecordValue(new Map([[field, x]])));
    const list = unwrapList(coll);
    return list.map((rec, i) => {
      const r = rec instanceof RecordValue ? rec : new RecordValue();
      r.fields.set(field, i < vals.length ? vals[i] : null);
      return r;
    });
  }],
  URL_PARSE: [1, 2, (c, [u]) => urlParse(str(u))],
  CONTAINS: [2, 2, (c, [s, sub]) => (s === null ? false : toStr(s).includes(toStr(sub) ?? ''))],
  IDX_OF_TLD: [1, 1, (c, [s]) => { c.note('inferred', 'idx-of-tld', 'IDX_OF_TLD(): the docs give examples but no algorithm; the emulator guesses'); return idxOfTld(str(s)); }],
  PARSE_ERROR: [1, 2, (c, [text, generic]) => { throw new ParseErrorSignal(toStr(text) ?? '', generic === undefined ? true : truthy(generic)); }],
  // Strict, like Go's base64.StdEncoding: "aGk", "_-8=" and "aG k=" fail the event with "illegal
  // base64 data", a line break inside is skipped, and NULL gives "" (checked on the engine, 2026-12-31).
  BASE64_DECODE: [1, 1, (c, [s]) => {
    const t = (str(s) ?? '').replace(/[\r\n]/g, '');
    if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(t)) throw new RuntimeError(`illegal base64 data: BASE64_DECODE() can't read ${JSON.stringify(t.slice(0, 40))}. It takes standard base64 with its = padding.`, 'base64');
    const bin = typeof atob === 'function' ? atob(t) : Buffer.from(t, 'base64').toString('binary');
    return new TextDecoder().decode(Uint8Array.from(bin, (ch) => ch.charCodeAt(0)));
  }],
  INT: [2, 2, (c, [s, base]) => parseIntGo(s, base)],
  STRING: [1, 1, (c, [v]) => stringOf(v)],
  OBJKEYS: [1, 1, (c, [v]) => { const e = objectEntries(v); return e ? e.map(([k]) => k).sort() : null; }],
  OBJVALUES: [1, 1, (c, [v]) => {
    const e = objectEntries(v);
    if (!e) return null;
    // An object or a list inside the value JSON() returned comes out as NULL (checked on the engine,
    // 2026-12-31).
    const doc = v instanceof JsonValue && v.doc;
    return e.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([, x]) => (x !== null && typeof x === 'object' ? (doc ? null : toStr(wrapJson(toPlain(x)))) : x));
  }],
  FLATTEN: [1, 3, (c, [v, k, val]) => flatten(v, k === undefined ? null : toStr(k), val === undefined ? null : toStr(val))],
  // Every argument is a path, and the JSON it checks is always originalData$'s, from its first {
  // to the end of the line. Text that doesn't read as a JSON object there gives false, and so does
  // a path that selects nothing (a null value counts as there), a NULL, "" or a number. Paths are
  // checked in order up to the first false; one the engine can't read fails the event, "$.a,$.b"
  // included, so each path goes in its own argument. A path can leave out the $, as in "a.b"
  // (checked in a lab tenant).
  VALIDATE_ALL_JSONPATHS_EXIST: [1, Infinity, (c, paths) => {
    const text = toStr(c.vars.get('originalData$')) ?? '';
    const at = text.indexOf('{');
    let obj = null;
    try { obj = at === -1 ? null : JSON.parse(text.slice(at)); } catch { obj = null; }
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return false;
    for (const p of paths) {
      if (typeof p !== 'string' || p === '') return false;
      const path = p.startsWith('$') ? p : p.startsWith('[') ? `$${p}` : `$.${p}`;
      if (!exists(obj, path)) return false;
    }
    return true;
  }],
};

// TENANT_LOOKUP evaluates its default lazily. The emulator has no tenant directory, so it
// always takes the default.
export const LAZY = {
  TENANT_LOOKUP: [3, 3, (c, rawArgs, evalArg) => {
    c.note('info', 'tenant-lookup', 'TENANT_LOOKUP(): the emulator has no tenant directory, so the default is used');
    evalArg(rawArgs[0]);
    evalArg(rawArgs[1]);
    return evalArg(rawArgs[2]);
  }],
};

export const FUNCTION_NAMES = new Set([...Object.keys(FUNCTIONS), ...Object.keys(LAZY)]);
// In the docs, but the engine rejects a parser that calls one: "unknown function: STRLEN" (checked on
// the engine, 2026-12-31).
export const REJECTED = {
  STRLEN: 'Run Test rejects a parser that calls STRLEN(). Use LENGTH(value) or LENGTH(value, "bytes")',
  OBJVALS: 'Run Test rejects a parser that calls OBJVALS(). Use OBJVALUES(value)',
};
export const ARITY = Object.fromEntries([...Object.entries(FUNCTIONS), ...Object.entries(LAZY)].map(([k, [a, b]]) => [k, [a, b]]));

export { MatchValue };

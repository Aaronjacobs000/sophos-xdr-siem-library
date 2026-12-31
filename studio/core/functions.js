// Built-in functions from the Fusion "Custom parser syntax" page.
// Each entry: [minArgs, maxArgs, implementation(ctx, args, rawArgs)]. Most take evaluated
// arguments; TENANT_LOOKUP takes its third argument unevaluated, as the docs describe.

import {
  JsonValue, ObjValue, RecordValue, TimeValue, MatchValue, RuntimeError, ParseErrorSignal,
  toStr, toPlain, wrapJson, isList, isJsonObject, listOf, goType, truthy, goJson, goJsonList, goJsonPlain,
} from './values.js';
import { exists } from './jsonpath.js';
import { goParse, goParseAuto } from './gotime.js';
import { goReplaceAll } from './goregex.js';
import { parseCef, parseLeef, splitCsv, splitNameValues, urlParse, idxOfTld, isValidIp, isRfc1918 } from './formats.js';

function utf8Length(s) {
  return new TextEncoder().encode(s).length;
}

// A mode that doesn't suit the value gives NULL. LENGTH(value) alone takes text, a list, an object or
// a record, and NULL as 0; a number, TRUE, a DATETIME or the value JSON() returned fails the event
// (checked on the engine, 2027-01-01).
function lengthOf(v, mode) {
  if (mode !== undefined) {
    const m = textOf(mode).toLowerCase();
    if (m === 'list') {
      if (v === null) return 0;
      if (typeof v === 'string') return v.trim() ? 1 : 0;
      return listOf(v)?.length ?? null;
    }
    if (m === 'bytes' || m === 'string') return v === null ? 0 : typeof v === 'string' ? utf8Length(v) : null;
    if (m === 'keys' || m === 'object') {
      if (v === null) return 0;
      if (v instanceof JsonValue && v.doc) return null;
      return objectEntries(v)?.length ?? null;
    }
    throw new RuntimeError(`LENGTH mode "${textOf(mode)}" is not one of list, bytes, string, keys, object`);
  }
  if (v === null) return 0;
  if (v instanceof JsonValue && v.doc) throw new RuntimeError('LENGTH does not support value type: JSONDATA. Count a part of the JSON, as in LENGTH(json["$.items"]), or use LENGTH(STRING(json)).', 'type');
  if (typeof v === 'string') return utf8Length(v);
  const n = (listOf(v) ?? objectEntries(v))?.length;
  if (n === undefined) throw new RuntimeError(`LENGTH does not support value type: ${engineType(v)}. Use LENGTH(STRING(value)) to count its characters.`, 'type');
  return n;
}

function unwrapList(v) {
  if (v === null || v === undefined) return [];
  return listOf(v) ?? [v];
}

function objectEntries(v) {
  if (v instanceof ObjValue) return [...v.map];
  if (v instanceof RecordValue) return [...v.fields];
  if (v instanceof JsonValue && v.value && typeof v.value === 'object' && !Array.isArray(v.value)) return Object.entries(v.value);
  return null;
}

// INT() is strict, like Go's strconv.ParseInt: "1 " with a trailing space is an error that
// fails the event (checked in a lab tenant). The base is required: the engine rejects a parser
// that calls INT(value) with one argument. NULL gives 0, not NULL, and so does a NULL base. Anything
// else that isn't text fails the event, a number from the JSON included: "invalid argument type for INT()
// argument 1: NUMBER". So do a base that isn't a number and a value that doesn't fit an int64. Base 0
// reads 0x1f, 0b1, 0o7, 010 and 1_0 the way Go does (checked on the engine, 2027-01-01).
function parseIntGo(s, base) {
  if (s === null || s === undefined || base === null) return 0;
  if (typeof s !== 'string') throw new RuntimeError(`invalid argument type for INT() argument 1: ${engineType(s)}. INT() reads text. ${typeof s === 'number' ? 'The value is a number already, so use it as it is, or INT(STRING(value), 10) when it can be either.' : 'Use STRING() on the value first.'}`, 'int-type');
  if (typeof base !== 'number') throw new RuntimeError(`invalid argument type for NUMBER() argument 2: ${engineType(base)}. The base is a number, as in INT(value, 10).`, 'int-type');
  let b = Math.trunc(base);
  if (b !== 0 && (b < 2 || b > 36)) throw new RuntimeError(`INT could not read "${s}": invalid base ${b}`, 'int');
  const bad = new RuntimeError(`INT could not read "${s}" in base ${b}`, 'int');
  const neg = s.startsWith('-');
  let t = s.replace(/^[+-]/, '').toLowerCase();
  if (b === 0) {
    const prefix = /^0(?:([xbo])_?|_?(?=[0-9]))/.exec(t);
    b = prefix ? { x: 16, b: 2, o: 8 }[prefix[1]] ?? 8 : 10;
    if (prefix) t = t.slice(prefix[0].length);
    if (/^_|__|_$/.test(t)) throw bad;
    t = t.replace(/_/g, '');
  }
  const digits = '0123456789abcdefghijklmnopqrstuvwxyz'.slice(0, b);
  if (!t || [...t].some((c) => !digits.includes(c))) throw bad;
  let n = 0n;
  for (const c of t) n = n * BigInt(b) + BigInt(digits.indexOf(c));
  if (n > (neg ? 2n ** 63n : 2n ** 63n - 1n)) throw new RuntimeError(`INT could not read "${s}": value out of range`, 'int');
  return Number(neg ? -n : n);
}

// FLATTEN keeps string leaves only; numbers, booleans and nulls are dropped (checked in a lab tenant).
// It reads its value as text and that text as JSON, so the text {"a":"b"} works like the object, a
// list of one object like that object, and NULL, "", [] and "null" give []. A number, TRUE, other text
// or a list of two fails the event: "failed json.Unmarshal". The labels are used as written, "k" as k,
// and default to key$ and value$ (checked on the engine, 2027-01-01). The engine's order changes from
// run to run; the emulator sorts the keys.
function flatten(v, keyLabel, valueLabel) {
  const kf = textOf(keyLabel) || 'key$';
  const vf = textOf(valueLabel) || 'value$';
  const text = textOf(v);
  let data = null;
  try { data = text === '' ? null : JSON.parse(text); } catch { data = undefined; }
  if (data === undefined || typeof data !== 'object' || Array.isArray(data)) throw new RuntimeError(`failed json.Unmarshal: FLATTEN() needs one JSON object, and it got ${v instanceof JsonValue && Array.isArray(v.value) ? 'a JSON array' : engineType(v)}. For a list, read one object from it first, as in FLATTEN(list[0]).`, 'flatten');
  const out = [];
  const walk = (prefix, node) => {
    if (Array.isArray(node)) node.forEach((x, i) => walk(prefix ? `${prefix}.${i}` : String(i), x));
    else if (node && typeof node === 'object') Object.keys(node).sort().forEach((k) => walk(prefix ? `${prefix}.${k}` : k, node[k]));
    else if (typeof node === 'string') out.push(new RecordValue(new Map([[kf, prefix], [vf, node]])));
  };
  walk('', data);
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

// A list as text comes out comma-joined without quotes. A list inside the list, a JSON
// array part included, is joined the same way in its place, so [["a","<b>"],"c"] gives a,<b>,c
// and [["a"],[],"c"] gives a,,c. A record, an object such as a CEF() value, or an object part of a
// JSON value is written the way STRING() writes it: keys sorted, <, > and & escaped and a NULL
// member as 0. The value JSON() returned is written as its JSON, so ["x", JSON("5")] gives x,5
// (checked on the engine, 2026-12-31). A string field and a function that takes text both read a
// value this way, so CONTAINS(["a","b"], "a,") is true. NULL is "", and a DATETIME value, alone or in
// a list, or a capture result fails the event (checked on the engine, 2027-01-01).
export function textOf(v) {
  if (v === null || v === undefined) return '';
  if (typeof v === 'string') return v;
  if (v instanceof TimeValue) throw new RuntimeError('cannot convert time to string. Use STRING() on the DATETIME value first.', 'time-string');
  if (v instanceof MatchValue) throw new RuntimeError('cannot convert regex to string; index the capture, for example m[1]', 'regex-compare');
  const list = listOf(v);
  if (list) return list.map(textOf).join(',');
  if (v instanceof RecordValue || v instanceof ObjValue || isJsonObject(v)) return stringOf(v);
  return toStr(v);
}

// A DATETIME value, or a list holding one at any depth.
export const hasTime = (v) => v instanceof TimeValue || (isList(v) && v.some(hasTime));

// CEF() and LEEF() objects also hold their header fields under the keys "0", "1" and on, so
// STRING() writes them, LENGTH() and OBJKEYS() count them and values["0"] reads one. An extension
// with the same key, such as 0=x, takes its place (checked in a lab tenant).
function withHeaderKeys(o) {
  return o ? new ObjValue(new Map([...o.header.map((h, i) => [String(i), h]), ...o.map]), o.header) : o;
}

// The engine's name for a value's type in its "invalid argument type" errors (checked in a lab
// tenant for NULL, NUMBER, BOOLEAN, LIST, OBJECT, TIME and REGEX). The value JSON() returned is JSONDATA.
function engineType(v) {
  if (v === null || v === undefined) return 'NULL';
  if (typeof v === 'string') return 'STRING';
  if (typeof v === 'number') return 'NUMBER';
  if (typeof v === 'boolean') return 'BOOLEAN';
  if (v instanceof JsonValue && v.doc) return 'JSONDATA';
  if (listOf(v)) return 'LIST';
  if (v instanceof TimeValue) return 'TIME';
  if (v instanceof MatchValue) return 'REGEX';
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

// URL_PARSE() of a list gives a list with one object per item, under other keys than one URL has.
// l7Protocol holds the host and port, and httpMethod is always "". An item that isn't text has every
// key as NULL (checked on the engine, 2027-01-01).
const URL_KEYS = ['fragment', 'host', 'host_raw', 'password', 'path', 'path_raw', 'port', 'query', 'query_raw', 'raw', 'scheme', 'user'];
function urlItem(u) {
  const text = typeof u === 'string';
  const p = text ? urlParse(u) : new ObjValue();
  const userinfo = p.map.has('password') && (p.get('user') || p.get('password')) ? `${p.get('user')}:${p.get('password')}` : p.get('user');
  return new ObjValue(new Map([['httpMethod', text ? '' : null], ['l7Protocol', p.get('host_raw')], ['uriHost', p.get('host')], ['uriPath', p.get('path')], ['uriPort', p.get('port')], ['uriQuery', p.get('query')], ['uriScheme', p.get('scheme')], ['uriUserinfo', userinfo], ['url', text ? u : null]]));
}

export const FUNCTIONS = {
  // The separator is read as the first character of a CSV separator (see splitCsv). A list has each item
  // split on its own, which gives a list of lists, and NULL gives [] (checked on the engine, 2027-01-01).
  SPLIT: [2, 3, (c, [s, d, greedy]) => {
    const split = (x) => {
      const parts = splitCsv(textOf(x), textOf(d));
      return truthy(greedy) ? parts.filter((p) => p !== '') : parts;
    };
    return listOf(s)?.map(split) ?? split(s);
  }],
  // The quote character is required: the engine rejects a parser that calls SPLIT_NAME_VALUES
  // with 3 arguments ("requires 4 parameters", checked in a lab tenant).
  SPLIT_NAME_VALUES: [4, 4, (c, [s, d, sep, q]) => splitNameValues(textOf(s), textOf(d), textOf(sep), textOf(q))],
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
    return withHeaderKeys(parseCef(textOf(s)));
  }],
  // LEEF(NULL) fails the event too, with or without a delimiter, and so does text with no LEEF:
  // (see parseLeef). A delimiter that is "" or NULL fails it first, whatever the text (checked in a
  // lab tenant).
  LEEF: [1, 2, (c, [s, d]) => {
    if (d !== undefined && textOf(d) === '') throw new RuntimeError(`LEEF delimiter override cannot be empty: LEEF() got ${d === null ? 'NULL' : '""'} as its delimiter. Leave the delimiter out to use the one the line names, or a tab.`, 'leef-delimiter');
    if (s === null || s === undefined) throw new RuntimeError('message is not in LEEF format: LEEF() got NULL. Check the value is set before you read it as LEEF.', 'leef-header');
    return withHeaderKeys(parseLeef(textOf(s), d === undefined ? null : textOf(d)));
  }],
  DATETIME: [1, 3, (c, [s, layout, two]) => {
    if (s === null) return null;
    // A DATETIME value fails the event: "cannot convert time to string" (checked on the engine,
    // 2027-01-01).
    const text = textOf(s);
    const opts = { handle2DigitYear: truthy(two ?? false), now: c.now };
    // A value DATETIME can't read gives NULL, not an error (checked in a lab tenant). So does an empty
    // or NULL layout, and with no layout so does anything but text, such as the number 1798713737
    // (checked on the engine, 2027-01-01).
    try {
      if (layout === undefined && typeof s !== 'string') throw new Error(`DATETIME() with no layout reads text, not ${engineType(s)}`);
      if (layout === undefined) return goParseAuto(s, opts);
      if (layout === null) throw new Error('the DATETIME() layout is NULL');
      return goParse(textOf(layout), text, opts);
    } catch (e) {
      c.note('warning', 'datetime-failed', `${e.message}. The engine leaves the result NULL.`);
      return null;
    }
  }],
  IS_PRIVATE_IP: [1, 1, (c, [s]) => isRfc1918(ipText('IS_PRIVATE_IP', s))],
  IS_VALID_IP: [1, 1, (c, [s]) => isValidIp(ipText('IS_VALID_IP', s))],
  // REPLACE() of a list gives a list of texts, and REPLACE_REGEX() joins the list first. NULL is "".
  // Replacing "" puts the new text around every character, so REPLACE("ab", "", "-") is -a-b-
  // (checked on the engine, 2027-01-01).
  REPLACE: [3, 3, (c, [s, a, b]) => {
    const from = textOf(a), to = textOf(b);
    const replace = (x) => (from === '' ? [...textOf(x)].reduce((t, ch) => t + ch + to, to) : textOf(x).split(from).join(to));
    return listOf(s)?.map(replace) ?? replace(s);
  }],
  REPLACE_REGEX: [3, 3, (c, [s, p, b]) => goReplaceAll(textOf(s), textOf(p), textOf(b))],
  LENGTH: [1, 2, (c, [v, mode]) => lengthOf(v, mode)],
  UPPERCASE: [1, 1, (c, [s]) => caseText('UPPERCASE', s)],
  LOWERCASE: [1, 1, (c, [s]) => caseText('LOWERCASE', s)],
  // Anything but text comes back as it is (checked on the engine, 2026-12-31).
  TRIM: [1, 1, (c, [s]) => (typeof s === 'string' ? trimPairs(s, true) : s)],
  SANITIZE_ALL: [0, 0, (c) => { c.sanitizeNow(); return null; }],
  TRIM_ALL: [0, 0, (c) => { c.trimNow(); return null; }],
  // Each value goes on the record at its place in the list, and values past the end add records. A record
  // with no value for it is left as it is. An object, such as a CEF() value or a part of a JSON value,
  // gains the key too, one on its own counts as a list of one, and a list inside the list stays as it
  // is. Anything else fails the event (checked on the engine, 2027-01-01).
  ADDFIELD: [3, 3, (c, [coll, name, values]) => {
    const field = textOf(name);
    if (coll instanceof JsonValue && coll.doc) throw new RuntimeError('cannot convert json to list: ADDFIELD() needs a part of the JSON, such as json["$.items"], not the value JSON() returned', 'json-list');
    const list = [...unwrapList(coll)];
    unwrapList(values).forEach((x, i) => {
      if (i >= list.length) { list.push(new RecordValue(new Map([[field, x]]))); return; }
      if (listOf(list[i])) return;
      if (isJsonObject(list[i])) list[i] = new ObjValue(new Map(Object.entries(list[i].value).map(([k, y]) => [k, wrapJson(y)])));
      const fields = list[i] instanceof RecordValue ? list[i].fields : list[i] instanceof ObjValue ? list[i].map : null;
      if (!fields) throw new RuntimeError(`cannot convert ${goType(list[i])} to object: ADDFIELD() needs a list of records or objects`, 'not-object');
      fields.set(field, x);
    });
    return list;
  }],
  // NULL reads as "". Anything else that isn't text gives an object with every key NULL, and a list
  // gives a list (see urlItem; checked on the engine, 2027-01-01).
  URL_PARSE: [1, 2, (c, [u]) => {
    const list = listOf(u);
    if (list) return list.map(urlItem);
    if (u !== null && typeof u !== 'string') return new ObjValue(new Map(URL_KEYS.map((k) => [k, null])));
    return urlParse(u ?? '');
  }],
  CONTAINS: [2, 2, (c, [s, sub]) => textOf(s).includes(textOf(sub))],
  IDX_OF_TLD: [1, 1, (c, [s]) => { c.note('inferred', 'idx-of-tld', 'IDX_OF_TLD(): the docs give examples but no algorithm; the emulator guesses'); return idxOfTld(textOf(s)); }],
  PARSE_ERROR: [1, 2, (c, [text, generic]) => { throw new ParseErrorSignal(toStr(text) ?? '', generic === undefined ? true : truthy(generic)); }],
  // Strict, like Go's base64.StdEncoding: "aGk", "_-8=" and "aG k=" fail the event with "illegal
  // base64 data", a line break inside is skipped, and NULL gives "" (checked on the engine, 2026-12-31).
  BASE64_DECODE: [1, 1, (c, [s]) => {
    const t = textOf(s).replace(/[\r\n]/g, '');
    if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(t)) throw new RuntimeError(`illegal base64 data: BASE64_DECODE() can't read ${JSON.stringify(t.slice(0, 40))}. It takes standard base64 with its = padding.`, 'base64');
    const bin = typeof atob === 'function' ? atob(t) : Buffer.from(t, 'base64').toString('binary');
    return new TextDecoder().decode(Uint8Array.from(bin, (ch) => ch.charCodeAt(0)));
  }],
  INT: [2, 2, (c, [s, base]) => parseIntGo(s, base)],
  STRING: [1, 1, (c, [v]) => stringOf(v)],
  // An object or a record gives its keys, and NULL or a JSON() value that isn't an object gives NULL.
  // Anything else fails the event (checked on the engine, 2027-01-01).
  OBJKEYS: [1, 1, (c, [v]) => {
    const e = objectEntries(v);
    if (!e && v !== null && !(v instanceof JsonValue && v.doc)) throw new RuntimeError(`invalid data type for OBJKEYS: ${engineType(v)}. It takes an object, such as json["$.a"] when that holds one.`, 'type');
    return e ? e.map(([k]) => k).sort() : null;
  }],
  OBJVALUES: [1, 1, (c, [v]) => {
    const e = objectEntries(v);
    if (!e) return null;
    // An object or a list inside the value JSON() returned comes out as NULL (checked on the engine,
    // 2026-12-31).
    const doc = v instanceof JsonValue && v.doc;
    return e.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([, x]) => (x !== null && typeof x === 'object' ? (doc ? null : stringOf(v instanceof JsonValue ? wrapJson(x) : x)) : x));
  }],
  FLATTEN: [1, 3, (c, [v, k, val]) => flatten(v, k, val)],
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

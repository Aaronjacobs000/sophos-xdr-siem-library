// Turns the $ fields a parser set into a normalized record for its schema.
// Field names, types and enum names come from the public schema pages. How values are
// coerced into each type follows what the engine did in a lab tenant; notes point out
// values that change or fail on the way in.

import { JsonValue, ObjValue, RecordValue, TimeValue, MatchValue, RuntimeError, toStr, toPlain, toBool, toInt64, parseGoFloat, goType, isList, listOf, isJsonObject, wrapJson } from './values.js';
import { fieldsByParser, schemaInfo, typeKind, enumMembers, enumNumbers, messageType, documentedRange, INT_TYPES } from './schemas.js';
import { trimPairs, stringOf, textOf, hasTime } from './functions.js';

// SANITIZE_ALL turns these into NULL, after trimming whitespace. Case-sensitive. "(null)" is
// not in the docs but the engine does it.
export const SANITIZE_VALUES = new Set(['N/A', 'n/a', 'null', 'nil', '-', '', '(null)']);
// originalData$ is the raw line, and the engine ignores ingestTimeUsec$ (checked in a lab tenant).
const NOT_FIELDS = new Set(['originalData$', 'ingestTimeUsec$']);
// The engine leaves out an enum field set to its zero member, as protobuf does with a default,
// except Auth's logon_type, which it keeps (checked in a lab tenant).
const KEEPS_ZERO = new Set(['scwx.auth:logon_type']);
const U64 = 18446744073709551616;

// SANITIZE_ALL and TRIM_ALL apply to top-level $ fields, never inside lists. TRIM_ALL reaches a record's
// own text members too (see trimMembers).
function topLevelString(s, opts, where, notes) {
  let v = s;
  if (opts.trim) {
    const t = trimPairs(v, false);
    const ws = v.replace(/^[ \t\n]+|[ \t\n]+$/g, '');
    if (t !== ws) notes.push({ level: 'warning', code: 'trim-braces', field: where, message: `${where}: TRIM_ALL removed the enclosing ${ws[0]}${ws[ws.length - 1]} from the value. Add !TRIMALLOFF if the field should keep it.` });
    v = t;
  }
  if (opts.sanitize && SANITIZE_VALUES.has(v.trim())) {
    if (v.trim() !== '') notes.push({ level: 'info', code: 'sanitized', field: where, message: `${where}: SANITIZE_ALL turned "${v.trim()}" into NULL` });
    return null;
  }
  return v;
}

// With TRIM_ALL on, a record in a top-level field has each text member trimmed the way
// TRIM_ALL trims a field: r.c$ = " (y) " is written as "y". So does an object such as a CEF(),
// LEEF(), SPLIT_NAME_VALUES() or URL_PARSE() value, CEF and LEEF header fields included, and an
// object part of a JSON value such as json["$.o"]. A member that is a record, an object or a list,
// or a record inside a list, isn't trimmed (checked in a lab tenant).
function trimMembers(rec, where, notes) {
  let braces = false;
  const trim = ([k, x]) => {
    if (typeof x !== 'string') return [k, x];
    const t = trimPairs(x, false);
    if (t !== x.replace(/^[ \t\n]+|[ \t\n]+$/g, '')) braces = true;
    return [k, t];
  };
  const json = rec instanceof JsonValue;
  const members = json ? Object.entries(rec.value).map(trim) : [...(rec instanceof ObjValue ? rec.map : rec.fields)].map(trim);
  if (braces) notes.push({ level: 'warning', code: 'trim-braces', field: where, message: `${where}: TRIM_ALL removed the enclosing brackets or quotes from text members of the ${rec instanceof RecordValue ? 'record' : 'object'} stored here. Add !TRIMALLOFF if they should keep them.` });
  if (json) return new JsonValue(Object.fromEntries(members));
  return rec instanceof ObjValue ? new ObjValue(new Map(members), rec.header) : new RecordValue(new Map(members));
}

// A number is written the way the engine writes a float as text (see goFloatText). An object, such
// as a CEF() value, a part of a JSON value or a record, is written as STRING() writes it: keys
// sorted, <, > and & escaped and a NULL member as 0 (checked in a lab tenant). The value JSON()
// returned is written as its JSON, with a null kept and its brackets and quotes left on by
// TRIM_ALL, and JSON("null") leaves the field unset (checked on the engine, 2026-12-31).
function asString(v, where, notes, opts, top) {
  if (typeof v === 'string') return top ? topLevelString(v, opts, where, notes) : v;
  if (typeof v === 'number' || typeof v === 'boolean') return toStr(v);
  // A DATETIME value in a string field, alone or in a list, fails the event with "cannot convert time
  // to string", and in a record's field too, as hostProgram$.path$. Other lines in the test still get
  // their records (checked on the engine, 2026-12-31 and 2027-01-01).
  if (hasTime(v)) throw new RuntimeError(`Field ${where}: cannot convert time to string. The engine fails the event. Use STRING() on the DATETIME value first.`, 'time-string');
  if ((v instanceof RecordValue || v instanceof ObjValue || isJsonObject(v)) && top && opts.trim) return stringOf(trimMembers(v, where, notes));
  return textOf(v);
}

// The value JSON() returned fails the event in a number or bool field, whatever it holds: "cannot
// convert json to a number". As the event time it is only ignored (checked on the engine, 2026-12-31).
function noDoc(v, where, to) {
  if (v instanceof JsonValue && v.doc && where !== 'event_time_usec') throw new RuntimeError(`Field ${where}: cannot convert json to ${to}. Read a part of the JSON with its path, as in json["$.a"].`, 'json-field');
}

// A value in a number field, as a float. Text that reads as a number, such as "5", "1e3" or "1_000",
// is that number. From other text the engine keeps the digits, "." and a leading "-", so "5%" is 5,
// "x-5" is -5 and "2026-10-13" is 20261013. Nothing left means the field stays unset, and "-" or
// "1.2.3" left fails the event. TRUE is 1 and a DATETIME value its microseconds. A list of one counts
// as its item, which has to read as a number as it is, and [] leaves the field unset. A longer list, or
// an object or a record, fails the event (checked on the engine, 2027-01-01).
function numberOf(v, type, where, notes, opts, top, strict = false) {
  if (v === null || v === undefined) return null;
  noDoc(v, where, 'a number');
  if (typeof v === 'number') return v;
  if (typeof v === 'boolean') return Number(v);
  if (v instanceof TimeValue) return v.usec;
  const list = listOf(v);
  if (list) {
    if (list.length > 1) throw new RuntimeError(`Field ${where}: cannot convert list to integer. It holds a list of ${list.length}, and the engine fails the event. Use one item, as in list[0].`, 'list-number');
    if (list.length && (list[0] === null || list[0] === undefined)) throw new RuntimeError(`Field ${where}: cannot convert null to int. It holds a list of one NULL, and the engine fails the event.`, 'list-number');
    return list.length ? numberOf(list[0], type, where, notes, opts, false, true) : null;
  }
  if (typeof v !== 'string') throw new RuntimeError(`Field ${where}: cannot convert object to number. The engine fails the event. Use one of its values.`, 'object-number');
  const s = top ? topLevelString(v, opts, where, notes) : v;
  if (s === null) return null;
  const clean = parseGoFloat(strict ? s : s.trim());
  let n = clean;
  if (n === null) {
    const kept = strict ? s : s.replace(/[^0-9.-]/g, '').replace(/(?!^)-/g, '');
    if (kept === '' && !strict) {
      if (s.trim()) notes.push({ level: 'warning', code: 'type', field: where, message: `${where}: "${s}" has no digits, so the engine leaves this ${type} field unset` });
      return null;
    }
    n = strict ? null : parseGoFloat(kept);
    if (n === null) throw new RuntimeError(`Field ${where}: strconv.ParseFloat: parsing "${kept}": invalid syntax`, 'int-parse');
  }
  const whole = type !== 'float' && type !== 'double';
  if (clean === null || (whole && !Number.isInteger(n))) notes.push({ level: 'warning', code: 'int-from-string', field: where, message: `${where}: the engine reads "${s}" as ${whole ? Math.trunc(n) : n}. Clean the value${whole ? ' or use INT(value, 10)' : ''}.` });
  return n;
}

// Whole numbers: the fraction goes. A value too big for an int32 or sint32 field is stored as
// -2147483648. A uint32 field keeps the low 32 bits, a negative value in an unsigned field wraps, and
// past 2^64 a uint64 field holds 2^63 (checked on the engine, 2027-01-01). The event time takes the
// ingest time when the engine can't read the value, text such as "1798713737us" included.
function asInt(v, type, where, notes, opts, top) {
  let n;
  if (where === 'event_time_usec') {
    // Read as a list of one, text has to be a number as it is, once TRIM_ALL is done with it.
    const t = typeof v === 'string' ? topLevelString(v, opts, where, notes) : v;
    try { n = numberOf(typeof t === 'string' ? [t.trim()] : t, type, where, notes, opts, top); } catch (e) { if (!(e instanceof RuntimeError)) throw e; }
    // 0 is no event time.
    if (n === null || n === 0) return null;
    if (n === undefined) {
      notes.push({ level: 'error', code: 'type', field: where, message: `${where}: the engine can't read ${JSON.stringify(toPlain(v))} as a time in microseconds, so the event gets its ingest time` });
      return undefined;
    }
  } else n = numberOf(v, type, where, notes, opts, top);
  if (n === null) return null;
  n = Math.trunc(n);
  let w = n;
  if (type === 'uint32') w = Number(BigInt.asUintN(32, toInt64(n)));
  if ((type === 'int32' || type === 'sint32') && (n > 2147483647 || n < -2147483648)) w = -2147483648;
  if (type === 'uint64' && (n < 0 || n >= U64)) w = Number(BigInt.asUintN(64, toInt64(n)));
  if (w !== n) notes.push({ level: 'error', code: 'wrap', field: where, message: type === 'uint64' && n < 0 ? `${where}: ${n} is negative in a uint64 field, so the engine stores a huge number (${w === 2 ** 63 ? '2^63' : `2^64 ${n}`})` : `${where}: ${n} doesn't fit a ${type} field; the engine stores ${w}` });
  return w;
}

// Bool fields read a value the way IF does: "", "false", "False", "FALSE", 0, [] and an empty object
// are false, and other text, "fAlSe" and "0" included, is true. A list of one counts as its item, and a
// longer one fails the event (checked on the engine, 2027-01-01).
function asBool(v, where, notes, opts, top) {
  noDoc(v, where, 'bool');
  const list = listOf(v);
  if (list && !list.length) return null;
  if (list && list.length > 1) throw new RuntimeError(`Field ${where}: cannot convert list to bool. It holds a list of ${list.length}, and the engine fails the event. Use one item or LENGTH(list) > 0.`, 'list-bool');
  if (typeof v !== 'string') return toBool(v);
  const s = top ? topLevelString(v, opts, where, notes) : v;
  if (s === null || s === '') return null;
  const b = toBool(s);
  if (!/^(true|True|TRUE|false|False|FALSE)$/.test(s)) notes.push({ level: 'warning', code: 'type', field: where, message: `${where}: the engine reads "${s}" as ${b}; only "false", "False" and "FALSE" are false` });
  return b;
}

// A float field holds a float32, so 200 / 3 is stored as 66.666664 (checked on the engine, 2027-01-01).
function asFloat(v, type, where, notes, opts, top) {
  const n = numberOf(v, type, where, notes, opts, top);
  if (n === null || type === 'double' || !Number.isFinite(n)) return n;
  const f = Math.fround(n);
  for (let p = 1; p < 9; p++) if (Math.fround(Number(f.toPrecision(p))) === f) return Number(f.toPrecision(p));
  return Number(f.toPrecision(9));
}

// Enum fields take a name in any case, or a number or text that reads as one, after trimming, with
// the fraction dropped and TRUE as 1. A list of one counts as its item, which isn't trimmed, and []
// leaves the field unset. Anything else fails the event (checked on the engine, 2027-01-01). Stored
// records show the name.
function asEnum(v, type, where, notes, opts, top, parserField, strict = false) {
  const members = enumMembers(type);
  const numbers = enumNumbers(type);
  const list = listOf(v);
  if (list && !list.length) return null;
  if (list && list.length === 1 && list[0] !== null) return asEnum(list[0], type, where, notes, opts, false, parserField, true);
  let s = v;
  if (typeof s === 'string') {
    s = top ? topLevelString(s, opts, where, notes) : s;
    if (s === null) return null;
    if (!strict) s = s.trim();
    const hit = members.find((m) => m.toLowerCase() === s.toLowerCase());
    if (hit) {
      if (hit !== s) notes.push({ level: 'info', code: 'enum-case', field: where, message: `${where}: "${s}" is stored as ${hit}` });
      return hit;
    }
    s = parseGoFloat(s);
  }
  if (typeof s === 'boolean') s = Number(s);
  if (typeof s === 'number' && numbers[String(Math.trunc(s))]) return numbers[String(Math.trunc(s))];
  throw new RuntimeError(`Field ${parserField} value ${JSON.stringify(toPlain(v))}: not a ${type} name or number (${members.join(', ')}). The engine fails the event.`, 'enum');
}

// An object such as a CEF() value with sub-fields set on it, as in c.key$ = "k", works like a
// record: the engine stores the sub-fields and drops its other keys (checked in a lab tenant). So does
// an object part of a JSON value, whose keys can have the $ or not: {"sha1":"aa"} and {"sha1$":"aa"}
// both fill programHash$. A list gives a record with nothing in it, which Run Test shows as {} and the
// emulator leaves out. Text, a number, TRUE or a DATETIME value fails the event. TRIM_ALL trims the
// record's own text members, so hostProgram$.path$ = " p " is stored as p, but not the members of a
// record inside it or in a list (checked on the engine, 2027-01-01).
function asMessage(v, type, where, notes, opts, top, parserField) {
  const def = messageType(type);
  if (typeof v === 'string' && top && topLevelString(v, opts, where, notes) === null) return null;
  if (top && opts.trim && (v instanceof RecordValue || v instanceof ObjValue || isJsonObject(v))) v = trimMembers(v, where, notes);
  const members = v instanceof RecordValue ? v.fields : v instanceof ObjValue ? v.map : isJsonObject(v) ? Object.entries(v.value).map(([k, x]) => [k, wrapJson(x)]) : listOf(v) ? [] : null;
  if (!members) throw new RuntimeError(`Field ${where}: cannot convert ${goType(v)} to object. The engine fails the event. Set the sub-fields one by one, for example ${parserField}.<sub>$ = ...`, 'field-object');
  if (listOf(v)) notes.push({ level: 'error', code: 'type', field: where, message: `${where}: ${type} takes one record, so the engine stores none of the list` });
  if (!def) {
    notes.push({ level: 'info', code: 'opaque-type', field: where, message: `${where}: the ${type} type isn't published, so its sub-fields aren't checked` });
    return Object.fromEntries([...members].map(([k, x]) => [k.replace(/\$$/, ''), toPlain(x)]));
  }
  const out = {};
  let stopped = false;
  for (const [k, x] of members) {
    const sub = def.find((f) => f.parser === k || f.parser === `${k}$`);
    if (!sub) {
      notes.push({ level: 'warning', code: 'sub-field', field: where, message: `${where}.${k} is not a field of ${type} (fields: ${def.map((f) => f.parser).join(', ')}). The engine drops it.` });
      continue;
    }
    // An event_metadata key or value set to a DATETIME value, alone or in a list, stops the
    // engine reading that record: the member is unset, and so is a member set after it. The
    // record stays in the list, empty if nothing came before (checked in a lab tenant; once in
    // nine runs the engine also dropped the member set before it).
    if (type === 'KeyValueRecordIndexed' && (x instanceof TimeValue || (isList(x) && x.some((i) => i instanceof TimeValue)))) {
      notes.push({ level: 'warning', code: 'time-in-record', field: `${where}.${sub.name}`, message: `${where}.${sub.name}: the engine leaves a DATETIME value in a record unset, and the record's members set after it too. Use STRING() on it to store the time as text.` });
      stopped = true;
      break;
    }
    const val = coerce(x, sub, `${where}.${sub.name}`, notes, opts, false, `${parserField}.${k}`);
    if (val !== undefined && val !== null && !(typeof val === 'string' && val === '')) out[sub.name] = val;
  }
  return Object.keys(out).length || stopped ? out : null;
}

export function coerce(v, field, where, notes, opts, top = true, parserField = field.parser) {
  if (v === null || v === undefined) return null;
  if (v instanceof MatchValue) throw new RuntimeError(`Field ${parserField}: cannot convert regex to string; index the capture, for example m[1]`, 'regex-compare');
  if (field.repeated) {
    let list = listOf(v) ?? v;
    // A single value goes through SANITIZE_ALL and TRIM_ALL like any top-level field, so
    // fromEmailAddress$ = "" stores nothing. The items of a list don't (checked in a lab tenant).
    const single = !isList(list);
    if (single) {
      notes.push({ level: 'info', code: 'repeated-single', field: where, message: `${where}: a single value in a repeated field becomes a list of one` });
      list = [list];
    }
    const items = [];
    const kind = typeKind(field.type);
    list.forEach((x, i) => {
      // A NULL in the list is "" in a text field and fails the event in a record field (checked on the
      // engine, 2027-01-01).
      if (!single && (x === null || x === undefined)) {
        if (kind === 'message' || kind === 'opaque') throw new RuntimeError(`Field ${parserField}: cannot convert null to object. The list holds a NULL, and the engine fails the event.`, 'field-object');
        if (kind !== 'enum') { items.push(''); return; }
      }
      const val = coerce(x, { ...field, repeated: false }, `${where}[${i}]`, notes, opts, top && single, parserField);
      if (val !== undefined && val !== null) items.push(val);
    });
    return items.length ? items : null;
  }
  const kind = typeKind(field.type);
  if (kind === 'enum') return asEnum(v, field.type, where, notes, opts, top, parserField);
  if (kind === 'message' || kind === 'opaque') return asMessage(v, field.type, where, notes, opts, top, parserField);
  if (INT_TYPES.has(field.type)) return asInt(v, field.type, where, notes, opts, top);
  if (field.type === 'bool') return asBool(v, where, notes, opts, top);
  if (field.type === 'float' || field.type === 'double') return asFloat(v, field.type, where, notes, opts, top);
  return asString(v, where, notes, opts, top);
}

// vars: Map of every variable after the parser ran. Returns {record, notes}.
export function normalize(vars, schemaId, opts = {}) {
  const info = schemaInfo(schemaId);
  const fields = fieldsByParser(schemaId);
  const notes = [];
  const record = {};
  const o = { sanitize: opts.sanitize !== false, trim: opts.trim !== false };
  for (const [name, value] of vars) {
    if (!name.endsWith('$') || NOT_FIELDS.has(name)) continue;
    const field = fields.get(name);
    if (!field) {
      if (opts.carriers && opts.carriers.has(name)) continue;
      notes.push({ level: 'warning', code: 'not-a-field', field: name, message: `${name} isn't in the documented ${info.name} field table, so the emulator drops it. The engine's schemas have more fields than the docs list, so Run Test may still store it.` });
      continue;
    }
    if (field.engineDrops) {
      notes.push({ level: 'warning', code: 'engine-drops', field: field.name, message: `${name}: the engine doesn't store ${field.name} in ${info.name} events, though the docs list it, so the emulator drops it too` });
      continue;
    }
    const val = coerce(value, field, field.name, notes, o);
    // "" is the protobuf default, so it isn't stored.
    if (val === undefined || val === null || val === '') continue;
    // The engine stores a number outside the range the schema page gives, so a vendor scale copied
    // in unconverted goes unnoticed there.
    const range = documentedRange(schemaId, field.name);
    if (range && typeof val === 'number' && (val < range.min || val > range.max)) notes.push({ level: 'warning', code: 'range', field: field.name, message: `${field.name}: ${val} is outside the ${range.min} to ${range.max} the ${info.name} schema page gives (${range.means}). Map the source's values onto that scale.` });
    if (!field.repeated && typeKind(field.type) === 'enum' && enumNumbers(field.type)['0'] === val && !KEEPS_ZERO.has(`${schemaId}:${field.name}`)) {
      notes.push({ level: 'info', code: 'enum-zero', field: field.name, message: `${field.name}: ${val} is the zero value of ${field.type}, so the engine leaves the field out` });
      continue;
    }
    record[field.name] = val;
  }
  return { record, notes };
}

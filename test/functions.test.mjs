// The examples on the Fusion "Custom parser syntax" page, run through the emulator.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execute, rootVars } from '../studio/core/engine.js';
import { toPlain, formatTime, JsonValue } from '../studio/core/values.js';

const run = (text, vars) => execute(text, vars).vars;
const get = (text, name, vars) => toPlain(run(text, vars).get(name) ?? null);

test('SPLIT, with and without makeGreedy', () => {
  assert.equal(get('data = "aaa,bbb,ccc,eee"\nv = SPLIT(data, ",", FALSE)\nout = v[3]', 'out'), 'eee');
  const vars = run('data = "aaa,bbb,ccc,,eee"\nv1 = SPLIT(data, ",", FALSE)\nv2 = SPLIT(data, ",", TRUE)\no1 = v1[3]\no2 = v2[3]\nmiss = v1[99]');
  assert.equal(vars.get('o1'), '');
  assert.equal(vars.get('o2'), 'eee');
  assert.equal(vars.get('miss'), null);
});

test('SPLIT_NAME_VALUES', () => {
  const t = 'data = "User: Unknown, InitiatorPackets: 2, ResponderPackets: 1, InitiatorBytes: 120, ResponderBytes: 66"\ndict = SPLIT_NAME_VALUES(data, ",", ":", "\\\\")\nout = dict["InitiatorBytes"]\nuser = dict["User"]\nmiss = dict["email"]';
  const v = run(t);
  // Values keep the space after the separator (checked in a lab tenant).
  assert.equal(v.get('out'), ' 120');
  assert.equal(v.get('user'), ' Unknown');
  assert.equal(v.get('miss'), null);
  assert.equal(get('d = SPLIT_NAME_VALUES("user=alice,role=admin", ",", "=", "\\\\")\nout = d["role"]', 'out'), 'admin');
  assert.equal(get('d = SPLIT_NAME_VALUES(\'a=1 msg="two words" b=3\', " ", "=", "\\"")\nout = d["msg"]', 'out'), 'two words');
  // The engine rejects the parser without the quote character ("requires 4 parameters").
  assert.throws(() => run('d = SPLIT_NAME_VALUES("a=1", " ", "=")'), /takes 4 arguments, got 3/);
});

// What the engine gave for SPLIT_NAME_VALUES(text, delimiter, "=", "\"") in a lab tenant: an item
// with no = after its first character joins the value before it after a space, and quotes keep
// nothing together.
test('SPLIT_NAME_VALUES joins an item with no = to the value before it, quotes or not', () => {
  const rows = [
    [' ', 'a=1 foo b=2', { a: '1 foo', b: '2' }],
    [' ', 'a=1  b=2', { a: '1 ', b: '2' }],
    [' ', 'a="x y=z" b=1', { a: '"x', y: 'z"', b: '1' }],
    [' ', 'a=x /p?q=1 b=2', { a: 'x', '/p?q': '1', b: '2' }],
    [' ', 'foo bar a=1', { a: '1' }],
    [' ', 'a=1 =x b=2', { a: '1 =x', b: '2' }],
    [' ', 'a="x" y b=2', { a: '"x" y', b: '2' }],
    [' ', 'a="x y" z', { a: '"x y" z' }],
    [' ', 'a=1 b=2 a=3', { a: '3', b: '2' }],
    [' ', 'a=x "q=1" b=2', { a: 'x', '"q': '1"', b: '2' }],
    [' ', 'a= b=2', { a: '', b: '2' }],
    [' ', 'a=x  ', { a: 'x  ' }],
    [' ', 'a=1 b', { a: '1 b' }],
    [' ', '  a=1  ', { a: '1  ' }],
    [' ', 'a="x" "y" b="z', { a: 'x" "y', b: '"z' }],
    [' ', 'a==1 b=x=y', { a: '=1', b: 'x=y' }],
    [' ', 'a=" b=2', { a: '"', b: '2' }],
    [' ', 'a="" b=2', { a: '', b: '2' }],
    [' ', 'x a="p q" b', { a: '"p q" b' }],
    [' ', 'a="x,y",b="p=q,r"', { a: 'x,y",b="p=q,r' }],
    [',', 'a=1,foo,b=2', { a: '1 foo', b: '2' }],
    [',', 'a=1, b=2, c=x y, d=3', { a: '1', b: '2', c: 'x y', d: '3' }],
    [',', 'a=x y=z,b=2', { a: 'x y=z', b: '2' }],
    [',', 'a="x,y",b="p=q,r"', { a: 'x y', b: 'p=q r' }],
    [',', 'foo bar a=1', { 'foo bar a': '1' }],
    [',', 'a=1, =x,b=2', { a: '1', '': 'x', b: '2' }],
    [',', 'a=1,  ,b=2', { a: '1   ', b: '2' }],
    // The library lines the lab found the old reading wrong on (Huawei USG and VRP, F5 ASM).
    [',', 'SourceZone=untrust, DestinationZone=trust, default filter', { SourceZone: 'untrust', DestinationZone: 'trust  default filter' }],
    [',', 'Category="Shopping", Page="/search?q=router,sort=price", Host="shop.example.net"', { Category: 'Shopping', Page: '"/search?q=router', sort: 'price"', Host: 'shop.example.net' }],
    [',', 'User=jsmith, Command="description Uplink to core, vlan=20", LocalIp=192.0.2.1', { User: 'jsmith', Command: '"description Uplink to core', vlan: '20"', LocalIp: '192.0.2.1' }],
  ];
  for (const [d, s, want] of rows) assert.deepEqual(toPlain(run(`v = SPLIT_NAME_VALUES(s, "${d}", "=", "\\"")`, { s }).get('v')), want, `${JSON.stringify(d)} ${s}`);
  // A backslash as the quote character leaves the quotes on.
  assert.deepEqual(toPlain(run('v = SPLIT_NAME_VALUES(s, " ", "=", "\\\\")', { s: 'a="x" "y" b="z' }).get('v')), { a: '"x" "y"', b: '"z' });
});

test('JSON and JSONPath', () => {
  const store = JSON.stringify({ store: { book: [
    { category: 'reference', author: 'Nigel Rees', title: 'Sayings of the Century', price: 8.95 },
    { category: 'fiction', author: 'Evelyn Waugh', title: 'Sword of Honour', price: 12.99 },
    { category: 'fiction', author: 'Herman Melville', title: 'Moby Dick', isbn: '0-553-21311-3', price: 8.99 },
    { category: 'fiction', author: 'J. R. R. Tolkien', title: 'The Lord of the Rings', isbn: '0-395-19395-8', price: 22.99 },
  ], bicycle: { color: 'red', price: 19.95 } } });
  const v = run('json = JSON(data)\nauthors = json["$.store.book[*].author"]\ncolor = json["$.store.bicycle.color"]\nmiss = json["$.store.pen"]\nlast = json["$.store.book[-1].title"]\ncheap = json["$.store.book[?(@.price < 9)].title"]', { data: store });
  assert.deepEqual(v.get('authors'), ['Nigel Rees', 'Evelyn Waugh', 'Herman Melville', 'J. R. R. Tolkien']);
  assert.equal(v.get('color'), 'red');
  assert.equal(v.get('miss'), null);
  assert.equal(v.get('last'), 'The Lord of the Rings');
  assert.deepEqual(v.get('cheap'), ['Sayings of the Century', 'Moby Dick']);
  const dotted = JSON.stringify({ store: { book: [{ 'id.category': 'reference' }] } });
  assert.equal(get('json = JSON(data)\nout = json["$.store.book[0][\\"id.category\\"]"]', 'out', { data: dotted }), 'reference');
  const items = JSON.stringify({ items: [{ id: 1, tag: 'a' }, { id: 2 }, { id: 3, tag: 'c' }] });
  assert.deepEqual(get('json = JSON(data)\nout = json["$.items.*.tag"]', 'out', { data: items }), ['a', 'c']);
  // The docs' |preserve_structure isn't an option: the | is part of the name (checked on the engine, 2026-12-31).
  assert.equal(get('json = JSON(data)\nout = json["$.items.*.tag|preserve_structure"]', 'out', { data: items }), null);
  const pipe = { data: '{"a|b":"pipe","a":"plain","o":{"x|preserve_structure":"hit","x":"no"},"l":[{"t":1,"t|q":7}]}' };
  for (const [p, want] of [['$.a|b', 'pipe'], ['$.a', 'plain'], ['$.o.x|preserve_structure', 'hit'], ['$.l.*.t|q', 7], ['$..t|q', 7]]) assert.equal(get(`json = JSON(data)\nout = STRING(json["${p}"])`, 'out', pipe), String(want), p);
  assert.throws(() => run('json = JSON(data)\nout = STRING(json["$.l[0]|x"])', pipe), /JSONPath/);
  assert.ok(run('json = JSON(data)\nobj = json["$.store"]', { data: store }).get('obj') instanceof JsonValue);
});

test('CEF header by number and extensions by name, with csNLabel', () => {
  const line = 'Nov 6 07:49:03 192.0.2.1 %helloWorld: CEF:0|Check Point|VPN-1 & FireWall-1|Check Point|Log|Address spoofing|Unknown|act=Drop cs3Label=Protection Type cs3=IPS';
  const v = run('values = CEF(originalData$)\no1 = values[2]\no2 = values["act"]\no3 = values["Protection Type"]', { originalData$: line });
  assert.equal(v.get('o1'), 'VPN-1 & FireWall-1');
  assert.equal(v.get('o2'), 'Drop');
  assert.equal(v.get('o3'), 'IPS');
  const esc = run('v = CEF(l)\nmsg = v["msg"]\nname = v[5]', { l: 'CEF:0|Acme|FW|1.0|100|Pipe \\| in name|5|msg=a\\=b c suser=x' });
  assert.equal(esc.get('msg'), 'a=b c');
  // The engine keeps the backslash in header fields and unescapes extension values.
  assert.equal(esc.get('name'), 'Pipe \\| in name');
});

test('LEEF 1.0 and 2.0', () => {
  const v1 = run('v = LEEF(l)\nvendor = v[1]\nsrc = v["src"]', { l: 'LEEF:1.0|Acme|Gateway|2.1|login|src=192.0.2.5\tdst=198.51.100.2\tusrName=jdoe' });
  assert.equal(v1.get('vendor'), 'Acme');
  assert.equal(v1.get('src'), '192.0.2.5');
  const v2 = run('v = LEEF(l)\nuser = v["usrName"]', { l: 'LEEF:2.0|Acme|Gateway|2.1|login|^|src=192.0.2.5^usrName=jdoe' });
  assert.equal(v2.get('user'), 'jdoe');
  const v3 = run('v = LEEF(l, ",")\nuser = v["usrName"]', { l: 'LEEF:1.0|Acme|Gateway|2.1|login|src=192.0.2.5,usrName=jdoe' });
  assert.equal(v3.get('user'), 'jdoe');
});

test('DATETIME with Go layouts', () => {
  const t = run('out = DATETIME("Sep 21 2018 17:35:54", "Jan 02 2006 15:04:05")').get('out');
  assert.equal(formatTime(t), '2018-09-21 17:35:54 +0000 UTC');
  const z = run('out = DATETIME("2021-10-05T08:09:33-0400", "2006-01-02T15:04:05Z0700")').get('out');
  assert.equal(z.usec, Date.UTC(2021, 9, 5, 12, 9, 33) * 1000);
  const frac = run('out = DATETIME("2023-09-18T06:13:41.532140+0000", "2006-01-02T15:04:05.999999999Z0700")').get('out');
  assert.equal(frac.usec, Date.UTC(2023, 8, 18, 6, 13, 41) * 1000 + 532140);
  const spaces = run('out = DATETIME("Oct  8 09:22:40 2026", "Jan 2 15:04:05 2006")').get('out');
  assert.equal(spaces.usec, Date.UTC(2026, 9, 8, 9, 22, 40) * 1000);
  const noYear = execute('out = DATETIME("Oct  8 09:22:40", "Jan _2 15:04:05", TRUE)', {}, { now: '2026-10-13T00:00:00Z' }).vars.get('out');
  assert.equal(noYear.usec, Date.UTC(2026, 9, 8, 9, 22, 40) * 1000);
  const newYear = execute('out = DATETIME("Dec 31 23:59:00", "Jan _2 15:04:05", TRUE)', {}, { now: '2027-01-01T00:05:00Z' }).vars.get('out');
  assert.equal(new Date(newYear.usec / 1000).getUTCFullYear(), 2026);
  const yearZero = run('out = DATETIME("Oct  8 09:22:40", "Jan _2 15:04:05")').get('out');
  assert.equal(new Date(yearZero.usec / 1000).getUTCFullYear(), 0);
  const pm = run('out = DATETIME("10/07/2026 03:04:05 PM", "01/02/2006 03:04:05 PM")').get('out');
  assert.equal(pm.usec, Date.UTC(2026, 9, 7, 15, 4, 5) * 1000);
  // A value DATETIME can't read gives NULL, as in the engine.
  assert.equal(run('out = DATETIME("not a date", "2006-01-02")').get('out'), null);
});

test('IP functions', () => {
  const v = run('a = IS_PRIVATE_IP("10.0.0.1")\nb = IS_PRIVATE_IP("11.0.0.1")\nc = IS_VALID_IP("10.0.0.1")\nd = IS_VALID_IP("999.255.255.255")\ne = IS_VALID_IP("2001:0db8:85a3:0000:0000:8a2e:0370:7334")\nf = IS_VALID_IP("2001:db8::1")\ng = IS_VALID_IP("010.0.0.1")');
  assert.deepEqual(['a', 'b', 'c', 'd', 'e', 'f', 'g'].map((k) => v.get(k)), [true, false, true, false, true, true, false]);
});

test('REPLACE, REPLACE_REGEX, case, TRIM, CONTAINS', () => {
  const v = run('data = "aaaBBBaaaCCC"\na = REPLACE(data, "aaa", "zzz")\nb = REPLACE_REGEX(data, "a+", "z")\nc = UPPERCASE("aaabbbccc acme")\nd = LOWERCASE("AAABBBCCC ACME")\ne = "---" + TRIM(" aaa bbb bcc ")\nf = CONTAINS("aaabbbccc acme", "roadrunner")\ng = CONTAINS("aaabbbccc acme", "acme")\nh = REPLACE_REGEX("user=jdoe", "user=(?P<u>\\\\w+)", "${u}@example.com")');
  assert.equal(v.get('a'), 'zzzBBBzzzCCC');
  assert.equal(v.get('b'), 'zBBBzCCC');
  assert.equal(v.get('c'), 'AAABBBCCC ACME');
  assert.equal(v.get('d'), 'aaabbbccc acme');
  assert.equal(v.get('e'), '---aaa bbb bcc');
  assert.equal(v.get('f'), false);
  assert.equal(v.get('g'), true);
  assert.equal(v.get('h'), 'jdoe@example.com');
});

test('LENGTH', () => {
  const v = run('data = "1234567890"\na = LENGTH(data)\nparts = SPLIT("a,b,c,d", ",")\nb = LENGTH(parts)\nobj = JSON("{\\"o\\":{\\"a\\":1,\\"b\\":2,\\"c\\":3}}")\nc = LENGTH(obj["$.o"])\nd = LENGTH(parts, "list")\ne = LENGTH(parts, "bytes")\ng = LENGTH("é")\nh = LENGTH(NULL)');
  assert.deepEqual(['a', 'b', 'c', 'd', 'e', 'g', 'h'].map((k) => v.get(k)), [10, 4, 3, 4, null, 2, 0]);
  // Checked on the engine, 2026-12-31: LENGTH() of the value JSON() returned fails the event, and
  // STRLEN() and OBJVALS(), which the docs list, are unknown functions.
  assert.throws(() => run('x = LENGTH(JSON("{}"))'), /LENGTH does not support value type: JSONDATA/);
  assert.throws(() => run('x = STRLEN("abc")'), /STRLEN\(\)/);
  assert.throws(() => run('x = OBJVALS(JSON("{}"))'), /OBJVALS\(\)/);
});

test('ADDFIELD, FLATTEN, OBJKEYS, OBJVALUES', () => {
  const json = JSON.stringify({ httpSourceName: 'web', httpSourceId: 'abc', values: { c: 'x', b: { foo: 'bar' }, a: 'z' }, val: { x: ['1', '2', '3'] } });
  const v = run('json = JSON(data)\nkeys = ["httpSourceName", "httpSourceId"]\nvals = [json["$.httpSourceName"], json["$.httpSourceId"]]\nrec = ADDFIELD(NULL, "key$", keys)\nrec = ADDFIELD(rec, "value$", vals)\nok = OBJKEYS(json["$.values"])\nov = OBJVALUES(json["$.values"])\nflat = FLATTEN(json["$.val"])', { data: json });
  assert.deepEqual(toPlain(v.get('rec')), [{ key$: 'httpSourceName', value$: 'web' }, { key$: 'httpSourceId', value$: 'abc' }]);
  assert.deepEqual(v.get('ok'), ['a', 'b', 'c']);
  assert.deepEqual(v.get('ov'), ['z', '{"foo":"bar"}', 'x']);
  // Of the value JSON() returned, an object or a list inside is NULL (checked on the engine, 2026-12-31).
  assert.deepEqual(run('x = OBJVALUES(JSON(data))', { data: '{"o":{"b":1},"l":[1],"s":"x"}' }).get('x'), [null, null, 'x']);
  assert.deepEqual(toPlain(v.get('flat')), [{ key$: 'x.0', value$: '1' }, { key$: 'x.1', value$: '2' }, { key$: 'x.2', value$: '3' }]);
});

test('URL_PARSE, IDX_OF_TLD, BASE64_DECODE, INT, STRING', () => {
  const v = run('u = URL_PARSE("hTtps://Example.com:443/here//is/path.html?a=1+6&x=%2f%2Fkey=%41%0Avalue&b=ddd#top", FALSE)\npathRaw = u["path_raw"]\npath = u["path"]\nhost = u["host"]\nport = u["port"]\nscheme = u["scheme"]\nfrag = u["fragment"]\nnoScheme = URL_PARSE("example.com/foo/bar/bar/../baz.html?a=1&b=2", FALSE)\nns = noScheme["scheme"]\nnp = noScheme["path"]');
  assert.equal(v.get('pathRaw'), '/here//is/path.html');
  assert.equal(v.get('path'), '/here/is/path.html');
  assert.equal(v.get('host'), 'example.com');
  assert.equal(v.get('port'), '443');
  assert.equal(v.get('scheme'), 'https');
  assert.equal(v.get('frag'), 'top');
  assert.equal(v.get('ns'), 'http');
  assert.equal(v.get('np'), '/foo/bar/baz.html');
  const w = run('a = IDX_OF_TLD("aaa http://example.com")\nb = IDX_OF_TLD("http://example.com")\nc = IDX_OF_TLD("")\nd = BASE64_DECODE("aG1lZXBcISBobWVlcFwh")\ne = INT("4e0", 16)\nf = STRING(NULL)\ng = STRING(SPLIT("a,b", ","))\nh = INT("42", 10) + 1');
  assert.deepEqual(['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'].map((k) => w.get(k)), [0, 0, -1, 'hmeep\\! hmeep\\!', 1248, '', '["a","b"]', 43]);
  assert.throws(() => run('x = INT("abc", 10)'), /INT could not read/);
});

// What the engine gave for each in a lab tenant.
test('STRING() of a list writes JSON the way Go does', () => {
  const d = JSON.stringify({ arr: [{ b: 1, a: 'x<y' }, 2.5, 's', 3], nul: ['a', null, true], o: { 'k&': 'v' } });
  const v = run(`j = JSON(d)
t = DATETIME("2026-10-14T01:02:03Z", "2006-01-02T15:04:05Z07:00")
inner = ["p", "q"]
rec.key$ = "k"
rec.value$ = "v"
kv = SPLIT_NAME_VALUES("b=2 a=1", " ", "=", "\\"")
n = NULL
a = STRING(["a", "b"])
b = STRING(SPLIT("x,y,z", ","))
c = STRING([1, 2])
e = STRING(["a<b&c", "d e", "a>b", "é"])
f = STRING(["a", NULL, "c"])
g = STRING(["a", n])
h = STRING([TRUE, 7, "q"])
i = STRING(SPLIT("a,,b", ","))
k = STRING(j["$.arr[*]"])
l = STRING(j["$.nul[*]"])
m = STRING([t])
o = STRING([inner, "c"])
p = STRING([rec])
q = STRING([kv])
r = STRING([j["$.o"]])
s = STRING(SPLIT(line, "|"))`, { d, line: '<134>x a\tb|c"d\\e' });
  const want = {
    a: '["a","b"]', b: '["x","y","z"]', c: '[1,2]', e: '["a\\u003cb\\u0026c","d e","a\\u003eb","é"]', f: '["a",0,"c"]', g: '["a",0]',
    h: '[true,7,"q"]', i: '["a","","b"]', k: '[{"a":"x\\u003cy","b":1},2.5,"s",3]', l: '["a",0,true]', m: '[{}]', o: '[["p","q"],"c"]',
    p: '[{"key$":"k","value$":"v"}]', q: '[{"a":"1","b":"2"}]', r: '[{"k\\u0026":"v"}]', s: '["\\u003c134\\u003ex a\\tb","c\\"d\\\\e"]',
  };
  for (const [k, w] of Object.entries(want)) assert.equal(v.get(k), w, k);
  assert.equal(get('x = STRING(["a"])', 'x'), '["a"]');
});

// What the engine gave for each in a lab tenant. A NULL stays null only in the value JSON()
// returned; in a part read from it, the engine writes 0.
test('STRING() of a JSON object or array writes JSON the way Go does', () => {
  const d = '{"o":{"b":1,"a":"x<y&z>","c":[3,1,{"z":null,"y":true}],"n":null,"f":1.5,"e":1e21,"sm":1e-7,"big":12345678901234567890,"s":"\\u00e9\\u2028"},"arr":[{"b":2,"a":1},"q<",null,2.0],"emp":{},"ea":[],"nul":["a",null,true]}';
  const v = run(`j = JSON(d)
o = STRING(j["$.o"])
arr = STRING(j["$.arr"])
emp = STRING(j["$.emp"])
ea = STRING(j["$.ea"])
nul = STRING(j["$.nul"])
whole = STRING(j)
oc = STRING(j["$.o.c"])
plainkey = STRING(j["o"])
arr0 = STRING(j["$.arr[0]"])
num = STRING(j["$.o.f"])`, { d });
  const o = '{"a":"x\\u003cy\\u0026z\\u003e","b":1,"big":12345678901234567000,"c":[3,1,{"y":true,"z":0}],"e":1e+21,"f":1.5,"n":0,"s":"é\\u2028","sm":1e-7}';
  const want = {
    o, arr: '[{"a":1,"b":2},"q\\u003c",0,2]', emp: '{}', ea: '[]', nul: '["a",0,true]', oc: '[3,1,{"y":true,"z":0}]', plainkey: o, arr0: '{"a":1,"b":2}', num: '1',
    whole: '{"arr":[{"a":1,"b":2},"q\\u003c",null,2],"ea":[],"emp":{},"nul":["a",null,true],"o":{"a":"x\\u003cy\\u0026z\\u003e","b":1,"big":12345678901234567000,"c":[3,1,{"y":true,"z":null}],"e":1e+21,"f":1.5,"n":null,"s":"é\\u2028","sm":1e-7}}',
  };
  for (const [k, w] of Object.entries(want)) assert.equal(v.get(k), w, k);
  const d2 = '{"o":{"n":null,"b":1,"a":"x>","c":[null,{"z":null}]},"top":null}';
  const w = run(`j = JSON(d)
o = j["$.o"]
direct = STRING(JSON(d))
root = STRING(j["$"])
ostr = STRING(o)
listo = STRING([o])
star = STRING(j["$.o.*"])
deep = STRING(j["$..c"])`, { d: d2 });
  const o2 = '{"a":"x\\u003e","b":1,"c":[0,{"z":0}],"n":0}';
  const want2 = {
    direct: '{"o":{"a":"x\\u003e","b":1,"c":[null,{"z":null}],"n":null},"top":null}', root: `{"o":${o2},"top":0}`, ostr: o2, listo: `[${o2}]`,
    star: '[0,1,"x\\u003e",[0,{"z":0}]]', deep: '[0,{"z":0}]',
  };
  for (const [k, x] of Object.entries(want2)) assert.equal(w.get(k), x, k);
});

// What the engine gave for each in a lab tenant. Inside a list or a record, the value JSON()
// returned is written as {}, whatever it holds; a part read from it is written in full.
test('STRING() writes the value JSON() returned as {} inside a list or a record', () => {
  const d = '{"psr3a":1,"o":{"b":1,"a":"x<y&z>","c":[1,null]},"n":null}';
  const v = run(`j = JSON(d)
ja = JSON("[1,2]")
js = JSON("5")
o = j["$.o"]
listj = STRING([j])
direct = STRING([JSON(d)])
listja = STRING([ja])
listjs = STRING([js])
listo = STRING([o])
mixed = STRING([j, o, "x"])
nested = STRING([[j]])
listroot = STRING([j["$"]])
whole = STRING(j)`, { d });
  const o = '{"a":"x\\u003cy\\u0026z\\u003e","b":1,"c":[1,0]}';
  const want = {
    listj: '[{}]', direct: '[{}]', listja: '[{}]', listjs: '[{}]', listo: `[${o}]`, mixed: `[{},${o},"x"]`, nested: '[[{}]]',
    listroot: `[{"n":0,"o":${o},"psr3a":1}]`, whole: '{"n":null,"o":{"a":"x\\u003cy\\u0026z\\u003e","b":1,"c":[1,null]},"psr3a":1}',
  };
  for (const [k, w] of Object.entries(want)) assert.equal(v.get(k), w, k);
});

// What the engine gave for each in a lab tenant.
test('STRING() of a SPLIT_NAME_VALUES object or a record writes JSON the way Go does', () => {
  const d = '{"psr3a":1,"o":{"b":1,"a":"x<y&z>","c":[1,null]},"n":null}';
  const v = run(`j = JSON(d)
o = j["$.o"]
kv = SPLIT_NAME_VALUES("b=2 a=x<y&z> Z=3 c=", " ", "=", "\\"")
rr.b$ = "x<y>&"
rr.a$ = 1
rr.Z$ = TRUE
rr.n$ = NULL
rr.l$ = [1, "q", NULL]
rr.t$ = DATETIME("2026-10-14T01:02:03Z", "2006-01-02T15:04:05Z07:00")
rr.g.h$ = "deep"
rr.j$ = j
rr.o$ = o
rr.kv$ = kv
rn.b$ = NULL
rn.a$ = "x"
kvs = STRING(kv)
listkv = STRING([kv])
rrs = STRING(rr)
listrr = STRING([rr])
rrg = STRING(rr.g)
rns = STRING(rn)
listrn = STRING([rn])`, { d });
  const kv = '{"Z":"3","a":"x\\u003cy\\u0026z\\u003e","b":"2","c":""}';
  const rr = `{"Z$":true,"a$":1,"b$":"x\\u003cy\\u003e\\u0026","g":{"h$":"deep"},"j$":{},"kv$":${kv},"l$":[1,"q",0],"n$":0,"o$":{"a":"x\\u003cy\\u0026z\\u003e","b":1,"c":[1,0]},"t$":{}}`;
  const want = { kvs: kv, listkv: `[${kv}]`, rrs: rr, listrr: `[${rr}]`, rrg: '{"h$":"deep"}', rns: '{"a$":"x","b$":0}', listrn: '[{"a$":"x","b$":0}]' };
  for (const [k, w] of Object.entries(want)) assert.equal(v.get(k), w, k);
});

// Every argument is a path checked against originalData$, read from its first { to the end
// (checked in a lab tenant).
test('VALIDATE_ALL_JSONPATHS_EXIST', () => {
  const full = '{"zz":"z","a":"1","b":{"c":"2"},"n":null,"e":"","q-x":5,"arr":[{"k":1}],"f":false,"z0":0}';
  const rows = [
    ['"$.zz"', true], ['"$.zz", "$.a"', true], ['"$.zz", "$.a", "$.b.c"', true], ['"$.n"', true], ['"$.e"', true],
    ['"$[\'q-x\']"', true], ['"$.arr[0].k"', true], ['"$.arr[1].k"', false], ['"$.b"', true], ['"$.missing"', false],
    ['"$.f"', true], ['"$.z0"', true], ['"a"', true], ['"b.c"', true], ['"[0]"', false], ['"$"', true], ['"$..a"', true],
    ['""', false], ['NULL', false], ['5', false], ['TRUE', false],
    // Checking stops at the first false, so a path it never reaches can't fail the event.
    ['"$.missing", "$.a,$.b"', false], ['NULL, "$.a,$.b"', false],
  ];
  for (const [args, want] of rows) assert.equal(get(`x = VALIDATE_ALL_JSONPATHS_EXIST(${args})`, 'x', { originalData$: full }), want, args);
  // A path the engine can't read fails the event, a list of paths in one argument included.
  for (const args of ['"$.a,$.b"', '"$.a,$.b", "$.missing"', '"$.detail-type"', 'originalData$, "$.zz,$.a"']) {
    assert.throws(() => run(`x = VALIDATE_ALL_JSONPATHS_EXIST(${args})`, { originalData$: full }), undefined, args);
  }
  const lines = [
    ['<14>Oct 30 10:00:00 host app: {"a":"1","b":{"c":"2"}}', true],
    ['Oct 30 10:00:00 host {"a":"1","b":{"c":"2"}}', true],
    [' {"a":"1","b":{"c":"2"}}', true],
    ['x a=1 {"a":"x}","b":{"c":"2"}} ', true],
    ['Oct 30 10:00:00 h{ost {"a":"1","b":{"c":"2"}}', false],
    ['x {"a":1} trailing text', false],
    ['{"a":1} trailing', false],
    ['x {"a":1} {"b":{"c":"2"}}', false],
    ['x [{"a":1}]', false],
    ['x {"a":1', false],
    ['not json at all', false],
  ];
  for (const [line, want] of lines) assert.equal(get('x = VALIDATE_ALL_JSONPATHS_EXIST("$.a", "$.b")', 'x', { originalData$: line }), want, line);
  // Not a non-JSON line with a path it can't read: the line is read first.
  assert.equal(get('x = VALIDATE_ALL_JSONPATHS_EXIST("$.a,$.b")', 'x', { originalData$: 'not json' }), false);
  // With no arguments the engine rejects the parser ("requires 1-2147483647 parameters").
  assert.throws(() => run('x = VALIDATE_ALL_JSONPATHS_EXIST()', { originalData$: full }), /takes at least 1 arguments, got 0/);
});

test('capture statements, numbered and named groups', () => {
  const v = run('srcIp = message|Source Network Address:\\s+(\\S+)\\s+\nip = srcIp[1]\ntopLevel = other|\\s+%(\\w+)-(\\w+-)?(\\d+)-(\\w+):\\s+(.+)\npart = topLevel[1]\nparts = other2|^(?P<level>\\w+):\\s+(?P<msg>.+)$\nlevel = parts["level"]\nmsg = parts["msg"]', {
    message: 'Source Network Address: 10.17.2.186   Source Port:  54692',
    other: ' %AAA-6-RADIUS_IN_GLOBAL_LIST: radius_db.c:481 RADIUS ACCT',
    other2: 'WARN: disk almost full',
  });
  assert.equal(v.get('ip'), '10.17.2.186');
  assert.equal(v.get('part'), 'AAA');
  assert.equal(v.get('level'), 'WARN');
  assert.equal(v.get('msg'), 'disk almost full');
  assert.throws(() => run('m = s|(a)(b)\nx = m[3]', { s: 'ab' }), /out of range/);
  assert.throws(() => run('m = s|(?P<x>a)\nx = m["y"]', { s: 'a' }), /not in the pattern/);
  assert.equal(run('m = s|zzz\nx = m[1]', { s: 'ab' }).get('x'), null);
});

test('a capture drops an empty match right where the previous match ended, as Go does', () => {
  // (.*)$ gives the line once, not the line and then "", and (\d*) gives this list, in Go's
  // FindAllStringSubmatch and in the engine (checked in a lab tenant).
  const line = 'zzps9p4u a1 {"p":"443","q-x":443,"t":1792459211000}';
  assert.equal(get('m = s|(.*)$\nx = m[1]', 'x', { s: line }), line);
  assert.deepEqual(get('m = s|(\\d*)\nx = m[1]', 'x', { s: line }), ['', '', '', '', '9', '4', '', '', '1', '', '', '', '', '', '', '443', '', '', '', '', '', '', '', '443', '', '', '', '', '1792459211000', '']);
  assert.deepEqual(get('m = s|a*\nx = m[0]', 'x', { s: 'baaac' }), ['', 'aaa', '']);
  // Matches that aren't empty are all kept.
  assert.deepEqual(get('m = s|(\\S+)\\s+(\\S+)\nx = m[1]', 'x', { s: 'a b c d e' }), ['a', 'c']);
});

test('IF, AND, OR, comparisons, lists and records', () => {
  const v = run('a = IF 1 == 1 THEN "yes" ELSE "no"\nb = IF NULL THEN "yes" ELSE "no"\nc = IF "x" THEN "truthy" ELSE "falsy"\nd = 3 > 2 AND "a" != "b"\ne = 1 > 2 OR FALSE\nlist = [1, 2] + [3]\nlist = list + 4\ng.key$ = "k"\ng.value$ = "v"\nrecs = NULL + [g]\nk = g.key$');
  assert.equal(v.get('a'), 'yes');
  assert.equal(v.get('b'), 'no');
  assert.equal(v.get('c'), 'truthy');
  assert.equal(v.get('d'), true);
  assert.equal(v.get('e'), false);
  assert.deepEqual(v.get('list'), [1, 2, 3, 4]);
  assert.deepEqual(toPlain(v.get('recs')), [{ key$: 'k', value$: 'v' }]);
  assert.equal(v.get('k'), 'k');
});

test('TENANT_LOOKUP takes its default, PARSE_ERROR stops the parser', () => {
  assert.equal(get('t = TENANT_LOOKUP("label", "value", "fallback")', 't'), 'fallback');
  assert.throws(() => run('x = PARSE_ERROR("bad data received")'), /PARSE_ERROR: bad data received/);
});

// Engine behaviors checked with Run Test in a lab tenant.

test('IF, AND and OR fail on a list of two or more', () => {
  assert.throws(() => run('l = SPLIT("a,b", ",")\nx = IF l THEN "y" ELSE "n"'), /cannot convert list to bool/);
  assert.throws(() => run('json = JSON(d)\nx = IF json["$.arr"] THEN "y" ELSE "n"', { d: '{"arr":["x","y"]}' }), /cannot convert list to bool/);
  assert.throws(() => run('l = SPLIT("a,b", ",")\nx = l AND TRUE'), /cannot convert list to bool/);
  // An empty list is false, a list of one counts as its item, and a JSON object is true.
  const v = run('one = SPLIT("x", ",")\na = IF one THEN "y" ELSE "n"\nb = IF [] THEN "y" ELSE "n"\njson = JSON(d)\nc = IF json["$.none"] THEN "y" ELSE "n"\ne = IF json["$.obj"] THEN "y" ELSE "n"\nf = IF LENGTH(SPLIT("a,b", ",")) > 0 THEN "y" ELSE "n"', { d: '{"none":[],"obj":{"k":"v"}}' });
  assert.deepEqual(['a', 'b', 'c', 'e', 'f'].map((k) => v.get(k)), ['y', 'n', 'n', 'y', 'y']);
});

test('AND and OR stop once the left side decides', () => {
  // What the engine returned in a lab tenant on 2026-12-11 (round 12 probes Q2 to Q6). In October
  // 2026 it still ran both sides.
  assert.equal(get('x = FALSE AND INT("abc", 10) == 1', 'x'), false);
  assert.equal(get('x = TRUE OR INT("abc", 10) == 1', 'x'), true);
  assert.equal(get('x = TRUE OR zz', 'x'), true);
  assert.throws(() => run('x = TRUE AND INT("abc", 10) == 1'), /unable to AND: INT could not read/);
  assert.throws(() => run('x = FALSE OR zz'), /unable to OR: variable does not exist: zz/);
  assert.throws(() => run('x = zz AND TRUE'), /unable to AND: variable does not exist: zz/);
  // IF still runs only the branch it takes.
  assert.equal(get('x = IF FALSE THEN INT("abc", 10) ELSE 1', 'x'), 1);
  const v = run('a = FALSE AND TRUE\nb = TRUE OR FALSE\nc = TRUE AND "x"\nd = FALSE OR ""');
  assert.deepEqual(['a', 'b', 'c', 'd'].map((k) => v.get(k)), [false, true, true, false]);
});

test('NULL equals "" and nothing else', () => {
  const v = run('json = JSON(d)\na = NULL == ""\nb = "" == NULL\nc = NULL != ""\nm = json["$.missing"] == ""\ne = json["$.e"] == NULL\nf = 0 == NULL\ng = FALSE == NULL\nh = " " == NULL\ni = "null" == NULL', { d: '{"e":""}' });
  assert.deepEqual(['a', 'b', 'c', 'm', 'e', 'f', 'g', 'h', 'i'].map((k) => v.get(k)), [true, true, false, true, true, false, false, false, false]);
});

test('a DATETIME value compares only with another DATETIME or a number', () => {
  const T = 't = DATETIME("2026-10-13T00:00:00Z", "2006-01-02T15:04:05Z07:00")\n';
  for (const cmp of ['t != NULL', 't == NULL', 'NULL == t', 't == "x"']) assert.throws(() => run(`${T}x = ${cmp}`), /cannot convert time to string/, cmp);
  const v = run(`${T}u = DATETIME("2026-10-14T00:00:00Z", "2006-01-02T15:04:05Z07:00")\na = t == t\nb = t != u\nc = t == 1791849600000000\nd = t > 0`);
  assert.deepEqual(['a', 'b', 'c', 'd'].map((k) => v.get(k)), [true, true, true, true]);
  // A DATETIME that couldn't read its value is NULL, which compares as usual.
  assert.equal(get('t = DATETIME("garbage", "2006-01-02")\nx = t == NULL', 'x'), true);
});

test('a DATETIME value and a number compare as microseconds, the number on either side', () => {
  // What the engine returned in a lab tenant, each comparison in its own event. t is
  // 1791849600000000 microseconds.
  const T = 't = DATETIME("2026-10-13T00:00:00Z", "2006-01-02T15:04:05Z07:00")\n';
  for (const [expr, want] of [
    ['t > 5', true], ['t < 5', false], ['t >= 5', true], ['t <= 5', false], ['t == 5', false], ['t != 5', true],
    ['5 < t', true], ['5 > t', false], ['5 <= t', true], ['5 >= t', false],
    ['t > 1791849600000000', false], ['t >= 1791849600000000', true], ['t <= 1791849600000000', true],
    ['t < 1791849600000000', false], ['t == 1791849600000000', true], ['t != 1791849600000000', false],
    ['t < 1791849600000001', true], ['t > 1791849599999999', true], ['t > 1791849600000001', false],
    ['1791849600000001 > t', true], ['t > -1', true],
  ]) assert.equal(get(`${T}x = ${expr}`, 'x'), want, expr);
});

test('text added to a DATETIME value must read as a number', () => {
  const T = 't = DATETIME("2026-10-14T01:02:03Z", "2006-01-02T15:04:05Z07:00")\nn = NULL\n';
  for (const add of ['"at " + t', 't + " at"', '"" + t', 't + " 5"', 't + "5 "', 't + "0x10"']) assert.throws(() => run(`${T}x = ${add}`), /unable to add: cannot convert time to string/, add);
  const usec = Date.UTC(2026, 9, 14, 1, 2, 3) * 1000;
  const v = run(`${T}a = "5" + t\nb = t + "-5"\nc = t + "+5"\nd = t + "1e3"\ne = t + "5.5"\nf = n + t\ng = t + 5\nh = STRING(t)`);
  assert.deepEqual(['a', 'b', 'c', 'd', 'e', 'g'].map((k) => v.get(k)), [usec + 5, usec - 5, usec + 5, usec + 1000, usec + 5.5, usec + 5]);
  assert.equal(v.get('f').usec, usec);
  assert.equal(v.get('h'), '2026-10-14 01:02:03 +0000 UTC');
  // Text that isn't a DATETIME still joins as before.
  assert.deepEqual([get('x = "5" + "5"', 'x'), get('x = "a" + 5', 'x')], ['55', 'a5']);
});

// What the engine gave for each in a lab tenant.
test('a DATETIME value adds to another DATETIME or to TRUE as microseconds', () => {
  const v = run(`t = DATETIME("2026-10-14T01:02:03Z", "2006-01-02T15:04:05Z07:00")
u = DATETIME("1970-01-01T00:00:01.5Z", "2006-01-02T15:04:05Z07:00")
a = t + t
b = t + u
c = t + TRUE
d = TRUE + t
e = t + FALSE
f = FALSE + t
g = t + true
h = t - u
i = t - TRUE
k = IF (t + t) == 3583879446000000 THEN "number" ELSE "text"`);
  const usec = Date.UTC(2026, 9, 14, 1, 2, 3) * 1000;
  assert.deepEqual(['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'k'].map((x) => v.get(x)), [2 * usec, usec + 1500000, usec + 1, usec + 1, usec, usec, usec + 1, usec - 1500000, usec - 1, 'number']);
});

// What the engine gave for each in a lab tenant.
test('a number and TRUE or FALSE add as numbers', () => {
  const v = run(`jn = JSON(d)
a = 5 + TRUE
b = TRUE + 5
c = TRUE + TRUE
e = FALSE + FALSE
f = 5 + FALSE
g = -1 + TRUE
h = FALSE + TRUE
i = TRUE + -5
k = STRING(5 + TRUE)
l = STRING([TRUE + 0])
m = IF (5 + TRUE) == 6 THEN "number" ELSE "text"
n = STRING([(3 / 2) + TRUE])
o = STRING([jn["$.f"] + TRUE])
p = TRUE - TRUE
q = 5 * TRUE
r = "a" + TRUE
s = TRUE + "a"
t = STRING([TRUE + NULL])
u = STRING([[1] + TRUE])`, { d: '{"f":1.5,"n":5}' });
  const want = { a: 6, b: 6, c: 2, e: 0, f: 5, g: 0, h: 1, i: -4, k: '6', l: '[1]', m: 'number', n: '[2.5]', o: '[2.5]', p: 0, q: 5, r: 'atrue', s: 'truea', t: '[true]', u: '[[1,true]]' };
  for (const [k, w] of Object.entries(want)) assert.equal(v.get(k), w, k);
});

// What the engine gave for each in a lab tenant.
test('division gives a float, and % takes the whole part of each side', () => {
  const v = run(`jn = JSON(d)
a = STRING([3 / 2])
b = STRING([4 / 2])
c = STRING([-3 / 2])
e = STRING([1 / 3])
f = STRING([2 / 3])
g = STRING([10 / 4])
h = STRING([0 / 5])
i = STRING([0 / -1])
k = STRING([3 / -2])
l = STRING(3 / 2)
m = STRING(-3 / 2)
n = STRING(0 / -1)
o = STRING([(3 / 2) * 2])
p = STRING([(3 / 2) + 1])
q = STRING([(3 / 2) - 1])
r = STRING([1 / 1000000])
s = STRING([1 / 10000000])
t = STRING(["7" / "2"])
u = IF 3 / 2 > 1 THEN "gt" ELSE "le"
w = IF 3 / 2 == 1 THEN "eq1" ELSE "ne1"
x = IF (0 / -1) == 0 THEN "eq0" ELSE "ne0"
y = STRING([(1 / 3) * 3])
z = STRING([3 * 2 / 4])
a2 = STRING([2 / 4 * 4])
b2 = STRING([jn["$.n"] / 2])
c2 = STRING([6 / 3])
e2 = STRING([100000000 / 3])
f2 = STRING([(3 / 2) / 2])
g2 = STRING([(3 / 2) * 3])
h2 = STRING([(3 / 2) - (1 / 4)])
i2 = STRING([(7 / 2) % 2])
k2 = STRING([(7 / 2) % 3])
l2 = STRING([7 % (5 / 2)])
m2 = STRING([-7 % 2])
n2 = STRING([(-7 / 2) % 2])
o2 = STRING([(3 / 2) % 1])
p2 = STRING([7 % 2])
q2 = STRING((3 / 2) * 9223372036854775807)
r2 = STRING((-3 / 2) * 9223372036854775807)
s2 = STRING((1 / 2) * 9223372036854775807)
t2 = STRING((1000000000000 / 1) * 1000000000)
raw = 3 / 2
neg = -3 / 2
whole = 4 / 2`, { d: '{"f":1.5,"n":5}' });
  const want = {
    a: '[1.5]', b: '[2]', c: '[-1.5]', e: '[0.3333333333333333]', f: '[0.6666666666666666]', g: '[2.5]', h: '[0]', i: '[-0]', k: '[-1.5]',
    l: '1', m: '-1', n: '0', o: '[3]', p: '[2.5]', q: '[0.5]', r: '[0.000001]', s: '[1e-7]', t: '[3.5]', u: 'gt', w: 'ne1', x: 'eq0',
    y: '[1]', z: '[1.5]', a2: '[2]', b2: '[2.5]', c2: '[2]', e2: '[33333333.333333332]', f2: '[0.75]', g2: '[4.5]', h2: '[1.25]',
    i2: '[1]', k2: '[0]', l2: '[1]', m2: '[-1]', n2: '[-1]', o2: '[0]', p2: '[1]',
    q2: '-9223372036854775808', r2: '-9223372036854775808', s2: '4611686018427387904', t2: '-9223372036854775808', raw: 1.5, neg: -1.5, whole: 2,
  };
  for (const [k, x] of Object.entries(want)) assert.equal(v.get(k), x, k);
  // Dividing by zero fails the event ("division by 0").
  for (const div of ['5 / 0', '0 / 0', '5 / (0 / 1)', '(3 / 2) / 0']) assert.throws(() => run(`x = ${div}`), /division by zero/, div);
});

// Each table holds an expression and what the engine gave for STRING([expression]) in a lab
// tenant, or null when the engine failed the event. wrap changes what is stored, and prelude
// sets variables the expressions read.
function engineTable(rows, { wrap = (expr) => `STRING([${expr}])`, prelude = '' } = {}) {
  for (const [expr, want] of rows) {
    const text = `${prelude}\nx = ${wrap(expr)}`;
    if (want === null) assert.throws(() => run(text), undefined, expr);
    else assert.equal(get(text, 'x'), want, expr);
  }
}

test('text that reads as a number adds to a number, TRUE or FALSE', () => {
  engineTable([
  ['"5" + 5', '[10]'],
  ['5 + "5"', '[10]'],
  ['" 5" + 5', '[" 55"]'],
  ['"5 " + 5', '["5 5"]'],
  ['"+5" + 5', '[10]'],
  ['"-5" + 5', '[0]'],
  ['"0x10" + 5', '["0x105"]'],
  ['"5.5" + 5', '[10.5]'],
  ['"1e3" + 5', '[1005]'],
  ['"abc" + 5', '["abc5"]'],
  ['"" + 5', '["5"]'],
  ['"5" + "5"', '["55"]'],
  ['"inf" + 5', '["inf5"]'],
  ['"NaN" + 5', '["NaN5"]'],
  ['"1_000" + 5', '[1005]'],
  ['"9007199254740993" + 0', '[9007199254740992]'],
  ['"9223372036854775807" + 0', '[9223372036854776000]'],
  ['"5" + TRUE', '[6]'],
  ['".5" + 5', '[5.5]'],
  ['"5." + 5', '[10]'],
  ['"0x1p4" + 5', '[21]'],
  ['"1e400" + 5', '["1e4005"]'],
  ['"\\t5" + 5', '["\\t55"]'],
  ['"5" + (3 / 2)', '[6.5]'],
  ['"Infinity" + 5', '["Infinity5"]'],
  ['"5e" + 5', '["5e5"]'],
  ['"1,000" + 5', '["1,0005"]'],
  ['TRUE + "5"', '[6]'],
  ['"5" + FALSE', '[5]'],
  ['"-0" + 0', '[0]'],
  ['"1E3" + 5', '[1005]'],
  ['"0b101" + 5', '["0b1015"]'],
  ['"0o17" + 5', '["0o175"]'],
  ['"5" + 9223372036854775807', '[9223372036854776000]'],
  ['5 + "abc"', '["5abc"]'],
  ['"-" + 5', '["-5"]'],
  ['"1e3" + "1"', '["1e31"]'],
  ['"5" + NULL', '["5"]'],
  ['"+Inf" + 5', '["+Inf5"]'],
  ['"nan" + 5', '["nan5"]'],
  ['"5" + [1]', '[["5",1]]'],
  ['"1__0" + 0', '["1__00"]'],
  ['"_1" + 0', '["_10"]'],
  ['"1_" + 0', '["1_0"]'],
  ['"0x_1p4" + 0', '[16]'],
  ['"1e1_0" + 0', '[10000000000]'],
  ['"0x1.8p1" + 0', '[3]'],
  ['"0X1P4" + 0', '[16]'],
  ['"1E+3" + 0', '[1000]'],
  ['"+.5e1" + 0', '[5]'],
  ['"-0x1p4" + 0', '[-16]'],
  ['"0x1p" + 0', '["0x1p0"]'],
  ['"0xp4" + 0', '["0xp40"]'],
  ['"0x.8p1" + 0', '[1]'],
  ['"1e-400" + 0', '[0]'],
  ['"5" + JSON("{\\"n\\":5}")["$.n"]', '[10]'],
  ['"1.5e2" == 150', '[true]'],
  ['" " == ""', '[false]'],
  ['"5" + "5" + 5', '[60]'],
  ['5 + "5" + "5"', '[15]'],
  ['TRUE + TRUE + "a"', '["2a"]'],
  ]);
});

test('-, *, / and % read text the way Go\'s ParseFloat does, and fail on text it can\'t read', () => {
  engineTable([
  ['"5" - 2', '[3]'],
  ['"5" * 2', '[10]'],
  ['"5" / 2', '[2.5]'],
  ['"7" % 2', '[1]'],
  ['" 5" - 2', null], // fails: invalid syntax
  ['"0x10" - 1', null], // fails: invalid syntax
  ['"" - 1', null], // fails: invalid syntax
  ['"abc" - 1', null], // fails: invalid syntax
  ['"1_000" - 1', '[999]'],
  ['"1e3" - 1', '[999]'],
  ['"5" - TRUE', '[4]'],
  ['TRUE - "5"', '[-4]'],
  ['"5" * TRUE', '[5]'],
  ['"9007199254740993" - 0', '[9007199254740992]'],
  ['9007199254740993 - "0"', '[9007199254740992]'],
  ['"0x1p4" - 1', '[15]'],
  ['"5" - "2"', '[3]'],
  ['"inf" - 1', null], // fails: numeric value is not finite
  ['"5.5" % 2', '[1]'],
  ['"7" % "2"', '[1]'],
  ['TRUE * TRUE', '[1]'],
  ['TRUE - 1', '[0]'],
  ['9223372036854775807 - TRUE', '[9223372036854776000]'],
  ['9223372036854775807 * TRUE', '[9223372036854776000]'],
  ['"5" / "2"', '[2.5]'],
  ['NULL - 1', null], // fails: cannot convert null to int
  ['"" * 2', null], // fails: invalid syntax
  ['"5 " - 1', null], // fails: invalid syntax
  ['"1e400" - 1', null], // fails: value out of range
  ['"5" * "2"', '[10]'],
  ]);
});

test('comparisons read numbers, TRUE, FALSE and numeric text as floats, and anything else as text', () => {
  engineTable([
  ['"10" > 9', '[true]'],
  ['"10" > "9"', '[true]'],
  ['" 10" > 9', '[false]'],
  ['"abc" > 5', '[true]'],
  ['"abc" < "abd"', '[true]'],
  ['"5" == 5', '[true]'],
  ['"5.0" == 5', '[true]'],
  ['" 5" == 5', '[false]'],
  ['"0x5" == 5', '[false]'],
  ['TRUE == 1', '[true]'],
  ['TRUE == "true"', '[true]'],
  ['"1e1" == 10', '[true]'],
  ['"10" < (19 / 2)', '[false]'],
  ['"1_0" == 10', '[true]'],
  ['"1_0" > 9', '[true]'],
  ['"b" > "a"', '[true]'],
  ['"10" >= "9"', '[true]'],
  ['TRUE > FALSE', '[true]'],
  ['TRUE > 0', '[true]'],
  ['"5" != 5', '[false]'],
  ['"" == 0', '[false]'],
  ['"" < 1', '[true]'],
  ['"0x1p4" == 16', '[true]'],
  ['"0x1p4" > 15', '[true]'],
  ['5 == "5.0"', '[true]'],
  ['"abc" == 5', '[false]'],
  ['"9007199254740993" == 9007199254740992', '[true]'],
  ['9007199254740993 == 9007199254740992', '[true]'],
  ['"TRUE" == TRUE', '[false]'],
  ['" 10" > "9"', '[false]'],
  ['"abc" > "5"', '[true]'],
  ['"inf" > 5', '[true]'],
  ['"5" < 10', '[true]'],
  ['(3 / 2) == "1.5"', '[true]'],
  ['"1" == TRUE', '[true]'],
  ['"true" == TRUE', '[true]'],
  ['"1.0" == TRUE', '[true]'],
  ['FALSE == 0', '[true]'],
  ['FALSE == ""', '[false]'],
  ['FALSE == "false"', '[true]'],
  ['FALSE == "0"', '[true]'],
  ['TRUE == 2', '[false]'],
  ['"5" == "5.0"', '[true]'],
  ['"10" == "1e1"', '[true]'],
  ['TRUE == TRUE', '[true]'],
  ['"abc" == "abc"', '[true]'],
  ['(10 / 2) == 5', '[true]'],
  ['"0x1p4" == "16"', '[true]'],
  ['TRUE != "TRUE"', '[true]'],
  ['1 == "1 "', '[false]'],
  ['TRUE == "True"', '[false]'],
  ['"5" != "5.0"', '[false]'],
  ['"-0" == 0', '[true]'],
  ['"+5" == 5', '[true]'],
  ['"" == ""', '[true]'],
  ['"1_0" == "10"', '[true]'],
  ['9223372036854775807 == 9223372036854775806', '[true]'],
  ['NULL == 0', '[false]'],
  ['NULL == FALSE', '[false]'],
  ['"1e400" == 5', '[false]'],
  ['"inf" == "inf"', '[true]'],
  ['TRUE < 2', '[true]'],
  ['FALSE < "a"', '[false]'],
  ['"5" < "10"', '[true]'],
  ['"-5" < "1"', '[true]'],
  ['"0x1p4" > "15"', '[true]'],
  ['"1_000" > "999"', '[true]'],
  ['TRUE > "0"', '[true]'],
  ['"abc" < 5', '[false]'],
  ['"-inf" > -5', '[true]'],
  ['"NaN" > 5', '[true]'],
  ['9007199254740993 > 9007199254740992', '[false]'],
  ['9223372036854775807 > 9223372036854775806', '[false]'],
  ['(3 / 2) > "1.4"', '[true]'],
  ['"1e400" > 5', '[false]'],
  ['"5" < TRUE', '[false]'],
  ['"10" > " 9"', '[true]'],
  ['"b" > TRUE', '[false]'],
  ['"-1" < "-2"', '[false]'],
  ]);
});

test('every number is a float64, and % converts each side to int64', () => {
  engineTable([
  ['9223372036854775807', '[9223372036854776000]'],
  ['9007199254740993', '[9007199254740992]'],
  ['9223372036854775807 + 0', '[9223372036854776000]'],
  ['9223372036854775807 + 1', '[9223372036854776000]'],
  ['9223372036854775807 - 1', '[9223372036854776000]'],
  ['-9223372036854775807 - 2', '[-9223372036854776000]'],
  ['-9223372036854775808', '[-9223372036854776000]'],
  ['9007199254740993 * 1', '[9007199254740992]'],
  ['3037000500 * 3037000500', '[9223372037000250000]'],
  ['4611686018427387904 * 2', '[9223372036854776000]'],
  ['1000000000000 * 1000000000', '[1e+21]'],
  ['4611686018427387903 * 2', '[9223372036854776000]'],
  ['3037000499 * 3037000499', '[9223372030926249000]'],
  ['9007199254740993 + 2', '[9007199254740994]'],
  ['(6 / 2) * 3074457345618258603', '[9223372036854776000]'],
  ['(1000000000000 / 1) * 1000000000', '[1e+21]'],
  ['LENGTH("abc") * 3074457345618258603', '[9223372036854776000]'],
  ['9223372036854775807 % 10', '[-8]'],
  ['9007199254740993 % 10', '[2]'],
  ['-9223372036854775807 - 1 - 1', '[-9223372036854776000]'],
  ['INT("9223372036854775807", 10)', '[9223372036854776000]'],
  ['INT("9007199254740993", 10) + 0', '[9007199254740992]'],
  ['9007199254740993 / 1', '[9007199254740992]'],
  ['9223372036854775807 * 1', '[9223372036854776000]'],
  ['-9223372036854775807 * 2', '[-18446744073709552000]'],
  ['2147483647 * 2147483647', '[4611686014132420600]'],
  ['9007199254740993 - 0', '[9007199254740992]'],
  ['123456789012345678 + 0', '[123456789012345680]'],
  ['123456789012345678 * 1', '[123456789012345680]'],
  ['123456789012345678 - 1', '[123456789012345680]'],
  ['123456789012345678 * 2', '[246913578024691360]'],
  ['123456789012345678', '[123456789012345680]'],
  ['-123456789012345678', '[-123456789012345680]'],
  ['-9223372036854775807 - 1', '[-9223372036854776000]'],
  ['INT("-9223372036854775808", 10)', '[-9223372036854776000]'],
  ['123456789012345678 % 1000', '[680]'],
  ['-1 * 9223372036854775807 * 2', '[-18446744073709552000]'],
  ['9223372036854775807 * -1', '[-9223372036854776000]'],
  ['4611686018427387904 * -2', '[-9223372036854776000]'],
  ['1000000000000 * -1000000000', '[-1e+21]'],
  ['9223372036854775807 + 9223372036854775807', '[18446744073709552000]'],
  ['1 / 3', '[0.3333333333333333]'],
  ['2 / 3', '[0.6666666666666666]'],
  ['1 / 10000000', '[1e-7]'],
  ['0 / -1', '[-0]'],
  ['1 / 1000000000000000000', '[1e-18]'],
  ['(1 / 1000000000000000000) / 1000000000000000000', '[1.0000000000000001e-36]'],
  ['(1000000000000000000 / 1) * 1000000000000000000', '[1e+36]'],
  ['(1 / 10) + (2 / 10)', '[0.30000000000000004]'],
  ['-1 / 3', '[-0.3333333333333333]'],
  ['-1 / 10000000', '[-1e-7]'],
  ['4 / 2', '[2]'],
  ['(3 / 2) * 1000000000000', '[1500000000000]'],
  ['123456789 / 1000', '[123456.789]'],
  ['1 / 1024', '[0.0009765625]'],
  ['(100000000000 / 1) * 1000000000', '[100000000000000000000]'],
  ['9007199254740992 / 1', '[9007199254740992]'],
  ['9223372036854775807 / 1', '[9223372036854776000]'],
  ['JSON("{\\"a\\":1e-7}")["$.a"]', '[1e-7]'],
  ['JSON("{\\"a\\":1e21}")["$.a"]', '[1e+21]'],
  ['JSON("{\\"a\\":12345678901234567890}")["$.a"]', '[12345678901234567000]'],
  ['JSON("{\\"a\\":5}")["$.a"]', '[5]'],
  ['JSON("{\\"a\\":-0.0}")["$.a"]', '[-0]'],
  ['1 / 7', '[0.14285714285714285]'],
  ['(1 / 1000000) * 1', '[0.000001]'],
  ['1 / 100000', '[0.00001]'],
  ['(-3 / 2) * 1000000000000000000000', '[-1.5e+21]'],
  ['5 % 0', null], // fails: modulo by zero
  ['5 % (1 / 2)', null], // fails: modulo by zero
  ['(1 / 2) % 5', '[0]'],
  ['-7 % 3', '[-1]'],
  ['9223372036854775807 % 9223372036854775807', '[0]'],
  ['(-9223372036854775807 - 1) % -1', '[0]'],
  ['DATETIME("2026-10-14T01:02:03Z", "2006-01-02T15:04:05Z07:00") + 9223372036854775807', '[9225163976577776000]'],
  ['DATETIME("2026-10-14T01:02:03Z", "2006-01-02T15:04:05Z07:00") * 1000000', '[1.791939723e+21]'],
  ['DATETIME("2026-10-14T01:02:03Z", "2006-01-02T15:04:05Z07:00") - 9223372036854775807', '[-9221580097131776000]'],
  ['[9223372036854775807] + "a"', '[[9223372036854776000,"a"]]'],
  ['DATETIME("2026-10-14T01:02:03Z", "2006-01-02T15:04:05Z07:00") + 1', '[1791939723000001]'],
  ['DATETIME("2026-10-14T01:02:03Z", "2006-01-02T15:04:05Z07:00") * 1', '[1791939723000000]'],
  ['STRING(DATETIME("2026-10-14T01:02:03Z", "2006-01-02T15:04:05Z07:00") * 1000000)', '["-9223372036854775808"]'],
  ['9223372036854775807 % 1', '[0]'],
  ['-0', '[-0]'],
  ['7 % -3', '[1]'],
  ]);
  // STRING() of a number converts it to int64: the whole part in full, or the minimum int64.
  const v = run(`a = STRING(9223372036854775807)
b = STRING(3037000499 * 3037000499)
c = STRING(2147483647 * 2147483647)
d = STRING(9007199254740993 + 2)
e = STRING(-9223372036854775807 - 1)
f = STRING((1 / 2) * 9223372036854775807)`);
  assert.deepEqual(['a', 'b', 'c', 'd', 'e', 'f'].map((k) => v.get(k)), ['-9223372036854775808', '9223372030926248960', '4611686014132420608', '9007199254740994', '-9223372036854775808', '4611686018427387904']);
});

test('SPLIT() reads its text as CSV, with the first character of the separator', () => {
  engineTable([
  ['SPLIT("a::b::c", "::")', '[["a","","b","","c"]]'],
  ['SPLIT("a,b;c", ",;")', '[["a","b;c"]]'],
  ['SPLIT("abc", "")', null], // fails: invalid field or comment delimiter
  ['SPLIT("a,\\"b,c\\",d", ",")', '[["a","b,c","d"]]'],
  ['SPLIT("a b \\"c d\\" e", " ")', '[["a","b","c d","e"]]'],
  ['SPLIT("a,b\\nc,d", ",")', '[["a","b","c","d"]]'],
  ['SPLIT("aébéc", "é")', '[["a","b","c"]]'],
  ['SPLIT("a→b→c", "→x")', '[["a","b","c"]]'],
  ['SPLIT("a::b::c", "::", TRUE)', '[["a","b","c"]]'],
  ['SPLIT(" a , b ", ",")', '[[" a "," b "]]'],
  ['SPLIT("a\\"b,c", ",")', '[["a\\"b","c"]]'],
  ['SPLIT("", ",")', '[[]]'],
  ['SPLIT("a,b,", ",")', '[["a","b",""]]'],
  ['SPLIT("a|b", "|")', '[["a","b"]]'],
  ['SPLIT("a\\tb", "\\t")', '[["a","b"]]'],
  ['SPLIT("a\\nb", "\\n")', null], // fails: invalid field or comment delimiter
  ['SPLIT("a\\"b\\"c", "\\"")', null], // fails: invalid field or comment delimiter
  ['SPLIT(12345, "3")', '[["12","45"]]'],
  ['SPLIT("a,,b", ",", TRUE)', '[["a","b"]]'],
  ['SPLIT("\\"a,b\\"", ",")', '[["a,b"]]'],
  ['SPLIT("x;y", ";;")', '[["x","y"]]'],
  ['SPLIT("aXbxc", "x")', '[["aXb","c"]]'],
  ['SPLIT("a,b", NULL)', null], // fails: invalid field or comment delimiter
  ['SPLIT("a,b", ",", FALSE)', '[["a","b"]]'],
  ['SPLIT("a😀b😀c", "😀")', '[["a","b","c"]]'],
  ['SPLIT("ab", "")', null], // fails: invalid field or comment delimiter
  ['SPLIT("a", ",")', '[["a"]]'],
  ['SPLIT("a,b", 5)', '[["a,b"]]'],
  ['SPLIT("a5b", 5)', '[["a","b"]]'],
  ['SPLIT("a b  c", " ")', '[["a","b","","c"]]'],
  ['SPLIT("a b  c", " ", TRUE)', '[["a","b","c"]]'],
  ['SPLIT("a::b", ":::")', '[["a","","b"]]'],
  ['SPLIT("é", "")', null], // fails: invalid field or comment delimiter
  ['SPLIT("a😀b", "😀x")', '[["a","b"]]'],
  ['SPLIT("a\\\\b", "\\\\")', '[["a","b"]]'],
  ['SPLIT("a,b\\nc", ",")', null], // fails: wrong number of fields
  ['SPLIT("a\\n\\nb", ",")', '[["a","b"]]'],
  ['SPLIT("\\"a\\"\\"b\\",c", ",")', '[["a\\"b","c"]]'],
  ['SPLIT("\\"a\\"b,c", ",")', '[["a\\"b,c"]]'],
  ['SPLIT("\\"a,b", ",")', '[["a,b"]]'],
  ['SPLIT("x\\"a\\"", ",")', '[["x\\"a\\""]]'],
  ['SPLIT("\\"a\\nb\\",c", ",")', '[["a\\nb","c"]]'],
  ['SPLIT(" \\"a,b\\"", ",")', '[[" \\"a","b\\""]]'],
  ['SPLIT("\\"\\"", ",")', '[[""]]'],
  ['SPLIT(",", ",")', '[["",""]]'],
  ['SPLIT("\\n", ",")', '[[]]'],
  ['SPLIT("a\\n", ",")', '[["a"]]'],
  ['SPLIT("a,b\\nc,d,e", ",")', null], // fails: wrong number of fields
  ['SPLIT("\\"a\\" ,b", ",")', '[["a\\" ,b"]]'],
  ['SPLIT("\\"a\\"x\\"y\\",b", ",")', '[["a\\"x\\"y","b"]]'],
  ['SPLIT("a b", " ", "yes")', '[["a","b"]]'],
  ['SPLIT(" ", ",")', '[[" "]]'],
  ['SPLIT("a,b", ",", 1)', '[["a","b"]]'],
  ['SPLIT("a;b", ";")', '[["a","b"]]'],
  ['SPLIT("a,\\"\\",b", ",")', '[["a","","b"]]'],
  ['SPLIT("\\"a\\"", ",", TRUE)', '[["a"]]'],
  ['SPLIT("a\\n\\"b\\nc\\"", ",")', '[["a","b\\nc"]]'],
  ['SPLIT("\\"a\\"\\"", ",")', '[["a\\""]]'],
  ['SPLIT("a\\nb,c", ",")', null], // fails: wrong number of fields
  ]);
});

test('STRING() writes the value JSON() returned as JSON whatever it holds', () => {
  engineTable([
  ['JSON("\\"s<\\"")', '"s\\u003c"'],
  ['JSON("5")', '5'],
  ['JSON("1.5")', '1.5'],
  ['JSON("true")', 'true'],
  ['JSON("null")', 'null'],
  ['JSON("\\"a\\\\u00e9\\\\n\\"")', '"aé\\n"'],
  ['JSON("1e21")', '1e+21'],
  ['JSON("-0")', '-0'],
  ['JSON("{\\"a\\":\\"s<\\"}")["$.a"]', 's<'],
  ['JSON("[\\"s<\\"]")["$[0]"]', 's<'],
  ['JSON("\\"\\"")', '""'],
  ['JSON(" \\"x\\" ")', '"x"'],
  ['JSON("12345678901234567890")', '12345678901234567000'],
  ['JSON("\\"a&b\\"")', '"a\\u0026b"'],
  ['JSON("false")', 'false'],
  ['JSON("\\"a\\\\\\"b\\"")', '"a\\"b"'],
  ['JSON("\\"s<\\"")["$"]', 's<'],
  ['JSON("1e-7")', '1e-7'],
  ['JSON("{\\"a\\":\\"s<\\"}")["a"]', 's<'],
  ['JSON("\\"\\\\u2028\\"")', '"\\u2028"'],
  ['LENGTH(STRING(JSON("\\"abc\\"")))', '5'],
  ], { wrap: (expr) => `STRING(${expr})` });
});

test('URL_PARSE() has raw, password only when the URL has one, and "" for a missing part', () => {
  engineTable([
  ['URL_PARSE("https://user:pass@example.com:8443/a/b?x=1&y=2#frag")', '[{"fragment":"frag","host":"example.com","host_raw":"example.com:8443","password":"pass","path":"/a/b","path_raw":"/a/b","port":"8443","query":"x=1\\u0026y=2","query_raw":"x=1\\u0026y=2","raw":"https://user:pass@example.com:8443/a/b?x=1\\u0026y=2#frag","scheme":"https","user":"user"}]'],
  ['URL_PARSE("https://user@example.com/")', '[{"fragment":"","host":"example.com","host_raw":"example.com","path":"/","path_raw":"/","port":"","query":"","query_raw":"","raw":"https://user@example.com/","scheme":"https","user":"user"}]'],
  ['URL_PARSE("http://example.com")', '[{"fragment":"","host":"example.com","host_raw":"example.com","path":"","path_raw":"","port":"","query":"","query_raw":"","raw":"http://example.com","scheme":"http","user":""}]'],
  ['URL_PARSE("example.com/p")', '[{"fragment":"","host":"example.com","host_raw":"example.com","path":"/p","path_raw":"/p","port":"","query":"","query_raw":"","raw":"example.com/p","scheme":"http","user":""}]'],
  ['URL_PARSE("https://example.com/p?q=1#")', '[{"fragment":"","host":"example.com","host_raw":"example.com","path":"/p","path_raw":"/p","port":"","query":"q=1","query_raw":"q=1","raw":"https://example.com/p?q=1#","scheme":"https","user":""}]'],
  ['URL_PARSE("https://example.com:443")', '[{"fragment":"","host":"example.com","host_raw":"example.com:443","path":"","path_raw":"","port":"443","query":"","query_raw":"","raw":"https://example.com:443","scheme":"https","user":""}]'],
  ['URL_PARSE("https://[2001:db8::1]:8080/x")', '[{"fragment":"","host":"2001:db8::1","host_raw":"[2001:db8::1]:8080","path":"/x","path_raw":"/x","port":"8080","query":"","query_raw":"","raw":"https://[2001:db8::1]:8080/x","scheme":"https","user":""}]'],
  ['URL_PARSE("", TRUE)', '[{"fragment":"","host":"","host_raw":"","path":"","path_raw":"","port":"","query":"","query_raw":"","raw":"","scheme":"http","user":""}]'],
  ['URL_PARSE("https://user:@example.com/")', '[{"fragment":"","host":"example.com","host_raw":"example.com","password":"","path":"/","path_raw":"/","port":"","query":"","query_raw":"","raw":"https://user:@example.com/","scheme":"https","user":"user"}]'],
  ['URL_PARSE("https://:pass@example.com/")', '[{"fragment":"","host":"example.com","host_raw":"example.com","password":"pass","path":"/","path_raw":"/","port":"","query":"","query_raw":"","raw":"https://:pass@example.com/","scheme":"https","user":""}]'],
  ['URL_PARSE(NULL, TRUE)', '[{"fragment":"","host":"","host_raw":"","path":"","path_raw":"","port":"","query":"","query_raw":"","raw":"","scheme":"http","user":""}]'],
  ['URL_PARSE(NULL)', '[{"fragment":"","host":"","host_raw":"","path":"","path_raw":"","port":"","query":"","query_raw":"","raw":"","scheme":"http","user":""}]'],
  ['URL_PARSE("HTTPS://EXAMPLE.COM/A?B=C")', '[{"fragment":"","host":"example.com","host_raw":"EXAMPLE.COM","path":"/A","path_raw":"/A","port":"","query":"B=C","query_raw":"B=C","raw":"HTTPS://EXAMPLE.COM/A?B=C","scheme":"https","user":""}]'],
  ['URL_PARSE("https://user:pass@example.com:8443/a/b?x=1&y=2#frag")["user"]', '["user"]'],
  ['URL_PARSE("https://user:pass@example.com:8443/a/b?x=1&y=2#frag")["password"]', '["pass"]'],
  ['URL_PARSE("https://user:pass@example.com:8443/a/b?x=1&y=2#frag")["raw_query"]', '[0]'],
  ['URL_PARSE("https://user:pass@example.com:8443/a/b?x=1&y=2#frag")["raw"]', '["https://user:pass@example.com:8443/a/b?x=1\\u0026y=2#frag"]'],
  ['URL_PARSE("http://example.com")["port"]', '[""]'],
  ['URL_PARSE("http://example.com")["user"]', '[""]'],
  ['URL_PARSE("http://example.com")["fragment"]', '[""]'],
  ['URL_PARSE("http://example.com")["query"]', '[""]'],
  ['URL_PARSE("http://example.com")["path"]', '[""]'],
  ['LENGTH(URL_PARSE("https://user:pass@example.com:8443/a/b?x=1&y=2#frag"))', '[12]'],
  ['OBJKEYS(URL_PARSE("https://user:pass@example.com:8443/a/b?x=1&y=2#frag"))', '[["fragment","host","host_raw","password","path","path_raw","port","query","query_raw","raw","scheme","user"]]'],
  ['IF URL_PARSE("http://example.com")["port"] == NULL THEN "eqnull" ELSE "ne"', '["eqnull"]'],
  ['URL_PARSE("http://example.com")["raw_query"] == NULL', '[true]'],
  ['OBJVALUES(URL_PARSE("http://example.com"))', '[["","example.com","example.com","","","","","","http://example.com","http",""]]'],
  ['URL_PARSE("http://example.com")["path_raw"]', '[""]'],
  ['LENGTH(URL_PARSE("http://example.com")["port"])', '[0]'],
  ['OBJVALUES(URL_PARSE("https://user:pass@example.com:8443/a/b?x=1&y=2#frag"))', '[["frag","example.com","example.com:8443","pass","/a/b","/a/b","8443","x=1\\u0026y=2","x=1\\u0026y=2","https://user:pass@example.com:8443/a/b?x=1\\u0026y=2#frag","https","user"]]'],
  ]);
});

test('CEF() and LEEF() hold their header fields under the keys "0" and on', () => {
  engineTable([
  ['CEF("CEF:0|Vend|Prod|1.0|100|Name<x>|5|src=10.0.0.1 act=b<x> dst=10.0.0.2")', '[{"0":"CEF:0","1":"Vend","2":"Prod","3":"1.0","4":"100","5":"Name\\u003cx\\u003e","6":"5","act":"b\\u003cx\\u003e","dst":"10.0.0.2","src":"10.0.0.1"}]'],
  ['CEF("Nov 6 07:49:03 192.0.2.1 %hello: CEF:0|Check Point|VPN \\\\| x|R81|Log|Spoof|Unknown|act=Drop cs3Label=Protection Type cs3=IPS")', '[{"0":"CEF:0","1":"Check Point","2":"VPN \\\\| x","3":"R81","4":"Log","5":"Spoof","6":"Unknown","Protection Type":"IPS","act":"Drop","cs3":"IPS","cs3Label":"Protection Type"}]'],
  ['CEF("CEF:0|Vend|Prod|1.0|100|Name<x>|5|src=10.0.0.1 act=b<x> dst=10.0.0.2")[0]', '["CEF:0"]'],
  ['CEF("CEF:0|Vend|Prod|1.0|100|Name<x>|5|src=10.0.0.1 act=b<x> dst=10.0.0.2")["0"]', '["CEF:0"]'],
  ['CEF("CEF:0|Vend|Prod|1.0|100|Name<x>|5|src=10.0.0.1 act=b<x> dst=10.0.0.2")[6]', '["5"]'],
  ['CEF("CEF:0|Vend|Prod|1.0|100|Name<x>|5|src=10.0.0.1 act=b<x> dst=10.0.0.2")["6"]', '["5"]'],
  ['CEF("CEF:0|Vend|Prod|1.0|100|Name<x>|5|src=10.0.0.1 act=b<x> dst=10.0.0.2")["7"]', '[0]'],
  ['CEF("CEF:0|Vend|Prod|1.0|100|Name<x>|5|src=10.0.0.1 act=b<x> dst=10.0.0.2")[7]', '[0]'],
  ['LENGTH(CEF("CEF:0|Vend|Prod|1.0|100|Name<x>|5|src=10.0.0.1 act=b<x> dst=10.0.0.2"))', '[10]'],
  ['OBJKEYS(CEF("CEF:0|Vend|Prod|1.0|100|Name<x>|5|src=10.0.0.1 act=b<x> dst=10.0.0.2"))', '[["0","1","2","3","4","5","6","act","dst","src"]]'],
  ['OBJVALUES(CEF("CEF:0|Vend|Prod|1.0|100|Name<x>|5|src=10.0.0.1 act=b<x> dst=10.0.0.2"))', '[["CEF:0","Vend","Prod","1.0","100","Name\\u003cx\\u003e","5","b\\u003cx\\u003e","10.0.0.2","10.0.0.1"]]'],
  ['CEF("Nov 6 07:49:03 192.0.2.1 %hello: CEF:0|Check Point|VPN \\\\| x|R81|Log|Spoof|Unknown|act=Drop cs3Label=Protection Type cs3=IPS")["Protection Type"]', '["IPS"]'],
  ['CEF("Nov 6 07:49:03 192.0.2.1 %hello: CEF:0|Check Point|VPN \\\\| x|R81|Log|Spoof|Unknown|act=Drop cs3Label=Protection Type cs3=IPS")["2"]', '["VPN \\\\| x"]'],
  ['CEF("CEF:0|V|P|1|100|N|5|0=x 1=y")', '[{"0":"x","1":"y","2":"P","3":"1","4":"100","5":"N","6":"5"}]'],
  ['CEF("CEF:0|V|P|1|100|N|5|0=x 1=y")[0]', '["x"]'],
  ['CEF("CEF:0|V|P|1|100|N|5|")', '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"100","5":"N","6":"5"}]'],
  ['LENGTH(CEF("CEF:0|Vend|Prod|1.0|100|Name<x>|5|src=10.0.0.1 act=b<x> dst=10.0.0.2"), "keys")', '[10]'],
  ['CEF("CEF:0|Vend|Prod|1.0|100|Name<x>|5|src=10.0.0.1 act=b<x> dst=10.0.0.2")["-1"]', '[0]'],
  ['CEF("CEF:0|Vend|Prod|1.0|100|Name<x>|5|src=10.0.0.1 act=b<x> dst=10.0.0.2")[-1]', '[0]'],
  ['CEF("CEF:0|V|P|1|100|N|5|0=x 1=y")["0"]', '["x"]'],
  ['LEEF("LEEF:1.0|Vend|Prod|1.0|Evt1|src=1.2.3.4\\tdst=5.6.7.8")', '[{"0":"LEEF:1.0","1":"Vend","2":"Prod","3":"1.0","4":"Evt1","dst":"5.6.7.8","src":"1.2.3.4"}]'],
  ['LEEF("LEEF:2.0|Vend|Prod|1.0|Evt2|^|src=1.2.3.4^dst=5.6.7.8")', '[{"0":"LEEF:2.0","1":"Vend","2":"Prod","3":"1.0","4":"Evt2","5":"^","dst":"5.6.7.8","src":"1.2.3.4"}]'],
  ['LEEF("LEEF:1.0|Vend|Prod|1.0|Evt1|src=1.2.3.4\\tdst=5.6.7.8")["0"]', '["LEEF:1.0"]'],
  ['LEEF("LEEF:1.0|Vend|Prod|1.0|Evt1|src=1.2.3.4\\tdst=5.6.7.8")[0]', '["LEEF:1.0"]'],
  ['LENGTH(LEEF("LEEF:1.0|Vend|Prod|1.0|Evt1|src=1.2.3.4\\tdst=5.6.7.8"))', '[7]'],
  ['OBJKEYS(LEEF("LEEF:2.0|Vend|Prod|1.0|Evt2|^|src=1.2.3.4^dst=5.6.7.8"))', '[["0","1","2","3","4","5","dst","src"]]'],
  ]);
});

test('NOT binds looser than + and tighter than comparisons, and follows the engine\'s truth rules', () => {
  engineTable([
  ['NOT TRUE', '[false]'],
  ['NOT FALSE', '[true]'],
  ['NOT ""', '[true]'],
  ['NOT "false"', '[true]'],
  ['NOT "abc"', '[false]'],
  ['NOT 0', '[true]'],
  ['NOT 1', '[false]'],
  ['NOT NULL', '[true]'],
  ['NOT []', '[true]'],
  ['NOT [1]', '[false]'],
  ['NOT [1, 2]', null], // fails: cannot convert list to bool
  ['NOT 1 == 2', '[false]'],
  ['NOT TRUE AND FALSE', '[false]'],
  ['NOT FALSE AND FALSE', '[false]'],
  ['NOT TRUE OR TRUE', '[true]'],
  ['NOT 0 > 1', '[false]'],
  ['NOT "a" + "b"', '[false]'],
  ['NOT NOT TRUE', '[true]'],
  ['NOT(FALSE)', '[true]'],
  ['IF NOT FALSE THEN "y" ELSE "n"', '["y"]'],
  ['TRUE AND NOT FALSE', '[true]'],
  ['NOT (1 / 2)', '[false]'],
  ['NOT " "', '[false]'],
  ['NOT "0"', '[false]'],
  ['NOT "FALSE"', '[true]'],
  ['NOT JSON("[]")', null], // fails: cannot convert json to bool
  ['NOT SPLIT("a", ",")', '[false]'],
  ['NOT 1 + 1', '[false]'],
  ['NOT "False"', '[true]'],
  ['NOT [0]', '[true]'],
  ['NOT JSON("{}")', null], // fails: cannot convert json to bool
  ['NOT [""]', '[true]'],
  ['NOT "true"', '[false]'],
  ['NOT -1', '[false]'],
  ['NOT FALSE == FALSE', '[false]'],
  ['FALSE OR NOT FALSE AND FALSE', '[false]'],
  ['NOT JSON("{\\"a\\":0}")["$.a"]', '[true]'],
  ['NOT JSON("null")', null], // fails: cannot convert json to bool
  ['NOT DATETIME("2026-10-14T01:02:03Z", "2006-01-02T15:04:05Z07:00")', '[false]'],
  ['NOT JSON("[1,2]")', null], // fails: cannot convert json to bool
  ['NOT [NULL]', '[true]'],
  ['NOT URL_PARSE("http://a.com")', '[false]'],
  ['IF " " THEN "y" ELSE "n"', '["y"]'],
  ['IF JSON("[]") THEN "y" ELSE "n"', null], // fails: cannot convert json to bool
  ['IF JSON("{}") THEN "y" ELSE "n"', null], // fails: cannot convert json to bool
  ['IF j["$.o"] THEN "y" ELSE "n"', '["y"]'],
  ['IF j["$.e"] THEN "y" ELSE "n"', '["n"]'],
  ['IF j["$.a0"] THEN "y" ELSE "n"', '["n"]'],
  ['IF j["$.a1"] THEN "y" ELSE "n"', '["n"]'],
  ['IF j["$.s"] THEN "y" ELSE "n"', '["y"]'],
  ['IF " false " THEN "y" ELSE "n"', '["y"]'],
  ['IF JSON("null") THEN "y" ELSE "n"', null], // fails: cannot convert json to bool
  ['IF JSON("0") THEN "y" ELSE "n"', null], // fails: cannot convert json to bool
  ['NOT j["$.o"]', '[false]'],
  ['NOT j["$.e"]', '[true]'],
  ['NOT j["$.a2"]', null], // fails: cannot convert list to bool
  ['NOT j["$.a0"]', '[true]'],
  ['NOT j["$.a1"]', '[true]'],
  ['NOT j["$.s"]', '[false]'],
  ['NOT " false "', '[false]'],
  ['NOT JSON("0")', null], // fails: cannot convert json to bool
  ['NOT "\\tx"', '[false]'],
  ['NOT j', null], // fails: cannot convert json to bool
  ['TRUE AND " "', '[true]'],
  ['" " OR FALSE', '[true]'],
  ['NOT 5 * 0', '[true]'],
  ['NOT 1 - 1', '[true]'],
  ['5 + NOT TRUE', '[5]'],
  ['5 + NOT TRUE + 1', '[5]'],
  ['NOT TRUE + 1', '[false]'],
  ['[NOT FALSE, NOT TRUE]', '[[true,false]]'],
  ['STRING(NOT FALSE)', '["true"]'],
  ['NOT IF TRUE THEN FALSE ELSE TRUE', '[true]'],
  ['NOT 1 != 2', '[true]'],
  ['NOT CEF("CEF:0|V|P|1|100|N|5|a=b")', '[false]'],
  ['NOT SPLIT_NAME_VALUES("a=1", " ", "=", "\\"")', '[false]'],
  ['NOT r', '[false]'],
  ['NOT "\\n"', '[false]'],
  ['NOT [" "]', '[false]'],
  ['IF [" "] THEN "y" ELSE "n"', '["y"]'],
  ['NOT "fAlSe"', '[false]'],
  ['NOT [JSON("{}")]', null], // fails: cannot convert json to bool
  ['IF [""] THEN "y" ELSE "n"', '["n"]'],
  ['NOT ["false"]', '[true]'],
  ['NOT [" false "]', '[false]'],
  ['NOT [TRUE]', '[false]'],
  ['NOT "f"', '[false]'],
  ['NOT "F"', '[false]'],
  ['NOT "fALSE"', '[false]'],
  ['NOT "falsE"', '[false]'],
  ['NOT "False "', '[false]'],
  ['NOT "no"', '[false]'],
  ['NOT "off"', '[false]'],
  ['NOT "nil"', '[false]'],
  ['NOT "null"', '[false]'],
  ['NOT "FaLsE"', '[false]'],
  ['NOT "0.0"', '[false]'],
  ['NOT "false\\n"', '[false]'],
  ['IF "fAlSe" THEN "y" ELSE "n"', '["y"]'],
  ['NOT [[1, 2]]', null], // fails: cannot convert list to bool
  ['NOT [[]]', '[true]'],
  ['NOT [[0]]', '[true]'],
  ], { prelude: 'j = JSON("{\\"o\\":{\\"k\\":1},\\"e\\":{},\\"a2\\":[1,2],\\"a0\\":[],\\"a1\\":[0],\\"z\\":0,\\"s\\":\\" \\"}")' + '\nr.k$ = 1' });
});

test('a path that can select several nodes but selects one gives that node', () => {
  const d = JSON.stringify({ arr: ['x'], arr2: ['x', 'y'], items: [{ k: 'a', v: 'va' }, { k: 'b', v: 'vb' }], o: { deep: 'd1' }, tags: [{ tag: 'a' }] });
  const v = run('json = JSON(d)\none = json["$.arr[*]"]\ns1 = STRING(one)\ns2 = STRING(json["$.items[?(@.k==\'a\')].v"])\ns3 = STRING(json["$..deep"])\ntwo = json["$.arr2[*]"]\nhit = IF one == "x" THEN "eq" ELSE "ne"', { d });
  assert.equal(v.get('one'), 'x');
  assert.deepEqual(['s1', 's2', 's3', 'hit'].map((k) => v.get(k)), ['x', 'va', 'd1', 'eq']);
  assert.deepEqual(v.get('two'), ['x', 'y']);
});

test('CEF resolves cs, cn, flexString and flexNumber labels and keeps \\n as two characters', () => {
  const line = 'CEF:0|Acme|Probe|1.0|100|probe|5|cs1=abc cs1Label=Name cn1=42 cn1Label=Count flexString1=fs flexString1Label=Flex flexNumber1=7 flexNumber1Label=FlexN cfp1=1.5 cfp1Label=Score c6a1=2001:db8::1 c6a1Label=V6 deviceCustomDate1=Oct 13 2026 10:00:00 deviceCustomDate1Label=When flexDate1=Oct 13 2026 10:00:00 flexDate1Label=FDate deviceCustomString2=dcs deviceCustomString2Label=LongS msg=line1\\nline2 back\\\\slash eq\\=sign cr\\rx pipe\\|here';
  const names = ['Name', 'Count', 'Flex', 'FlexN', 'Score', 'V6', 'When', 'FDate', 'LongS', 'cfp1', 'msg'];
  const v = run(`v = CEF(l)\n${names.map((n, i) => `o${i} = v["${n}"]`).join('\n')}`, { l: line });
  assert.deepEqual(names.map((n, i) => v.get(`o${i}`)), ['abc', '42', 'fs', '7', null, null, null, null, null, '1.5', 'line1\\nline2 back\\slash eq=sign cr\\rx pipe\\|here']);
});

test('SPLIT_NAME_VALUES keeps the spaces around a value, and only a value that starts and ends with a quote loses it', () => {
  // What the engine gave in a lab tenant (round 11 probes N1 and N2).
  const vals = (s, d, sep, q) => Object.fromEntries([...run(`o = SPLIT_NAME_VALUES(s, d, sep, q)`, { s, d, sep, q }).get('o').map]);
  assert.deepEqual(vals('a: 1;b: 2; c: 3', ';', ':', '\\'), { a: ' 1', b: ' 2', c: ' 3' });
  assert.deepEqual(vals('a: 1 ;b:2 ; c:   3', ';', ':', '\\'), { a: ' 1 ', b: '2 ', c: '   3' });
  assert.deepEqual(vals('a:\t1;b: \t2', ';', ':', '\\'), { a: '\t1', b: ' \t2' });
  assert.deepEqual(vals('a= 1, b= 2', ',', '=', '"'), { a: ' 1', b: ' 2' });
  assert.deepEqual(vals('a: "x;y";b: 2;c:"p;q"', ';', ':', '"'), { a: ' "x y"', b: ' 2', c: 'p q' });
  assert.deepEqual(vals('a=x"y;z"w;b=2', ';', '=', '"'), { a: 'x"y z"w', b: '2' });
  assert.deepEqual(vals('a="x;y"z;b=2', ';', '=', '"'), { a: '"x y"z', b: '2' });
  assert.deepEqual(vals('a= "x;y" ;b=2', ';', '=', '"'), { a: ' "x y" ', b: '2' });
  assert.deepEqual(vals('a="x;y" ;b=2', ';', '=', '"'), { a: '"x y" ', b: '2' });
  assert.deepEqual(vals('a= 1;b= "2"', ';', '=', '"'), { a: ' 1', b: ' "2"' });
});

test('SPLIT_NAME_VALUES gives a delimiter inside quotes back as a space', () => {
  const v = run('d = SPLIT_NAME_VALUES(s, ",", "=", "\\"")\nmsg = d["msg"]\nc = d["c"]\nf = d["f"]', { s: 'a=1,msg="x, y",b=2,c="p,q,r",f=" lead"' });
  assert.deepEqual([v.get('msg'), v.get('c'), v.get('f')], ['x  y', 'p q r', ' lead']);
  // With a space delimiter the value comes back as it was.
  assert.equal(get('d = SPLIT_NAME_VALUES(s, " ", "=", "\\"")\nc = d["c"]', 'c', { s: 'a=1 c="x,y  z"' }), 'x,y  z');
});

test('INT needs its base', () => {
  assert.throws(() => run('n = INT("42")'), /INT\(\) takes 2 arguments, got 1/);
});

test('a capture source can be an expression, but not a function call', () => {
  const v = run('m = a + b|^(\\w+)-\nfirst = m[1]\nj = JSON(d)\nn = j["$.mail"] |@(\\S+)$\ndomain = n[1]', { a: 'left', b: '-right', d: '{"mail":"jdoe@example.com"}' });
  assert.deepEqual([v.get('first'), v.get('domain')], ['left', 'example.com']);
  assert.throws(() => run('m = STRING(v)|(\\w+)', { v: 'x' }), /can't read/);
  // A string with a | as the first thing on the right is read as a capture source, which fails.
  assert.throws(() => run('x = "a|b"'), /read as a capture source/);
  assert.throws(() => run("r.value$ = 'a|b'"), /read as a capture source/);
  // After another string, after "(", or inside [...], a | stays part of the assignment.
  const w = run('a = "x" + "|"\nb = REPLACE(p, "|", "/")\nj = JSON(d)\nc = j["$[\'p|q\']"]', { p: 'a|b', d: '{"p|q":"pq"}' });
  assert.deepEqual([w.get('a'), w.get('b'), w.get('c')], ['x|', 'a/b', 'pq']);
});

test('NULL reads as "" in <, >, <= and >=', () => {
  engineTable([
  ['NULL < 1', '[true]'],
  ['NULL > 1', '[false]'],
  ['NULL < "a"', '[true]'],
  ['NULL <= NULL', '[true]'],
  ['NULL < NULL', '[false]'],
  ['0 > NULL', '[true]'],
  ['NULL >= 0', '[false]'],
  ['NULL > -1', '[false]'],
  ['"" < 1', '[true]'],
  ['NULL < " "', '[true]'],
  ['NULL >= ""', '[true]'],
  ['1 > NULL', '[true]'],
  ['NULL <= -1', '[true]'],
  ]);
});

test('URL_PARSE() puts http:// in front, turns spaces into +, and decodes the user, path_raw and query', () => {
  engineTable([
  ['URL_PARSE("mailto:a@b.com")', '[{"fragment":"","host":"b.com","host_raw":"b.com","password":"a","path":"","path_raw":"","port":"","query":"","query_raw":"","raw":"mailto:a@b.com","scheme":"http","user":"mailto"}]'],
  ['URL_PARSE("//host/x")', '[{"fragment":"","host":"","host_raw":"","path":"/host/x","path_raw":"//host/x","port":"","query":"","query_raw":"","raw":"//host/x","scheme":"http","user":""}]'],
  ['URL_PARSE("")', '[{"fragment":"","host":"","host_raw":"","path":"","path_raw":"","port":"","query":"","query_raw":"","raw":"","scheme":"http","user":""}]'],
  ['URL_PARSE("http://exa mple.com/x y?q=c d#e f")', '[{"fragment":"e+f","host":"exa+mple.com","host_raw":"exa+mple.com","path":"/x+y","path_raw":"/x+y","port":"","query":"q=c d","query_raw":"q=c+d","raw":"http://exa mple.com/x y?q=c d#e f","scheme":"http","user":""}]'],
  ['URL_PARSE("http://example.com/a+b?x=1+2")', '[{"fragment":"","host":"example.com","host_raw":"example.com","path":"/a+b","path_raw":"/a+b","port":"","query":"x=1 2","query_raw":"x=1+2","raw":"http://example.com/a+b?x=1+2","scheme":"http","user":""}]'],
  ['URL_PARSE("http://a b@example.com/")', '[{"fragment":"","host":"example.com","host_raw":"example.com","path":"/","path_raw":"/","port":"","query":"","query_raw":"","raw":"http://a b@example.com/","scheme":"http","user":"a+b"}]'],
  ['URL_PARSE("http://example.com/a%2Fb")', '[{"fragment":"","host":"example.com","host_raw":"example.com","path":"/a/b","path_raw":"/a%2Fb","port":"","query":"","query_raw":"","raw":"http://example.com/a%2Fb","scheme":"http","user":""}]'],
  ['URL_PARSE("http://Ex ample.COM:80/")', '[{"fragment":"","host":"ex+ample.com","host_raw":"Ex+ample.COM:80","path":"/","path_raw":"/","port":"80","query":"","query_raw":"","raw":"http://Ex ample.COM:80/","scheme":"http","user":""}]'],
  ['URL_PARSE("http://example.com?q=%zz")', '[{"fragment":"","host":"example.com","host_raw":"example.com","path":"","path_raw":"","port":"","query":"q=%zz","query_raw":"q=%zz","raw":"http://example.com?q=%zz","scheme":"http","user":""}]'],
  ['URL_PARSE("///x")', '[{"fragment":"","host":"","host_raw":"","path":"/x","path_raw":"///x","port":"","query":"","query_raw":"","raw":"///x","scheme":"http","user":""}]'],
  ['URL_PARSE("/path/only?q=1")', '[{"fragment":"","host":"","host_raw":"","path":"/path/only","path_raw":"/path/only","port":"","query":"q=1","query_raw":"q=1","raw":"/path/only?q=1","scheme":"http","user":""}]'],
  ['URL_PARSE("http:/x")', '[{"fragment":"","host":"http","host_raw":"http:","path":"/x","path_raw":"/x","port":"","query":"","query_raw":"","raw":"http:/x","scheme":"http","user":""}]'],
  ['URL_PARSE("http://example.com/a%20b")', '[{"fragment":"","host":"example.com","host_raw":"example.com","path":"/a b","path_raw":"/a b","port":"","query":"","query_raw":"","raw":"http://example.com/a%20b","scheme":"http","user":""}]'],
  ['URL_PARSE("http://example.com/%7Euser")', '[{"fragment":"","host":"example.com","host_raw":"example.com","path":"/~user","path_raw":"/%7Euser","port":"","query":"","query_raw":"","raw":"http://example.com/%7Euser","scheme":"http","user":""}]'],
  ['URL_PARSE("example.com/a%20b/c")', '[{"fragment":"","host":"example.com","host_raw":"example.com","path":"/a b/c","path_raw":"/a b/c","port":"","query":"","query_raw":"","raw":"example.com/a%20b/c","scheme":"http","user":""}]'],
  ['URL_PARSE("http://us%2Ber+x@example.com/")', '[{"fragment":"","host":"example.com","host_raw":"example.com","path":"/","path_raw":"/","port":"","query":"","query_raw":"","raw":"http://us%2Ber+x@example.com/","scheme":"http","user":"us+er+x"}]'],
  ['URL_PARSE("http://example.com/a%28b%29")', '[{"fragment":"","host":"example.com","host_raw":"example.com","path":"/a(b)","path_raw":"/a(b)","port":"","query":"","query_raw":"","raw":"http://example.com/a%28b%29","scheme":"http","user":""}]'],
  ['URL_PARSE("foo/bar?x=http://y")', '[{"fragment":"","host":"foo","host_raw":"foo","path":"/bar","path_raw":"/bar","port":"","query":"x=http://y","query_raw":"x=http://y","raw":"foo/bar?x=http://y","scheme":"http","user":""}]'],
  ['URL_PARSE("http://example.com/a/?q=x%2By+z&w=%E2%82%AC")', '[{"fragment":"","host":"example.com","host_raw":"example.com","path":"/a/","path_raw":"/a/","port":"","query":"q=x+y z\\u0026w=€","query_raw":"q=x%2By+z\\u0026w=%E2%82%AC","raw":"http://example.com/a/?q=x%2By+z\\u0026w=%E2%82%AC","scheme":"http","user":""}]'],
  ]);
  const u = 'URL_PARSE("http://us%20er:p%41ss@example.com/a%20b/c%2Fd/../e?q=a+b%20c&r=%26#top")';
  engineTable([
  [`${u}["user"]`, '["us er"]'],
  [`${u}["password"]`, '["pAss"]'],
  [`${u}["path_raw"]`, '["/a%20b/c%2Fd/../e"]'],
  [`${u}["path"]`, '["/a b/c/e"]'],
  [`${u}["query"]`, '["q=a b c\\u0026r=\\u0026"]'],
  ]);
});

test('\\r in a string stays a backslash and an r, and \\n and \\t are a newline and a tab', () => {
  engineTable([
  ['LENGTH("a\\rb")', '[4]'],
  ['LENGTH("a\\nb")', '[3]'],
  ['LENGTH("a\\tb")', '[3]'],
  ['LENGTH("a\\\\b")', '[3]'],
  ['LENGTH("a\\"b")', '[3]'],
  ['SPLIT("x\\ry", "\\r")', '[["x","ry"]]'],
  ['SPLIT("x\\\\y", "\\r")', '[["x","y"]]'],
  ]);
  assert.equal(get('e = "a\\rb"', 'e'), 'a\\rb');
});

test('IDX_OF_TLD reads in-addr.arpa and ip6.arpa as suffixes', () => {
  engineTable([
  ['IDX_OF_TLD("80.113.0.203.in-addr.arpa")', '[9]'],
  ['IDX_OF_TLD("1.0.0.0.ip6.arpa")', '[6]'],
  ['IDX_OF_TLD("www.example.co.uk")', '[4]'],
  ['IDX_OF_TLD("ec2.ap-southeast-2.amazonaws.com")', '[19]'],
  ['IDX_OF_TLD("a.b.example.com.au")', '[4]'],
  ['IDX_OF_TLD("x.y.github.io")', '[4]'],
  ]);
});

test('CEF() reads the last field of a 6 or 7 field header as the extension', () => {
  engineTable([
  ['CEF("CEF:0|V|P|1|100|N")', '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"100"}]'],
  ['CEF("CEF:0|V|P|1|100|N|5")', '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"100","5":"N"}]'],
  ['CEF("CEF:0|V|P|1|100|N|a=b c=d")', '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"100","5":"N","a":"b","c":"d"}]'],
  ['CEF("CEF:0|V|P|1|100|a=b")', '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"100","a":"b"}]'],
  ['CEF("CEF:0|V|P|1|100|")', '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"100"}]'],
  ['CEF("CEF:0|V|P|1|100|N|5|")', '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"100","5":"N","6":"5"}]'],
  ['LENGTH(CEF("CEF:0|V|P|1|100|N"))', '[5]'],
  ]);
});

test('CEF() drops the quotes around a quoted value, which can hold spaces and keys', () => {
  const cef = (ext) => `CEF("CEF:0|V|P|1|x|y|1|${ext.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}")`;
  engineTable([
  [cef('cs1="quoted value" cs2="a b" c "d e" cs3="a" b cs4=a "b"'), '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"x","5":"y","6":"1","cs1":"quoted value","cs2":"a b\\" c \\"d e","cs3":"\\"a\\" b","cs4":"a \\"b\\""}]'],
  [cef('cs1=""a"" cs2="a cs3=a" cs4="" cs5=" x " cs6=x'), '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"x","5":"y","6":"1","cs1":"\\"a\\"","cs2":"a cs3=a","cs4":"","cs5":" x ","cs6":"x"}]'],
  [cef('cs1="C:\\\\a.exe" cs2="a\\"b" cs3="a\\=b" cs4=\'single\' cs5="a b"c'), '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"x","5":"y","6":"1","cs1":"C:\\\\a.exe","cs2":"a\\"b","cs3":"a=b","cs4":"\'single\'","cs5":"\\"a b\\"c"}]'],
  [cef('cs2="a b" cs2Label="My Label" act="x"'), '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"x","5":"y","6":"1","My Label":"a b","act":"x","cs2":"a b","cs2Label":"My Label"}]'],
  [cef('msg="unterminated value'), '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"x","5":"y","6":"1","msg":"\\"unterminated value"}]'],
  [cef('cs1=" cs2="'), '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"x","5":"y","6":"1","cs1":" cs2="}]'],
  [cef('cs1=a"b cs2=x'), '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"x","5":"y","6":"1","cs1":"a\\"b","cs2":"x"}]'],
  [cef('cs1=a\\"b cs2=x'), '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"x","5":"y","6":"1","cs1":"a\\"b","cs2":"x"}]'],
  [cef('cs1="a b"cs2=x cs3=y'), '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"x","5":"y","6":"1","cs1":"\\"a b\\"cs2=x","cs3":"y"}]'],
  [cef('cs1="a" cs2="b'), '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"x","5":"y","6":"1","cs1":"a","cs2":"\\"b"}]'],
  [cef('cs1="a" b "c cs2=x'), '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"x","5":"y","6":"1","cs1":"\\"a\\" b \\"c","cs2":"x"}]'],
  [cef('cs1="a\\\\" cs2=x'), '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"x","5":"y","6":"1","cs1":"a\\\\","cs2":"x"}]'],
  [cef('cs1="a cs2=x'), '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"x","5":"y","6":"1","cs1":"\\"a cs2=x"}]'],
  [cef('cs1="a"   cs2=x'), '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"x","5":"y","6":"1","cs1":"a","cs2":"x"}]'],
  [cef('cs1="a\\" cs2=x'), '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"x","5":"y","6":"1","cs1":"\\"a\\" cs2=x"}]'],
  ]);
});

test('text added to a DATETIME value reads like ParseFloat, hex floats and underscores included', () => {
  const t = 'DATETIME("2026-10-14T01:02:03Z", "2006-01-02T15:04:05Z07:00")';
  engineTable([
  [`${t} + "0x1p4"`, '1791939723000016'],
  [`${t} + "1_000"`, '1791939723001000'],
  [`"0x1p4" + ${t}`, '1791939723000016'],
  [`${t} + ".5"`, '1791939723000000'],
  [`${t} + "5."`, '1791939723000005'],
  [`${t} + "+5"`, '1791939723000005'],
  [`${t} + "0X1P-2"`, '1791939723000000'],
  [`${t} + "1_000.5"`, '1791939723001000'],
  [`${t} + "1__0"`, null],
  [`${t} + "0x10"`, null],
  [`${t} + "1e400"`, null],
  ], { wrap: (expr) => `STRING(${expr})` });
});

test('UPPERCASE(number) and IS_VALID_IP(NULL) fail the event', () => {
  engineTable([
  ['UPPERCASE(5)', null],
  ['UPPERCASE(3 / 2)', null],
  ['UPPERCASE(INT("5", 10))', null],
  ['UPPERCASE("ab")', '["AB"]'],
  ['IS_VALID_IP(NULL)', null],
  ['IS_VALID_IP("")', '[false]'],
  ['IS_VALID_IP("192.0.2.1")', '[true]'],
  ]);
  assert.throws(() => run('x = UPPERCASE(5)'), /invalid argument type for UPPERCASE\(\): NUMBER/);
  assert.throws(() => run('n = NULL\nx = IS_VALID_IP(n)'), /invalid argument type for IS_VALID_IP\(\) \(expected string\): NULL/);
});

test('a - in a name after a dot fails the event; the bracket form works', () => {
  const d = { d: '{"detail-type":"x","a":{"detail-type":"y"}}' };
  assert.throws(() => run('j = JSON(d)\nx = j["$.detail-type"]', d), /parse error at 9 in \$\.detail-type/);
  assert.throws(() => run('j = JSON(d)\np = "$.detail" + "-type"\nx = j[p]', d), /parse error at 9/);
  assert.throws(() => run('j = JSON(d)\nx = j["$.a.detail-type"]', d), /parse error at 11/);
  assert.throws(() => run('j = JSON(d)\nx = j["$..detail-type"]', d), /parse error at 10/);
  assert.equal(get('j = JSON(d)\nx = j["$[\'detail-type\']"]', 'x', d), 'x');
  assert.equal(get('j = JSON(d)\nx = j["$.a[\'detail-type\']"]', 'x', d), 'y');
  // So does a , (checked in a lab tenant).
  const c = { d: '{"a":1,"a,b":2,"b":3}' };
  assert.throws(() => run('j = JSON(d)\nx = j["$.a,b"]', c), /parse error at 4 in \$\.a,b/);
  assert.throws(() => run('j = JSON(d)\nx = j["$.a,$.b"]', c), /parse error at 4 in \$\.a,\$\.b/);
  assert.equal(get('j = JSON(d)\nx = j["$[\'a,b\']"]', 'x', c), 2);
});

test('a field set on a variable holding a capture result fails the event', () => {
  assert.throws(() => run('r = originalData$|^(\\w+)\nr.key$ = "k"', { originalData$: 'abc' }), /variable is not Object type: r/);
  assert.throws(() => run('r = originalData$|^nomatch(x)\nr.key$ = "k"', { originalData$: 'abc' }), /variable is not Object type: r/);
  assert.deepEqual(toPlain(run('r.key$ = "k"\nr.value$ = "v"').get('r')), { key$: 'k', value$: 'v' });
});

test('a capture that matched nothing gives NULL, so IS_VALID_IP() fails on its groups', () => {
  // IS_VALID_IP(c["g"]) failed the event with "invalid argument type for IS_VALID_IP() (expected
  // string): NULL" (checked on the engine, 2026-12-31).
  const v = { originalData$: 'ZZPROBER5E abc' };
  const code = 'm = originalData$|^ZZPROBER5E\\s+(?P<b>\\S+)\nc = m["b"]|^(?P<g>x)$\ng = c["g"]\nn = c[0]';
  assert.equal(run(code, v).get('g'), null);
  assert.equal(run(code, v).get('n'), null);
  assert.equal(get(`${code}\nx = STRING([g])`, 'x', v), '[0]');
  assert.throws(() => run(`${code}\nx = IS_VALID_IP(g)`, v), /IS_VALID_IP\(\) \(expected string\): NULL/);
});

test('a field can be set on a record, an object or NULL, and on any other value it fails the event', () => {
  // "variable is not Object type: r" (checked on the engine, 2026-12-31).
  const t = 'DATETIME("2026-10-14T01:02:03Z", "2006-01-02T15:04:05Z07:00")';
  for (const init of ['"s"', '""', '5', '0', 'TRUE', 'FALSE', '["a"]', 'JSON("{}")', 'JSON("null")', 'JSON("{\\"l\\":[1]}")["$.l"]', t]) {
    assert.throws(() => run(`r = ${init}\nr.key$ = "k"`), /variable is not Object type: r/, init);
  }
  // Each name in between is checked too.
  assert.throws(() => run('r.b$ = "s"\nr.b$.c$ = "k"'), /variable is not Object type: b\$/);
  // NULL becomes a record.
  for (const init of ['NULL', 'JSON("{}")["$.nope"]', 'JSON("{\\"z\\":null}")["$.z"]', 'DATETIME("x", "2006")']) {
    assert.equal(get(`r = ${init}\nr.key$ = "k"\nx = STRING(r)`, 'x'), '{"key$":"k"}', init);
  }
  assert.equal(get('r.b$ = NULL\nr.b$.c$ = "k"\nx = STRING(r)', 'x'), '{"b$":{"c$":"k"}}');
  // An object part of a JSON value gains the key as a copy: the JSON stays as it was.
  assert.equal(get('d = JSON("{\\"o\\":{\\"a\\":1}}")\nr = d["$.o"]\nr.key$ = "k"\nx = STRING(r) + STRING(d)', 'x'), '{"a":1,"key$":"k"}{"o":{"a":1}}');
  // An object gains the key, a nested one included, and a key it has is replaced.
  const cef = 'r = CEF("CEF:0|V|P|1|100|N|5|a=b")\n';
  assert.equal(get(`${cef}r.key$ = "k"\nx = STRING(r)`, 'x'), '{"0":"CEF:0","1":"V","2":"P","3":"1","4":"100","5":"N","6":"5","a":"b","key$":"k"}');
  assert.equal(get(`${cef}r.n.k$ = "v"\nx = STRING(r)`, 'x'), '{"0":"CEF:0","1":"V","2":"P","3":"1","4":"100","5":"N","6":"5","a":"b","n":{"k$":"v"}}');
  assert.equal(get(`${cef}r.a = "z"\nx = r["a"]`, 'x'), 'z');
  assert.equal(get('r = URL_PARSE("http://example.com/")\nr.key$ = "k"\nx = STRING(r)', 'x'), '{"fragment":"","host":"example.com","host_raw":"example.com","key$":"k","path":"/","path_raw":"/","port":"","query":"","query_raw":"","raw":"http://example.com/","scheme":"http","user":""}');
  assert.equal(get('r = SPLIT_NAME_VALUES("a=1", " ", "=", "\\"")\nr.key$ = "k"\nx = STRING(r)', 'x'), '{"a":"1","key$":"k"}');
});

test('IS_VALID_IP() and IS_PRIVATE_IP() take text only', () => {
  engineTable([
  ['IS_VALID_IP(5)', null],
  ['IS_VALID_IP(TRUE)', null],
  ['IS_VALID_IP(["192.0.2.1"])', null],
  ['IS_PRIVATE_IP(NULL)', null],
  ['IS_PRIVATE_IP(5)', null],
  ['IS_PRIVATE_IP(TRUE)', null],
  ['IS_PRIVATE_IP("")', '[false]'],
  ['IS_VALID_IP("")', '[false]'],
  ]);
  assert.throws(() => run('x = IS_VALID_IP(5)'), /invalid argument type for IS_VALID_IP\(\) \(expected string\): NUMBER/);
  assert.throws(() => run('x = IS_PRIVATE_IP(NULL)'), /invalid argument type for IS_PRIVATE_IP\(\) \(expected string\): NULL/);
  assert.throws(() => run('x = IS_VALID_IP(["192.0.2.1"])'), /IS_VALID_IP\(\) \(expected string\): LIST/);
});

test('UPPERCASE() and LOWERCASE() take text, and NULL gives NULL', () => {
  engineTable([
  ['LOWERCASE(5)', null],
  ['UPPERCASE(TRUE)', null],
  ['LOWERCASE(TRUE)', null],
  ['UPPERCASE(["a"])', null],
  ['UPPERCASE(JSON("{\\"o\\":{\\"a\\":\\"b\\"}}")["$.o"])', null],
  ['UPPERCASE(DATETIME("2026-10-14T01:02:03Z", "2006-01-02T15:04:05Z07:00"))', null],
  ['UPPERCASE(NULL)', '[0]'],
  ['LOWERCASE(NULL)', '[0]'],
  ['LOWERCASE("AbC")', '["abc"]'],
  ]);
  assert.throws(() => run('x = LOWERCASE(5)'), /invalid argument type for LOWERCASE\(\): NUMBER/);
  assert.throws(() => run('x = UPPERCASE(TRUE)'), /invalid argument type for UPPERCASE\(\): BOOLEAN/);
  assert.throws(() => run('x = UPPERCASE(["a"])'), /invalid argument type for UPPERCASE\(\): LIST/);
});

test('single-quoted strings work like double-quoted ones', () => {
  // Run Test accepted each of these with the same values (checked in a lab tenant), so the
  // emulator does too.
  engineTable([
  ["'abc'", '["abc"]'],
  ['"a" + \'b\'', '["ab"]'],
  ["'a' + 'b'", '["ab"]'],
  ["'a\"b'", '["a\\"b"]'],
  ["'a#b'", '["a#b"]'],
  ["''", '[""]'],
  ["IF TRUE THEN 'y' ELSE 'n'", '["y"]'],
  ["LENGTH('a\\nb')", '[3]'],
  ["'a' == \"a\"", '[true]'],
  ["SPLIT('a,b', ',')", '[["a","b"]]'],
  ]);
});

test('URL_PARSE() reads the URL as Go does, after turning spaces into +, dropping * and adding http://', () => {
  // What the engine returned for each URL in a lab tenant.
  engineTable([
  ['URL_PARSE("http://us%20er:p%41ss@example.com/a%20b/c%2Fd/../e?q=a+b%20c&r=%26#fr%20ag")', '[{"fragment":"fr ag","host":"example.com","host_raw":"example.com","password":"pAss","path":"/a b/c/e","path_raw":"/a%20b/c%2Fd/../e","port":"","query":"q=a b c\\u0026r=\\u0026","query_raw":"q=a+b%20c\\u0026r=%26","raw":"http://us%20er:p%41ss@example.com/a%20b/c%2Fd/../e?q=a+b%20c\\u0026r=%26#fr%20ag","scheme":"http","user":"us er"}]'],
  ['URL_PARSE("http://example.com/#a+b%20c")', '[{"fragment":"a+b c","host":"example.com","host_raw":"example.com","path":"/","path_raw":"/","port":"","query":"","query_raw":"","raw":"http://example.com/#a+b%20c","scheme":"http","user":""}]'],
  // Two colons outside brackets, or brackets with no IPv6 address (checked on the engine, 2026-12-31).
  ['URL_PARSE("urn:isbn:123")', '[{"fragment":"","host":"","host_raw":"","password":"","path":"","path_raw":"","port":"","query":"","query_raw":"","raw":"urn:isbn:123","scheme":"","user":""}]'],
  ['URL_PARSE("http://a:b:123/")', '[{"fragment":"","host":"","host_raw":"","password":"","path":"","path_raw":"","port":"","query":"","query_raw":"","raw":"http://a:b:123/","scheme":"","user":""}]'],
  ['URL_PARSE("http://[192.0.2.1]/x")', '[{"fragment":"","host":"","host_raw":"","password":"","path":"","path_raw":"","port":"","query":"","query_raw":"","raw":"http://[192.0.2.1]/x","scheme":"","user":""}]'],
  ['URL_PARSE("http://[abc]/x")', '[{"fragment":"","host":"","host_raw":"","password":"","path":"","path_raw":"","port":"","query":"","query_raw":"","raw":"http://[abc]/x","scheme":"","user":""}]'],
  ['URL_PARSE("foo:bar")', '[{"fragment":"","host":"","host_raw":"","password":"","path":"","path_raw":"","port":"","query":"","query_raw":"","raw":"foo:bar","scheme":"","user":""}]'],
  ['URL_PARSE("javascript:alert(1)")', '[{"fragment":"","host":"","host_raw":"","password":"","path":"","path_raw":"","port":"","query":"","query_raw":"","raw":"javascript:alert(1)","scheme":"","user":""}]'],
  ['URL_PARSE("http://example.com:abc/")', '[{"fragment":"","host":"","host_raw":"","password":"","path":"","path_raw":"","port":"","query":"","query_raw":"","raw":"http://example.com:abc/","scheme":"","user":""}]'],
  ['URL_PARSE("  http://example.com/  ")', '[{"fragment":"","host":"","host_raw":"","password":"","path":"","path_raw":"","port":"","query":"","query_raw":"","raw":"  http://example.com/  ","scheme":"","user":""}]'],
  ['URL_PARSE(" http://example.com/")', '[{"fragment":"","host":"","host_raw":"","password":"","path":"","path_raw":"","port":"","query":"","query_raw":"","raw":" http://example.com/","scheme":"","user":""}]'],
  ['URL_PARSE("http://example.com/a\\tb")', '[{"fragment":"","host":"","host_raw":"","password":"","path":"","path_raw":"","port":"","query":"","query_raw":"","raw":"http://example.com/a\\tb","scheme":"","user":""}]'],
  ['URL_PARSE("1http://x/")', '[{"fragment":"","host":"","host_raw":"","password":"","path":"","path_raw":"","port":"","query":"","query_raw":"","raw":"1http://x/","scheme":"","user":""}]'],
  ['URL_PARSE("mailto:a/b://c")', '[{"fragment":"","host":"","host_raw":"","password":"","path":"","path_raw":"","port":"","query":"","query_raw":"","raw":"mailto:a/b://c","scheme":"","user":""}]'],
  ['URL_PARSE("http://example.com/  ")', '[{"fragment":"","host":"example.com","host_raw":"example.com","path":"/++","path_raw":"/++","port":"","query":"","query_raw":"","raw":"http://example.com/  ","scheme":"http","user":""}]'],
  ['URL_PARSE(" example.com/x")', '[{"fragment":"","host":"+example.com","host_raw":"+example.com","path":"/x","path_raw":"/x","port":"","query":"","query_raw":"","raw":" example.com/x","scheme":"http","user":""}]'],
  ['URL_PARSE("x/y://z")', '[{"fragment":"","host":"x","host_raw":"x","path":"/y:/z","path_raw":"/y://z","port":"","query":"","query_raw":"","raw":"x/y://z","scheme":"http","user":""}]'],
  ['URL_PARSE("http://example.com/%zz")', '[{"fragment":"","host":"example.com","host_raw":"example.com","path":"/zz","path_raw":"/zz","port":"","query":"","query_raw":"","raw":"http://example.com/%zz","scheme":"http","user":""}]'],
  ['URL_PARSE("http://example.com/a%2")', '[{"fragment":"","host":"example.com","host_raw":"example.com","path":"/a2","path_raw":"/a2","port":"","query":"","query_raw":"","raw":"http://example.com/a%2","scheme":"http","user":""}]'],
  ['URL_PARSE("http://exa%20mple.com/")', '[{"fragment":"","host":"exa20mple.com","host_raw":"exa20mple.com","path":"/","path_raw":"/","port":"","query":"","query_raw":"","raw":"http://exa%20mple.com/","scheme":"http","user":""}]'],
  ['URL_PARSE("http://exa%zzmple.com/")', '[{"fragment":"","host":"exazzmple.com","host_raw":"exazzmple.com","path":"/","path_raw":"/","port":"","query":"","query_raw":"","raw":"http://exa%zzmple.com/","scheme":"http","user":""}]'],
  ['URL_PARSE("http://u%zz@example.com/")', '[{"fragment":"","host":"example.com","host_raw":"example.com","path":"/","path_raw":"/","port":"","query":"","query_raw":"","raw":"http://u%zz@example.com/","scheme":"http","user":"uzz"}]'],
  ['URL_PARSE("http://example.com/x?q=%zz#f%zz")', '[{"fragment":"fzz","host":"example.com","host_raw":"example.com","path":"/x","path_raw":"/x","port":"","query":"q=zz","query_raw":"q=zz","raw":"http://example.com/x?q=%zz#f%zz","scheme":"http","user":""}]'],
  ['URL_PARSE("http://example.com/%zz%2Fq")', '[{"fragment":"","host":"example.com","host_raw":"example.com","path":"/zz2Fq","path_raw":"/zz2Fq","port":"","query":"","query_raw":"","raw":"http://example.com/%zz%2Fq","scheme":"http","user":""}]'],
  ['URL_PARSE("http://example.com/a(b)!*\'")', '[{"fragment":"","host":"example.com","host_raw":"example.com","path":"/a(b)!\'","path_raw":"/a(b)!\'","port":"","query":"","query_raw":"","raw":"http://example.com/a(b)!*\'","scheme":"http","user":""}]'],
  ['URL_PARSE("http://example.com/a*b?q=*#*")', '[{"fragment":"","host":"example.com","host_raw":"example.com","path":"/ab","path_raw":"/ab","port":"","query":"q=","query_raw":"q=","raw":"http://example.com/a*b?q=*#*","scheme":"http","user":""}]'],
  ['URL_PARSE("http://ex*ample.com/")', '[{"fragment":"","host":"example.com","host_raw":"example.com","path":"/","path_raw":"/","port":"","query":"","query_raw":"","raw":"http://ex*ample.com/","scheme":"http","user":""}]'],
  ['URL_PARSE("http://example.com/a%2Fb*c")', '[{"fragment":"","host":"example.com","host_raw":"example.com","path":"/a/bc","path_raw":"/a%2Fbc","port":"","query":"","query_raw":"","raw":"http://example.com/a%2Fb*c","scheme":"http","user":""}]'],
  ['URL_PARSE("http://example.com/caf%C3%A9?q=caf%C3%A9#caf%C3%A9")', '[{"fragment":"café","host":"example.com","host_raw":"example.com","path":"/café","path_raw":"/café","port":"","query":"q=café","query_raw":"q=caf%C3%A9","raw":"http://example.com/caf%C3%A9?q=caf%C3%A9#caf%C3%A9","scheme":"http","user":""}]'],
  ['URL_PARSE("http://example.com/%C3x")', '[{"fragment":"","host":"example.com","host_raw":"example.com","path":"/x","path_raw":"/x","port":"","query":"","query_raw":"","raw":"http://example.com/%C3x","scheme":"http","user":""}]'],
  ['URL_PARSE("http://[::1]:8080/x")', '[{"fragment":"","host":"[","host_raw":"[::1]:8080","path":"/x","path_raw":"/x","port":"8080","query":"","query_raw":"","raw":"http://[::1]:8080/x","scheme":"http","user":""}]'],
  ['URL_PARSE("http://[::1]/x")', '[{"fragment":"","host":"[","host_raw":"[::1]","path":"/x","path_raw":"/x","port":"","query":"","query_raw":"","raw":"http://[::1]/x","scheme":"http","user":""}]'],
  ['URL_PARSE("http://[2001:db8::1]/x")', '[{"fragment":"","host":"2001:db8::1","host_raw":"[2001:db8::1]","path":"/x","path_raw":"/x","query":"","query_raw":"","raw":"http://[2001:db8::1]/x","scheme":"http","user":""}]'],
  ['URL_PARSE("http://[fe80::1]:80/")', '[{"fragment":"","host":"fe80::1","host_raw":"[fe80::1]:80","path":"/","path_raw":"/","port":"80","query":"","query_raw":"","raw":"http://[fe80::1]:80/","scheme":"http","user":""}]'],
  ['URL_PARSE("http://[2001:DB8::A]:80/")', '[{"fragment":"","host":"2001:db8::a","host_raw":"[2001:DB8::A]:80","path":"/","path_raw":"/","port":"80","query":"","query_raw":"","raw":"http://[2001:DB8::A]:80/","scheme":"http","user":""}]'],
  ['URL_PARSE("http://[::ffff:192.0.2.1]:80/")', '[{"fragment":"","host":"[","host_raw":"[::ffff:192.0.2.1]:80","path":"/","path_raw":"/","port":"80","query":"","query_raw":"","raw":"http://[::ffff:192.0.2.1]:80/","scheme":"http","user":""}]'],
  ['URL_PARSE("http://[2001:db8::1%25eth0]:80/")', '[{"fragment":"","host":"[2001","host_raw":"[2001:db8::1%eth0]:80","path":"/","path_raw":"/","port":"80","query":"","query_raw":"","raw":"http://[2001:db8::1%25eth0]:80/","scheme":"http","user":""}]'],
  ]);
  engineTable([
  ['URL_PARSE("http://[2001:db8::1]/x")["port"]', '[0]'],
  ['LENGTH(URL_PARSE("foo:bar"))', '[12]'],
  ]);
});

test('CEF() fails on a header shorter than 6 fields, and a key is any text between a space and =', () => {
  // What the engine returned for each line in a lab tenant.
  engineTable([
  ['CEF("CEF:0")', null],
  ['CEF("CEF:0|V")', null],
  ['CEF("CEF:0|V|P")', null],
  ['CEF("CEF:0|V|P|1")', null],
  ['CEF("CEF:0|V|P|1|100")', null],
  ['CEF("CEF:0|V|P|1|a=b")', null],
  ['CEF("CEF:0|V|P|1|100|")', '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"100"}]'],
  ['CEF("CEF:0|V|P|1|100|N|5|6|a=b")', '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"100","5":"N","6":"5","6|a":"b"}]'],
  ['CEF("CEF:0|V|P|1|100|N|5|a|b=c d=e")', '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"100","5":"N","6":"5","a|b":"c","d":"e"}]'],
  ['CEF("CEF:0|V|P|1|100|N|5|a=x|y b=c")', '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"100","5":"N","6":"5","a":"x|y","b":"c"}]'],
  ['CEF("CEF:0|V|P|1|100|N|5|k@x=1 k:y=2 k/z=3 k\\"q=4")', '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"100","5":"N","6":"5","k\\"q":"4","k/z":"3","k:y":"2","k@x":"1"}]'],
  ['CEF("CEF:0|V|P|1|100|N|5|a=b\\tc=d")', '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"100","5":"N","6":"5","a":"b\\tc=d"}]'],
  ['CEF("CEF:0|V|P|1|100|N|5|a=b \\tc=d")', '[{"\\tc":"d","0":"CEF:0","1":"V","2":"P","3":"1","4":"100","5":"N","6":"5","a":"b"}]'],
  ['CEF("CEF:0|V|P|1|x|y|1|cs1=\\"a\\"\\tcs2=x")', '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"x","5":"y","6":"1","cs1":"\\"a\\"\\tcs2=x"}]'],
  ['CEF("CEF:0|V|P|1|100|N|5|a=\\"q\\"\\t")', '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"100","5":"N","6":"5","a":"q"}]'],
  ['CEF("CEF:0|V|P|1|100|N|5|a=b\\t")', '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"100","5":"N","6":"5","a":"b"}]'],
  ['CEF("CEF:0|V|P|1|x|y|1|cs1= \\"a b\\" cs2=x")', '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"x","5":"y","6":"1","cs1":" \\"a b\\"","cs2":"x"}]'],
  ['CEF("CEF:0|V|P|1|100|N|5|a=  b  c=d")', '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"100","5":"N","6":"5","a":"  b","c":"d"}]'],
  ['CEF("CEF:0|V|P|1|100|N|5|a=\\tb")', '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"100","5":"N","6":"5","a":"\\tb"}]'],
  ]);
  assert.throws(() => run('x = CEF("CEF:0|V")'), /message is not in LEEF format/);
  assert.throws(() => run('x = CEF("CEF:0|V|P|1|100")'), /message isn't in CEF\/LEEF format \(header too short\)/);
});

test('an object or a JSON part joined to text is written the way STRING() writes it, and a JSON array part adds as a list', () => {
  // What the engine returned in a lab tenant.
  engineTable([
  ['j["$.c"] + "post"', '[1,0,"y","post"]'],
  ['j["$.c"] + ["z"]', '[1,0,"y","z"]'],
  ['j["$.o"] + 5', '{"a":0,"b":"\\u003c"}5'],
  ['"pre-" + URL_PARSE("http://example.com/<")', 'pre-{"fragment":"","host":"example.com","host_raw":"example.com","path":"/\\u003c","path_raw":"/\\u003c","port":"","query":"","query_raw":"","raw":"http://example.com/\\u003c","scheme":"http","user":""}'],
  ['"pre-" + CEF("CEF:0|V<|P|1|100|N|5|msg=a<b>&c")', 'pre-{"0":"CEF:0","1":"V\\u003c","2":"P","3":"1","4":"100","5":"N","6":"5","msg":"a\\u003cb\\u003e\\u0026c"}'],
  ['"pre-" + r', 'pre-{"a$":0,"b$":"\\u003cr\\u003e"}'],
  ], { wrap: (expr) => `STRING(${expr})`, prelude: 'j = JSON("{\\"c\\":[1,null,\\"y\\"],\\"o\\":{\\"b\\":\\"<\\",\\"a\\":null}}")\nr.b$ = "<r>"\nr.a$ = NULL' });
});

test('\\\' keeps its backslash inside a string, and \\\\, \\n and \\t don\'t', () => {
  // What the engine returned for each single-quoted literal in a lab tenant.
  engineTable([
  ["'a\\'b'", '["a\\\\\'b"]'],
  ["'a\\''", '["a\\\\\'"]'],
  ["'a\\\\b'", '["a\\\\b"]'],
  ["LENGTH('a\\tb')", '[3]'],
  ["LENGTH('a\\nb')", '[3]'],
  ]);
  assert.equal(get("x = 'a\\'b'", 'x'), "a\\'b");
});

test('CEF() fails on text with no CEF:, keeps an empty key and stores no empty unquoted value', () => {
  // What the engine returned for each line in a lab tenant.
  const head = '"0":"CEF:0","1":"V","2":"P","3":"1","4":"100","5":"N","6":"5"';
  engineTable([
  ['CEF("no cef here")', null],
  ['CEF("")', null],
  ['CEF("CEF:0|V|P|1|100|N|5|a=")', `[{${head}}]`],
  ['CEF("CEF:0|V|P|1|100|N|5|a= ")', `[{${head}}]`],
  ['CEF("CEF:0|V|P|1|100|N|5|a=   ")', `[{${head}}]`],
  ['CEF("CEF:0|V|P|1|100|N|5|a=\\t")', `[{${head}}]`],
  ['CEF("CEF:0|V|P|1|100|N|5|a= b=c")', `[{${head},"b":"c"}]`],
  ['CEF("CEF:0|V|P|1|100|N|5|b=c a=")', `[{${head},"b":"c"}]`],
  ['CEF("CEF:0|V|P|1|100|N|5|a=x b= c=d")', `[{${head},"a":"x","c":"d"}]`],
  ['CEF("CEF:0|V|P|1|100|N|5|a=\\"\\" b=c")', `[{${head},"a":"","b":"c"}]`],
  ['CEF("CEF:0|V|P|1|100|N|5|=x a=b")', `[{"":"x",${head},"a":"b"}]`],
  ['CEF("CEF:0|V|P|1|100|N|5|a=b =c")', `[{"":"c",${head},"a":"b"}]`],
  ['CEF("CEF:0|V|P|1|100|N|5|a=b  =c")', `[{"":"c",${head},"a":"b"}]`],
  ['CEF("CEF:0|V|P|1|100|N|5|msg=1 = 2 b=c")', `[{"":" 2",${head},"b":"c","msg":"1"}]`],
  ['CEF("CEF:0|V|P|1|100|N|5|=x =y")', `[{"":"y",${head}}]`],
  ['CEF("CEF:0|V|P|1|100|N|5|=")', `[{${head}}]`],
  ['CEF("CEF:0|V|P|1|100|N|5|= a=b")', `[{${head},"a":"b"}]`],
  ['CEF("CEF:0|V|P|1|100|N|5|a=x = ")', `[{${head},"a":"x"}]`],
  ]);
  assert.throws(() => run('x = CEF("no cef here")'), /message is not in LEEF format/);
});

test('inside double quotes only \\", \\\\, \\n, \\t and \\r work, and inside single quotes \\\', \\\\, \\n and \\t', () => {
  // The engine rejected each parser with a bad escape as a syntax error, and ran the others with
  // these lengths (checked in a lab tenant).
  const bad = [
    String.raw`"a\'b"`, String.raw`"a\qb"`, String.raw`"a\/b"`, String.raw`"a\0b"`, String.raw`"a\x41b"`, String.raw`"a\u0041b"`,
    String.raw`"a\U00000041b"`, String.raw`"a\ab"`, String.raw`"a\bb"`, String.raw`"a\fb"`, String.raw`"a\vb"`, String.raw`"a\ b"`,
    String.raw`'a\"b'`, String.raw`'a\qb'`, String.raw`'a\rb'`, String.raw`'a\/b'`, String.raw`'a\0b'`, String.raw`'a\x41b'`,
    String.raw`'a\u0041b'`, String.raw`'a\ab'`, String.raw`'a\bb'`, String.raw`'a\fb'`, String.raw`'a\vb'`,
  ];
  for (const lit of bad) assert.throws(() => run(`x = ${lit}`), /inside (double|single) quotes: the engine only reads/, lit);
  assert.throws(() => run(String.raw`x = "a\qb"`), /\\q inside double quotes: the engine only reads \\", \\\\, \\n, \\t and \\r there/);
  assert.throws(() => run(String.raw`x = 'a\rb'`), /\\r inside single quotes: the engine only reads \\', \\\\, \\n and \\t there/);
  engineTable([
  [String.raw`LENGTH("a\"b")`, '[3]'],
  [String.raw`LENGTH("a\\b")`, '[3]'],
  [String.raw`LENGTH("a\nb")`, '[3]'],
  [String.raw`LENGTH("a\tb")`, '[3]'],
  [String.raw`LENGTH("a\rb")`, '[4]'],
  [String.raw`LENGTH('a\\b')`, '[3]'],
  [String.raw`LENGTH('a\'b')`, '[4]'],
  [String.raw`LENGTH('a\nb')`, '[3]'],
  [String.raw`LENGTH('a\tb')`, '[3]'],
  ]);
});

test('CEF(NULL) fails the event, as CEF("") does', () => {
  // The engine failed each with "message is not in LEEF format" (checked in a lab tenant).
  assert.throws(() => run('x = CEF(NULL)'), /message is not in LEEF format/);
  assert.throws(() => run('n = NULL\nx = CEF(n)'), /message is not in LEEF format/);
  assert.throws(() => run('j = JSON("{\\"a\\":1}")\nx = CEF(j["$.missing"])'), /message is not in LEEF format/);
});

test('JSON() gives NULL for anything it can\'t read, and the value JSON() returned comes back as it is', () => {
  // The engine failed the event on each of these in October 2026 and gives NULL now (checked on the
  // engine, 2026-12-31).
  const vars = { originalData$: '{"o":{"x":"1"},"arr":[{"x":"2"}],"s":"{\\"x\\":\\"3\\"}","num":5,"nul":null,"t":true,"emptyo":{},"arrs":["a","b"]}' };
  const pre = 'j = JSON(originalData$)\nm = originalData$|"o":(?P<o>\\{[^}]*})\nno = originalData$|NOPE(\\{.*})$\n';
  for (const expr of ['JSON(no[1])', 'JSON(NULL)', 'JSON(5)', 'JSON(TRUE)', 'JSON("")', 'JSON(" ")', 'JSON("nope")', 'JSON("{} x")', 'JSON(STRING(no[1]))',
    'JSON(j["$.o"])', 'JSON(j["$.arr"])', 'JSON(j["$.num"])', 'JSON(j["$.nul"])', 'JSON(j["$.t"])', 'JSON(j["$.emptyo"])', 'JSON(j["$.arrs"])',
    'JSON(SPLIT("a,b", ","))', 'JSON(SPLIT_NAME_VALUES("a=1 b=2", " ", "=", "\\""))', 'JSON(DATETIME("2026-10-30T00:00:00Z", "2006-01-02T15:04:05Z07:00"))', 'JSON(m)', 'JSON(CEF("CEF:0|a|b|1|2|n|3|src=192.0.2.4"))']) {
    assert.equal(get(`${pre}x = ${expr}`, 'x', vars), null, expr);
    assert.equal(get(`${pre}x = ${expr}\ny = STRING(x["$.a"])`, 'y', vars), '', expr);
  }
  const { notes } = execute('x = JSON("nope")', {});
  assert.deepEqual(notes.map((n) => n.code), ['json-failed']);
  assert.equal(get(`${pre}x = JSON(j)\ny = STRING(x["$.o.x"])`, 'y', vars), '1');
  assert.equal(get(`${pre}x = JSON(j["$.s"])\ny = STRING(x["$.x"])`, 'y', vars), '3');
  assert.equal(get(`${pre}x = JSON(STRING(j["$.o"]))\ny = STRING(x["$.x"])`, 'y', vars), '1');
  assert.equal(get(`${pre}x = JSON(m["o"])\ny = STRING(x["$.x"])`, 'y', vars), '1');
});

test('BASE64_DECODE() takes standard base64 with its padding', () => {
  // What the engine returned, 2026-12-31.
  engineTable([
  ['BASE64_DECODE("aGk=")', '["hi"]'],
  ['BASE64_DECODE("YWJj\\n")', '["abc"]'],
  ['BASE64_DECODE("")', '[""]'],
  ['BASE64_DECODE(NULL)', '[""]'],
  ['BASE64_DECODE("aGk")', null],
  ['BASE64_DECODE("aG k=")', null],
  ['BASE64_DECODE("5")', null],
  ['BASE64_DECODE("aGk==")', null],
  ['BASE64_DECODE("_-8=")', null],
  ]);
});

test('TRIM() and a capture pattern read text only', () => {
  // Checked on the engine, 2026-12-31: TRIM() returns anything else as it is, and a pattern finds
  // nothing in it, though this one takes empty text.
  for (const init of ['NULL', '5', 'TRUE', '["5"]', 'JSON("5")', 'JSON("{\\"o\\":{\\"a\\":5}}")["$.o"]', 'CEF("CEF:0|V|P|1|100|N|5|a=b")']) {
    assert.equal(get(`v = ${init}\nm = v|(5|x*)\nx = STRING([m[0]])`, 'x'), '[0]', init);
  }
  engineTable([
  ['TRIM("([5])")', '["5"]'],
  ['TRIM(["5"])', '[["5"]]'],
  ['TRIM(TRUE)', '[true]'],
  ['TRIM(JSON("{\\"o\\":{\\"a\\":5}}")["$.o"])', '[{"a":5}]'],
  ]);
});

test('LEEF(NULL) fails the event, with or without a delimiter', () => {
  // The engine failed each with "message is not in LEEF format" (checked in a lab tenant).
  assert.throws(() => run('x = LEEF(NULL)'), /message is not in LEEF format/);
  assert.throws(() => run('n = NULL\nx = LEEF(n)'), /message is not in LEEF format/);
  assert.throws(() => run('x = LEEF(NULL, "|")'), /message is not in LEEF format/);
  assert.throws(() => run('j = JSON("{\\"a\\":1}")\nx = LEEF(j["$.missing"])'), /message is not in LEEF format/);
  assert.equal(get('x = LEEF("LEEF:1.0|V|P|1|100|a=b\\tc=d")\ny = x["a"] + "," + x[1]', 'y'), 'b,V');
});

test('LEEF() fails on text with no LEEF:, "" included, with or without a delimiter', () => {
  // The engine failed each with "message is not in LEEF format" (checked in a lab tenant).
  for (const expr of ['LEEF("")', 'LEEF("no leef here")', 'LEEF("", "|")', 'LEEF("no leef here", "|")']) {
    assert.throws(() => run(`x = ${expr}`), /message is not in LEEF format/, expr);
  }
});

test('LEEF() reads a line with | between its pairs, as IBM Guardium sends, the way the engine does', () => {
  // A line with a 7th |-separated part has a delimiter field, LEEF:1.0 or not, so on these lines
  // the first pair is that field and the rest split on its first character, the r of ruleID.
  // LEEF(l, "|") reads every pair but the first. What the engine gave in a lab tenant.
  const g0 = 'LEEF:1.0|IBM|Guardium|12.0|Login failures|ruleID=20026|ruleDesc=Login failures|severity=INFO|devTime=2026-10-14 21:21:05|serverType=DB2|classification=|category=|dbProtocolVersion=3.0|usrName=|sourceProgram=DB2JCC_APPLICATION|start=1791976865000|dbUser=jsmith|dst=198.51.100.20|dstPort=50000|src=192.0.2.31|srcPort=38754|protocol=TCP|type=LOGIN_FAILED|violationID=15|sql=|error=08001-XXXX:30082-01';
  const g1 = 'LEEF:1.0|IBM|Guardium|12.0|Unauthorized Users on Cardholder Objects - Alert|ruleID=159|ruleDesc=Unauthorized Users on Cardholder Objects - Alert|severity=MED|devTime=2026-10-14 21:23:42|serverType=MS SQL SERVER|classification=Violation|category=PCI|dbProtocolVersion=8.0|usrName=|sourceProgram=REPORTS.EXE|start=1791977022000|dbUser=svc_reports|dst=198.51.100.21|dstPort=1433|src=192.0.2.44|srcPort=60621|protocol=TCP|type=SQL_LANG|violationID=0|sql=SELECT name + \'|\' + card_number FROM cardholder WHERE region = \'APJ\'|error=';
  const s = (l, expr) => get(`x = STRING(${expr})`, 'x', { l });
  assert.equal(s(g0, 'LEEF(l)'), "{\"\":\"08001-XXXX:30082-01\",\"0\":\"LEEF:1.0\",\"1\":\"IBM\",\"2\":\"Guardium\",\"3\":\"12.0\",\"4\":\"Login failures\",\"5\":\"ruleID=20026\",\"Name\":\"|sourceProg\",\"Type\":\"DB2|classification=|catego\",\"am\":\"DB2JCC_APPLICATION|sta\",\"c\":\"192.0.2.31|srcPo\",\"ity\":\"INFO|devTime=2026-10-14 21:21:05|serve\",\"otocol\":\"TCP|type=LOGIN_FAILED|violationID=15|sql=|erro\",\"ruleDesc\":\"Login failures|seve\",\"sion\":\"3.0|us\",\"t\":\"38754|p\",\"y\":\"|dbProtocolVe\"}");
  assert.equal(s(g0, 'LEEF(l, "|")'), "{\"0\":\"LEEF:1.0\",\"1\":\"IBM\",\"2\":\"Guardium\",\"3\":\"12.0\",\"4\":\"Login failures\",\"5\":\"ruleID=20026\",\"dbProtocolVersion\":\"3.0\",\"dbUser\":\"jsmith\",\"devTime\":\"2026-10-14 21:21:05\",\"dst\":\"198.51.100.20\",\"dstPort\":\"50000\",\"error\":\"08001-XXXX:30082-01\",\"protocol\":\"TCP\",\"ruleDesc\":\"Login failures\",\"serverType\":\"DB2\",\"severity\":\"INFO\",\"sourceProgram\":\"DB2JCC_APPLICATION\",\"src\":\"192.0.2.31\",\"srcPort\":\"38754\",\"start\":\"1791976865000\",\"type\":\"LOGIN_FAILED\",\"violationID\":\"15\"}");
  assert.equal(s(g1, 'LEEF(l)'), "{\"\":\"svc_repo\",\"0\":\"LEEF:1.0\",\"1\":\"IBM\",\"2\":\"Guardium\",\"3\":\"12.0\",\"4\":\"Unauthorized Users on Cardholder Objects - Alert\",\"5\":\"ruleID=159\",\"Name\":\"|sourceProg\",\"Type\":\"MS SQL SERVER|classification=Violation|catego\",\"am\":\"REPORTS.EXE|sta\",\"c\":\"192.0.2.44|srcPo\",\"egion \":\" 'APJ'|erro\",\"ity\":\"MED|devTime=2026-10-14 21:23:42|serve\",\"otocol\":\"TCP|type=SQL_LANG|violationID=0|sql=SELECT name + '|' + card_number FROM cardholder WHERE \",\"ruleDesc\":\"Unauthorized Users on Cardholder Objects - Alert|seve\",\"sion\":\"8.0|us\",\"t\":\"60621|p\",\"ts|dst\":\"198.51.100.21|dstPo\",\"y\":\"PCI|dbProtocolVe\"}");
  assert.equal(s(g1, 'LEEF(l, "|")'), "{\"' + card_number FROM cardholder WHERE region \":\" 'APJ'\",\"0\":\"LEEF:1.0\",\"1\":\"IBM\",\"2\":\"Guardium\",\"3\":\"12.0\",\"4\":\"Unauthorized Users on Cardholder Objects - Alert\",\"5\":\"ruleID=159\",\"category\":\"PCI\",\"classification\":\"Violation\",\"dbProtocolVersion\":\"8.0\",\"dbUser\":\"svc_reports\",\"devTime\":\"2026-10-14 21:23:42\",\"dst\":\"198.51.100.21\",\"dstPort\":\"1433\",\"protocol\":\"TCP\",\"ruleDesc\":\"Unauthorized Users on Cardholder Objects - Alert\",\"serverType\":\"MS SQL SERVER\",\"severity\":\"MED\",\"sourceProgram\":\"REPORTS.EXE\",\"sql\":\"SELECT name + '\",\"src\":\"192.0.2.44\",\"srcPort\":\"60621\",\"start\":\"1791977022000\",\"type\":\"SQL_LANG\",\"violationID\":\"0\"}");
});

test('LEEF() splits its pairs the way the engine does', () => {
  // What the engine gave in a lab tenant for LEEF:1.0|ZZ|PS4|1.0|100| and each text, without the
  // header fields 0 to 4.
  const pairs = (text, head = 'LEEF:1.0|ZZ|PS4|1.0|100|') => {
    const o = JSON.parse(get('x = STRING(LEEF(l))', 'x', { l: head + text }));
    for (const k of ['0', '1', '2', '3', '4']) delete o[k];
    return o;
  };
  for (const [text, want] of [
    // Only the first character of the delimiter field counts, and a hex form isn't read.
    ['^|a=1^b=2', { 5: '^', a: '1', b: '2' }],
    ['xy|a=1xb=2yc=3', { 5: 'xy', a: '1', b: '2yc=3' }],
    ['x5E|a=1^b=2xc=3', { 5: 'x5E', a: '1^b=2', c: '3' }],
    [' ^ |a=1 ^b=2', { 5: ' ^ ', a: '1', '^b': '2' }],
    ['|a=1\tb=2', { 5: '', a: '1', b: '2' }],
    ['^|a=1^b=2|c=3^d=4', { 5: '^', a: '1', b: '2|c=3', d: '4' }],
    // A key is the text after the last delimiter before its =, and a value runs to the delimiters
    // before the next key, so it can hold a delimiter, an = or a part with no =.
    ['^|a=1^^b=2', { 5: '^', a: '1', b: '2' }],
    ['^|a=1^x^^b=2', { 5: '^', a: '1^x', b: '2' }],
    ['^|a=1^ ^b=2', { 5: '^', a: '1^ ', b: '2' }],
    ['^|a=1^b', { 5: '^', a: '1^b' }],
    ['^|a=x=y^b=2', { 5: '^', a: 'x=y', b: '2' }],
    ['^|a=1^=2^c=3', { 5: '^', a: '1', '': '2', c: '3' }],
    ['^|a=x\\^b=2^c=3', { 5: '^', a: 'x\\', b: '2', c: '3' }],
    // Text before the first key goes, unless it is a delimiter at the start, and spaces around
    // the pairs go first.
    ['^|x^y^a=1^b=2', { 5: '^', a: '1', b: '2' }],
    ['^|^a=1^b=2', { 5: '^', '^a': '1', b: '2' }],
    ['^| a=1^b=2', { 5: '^', a: '1', b: '2' }],
    ['^|x a=1^b=2', { 5: '^', 'x a': '1', b: '2' }],
    // Keys keep their spaces, and an empty value isn't stored.
    ['^|a=1^ b =2', { 5: '^', a: '1', ' b ': '2' }],
    ['^|a=1^b=^c=3', { 5: '^', a: '1', c: '3' }],
    ['a=1\t\tb=2\t c =3', { a: '1', b: '2', ' c ': '3' }],
  ]) assert.deepEqual(pairs(text), want, text);
  // Six parts read the sixth as tab-separated pairs, LEEF:2.0 too.
  assert.deepEqual(pairs('a=1\tb=2', 'LEEF:2.0|ZZ|PS4|1.0|100|'), { a: '1', b: '2' });
  assert.deepEqual(pairs('a=1^b=2', 'LEEF:2.0|V|P|1|E|'), { a: '1^b=2' });
  assert.deepEqual(pairs('a=1\tb=2 ', 'LEEF:1.0|V|P|1|E|'), { a: '1', b: '2' });
  assert.deepEqual(pairs('^|  ^a=1^b=2', 'LEEF:1.0|V|P|1|E|'), { 5: '^', '^a': '1', b: '2' });
  assert.deepEqual(pairs('^|a=1^b=  ', 'LEEF:1.0|V|P|1|E|'), { 5: '^', a: '1' });
});

test('LEEF() reads text whose CEF: comes before any LEEF: as CEF, as IBM Guardium\'s CEF line', () => {
  // With no delimiter the engine read each line with LEEF() the way CEF() reads it. With one, it
  // read the CEF header and split the extension on the delimiter's first character, the way LEEF()
  // splits its pairs, labels resolved. What the engine gave in a lab tenant.
  const guardium = '<29>Oct 14 10:40:02 gcoll01.corp.example.com guard_sender[4486]: CEF:0|Guardium|Guardium|7.0|20412|Privileged user access to PHI|5|rt=1791978000000 cs1=LOW cs1Label=Severity cs2=POSTGRESQL cs2Label=Server Type cs3=Violation cs3Label=Classification cat=HIPAA app=PostgreSQL cs4=3.0 cs4Label=DB Protocol Version suser= sproc=psql act=SQL_LANG start=1791977954000 externalId=48230 duser=postgres dst=198.51.100.40 dpt=5432 src=192.0.2.80 spt=40118 proto=TCP msg=SELECT * FROM patients WHERE mrn=?';
  const s = (l, expr) => get(`x = STRING(${expr})`, 'x', { l });
  for (const [l, want] of [
    [guardium, "{\"0\":\"CEF:0\",\"1\":\"Guardium\",\"2\":\"Guardium\",\"3\":\"7.0\",\"4\":\"20412\",\"5\":\"Privileged user access to PHI\",\"6\":\"5\",\"Classification\":\"Violation\",\"DB Protocol Version\":\"3.0\",\"Server Type\":\"POSTGRESQL\",\"Severity\":\"LOW\",\"act\":\"SQL_LANG\",\"app\":\"PostgreSQL\",\"cat\":\"HIPAA\",\"cs1\":\"LOW\",\"cs1Label\":\"Severity\",\"cs2\":\"POSTGRESQL\",\"cs2Label\":\"Server Type\",\"cs3\":\"Violation\",\"cs3Label\":\"Classification\",\"cs4\":\"3.0\",\"cs4Label\":\"DB Protocol Version\",\"dpt\":\"5432\",\"dst\":\"198.51.100.40\",\"duser\":\"postgres\",\"externalId\":\"48230\",\"mrn\":\"?\",\"msg\":\"SELECT * FROM patients WHERE\",\"proto\":\"TCP\",\"rt\":\"1791978000000\",\"sproc\":\"psql\",\"spt\":\"40118\",\"src\":\"192.0.2.80\",\"start\":\"1791977954000\"}"],
    ['CEF:0|V|P|1|100|N|5|cs1=x cs1Label=Lab q="a b" e=x\\=y\\\\z t=a\tb=c', "{\"0\":\"CEF:0\",\"1\":\"V\",\"2\":\"P\",\"3\":\"1\",\"4\":\"100\",\"5\":\"N\",\"6\":\"5\",\"Lab\":\"x\",\"cs1\":\"x\",\"cs1Label\":\"Lab\",\"e\":\"x=y\\\\z\",\"q\":\"a b\",\"t\":\"a\\tb=c\"}"],
    ['CEF:0|V|P|1|100|N', "{\"0\":\"CEF:0\",\"1\":\"V\",\"2\":\"P\",\"3\":\"1\",\"4\":\"100\"}"],
    ['zzps5 x CEF:0|V|P|1|100|N|5|c=3 m=LEEF:1.0|V|P|1|E|a=1\tb=2', "{\"0\":\"CEF:0\",\"1\":\"V\",\"2\":\"P\",\"3\":\"1\",\"4\":\"100\",\"5\":\"N\",\"6\":\"5\",\"c\":\"3\",\"m\":\"LEEF:1.0|V|P|1|E|a=1\\tb=2\"}"],
    // LEEF: first is read as LEEF.
    ['zzps5 x LEEF:1.0|V|P|1|E|a=1\tb=CEF:0|V|P|1|100|N|5|c=3', "{\"0\":\"LEEF:1.0\",\"1\":\"V\",\"2\":\"P\",\"3\":\"1\",\"4\":\"E\",\"5\":\"a=1\\tb=CEF:0\",\"V|P|1|100|N|5|c\":\"3\"}"],
  ]) {
    assert.equal(s(l, 'LEEF(l)'), want, l);
    assert.equal(s(l, 'LEEF(l, " ")'), want, l);
  }
  const pairs = (text, delim) => {
    const o = JSON.parse(s(`CEF:0|V|P|1|100|N|5|${text}`, `LEEF(l, "${delim}")`));
    for (const k of ['0', '1', '2', '3', '4', '5', '6']) delete o[k];
    return o;
  };
  for (const [text, delim, want] of [
    ['a=1 ^b=2', '^', { a: '1 ', b: '2' }],
    ['a=1^ ^b=2', '^', { a: '1^ ', b: '2' }],
    ['a=^b=2^c= ^d=4', '^', { b: '2', c: ' ', d: '4' }],
    ['a=1^^', '^', { a: '1^^' }],
    ['x^a=1^=2^b=3', '^', { '': '2', a: '1', b: '3' }],
    ['a=x\\^b=2', '^', { a: 'x\\', b: '2' }],
    ['cs1=v^cs1Label=Lab', '^', { Lab: 'v', cs1: 'v', cs1Label: 'Lab' }],
    ['a=1\tb=2', '^', { a: '1\tb=2' }],
    ['a=1x^b=2xc=3', '^', { a: '1x', b: '2xc=3' }],
    ['a=x\\\\^b=x\\=y^c=x\\"y', '^', { a: 'x\\', b: 'x=y', c: 'x"y' }],
    ['a=1^ b =2', '^', { ' b ': '2', a: '1' }],
    ['a=\t^b=2', '^', { a: '\t', b: '2' }],
    ['a=1^b=2 ', '^', { a: '1', b: '2' }],
    ['a=1^b=  ', '^', { a: '1' }],
    ['a=1^^^b=2', '^', { a: '1', b: '2' }],
    ['^a=1^b=2', '^', { '^a': '1', b: '2' }],
    ['a=1^b=2^', '^', { a: '1', b: '2^' }],
    ['a=^^b=2', '^', { b: '2' }],
    ['a="x" y^b=2', '^', { a: '"x" y', b: '2' }],
    ['a=1^b\\\\=c^d=2', '^', { a: '1', 'b\\\\': 'c', d: '2' }],
    ['a=1^b\\\\\\=c^d=2', '^', { a: '1^b\\=c', d: '2' }],
    ['x^a=1^=2^b=3', 'xy', { 'x^a': '1^=2^b=3' }],
    ['a=1 b=2^c="x y"^d="q^e=5', 'xy', { ' y"^d': '"q^e=5', a: '1 b=2^c="' }],
    ['a=x\\^b=2', 'xy', { '\\^b': '2' }],
    ['a=1x^b=2xc=3', 'xy', { '^b': '2', a: '1', c: '3' }],
    ['a=x\\\\^b=x\\=y^c=x\\"y', 'xy', { '\\=y^c': 'x"y' }],
    ['cs1=x cs1Label=Lab q="a b" e=x\\=y\\\\z t=a\tb=c', '|', { cs1: 'x cs1Label=Lab q="a b" e=x=y\\z t=a\tb=c' }],
    ['a=1|b=2 c=3', '|', { a: '1', b: '2 c=3' }],
    ['a=x\\|y\tb=x\\\\y', '|', { a: 'x\\', 'y\tb': 'x\\y' }],
  ]) assert.deepEqual(pairs(text, delim), want, `${delim} ${text}`);
  // A CEF header fails as it does in CEF(), and cef: in lower case isn't read.
  assert.throws(() => run('x = LEEF("CEF:0|V|P|1|100")'), /message isn't in CEF\/LEEF format \(header too short\)/);
  assert.throws(() => run('x = LEEF("CEF:0|V|P|1|100", "^")'), /message isn't in CEF\/LEEF format \(header too short\)/);
  assert.throws(() => run('x = LEEF("CEF:0|V")'), /message is not in LEEF format/);
  assert.throws(() => run('x = LEEF("zzps5 cef:0|V|P|1|100|N|5|a=1")'), /message is not in LEEF format/);
});

test('LEEF() unescapes \\\\, \\= and \\" in a value, and an escaped = starts no key, as the engine does', () => {
  // What the engine gave in a lab tenant for LEEF:1.0|V|P|1|E| and each text, without the header
  // fields 0 to 4. Keys and the header keep their backslashes, and so does a backslash before
  // anything else, the delimiter included. An = after an odd number of backslashes starts no key.
  const pairs = (text, delim) => {
    const o = JSON.parse(get(`x = STRING(LEEF(l${delim ? `, "${delim}"` : ''}))`, 'x', { l: `LEEF:1.0|V|P|1|E|${text}` }));
    for (const k of ['0', '1', '2', '3', '4']) delete o[k];
    return o;
  };
  for (const [text, want, delim] of [
    ['a=x\\\\y\tb=2', { a: 'x\\y', b: '2' }],
    ['a=x\\\\\\\\y\tb=x\\\\\\y', { a: 'x\\\\y', b: 'x\\\\y' }],
    ['a=x\\y\tb=x\\', { a: 'x\\y', b: 'x\\' }],
    ['a=x\\=y\tb=x\\"y\tc=x\\|y\td=x\\ty\te=x\\ny', { a: 'x=y', b: 'x"y', c: 'x\\|y', d: 'x\\ty', e: 'x\\ny' }],
    ['a=x\\\\\tb=2', { a: 'x\\', b: '2' }],
    ['a\\\\b=1\tc=2', { 'a\\\\b': '1', c: '2' }],
    ['a=\\\\\tb=\\\\\\\\', { a: '\\', b: '\\\\' }],
    ['a=x\\\\\\\\\\\\y', { a: 'x\\\\\\y' }],
    ['a=x\\\\\\=y\tb=x\\\\"y', { a: 'x\\=y', b: 'x\\"y' }],
    ['^|a=x\\\\^b=2^c=x\\^d=3', { 5: '^', a: 'x\\', b: '2', c: 'x\\', d: '3' }],
    ['^|a=x\\\\=y^b=2', { 5: '^', a: 'x\\=y', b: '2' }],
    ['\\\\|a=1\\b=2', { 5: '\\\\', a: '1', b: '2' }],
    ['^|a=1^b\\=c^d=2', { 5: '^', a: '1^b=c', d: '2' }],
    ['^|a=1^b\\\\=c^d=2', { 5: '^', a: '1', 'b\\\\': 'c', d: '2' }],
    ['^|a=1^b\\\\\\=c^d=2', { 5: '^', a: '1^b\\=c', d: '2' }],
    ['^|a\\=1^b=2', { 5: '^', b: '2' }],
    ['^|a=1^\\=c^d=2', { 5: '^', a: '1^=c', d: '2' }],
    ['a=1\tb\\=c\td=2', { a: '1\tb=c', d: '2' }],
    ['a=x\\\\y\tb=2', { a: 'x\\y\tb=2' }, '|'],
    ['a=x\\=y\tb=x\\"y\tc=x\\|y\td=x\\ty\te=x\\ny', { a: 'x=y\tb=x"y\tc=x\\', 'y\td': 'x\\ty\te=x\\ny' }, '|'],
    ['^|a=x\\\\y|b=x\\|y|c=3', { 5: '^', a: 'x\\y', b: 'x\\|y', c: '3' }, '|'],
  ]) assert.deepEqual(pairs(text, delim), want, text);
  assert.equal(get('x = LEEF(l)\ny = x[1]', 'y', { l: 'LEEF:1.0|V\\\\W|P|1|E|a=1' }), 'V\\\\W');
});

test('LEEF() fails on a header shorter than 6 parts, with or without a delimiter', () => {
  // The engine failed 3 to 5 parts as too short and fewer as not LEEF, counting an escaped | as
  // text. Six parts, the last one empty, are read (checked in a lab tenant).
  for (const d of ['', ', "^"']) {
    for (const l of ['LEEF:1.0|ZZ|PS4|1.0|100', 'LEEF:1.0|ZZ|PS4|1.0', 'LEEF:1.0|ZZ|PS4', 'LEEF:1.0||', 'zzps5 LEEF:1.0|V|', 'LEEF:1.0|ZZ|P\\|S4|1.0|100']) {
      assert.throws(() => run(`x = LEEF(l${d})`, { l }), /message isn't in CEF\/LEEF format \(header too short\)/, l);
    }
    for (const l of ['LEEF:1.0|ZZ', 'LEEF:1.0', 'zzps5 LEEF:']) assert.throws(() => run(`x = LEEF(l${d})`, { l }), /message is not in LEEF format/, l);
    assert.equal(get(`x = STRING(LEEF(l${d}))`, 'x', { l: 'LEEF:1.0|ZZ|PS4|1.0|100|' }), '{"0":"LEEF:1.0","1":"ZZ","2":"PS4","3":"1.0","4":"100"}');
    assert.equal(get(`x = STRING(LEEF(l${d}))`, 'x', { l: 'LEEF:1.0|||||' }), '{"0":"LEEF:1.0","1":"","2":"","3":"","4":""}');
  }
});

test('LEEF() reads a value that starts with a quote the way CEF() does, as the engine does', () => {
  // What the engine gave in a lab tenant for LEEF:1.0|V|P|1|E| and each text, without the header
  // fields 0 to 4. A value that starts with a quote runs at least to the next unescaped quote, so
  // delimiters and key= inside the quotes don't end it, and a key after it starts past that quote.
  // When the value also ends with a quote, the first and last quote go. With no closing quote the
  // value runs to the end. Header fields keep their quotes.
  const pairs = (text, delim) => {
    const o = JSON.parse(get(`x = STRING(LEEF(l${delim ? `, "${delim}"` : ''}))`, 'x', { l: `LEEF:1.0|V|P|1|E|${text}` }));
    for (const k of ['0', '1', '2', '3', '4']) delete o[k];
    return o;
  };
  for (const [text, want, delim] of [
    ["a=\"x y\"\tb=2", { "a": "x y", "b": "2" }],
    ["a=\"x\tb=2\"\tc=3", { "a": "x\tb=2", "c": "3" }],
    ["a=\"x\" y\tb=2", { "a": "\"x\" y", "b": "2" }],
    ["a=\"\"\tb=2", { "a": "", "b": "2" }],
    ["a=\"\tb=2", { "a": "\"\tb=2" }],
    ["a=\"x\tb=2", { "a": "\"x\tb=2" }],
    ["a=\\\"x\\\"\tb=2", { "a": "\"x\"", "b": "2" }],
    ["a=\"x\\\"y\"\tb=2", { "a": "x\"y", "b": "2" }],
    ["a=\"x\\\\\"\tb=2", { "a": "x\\", "b": "2" }],
    ["a=\"x\\\"\tb=2", { "a": "\"x\"\tb=2" }],
    ["a=\"a b\" c \"d e\"\tb=2", { "a": "a b\" c \"d e", "b": "2" }],
    ["a=\"x\"\tb=\"y\"", { "a": "x", "b": "y" }],
    ["a=x\"y\"\tb=2", { "a": "x\"y\"", "b": "2" }],
    ["a=\"x=y\"\tb=2", { "a": "x=y", "b": "2" }],
    ["a=\"x\"y\"\tb=2", { "a": "x\"y", "b": "2" }],
    ["\"a\"=1\tb=2", { "\"a\"": "1", "b": "2" }],
    ["a=\"x\"\t\tb=2", { "a": "x", "b": "2" }],
    ["a= \"x\"\tb=2", { "a": " \"x\"", "b": "2" }],
    ["a=\"x\\=y\"\tb=2", { "a": "x=y", "b": "2" }],
    ["a='x y'\tb=2", { "a": "'x y'", "b": "2" }],
    ["a=\"x\tb=2\tc=\"y\"", { "a": "x\tb=2\tc=\"y" }],
    ["a=\"x\"", { "a": "x" }],
    ["a=\" \"\tb=2", { "a": " ", "b": "2" }],
    ["a=\"\t\"\tb=2", { "a": "\t", "b": "2" }],
    ["a=\"x\" \tb=2", { "a": "\"x\" ", "b": "2" }],
    ["a=\"x\"y\tb=\"z", { "a": "\"x\"y", "b": "\"z" }],
    ["a=\"x\ty\"b=2", { "a": "\"x\ty\"b=2" }],
    [" a=\"x\tb=2\"\tc=3", { "a": "x\tb=2", "c": "3" }],
    ["a=\"x\"\tb", { "a": "\"x\"\tb" }],
    ["a=\"x^b=2\"^c=3", { "a": "\"x^b=2\"^c=3" }],
    ["a=\"x|y\"\tb=2", { "5": "a=\"x", "y\"\tb": "2" }],
    ["^|a=\"x^b=2\"^c=3", { "5": "^", "a": "x^b=2", "c": "3" }],
    ["^|a=\"x\"^y^b=2", { "5": "^", "a": "\"x\"^y", "b": "2" }],
    ["^|a=\"x\"^y\"^b=2", { "5": "^", "a": "x\"^y", "b": "2" }],
    ["^|a=\"x\" ^b=2", { "5": "^", "a": "\"x\" ", "b": "2" }],
    ["^|a=\"\"^b=2", { "5": "^", "a": "", "b": "2" }],
    ["^|a=\"^\"^b=2", { "5": "^", "a": "^", "b": "2" }],
    ["^|a=\"x^y\"", { "5": "^", "a": "x^y" }],
    ["^|^a=\"x\"^b=2", { "5": "^", "^a": "x", "b": "2" }],
    ["^|a=1^b=\"x^c=3\"^d=4", { "5": "^", "a": "1", "b": "x^c=3", "d": "4" }],
    ["^|a=\"x^b=2^c=\"y\"^d=4", { "5": "^", "a": "x^b=2^c=\"y", "d": "4" }],
    ["^|x^a=\"q^b=1\"^c=2", { "5": "^", "a": "q^b=1", "c": "2" }],
    ["^|a=\"x\"^^b=2", { "5": "^", "a": "x", "b": "2" }],
    ["^|a=\"x^y\"b=2", { "5": "^", "a": "\"x^y\"b=2" }],
    ["^|a=\"x\"=y^b=2", { "5": "^", "a": "\"x\"=y", "b": "2" }],
    ["^|=\"x^y\"^b=2", { "": "x^y", "5": "^", "b": "2" }],
    ["^|a=\"\"x\"^b=2", { "5": "^", "a": "\"x", "b": "2" }],
    ["^|a=\"x\\=y^b=2\"^c=3", { "5": "^", "a": "x=y^b=2", "c": "3" }],
    ["^|a=1^b=\"x", { "5": "^", "a": "1", "b": "\"x" }],
    ["^|a=\"x\"^b", { "5": "^", "a": "\"x\"^b" }],
    [" a=\"x\tb=2\"\tc=3", { "a": "\"x\tb=2\"\tc=3" }, '^'],
    ["a=\"x^b=2\"^c=3", { "a": "x^b=2", "c": "3" }, '^'],
    ["^|a=\"x\"=y^b=2", { "5": "^", "a": "\"x\"=y^b=2" }, 'xy'],
    ["^|=\"x^y\"^b=2", { "": "\"x^y\"^b=2", "5": "^" }, 'xy'],
    ["^|a=\"\"x\"^b=2", { "\"^b": "2", "5": "^", "a": "" }, 'xy'],
    ["^|a=\"x\\=y^b=2\"^c=3", { "5": "^", "a": "\"x=y^b=2\"^c=3" }, 'xy'],
    ["^|a=1^b=\"x", { "5": "^", "a": "1^b=\"x" }, 'xy'],
  ]) assert.deepEqual(pairs(text, delim), want, `${delim ?? ''} ${text}`);
  assert.equal(get('x = LEEF(l)\ny = x[1]', 'y', { l: 'LEEF:1.0|"V"|P|1|E|a=1' }), '"V"');
  // A CEF line read with a delimiter has its quoted values read the same way.
  const cef = (text) => {
    const o = JSON.parse(get('x = STRING(LEEF(l, "^"))', 'x', { l: `CEF:0|V|P|1|100|N|5|${text}` }));
    for (const k of ['0', '1', '2', '3', '4', '5', '6']) delete o[k];
    return o;
  };
  assert.deepEqual(cef('a="x^b=2"^c=3'), { a: 'x^b=2', c: '3' });
  assert.deepEqual(cef('a=1 b=2^c="x y"^d="q^e=5'), { a: '1 b=2', c: 'x y', d: '"q^e=5' });
});

test('LEEF() resolves the labels CEF() does, unless a key or a header field has the name', () => {
  // What the engine gave in a lab tenant for LEEF:1.0|V|P|1|E| and each text, without the header
  // fields 0 to 4. A cs, cn, flexString or flexNumber key's label becomes a key with its value,
  // the label after the key or before it, unless a key or a header field already has that name. A
  // later label replaces an earlier one, and the first of two keys with the same label wins.
  const pairs = (text) => {
    const o = JSON.parse(get('x = STRING(LEEF(l))', 'x', { l: `LEEF:1.0|V|P|1|E|${text}` }));
    for (const k of ['0', '1', '2', '3', '4']) delete o[k];
    return o;
  };
  for (const [text, want] of [
    ["cs1=v\tcs1Label=Lab", { "Lab": "v", "cs1": "v", "cs1Label": "Lab" }],
    ["cs1Label=Lab\tcs1=v", { "Lab": "v", "cs1": "v", "cs1Label": "Lab" }],
    ["cn1=5\tcn1Label=Count\tflexString1=fs\tflexString1Label=FS\tflexNumber1=7\tflexNumber1Label=FN", { "Count": "5", "FN": "7", "FS": "fs", "cn1": "5", "cn1Label": "Count", "flexNumber1": "7", "flexNumber1Label": "FN", "flexString1": "fs", "flexString1Label": "FS" }],
    ["cfp1=1.5\tcfp1Label=FP\tc6a1=x\tc6a1Label=A6\tdeviceCustomDate1=x\tdeviceCustomDate1Label=DD\tflexDate1=y\tflexDate1Label=FD", { "c6a1": "x", "c6a1Label": "A6", "cfp1": "1.5", "cfp1Label": "FP", "deviceCustomDate1": "x", "deviceCustomDate1Label": "DD", "flexDate1": "y", "flexDate1Label": "FD" }],
    ["deviceCustomString1=z\tdeviceCustomString1Label=DCS", { "deviceCustomString1": "z", "deviceCustomString1Label": "DCS" }],
    ["cs1=v\tcs1Label=a\ta=1", { "a": "1", "cs1": "v", "cs1Label": "a" }],
    ["a=1\tcs1=v\tcs1Label=a", { "a": "1", "cs1": "v", "cs1Label": "a" }],
    ["cs1Label=Lab", { "cs1Label": "Lab" }],
    ["cs1=\tcs1Label=Lab", { "cs1Label": "Lab" }],
    ["cs1=a\tcs1Label=L\tcs2=b\tcs2Label=L", { "L": "a", "cs1": "a", "cs1Label": "L", "cs2": "b", "cs2Label": "L" }],
    ["cs1=a\tcs1Label=cs2\tcs2=b", { "cs1": "a", "cs1Label": "cs2", "cs2": "b" }],
    ["cs10=x\tcs10Label=Ten\tcs0=y\tcs0Label=Zero", { "Ten": "x", "Zero": "y", "cs0": "y", "cs0Label": "Zero", "cs10": "x", "cs10Label": "Ten" }],
    ["cs1=\"a b\"\tcs1Label=\"Server Type\"", { "Server Type": "a b", "cs1": "a b", "cs1Label": "Server Type" }],
    ["cs1=v\tcs1Label=", { "cs1": "v" }],
    ["cs1=v\tcs1Label=0", { "cs1": "v", "cs1Label": "0" }],
    ["cs1=v\tcs1Label=4", { "cs1": "v", "cs1Label": "4" }],
    ["cs1=v\tcs1Label=5", { "5": "v", "cs1": "v", "cs1Label": "5" }],
    ["cs2=w\tcs2Label=1", { "cs2": "w", "cs2Label": "1" }],
    ["CS1=v\tCS1Label=Lab", { "CS1": "v", "CS1Label": "Lab" }],
    ["cs1=v\tcs1label=Lab", { "cs1": "v", "cs1label": "Lab" }],
    ["cs1=x y\tcs1Label=Lab Two", { "Lab Two": "x y", "cs1": "x y", "cs1Label": "Lab Two" }],
    ["cs1=v\tcs1Label=Lab\tcs1Label=Other", { "Other": "v", "cs1": "v", "cs1Label": "Other" }],
    ["cs1=v\tcs1Label=cs1Label", { "cs1": "v", "cs1Label": "cs1Label" }],
    ["cs1=v\tcs1Label=cs1", { "cs1": "v", "cs1Label": "cs1" }],
    ["^|cs1Label=Lab^cs1=v", { "5": "^", "Lab": "v", "cs1": "v", "cs1Label": "Lab" }],
    ["^|cs1=x y^cs1Label=Lab Two", { "5": "^", "Lab Two": "x y", "cs1": "x y", "cs1Label": "Lab Two" }],
    ["^|cs1=v^cs1Label=5", { "5": "^", "cs1": "v", "cs1Label": "5" }],
    ["^|cs1=v^cs1Label=6", { "5": "^", "6": "v", "cs1": "v", "cs1Label": "6" }],
  ]) assert.deepEqual(pairs(text), want, text);
  assert.equal(get('x = STRING(LEEF(l))', 'x', { l: 'LEEF:2.0|V|P|1|E|^|cs1=v^cs1Label=Lab' }), '{"0":"LEEF:2.0","1":"V","2":"P","3":"1","4":"E","5":"^","Lab":"v","cs1":"v","cs1Label":"Lab"}');
  // CEF() doesn't give a label a header field's name either.
  const cef = (head, text) => JSON.parse(get('x = STRING(CEF(l))', 'x', { l: `${head}|${text}` }));
  assert.deepEqual(cef('CEF:0|V|P|1|100|N|5', 'cs1=v cs1Label=0'), { 0: 'CEF:0', 1: 'V', 2: 'P', 3: '1', 4: '100', 5: 'N', 6: '5', cs1: 'v', cs1Label: '0' });
  assert.deepEqual(cef('CEF:0|V|P|1|100|N|5', 'cs1=v cs1Label=6'), { 0: 'CEF:0', 1: 'V', 2: 'P', 3: '1', 4: '100', 5: 'N', 6: '5', cs1: 'v', cs1Label: '6' });
  assert.deepEqual(cef('CEF:0|V|P|1|100|N|5', 'cs1=v cs1Label=7'), { 0: 'CEF:0', 1: 'V', 2: 'P', 3: '1', 4: '100', 5: 'N', 6: '5', 7: 'v', cs1: 'v', cs1Label: '7' });
  assert.deepEqual(cef('CEF:0|V|P|1|100|N', 'cs1=v cs1Label=5'), { 0: 'CEF:0', 1: 'V', 2: 'P', 3: '1', 4: '100', 5: 'N', cs1: 'v', cs1Label: '5' });
  assert.deepEqual(cef('CEF:0|V|P|1|100|N', 'cs1=v cs1Label=6'), { 0: 'CEF:0', 1: 'V', 2: 'P', 3: '1', 4: '100', 5: 'N', 6: 'v', cs1: 'v', cs1Label: '6' });
});

test('CEF() and LEEF() read the first header whose version is digits, dots and spaces', () => {
  // The engine failed each of these as not LEEF, with either function, and read the others. Only
  // digits, dots, a space, a tab, \n, \f and \r count, and a header that isn't one is passed over
  // for a later one (checked in a lab tenant).
  for (const v of ['', 'x', 'a', 'X', '1.0x', 'x1', '1x', '-1', '1,0', 'v1', '_', '+', '1e3', '\u00e9', '\v', '\u00a0', '\u2003', '\u0085', '\u0663']) {
    for (const fn of ['LEEF', 'CEF']) {
      assert.throws(() => run(`x = ${fn}(l)`, { l: `LEEF:${v}|V|P|1|E|a=1` }), /message is not in LEEF format/, `${fn} LEEF:${v}|`);
      assert.throws(() => run(`x = ${fn}(l)`, { l: `CEF:${v}|V|P|1|100|N|5|a=1` }), /message is not in LEEF format/, `${fn} CEF:${v}|`);
    }
  }
  for (const l of ['LEEF:1.0\\|V|P|1|E|a=1', 'CEF:0\\|V|P|1|100|N|5|a=1']) {
    for (const fn of ['LEEF', 'CEF']) assert.throws(() => run(`x = ${fn}(l)`, { l }), /message is not in LEEF format/, `${fn} ${l}`);
  }
  for (const v of ['1', '2', '3.0', '0', '9.9', '01', '1.0.0', ' 1', '  ', '\t', '.', '1 ', '\r', '\f', '\n', '1\n0']) {
    for (const fn of ['LEEF', 'CEF']) {
      assert.equal(get(`x = STRING(${fn}(l))`, 'x', { l: `LEEF:${v}|V|P|1|E|a=1` }), JSON.stringify({ 0: `LEEF:${v}`, 1: 'V', 2: 'P', 3: '1', 4: 'E', a: '1' }), `${fn} LEEF:${v}|`);
      assert.equal(get(`x = STRING(${fn}(l))`, 'x', { l: `CEF:${v}|V|P|1|100|N|5|a=1` }), JSON.stringify({ 0: `CEF:${v}`, 1: 'V', 2: 'P', 3: '1', 4: '100', 5: 'N', 6: '5', a: '1' }), `${fn} CEF:${v}|`);
    }
  }
  for (const [l, want] of [
    ['zzps5 LEEF:x|V LEEF:1.0|V|P|1|E|a=1', { a: '1' }],
    ['zzps5 LEEF:|V|P|1|E|a=1 LEEF:1.0|V|P|1|E|b=2', { b: '2' }],
    ['zzps5 LEEF:x|V|P|1|E|a=1\tb=LEEF:1.0|V|P|1|E|c=3', { c: '3' }],
    ['zzps5 CEF:x|V|P|1|100|N|5|a=1 LEEF:1.0|V|P|1|E|b=2', { b: '2' }],
    ['zzps5 CEF:|V LEEF:1.0|V|P|1|E|b=2', { b: '2' }],
    ['zzps5 LEEF:x|V|P|1|E|a=1 CEF:0|V|P|1|100|N|5|c=3', { 5: 'N', 6: '5', c: '3' }],
    ['zzps5 CEF:x|V CEF:0|V|P|1|100|N|5|c=3', { 5: 'N', 6: '5', c: '3' }],
    ['zzps5 LEEF:x|V LEEF:|V CEF:0|V|P|1|100|N|5|c=3', { 5: 'N', 6: '5', c: '3' }],
  ]) {
    for (const fn of ['LEEF', 'CEF']) {
      const o = JSON.parse(get(`x = STRING(${fn}(l))`, 'x', { l }));
      for (const k of ['0', '1', '2', '3', '4']) delete o[k];
      assert.deepEqual(o, want, `${fn} ${l}`);
    }
  }
});

test('LEEF() with an empty or NULL delimiter fails the event, whatever the text', () => {
  // The engine failed every line with "LEEF delimiter override cannot be empty", LEEF(NULL, "")
  // and text with no LEEF: included, and read a space as a delimiter (checked in a lab tenant).
  const lines = ['LEEF:1.0|V|P|1|E|a=1\tb=2', 'LEEF:1.0|V|P|1|E|^|a=1^b=2', 'CEF:0|V|P|1|100|N|5|a=1 b=2', 'zzps5 a', 'LEEF:1.0|V|P'];
  for (const l of lines) {
    for (const script of ['x = LEEF(l, "")', 'd = ""\nx = LEEF(l, d)', 'x = LEEF(l, NULL)', 'm = l|NOPEZZ(x)\nx = LEEF(l, m[1])', 'x = LEEF(NULL, "")']) {
      assert.throws(() => run(script, { l }), /LEEF delimiter override cannot be empty/, `${script} ${l}`);
    }
  }
  assert.equal(get('x = STRING(LEEF(l, " "))', 'x', { l: lines[0] }), '{"0":"LEEF:1.0","1":"V","2":"P","3":"1","4":"E","a":"1\\tb=2"}');
  assert.equal(get('x = STRING(LEEF(l, " "))', 'x', { l: lines[1] }), '{"0":"LEEF:1.0","1":"V","2":"P","3":"1","4":"E","5":"^","a":"1^b=2"}');
  assert.equal(get('x = STRING(LEEF(l, " "))', 'x', { l: lines[2] }), '{"0":"CEF:0","1":"V","2":"P","3":"1","4":"100","5":"N","6":"5","a":"1","b":"2"}');
  assert.throws(() => run('x = LEEF(l, " ")', { l: lines[3] }), /message is not in LEEF format/);
  assert.throws(() => run('x = LEEF(l, " ")', { l: lines[4] }), /message isn't in CEF\/LEEF format \(header too short\)/);
});

test('CEF() reads text whose LEEF: comes first as LEEF, as LEEF() does', () => {
  // What the engine gave with CEF() in a lab tenant, or null where it failed the event.
  for (const [l, want] of [
    ["LEEF:1.0|V|P|1|E|a=1\tb=2", { "0": "LEEF:1.0", "1": "V", "2": "P", "3": "1", "4": "E", "a": "1", "b": "2" }],
    ["zzps5 x LEEF:1.0|V|P|1|E|a=1\tb=CEF:0|V|P|1|100|N|5|c=3", { "0": "LEEF:1.0", "1": "V", "2": "P", "3": "1", "4": "E", "5": "a=1\tb=CEF:0", "V|P|1|100|N|5|c": "3" }],
    ["LEEF:2.0|V|P|1|E|^|a=1^b=2", { "0": "LEEF:2.0", "1": "V", "2": "P", "3": "1", "4": "E", "5": "^", "a": "1", "b": "2" }],
    ["LEEF:1.0|V|P|1|E|a=1 b=2", { "0": "LEEF:1.0", "1": "V", "2": "P", "3": "1", "4": "E", "a": "1 b=2" }],
    ["LEEF:1.0|V|P|1|E|cs1=v\tcs1Label=Lab", { "0": "LEEF:1.0", "1": "V", "2": "P", "3": "1", "4": "E", "Lab": "v", "cs1": "v", "cs1Label": "Lab" }],
    ["LEEF:1.0|V|P|1|E|a=\"x y\"\tb=2", { "0": "LEEF:1.0", "1": "V", "2": "P", "3": "1", "4": "E", "a": "x y", "b": "2" }],
    ["LEEF:1.0|V|P|1|E|a=x\\=y\tb=x\\\\y", { "0": "LEEF:1.0", "1": "V", "2": "P", "3": "1", "4": "E", "a": "x=y", "b": "x\\y" }],
    ["LEEF:1.0|V|P|1|E", null],
    ["LEEF:1.0|V|P|1|E|", { "0": "LEEF:1.0", "1": "V", "2": "P", "3": "1", "4": "E" }],
    ["LEEF:1.0|ZZ", null],
    ["LEEF:1.0|IBM|Guardium|12.0|Login failures|ruleID=20026|ruleDesc=x|severity=INFO", { "0": "LEEF:1.0", "1": "IBM", "2": "Guardium", "3": "12.0", "4": "Login failures", "5": "ruleID=20026", "ity": "INFO", "ruleDesc": "x|seve" }],
    ["zzps5 LEEF:x|V|P|1|E|a=1 CEF:0|V|P|1|100|N|5|c=3", { "0": "CEF:0", "1": "V", "2": "P", "3": "1", "4": "100", "5": "N", "6": "5", "c": "3" }],
    ["CEF:0|V|P|1|100|N|5|c=3 m=LEEF:1.0|V|P|1|E|a=1", { "0": "CEF:0", "1": "V", "2": "P", "3": "1", "4": "100", "5": "N", "6": "5", "c": "3", "m": "LEEF:1.0|V|P|1|E|a=1" }],
    ["zzps5 LEEF: |V|P|1|E|a=1", { "0": "LEEF: ", "1": "V", "2": "P", "3": "1", "4": "E", "a": "1" }],
    ["LEEF:1.0|V|P|1|E|^|a=1^b=2", { "0": "LEEF:1.0", "1": "V", "2": "P", "3": "1", "4": "E", "5": "^", "a": "1", "b": "2" }],
    ["zzps5 leef:1.0|V|P|1|E|a=1", null],
  ]) {
    if (want === null) assert.throws(() => run('x = CEF(l)', { l }), /message (is not in LEEF format|isn't in CEF\/LEEF format \(header too short\))/, l);
    else assert.deepEqual(JSON.parse(get('x = STRING(CEF(l))', 'x', { l })), want, l);
  }
  assert.throws(() => run('x = CEF(l)', { l: 'LEEF:1.0|V|P|1|E' }), /message isn't in CEF\/LEEF format \(header too short\)/);
  assert.throws(() => run('x = CEF(l)', { l: 'LEEF:1.0|ZZ' }), /message is not in LEEF format/);
});

test('DATETIME() with TRUE drops the fractional seconds, whatever the layout', () => {
  // What the engine returned in a lab tenant, in microseconds. TRUE also picks the year.
  const usec = (expr) => toPlain(execute(`t = ${expr}\nx = STRING(t + 0)`, {}, { now: '2026-10-14T20:00:00Z' }).vars.get('x'));
  const v = '"10/13-22:21:09.461230"';
  for (const [expr, want] of [
    [`DATETIME(${v}, "01/02-15:04:05.999999", TRUE)`, '1791930069000000'],
    [`DATETIME(${v}, "01/02-15:04:05.000000", TRUE)`, '1791930069000000'],
    ['DATETIME("2026/10/13-22:21:09.461230", "2006/01/02-15:04:05.999999", TRUE)', '1791930069000000'],
    ['DATETIME("2026-10-13T22:21:09.461230Z", "2006-01-02T15:04:05Z07:00", TRUE)', '1791930069000000'],
    ['DATETIME("Oct 13 22:21:09.461230", "Jan _2 15:04:05", TRUE)', '1791930069000000'],
    ['DATETIME("Oct 13 22:21:09.461230", "Jan _2 15:04:05.999999", TRUE)', '1791930069000000'],
    ['DATETIME("Oct 13 22:21:09.461230 +1100", "Jan _2 15:04:05.999999 -0700", TRUE)', '1791890469000000'],
    ['DATETIME("Oct 13 22:21:09.461230", "Jan _2 15:04:05.999999", "yes")', '1791930069000000'],
    ['DATETIME("Oct 13 22:21:09.461230", "Jan _2 15:04:05.999999", 1)', '1791930069000000'],
    // Without TRUE, or with a value that isn't true, the fraction stays.
    ['DATETIME("2026/10/13-22:21:09.461230", "2006/01/02-15:04:05.999999")', '1791930069461230'],
    [`DATETIME(${v}, "01/02-15:04:05.999999")`, '-62142428330538768'],
    [`DATETIME(${v}, "01/02-15:04:05.000000")`, '-62142428330538768'],
    [`DATETIME(${v}, "01/02-15:04:05.999999", FALSE)`, '-62142428330538768'],
    [`DATETIME(${v}, "01/02-15:04:05.999999", "false")`, '-62142428330538768'],
    [`DATETIME(${v}, "01/02-15:04:05.999999", 0)`, '-62142428330538768'],
  ]) assert.equal(usec(expr), want, expr);
});

test('DATETIME() with TRUE sets the latest year no more than 48 hours ahead, whatever the value holds', () => {
  // What the engine returned in a lab tenant, as Go's time String() and in microseconds.
  const at = (now) => (expr) => {
    const vars = execute(`t = ${expr}\nx = STRING(t)\nu = STRING(t + 0)`, {}, { now }).vars;
    return `${vars.get('x')}|${vars.get('u')}`;
  };
  const read = at('2026-10-14T20:46:20Z');
  for (const [expr, want] of [
    ['DATETIME("2019/10/13-22:21:09", "2006/01/02-15:04:05", TRUE)', '2026-10-13 22:21:09 +0000 UTC|1791930069000000'],
    ['DATETIME("2030/10/13-22:21:09", "2006/01/02-15:04:05", TRUE)', '2026-10-13 22:21:09 +0000 UTC|1791930069000000'],
    ['DATETIME("99/10/13-22:21:09", "06/01/02-15:04:05", TRUE)', '2026-10-13 22:21:09 +0000 UTC|1791930069000000'],
    ['DATETIME("19/10/13-22:21:09", "06/01/02-15:04:05", TRUE)', '2026-10-13 22:21:09 +0000 UTC|1791930069000000'],
    ['DATETIME("0000/10/13-22:21:09", "2006/01/02-15:04:05", TRUE)', '2026-10-13 22:21:09 +0000 UTC|1791930069000000'],
    ['DATETIME("Oct 13 2019 22:21:09", "Jan _2 2006 15:04:05", TRUE)', '2026-10-13 22:21:09 +0000 UTC|1791930069000000'],
    ['DATETIME("2019/10/13-22:21:09", "2006/01/02-15:04:05", "yes")', '2026-10-13 22:21:09 +0000 UTC|1791930069000000'],
    // The month, day, time and zone stay as the value has them.
    ['DATETIME("2019-10-13T22:21:09+11:00", "2006-01-02T15:04:05Z07:00", TRUE)', '2026-10-13 22:21:09 +1100 +1100|1791890469000000'],
    ['DATETIME("2019-10-13T22:21:09.461230+11:00", "2006-01-02T15:04:05.999999Z07:00", TRUE)', '2026-10-13 22:21:09 +1100 +1100|1791890469000000'],
    ['DATETIME("2020-01-01T02:00:00+05:00", "2006-01-02T15:04:05Z07:00", TRUE)', '2026-01-01 02:00:00 +0500 +0500|1767214800000000'],
    ['DATETIME("2019-10-13 22:21:09 AEST", "2006-01-02 15:04:05 MST", TRUE)', '2026-10-13 22:21:09 +0000 AEST|1791930069000000'],
    // A day of the year is read in the value's year: day 287 of 2024 is Oct 13, and so is day 287
    // of year 0, which Go reads when the layout has no year.
    ['DATETIME("2024 287 22:21:09", "2006 002 15:04:05", TRUE)', '2026-10-13 22:21:09 +0000 UTC|1791930069000000'],
    ['DATETIME("287 22:21:09", "002 15:04:05", TRUE)', '2026-10-13 22:21:09 +0000 UTC|1791930069000000'],
    // A day the value's own year doesn't have still fails, so DATETIME gives NULL.
    ['DATETIME("2025/02/29-10:00:00", "2006/01/02-15:04:05", TRUE)', '|0'],
    // Feb 29 becomes Mar 1 in a year that has none, with or without a year in the layout.
    ['DATETIME("2024/02/29-10:00:00", "2006/01/02-15:04:05", TRUE)', '2026-03-01 10:00:00 +0000 UTC|1772359200000000'],
    ['DATETIME("Feb 29 10:00:00", "Jan _2 15:04:05", TRUE)', '2026-03-01 10:00:00 +0000 UTC|1772359200000000'],
    // More than 48 hours ahead this year means the year before.
    ['DATETIME("2019/12/31-22:21:09", "2006/01/02-15:04:05", TRUE)', '2025-12-31 22:21:09 +0000 UTC|1767219669000000'],
    ['DATETIME("Dec 31 22:21:09", "Jan _2 15:04:05", TRUE)', '2025-12-31 22:21:09 +0000 UTC|1767219669000000'],
    ['DATETIME("2019-12-31T23:30:00-05:00", "2006-01-02T15:04:05Z07:00", TRUE)', '2025-12-31 23:30:00 -0500 -0500|1767241800000000'],
    ['DATETIME("2019/10/20-22:21:09", "2006/01/02-15:04:05", TRUE)', '2025-10-20 22:21:09 +0000 UTC|1760998869000000'],
    ['DATETIME("Oct 20 22:21:09", "Jan _2 15:04:05", TRUE)', '2025-10-20 22:21:09 +0000 UTC|1760998869000000'],
    // Without TRUE the year stays.
    ['DATETIME("2019/10/13-22:21:09", "2006/01/02-15:04:05", FALSE)', '2019-10-13 22:21:09 +0000 UTC|1571005269000000'],
  ]) assert.equal(read(expr), want, expr);
  // The 48 hours run from the moment Run Test ran, compared as instants, so the zone counts.
  const edge = at('2026-10-14T20:49:02Z');
  for (const [expr, want] of [
    ['DATETIME("2019-10-16T20:44:02Z", "2006-01-02T15:04:05Z07:00", TRUE)', '2026-10-16 20:44:02 +0000 UTC|1792183442000000'],
    ['DATETIME("2019-10-16T20:54:02Z", "2006-01-02T15:04:05Z07:00", TRUE)', '2025-10-16 20:54:02 +0000 UTC|1760648042000000'],
    ['DATETIME("2019-10-17T05:49:02+10:00", "2006-01-02T15:04:05Z07:00", TRUE)', '2026-10-17 05:49:02 +1000 +1000|1792180142000000'],
    ['DATETIME("2019-10-16T11:49:02-10:00", "2006-01-02T15:04:05Z07:00", TRUE)', '2025-10-16 11:49:02 -1000 -1000|1760651342000000'],
    ['DATETIME("Oct 17 05:49:02 +1000", "Jan _2 15:04:05 -0700", TRUE)', '2026-10-17 05:49:02 +1000 +1000|1792180142000000'],
    ['DATETIME("Oct 16 11:49:02 -1000", "Jan _2 15:04:05 -0700", TRUE)', '2025-10-16 11:49:02 -1000 -1000|1760651342000000'],
  ]) assert.equal(edge(expr), want, expr);
  // The root parser reads a plain BSD syslog header time the same way.
  const root = (line, now) => new Map(rootVars(line, now)).get('eventTimeUsec$').usec;
  assert.equal(root('Oct 15 21:48:01 zzhost ZZPROBER9E root', '2026-10-14T20:48:36Z'), 1792100881000000);
  assert.equal(root('Oct 19 20:48:01 zzhost ZZPROBER9E root', '2026-10-14T20:48:36Z'), 1760906881000000);
});

test('DATETIME() with TRUE takes next year late on Dec 31, in any zone', () => {
  // What the engine returned on 2026-12-31 at 10:11 UTC, when only zones from +14:00 on were in 2027.
  // The current year in UTC would make every Jan 1 here 2026, and the zone's own year all but the two at +14:00.
  const at = (now) => (value, layout) => execute(`t = DATETIME("${value}", "${layout}", TRUE)\nx = STRING(t)`, {}, { now }).vars.get('x');
  const read = at('2026-12-31T10:11:29Z');
  const zone = 'Jan _2 15:04:05 -0700';
  for (const [value, layout, want] of [
    ['Jan  1 00:05:00 +1400', zone, '2027-01-01 00:05:00 +1400 +1400'],
    ['Jan  1 00:05:00 +1300', zone, '2027-01-01 00:05:00 +1300 +1300'],
    ['Jan  1 00:05:00', 'Jan _2 15:04:05', '2027-01-01 00:05:00 +0000 UTC'],
    ['Jan  1 00:05:00 -1200', zone, '2027-01-01 00:05:00 -1200 -1200'],
    ['2019-01-01T00:05:00+14:00', '2006-01-02T15:04:05Z07:00', '2027-01-01 00:05:00 +1400 +1400'],
    ['Dec 31 23:59:59 +1400', zone, '2026-12-31 23:59:59 +1400 +1400'],
    ['Dec 31 23:59:59', 'Jan _2 15:04:05', '2026-12-31 23:59:59 +0000 UTC'],
    ['Dec 31 23:59:59 -1200', zone, '2026-12-31 23:59:59 -1200 -1200'],
  ]) assert.equal(read(value, layout), want, value);
  // 47.9 hours ahead is next year and 48.1 hours ahead is this year, by the instant.
  const edge = at('2026-12-31T10:13:12Z');
  for (const [value, want] of [
    ['Jan  2 10:07:09 +0000', '2027-01-02 10:07:09 +0000 UTC'],
    ['Jan  2 10:19:09 +0000', '2026-01-02 10:19:09 +0000 UTC'],
    ['Jan  3 00:07:09 +1400', '2027-01-03 00:07:09 +1400 +1400'],
    ['Jan  3 00:19:09 +1400', '2026-01-03 00:19:09 +1400 +1400'],
    ['Jan  1 22:07:09 -1200', '2027-01-01 22:07:09 -1200 -1200'],
    ['Jan  1 22:19:09 -1200', '2026-01-01 22:19:09 -1200 -1200'],
  ]) assert.equal(edge(value, zone), want, value);
  // So does a plain BSD syslog header.
  const root = (line) => new Map(rootVars(line, '2026-12-31T10:13:15Z')).get('eventTimeUsec$').usec;
  assert.equal(root('Jan  1 00:05:01 zzhost ZZPROBER13 root'), Date.UTC(2027, 0, 1, 0, 5, 1) * 1000);
  assert.equal(root('Jan  9 12:00:00 zzhost ZZPROBER13 root'), Date.UTC(2026, 0, 9, 12) * 1000);
});

test('DATETIME() reads the zone names Go does, and GMT+3 as UTC shown at +3', () => {
  // What the engine returned, 2026-12-31.
  const read = (zone) => get(`x = STRING(DATETIME("2026-10-13 22:21:09 ${zone}", "2006-01-02 15:04:05 MST"))`, 'x');
  for (const [zone, want] of [
    ['GMT+3', '2026-10-14 01:21:09 +0300 GMT+3'],
    ['GMT-5', '2026-10-13 17:21:09 -0500 GMT-5'],
    ['GMT+0', '2026-10-13 22:21:09 +0000 GMT+0'],
    ['GMT', '2026-10-13 22:21:09 +0000 GMT'],
    ['AEDT', '2026-10-13 22:21:09 +0000 AEDT'],
    ['ACWST', '2026-10-13 22:21:09 +0000 ACWST'],
    ['ChST', '2026-10-13 22:21:09 +0000 ChST'],
    ['-03', '2026-10-13 22:21:09 +0000 -03'],
    ...['GMT+24', 'ABCD', 'ABCDEF', 'AB', 'aest', '+0530', '+24'].map((z) => [z, '']),
  ]) assert.equal(read(zone), want, zone);
  // A numeric offset beside the name wins.
  assert.equal(get('x = STRING(DATETIME("2026-10-13 22:21:09 +0300 GMT+3", "2006-01-02 15:04:05 -0700 MST"))', 'x'), '2026-10-13 22:21:09 +0300 GMT+3');
  // A time in year 0 keeps its microseconds as text.
  assert.equal(get('x = STRING(DATETIME("10/13-22:21:09.461230", "01/02-15:04:05.999999"))', 'x'), '0000-10-13 22:21:09.46123 +0000 UTC');
});

test('STRING() of a DATETIME value with a numeric zone writes the offset again as the zone name', () => {
  // What the engine returned in a lab tenant, as Go's time String() and in microseconds. A zero
  // offset and Z both read as UTC, and a zone abbreviation keeps its name.
  for (const [expr, want] of [
    ['DATETIME("2026-10-13T22:21:09+11:00", "2006-01-02T15:04:05Z07:00")', '2026-10-13 22:21:09 +1100 +1100|1791890469000000'],
    ['DATETIME("2026-10-13T22:21:09-05:30", "2006-01-02T15:04:05Z07:00")', '2026-10-13 22:21:09 -0530 -0530|1791949869000000'],
    ['DATETIME("2026-10-13T22:21:09+00:00", "2006-01-02T15:04:05Z07:00")', '2026-10-13 22:21:09 +0000 UTC|1791930069000000'],
    ['DATETIME("2026-10-13T22:21:09Z", "2006-01-02T15:04:05Z07:00")', '2026-10-13 22:21:09 +0000 UTC|1791930069000000'],
    ['DATETIME("Oct 13 22:21:09 +1000", "Jan _2 15:04:05 -0700")', '0000-10-13 22:21:09 +1000 +1000|-62142464331000000'],
    ['DATETIME("2026-10-13 22:21:09 -0800", "2006-01-02 15:04:05 -0700")', '2026-10-13 22:21:09 -0800 -0800|1791958869000000'],
    ['DATETIME("2026-10-13 22:21:09 AEST", "2006-01-02 15:04:05 MST")', '2026-10-13 22:21:09 +0000 AEST|1791930069000000'],
    ['DATETIME("2026-10-13T22:21:09.5+11:00", "2006-01-02T15:04:05.999Z07:00")', '2026-10-13 22:21:09.5 +1100 +1100|1791890469500000'],
  ]) {
    const v = run(`t = ${expr}\nx = STRING(t)\nu = STRING(t + 0)`);
    assert.equal(`${v.get('x')}|${v.get('u')}`, want, expr);
  }
});

test('DATETIME keeps a numeric offset next to a zone name, and a UTC zone name wins over the offset', () => {
  // What the engine gave in a lab tenant (round 11 probe Z1): STRING() and the microseconds.
  for (const [value, layout, text, usec] of [
    ['2026-10-13 22:21:09 -0700 MST', '2006-01-02 15:04:05 -0700 MST', '2026-10-13 22:21:09 -0700 MST', 1791955269000000],
    ['2026-10-13 22:21:09 +1000 AEST', '2006-01-02 15:04:05 -0700 MST', '2026-10-13 22:21:09 +1000 AEST', 1791894069000000],
    ['2026-10-13 22:21:09 MST -0700', '2006-01-02 15:04:05 MST -0700', '2026-10-13 22:21:09 -0700 MST', 1791955269000000],
    ['2026-10-13 22:21:09 -0700 UTC', '2006-01-02 15:04:05 -0700 MST', '2026-10-13 22:21:09 +0000 UTC', 1791930069000000],
    ['2026-10-13 22:21:09 -0700', '2006-01-02 15:04:05 -0700', '2026-10-13 22:21:09 -0700 -0700', 1791955269000000],
    ['2026-10-13 22:21:09 MST', '2006-01-02 15:04:05 MST', '2026-10-13 22:21:09 +0000 MST', 1791930069000000],
    ['2026-10-13T22:21:09+05:30 IST', '2006-01-02T15:04:05Z07:00 MST', '2026-10-13 22:21:09 +0530 IST', 1791910269000000],
  ]) {
    const v = run(`t = DATETIME("${value}", "${layout}")\ns = STRING(t)\nu = t + 0`);
    assert.deepEqual([v.get('s'), v.get('u')], [text, usec], value);
  }
});

test('a DATETIME value compares with text that reads as a number, TRUE and FALSE as microseconds, and fails on other text or NULL', () => {
  // What the engine returned in a lab tenant, one comparison per event (round 11 probes C and C2).
  const T = 't = DATETIME("2026-10-13T00:00:00Z", "2006-01-02T15:04:05Z07:00")\n';
  for (const [expr, want] of [
    ['t > "5"', true], ['t < "5"', false], ['t >= "5"', true], ['t <= "5"', false],
    ['t > "1791849600000001"', false], ['t < "1791849600000001"', true], ['t >= "1791849600000001"', false], ['t <= "1791849600000001"', true],
    ['t > TRUE', true], ['t < TRUE', false], ['t >= TRUE', true], ['t <= TRUE', false],
    ['"5" > t', false], ['"1791849600000001" > t', true], ['TRUE > t', false],
  ]) assert.equal(get(`${T}x = ${expr}`, 'x'), want, expr);
  for (const expr of ['t > "abc"', 't < "abc"', 't >= "abc"', 't <= "abc"', 't > NULL', 't < NULL', 't >= NULL', 't <= NULL', '"abc" > t', 'NULL > t']) {
    assert.throws(() => run(`${T}x = ${expr}`), /unable to compare: cannot convert time to string/, expr);
  }
  // TRUE is 1 and FALSE is 0: t is one microsecond after the epoch here.
  const T1 = 't = DATETIME("1970-01-01T00:00:00.000001Z", "2006-01-02T15:04:05.999999Z07:00")\n';
  assert.deepEqual(['t > TRUE', 't >= TRUE', 't > FALSE'].map((e) => get(`${T1}x = ${e}`, 'x')), [false, true, true]);
});

test('a DATETIME value compares with a list of none or one item as that item, and fails on longer lists, objects and records', () => {
  // What the engine returned in a lab tenant on 2026-12-11, one comparison per event (round 12
  // probes B, C, E and F). t0 is the epoch, t1 one microsecond after it, and t 2026-10-13.
  const T = 't = DATETIME("2026-10-13T00:00:00Z", "2006-01-02T15:04:05Z07:00")\n';
  const T0 = 't = DATETIME("1970-01-01T00:00:00Z", "2006-01-02T15:04:05Z07:00")\n';
  const T1 = 't = DATETIME("1970-01-01T00:00:00.000001Z", "2006-01-02T15:04:05.999999Z07:00")\n';
  for (const [pre, expr, want] of [
    [T, 't > [1]', true], [T, 't < [1]', false], [T, '[1] > t', false], [T, '[1] < t', true], [T, 't >= []', true],
    [T1, 't > [1]', false], [T1, 't >= [1]', true], [T1, 't > [0]', true], [T1, 't < [2]', true], [T1, 't > []', true], [T1, 't < []', false],
    [T0, 't > []', false], [T0, 't >= []', true], [T0, 't == []', true], [T0, 't < [0 - 1]', false],
    [`${T}x = [1]\n`, 't > x', true], [T, 't > [t]', false], [T1, 't > [TRUE]', false], [T1, 't >= [[1]]', true],
    [T1, 't >= SPLIT("1", ",")', true], [T1, 't == SPLIT("1", ",")', true],
    [T, 't == [1]', false], [T, 't != [1]', true], [T1, 't == [1]', true], [T, 't == []', false], [T1, 't == [TRUE]', true],
    // == and != read TRUE, FALSE and text that reads as a number the way < and > do.
    [T1, 't == "1"', true], [T1, 't == TRUE', true], [T1, 't != "1"', false], [T0, 't == FALSE', true], [T1, '"1" == t', true],
  ]) assert.equal(get(`${pre}x = ${expr}`, 'x'), want, `${pre}${expr}`);
  for (const [pre, expr] of [
    [T, 't > SPLIT("1,2", ",")'], [T, 't > JSON("{\\"a\\":1}")'], [T, 't > JSON("[1]")'], [`${T}r.x$ = "1"\n`, 't > r'],
    [T, 't > SPLIT_NAME_VALUES("a=1", ";", "=", `"`)'], [`${T}r.x$ = "1"\n`, 't != r'], [`${T}r.x$ = "1"\n`, 'r < t'],
    [T, 't > ["abc"]'], [T, 't > [1, 2]'], [T, 't > [NULL]'], [T, 't == ["abc"]'], [T, 't == [NULL]'], [T1, 't == SPLIT("1x", ",")'], [T, 't == "abc"'],
  ]) assert.throws(() => run(`${pre}x = ${expr}`), /unable to compare: cannot convert time to string/, expr);
});

// Values of the wrong type, and what the engine returned for each, 2027-01-01.
test('a function that takes text reads a list as its items joined with commas, and NULL as ""', () => {
  engineTable([
  ['CONTAINS(["5","6"], "5,")', '[true]'],
  ['CONTAINS("x5,6", ["5","6"])', '[true]'],
  ['CONTAINS(JSON("{\\"l\\":[5,6]}")["$.l"], "5,6")', '[true]'],
  ['CONTAINS(NULL, "")', '[true]'],
  ['REPLACE("x5", "5", ["5","6"])', '["x5,6"]'],
  ['REPLACE("ab", "", "-")', '["-a-b-"]'],
  ['REPLACE(NULL, "a", "b")', '[""]'],
  ['REPLACE(["5","6"], "5", "7")', '[["7","6"]]'],
  ['REPLACE(["a", NULL, 5], "a", "b")', '[["b","","5"]]'],
  ['REPLACE([["a"],"a"], "a", "b")', '[["b","b"]]'],
  ['REPLACE([], "a", "b")', '[[]]'],
  ['REPLACE_REGEX(["5","6"], "5", "7")', '["7,6"]'],
  ['REPLACE_REGEX("a5", NULL, "x")', '["xax5x"]'],
  ['SPLIT(["a,b","c"], ",")', '[[["a","b"],["c"]]]'],
  ['SPLIT(["a,,b"], ",", TRUE)', '[[["a","b"]]]'],
  ['SPLIT([NULL], ",")', '[[[]]]'],
  ['SPLIT(NULL, ",")', '[[]]'],
  ['SPLIT("5,6", [","])', '[["5","6"]]'],
  ['SPLIT(["a\\nb,c"], ",")', null],
  ['SPLIT_NAME_VALUES(["a=1","b=2"], ",", "=", "\\"")', '[{"a":"1","b":"2"}]'],
  ['SPLIT_NAME_VALUES(NULL, ",", "=", "")', '[{}]'],
  ['SPLIT_NAME_VALUES("a=1", NULL, "=", "")', '[{}]'],
  ['SPLIT_NAME_VALUES("a=1", ",", "", "")', '[{}]'],
  ['SPLIT_NAME_VALUES("5=a", ",", "=", "")[5]', '["a"]'],
  ['CEF(["CEF:0|V|P|1|100|N|5|a=b"])', '[{"0":"CEF:0","1":"V","2":"P","3":"1","4":"100","5":"N","6":"5","a":"b"}]'],
  ['LEEF(["LEEF:1.0|V|P|1|E|a=b"])', '[{"0":"LEEF:1.0","1":"V","2":"P","3":"1","4":"E","a":"b"}]'],
  ['BASE64_DECODE(["aGk="])', '["hi"]'],
  ['BASE64_DECODE([NULL])', '[""]'],
  ]);
  // A DATETIME value, in a list too, or a capture result has no text.
  const pre = 't = DATETIME("2026-10-13", "2006-01-02")\nc = "x"\nm = c|(x)\n';
  for (const v of ['t', '[t]']) for (const f of ['CONTAINS(V, "a")', 'REPLACE(V, "a", "b")', 'SPLIT(V, ",")', 'BASE64_DECODE(V)', 'FLATTEN(V)', 'DATETIME(V, "2006")']) assert.throws(() => run(`${pre}x = ${f.replace('V', v)}`), /cannot convert time to string/, f + v);
  for (const f of ['CONTAINS(m, "a")', 'REPLACE(m, "a", "b")', 'SPLIT(m, ",")', 'FLATTEN(m)']) assert.throws(() => run(`${pre}x = ${f}`), /cannot convert regex to string/, f);
});

test('INT() takes text only, and NULL gives 0', () => {
  const vars = { originalData$: '{"n":5,"t":true,"l":["5"],"o":{}}' };
  for (const [v, type] of [['5', 'NUMBER'], ['j["$.n"]', 'NUMBER'], ['j["$.t"]', 'BOOLEAN'], ['j["$.l"]', 'LIST'], ['["5"]', 'LIST'], ['j["$.o"]', 'OBJECT'], ['j', 'JSONDATA'], ['DATETIME("2026", "2006")', 'TIME']]) {
    assert.throws(() => run(`j = JSON(originalData$)\nx = INT(${v}, 10)`, vars), new RegExp(`invalid argument type for INT\\(\\) argument 1: ${type}`), v);
  }
  for (const base of ['"10"', 'TRUE']) assert.throws(() => run(`x = INT("5", ${base})`), /argument 2/, base);
  for (const [expr, want] of [['INT(NULL, 10)', 0], ['INT("5", NULL)', 0], ['INT(NULL, 10) == NULL', false], ['"p" + INT(NULL, 10)', 'p0'], ['INT(STRING(5), 10)', 5], ['INT("+5", 10)', 5], ['INT("FF", 16)', 255],
    ['INT("0x1f", 0)', 31], ['INT("010", 0)', 8], ['INT("1_0", 0)', 10], ['INT("0", 0)', 0], ['INT("12", 0)', 12]]) assert.equal(get(`x = ${expr}`, 'x'), want, expr);
  for (const expr of ['INT("0x1f", 16)', 'INT("1_0", 10)', 'INT("5", 1)', 'INT("5", 37)', 'INT(" 5", 10)', 'INT("5.0", 10)', 'INT("99999999999999999999", 10)', 'INT("-99999999999999999999", 10)', 'INT("1__0", 0)']) assert.throws(() => run(`x = ${expr}`), /INT could not read/, expr);
});

test('LENGTH(), OBJKEYS() and OBJVALUES() on a value of another type', () => {
  const pre = 'r.a$ = "5"\nj = JSON("{\\"o\\":{\\"a\\":0,\\"n\\":{\\"z\\":1,\\"y\\":\\"<\\"}},\\"l\\":[\\"5\\"]}")\n';
  for (const [v, type] of [['5', 'NUMBER'], ['TRUE', 'BOOLEAN'], ['DATETIME("2026", "2006")', 'TIME'], ['j', 'JSONDATA']]) assert.throws(() => run(`${pre}x = LENGTH(${v})`), new RegExp(`LENGTH does not support value type: ${type}`), v);
  for (const v of ['5', '"x"', 'TRUE', 'j["$.l"]', '["a"]', 'DATETIME("2026", "2006")']) {
    assert.throws(() => run(`${pre}x = OBJKEYS(${v})`), /invalid data type for OBJKEYS/, v);
    assert.equal(get(`${pre}x = OBJVALUES(${v})`, 'x'), null, v);
  }
  for (const [expr, want] of [['LENGTH(r)', 1], ['LENGTH(r, "object")', 1], ['LENGTH(j["$.o"], "keys")', 2], ['LENGTH(j, "keys")', null], ['LENGTH(5, "bytes")', null], ['LENGTH(["a"], "object")', null],
    ['OBJKEYS(r)', ['a$']], ['OBJKEYS(NULL)', null], ['OBJKEYS(JSON("[1]"))', null], ['OBJVALUES(r)', ['5']], ['OBJVALUES(j["$.o"])', [0, '{"y":"\\u003c","z":1}']]]) assert.deepEqual(get(`${pre}x = ${expr}`, 'x'), want, expr);
  assert.throws(() => run('x = LENGTH("a", NULL)'), /LENGTH mode/);
});

test('FLATTEN() reads its value as text holding one JSON object', () => {
  const pre = 'r.a$ = "5"\nj = JSON("{\\"o\\":{\\"b\\":\\"<x>\\",\\"n\\":1},\\"lo\\":[{\\"k\\":\\"v\\"}],\\"lo2\\":[{\\"k\\":\\"v\\"},{\\"k\\":\\"w\\"}],\\"l\\":[\\"a\\",\\"b\\"],\\"n\\":5}")\n';
  for (const [expr, want] of [
    ['FLATTEN("{\\"a\\":\\"b\\",\\"n\\":1}")', [{ key$: 'a', value$: 'b' }]],
    ['FLATTEN(j["$.o"])', [{ key$: 'b', value$: '<x>' }]],
    ['FLATTEN(j["$.o"], "k", "v")', [{ k: 'b', v: '<x>' }]],
    ['FLATTEN(j["$.o"], NULL, NULL)', [{ key$: 'b', value$: '<x>' }]],
    ['FLATTEN(j["$.lo"])', [{ key$: 'k', value$: 'v' }]],
    ['FLATTEN(r)', [{ key$: 'a$', value$: '5' }]],
    ['FLATTEN(NULL)', []], ['FLATTEN("")', []], ['FLATTEN([])', []], ['FLATTEN([NULL])', []], ['FLATTEN("null")', []], ['FLATTEN(JSON("null"))', []],
  ]) assert.deepEqual(get(`${pre}x = ${expr}`, 'x'), want, expr);
  for (const v of ['5', 'TRUE', '"x"', '" "', '"[]"', 'JSON("[]")', 'j["$.lo2"]', 'j["$.l"]', 'j["$.n"]']) assert.throws(() => run(`${pre}x = FLATTEN(${v})`), /failed json.Unmarshal/, v);
});

test('URL_PARSE() of a list gives a list, and of anything else that isn\'t text an object of NULLs', () => {
  engineTable([
  ['URL_PARSE(["http://u:p@h.example:81/p%2Fa/../b?q=%20a#f"])', '[[{"httpMethod":"","l7Protocol":"h.example:81","uriHost":"h.example","uriPath":"/p/b","uriPort":"81","uriQuery":"q= a","uriScheme":"http","uriUserinfo":"u:p","url":"http://u:p@h.example:81/p%2Fa/../b?q=%20a#f"}]]'],
  ['URL_PARSE([5, "www.example.com"])', '[[{"httpMethod":0,"l7Protocol":0,"uriHost":0,"uriPath":0,"uriPort":0,"uriQuery":0,"uriScheme":0,"uriUserinfo":0,"url":0},{"httpMethod":"","l7Protocol":"www.example.com","uriHost":"www.example.com","uriPath":"","uriPort":"","uriQuery":"","uriScheme":"http","uriUserinfo":"","url":"www.example.com"}]]'],
  ['URL_PARSE(["http://a:b:1/"])', '[[{"httpMethod":"","l7Protocol":"","uriHost":"","uriPath":"","uriPort":"","uriQuery":"","uriScheme":"","uriUserinfo":"","url":"http://a:b:1/"}]]'],
  ['URL_PARSE([])', '[[]]'],
  ['URL_PARSE(5)', '[{"fragment":0,"host":0,"host_raw":0,"password":0,"path":0,"path_raw":0,"port":0,"query":0,"query_raw":0,"raw":0,"scheme":0,"user":0}]'],
  ]);
  assert.equal(get('u = URL_PARSE(NULL)\nx = u["host"]', 'x'), '');
});

test('ADDFIELD() keeps an object\'s keys, adds records for extra values and fails on anything else', () => {
  const pre = 'r.a$ = "5"\nj = JSON("{\\"lo\\":[{\\"k\\":\\"v\\"},{\\"k\\":\\"w\\"}]}")\n';
  for (const [expr, want] of [
    ['ADDFIELD(j["$.lo"], "k2$", ["a"])', [{ k: 'v', k2$: 'a' }, { k: 'w' }]],
    ['ADDFIELD([r], "k2$", ["5","6"])', [{ a$: '5', k2$: '5' }, { k2$: '6' }]],
    ['ADDFIELD(r, "k2$", "a")', [{ a$: '5', k2$: 'a' }]],
    ['ADDFIELD([SPLIT_NAME_VALUES("a=1", ",", "=", "")], "k$", ["b"])', [{ a: '1', k$: 'b' }]],
    ['ADDFIELD([], "k$", ["a"])', [{ k$: 'a' }]],
    ['ADDFIELD([["a"]], "k$", ["a"])', [['a']]],
  ]) assert.deepEqual(get(`${pre}x = ${expr}`, 'x'), want, expr);
  for (const [v, type] of [['5', 'int'], ['["x"]', 'string'], ['TRUE', 'bool'], ['[NULL]', 'null'], ['[DATETIME("2026", "2006")]', 'time']]) assert.throws(() => run(`x = ADDFIELD(${v}, "k$", ["a"])`), new RegExp(`cannot convert ${type} to object`), v);
  assert.throws(() => run(`${pre}x = ADDFIELD(j, "k$", ["a"])`), /cannot convert json to list/);
});

test('a list index is a number, and one below 0, NULL or other text fails the event', () => {
  const vars = { originalData$: '{"l":["5","6"],"lo":[{"k":"v"}]}' };
  const pre = 'j = JSON(originalData$)\ns = SPLIT("5,6", ",")\n';
  for (const l of ['j["$.l"]', 's', '["5","6"]']) {
    for (const [i, want] of [['0', '5'], ['"0"', '5'], ['"1.9"', '6'], ['TRUE', '6'], ['["0"]', '5'], ['9', null]]) assert.equal(get(`${pre}l = ${l}\nx = l[${i}]`, 'x', vars), want, l + i);
    for (const [i, error] of [['0 - 1', /list index is out of range/], ['LENGTH("") - 1', /list index is out of range/], ['NULL', /cannot convert null to int/], ['"b"', /strconv.ParseFloat/], ['"$[0]"', /strconv.ParseFloat/], ['""', /strconv.ParseFloat/]]) assert.throws(() => run(`${pre}l = ${l}\nx = l[${i}]`, vars), error, l + i);
  }
});

test('a JSONPath works on the value JSON() returned, not on a part of it', () => {
  const vars = { originalData$: '{"o":{"b":"x","n":{"m":"deep"}},"lo":[{"k":"v"}]}' };
  for (const [expr, want] of [['j["$.o"]["$.b"]', null], ['j["$.o"]["$.n.m"]', null], ['j["$.lo"][0]["$.k"]', null], ['j["o"]["$.b"]', null], ['j["$.o"]["b"]', 'x'], ['j["$.o"]["n"]["m"]', 'deep'], ['j["$.lo"][0]["k"]', 'v'], ['j["$.o.n.m"]', 'deep']]) assert.equal(get(`j = JSON(originalData$)\nx = ${expr}`, 'x', vars), want, expr);
  const { notes } = execute('j = JSON(originalData$)\no = j["$.o"]\nx = o["$.b"]\ny = o["b"]', vars);
  assert.deepEqual(notes.map((n) => n.code), ['json-part-path']);
  for (const [i, type] of [['0', 'int'], ['TRUE', 'bool'], ['NULL', 'null'], ['["0"]', 'list']]) assert.throws(() => run(`j = JSON("[5,6]")\nx = j[${i}]`), new RegExp(`cannot convert ${type} to json path`), i);
});

test('DATETIME() with no layout reads text only, a date on its own included', () => {
  for (const [v, want] of [['"2026-10-13"', '2026-10-13 00:00:00 +0000 UTC'], ['"10/13/2026"', '2026-10-13 00:00:00 +0000 UTC'], ['"Oct 13 10:11:12 2026"', '2026-10-13 10:11:12 +0000 UTC'], ['"20261013"', '2026-10-13 00:00:00 +0000 UTC'], ['"2026"', '2026-01-01 00:00:00 +0000 UTC'], ['"1798713737"', '2026-12-31 10:42:17 +0000 UTC'],
    ['1798713737', ''], ['TRUE', ''], ['["2026-10-13"]', ''], ['"13/10/2026"', ''], ['"2026-10-13", NULL', ''], ['"2026-10-13", ["2006-01-02"]', '2026-10-13 00:00:00 +0000 UTC'], ['["2026-10-13"], "2006-01-02"', '2026-10-13 00:00:00 +0000 UTC']]) assert.equal(get(`x = STRING(DATETIME(${v}))`, 'x'), want, v);
  assert.throws(() => run('x = DATETIME(DATETIME("2026", "2006"))'), /cannot convert time to string/);
});

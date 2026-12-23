import { h, ext } from '../dom.js';
import { githubUrl } from '../library-client.js';

const DOCS = 'https://docs.sophos.com/fusion/customer/help/en-us/ManageYourProducts/XDRSecOps/Integrations/CustomParsers/';

export function renderHelp(root) {
  const s = h('article', { class: 'help' });
  const p = (...c) => h('p', {}, ...c);
  const li = (...c) => h('li', {}, ...c);
  s.append(
    h('h1', { text: 'How Parser Studio works' }),
    p('Parser Studio helps you write custom parsers for Sophos NG-SIEM in your browser and test them before you open a tenant. It is part of the Unofficial Sophos Fusion XDR and SIEM Library, a personal project, not a Sophos product, and Sophos does not support it.'),
    p('Parser Studio is open source under the MIT license. The code is in the ', ext(githubUrl(), 'library\'s repo on GitHub'), ', which is also where issues and contributions go.'),
    h('h2', { text: 'The three steps' }),
    h('ul', {},
      li(h('b', { text: 'Sample.' }), ' Paste or drop lines. The page works out the syslog header, the body format (JSON, CEF, LEEF, key=value, delimited or plain text) and the key that splits event types, then suggests a parent with one child per event type when the event types go to different schemas, or one standalone parser.'),
      li(h('b', { text: 'Map fields.' }), ' Each source key gets a parser field from a dictionary of common names and the shape of its values. You change any mapping, map values to enum names, add fixed values, and send leftovers to event_metadata.'),
      li(h('b', { text: 'Test and export.' }), ' The page writes the scripts, runs every sample through an emulator, and lints the result. Edit the scripts and the results update. Copy them into Sophos Fusion or download a test pack.')),
    h('h2', { text: 'What the emulator is, and is not' }),
    p('The emulator runs the parser language as the ', ext(DOCS, 'Sophos custom parser docs'), ' describe it: statements, capture patterns, JSONPath, every documented function, parent and child routing, SANITIZE_ALL and TRIM_ALL. Where the docs are silent, it does what the Sophos engine did in a lab tenant: enum fields take names in any case or numbers, sub-fields such as fileHash$.sha1$ work, the root parser sets sensor_type, takes sensor_id and the event time from a plain BSD syslog header, and reading a variable that was never set fails the event when the read runs. That last one includes the docs\' own pattern eventMetadata$.record$ = eventMetadata$.record$ + [r] when nothing set the list first, so assign the list directly. The few behaviors that haven\'t been checked are marked as inferred.'),
    p('The emulator only knows the fields in the docs\' schema tables. The engine\'s schemas have more, so a field the emulator drops with a warning may still be stored; Run Test shows whether it is.'),
    p('So a parser that passes here is a tested draft. Add it in Sophos Fusion under Security Operations > Integrations > Custom Parsers, test it there with Parse Message and Run Test, then turn it on. With a parent and children, do all of that for the parent first, then for each child: a child can\'t be tested or turned on while its parent is off. Each library entry and test pack gives the names, the values to pick and the steps. The emulator can\'t see the built-in parsers in your tenant, which may claim the same lines first.'),
    h('h2', { text: 'What the lint checks' }),
    h('ul', {},
      li('Syntax, directives, documented functions and their arguments.'),
      li('Every $ field against the destination schema, sub-fields against their types, and enum values against the enum names.'),
      li('Regex patterns against what Go\'s RE2 engine accepts: no lookarounds, no backreferences, repeat counts up to 1000.'),
      li('DATETIME layouts, including a layout with no year, which Go reads as year 0.'),
      li('Confirm strings that overlap a parser in the library.')),
    h('h2', { text: 'Privacy' }),
    p('Everything but the stars runs in this tab. The page counts visits with GoatCounter (goatcounter.com), an open-source counter that uses no cookies. When you open a page here, it sends the page\'s route, such as /parsers/vendor/product, and on the first page the site that linked you here. Nothing you type or paste is sent. GoatCounter works out your country from your IP address and doesn\'t keep the address or your browser details. A star sends only the entry\'s id to the library\'s star API at library-api.aaronjacobs.dev, which the page also asks for the star and view counts. The API keeps a salted one-way hash of your IP address, never the address, so each address stars an entry once, and this browser remembers your stars with no sign-in or cookie. The content security policy only lets the page fetch from this site, to read the library, send those counts to GoatCounter, and reach the star API. Your samples are never uploaded and never written to browser storage. Mapping is rules only; there is no AI service.'),
    h('h2', { text: 'The parser library' }),
    p('The library is a folder of a public GitHub repo. The site publishes a copy of it each time a change merges, so new parsers show up a few minutes after they merge. To add yours, use Share to the library on the Test step: it runs the repo\'s checks here, then you open a pull request in the browser or fill in an issue form. ', ext(githubUrl('/blob/main/CONTRIBUTING.md'), 'Contributing guide'), '.'),
    p('Samples in the library must be synthetic: documentation IP ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32), example.com names, and no real users, hosts, companies or keys. The repo checks for these on every submission.'),
    h('h2', { text: 'When to use Sophos Professional Services' }),
    p('Parser Studio does not replace Sophos Professional Services, which builds and supports custom parsers for customers. Sophos does not maintain custom parsers, including these.'),
    h('h2', { text: 'Problems and ideas' }),
    p('Open an ', ext(githubUrl('/issues'), 'issue on GitHub'), '. Please don\'t contact Sophos support about this tool.'));
  root.append(s);
}

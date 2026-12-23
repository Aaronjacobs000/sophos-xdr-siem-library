# Contributing

Library contributions are open to anyone with a GitHub account. You don't need git.

To report a security problem, follow [SECURITY.md](SECURITY.md) instead of opening an issue.

## What you can add

| You have | Send it with | Then |
| --- | --- | --- |
| [Parsers](#add-parsers-to-the-library) | **Share to the library** in [Parser Studio](https://aaronjacobs000.github.io/sophos-xdr-siem-library/#/build/sample), then a pull request in the browser or the parser issue form | The checks run. A new entry, or one that's already yours, merges on its own when they pass. |
| [Rules](#add-rules) | A pull request | The checks run, then the owner reviews it. |
| [A playbook](#add-a-playbook-or-connector) | The [playbook form](https://github.com/Aaronjacobs000/sophos-xdr-siem-library/issues/new?template=playbook-submission.yml), or a pull request | The checks run, then the owner reviews it. |
| [A connector](#add-a-playbook-or-connector) | The [connector form](https://github.com/Aaronjacobs000/sophos-xdr-siem-library/issues/new?template=connector-submission.yml), or a pull request | The checks run, then the owner reviews it. |
| [A bridge](#bridges) | A pull request | CI runs its tests, then the maintainer reviews it. |

To build an entry with a coding agent, try the unofficial [Sophos Fusion agent skills](https://github.com/Aaronjacobs000/sophos-fusion-skills). They write parsers, rules, playbooks and connectors and test them offline, then on your own tenant.

## Add parsers to the library

Build and test the parsers in [Parser Studio](https://aaronjacobs000.github.io/sophos-xdr-siem-library/#/build/sample), then choose **Share to the library** on the Test step. Fill in the details and run the library checks; they are the same checks the repo runs. When they pass, pick a route.

If the parser already works in your tenant, paste its sample lines into Parser Studio, go on to the Test step, and paste your script over the one it wrote before you share. Change its `!SAMPLE` line to one of those sample lines. For a parent with children, the git clone route below is easier.

### Route 1: pull request in the browser

1. Download the zip the dialog offers and unzip it.
2. Open the upload page the dialog links to. It points at `parsers/<vendor>/<product>/`. GitHub asks you to sign in and makes a fork for you.
3. Drag in all the unzipped files, then choose **Propose changes** and **Create pull request**.

### Route 2: issue form

1. Choose **Copy the submission** in the dialog.
2. Open the issue form, paste the submission into the **Submission** box, tick the two boxes, and submit.
3. A workflow checks the submission, comments the result on the issue, and opens a pull request for it. You are recorded as the author. To fix a problem, edit the issue and the workflow runs again.

### From a git clone

1. Copy an existing entry folder to `parsers/<vendor>/<product>/`, using lowercase names with hyphens.
2. Edit `meta.json`, the `.parser.txt` files and `samples.log`.
3. Run `node tools/update-expected.mjs parsers/<vendor>/<product>` and read the diff of `expected.json`.
4. Run `npm run validate` and `npm test`, then open a pull request.

### Write the About text

The entry page's About box opens with `summary` and ends with `notes`, both in `meta.json`.

- `summary`: two or three plain sentences, up to 500 characters, with no line breaks. Say what data the parsers read, how it reaches Sophos NG-SIEM (syslog to the data collector, HTTP Ingest, a bridge, Amazon S3 or Azure Event Hubs), and which schemas it lands in. Someone who reads only this should know what the entry does.
- `notes`: the detail, up to 3000 characters, in sections. A line that ends with a colon and holds nothing else starts a section, and lines that start with `- ` are bullets. The usual sections, in this order, are `Setup:`, `Field mapping:`, `Time:`, `Sources and licenses:`, `Made up in the samples:`, `Testing:` and `Known gaps:`. Leave out any that don't apply, and keep each bullet under 600 characters.

Both are plain text. The page shows sections, bullets and paragraphs, and shows anything else, such as `**` or HTML, as typed. In `meta.json` a line break is `\n`:

```json
"summary": "These parsers read Acme Gateway firewall and VPN logs, sent as CEF over syslog to the data collector. Traffic lines go to Netflow and VPN sign-ins go to Auth. The rest stay generic.",
"notes": "Setup:\n- Set the log format to CEF under System > Logging.\n\nField mapping:\n- Traffic lines go to Netflow with the addresses, ports and action.\n\nKnown gaps:\n- IPS lines stay generic."
```

### Other names

If people know the product by another name, such as a former one, list it in `aliases` in `meta.json` (or **Other names** in the share dialog), as `"aliases": ["AS400", "AS/400", "iSeries", "System i"]` does for IBM i. The Parsers search, and the Rules search for rules that need the entry, find it by these names. List names people search for, not marketing keywords: up to 8, each up to 40 characters. Leave the field out when there are none.

### Say which logs a parser reads

An entry's page works out the steps to add its parsers from `meta.json`, so there is nothing to write for them. A parser's name says which schema it writes to, not which logs it reads, so when an entry has more than one parser, give each child and each standalone parser a `reads` in `parsers` in `meta.json`:

```json
{ "name": "F5_BIGIP_ASM_SYSLOG_CHILD_NIDS", "file": "F5_BIGIP_ASM_SYSLOG_CHILD_NIDS.parser.txt", "role": "child", "parent": "F5_BIGIP_ASM_SYSLOG_PARENT", "schema": "scwx.nids", "reads": "violations, blocked requests and attacks" }
```

The page shows it as "Reads violations, blocked requests and attacks", so people know which line to test the parser with. When an entry has separate sets of parsers, such as two parents or a parent and a standalone parser, give each parent one too: the page uses the first parser's `reads` as the set's heading, so people can tell which set they need.

Name the logs in up to 80 characters on one line, with no period at the end. The field is optional.

An entry with separate sets tells people they only need the sets for the logs they send. When the sets read the same logs between them, so people need every set, put `"add_all": true` in `meta.json`. [AWS Network Firewall](parsers/amazon-web-services/aws-network-firewall/) does: a built-in parser takes some of its records before the entry's own parent can, so the entry has children for both.

### Say who doesn't need the entry

When a parser built into Sophos Fusion already reads the logs, or can once the source is set up Sophos's way, say so in `read_first` in `meta.json`. The page shows it above the steps to add the parsers:

```json
"read_first": {
  "text": "If you can change the gateway's setup, skip these parsers and follow Sophos's Acme guide.",
  "guide": "https://docs.sophos.com/..."
}
```

`text` is one paragraph of plain text, up to 500 characters. `guide` is optional: a docs.sophos.com link to Sophos's own setup guide. [Suricata](parsers/oisf/suricata/) uses both.

## What the checks look at

Every pull request that touches `parsers/` and every parser issue form is checked with the code on the main branch:

- `meta.json` has the required fields, the folder holds only the allowed files, and its path is `parsers/<vendor>/<product>/` from the vendor and product in `meta.json`.
- The About text has a `summary`, and `notes` in sections (see [Write the About text](#write-the-about-text)).
- `reads`, when a parser has it, is one line of up to 80 characters with no period at the end.
- `read_first`, when set, has a `text` of one paragraph up to 500 characters, and its `guide`, if it has one, is a docs.sophos.com link.
- The parsers lint without errors.
- Each parser's `!SAMPLE` line is a line in `samples.log`, so no other log line is published.
- No parser has anything after a `*** Tests ***` line, where the console saves test messages. Delete that line and everything after it.
- The emulator's output for `samples.log` matches `expected.json`.
- Samples, parsers and metadata contain no secrets or keys, no private or real IP addresses, no real email addresses or hostnames, and no company names that could be customers.
- No top-level parser's confirm string matches another entry's samples.
- `bridge`, when set, names a folder under `bridges/` that is already on the main branch and holds a `README.md` and a `.py` file. An entry shipped by HTTP Ingest without one gets a warning, since a source that sends to HTTP Ingest with the `Authorization` header itself needs none.

## Samples must be synthetic

Use documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32), names under example.com, example.net or example.org, and made-up user and host names. Fictional companies such as Acme and Contoso are fine, and so is the company name of a vendor already in the library, written as the vendor name plus its legal suffix, such as Microsoft Corporation. Copy the line structure from the vendor's public log format docs and link those docs in `meta.json`. Customer logs are not accepted, even sanitized ones.

## When a pull request merges without review

The repo merges a pull request on its own when all of these hold:

- The repo owner has turned on auto-merge in the repo settings.
- Every check passed.
- The pull request changes nothing outside `parsers/`.
- Each entry it changes is new, or its `meta.json` already names the person who opened the pull request as `author`.

Anything else, such as a change to someone else's entry, a deletion, a bridge, a rule, a playbook or connector, or a change to the tools, waits for a maintainer review. Library entries are a starting point for other people, so a maintainer may still edit or remove one later.

## Mark an entry tenant tested

When the parsers pass Run Test in a Sophos NG-SIEM tenant, set `tested.tenant` in `meta.json` to that date (`YYYY-MM-DD`) in a pull request. Only do this after a real Run Test.

## Bridges

A bridge is a small script that gets a source's logs to a Sophos NG-SIEM HTTP Ingest integration, where the library parsers normalize them. Most poll a vendor API that only offers pull access and send each record as one JSON line. [bridges/webhook-relay](bridges/webhook-relay/) relays pushed webhooks instead, for vendors whose webhooks can't add the `Authorization: Bearer` header HTTP Ingest needs. Each one is a folder under `bridges/`, in lowercase with hyphens, named for the source it serves (`bridges/ibm-maas360/`) or, when it serves several, for what it does (`bridges/webhook-relay/`). It holds:

- `<name>.py`: Python 3, standard library only.
- `README.md`: what to set up on both sides, every setting, and what the script sends.
- `test_<name>.py`: unit tests against a local mock of the vendor's documented API or webhooks. CI runs every `bridges/*/test_*.py`.

Follow [bridges/ai-compliance-logs](bridges/ai-compliance-logs/):

- Every setting comes from an environment variable, keys included: `NGSIEM_INGEST_URL` and `NGSIEM_INGEST_KEY` for HTTP Ingest, `BRIDGE_*` for the bridge's own behavior, and a vendor prefix for the vendor's keys and options.
- Records go to HTTP Ingest as JSON Lines, one record per line, with `Content-Type: text/plain`, as the [HTTP Ingest guide](https://developer.sophos.com/http-ingest/) says to send them. `application/json` is for a body that holds one JSON object or an array.
- `--dry-run` (or `BRIDGE_DRY_RUN=1`) prints each record it would send, one per line, and sends and saves nothing.
- A request that carries a key or token doesn't follow redirects. A redirect fails the request with an error that says it was refused, so the key only goes to the URL it was set up for.
- Keys, the HTTP Ingest URL path and signed download URLs never reach the log.

To show a bridge on an entry's page, set `"bridge": "bridges/<name>"` in the entry's `meta.json`. The bridge has to be on the main branch first, so it merges before the entry that points at it.

Bridges are code that people download and run, so the maintainer reviews every bridge before it merges. Send one as a pull request from a git clone, or upload its files to `bridges/<name>` in the browser as [With a pull request](#with-a-pull-request) shows. CI runs its tests, and the pull request waits for that review.

## Add rules

Rules act on tenants the way playbooks do: a detection rule makes detections, and a case rule takes detections that other case rules would have had. So the owner reviews every rule entry, and nothing under `rules/` merges on its own. The checks label the pull request "needs review" and leave it open.

### What a rule entry holds

```
rules/<vendor>/<name>/   a detection entry: meta.json, rules.yaml, tests.json, and an optional README.md
rules/<vendor>/<name>/   a case entry: meta.json, case-rule.yaml, and an optional README.md
```

The folder comes from `vendor` and `title` in `meta.json`, in lowercase with hyphens. [rules/thinkst/opencanary-honeypot-activity](rules/thinkst/opencanary-honeypot-activity/) and [rules/thinkst/opencanary-one-case-per-source-ip](rules/thinkst/opencanary-one-case-per-source-ip/) show the shape.

- A detection entry holds one or more rules for one source and use case. `rules.yaml` has a `rules` list, and each rule has the fields of the console's Create Rule form and nothing else: `name` (its detections' title, unique across the library), `description`, `severity` (critical, high, medium, low or informational), `mitre` (technique IDs such as T1110), `query` and `enabled_by_default`.
- `tests.json` names the linked parser entry's sample lines each rule must trigger, under `triggers`, and lines that must trigger nothing, under `quiet`: `{"triggers": {"<rule name>": [12]}, "quiet": [1, 2]}`. Every other sample line must trigger nothing too.
- A case entry holds one automatic case rule and its case template in `case-rule.yaml`, as Automatic Cases exports them: the rule, then `---` and the template. Leave out the assignee.
- `meta.json` has `kind` (detection or case), `title`, `vendor`, `product`, `parser` (the parser entry's path, such as `parsers/thinkst/opencanary`), `mdr_note`, `tested`, `author`, `license`, `docs`, `summary`, `notes` and `links`. A detection entry also has `schema`, `sensor_types` and `volume`, and its `links` can name its `case_rule` and the `playbooks` that act on its cases. A case entry's `links` names the `detection_rules` it collects.
- `tested` is `{"search": null, "tenant": null}`. Set `search` to the date each query returned its sample lines, and only them, in Data Lake Search, and `tenant` to `{"date": "YYYY-MM-DD", "region": "us01"}` once the rules ran live in a tenant. A case rule has no search to run.
- `summary` and `notes` are the About text, as for any entry. The usual notes sections, in this order, are `Setup:`, `How it works:`, `Tuning:`, `Testing:` and `Known gaps:`.

### The rules a rule follows

1. Match the `sensor_type` of a library parser entry. Never `sensor_id`, host names or one tenant's IP addresses.
2. No rules on Sophos products or built-in integrations.
3. No IOC or reputation rules: bare lists of IPs, domains or hashes. Sophos's watchlists do those.
4. Check Sophos doesn't already detect it. After your samples are ingested, the tenant shows no Sophos detection for that sensor type, and Detector Explorer's MITRE filter shows no Sophos rule on the same schema with the same technique.
5. One line, one rule. Each trigger line matches exactly one rule across the whole library, and every entry has lines that must not trigger.
6. Narrow and quiet. Every rule has a condition beyond `sensor_type` and a stated daily volume. Low and Informational rules ship off.
7. A case rule collects only its own entry's detections. Its filter takes custom detections (`metadata.creator.detector.detector_id = 'app:event-filter-ql'`) with the entry's rule names as titles, its `group_by` carries the rule's name, it ships in Test state, and its template is a Security Case with no assignee (the install tool makes it an Investigation case on tenants with the newer case types). It can only collect Medium and higher rules, because case rules skip Low and Informational detections.
   - Group on an entity the detections carry: a detection without the grouping attributes doesn't match the rule ([Automatic cases](https://docs.sophos.com/fusion/customer/help/en-us/ManageYourProducts/XDRSecOps/Cases/AutomaticCases/)). In a lab tenant FileMod detections carried no host name, so a group on `alertHostnames` skipped every one: group them on the `hostId` entity, as [rules/qnap/qnap-one-case-per-nas](rules/qnap/qnap-one-case-per-nas/) does, and do the same for any schema whose records hold no host name.
8. The MDR note uses public wording: the detections and cases are the customer's to work. Nothing about internal tiers or roadmaps.

### What the rule checks look at

- `meta.json` has the required fields, the folder holds only the allowed files, and its path comes from `vendor` and `title`.
- `rules.yaml` and `case-rule.yaml` parse and have the required fields, and MITRE IDs are valid. A case rule for FileMod detections can't group on `alertHostnames`.
- Each query parses, reads one schema, and uses only that schema's fields, none of them one that rules can't match: host names, the geo and blocklist fields on auth, netflow and dnsquery, or whois. An enum field is compared by name, such as `severity = 'HIGH'`, since Sophos refuses a number there. `NOT IN` is a syntax error: write `!IN`.
- Regex has no backreferences, lookarounds, atomic groups or possessive quantifiers, which the rule engine refuses.
- The emulator runs the linked parser on its `samples.log`, then runs the rules on the records, and the result has to match `tests.json` exactly.
- The contributor rules above that CI can check: 1, 2, 3, 5, 6, 7 and 8. For rule 4 it warns when a rule shares a technique with a Sophos rule on the same schema that matches every sensor type, from [rules/sophos-coverage.json](rules/sophos-coverage.json).
- The same secret and personal data scan as every entry.

The checks run offline. Run each query in Data Lake Search in your own tenant before you open the pull request: it is the authority, and Data Lake Search and rules still treat regex and empty fields differently.

### What review looks at for rules

- Each query against the parser's samples, and what else in a real tenant it could match.
- The stated volume.
- The MDR note.
- A case rule's filter and `group_by`: that the filter can't reach Sophos's detections, and that only this rule can add to its cases.

## Add a playbook or connector

Playbooks act on tenants: they lock devices, isolate hosts and send data out. So the owner reviews every playbook and connector, and nothing under `playbooks/` or `connectors/` merges on its own. The checks label the pull request "needs review" and leave it open.

### With the issue form

1. In Sophos Fusion, export the template (More Actions > Export on the template) or the connector (Connector Library), and delete its `tenantId` and `icon` lines.
2. Open the [playbook form](https://github.com/Aaronjacobs000/sophos-xdr-siem-library/issues/new?template=playbook-submission.yml) or the [connector form](https://github.com/Aaronjacobs000/sophos-xdr-siem-library/issues/new?template=connector-submission.yml), fill in each box, paste the files, and submit. The boxes become the `meta.json` described in [What an entry holds](#what-an-entry-holds).
3. A workflow checks the submission and comments the result on the issue. When the checks pass, it opens a pull request for the owner to review, with you as the author. To fix a problem, edit the issue and the checks run again.

A connector that calls a host missing from `connectors/allowed-hosts.json` fails the checks until the owner adds that host. List it in the form's **New hosts** box with the vendor page that documents it.

### With a pull request

Copy an existing entry's files, change them, and open a pull request from a git clone. Without git, open `https://github.com/Aaronjacobs000/sophos-xdr-siem-library/upload/main/playbooks/<vendor>/<name>` (or `connectors/<vendor>/<product>`), drag in the files, then choose **Propose changes** and **Create pull request**. GitHub makes a fork for you.

### What an entry holds

```
playbooks/<vendor>/<name>/      template.yaml, meta.json, SETUP.md, and an optional README.md and example.png
connectors/<vendor>/<name>/     connector.yaml, meta.json, README.md
```

The folder comes from `meta.json`: the vendor and the title for a playbook, the vendor and the product for a connector, in lowercase with hyphens. [playbooks/sophos/sophos-mobile-lock](playbooks/sophos/sophos-mobile-lock/) and [connectors/sophos/sophos-mobile](connectors/sophos/sophos-mobile/) show the shape.

- `template.yaml` and `connector.yaml` are the files as Sophos Fusion exports them (More Actions > Export on the template, or the Connector Library), with `tenantId` and `icon` taken out. Edit the raw text. A single-quoted value in a template is text, and a plain or double-quoted one is an expression, so a tool that reads and rewrites the YAML can change what a playbook does.
- A playbook's `meta.json` has `title`, `vendor`, `product`, `use_case`, `trigger` (the trigger to set), `connections`, `requires` (the products it needs), `license`, `risk_tier`, `mdr_note`, `rollback`, `tested`, `connector` (the library connector it needs, a list of them when it needs several, or null), `author`, `docs`, `summary` and optional `notes`.
- A connector's `meta.json` has `title`, `vendor`, `product`, `auth` (how the connection signs in), `functions` (each function's risk tier), `license`, `tested`, `author`, `docs`, `summary` and optional `notes`.
- `summary` and `notes` are the About text, in the same format as a parser entry's (see [Write the About text](#write-the-about-text)). A playbook's summary says what it does, what starts it and which connectors it calls, and what it needs. A connector's says what it calls and can do, how its connection signs in, and what it needs. The usual notes sections, in this order, are `Setup:`, `How it works:`, `Testing:` and `Known gaps:`.
- `tested` is `{"validated": "YYYY-MM-DD", "tenant": null}`: the date the template passed `playbookValidateDSLV2` (or the connector imported) in a tenant, and `{"date": "YYYY-MM-DD", "region": "us01"}` once it really ran in a tenant. Only record what happened.
- `example.png`, optional, is a picture of what the playbook sends, such as the card it posts: a PNG of at most 1 MB, with nothing in it you wouldn't publish. The entry page shows it as Example output. The issue form can't carry it, so add it with a pull request; a later issue-form submission of the same entry keeps it.
- `SETUP.md` lists what a template can't carry: the trigger, the run condition, the inputs, the connections, and the response mode where it applies. It says to pin the template version, because a configured playbook picks up minor and patch versions on its own. It tells people that Sophos Fusion turns a new playbook on when they save it, and to turn it off on its page until a test run. If the playbook has no dry run, it says that it acts for real from the moment it's saved.

### Risk tiers

| Tier | What the playbook does |
| --- | --- |
| lookup | Reads data and changes nothing. |
| notify | Sends a message or adds a comment, and changes nothing else. |
| reversible action | Changes something that can be undone, such as locking a device or isolating a host. |
| destructive | Changes something that can't be undone. It needs a `tested.tenant` record, a run in a real tenant, before it can merge. |

The checks work out the least tier from what the template calls: the tiers in its own connector's `meta.json`, a few Sophos-managed functions they know, and a reversible action for anything else. An entry can claim a higher tier, never a lower one. Wipe-type actions are refused for now: there is no undo, and no corporate-only wipe.

### Entries ship safe

Sophos Fusion turns a configured playbook on when you save it, so its defaults have to be safe from that moment. A playbook that acts needs:

- a `dry_run` input that defaults to true, with every acting task conditioned on it, so a first run only reports what it would do
- a scoping input, such as a device group or a tag, with nothing in scope when it is empty
- a per-run limit with a low default, so a broad trigger can't act on a fleet
- an honest rollback: what undoes it, or that nothing does
- an MDR note: Sophos MDR doesn't run customer playbooks, and one can act on a host or device MDR is working on

A playbook that acts only on the case that triggered it, such as a ticket sync, handles one case per run, so it needs no per-run limit. Its scoping can be filters on that case, such as a minimum severity or who manages it, in place of a scoping input.

### What the checks look at

- The YAML parses, with no anchors, tags or tabs, and the fields are ones a template or connector has.
- The About text has a `summary`, and `notes` in sections.
- Names, versions (`1.0.0`), the `Taegis` prefix Sophos reserves, and the files and folder.
- Dependencies: every `action`, `exec` and `call` is in the template's `connectors`, `playbooks` or `interfaces` list, the entry's own connector is listed at the version its `connector.yaml` has, and it has the functions the template calls.
- Every CEL expression parses, and reads only tasks, `inputs`, `TDR` and `tenant`. A bare word that is none of them was probably meant as text, which needs single quotes.
- Two reads that `playbookValidateDSLV2` passes and a run fails: a value in a `let` that reads another value of the same `let` (an error), and `dsl` outputs, `outcomeStatus`, `outcomeMessage` or `summary` that read a task with a condition without `has(task, 'path')` or `task.?field` (a warning). None of the four can read a task inside another task at all (an error). They take the same quoting as any other value: text with `${...}` in it is a template, and single quotes make text.
- The risk tier, wipe-type actions, and the tenant record for destructive entries.
- Every URL a connector calls is https on a host in [connectors/allowed-hosts.json](connectors/allowed-hosts.json) for its vendor, including hosts that come from a connection setting with a fixed list of values. A host set at run time is refused. A template holds no URLs at all.
- No tenant IDs, object IDs, icons, credentials, webhook URLs or personal data, and the same secret scan CI runs.

A new host goes into `connectors/allowed-hosts.json` in its own pull request first, with the vendor page that documents it under `sources`. The checks read the allowlist from the main branch.

The checks run offline. Run `playbookValidateDSLV2` in your own tenant on the template's `dsl` before you open the pull request; it is the authority, and it saves nothing.

### What review looks at

- What each acting task does, against the risk tier and the vendor's docs.
- The dry run, the scoping and any per-run limit, and that the defaults are safe.
- Every use of the Generic Webhook or Fetch connectors, and exactly which fields leave the tenant.
- Whether `SETUP.md` is enough to set it up without guessing.

### What never goes in

- Template or connector YAML that Sophos manages, copied as is. Refer to it by name and version, such as `Taegis.Case:1.0.5`.
- Exports from real tenants with their data, tenant IDs, connection details, credentials and webhook URLs.
- Internal Sophos material: internal discussions and the names in them, internal licensing or service notes, and roadmaps.
- Anything that looks like the Sophos Fusion console, and Sophos logos.

## Changes to the studio

Open an issue first for anything large. Keep the page free of runtime dependencies and network calls other than reading the library, add tests under `test/`, and run `npm test` before you open the pull request. Code changes always get a review.

## Notes for maintainers

- **Playbook and connector pull requests.** The gate labels them "needs review" and never merges them. Review them as the section above says, then squash-merge as owner.
- **Rule pull requests.** The same: the gate labels them "needs review", its report adds warnings for what CI can only flag (an overlap with Sophos's rules, the stated volume, regex, and a case rule's filter), and you review them as [What review looks at for rules](#what-review-looks-at-for-rules) says, then squash-merge as owner.
- **A rule entry against a tenant.** `node tools/ql-check.mjs rules/<vendor>/<name> --env-file <path>` searches a tenant that ingests the entry's samples with the parser: each rule's query, and every record of the entry's sensor types, which the rules then run on offline. Each rule's search has to return the records the offline check predicts, and the sample lines `tests.json` lists. `--where` narrows every search, such as to one test batch, and `--earliest` sets the time range, which goes by event time. It only searches. `node tools/case-rule-install.mjs rules/<vendor>/<name> --env-file <path>` reads the tenant and says how it would install a case rule; `--install` installs it in Test state. It reads the tenant's case types first: on a tenant with the older ones (Security Case) the import takes the whole file, and on one with the newer ones (Investigation), whose import refuses the template, it creates the template as an Investigation case and imports the rule on its own. The README's Rules section has the detail.
- **The Sophos coverage snapshot.** `rules/sophos-coverage.json` comes from a read-only `searchRules` query of Sophos's global rules in a lab tenant. It keeps counts, the technique IDs of rules that match every sensor type, and the sensor types Sophos rules name, by schema, and no rule names or logic. Refresh it in its own pull request; the checks read it from the main branch.
- **Playbook and connector issue forms.** The Playbook and connector submission workflow opens the pull request with GITHUB_TOKEN, so no checks run on it. Its body is the library check report, and CI runs on main when you merge. The forms only start the workflow while the `playbook-submission` and `connector-submission` labels exist, so keep them.
- **"needs review" after you merge.** When you merge a pull request the gate labeled "needs review", the Review label workflow takes that label off. It leaves every other label, and a "needs review" that someone other than the gate added.

- **CI that takes over 10 minutes.** The gate stops waiting, and its report on the pull request says it is waiting for CI. When CI finishes, the gate runs again for that commit, with every check, and merges it if CI passed or labels it "needs review" if not.
- **CI that fails, then passes on a re-run.** The gate labels the pull request "needs review" and its report says a check failed. Re-run the failed CI jobs: when CI passes on the same commit, the gate runs again for it, with every check, and merges it if they all passed.
- **An entry against real records.** `node tools/ql-check.mjs parsers/<vendor>/<product> --env-file <path>` searches a tenant through the Sophos Fusion Search GraphQL API for the records the entry's parsers made, by parser path (`normalizer_revision`), one schema at a time, since a search over several schemas returns only the first one's columns. It compares their fields with `expected.json`: set by both, set only in the real records, set only in `expected.json`, type or shape mismatches, and enum names against numbers. A schema that comes back empty is searched again before the report says it has no records, and a field the search returned no column for is listed apart, not as unset. It also runs the entry's parsers through the emulator on each record's raw line (`original_data`) and compares the values field by field, which is what tests the emulator. It needs an API credential and a tenant that ingests the source with the entry's parsers under their library names. The env file holds `SOPHOS_CLIENT_ID` and `SOPHOS_CLIENT_SECRET`, and `SOPHOS_TENANT_ID` for a partner or organization credential; keep it outside the repo, or set the same variables in the environment instead. The tool only searches. `--earliest` sets the time range (default `-7d`, and a search covers at most 31 days), `--max` the records it reads (default 1000), and `--where` a QL condition in place of the parser filter, for records another parser made. `--show-values` adds the first differing value of each field. That is tenant data, so keep it out of issues and pull requests.
- **Which entries a tenant ingests.** `node tools/ql-check.mjs --discover --env-file <path>` lists them, with the ql-check run for each. One search counts the tenant's records by parser path across every schema the library writes to: a path that names a library parser is an entry the tenant runs. It then reads up to `--sample` records (default 100) of each other parser path and runs every entry's parsers on their raw lines in the emulator: an entry that claims lines is a source the tenant receives under a built-in or its own parser. Records with no parser path come from Sophos and native integrations and are not sampled. It prints parser names and counts, never a raw line. `--earliest` and `--latest` set the time range, and `--no-emulator` skips the samples, which take a search per parser path.
- **A new gitleaks version.** Run `node tools/port-gitleaks.mjs <version>`. In one change it ports gitleaks' generic-api-key rule into the library check from that release's own config, and sets the version and checksum both CI jobs install. CI's tests then run that gitleaks against the port, on the library and on the test cases, and fail if they disagree.
- **A branch rule that holds pull requests.** The Protect main ruleset makes every change to main go through a pull request, with no approvals required and no force-push or deletion, so it holds no library pull request back. If you add a rule that does, such as a required review, the gate turns on GitHub's auto-merge for a library pull request whose checks passed. If GitHub merges it within the gate's 2-minute wait, the gate deletes the branch and starts Pages as usual. If it merges later, for example after your review, nothing runs: GitHub starts no workflow for an event the workflow token caused, so neither the merge's push nor the pull request closing starts one, and the repo holds no other token. Delete the branch, and run Pages from the Actions tab or let its daily run publish the change.

# Unofficial Sophos Fusion XDR and SIEM Library

> **Unofficial project, not from Sophos.** This is a personal project by an individual. It is not an official Sophos product and it is not built, endorsed, supported, or warranted by Sophos. Raise problems as issues on this repository, not with Sophos support. Report a security problem privately, as [SECURITY.md](SECURITY.md) explains.

A library of parsers, rules, playbooks and connectors for Sophos Fusion that people share, with Parser Studio, a page that helps you write custom parsers and test them in your browser. It has four sections:

- Parsers: custom parsers for Sophos Next-Gen SIEM (Sophos NG-SIEM), each with synthetic samples and the emulator's expected output. Anyone can use them, test them against their own logs, fork them, and add to them.
- Rules: custom detection rules and automatic case rules for sources that come in through a library parser, each tested against that parser's samples. Case rules ship in Test state. The owner reviews every one.
- Playbooks: Sophos Fusion playbook templates to import, each with its setup steps, risk tier, MDR note and rollback. The ones that change tickets, devices or user accounts ship with dry run on. The IT Glue, NinjaOne, Rewst, Slack and Teams playbooks, the three playbook failure playbooks and IOC reputation verdict have no dry run: they only post a message, open a ticket, add a case comment or key findings, or send case fields to Rewst. The owner reviews every one.
- Connectors: custom connectors for products that have no connector from Sophos, or for functions Sophos's connector lacks, which the playbooks call. Each one calls only hosts its vendor documents.

Open the library at https://aaronjacobs000.github.io/sophos-xdr-siem-library/ and Parser Studio at https://aaronjacobs000.github.io/sophos-xdr-siem-library/#/build/sample

This repo was called sophos-ngsiem-parser-studio until October 2026. Links to the old site redirect here, and the old repo's page links here.

![Parser Studio's Test step: an ESET PROTECT parser in the editor on the left, and the parsed NIDS record for one sample line on the right](docs/screenshot.png)

## Parser Studio

1. Sample: paste or drop log lines. The page finds the syslog header and the body format (JSON, CEF, LEEF, key=value, delimited or plain text), the key that splits event types, and a confirm string. It suggests a parent parser with one child per event type when the event types go to different schemas, or a single standalone parser.
2. Map fields: each source key gets a parser field for the schema you pick, from a dictionary of common key names and the shape of each value. You change any mapping, map source values to enum names, add fixed values, and send the rest to `event_metadata`. Plain-text logs get a capture pattern with named groups that you can edit.
3. Test and export: the page writes the scripts and runs every sample through an emulator of the parser language. You see the extractor path and the parsed record for each line, and a lint report. Edit a script and the results update. Then copy the scripts into Sophos Fusion, download a test pack, or share the parsers to the library.

The lint checks syntax and directives, documented functions and their arguments, every `$` field against the destination schema, sub-fields against their types, enum values, regex patterns that Go's RE2 engine rejects, DATETIME layouts, and confirm strings that overlap a parser in the library. Each schema page on docs.sophos.com is linked from the map step.

Mapping is rules only. There is no AI service, and the studio has no backend.

## Privacy

Everything but the stars runs in the browser tab. Your samples are never uploaded and never written to browser storage. The page counts visits with [GoatCounter](https://www.goatcounter.com/), an open-source counter that uses no cookies. It sends the route you open, such as `/parsers/vendor/product`, and on the first page the site that linked you there, and nothing you type or paste. GoatCounter works out the country from the IP address and doesn't keep the address or browser details. A star sends only the entry's id to the library's star API, [library-api/](library-api/), which the page also asks for the star and view counts. The API keeps a salted one-way hash of the IP address, never the address, so each address stars an entry once, and the browser remembers your stars with no sign-in or cookie. The page's content security policy only lets it fetch from the site itself, to read the library, send those counts to GoatCounter, and reach the star API. The site never connects to a Sophos Fusion tenant.

## The emulator and its limits

There is no public Sophos parser engine or parser API, so the emulator follows the [custom parser docs](https://docs.sophos.com/fusion/customer/help/en-us/ManageYourProducts/XDRSecOps/Integrations/CustomParsers/): statements, capture patterns, JSONPath, every documented function but `STRLEN` and `OBJVALS`, which the engine rejects, parent and child routing, `SANITIZE_ALL` and `TRIM_ALL`. Where the docs are silent, it does what the Sophos engine did in a lab tenant. For example, enum fields take names in any case or numbers, sub-fields such as `fileHash$.sha1$` work, the root parser sets `sensor_type`, takes `sensor_id` and the event time from a plain BSD syslog header, and reading a variable that was never set fails the event when the read runs, though not in an IF branch that isn't taken or after `FALSE AND` or `TRUE OR`. The lint marks the few behaviors that haven't been checked as inferred. Sophos Fusion won't save a parser with `*=` anywhere in its code, a comment or a regex included, though Run Test accepts it, so the lint flags it as an error. It saves a `!PARENT` line, which the docs use to extend a global parser, only with Set Global Parent in Parser Script turned on, so the lint warns about one.

The emulator handles the syslog header the way Run Test does: it takes a plain BSD header such as `Oct 14 01:02:03 host` off `message`. A line that starts with a `<PRI>` such as `<134>`, an RFC 5424 header or an ISO time keeps its header: `message` is the whole line, there is no `sensor_id`, and the event time is the ingest time. `eventTimeUsec$` already holds it, in microseconds and to the whole second, when the parser starts. Whether ingest takes the `<PRI>` off first hasn't been checked.

Numbers work the way the engine's do. Every number is a 64-bit float, so a whole number past 9007199254740992 rounds: `9007199254740993` is `9007199254740992`. Text that reads as a number adds to a number or `TRUE`, so `"5" + 5` is `10`, but two texts still join: `"5" + "5"` is `"55"`. A minus sign only works as part of a number such as `-5`. The engine rejects `-x`, `-(3 / 2)` and `x-1`, so write `0 - x` and put spaces around a minus: `x - 1`.

A value of the wrong type often fails the event, and the emulator fails it too. `INT()` reads text only, so a number straight from the JSON fails; use it as it is. A list of one works in a number, bool or enum field, and a longer list fails. A function that takes text joins a list with commas. And a JSONPath only works on the value `JSON()` returned: `json["$.a"]["$.b"]` is NULL, so write `json["$.a.b"]`.

Run Test has a few habits the emulator only reports. Its error messages give line numbers 3 higher than the line in your parser (5 higher in October 2026); the emulator gives your own line numbers. When two children of one parent both match a line, the engine picks one at random the first time, then tries first whichever child took the last line, while the emulator always takes the first one in the file and warns. Reading a field a record doesn't have, such as `r.y$` after only `r.x$ = "1"`, makes Run Test answer only "Internal system error", with no record for any line. And after a parser is deleted or turned off, Run Test can keep using it for about 4.5 minutes, so wait before you test again.

Run Test also leaves out a bool or number field the parser set to `false` or `0`. The live event reads `false` or `0` there, so the emulator and the library's expected records keep it. A field the parser never set reads the same in a live event: `mfa_used = false` finds both, and `mfa_used is null` finds neither. If a detection needs to know which it was, store the value as text too.

A parser whose `!SCHEMA` lists two schemas, such as `scwx.thirdpartyalert,scwx.auth`, writes one record to each. The emulator, the lint and the library checks handle both, and a library entry's `meta.json` can list both. An enum value has to suit each schema that has the field, so use the number where their names differ.

The emulator has been validated against 10 real event types.

The emulator knows the fields in the docs' schema tables, plus the few more the engine was seen to store: `event_type`, `sensor_version` and `source_address` in Antivirus, `source_address` in ManagementEvent, and `sensor_version`, `sensor_event_id` and `event_time_fidelity` in the generic schema. It leaves out `rule_context` in Registry, which the engine drops. The engine's schemas may have others, so a field the emulator drops with a warning may still be stored. A line with no event time gets the ingest time, which for a library entry is its `reference_time`. It also can't see the built-in parsers in your tenant, which may claim the same lines first. A built-in parent sets fields of its own on its children's events, such as `os`, `computer` and `target_host` from the Windows Snare parent, which the emulator leaves out. The engine also tries first whichever of a built-in parent's children took the latest line, so when your child and a built-in one both match, the lines before decide which one takes a line. So a parser that passes here is a tested draft: add it in Sophos Fusion under Security Operations > Integrations > Custom Parsers, test it there with Parse Message and Run Test, then turn it on. With a parent and children, do all of that for the parent first, then for each child: a child can't be tested or turned on while its parent is off. Sophos does not maintain custom parsers, and this tool does not replace Sophos Professional Services, which builds custom parsers for customers.

## The parser library

The library is the `parsers/` folder of this repo, one folder per vendor and product:

```
parsers/eset/eset-protect-on-prem/
  meta.json                              vendor, product, versions, format, ship method, author, license
  ESET_PROTECT_JSON_PARENT.parser.txt    one file per parser
  ESET_PROTECT_JSON_CHILD_NIDS.parser.txt
  ESET_PROTECT_JSON_CHILD_ANTIVIRUS.parser.txt
  samples.log                            synthetic sample lines
  expected.json                          the emulator's result for each line
```

The site publishes a copy of the library each time a change merges, and daily, so a parser shows up a few minutes after it merges. Each entry's page starts with how to add its parsers to Sophos Fusion: every parser's name and script to copy, the values to pick for it, including its parent, and the steps in order. You can also run your own lines through it, or open it in Parser Studio and fork it as a starting point.

It has 174 entries with 472 parsers:

- Network, firewall and web: Allied Telesis AlliedWare Plus, Amazon CloudFront standard logs, Amazon Route 53 Resolver query logs, Apache Tomcat, Appgate SDP, Arista VeloCloud SD-WAN, AWS Network Firewall, Cisco ACI, Cisco Catalyst SD-WAN, Cisco IOS XE Zone-Based Firewall, Cyber Evolution LECS, dnsmasq, DNSFilter, DrayTek Vigor, ExtraHop RevealX detections, F5 BIG-IP ASM, APM and AFM, Fortinet FortiDeceptor, Fortinet FortiManager, Fortinet FortiNAC-F, Fortinet FortiNDR, Fortinet FortiSandbox, Google Cloud DNS query logs, H3C and HPE Comware, HAProxy, HPE Aruba EdgeConnect SD-WAN, HPE Aruba Networking AOS 8 and AOS 10 controllers and gateways, HPE Aruba Networking AOS-CX, Huawei USG and HiSecEngine firewalls, Huawei VRP switches and routers, ISC DHCP and Kea, Juniper Mist, Menlo Security, MikroTik RouterOS, NEC UNIVERGE IX, nginx and Apache access logs, nginx error log, Omnissa Unified Access Gateway, OpenCanary, OpenSSH sshd, OpenVPN, Peplink Balance and Pepwave MAX, Skyhigh Secure Web Gateway, Snort 3, Squid, Stormshield Network Security, Suricata EVE JSON, Tailscale logs, Tenable OT Security, TP-Link Omada, Trellix Intrusion Prevention System (McAfee NSP), Trellix Network Security (NX), Trend Micro Deep Discovery Inspector, Trend Micro TippingPoint SMS, UniFi gateway firewall logs, Vectra AI Respond UX, VMware NSX, Yamaha RTX and NVR routers, Zscaler Private Access and Zyxel USG FLEX, ATP and ZyWALL VPN.
- Email: Barracuda Email Security Gateway and Email Gateway Defense, Cisco Secure Email Gateway, Exchange Server message tracking, FortiMail, Postfix and Red Sift OnDMARC.
- Endpoint and application control: Airlock Digital, Arctic Wolf Aurora Protect Desktop (CylancePROTECT), Bitdefender GravityZone, Carbon Black Cloud, Cisco Secure Endpoint, Cortex XDR alerts, CyberArk Endpoint Privilege Manager, Cybereason, ESET PROTECT On-Prem (JSON) and ESET PROTECT Cloud, Fortinet FortiEDR, Kaspersky Security Center, Linux auditd, Microsoft Sysmon, osquery, ThreatDown Nebula and OneView, ThreatLocker Detect, Trend Micro Apex Central, WatchGuard Endpoint Security, Windows PowerShell and AppLocker and WithSecure Elements.
- Identity, access and secrets: 1Password Business, Azure Key Vault, BeyondTrust Password Safe, BeyondTrust Privileged Remote Access and Remote Support, Bitwarden, Fireblocks, HashiCorp Vault, JumpCloud Directory Insights, Keeper Security, Microsoft NPS accounting logs, Netwrix Auditor, NordPass Business, OneLogin, PingFederate, PingOne, RSA SecurID Authentication Manager, SailPoint Identity Security Cloud, Tenable Identity Exposure and Thales CipherTrust Manager.
- Cloud, DevOps and security operations: Amazon Security Lake, Ansible, Atlassian organization audit logs, AWS Security Hub CSPM findings, Azure SQL auditing, Citrix DaaS and Citrix Cloud, Docker container logs, Dynatrace audit events, Fortinet FortiCNAPP, GitHub Enterprise Cloud audit logs, GitLab audit events, Google Workspace audit logs, Kubernetes audit logs (AKS and EKS), Slack audit logs, Snowflake login history, SQL Server audit, Wazuh alerts, Workday user activity and Zoom sign-in and operation logs.
- Vulnerability and exposure management: Cortex Xpanse, Qualys VMDR, Rapid7 InsightVM and runZero alert webhooks.
- Backup, storage and data protection: Commvault, Druva Cloud Platform, Forcepoint DLP, Fortinet FortiDLP, IBM Guardium Data Protection, Kiteworks Private Data Network, Nasuni Edge Appliance, Symantec DLP and Veritas NetBackup.
- MSP tools: Autotask, Auvik, ConnectWise ScreenConnect, Datto RMM, Hudu, Huntress, IT Glue, Kaseya VSA 10 and 9.5, N-able N-central and N-sight RMM, NinjaOne, Splashtop, Syncro and TeamViewer.
- Devices and AI audit: IBM MaaS360, Microsoft Intune audit logs, OpenAI ChatGPT Enterprise compliance logs, OpenAI API Platform audit logs and the Claude Compliance API activity feed.
- Voice and contact center: 3CX, AudioCodes Mediant SBC, Cisco Unified Communications Manager, Cisco Webex, FreePBX and Asterisk, Genesys Cloud CX, GoTo Connect admin activity, Microsoft Teams Phone call logs, RingCentral RingEX audit trail, Zoom Contact Center and Zoom Phone.
- Other: Cisco UCS, IBM i security audit journal, Nutanix Prism Central, QNAP QTS and QuTS hero, Synology DSM and VMware ESXi.

Every sample is synthetic. Library parsers have passed the emulator and the repo's checks, and an entry is marked tenant tested only when someone reports a passing Run Test.

## Bridges

Some sources only offer a pull API, and some push webhooks that can't add the header HTTP Ingest needs, so a parser alone can't get their logs into Sophos NG-SIEM. The `bridges/` folder holds small scripts that poll those APIs or relay those webhooks, and send each record to a Sophos NG-SIEM HTTP Ingest integration. There are bridges for the OpenAI and Anthropic enterprise compliance logs ([bridges/ai-compliance-logs](bridges/ai-compliance-logs/)), 1Password Business, Amazon Security Lake (through Amazon Athena), Atlassian organization audit logs, Bitwarden, Cisco Secure Endpoint, Cisco Webex audit and call history, Citrix DaaS and Citrix Cloud, Cortex Xpanse alerts, CyberArk Endpoint Privilege Manager, Datto RMM, Druva Cloud Platform, Dynatrace audit events, ESET PROTECT Cloud (through ESET Connect), Fireblocks audit logs, Genesys Cloud audit logs, Google Workspace, GoTo Connect admin activity, IBM MaaS360, IT Glue, JumpCloud Directory Insights, Kaseya VSA 10 and 9.5, Menlo Security, Microsoft Teams Phone call logs, N-able N-sight RMM, Netwrix Auditor, NordPass Business, Qualys VMDR detections, Rapid7 InsightVM findings, Red Sift OnDMARC, RingCentral RingEX audit trail, SailPoint Identity Security Cloud, Slack audit logs, Snowflake login history, Syncro, Tailscale, TeamViewer, TP-Link Omada, WithSecure Elements, Workday user activity and Zoom, including Zoom Phone and Zoom Contact Center reports if you turn them on. A Google Cloud Pub/Sub bridge ([bridges/google-cloud-pubsub](bridges/google-cloud-pubsub/)) pulls the logs a Cloud Logging sink routes to Pub/Sub, such as Google Cloud DNS query logs. A webhook relay ([bridges/webhook-relay](bridges/webhook-relay/)) covers Huntress, ConnectWise ScreenConnect, Hudu, Autotask, Juniper Mist, FortiCNAPP and Fireblocks. Bridges are tested against the vendors' documented response shapes, not live services.

A library entry that needs a bridge names it in `meta.json`, for example `"bridge": "bridges/ai-compliance-logs"`. Its card in the studio shows a **needs a bridge** badge, and its page shows the bridge's README and Python script, with Copy and Download. Bridges are code that people run, so the maintainer reviews every one before it merges.

Bridges were called collectors until October 2026, when they were renamed so nobody mistakes them for the Sophos data collector. The old `"collector"` key and `COLLECTOR_*` settings still work.

## Rules

Rules turn a library source's events into detections and cases. There are two kinds of entry, one folder each:

```
rules/thinkst/opencanary-honeypot-activity/
  meta.json        kind, the parser it needs, schema, sensor types, volume, MDR note, tested status
  rules.yaml       the detection rules: the fields of the Create Rule form
  tests.json       the parser's sample lines each rule must trigger, and lines none may
rules/thinkst/opencanary-one-case-per-source-ip/
  meta.json        kind, the detection rules it collects, MDR note, tested status
  case-rule.yaml   the automatic case rule and its case template, as Automatic Cases exports them
rules/sophos-coverage.json   what Sophos's own rules cover, by schema, for the overlap check
```

Rules are only for sources that reach Sophos NG-SIEM through a library parser, and each query matches that parser's sensor type. Sophos's own detectors cover its products and built-in integrations, and its IP Watchlist, Domain Watchlist and DGA detectors already run on custom-parsed addresses and domains, so the library takes no rules for those and no IOC rules. Sophos MDR doesn't work custom detections, and cases from your own case rules are Managed By Self.

Sophos Fusion has no export or import for custom detection rules, so you add each one under Security Operations > Rules > Create Rule from the fields on its page. A case rule imports as YAML, but in a lab tenant an imported case rule opened no case until it was saved once more with `updateCaseRule` and no change. `node tools/case-rule-install.mjs rules/<vendor>/<name> --env-file <path> --install` imports the file and makes that call, or `--method create` makes the rule with `createCaseRule`. Without `--install` it only reads the tenant and says what it would do.

Tenants list one of two sets of case types, and the tool reads which one first. Older tenants list Security Case, Incident Response, Threat Hunt and Informational: there the import makes the template's `SECURITY_INVESTIGATION` a Security Case. Newer tenants list Investigation, Other, Threat Hunt and Health Check, and more on some: there the import refuses the template with "invalid investigation type provided: SECURITY_INVESTIGATION", so the tool creates it with `createCaseTemplate` as an Investigation case (severity High from the file's priority 3, status New, Managed By Self, no assignee), then imports the rule on its own, which links it to the template by name. So far XDR tenants without Sophos MDR have listed the older set and Sophos MDR tenants the newer one. A tenant with neither Security Case nor Investigation gets a message and no write.

The checks parse each query with a small reader for the query language rules use, check every field against the schema and the fields rules can't match, refuse regex the rule engine can't run, and run the rules on the parser's samples in the emulator, which has to give exactly what `tests.json` lists. A parser entry's page lists the rules for it, and Run the rules too in its tester shows which rule each line you paste would trigger. `node tools/ql-check.mjs rules/<vendor>/<name> --env-file <path>` runs each query in Data Lake Search in a tenant that ingests the samples and checks it returns the lines the offline check predicts. An entry is marked search-tested, or ran in a tenant, only after that.

## Playbooks and connectors

Sophos Fusion exports and imports playbook templates and custom connectors as YAML, so the library holds the files you import, as Sophos Fusion exports them:

```
playbooks/sophos/sophos-mobile-lock/
  template.yaml    the template, without tenantId or icon
  meta.json        use case, trigger to set, connections, risk tier, MDR note, rollback, tested status
  SETUP.md         the trigger, inputs and connections to set, which a template can't carry
connectors/sophos/sophos-mobile/
  connector.yaml   the connector
  meta.json        how it signs in, and each function's risk tier
  README.md        what to set up before you add a connection
connectors/allowed-hosts.json   the hosts each vendor documents, the only ones a connector may call
```

To use one, import the library connector it needs under Security Operations > Automations > Connectors > Connector Library and add a connection, import `template.yaml` under Automations > Playbooks > Templates, then choose Use this Template and set it up. Sophos Fusion turns a new playbook on when you save it, so turn it off on its page until you're ready to run it against a test target. One with no dry run acts for real from the moment you save it. Each entry's page on the site has the YAML to copy or download, and its setup steps.

Playbooks act on tenants, so nothing under `playbooks/` or `connectors/` merges on its own: the checks label each pull request for review and the owner merges it. Entries that change tickets, devices or user accounts ship with dry run on, except the two that open playbook failure tickets, which have none. The Autotask PSA, ConnectWise PSA and ServiceNow case syncs open a ticket only for cases at or above a minimum severity and managed by whoever you choose. They have no per-run limit, since each run handles one case. The two Sophos Mobile playbooks act only on devices in the device groups you list, and a run that finds more devices than its per-run limit, 1 by default, acts on none. Disable dormant users (Entra ID) and Disable dormant users in Active Directory each act on one user per run, the one in the Sophos ITDR finding that started it, and only when that user is in a domain you list, isn't an admin and isn't on its excluded list. Each needs one connection, so you set up the one for each directory you have. Disable inactive users runs on a schedule and acts on at most 10 Entra ID users per run by default, with the same domain, admin and excluded-list checks. Disable inactive users in Entra ID and Active Directory does the same for tenants with both directories and also disables synced users in Active Directory, so it needs both connections. Malicious URL click response acts on the users in the case that started it, at most 3 per run by default, with the same domain and excluded-list checks, and only on self-managed cases unless you turn that off. The three Sophos Endpoint playbooks act only on devices in the device groups you list. Sophos Endpoint scan case devices and Sophos Endpoint reset health on case close act on the devices the case names, at most 5 and 3 per run by default, and only on self-managed cases unless you turn that off. Reset health clears every alert on a device with no undo, so that playbook acts once, on the update that closes the case. Sophos Endpoint tamper protection passwords acts on every device in the groups, at most 25 per run by default, and never turns tamper protection off. Microsoft 365 account takeover cleanup acts on the users in the Sophos ITDR finding, detection or case that started it, at most 1 per run by default, with the same domain and excluded-list checks, and only on self-managed cases unless you turn that off. It resets the password to a random one, revokes sessions, requires a password change, turns off inbox rules that forward, redirect or delete mail and confirms the user as compromised where the tenant has Entra ID P2, and disables the account only if you turn that on. Phishing triage and purge searches only mailboxes in the domains you list, never the sender's own, and moves copies to Recoverable Items without deleting anything; a run that finds copies in more than 20 mailboxes by default moves none. Both can ask first: with Ask for approval first on, a run writes an approval request on the case and changes nothing, and Approval before acting runs it once someone approves it in Teams or Slack through the chat bridge. It trusts only a decision the chat bridge's API credential wrote and a request a playbook wrote, runs each request once, and does nothing on a denied or expired request. Ransomware containment chain acts on the devices, hashes and Microsoft 365 user named in the Critical ransomware or hands-on-keyboard detection, or the case, that started it, at most 3 devices, 3 hashes and 2 users per run by default, isolates servers only if you turn that on, and never blocks the hashes of a detection that names a Windows program; it can hold the isolation and the user step for an approval the same way. Ransomware containment chain without Microsoft 365 is the same chain without the user step or approvals. Playbook failure alerts posts to Teams, Slack or Google Chat, and Autotask PSA playbook failure tickets and ConnectWise PSA playbook failure tickets open a ticket, when a playbook run fails or finishes with the outcome FAIL and when Sophos Fusion raises a health event. They never act on a run that a Playbook Execution event started, so they can't loop. IOC reputation verdict only reads VirusTotal, AbuseIPDB, GreyNoise and urlscan.io through the library's connectors, never sends them private, reserved or internal values, checks at most 10 indicators per run by default, and changes key findings only on self-managed cases. Auto-block network IOCs blocks the IP addresses, domains and URLs a High or Critical detection or a case names only when IOC reputation verdict calls them malicious by default, never private, allowlisted or known good ones, at most 3 per run by default, and unblocks them after 12 hours by default unless an analyst comments keep block with the block ID on the case. It calls Sophos Firewall only when Sophos Central lists one, and says on the case when it skips it. Leaked credential and VIP exposure alerts acts on one user per run, the one in the Sophos ITDR finding that started it, and changes only a user in the domains you list who isn't on its excluded list and isn't a VIP (a VIP exposure finding, ITDR's VIP mark, VIP users, VIP groups and, by default, admins); it resets the password and revokes sessions only for password leak findings. The checks catch YAML and CEL that don't parse, names and versions, dependencies on the entry's own connectors, task references, a risk tier lower than what the template calls, hosts that aren't on the allowlist, wipe-type actions, and tenant IDs, icons, credentials, webhook URLs and personal data. They run offline; `playbookValidateDSLV2` in a tenant is the authority on a template, and an entry records when it passed.

Sophos Fusion ships case sync templates for several ticketing tools. The library adds ConnectWise PSA, Autotask PSA and ServiceNow, which Sophos Fusion has a connector for but no template. Each opens a ticket when a case is created, adds changes and comments as notes, links the ticket on the case and closes it with the case. For HaloPSA, use Sophos Fusion's own Halo ITSM connector and Halo ITSM Case Sync template: HaloPSA has the same Halo API, so set the connection's URL to your HaloPSA host and its grant URL to that host's `/auth/token`, with `?tenant=` for a hosted instance. Check which Halo priority each case severity gets before you rely on it. This is untested against a HaloPSA instance.

## Chat bridge

Sophos Fusion playbooks can post a case to Teams or Slack, but can't take a reply. [chat-bridge/](chat-bridge/) is a small Cloudflare Worker that does: from a Teams outgoing webhook command or a Slack button, it sets a case's status, adds a comment or records an approval decision through the Sophos Fusion Cases API, after checking the request's signature, and names the person who acted in the case comment. It pairs with the Teams case chat sync and Slack case chat sync playbooks, which work without it, and carries the approve and deny answers that the Approval before acting playbook needs. The maintainer reviews every change to it.

## Contributing

Parsers: use **Share to the library** on the Test step. It runs the same checks as the repo, then you either open a pull request in the browser or fill in an issue form, both with your GitHub account. A workflow checks every submission. When the checks pass and the entry is new or already yours, it can merge without waiting for a person. Rules: open a pull request; the owner reviews each one. Playbooks and connectors: fill in the playbook or connector issue form, or open a pull request; the owner reviews each one. [CONTRIBUTING.md](CONTRIBUTING.md) has the details.

## Run it locally

You need Node.js 22 or later. There are no packages to install.

```bash
git clone https://github.com/Aaronjacobs000/sophos-xdr-siem-library.git
cd sophos-xdr-siem-library
npm test                 # unit tests
npm run validate         # the library checks CI runs
npm run build            # builds the site into _site/
npm run serve            # serves _site/ on http://127.0.0.1:8080
```

The emulator also runs from the command line:

```bash
node tools/emulate.mjs --entry parsers/oisf/suricata
node tools/emulate.mjs --lint samples.log TOP.parser.txt CHILD.parser.txt
```

`npm run schemas` rebuilds the schema data from the public schema pages.

## Project layout

| Path | What it holds |
| --- | --- |
| `studio/` | The static site. `studio/core/` is the emulator, lint, detection, mapping and library code, shared by the page and the Node tools. `studio/app/` is the interface. |
| `parsers/` | The parser library. |
| `rules/` | Detection rule sets and case rules, and the snapshot of Sophos's own rule coverage the checks read. |
| `playbooks/` | Playbook templates, each with its metadata and setup steps. |
| `connectors/` | Custom connectors, and the allowlist of the hosts they may call. |
| `bridges/` | Example bridges for pull-only sources and a relay for webhooks, each with a README and unit tests. The maintainer reviews every one. |
| `chat-bridge/` | The Cloudflare Worker that carries Teams and Slack replies back to Sophos Fusion cases. Its tests are `test/chat-bridge.test.mjs`. |
| `library-api/` | The Cloudflare Worker behind the site's stars, its Most viewed sort and its Popular tags. Its tests are `test/library-api.test.mjs`. |
| `tools/` | Command-line tools and the scripts the workflows run. |
| `test/` | Unit tests (`node --test`). |
| `.github/workflows/` | CI, the library checks for pull requests, the issue-form route, the review label, and the Pages deploy. |

## License

MIT. See [LICENSE](LICENSE) and [ATTRIBUTIONS.md](ATTRIBUTIONS.md). Sophos, Sophos NG-SIEM and Sophos Fusion are names of Sophos Ltd, used here only to say what the tool works with.

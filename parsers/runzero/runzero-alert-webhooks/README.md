# runZero alert webhooks to Sophos NG-SIEM

runZero sends alerts by email or webhook, not syslog. A runZero Webhook channel can add the `Authorization` header Sophos NG-SIEM HTTP Ingest needs, so no bridge is involved. Every alert goes to the third-party alert schema through `RUNZERO_WEBHOOK_JSON_STANDALONE_THIRDPARTYALERT`.

## Set it up

1. In Sophos Fusion, add an HTTP Ingest integration (Security Operations > Integrations > Marketplace > Custom) and copy its URL and key.
2. In runZero, go to Alerts > Templates > Create Template:
   - Template type: JSON
   - Subject line: leave it empty
   - Body: the template below, as one line
3. Go to Alerts > Channels > Create Channel:
   - Channel type: Webhook
   - Webhook URL: the HTTP Ingest URL
   - Additional headers: `Authorization: Bearer <integration key>`
4. Go to Alerts > Rules > Create Rule for each event below, with Action Notify, your channel and your template.

Template body:

```text
{"source":"runZero","runzero_event":"{{rule.event}}","rule":"{{rule.name}}","rule_id":"{{rule.id}}","event_id":"{{event.id}}","created_at":"{{event.created_at}}","success":"{{event.success}}","source_type":"{{event.source_type}}","source_name":"{{event.source_name}}","target_type":"{{event.target_type}}","target_name":"{{event.target_name}}","organization":"{{organization.name}}","site":"{{site.name}}","found":"{{search.found}}","search_url":"{{search.url}}","task":"{{task.name}}","task_url":"{{task.url}}","explorer":"{{explorer.name}}","agent":"{{event.agent_name}}","agent_ip":"{{event.agent_internal_ip}}","assets_new":"{{scan.assets_new}}","assets_offline":"{{scan.assets_offline}}","assets_online":"{{scan.assets_online}}","assets_changed":"{{scan.assets_changed}}","assets":[{{#query.assets}}{"state":"match","id":"{{id}}","names":"{{#names}}{{.}} {{/names}}","addresses":"{{#addresses}}{{.}} {{/addresses}}","macs":"{{#macs}}{{.}} {{/macs}}","type":"{{type}}","os":"{{os}}","hw":"{{hw}}"},{{/query.assets}}{{#report}}{{#new}}{"state":"new","id":"{{id}}","names":"{{#names}}{{.}} {{/names}}","addresses":"{{#addresses}}{{.}} {{/addresses}}","macs":"{{#macs}}{{.}} {{/macs}}","type":"{{type}}","os":"{{os}}","hw":"{{hw}}"},{{/new}}{{#offline}}{"state":"offline","id":"{{id}}","names":"{{#names}}{{.}} {{/names}}","addresses":"{{#addresses}}{{.}} {{/addresses}}","macs":"{{#macs}}{{.}} {{/macs}}","type":"{{type}}","os":"{{os}}","hw":"{{hw}}"},{{/offline}}{{#online}}{"state":"online","id":"{{id}}","names":"{{#names}}{{.}} {{/names}}","addresses":"{{#addresses}}{{.}} {{/addresses}}","macs":"{{#macs}}{{.}} {{/macs}}","type":"{{type}}","os":"{{os}}","hw":"{{hw}}"},{{/online}}{{#changed}}{"state":"changed","id":"{{id}}","names":"{{#names}}{{.}} {{/names}}","addresses":"{{#addresses}}{{.}} {{/addresses}}","macs":"{{#macs}}{{.}} {{/macs}}","type":"{{type}}","os":"{{os}}","hw":"{{hw}}"},{{/changed}}{{/report}}null],"services":[{{#query.services}}{"address":"{{address}}","port":"{{port}}","transport":"{{transport}}","protocol":"{{protocol}}","summary":"{{summary}}","names":"{{#names}}{{.}} {{/names}}","os":"{{os}}"},{{/query.services}}null],"findings":[{{#findings_with_instances}}{"code":"{{finding_code}}","name":"{{finding_name}}","category":"{{finding_category}}","risk_rank":"{{finding_risk_rank}}","new_count":"{{new_vulnerability_count}}","old_count":"{{old_vulnerability_count}}"},{{/findings_with_instances}}null],"rapid_response":[{{#rapid_response_with_matches}}{"id":"{{id}}","name":"{{query.name}}","finding_code":"{{query.finding_code}}","exploitable":"{{query.exploitable}}","cve":"{{query.cve}}","new_count":"{{new_count}}","old_count":"{{old_count}}"},{{/rapid_response_with_matches}}null]}
```

Keep it on one line. HTTP Ingest reads each line of a request as its own record, and runZero escapes line breaks inside values, so a one-line template gives one record per alert. Keep `"source":"runZero"` and `"runzero_event"` as the first two keys, because the parser's confirm string looks for them. Don't add a top-level key named `event`: HTTP Ingest keeps only the value of a top-level `event` key, and the parser would never see the alert.

The lists (`assets`, `services`, `findings`, `rapid_response`) end in `null` so the JSON stays valid when a section is empty, the same trick runZero's own JSON example uses. Names, addresses and MAC addresses render space separated.

## Which runZero events to send

| runZero event | What it sends | Severity the parser sets |
| --- | --- | --- |
| `findings-with-instances` | A finding whose instances changed: name, category, risk rank, counts | From the risk rank |
| `rapid-response-with-matches` | Assets matching a runZero Rapid Response query, with CVEs | HIGH if runZero marks it exploited, otherwise MEDIUM |
| `new-assets-found` | Up to 10 new assets from a scan | LOW |
| `assets-now-offline`, `assets-back-online`, `assets-changed` | Up to 10 assets from a scan | INFO |
| `asset-query-results`, `service-query-results` | Up to 10 matches for one of your own runZero queries | LOW |
| `agent-offline` | An Explorer that has been offline for 30 minutes | LOW |
| `user-promoted`, `auth-mfa-removed`, `user-mfa-reset`, `sso-settings-updated` | Console changes to who has superuser rights or how they sign in | MEDIUM |
| `organization-export-token-created`, `organization-export-token-reset`, `organization-api-key-created`, `client-api-key-created`, `api-client-created` | A new key that can read the whole asset inventory | MEDIUM |
| Other console events, such as `login-failed` | The user, the target and whether it worked | INFO, or LOW when it failed |

Scope `new-assets-found` in runZero with **Limit to site** to the networks where a new device needs an owner, such as server, OT or payment networks. Across every site it can fire after any scan that finds a new phone or laptop.

## Not checked against a live account

runZero documents the template variables, not complete webhook bodies, and this entry was built without a runZero account. The samples are the template above rendered with runZero's documented variables. Three things are assumptions:

- `findings_with_instances` and `rapid_response_with_matches` are the variable names the template docs give those objects. If either renders empty, the alert still arrives with the rule, event, site and time.
- The parser maps one finding per alert.
- `event.created_at` renders as `2006-01-02 15:04:05 -0700`, as the template docs show. Any other format gets the ingest time.

Send a test notification from the channel and compare it with `samples.log` before you rely on it.

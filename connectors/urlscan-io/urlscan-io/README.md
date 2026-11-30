# urlscan.io connector (unofficial)

A custom connector for Sophos Fusion playbooks that finds scans of a domain or URL that already exist on [urlscan.io](https://docs.urlscan.io/pages/api-intro) and reads their verdicts. It only reads: it never submits a URL for scanning, so the only thing it sends is the domain or URL it searches for. Sophos and urlscan.io don't make, maintain or support it.

The playbook [IOC reputation verdict](../../../playbooks/sophos/ioc-reputation-verdict/) uses it.

## Functions

| Function | Call | Risk tier |
| --- | --- | --- |
| `validate` | `GET /api/v1/search/?q=date:>now-7d&size=1` | lookup |
| `searchDomain` | `GET /api/v1/search/`, scans whose page is on the domain | lookup |
| `searchUrl` | `GET /api/v1/search/?q=page.url:"{url}"` | lookup |
| `getResult` | `GET /api/v1/result/{uuid}/` | lookup |

The searches return the newest scans first, each with its `uuid`, `time`, `url`, `domain`, `ip`, `status` and `title`. `getResult` returns the overall verdict (`malicious`, `score`), its `categories` and imitated `brands`, and engine detections. A scan that doesn't exist answers `found: false`.

Searching on verdicts directly (`verdicts.malicious`) needs a paid plan, so the playbook reads the newest scan's result instead.

## Before you add a connection

- API key: in urlscan.io, go to Settings & API > API Keys.
- urlscan.io's terms keep the free service to personal, non-commercial use. A business or an MSP needs a commercial plan.

## Add it

1. In Sophos Fusion, go to Security Operations > Automations > Connectors > Connector Library and import `connector.yaml`.
2. Add a connection to it with the settings below.
3. Use Test on the connection. It runs one search.

| Setting | Value |
| --- | --- |
| Authentication | API Key |
| Header | `API-Key` |
| Key | The API key |

## Tested

Every function ran against the live API from a Sophos Fusion tenant on 2026-12-01 with a free key.

## Sources

- API: https://docs.urlscan.io/pages/api-intro

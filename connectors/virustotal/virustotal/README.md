# VirusTotal connector (unofficial)

A custom connector for Sophos Fusion playbooks that reads [VirusTotal API v3](https://docs.virustotal.com/reference/overview) reports on IP addresses, domains, URLs and file hashes. It only reads: it never uploads a file, submits a URL or votes. Sophos and VirusTotal don't make, maintain or support it.

The playbook [IOC reputation verdict](../../../playbooks/sophos/ioc-reputation-verdict/) uses it.

## Functions

| Function | Call | Risk tier |
| --- | --- | --- |
| `validate` | `GET /api/v3/ip_addresses/192.0.2.1` | lookup |
| `lookupIp` | `GET /api/v3/ip_addresses/{ip}` | lookup |
| `lookupDomain` | `GET /api/v3/domains/{domain}` | lookup |
| `lookupUrl` | `GET /api/v3/urls/{base64 of the URL}` | lookup |
| `lookupFile` | `GET /api/v3/files/{hash}` | lookup |

Each lookup returns `found`, the engine counts (`malicious`, `suspicious`, `harmless`, `undetected`), `reputation` and `last_analysis_date`, plus the network owner for an IP, the categories for a domain, and the threat label and common name for a file. With no report it answers `found: false`, not an error.

## Before you add a connection

- API key: in VirusTotal, open your profile > API key.
- The free public API allows 4 lookups a minute and 500 a day, and [VirusTotal's terms](https://docs.virustotal.com/reference/public-vs-premium-api) say it must not be used in commercial products or services, or in business workflows that don't contribute files. A business or an MSP needs a premium key.

## Add it

1. In Sophos Fusion, go to Security Operations > Automations > Connectors > Connector Library and import `connector.yaml`.
2. Add a connection to it with the settings below.
3. Use Test on the connection. It looks up one IP address.

| Setting | Value |
| --- | --- |
| Authentication | API Key |
| Header | `x-apikey` |
| Key | The API key |

## Tested

Every function ran against the live API from a Sophos Fusion tenant on 2026-12-01 with a free key. A rate limit answer (429) was not seen, so that path wasn't run.

## Sources

- API reference: https://docs.virustotal.com/reference/overview
- Public and premium API limits and terms: https://docs.virustotal.com/reference/public-vs-premium-api

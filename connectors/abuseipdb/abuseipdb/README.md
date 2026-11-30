# AbuseIPDB connector (unofficial)

A custom connector for Sophos Fusion playbooks that reads an IP address's record from the [AbuseIPDB API v2](https://docs.abuseipdb.com/) check endpoint. It only reads: it never reports an address. Sophos and AbuseIPDB don't make, maintain or support it.

The playbook [IOC reputation verdict](../../../playbooks/sophos/ioc-reputation-verdict/) uses it.

## Functions

| Function | Call | Risk tier |
| --- | --- | --- |
| `validate` | `GET /api/v2/check?ipAddress=198.51.100.1` | lookup |
| `checkIp` | `GET /api/v2/check?ipAddress={ip}&maxAgeInDays={days}` | lookup |

`checkIp` returns the abuse confidence `score` (0 to 100), `reports` and `distinct_users` in the period, `is_whitelisted`, `is_tor`, `is_public`, the `isp`, `domain`, `country` and `usage_type`, and `last_reported`.

## Before you add a connection

- API key: in AbuseIPDB, go to User Account > API and create a v2 key.
- The free plan allows 1,000 checks a day, and AbuseIPDB's terms keep free plans to non-commercial use. A business or an MSP needs a paid plan ([pricing](https://www.abuseipdb.com/pricing)).

## Add it

1. In Sophos Fusion, go to Security Operations > Automations > Connectors > Connector Library and import `connector.yaml`.
2. Add a connection to it with the settings below.
3. Use Test on the connection. It checks one IP address.

| Setting | Value |
| --- | --- |
| Authentication | API Key |
| Header | `Key` |
| Key | The API key |

## Tested

Both functions ran against the live API from a Sophos Fusion tenant on 2026-12-01 with a free key, including an address AbuseIPDB refused (422).

## Sources

- API reference: https://docs.abuseipdb.com/
- Plans and limits: https://www.abuseipdb.com/pricing

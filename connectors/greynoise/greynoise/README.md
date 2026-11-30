# GreyNoise Community connector (unofficial)

A custom connector for Sophos Fusion playbooks that looks up an IP address in the [GreyNoise Community API](https://docs.greynoise.io/docs/using-the-greynoise-community-api). It tells internet background noise (mass scanners) and known business services (cloud providers, CDNs, update servers) apart from addresses nobody else sees. It only reads. Sophos and GreyNoise don't make, maintain or support it.

The playbook [IOC reputation verdict](../../../playbooks/sophos/ioc-reputation-verdict/) uses it.

## Functions

| Function | Call | Risk tier |
| --- | --- | --- |
| `validate` | `GET /v3/community/203.0.113.1` | lookup |
| `lookupIp` | `GET /v3/community/{ip}` | lookup |

`lookupIp` returns `noise` (seen scanning in the last 90 days), `riot` (a known business service), `classification` (benign, malicious or unknown), `name`, `last_seen` and GreyNoise's `message`. An address GreyNoise hasn't seen answers `found: false`, not an error.

## Before you add a connection

- With no key, GreyNoise allows a small number of lookups from the tenant's address. On 2026-12-01 its headers said 25 a week, shared with everyone else calling from the same address.
- A free account with a business email gets a key with 50 lookups a week. GreyNoise's terms keep free access to non-commercial use, so a business or an MSP needs a paid plan.

## Add it

1. In Sophos Fusion, go to Security Operations > Automations > Connectors > Connector Library and import `connector.yaml`.
2. Add a connection to it: API Key with the header `key`, or None to use the keyless allowance.
3. Use Test on the connection. It looks up one IP address.

## Tested

`lookupIp` ran against the live API from a Sophos Fusion tenant on 2026-12-01 with a keyless connection. A connection with a key was not tested.

## Sources

- Community API: https://docs.greynoise.io/docs/using-the-greynoise-community-api

# Sophos Endpoint containment connector (unofficial)

A custom connector for Sophos Fusion playbooks that calls the [Sophos Endpoint API](https://developer.sophos.com/reference/endpoint-v1/). It finds the devices that report an IP address, isolates and releases a device, and blocks and unblocks an IP address on every Sophos-protected device. The Sophos Endpoint connector Sophos manages can isolate a device but has no function to block an IP address or look a device up by one. Sophos doesn't make, maintain or support this one.

[Thinkst Canary containment](../../../playbooks/thinkst/thinkst-canary-containment/) uses it, through the [Sophos Endpoint containment activity](../../../playbooks/sophos/sophos-endpoint-containment-activity/), which lets one playbook have a connection for each of several tenants.

## Functions

| Function | Call | Risk tier |
| --- | --- | --- |
| `validate` | `GET /endpoint/v1/endpoints?pageSize=1` | lookup |
| `findDevicesByIp` | `GET /endpoint/v1/endpoints?ipAddresses=...` | lookup |
| `listBlockedAddresses` | `GET /endpoint/v1/settings/blocked-addresses` | lookup |
| `isolateDevice` | `POST /endpoint/v1/endpoints/isolation`, enabled true | reversible action |
| `releaseDevice` | `POST /endpoint/v1/endpoints/isolation`, enabled false | reversible action |
| `blockAddress` | `POST /endpoint/v1/settings/blocked-addresses/bulk` | reversible action |
| `unblockAddress` | `POST /endpoint/v1/settings/blocked-addresses/bulk/delete` | reversible action |

- `findDevicesByIp` takes one address. A range finds nothing. An offline device keeps its last address for months, so check `online` and `lastSeenAt`.
- `blockAddress` adds the address to Block compromised IP addresses, the tenant-wide list under Global Settings > Protection and Remediation > Allow and Block > Network. Sophos removes it after `days`, 1 to 365. The same address can be on the list twice, each with its own ID.
- `isolateDevice` and `releaseDevice` answer with the device under `items` when Sophos accepted the request, and under `errors` with an `errorCode` and `errorMessage` when it didn't. Accepted means requested: the device isolates when it next checks in.

## Limits of the block

- Block compromised IP addresses covers Windows and Linux devices, up to 500 addresses and ranges a tenant.
- Its switch, Block communications with specified IP addresses, must be on. The API adds addresses whether it is on or off, and no documented call reads it, so check it in Sophos Fusion.

## Before you add a connection

- **Credential:** create an API credential under Global Settings > Access Control > API Credentials, in the tenant you want to act in. Service Principal Management can call every function. Service Principal ReadOnly can call the three lookups only; the rest answer 403.
- **Another tenant:** blocks and isolation happen in the tenant the connection names, whichever tenant the playbook runs in. Anyone who can edit playbooks where the connection is stored can then act in that other tenant, so give each connection its own credential, and delete the credential when you stop using it.
- **Expiry:** Sophos Fusion removes an expired API credential without a warning, and the connection stops working. Set a reminder to replace it.
- **Tenant ID and host:** call `GET https://api.central.sophos.com/whoami/v1` with the credential's token. It returns the tenant `id` and `apiHosts.dataRegion`, such as `https://api-au01.central.sophos.com`.

## Add it

1. In Sophos Fusion, go to Security Operations > Automations > Connectors > Connector Library and import `connector.yaml`.
2. Add a connection to it with the settings below.
3. Use Test on the connection. It reads one device.

| Setting | Value |
| --- | --- |
| Authentication | OAuth Client Credentials |
| Grant URL | `https://id.sophos.com/api/v2/oauth2/token` |
| Client ID and Client Secret | The API credential's |
| Scopes | `token` |
| Sophos Endpoint API host | The host of that tenant's data region: us01, us03, eu01, eu02, ca01, au01, jp01, br01 or in01 |
| Tenant ID | From whoami |

## Sources

- Endpoint API: https://developer.sophos.com/reference/endpoint-v1/
- Block compromised IP addresses: https://docs.sophos.com/fusion/customer/help/en-us/index.html?contextId=block-ips
- Getting a token and whoami: https://developer.sophos.com/getting-started-tenant/
- Regions: https://developer.sophos.com/concepts/regions/
- Rate limits: https://developer.sophos.com/concepts/rate-limits/

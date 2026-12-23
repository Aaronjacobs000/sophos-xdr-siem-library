# Set up Thinkst Canary containment

A template carries no trigger, connections or settings, so you set them up once in your tenant. The playbook ships with dry run on and with blocking and isolation off.

## 1. Check what your canaries send

You need Sophos Fusion's own Thinkst Canary integration, already receiving incidents. In Data Lake Search, run:

```
from thirdparty where sensor_type = 'Thinkst Canary' earliest=-7d
```

Look at `title`, `source_address`, `destination_address`, `source_user_name` and `source_host_name` on a real touch. Without a `source_address` the playbook can still post, but can't block or isolate. Then check that Sophos raises a detection for each one:

```
from detection where sensor_types = 'Thinkst Canary' earliest=-7d
```

If the first search finds touches and the second finds nothing, see [If Sophos raises no detections](README.md#if-sophos-raises-no-detections).

## 2. One case per source address

Add the automatic case rule in [README.md](README.md#the-case-rule). Without it, Sophos's own case rules can put touches from different addresses in one case, and the playbook won't block or isolate for a case with more than one source address.

If Sophos MDR works your cases, talk to them first: your own case rule runs before theirs, so Canary cases become yours to work.

## 3. The API credential and the connector

1. Under Global Settings > Access Control > API Credentials, add a credential for this playbook alone. Service Principal ReadOnly is enough while blocking and isolation are off or in dry run. Both need Service Principal Management.
2. Import `connector.yaml` from [Sophos Endpoint containment](../../../connectors/sophos/sophos-endpoint-containment/) under Security Operations > Automations > Connectors > Connector Library, and add a connection as its README says. Use Test on it.
3. Under Global Settings > Protection and Remediation > Allow and Block > Network > Block compromised IP addresses, check that Block communications with specified IP addresses is on. While it's off, a block is on the list and stops nothing.

You also need connections for Sophos Case (Taegis.Case), Sophos Detection (Taegis.Alert) and Sophos Event (Taegis.Event), which sign in as the platform, and a chat connection: Microsoft Teams (a Workflows webhook URL), Slack (an incoming webhook URL) or Google Chat (a space webhook URL).

## 4. Import and configure the playbook

Under Security Operations > Automations > Playbooks > Templates, choose Import and pick `template.yaml`. On the template, choose Use this Template.

- **Trigger:** Platform Events, source Case, event Detections Added, with When does this playbook run? set to Only When:

  ```
  caseTitle(inputs).startsWith('Thinkst Canary')
  ```

  The event also fires for the detection that opens the case. The filter matches the title the case rule gives. To run it by hand, configure the template a second time with User Initiated, a Response Action on Case.
- **Send Notification Message Interface:** pick your chat app's template and your chat connection.
- **Allowed addresses:** vulnerability scanners, the Canary Console, domain controllers, DNS servers, Sophos update caches and message relays, gateways, VPN pools and NAT addresses, as addresses or CIDR ranges. Nothing is blocked or isolated while this is empty.
- **Never block:** guest and BYOD Wi-Fi, and any other range where addresses change hands quickly. A device there that runs Sophos Endpoint can still be isolated.
- **Excluded devices:** any device you'd isolate by hand.
- **Version:** pin the template version. A configured playbook picks up minor and patch versions on its own, so pin it to stop a library update from changing what runs.

Save it and leave it off.

## 5. Go live in steps

1. **Chat only.** Turn the playbook on with the settings as they come. Touch a canary from a test machine and check the post and the case comment. Leave it like this until you know what your false positives look like.
2. **Dry run.** Turn on Block the source address and Isolate the source device, and leave Dry run on. Each comment now says what it would have done, or why it wouldn't. Add what you learn to Allowed addresses and Never block.
3. **Isolation live.** Set Block the source address back to off, turn Dry run off, and touch a canary from a test machine. The device should isolate, and you should be able to release it.
4. **Block live.** Turn on Block the source address last. It affects every device in the tenant, and an address can move to someone else.

## Canaries in one tenant, devices in another

The playbook has to run where the canaries report, but it can look up, block and isolate in another tenant. Configure the template twice on the same trigger:

| | First | Second |
| --- | --- | --- |
| Sophos Endpoint containment connection | A credential from this tenant | A credential from the other tenant |
| Post to chat | On | Off |
| Tenant acted in | Empty | The other tenant's name |

Each one comments on the case. If the two tenants use the same private ranges on separate networks, an address can belong to a different device in each, so leave the second one in dry run until its comments name the right device.

Anyone who can edit playbooks or connections in the first tenant can then act in the second with that credential. Limit who can, and delete the credential when you stop using it.

## Rollback

- **Block:** Sophos lifts it after Block for (days). To lift it sooner, delete the address from Block compromised IP addresses. The case comment has the address and the block's ID.
- **Isolation:** it has no end date. Release the device on its device page.
- **Automation:** turn off the playbook. That leaves current blocks and isolations in place.

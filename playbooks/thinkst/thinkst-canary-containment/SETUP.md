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

## 3. The API credential, the connector and the activity

1. Under Global Settings > Access Control > API Credentials, add a credential for this playbook alone. Service Principal ReadOnly is enough while blocking and isolation are off or in dry run. Both need Service Principal Management.
2. Import `connector.yaml` from [Sophos Endpoint containment](../../../connectors/sophos/sophos-endpoint-containment/) under Security Operations > Automations > Connectors > Connector Library, and add a connection as its README says. Use Test on it. If you plan to act in two tenants, name the connection after its tenant, such as Servers: the comment and the post use that name.
3. Import `template.yaml` from [Sophos Endpoint containment activity](../../sophos/sophos-endpoint-containment-activity/) under Security Operations > Automations > Playbooks > Templates. This playbook calls it to look up, block and isolate. The import opens the activity's own page. Don't choose Use this Template there: it does nothing by itself.
4. Under Global Settings > Protection and Remediation > Allow and Block > Network > Block compromised IP addresses, check that Block communications with specified IP addresses is on. While it's off, a block is on the list and stops nothing.

You also need connections for Sophos Case (Taegis.Case), Sophos Detection (Taegis.Alert) and Sophos Event (Taegis.Event), which sign in as the platform, and a chat connection: Microsoft Teams (a Workflows webhook URL), Slack (an incoming webhook URL) or Google Chat (a space webhook URL).

## 4. Import and configure the playbook

Under Security Operations > Automations > Playbooks > Templates, choose Import and pick `template.yaml`. On the template, choose Use this Template. The steps come in this order:

- **Playbook Details:** set Automatically Update This Playbook to Never. Otherwise a configured playbook picks up minor and patch versions of this template and of the activity on its own, and a library update could change what runs.
- **Select Activities:** under Taegis.ExecuteEndpointCommand, tick Sophos Endpoint containment in one tenant (unofficial), not Execute Endpoint Command Sophos. Under Taegis.SendNotificationMessage, tick your chat app.
- **Configure Activities:** under Sophos Endpoint containment in one tenant (unofficial) - Set 1, pick the connection from step 3. To act in a second tenant too, see [Act in two tenants](#act-in-two-tenants). Then pick your chat connection.
- **Playbook Execution:** Platform Events, source Case, event Detections Added, with When does this playbook run? set to Only When:

  ```
  caseTitle(inputs).startsWith('Thinkst Canary')
  ```

  The event also fires for the detection that opens the case. The filter matches the title the case rule gives. To run it by hand, configure the template a second time with User Initiated, a Response Action on Case.

Under **Inputs & Settings**:

- **Allowed addresses:** vulnerability scanners, the Canary Console, domain controllers, DNS servers, Sophos update caches and message relays, gateways, VPN pools and NAT addresses, as addresses or CIDR ranges. Nothing is blocked or isolated while this is empty.
- **Never block:** guest and BYOD Wi-Fi, and any other range where addresses change hands quickly. A device there that runs Sophos Endpoint can still be isolated.
- **Excluded devices:** any device you'd isolate by hand.
- **Tenant acted in:** leave it empty, unless Set 1 is a connection to another tenant and there's no Set 2. Then it's that tenant's name.

Save it. Sophos Fusion turns a new playbook on when you save it, so turn it off on its page until you're ready for the next step.

## 5. Go live in steps

1. **Chat only.** Turn the playbook on with the settings as they come. Touch a canary from a test machine and check the post and the case comment. Leave it like this until you know what your false positives look like.
2. **Dry run.** Turn on Block the source address and Isolate the source device, and leave Dry run on. Each comment now says what it would have done, or why it wouldn't. Add what you learn to Allowed addresses and Never block.
3. **Isolation live.** Set Block the source address back to off, turn Dry run off, and touch a canary from a test machine. The device should isolate, and you should be able to release it.
4. **Block live.** Turn on Block the source address last. It affects every device in each tenant it acts in, and an address can move to someone else.

## Act in two tenants

The playbook runs in the tenant your canaries report to. A second connection set lets the same run look up, block and isolate in another tenant as well.

1. In the second tenant, under Global Settings > Access Control > API Credentials, add a credential for this playbook alone. Service Principal ReadOnly is enough for dry run. Blocking and isolating need Service Principal Management. Copy the client secret when it shows: it shows once.
2. Get the second tenant's ID and API host with that credential, as the [connector's README](../../../connectors/sophos/sophos-endpoint-containment/README.md#before-you-add-a-connection) says.
3. In the first tenant, add a second connection to the Sophos Endpoint containment connector with that credential, tenant ID and host. Name it after the second tenant, such as Staff. Use Test on it.
4. On the configured playbook, choose Configure and go to Configure Activities. Choose Add Connection Set and pick the new connection under Set 2. Save. If both sets hold the same connection, Sophos Fusion keeps only one, and the playbook covers one tenant.
5. In the second tenant, check that Block communications with specified IP addresses is on, as in step 3 of the setup.
6. Turn Dry run back on and touch a canary. The comment should name both tenants after Sophos device at that address, and the right device. If it names no tenant, the second set isn't there.

Allowed addresses, Never block, Excluded devices and every other setting apply to both tenants. Add the second tenant's scanners, domain controllers and gateways to Allowed addresses before you turn blocking on.

To act only in another tenant, give the playbook one connection set, with the other tenant's connection.

**What it adds to the risk.** The second tenant's credential is stored in the first tenant. Anyone who can edit playbooks or connections in the first tenant can then block addresses and isolate devices in the second. Limit who can, use a credential for nothing else, set a reminder for its expiry date, and delete it in the second tenant when you stop using it. One wrong block also reaches the devices of both tenants.

## Move from 1.0.0

A playbook set up on 1.0.0 stays on 1.0.0 when you import 2.0.0. To move it:

1. Import the activity, as in step 3, then this `template.yaml`.
2. Open the configured playbook, click its Template Version, and choose Use and Configure on 2.0.0.
3. Under Select Activities, tick Sophos Endpoint containment in one tenant (unofficial). Under Configure Activities, pick the connection you already use, and a second one if you want it. The trigger, the chat connection and the settings carry over.
4. Save. With one connection set it does what 1.0.0 did.

If you set 1.0.0 up twice to cover two tenants, add the other tenant's connection as Set 2 on one of them, then delete the other. Otherwise each touch gets two comments. The new run also counts the devices in both tenants together, which two separate playbooks couldn't.

## Rollback

- **Block:** Sophos lifts it after Block for (days). To lift it sooner, delete the address from Block compromised IP addresses, in each tenant it was blocked in. The case comment has the address, and each tenant's block ID.
- **Isolation:** it has no end date. Release the device on its device page.
- **Second tenant:** remove Set 2 from the playbook, delete its connection, and delete the credential in the second tenant.
- **Automation:** turn off the playbook. That leaves current blocks and isolations in place.

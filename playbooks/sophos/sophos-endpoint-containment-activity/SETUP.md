# Set up the Sophos Endpoint containment activity

You don't configure this template. A library playbook, such as [Thinkst Canary containment](../../thinkst/thinkst-canary-containment/), calls it, and you pick it there. It isn't made, maintained or supported by Sophos.

1. Import `connector.yaml` from [Sophos Endpoint containment](../../../connectors/sophos/sophos-endpoint-containment/) and add a connection for each tenant to act in, as its README says. Name each connection after its tenant.
2. Import this `template.yaml` under Security Operations > Automations > Playbooks > Templates. The import opens the activity's own page. Don't choose Use this Template there, and copy the page's link: the Templates list doesn't show activities, and that page is where you'd delete it.
3. When you configure the playbook that calls it, tick Sophos Endpoint containment in one tenant (unofficial) under Select Activities.
4. Under Configure Activities, pick a connection for Set 1. Choose Add Connection Set for each further tenant, and pick one connection in each set.

Leave the playbook in dry run until its comments name the right devices. The playbook's own SETUP.md has the trigger, the settings and the order to go live in.

## Things to know

- **Every set runs, every time.** The activity runs once for each connection set, one after the other. A tenant that doesn't answer holds up the ones after it, about 3 minutes for a credential that no longer works.
- **It shows up elsewhere.** Sophos's own endpoint command playbooks call the same interface, so they list this activity as a choice too. Leave it unticked there. If it's ticked by mistake, it refuses their commands and changes nothing.
- **Version:** Automatically Update This Playbook, on the playbook that calls it, covers its activities as well. Pin it by choosing Never.
- **Risk:** a connection to another tenant lets anyone who can edit playbooks or connections in this tenant block and isolate in that one. Use a credential for this alone, and delete it when you stop.

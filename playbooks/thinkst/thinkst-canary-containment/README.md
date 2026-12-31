# Thinkst Canary containment

Nobody has a reason to touch a canary, so a touch is worth acting on. This playbook posts each one to Teams, Slack or Google Chat, and can block the source address on every Sophos-protected device and isolate the source device. One run can act in [one tenant or two](#two-tenants-in-one-run). It works with the commercial Thinkst Canary, through Sophos Fusion's own Thinkst Canary integration. For the open-source OpenCanary, see the library's [OpenCanary parser](../../../parsers/thinkst/opencanary/).

## What it does

| Stage | How | Default |
| --- | --- | --- |
| Tell someone | A chat post and a case comment: which canary, what was touched, the source address, host and user, when, which Sophos device has that address now, and the case link | On |
| Block the source address | Adds it to Block compromised IP addresses, which every Windows and Linux device running Sophos Endpoint follows, for 1 day or more. With two tenants, in both | Off |
| Isolate the source device | Isolates the one online Sophos device that has the address now, in the tenant that device is in | Off |

Dry run is on until you turn it off. Every run comments on the case with what it did, what it didn't, and why.

## Two tenants in one run

If your canaries report to one tenant and often catch devices in another, such as one tenant for servers and one for staff, give the playbook a connection to each. Then for every touch:

- **Lookup:** it looks the source address up in both tenants and counts the devices in both together. It acts only when one device in all could have had the address.
- **Block:** the address goes on Block compromised IP addresses in both tenants. If one block fails, the other still goes ahead.
- **Isolation:** the device is isolated in the tenant it's in.
- **Reporting:** there's one case comment and one chat post, and each line names the tenant by its connection's name.

If it can't look the address up in one of the tenants, it neither blocks nor isolates in either. The device it couldn't see might be the one that touched the canary, so acting on half the answer could cut off the wrong one. The comment and the post say which lookup failed and why, and the run finishes as FAIL. A credential that has expired or been deleted does this on every touch until you replace it, and holds the comment and the post up by about 3 minutes.

With one connection it works as version 1.0.0 did. [SETUP.md](SETUP.md#act-in-two-tenants) has the steps, and what a second tenant's credential puts at risk.

## If Sophos MDR works your cases

This moves your Canary cases out of the Sophos MDR team's queue and into yours. The case rule below runs before Sophos's own, and its cases are Managed By Self, so the MDR team stops working them. Agree it with the MDR team before you turn the rule on, and make sure someone on your side picks those cases up.

## When it won't act

It neither blocks nor isolates when:

- Allowed addresses is empty, has an entry it can't read, or holds the source address.
- The case's detections can't be read. The run then finishes as FAIL.
- The case has no source address, or more than one.
- More than one device could have had the address, counting every tenant it acts in. A device counts when it's online now, or was last seen less than an hour before the touch or after it.
- The Canary event names a source host and the device with that address has another name.
- The device is on Excluded devices, or is a server while Include servers is off.
- The last touch is older than Max age, 60 minutes unless you change it.
- The device lookup fails, in any tenant it acts in.
- Two connection sets have connections with the same name.

When only some of the case's detections or events are read (it reads at most 100 of each), it acts on the touches it read, says how many were read, and the run finishes as PARTIAL. Check the rest of the case for another source address.

It also doesn't block an address on Never block, or a public one while Block public addresses is off. It doesn't isolate a device that's offline.

## What it doesn't cover

- **Macs, phones and anything without Sophos Endpoint.** They don't follow the block. An unmanaged device can't be isolated, only blocked by the devices that run Sophos Endpoint.
- **A device that changes address.** The block follows the address, so whoever gets it next is blocked until it lifts, and the visitor isn't. The shortest block is 1 day. Put ranges where addresses change hands on Never block. With two tenants, that's true in both.
- **Two tenants that reuse the same private ranges.** On separate networks, an address can belong to a different device in each. If only one of them has it in Sophos Endpoint, the playbook takes that one, which can be wrong. Act in both only when the tenants share a network, or their ranges don't overlap.
- **An attacker behind NAT.** The canary sees the NAT address, and so does the block. Put NAT addresses on Allowed addresses.

## The case rule

Sophos Fusion raises a detection for each Thinkst Canary incident by itself, titled as the incident is and with Medium severity, so you don't need a detection rule. What's missing is one case per source address, which this automatic case rule does. It leaves out changed settings, canaries going offline and test incidents.

```yaml
apiVersion: v0.0.1
kind: rule
name: thinkst_canary_one_case_per_source_ip
title: Thinkst Canary, one case per source IP (unofficial)
tags:
    - unofficial-library
type: STATIC
order: 90
state: TEST
filter: from detection where sensor_types = 'Thinkst Canary' and title !in ('Canary Disconnected', 'Canary Settings Changed', 'Console Settings Changed', 'Flock Settings Changed', 'Network Settings Roll-back', 'Dummy Incident', 'This is a dummy incident')
append_filter: ""
group_by:
    - "${alertSourceIPs(inputs).size() > 0 ? alertSourceIPs(inputs).map(ip, ip + ' thinkst_canary_one_case_per_source_ip') : ['no source address thinkst_canary_one_case_per_source_ip']}"
group_count: 1
skip_alert_prioritization: true
is_global: false
template_name: thinkst_canary_unofficial
---
apiVersion: v0.0.1
kind: template
name: thinkst_canary_unofficial
title: Thinkst Canary (unofficial)
description: Case for Thinkst Canary detections, from the Unofficial Sophos Fusion XDR and SIEM Library.
tags: []
investigation:
    tags:
        - thinkst-canary
    type: SECURITY_INVESTIGATION
    title: Thinkst Canary touched
    status: OPEN
    priority: "3"
    generate_key_findings: false
    usages:
        - AUTO_INVESTIGATION
```

Save it as `case-rule.yaml` and import it under Security Operations > Cases > Automatic Cases, or build the same rule there by hand. From lab tenants:

- A tenant with the newer case types (Investigation, Other, Threat Hunt, Health Check) refused the template half of the import. Create the case template by hand there: title Thinkst Canary touched, type Investigation, tag thinkst-canary.
- It imports in Test state, which only logs. Turn it on when the log shows the detections you expect.
- An imported case rule opened no case until it was saved once more. If yours opens none once it's on, open it and save it again.

Your own case rules run before Sophos's, and the first match wins. Put this rule above any of yours that would also take Canary detections. If Sophos MDR works your cases, read [what changes](#if-sophos-mdr-works-your-cases) before you turn it on.

## If Sophos raises no detections

Only if touches show in `from thirdparty` and never in `from detection`, add a custom detection rule under Security Operations > Rules > Create Rule, with severity High and this query:

```
from thirdparty
where sensor_type = 'Thinkst Canary'
  and title !IN ('Canary Disconnected', 'Canary Settings Changed', 'Console Settings Changed', 'Flock Settings Changed', 'Network Settings Roll-back', 'Dummy Incident', 'This is a dummy incident')
```

Then change the case rule's filter to `from detection where metadata.creator.detector.detector_id = 'app:event-filter-ql' and title in ('Thinkst Canary touched')`, with Thinkst Canary touched as the detection rule's title. Don't add it while Sophos raises its own: you'd get two detections for each touch.

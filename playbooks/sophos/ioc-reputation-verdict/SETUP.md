# Set up IOC reputation verdict

A template carries no trigger, connections or settings, so you set them up in your tenant. It has no dry run, so analysts can run it for real from the moment you save it in step 3b.

## 1. The connectors and their connections

Import the four library connectors under Security Operations > Automations > Connectors > Connector Library > Import, and add a connection to each as its README says:

- [VirusTotal](../../../connectors/virustotal/virustotal/): an API key.
- [AbuseIPDB](../../../connectors/abuseipdb/abuseipdb/): an API v2 key.
- [GreyNoise Community](../../../connectors/greynoise/greynoise/): an API key, or Authentication None for GreyNoise's small keyless allowance.
- [urlscan.io](../../../connectors/urlscan-io/urlscan-io/): an API key.

Sophos Fusion won't save a configured playbook without a connection for every connector its template lists, and that includes a playbook that runs this one. For a source you don't have a key for, add its connection with any key, such as `none`, and take it off **Sources**. The free tiers of all four are for non-commercial use, so a business or an MSP needs a paid key for each source it keeps on.

You also need the Case (Taegis.Case) and Detection (Taegis.Alert) connections Sophos manages. They sign in as the platform; add any that's missing from the Connector Library.

## 2. Import the template

Under Security Operations > Automations > Playbooks > Templates, choose Import and pick `template.yaml`.

## 3a. For another playbook

Nothing more to do here. A playbook that runs this one, such as [Auto-block network IOCs](../auto-block-network-iocs/), lists it under its template's playbooks and needs the same six connections in its own configured playbook. It passes **Indicators**, and optionally **Case ID** and **Playbook settings**, and reads the outputs:

| Output | What it holds |
| --- | --- |
| `verdict` | The worst verdict across the indicators checked: malicious, suspicious, clean, unknown, or none when nothing was checked |
| `malicious`, `suspicious` | The indicators with that verdict |
| `results` | Each indicator with its `type` (ip, domain, url, hash), `verdict` (or `not checked`), `evidence` and each source's answer |
| `status` | SUCCESS, PARTIAL when a source or the case write failed, or FAIL when no source answered or the case's detections couldn't be read |

## 3b. To run it by hand

On the template, choose Use this Template, then set:

- **Trigger:** User Initiated, category Response Action. Context Case checks the IOCs in the case's detections; context IP Address, Domain Name, URL or File Hash checks that entity. One configured playbook takes one context, so configure it once per context you want.
- **When does this playbook run?** Always.
- **Connections:** the six connections above.
- **Sources:** all four by default. Take off any you have no key for.
- **Malicious engines, Malicious abuse score, Suspicious abuse score:** 3, 75 and 25 unless you change them.
- **Max indicators per run:** 10. The rest are listed as not checked.
- **Pause between lookups:** 0 seconds, or 15 with a free VirusTotal key.
- **Never look up:** your own domains, public IP addresses and anything else that must never leave the tenant. Private, reserved and internal values are never sent anyway.
- **Comment on the case** and **Add to key findings:** on.
- **Version:** pin the template version. A configured playbook picks up minor and patch template versions on its own, so pin it to stop a library update from changing what runs.

Save it. Sophos Fusion turns a new playbook on when you save it, so analysts can run this action right away. Turn it off on its page until you're ready for the next step.

## 4. Test it

1. Turn the playbook on.
2. Open a self-managed test case whose detections name an IP address or domain, and run the response action from the case.
3. Read the comment and the IOC reputation (unofficial) section of the key findings, and the run's outcome under Playbooks > Executions. A source that failed is named there.

## Rollback

Delete the comment, and remove the IOC reputation (unofficial) section from the key findings. Nothing in the reputation sources changes: the playbook only reads them.

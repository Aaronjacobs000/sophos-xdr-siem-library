# IOC reputation verdict

Gives each IP address, domain, URL and file hash one verdict from four reputation sources, so a playbook can decide what to do with it.

## What it asks

| Indicator | VirusTotal | AbuseIPDB | GreyNoise | urlscan.io |
| --- | --- | --- | --- | --- |
| IP address | engine detections, reputation | abuse confidence score, reports, allowlist | scanner, business service, classification | |
| Domain | engine detections, categories | | | newest existing scan's verdict |
| URL | engine detections (if analysed before) | | | newest existing scan's verdict |
| File hash | engine detections, threat label | | | |

It only reads. It never uploads a file or submits a URL, and it never sends private, reserved or internal values, or anything on Never look up.

## The verdict

| Verdict | When |
| --- | --- |
| malicious | Malicious engines (3) or more on VirusTotal, an AbuseIPDB score of Malicious abuse score (75) or more, GreyNoise malicious, or a malicious urlscan.io verdict, and no source calls it known good |
| suspicious | Fewer VirusTotal detections, an AbuseIPDB score of Suspicious abuse score (25) or more, or an urlscan.io engine detection, with no source calling it known good; or malicious from one source and known good from another |
| clean | A source has data and none calls it bad, or a known good service (AbuseIPDB allowlist, GreyNoise benign or business service) has only weak detections |
| unknown | No source has data, or every source failed |

Known good weighs against bad: a scanner such as Censys can score 100 on AbuseIPDB while GreyNoise calls it benign, and comes out suspicious, not malicious.

## Example

The comment on a case:

```
IOC reputation (unofficial playbook)
Checked 2026-11-30 22:44 UTC with virustotal, abuseipdb, greynoise, urlscan.

- 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f (file hash): malicious. VirusTotal: 65 of 68 engines malicious, virus.eicar/test.
- example.com (domain): clean. VirusTotal: 0 of 92 engines malicious; urlscan.io: newest scan 2026-11-30 not malicious.
```

## Other playbooks

[Auto-block network IOCs](../auto-block-network-iocs/) runs it and, by default, blocks only what comes out malicious.

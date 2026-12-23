# Set up Auto-block network IOCs

A template carries no trigger, connections or settings, so you set them up once in your tenant. The playbook ships with dry run on.

## 1. IOC reputation verdict and its connections

This playbook runs [IOC reputation verdict](../ioc-reputation-verdict/) for the reputation check. Import that template and the four reputation connectors first, and add their connections, as its [SETUP.md](../ioc-reputation-verdict/SETUP.md) says. Sophos Fusion wants every one of those connections in this playbook's configuration too.

You also need the Case (Taegis.Case) and Detection (Taegis.Alert) connections Sophos manages.

## 2. The products that block

The playbook blocks on Sophos Firewall itself, and on the products you bind to Sophos Fusion's Block IP, Block Domain and Block URL interfaces, unblocking through their UnBlock twins. A configured playbook needs an implementation and a connection bound to all six interfaces. Sophos ships implementations for:

| Product | IP | Domain | URL |
| --- | --- | --- | --- |
| Sophos Firewall (called by the playbook itself, see below) | yes | yes | yes |
| Fortinet FortiGate, Check Point Quantum, Cisco Meraki, Microsoft Defender for Endpoint, Trend Micro Vision One, Zscaler ZIA | yes | yes | yes |
| Palo Alto Networks PAN-OS, SonicWall SonicOS | yes | yes | no |
| Cloudflare, Amazon Web Services WAF, Sophos NDR | yes | no | no |
| Mimecast | no | yes | no |

- **Sophos Firewall:** with Block on Sophos Firewall on, the playbook calls Sophos's own Sophos Firewall playbooks through the Sophos Firewall connection every tenant has, so it needs no credential. It first checks that Sophos Central lists a firewall at version 20.0.0.1 or later, and with Skip products that aren't set up on (the default) it skips Sophos Firewall when there's none and says so on the case. Don't bind Sophos Firewall to the interfaces as well; if you do, the comment tells you.
- **The interfaces:** a call runs every product bound to the interface, one after another in the order you bind them. A slow or unreachable product holds up the ones after it (in a test, an unreachable FortiGate held a Defender for Endpoint block for about 10 minutes), so bind only products you have, the one you rely on most first. A product that fails is reported as a failure on the case.
- **Sophos Firewall is your only product:** Sophos Fusion still wants an implementation on each interface, so bind Sophos Firewall's and turn off Block through the interfaces.
- **Microsoft Defender for Endpoint:** give the connection's app Ti.ReadWrite.All and Machine.Read.All. Without Machine.Read.All, Sophos's implementation retries its settings read for about 7 minutes and then blocks with its own defaults (Block, severity High, no expiry) instead of the connection's.
- For a type your products can't block, take it off **Block types**. You still need to bind its interface for Sophos Fusion to save the playbook, so bind a product that has it.

## 3. Import the template

Under Security Operations > Automations > Playbooks > Templates, choose Import and pick `template.yaml`.

## 4. Configure the playbook

On the template, choose Use this Template. Pick one trigger per configured playbook; to use both, configure the template twice.

- **Trigger, from a detection:** Platform Events, source Alert2, event create, with When does this playbook run? set to Only When:

  ```
  detectionSeverityNice(inputs) in ['High', 'Critical']
  ```

  Narrow it to your command-and-control detections if you want, such as a title or ATT&CK technique filter. Detection triggers only run for high and critical detections.
- **Trigger, by hand:** User Initiated, a Response Action on Case. It acts on the case's detections at or above Minimum severity.
- **Connections:** the six connections from step 1, and the Sophos Firewall connection (Taegis.SophosFirewall), which every tenant has.
- **Interfaces:** for each of the six, the products from step 2 and their connections, Sophos Firewall left out.
- **Block on Sophos Firewall:** on. **Skip products that aren't set up:** on, so Sophos Firewall is skipped, with the reason on the case, when Sophos Central lists no firewall to block on. **Block through the interfaces:** on, unless Sophos Firewall is your only product.
- **Block on:** malicious. malicious or suspicious blocks more; any verdict blocks everything not on the allowlist and not known good, which only suits detections you trust completely.
- **Allowlist:** your own domains and public IP addresses, partners, and cloud services you rely on. They are never blocked or looked up.
- **Block types:** ip, domain and url, less any your products can't block.
- **Max blocks per run:** 3. A run with more IOCs to block blocks none and says so.
- **Unblock after:** 12 hours. Pick 1 to 23 hours, or never. The playbook waits inside the run, and Sophos Fusion's own Isolate Host Automated Action stops at 23 hours, so this does too.
- **Reputation settings** (Sources, Malicious engines, Malicious abuse score, Pause between lookups): passed to IOC reputation verdict.
- **Dry run:** leave it on.
- **Version:** pin the template version. A configured playbook picks up minor and patch template versions on its own, so pin it to stop a library update from changing what runs.

Save it. Sophos Fusion turns a new playbook on when you save it, so turn it off on its page until you're ready for the next step.

## 5. Test it

1. Turn the playbook on with dry run still on.
2. Run it by hand from a test case whose detections name an IP address or domain, or wait for a detection.
3. Read the comment on the case: what it would block, what it wouldn't and why, and each source's evidence.
4. Turn off dry run when the comment says what you expect.

## Keep a block

The block comment names a block ID, such as BL-7KQ2MZ4P. To keep the block past Unblock after, comment `keep block BL-7KQ2MZ4P` on the case before then, in the console or through the chat bridge. The playbook then leaves it in place and says so; remove it by hand when you are done.

## Rollback

Unblock by hand in each product, or run Sophos Fusion's UnBlock IP, UnBlock Domain or UnBlock URL response action on the entity. The comment names every IOC and where it was blocked. To stop the automation, turn off the playbook.

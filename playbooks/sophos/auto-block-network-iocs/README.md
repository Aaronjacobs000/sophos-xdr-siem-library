# Auto-block network IOCs

Blocks the command-and-control addresses, domains and URLs a High or Critical detection names, on every firewall and web service bound to Sophos Fusion's block interfaces, and takes the block off again after the hours you set unless an analyst keeps it.

## How a run goes

1. A detection at or above Minimum severity arrives, or an analyst runs it from a case.
2. It collects the IP addresses, domains and URLs the detections name and runs [IOC reputation verdict](../ioc-reputation-verdict/) on them.
3. It blocks each one whose verdict passes Block on, unless it is private, on the allowlist, or a source calls it known good (a GreyNoise business service, an AbuseIPDB allowlist entry), on Sophos Firewall when Sophos Central lists one and on the products bound to the block interfaces. More than Max blocks per run blocks none.
4. It comments on the case: each block and where it landed, any product it skipped and why, what it didn't block and why, the evidence, the block ID and when the block ends.
5. It waits Unblock after hours, reads the case comments for `keep block` and the block ID, and unblocks everything it blocked unless it finds one. A second comment says what happened.

## How Sophos Fusion runs the block interfaces

Measured on 2026-12-01 from event playbooks, with Sophos's own implementations:

- One call runs every implementation bound to the interface, one after another in the order they're bound, and returns one result per implementation. A failing one doesn't stop the rest, but a slow one holds them up: an unreachable FortiGate held a Microsoft Defender for Endpoint block behind it for about 10 minutes, against about 4 seconds alone.
- A playbook can't pick which bound implementations a call runs. So this playbook calls Sophos Firewall itself, through Sophos's own Sophos Firewall playbooks, after checking that Sophos Central lists a firewall to block on, and says on the case when it skips it. Every product bound to the interfaces is called, and a failure there is reported as a failure.
- Sophos Firewall with no firewall in Sophos Central fails in under a second with "no such key". With firewalls, it adds the IOC to each firewall's threat feed and waits for each to confirm.
- Microsoft Defender for Endpoint without Machine.Read.All on the app retries its settings read for about 7 minutes, then blocks with its own defaults.

## What it doesn't cover

- Blocks longer than 23 hours that end on their own. Pick Never and unblock by hand, or set an expiry in the product.
- File hashes. The Ransomware containment chain blocks hashes in Sophos Endpoint.
- Two runs that block the same IOC each unblock it when their own window ends, so the first to end lifts it for both.

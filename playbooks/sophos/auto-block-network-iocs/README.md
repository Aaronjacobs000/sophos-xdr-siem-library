# Auto-block network IOCs

Blocks the command-and-control addresses, domains and URLs a High or Critical detection names, on every firewall and web service bound to Sophos Fusion's block interfaces, and takes the block off again after the hours you set unless an analyst keeps it.

## How a run goes

1. A detection at or above Minimum severity arrives, or an analyst runs it from a case.
2. It collects the IP addresses, domains and URLs the detections name and runs [IOC reputation verdict](../ioc-reputation-verdict/) on them.
3. It blocks each one whose verdict passes Block on, unless it is private, on the allowlist, or a source calls it known good (a GreyNoise business service, an AbuseIPDB allowlist entry). More than Max blocks per run blocks none.
4. It comments on the case: each block and where it landed, what it didn't block and why, the evidence, the block ID and when the block ends.
5. It waits Unblock after hours, reads the case comments for `keep block` and the block ID, and unblocks everything it blocked unless it finds one. A second comment says what happened.

## What the block interfaces do from an event playbook

Measured on 2026-12-01 with Sophos's own implementations:

- The call runs inline and returns one result per bound implementation, with its playbook title and success flag.
- Sophos Firewall adds the IOC to the threat feed of each firewall managed in Sophos Central and waits for each firewall to confirm, about a minute each. A tenant with no Sophos Firewall makes Sophos's implementation fail with "no such key", and Sophos Fusion retries it for about 7 minutes before the call returns the failure.
- Microsoft Defender for Endpoint adds an indicator, and its unblock deletes it. Without Machine.Read.All on the app, it retries its settings read for about 7 minutes and then uses its own defaults.

## What it doesn't cover

- Blocks longer than 23 hours that end on their own. Pick Never and unblock by hand, or set an expiry in the product.
- File hashes. The Ransomware containment chain blocks hashes in Sophos Endpoint.
- Two runs that block the same IOC each unblock it when their own window ends, so the first to end lifts it for both.

# Leaked credential and VIP exposure alerts

Sophos ITDR finds passwords leaked on the dark web and VIPs whose leaked credentials put them at risk, but sends no email or chat message about a new finding. This playbook does, and acts on the leak.

## What it does with each finding

| The user | It posts | It changes | It opens a case |
| --- | --- | --- | --- |
| In Domains, not a VIP, password leak | yes | resets the password, revokes sessions, requires a new password | yes |
| A VIP: VIP exposure finding, marked as a VIP in ITDR, VIP users, VIP groups, or an admin | yes | nothing: a person handles it | yes |
| Outside Domains, on Excluded users, or not found in Microsoft Entra ID | yes | nothing | yes |
| An MFA change finding (CREDENTIAL_LEAK, not a password leak) | yes | nothing | yes |

The new password is random and nobody sees it, and the reset step runs with nolog so the execution log doesn't keep it. A synced account gets a note to reset it in Active Directory too.

## Email

Sophos Fusion's Send Email action only sends through Gmail, so the alert goes to Teams, Slack or Google Chat. For an email as well, a Power Automate flow on the channel can send one for each new post.

## The PSA ticket

The playbook opens a self-managed case, and the case sync for your PSA turns it into a ticket: the library's [Autotask PSA](../../autotask/autotask-psa-case-sync/), [ConnectWise PSA](../../connectwise/connectwise-psa-case-sync/) or [ServiceNow](../../servicenow/servicenow-case-sync/) case sync, or Sophos's own case sync for HaloPSA and other tools.

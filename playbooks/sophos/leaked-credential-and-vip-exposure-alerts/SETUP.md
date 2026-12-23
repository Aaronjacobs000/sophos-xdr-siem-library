# Set up Leaked credential and VIP exposure alerts

A template carries no trigger, connections or settings, so you set them up once in your tenant. The playbook ships with dry run on.

## 1. The connections

Under Security Operations > Automations > Connectors:

- **Microsoft Graph API (Taegis.MicrosoftGraphAPI),** from the Microsoft Graph API actions card in the Marketplace, as [Enable Microsoft 365 response actions](https://docs.sophos.com/fusion/customer/help/en-us/ManageYourProducts/XDRSecOps/Integrations/Products/Microsoft365/ResponseActions/) says. With your own app instead: User.Read.All, GroupMember.Read.All for VIP groups, User.RevokeSessions.All, and User-PasswordProfile.ReadWrite.All for the reset. Its Password to use in response actions setting makes the new password: leave it at the random default.
- **Sophos Case (Taegis.Case).** It signs in as the platform and needs no credential.
- **A chat connection:** Microsoft Teams (a Workflows webhook URL), Slack (an incoming webhook URL) or Google Chat (a space webhook URL). Use Test on it.

## 2. Import the template

Under Security Operations > Automations > Playbooks > Templates, choose Import and pick `template.yaml`.

## 3. Configure the playbook

On the template, choose Use this Template, then set:

- **Trigger:** Platform Events, source Identity Findings, event Created. Not Updated: posture checks update findings several times a day. When does this playbook run? Only When:

  ```
  inputs.identityFindings.new.check.category in ['CREDENTIAL_LEAK', 'VIP_EXPOSURE'] && inputs.identityFindings.new.primaryReference.derivedType == 'USER'
  ```

  CREDENTIAL_LEAK covers the four password leak checks and three MFA change checks; VIP_EXPOSURE covers the three VIP Credential Exposure checks. Both are the category names in the ITDR check list.
- **Connections:** the Microsoft Graph API and Case connections.
- **Send Notification Message Interface:** pick Send Notification Message Microsoft Teams, Salesforce Slack or Google Workspace Chat, and your chat connection. Add more than one to post to each.
- **Domains:** the user principal name domains it may change users in. With none, it changes no one and only posts.
- **VIP users and VIP groups:** the people a person should handle, by user principal name or Microsoft Entra ID group name. A user ITDR marks as a VIP, or raises a VIP exposure finding for, is a VIP anyway. No real finding has yet shown that the event carries ITDR's VIP mark, so list your VIPs here as well. A new group member can take a few minutes to show in Microsoft Graph.
- **Leave admins for a person:** on. An admin's leak needs a person who knows which accounts break if the password changes.
- **Excluded users:** break-glass accounts and anything else it must never touch.
- **Leak finding titles:** `password leak`, which matches the four password leak checks. The MFA change checks only post.
- **Reset the password, Revoke sessions, Require a password change:** on.
- **Post to chat:** on.
- **Open a case:** on, so your PSA's case sync (the library's Autotask PSA, ConnectWise PSA or ServiceNow case sync, or Sophos's own) opens a ticket. **Case type** empty uses the first of security_case, investigation, incident_response and other the tenant has; **Case title prefix** goes before each title.
- **Dry run:** leave it on.
- **Version:** pin the template version. A configured playbook picks up minor and patch template versions on its own, so pin it to stop a library update from changing what runs.

Save it. Sophos Fusion turns a new playbook on when you save it, and this one posts to chat even in dry run, so turn it off on its page until you're ready for the next step.

When ITDR first connects to a directory it can raise a finding for every old leak at once. Keep dry run on until that first scan has settled, then turn it off.

## 4. Test it

1. Turn the playbook on with dry run still on.
2. Wait for a password leak finding, or find one under ITDR and read what the playbook posts for the next.
3. Read the post in your channel. It names the user, the finding, whether the user is a VIP and what it would do.
4. Turn off dry run when the posts say what you expect.

## Rollback

None for a reset or revoked sessions: the user sets a new password through self-service password reset or the helpdesk and signs in again. Close the case if you don't want it. To stop the automation, turn off the playbook.

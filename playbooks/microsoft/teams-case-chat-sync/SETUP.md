# Set up Teams case chat sync

A template carries no trigger, connections or settings, so you set them up once in your tenant. It has no dry run, so it posts to your channel from the moment you save it in step 3.

The chat bridge is optional. Steps 1 to 4 give you a full card in Teams for every case update with no bridge at all. Step 5 adds two-way replies, which is the only part that needs the bridge.

## 1. The Teams webhook and its connection

In Teams, open Apps, find the Workflows template Send webhook alerts to a channel, pick the team and channel, and choose Add workflow. Copy the webhook URL it gives you.

In Sophos Fusion, add a connection to the Microsoft Teams connector Sophos manages (Taegis.MicrosoftTeams) under Security Operations > Automations > Connectors:

- **Workflow Webhook URL:** the URL from Teams.
- **Adaptive Card Version:** 1.4 or later.

Use Test on the connection: a test card arrives in the channel. You also need a connection to the Case connector Sophos manages (Taegis.Case), which signs in with the platform.

## 2. Import the template

Under Security Operations > Automations > Playbooks > Templates, choose Import and pick `template.yaml`.

## 3. Configure the playbook

On the template, choose Use this Template, then set:

- **Trigger:** Platform Events, source Case, events Create, Update and Comment Added.
- **When does this playbook run?** Always, or a CEL filter of your own. Minimum severity and Managed by already scope it.
- **Connections:** the Teams connection and the Case connection.
- **Minimum severity** and **Managed by:** which cases reach the channel.
- **Bridge comment prefix:** leave it at `[chat-sync]`, the prefix the chat bridge writes.
- **Ignore comments by:** optionally, the subject ID of the chat bridge's API credential, as a second guard.
- **Bridge name:** leave it empty unless you run the chat bridge (step 5), then use your outgoing webhook's name; with it empty, the card has no reply line.
- **Show case details, Show key findings, Show recommendations:** on by default. Turn off any section the channel shouldn't see.
- **Show tenant name, Show case link:** on by default. The case link's address holds the tenant ID and the case ID.
- **Recent comments:** how many of the latest comments the card shows, 3 by default; 0 leaves them out. Internal comments are never shown. If the comments can't be read, the card says so.
- **Section length:** the most characters shown for key findings and for recommendations, 600 by default.
- **Version:** pin the template version. A configured playbook picks up minor and patch template versions on its own, so pin it to stop a library update from changing what runs.

Save it when you're ready for real posts. Sophos Fusion turns a new playbook on when you save it, so this one posts a card as soon as a case in scope is opened or changed. To wait, turn it off on its page right after you save it.

## 4. Test it

1. If you turned the playbook off, turn it on. Then create a test case at or above the minimum severity.
2. Check that a card with the case's short ID and tenant name arrives in the channel, and that Open in Sophos Fusion opens the case.
3. Change the case's status and add a comment, and check that each posts a card.
4. On a case with key findings, check that the card shows them and the recommended next steps, and that Recent comments lists the latest comments with their times.

## 5. Optional: act on cases from Teams (two-way)

Teams cards from a Workflows webhook can't send button clicks back, so the two-way half uses a Teams outgoing webhook and the [chat bridge](../../../chat-bridge/) in this repo:

1. Deploy the chat bridge as its README says.
2. In Teams, open the team's Manage team > Apps and choose Create an outgoing webhook. Name it as Bridge name, such as Fusion, and set the callback URL to `https://<your bridge>/teams/outgoing`.
3. Copy the security token Teams shows into the bridge's `TEAMS_HMAC_SECRET`.
4. In the channel, reply with `@Fusion in_progress CSE00042`, `@Fusion customer_action_required CSE00042`, `@Fusion close CSE00042 false_positive test box` or `@Fusion comment CSE00042 called the user`. The bridge answers in the thread, and the case gets a comment that names who acted.

The card's reply line names the statuses a Sophos MDR tenant's cases use, in_progress and customer_action_required. A tenant without Sophos MDR uses active and awaiting_action instead: set the bridge's `BRIDGE_ALLOWED_STATUSES` to `active,awaiting_action,closed` and reply with those.

An approval request from the [Approval before acting](../approval-before-acting/) setup posts as Approval needed, with its own reply lines: `@Fusion approve CSE00042 AP-7K2M9QX4` or `@Fusion deny CSE00042 AP-7K2M9QX4`.

Outgoing webhooks work in standard channels only, and only when someone @mentions them.

## Rollback

None for posted cards. Turn the playbook off to stop posting, and remove the outgoing webhook to stop the two-way half.

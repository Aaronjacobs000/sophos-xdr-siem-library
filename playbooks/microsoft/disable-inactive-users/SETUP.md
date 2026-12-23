# Set up Disable inactive users

A template carries no trigger, connections or settings, so you set them up once in your tenant. The playbook ships with dry run on.

## 1. The connection

You need one connection, to the **Microsoft Graph API (Taegis.MicrosoftGraphAPI)** connector Sophos manages, under Security Operations > Automations > Connectors. Its app needs the User.Read.All, AuditLog.Read.All, Directory.Read.All and User.EnableDisableAccount.All application permissions, with admin consent. Sign-in activity needs Microsoft Entra ID P1 or P2. Use Test on the connection.

The playbook disables cloud-only users. It lists users synced from Active Directory as skipped, for you to disable in Active Directory, because Entra Connect Sync would undo a disable in Entra ID. With on-premises Active Directory as well, use [Disable inactive users in Entra ID and Active Directory](../../../playbooks/microsoft/disable-inactive-users-in-entra-id-and-active-directory/) instead, which also disables synced users there and needs the LDAP connection too.

## 2. Import the template

Under Security Operations > Automations > Playbooks > Templates, choose Import and pick `template.yaml`.

## 3. Configure the playbook

On the template, choose Use this Template, then set:

- **Trigger:** Generic Trigger, Playbook Usage Playbook Schedule.
- **Connections:** the Microsoft Graph API connection.
- **Domains:** the user principal name domains in scope, as Entra ID shows them, such as `example.com`. With none, the playbook disables nothing.
- **Excluded users:** break-glass and emergency access accounts, service accounts, accounts that only run on-premises services, and anyone on long leave. Give a user principal name, sAMAccountName or email address. Matches ignore case.
- **Days without a sign-in:** 30 by default, and 14 or more.
- **Look-back days:** 7 by default. Set it to at least the days between runs.
- **Include users with no sign-in on record:** off by default. Turn it on to also disable accounts that have never signed in, or not since December 2023, when they're older than Days without a sign-in.
- **Max users per run:** 10 by default.
- **Dry run:** leave it on.
- **Version:** pin the template version. A configured playbook picks up minor and patch template versions on its own, so pin it to stop a library update from changing what runs.

Save it with dry run still on. Sophos Fusion turns a new playbook on when you save it. Leave it on: a playbook has to be on before you can schedule it, and this one doesn't run by itself until you do.

## 4. Schedule it

1. Open the playbook and choose More Actions > Schedule Executions.
2. Name the schedule, and check the settings under Playbook Inputs.
3. Under Schedule Recurrence, set a daily run, such as `0 2 * * *` for 02:00, in your time zone.
4. Save it. The Schedules tab shows the next run.

## 5. Test it

1. Leave dry run on for a week of runs.
2. Read each run under Playbooks > Executions. The outcome names each user it would disable, each user it skipped and why, and how many more matched. Disable the synced users it lists in Active Directory yourself.
3. Add anyone who must stay enabled to Excluded users.
4. Only then turn off dry run.

## Rollback

Enable the account again in Entra ID, with the Microsoft Entra ID Enable User template or the Entra admin center. Then add the user to Excluded users so a later run doesn't disable them again.

To stop the playbook, pause or delete its schedule on the Schedules tab, or turn the playbook off.

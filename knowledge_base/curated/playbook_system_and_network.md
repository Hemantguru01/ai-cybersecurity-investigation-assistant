---
doc_id: curated-playbook-system-network
title: "Project playbook notes: privileged changes, audit-log clearing and port scanning"
source_type: curated
url: knowledge_base/curated/playbook_system_and_network.md
---
These notes were written for this project. They are not an official standard.

## Audit log cleared
Clearing a security audit log removes evidence and is a high-priority event, but administrators also clear logs during maintenance or when a log reaches its size limit under a misconfigured retention policy. Verify the action against approved change records, identify the account and host that performed it, and check whether centrally forwarded copies of the log exist for the cleared period. Treat any gap in forwarded logs as missing evidence and record it.

## Account added to a privileged group
Adding an account to an administrative group is a routine administrative action that is also used by intruders to keep access. Verify that a ticket or change request exists, that the approver is legitimate, and that the account itself was not recently involved in suspicious authentication. A privileged change performed shortly after a suspicious login from an unfamiliar address deserves escalation to the incident owner.

## New account created
New accounts are normally created by identity management or helpdesk processes. Compare the creation with onboarding records. Accounts created outside normal processes, with unusual names, or by an account under suspicion should be reviewed.

## Many ports contacted on one host (possible port scan)
Connections from one source to many ports on a destination in a short time are consistent with network service discovery. Internal vulnerability scanners, asset inventory tools and monitoring systems generate the same pattern, so first check whether the source is a known scanner and whether a scan was scheduled. If the source is a user workstation, review that host for other signs of compromise and check which of the contacted services responded. Do not run counter-scans or other active testing without authorisation.

## Human approval for response actions
Containment actions such as disabling accounts, isolating hosts or blocking addresses can disrupt business operations. In this project, the assistant only recommends investigation steps. Any consequential action must be approved and executed by an authorised person following the organisation's approved playbook.

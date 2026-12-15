---
doc_id: curated-historical-examples
title: "SYNTHETIC historical investigation examples (training material, not real incidents)"
source_type: historical_example
url: knowledge_base/curated/historical_examples_synthetic.md
---
Every example in this document is SYNTHETIC. They were written for this project to demonstrate historical-incident similarity search. They do not describe real organisations, people or events.

## HIST-SYN-001 Forgotten password burst closed as benign
Pattern: seven failed logins for one account within three minutes from the account's usual office workstation address, followed by a successful login from the same address. Rules fired: repeated failures and success after failures. Investigation: the user confirmed through the helpdesk that the password had expired over the weekend; the source address had been used successfully by the account for months; no follow-on privileged activity. Outcome: closed as benign (false positive). Lesson: a familiar source address and immediate user confirmation strongly reduce concern, but the user must be contacted through a trusted channel.

## HIST-SYN-002 Password spraying from an external address
Pattern: one external address attempted a single login against twenty accounts within fifteen minutes; one account later authenticated successfully from the same address. Rules fired: one source failing against many accounts. Investigation: the successful account had a weak password and no multi-factor authentication; the session accessed mail. Outcome: confirmed by the incident owner after review; credentials reset under the approved playbook and MFA enrolled. Lesson: check every targeted account for a later success from the spraying source.

## HIST-SYN-003 Slow guessing below rule thresholds
Pattern: one failed login roughly every twenty-five minutes for ten hours against one account from an unfamiliar external address. No rule fired because no ten-minute window exceeded the failure threshold. The anomaly model flagged several consecutive hours for the account because every attempt failed and came from an address never used successfully. Outcome: address blocked by the network team after approval. Lesson: low-and-slow attacks evade count-based thresholds; behavioural baselines help but produce false positives too.

## HIST-SYN-004 Off-hours login from a new address during travel
Pattern: successful login at 02:40 UTC from an address the account had never used. Rule fired: unusual login hour. Investigation: the employee was travelling and connected from a hotel network; travel was confirmed by the manager. Outcome: closed as benign. Lesson: unusual hour alone is weak evidence; confirm travel and check for follow-on activity.

## HIST-SYN-005 Brute force followed by privileged change and log clearing
Pattern: twenty-two failures then a success for one account from an external address; the next night the same address logged in again, the account was added to an administrative group and the security log on an application server was cleared within thirty minutes. Investigation: the change had no ticket; forwarded logs showed the cleared period. Outcome: treated as a confirmed incident by the incident owner after human review; scoped and contained under the approved playbook. Lesson: correlation across authentication and system events, with follow-on activity from the same unfamiliar address, turned several medium signals into a critical incident.

## HIST-SYN-006 Scheduled vulnerability scan flagged as port scan
Pattern: an internal address connected to more than one hundred ports on a server within three minutes. Rule fired: many ports contacted on one host. Investigation: the address belonged to the IT vulnerability scanner and the scan was in the change calendar. Outcome: closed as benign; scanner address documented for future triage. Lesson: maintain an inventory of authorised scanners.

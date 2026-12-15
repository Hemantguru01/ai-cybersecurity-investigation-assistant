---
doc_id: curated-playbook-authentication
title: "Project playbook notes: triaging suspicious authentication activity"
source_type: curated
url: knowledge_base/curated/playbook_authentication_attacks.md
---
These notes were written for this project to support analysts using the investigation assistant. They are not an official standard. Organisations should follow their own approved incident response plan.

## Repeated failed logins against one account
A burst of failed logins against a single account is consistent with password guessing, but the most common cause is a legitimate user who mistyped or forgot a password, or a device that keeps retrying stale saved credentials (mail clients, mapped drives, mobile phones). Triage questions: Is the source address one the account normally uses? Did the failures stop after a lockout or a password reset? Did a success follow from the same address? Contact the account owner through a known-good channel before drawing conclusions. Check whether the account has multi-factor authentication and whether any factor prompts were rejected.

## Success after repeated failures
A successful login shortly after many failures is the highest-priority authentication pattern because it can mean a guess eventually worked. Compare the successful source address with the account's history: a success from an address the account has used successfully before is weaker evidence than a success from a never-seen external address. Review what the session did after logging in: new mailbox rules, file access, privilege changes, remote connections to other hosts. If credential misuse is suspected, the decision to reset credentials or revoke sessions belongs to the incident owner and must follow the approved playbook.

## One source failing against many accounts (password spraying pattern)
Password spraying tries one or two common passwords across many accounts to avoid per-account lockouts. Indicators: one source address, many distinct accounts, few attempts per account, short time window. Benign look-alikes: misconfigured applications using a service account list, shared NAT or proxy addresses where many users fail at the same time after a password policy change. Check whether any account in the target list later authenticated successfully from the same source.

## Many source addresses for one account
Authentication for one account from several addresses in a short period can indicate a distributed credential-stuffing attempt or shared credentials. Benign look-alikes: VPN reconnects, mobile devices moving between networks, cloud proxies. Determine whether the addresses belong to known corporate egress, VPN pools or residential ranges the user normally uses.

## Login at an unusual time
A login outside an account's normal hours is weak evidence on its own. It becomes more meaningful when combined with an unfamiliar source address, a recent burst of failures, or follow-on activity such as privilege changes. Shift changes, travel across time zones and on-call work are frequent benign explanations; confirm with the account owner or manager.

## Evidence to collect for authentication incidents
Collect the full authentication history of the account for at least 30 days, identity provider sign-in logs including MFA results, VPN logs for the involved addresses, endpoint telemetry for the hosts used, and any change records covering the period. Preserve original log records and record their source and retrieval time so that conclusions remain traceable.

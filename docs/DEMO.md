# Demo guide

About 10 minutes, using only the **synthetic** files in `data/samples/`. Complete the [README setup](../README.md#setup)
first. The default offline analyst is used, so no API key is needed and nothing leaves your machine.

## Before you start

Start the API and the dashboard as described in the README, then open http://localhost:8501. For a clean run, start
with an empty database: stop the API and rename the `data/runtime` folder if it exists.

## Walkthrough

### 1. Ingest logs

On **Ingest logs**, upload `demo_auth_logs.csv`, then `demo_network_system_events.json`.

- Expect 3,595 of 3,601 records accepted: 4 rejected with reasons and 2 duplicates. The second file gives 724 of 724.
- *Say:* bad records are reported, not silently dropped.

![Ingestion result](screenshots/01-ingestion.png)

### 2. Overview

Expect 4,319 events, 16 alerts and 12 incidents (1 critical, 5 high, 1 medium, 5 low).
The screenshot was taken after step 6, so it shows one investigation.

![Overview](screenshots/02-overview.png)

### 3. Rule alerts

On **Alerts and anomalies**, select the `AUTH-005` alert of 2026-10-21 13:03.

- *Say:* every alert shows the values it saw, the thresholds it used and an innocent explanation.

![Rule alert](screenshots/03-rule-alerts.png)

### 4. Anomalies

Switch to **ML anomalies** and scroll down the table. Expect 62 flagged windows, 23 of them low priority.

- *Say:* scores are not probabilities. Low priority means it looks like a mistyped password from a familiar address. It
  stays visible because an attacker at a familiar address would look the same.

![Anomalies with priority](screenshots/04-anomalies.png)

### 5. Incident

On **Incidents**, select the critical `user12` incident: 22 failed logins, a success from a new address, then a privileged
group change and a cleared audit log.

- *Say:* the page explains the severity and why the signals were grouped.
- If asked why there is no anomaly here: the account has too little history in the demo file, so the model does not flag
  it. The rules catch it.

![Incident summary](screenshots/05-incident-summary.png)
![Incident timeline](screenshots/06-incident-timeline.png)

### 6. Investigation

Open **Investigation** and choose **Run investigation**. Expect 160 event references, 22 citations and 5 techniques checked.

- *Say:* this text comes from the offline analyst, which fills templates from evidence. It is not an AI model. Claude is
  optional and has not yet been tested against the live API.

![Investigation](screenshots/07-investigation.png)

### 7. Report

Open **Report**, choose **Generate report**, then download it as Markdown, HTML or JSON.

![Report](screenshots/08-report.png)
![HTML report](screenshots/09-report-html.png)

### 8. Knowledge search

On **Knowledge search**, enter `password spraying from one source against many accounts`.

- *Say:* every passage has a citation ID and a source.

![Knowledge search](screenshots/10-knowledge-search.png)

### 9. Human review

Back in the incident, open **Review** and record a decision. The tool never blocks, disables or changes anything itself.

## Do not claim

- That it was validated on real logs. All detection figures come from synthetic data.
- That Claude produced these results.
- That an incident is a confirmed attack.

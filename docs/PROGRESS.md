# Progress

Last updated: 2026-12-15.

## Complete and tested

| Area | Evidence |
|---|---|
| Log ingestion: CSV, JSON, JSONL | expected counts match on the demo file |
| Eight configurable detection rules | unit tests |
| Isolation Forest scoring and supervised comparison | [ML.md](ML.md) |
| Incident correlation | 9 of 9 curated cases; 15 of 15 synthetic scenario instances kept in one incident |
| Knowledge index and cited search | [RAG.md](RAG.md) |
| Offline investigation, evidence validation, ATT&CK mapping | unit and end-to-end tests |
| Reports in JSON, Markdown and HTML | generated and downloaded through the API |
| FastAPI backend | integration tests |
| Streamlit dashboard | all pages render with and without data; upload form tested; full demo and all three report downloads checked in a browser |
| Clean-environment rebuild | [REPOSITORY_AUDIT.md](REPOSITORY_AUDIT.md) |

## Not complete or not verified

| Item | State | What is needed |
|---|---|---|
| **Live Claude integration** | Implemented, tested only with a fake client. **Never run against the real API**, because no credentials were available | `ant auth login` or `ANTHROPIC_API_KEY`, set `CIA_LLM_PROVIDER=anthropic`, investigate an incident, check that the provider shown is Claude and not the offline fallback |
| Faithfulness of generated answers | not measured | live Claude access first |
| Evaluation on real logs | not done | LANL dataset, see [DATA.md](DATA.md) |
| CISA playbooks in the index | missing | manual download |
| Public incident reports in the index | not included | choose sources with suitable licences |
| Platforms other than Windows 11 with Python 3.12 | untested | run the setup elsewhere |

## Changes in the final review

- **Fixed:** crafted log text could become a remote image or link in Markdown reports and the dashboard.
- **Fixed:** the dashboard ignored `CIA_API_KEY` and `CIA_DASHBOARD_API_URL` when they were set only in `.env`.
- **Fixed:** the ATT&CK download was not pinned to a version.
- **Added:** anomalous windows that look like a mistyped password are marked low priority ([ML.md](ML.md)).
- **Fixed:** the HTML report showed a stray `>` before its disclaimer, project notes had a broken "Source" link, and
  the "Alerts by rule" chart was squashed.
- **Fixed after the technical evaluation:** the dashboard listened on all network interfaces; the API accepted requests
  from other websites; and four kinds of hostile input caused a server error.
- Added five evaluation scripts: saved model, retrieval details, investigations, robustness and API.
- Applied the Apache 2.0 licence, approved by the project owner.
- Added the demo guide, screenshots and release checklist.
- Removed unused functions and imports.
- Added 20 tests, the independent retrieval evaluation, the false-positive experiment and these documents.
